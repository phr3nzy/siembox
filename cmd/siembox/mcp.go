package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/phr3nzy/siembox/internal/mcp"
	"github.com/spf13/cobra"
)

func newMCPCmd(opts *cliOpts) *cobra.Command {
	var (
		apiKey  string
		timeout time.Duration
	)
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run a stdio JSON-RPC 2.0 MCP bridge forwarding to a Siembox /mcp endpoint",
		Long: "Bridge newline-delimited Model Context Protocol (MCP) JSON-RPC 2.0 messages on stdin/stdout " +
			"to a Siembox server's /mcp Streamable HTTP endpoint. Configure SIEMBOX_URL and SIEMBOX_API_KEY " +
			"(or --url and --api-key) for Claude Code, Cursor, Codex, and other MCP clients.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key := strings.TrimSpace(apiKey)
			if key == "" {
				key = strings.TrimSpace(opts.token)
			}
			if key == "" {
				key = strings.TrimSpace(os.Getenv("SIEMBOX_API_KEY"))
			}
			if key == "" {
				key = strings.TrimSpace(os.Getenv("SIEMBOX_TOKEN"))
			}
			if key == "" {
				return errors.New("API key required: pass --api-key/--token or set SIEMBOX_API_KEY")
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			client := &http.Client{Timeout: timeout}
			return RunStdioBridge(ctx, cmd.InOrStdin(), cmd.OutOrStdout(), client, opts.url, key)
		},
	}
	cmd.Flags().StringVar(&apiKey, "api-key", "", "Siembox sbx_agt_ agent API key (env: SIEMBOX_API_KEY / SIEMBOX_TOKEN)")
	cmd.Flags().DurationVar(&timeout, "timeout", 60*time.Second, "Per-request HTTP timeout for /mcp calls")
	return cmd
}

// RunStdioBridge reads newline-delimited JSON-RPC 2.0 frames from in, forwards each frame to
// baseURL+"/mcp" with Bearer apiKey and Mcp-Session-Id propagation, and writes single-line
// JSON-RPC 2.0 responses to out with zero non-protocol stdout output.
func RunStdioBridge(ctx context.Context, in io.Reader, out io.Writer, client *http.Client, baseURL, apiKey string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if in == nil || out == nil {
		return errors.New("stdio streams are required")
	}
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return errors.New("base URL is required")
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return errors.New("API key is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}

	endpoint := strings.TrimRight(baseURL, "/")
	if !strings.HasSuffix(endpoint, "/mcp") {
		endpoint += "/mcp"
	}

	reader := bufio.NewReaderSize(in, 64*1024)
	var sessionID string

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			respLine, nextSession, err := forwardMCPFrame(ctx, client, endpoint, apiKey, sessionID, trimmed)
			if nextSession != "" {
				sessionID = nextSession
			}
			if err != nil {
				// Emit a well-formed JSON-RPC error frame when the incoming message carried an ID.
				if reqID := extractJSONRPCID(trimmed); len(reqID) > 0 {
					errFrame := buildBridgeErrorFrame(reqID, -32000, err.Error())
					if _, wErr := out.Write(append(errFrame, '\n')); wErr != nil {
						return wErr
					}
				}
			} else if len(respLine) > 0 {
				if _, wErr := out.Write(append(respLine, '\n')); wErr != nil {
					return wErr
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, context.Canceled) {
				return nil
			}
			return readErr
		}
	}
}

func forwardMCPFrame(ctx context.Context, client *http.Client, endpoint, apiKey, sessionID string, payload []byte) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, sessionID, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, sessionID, err
	}
	defer resp.Body.Close()

	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		sessionID = sid
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, sessionID, err
	}

	// Notifications return 202 Accepted or 204 No Content with no JSON-RPC response body.
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return nil, sessionID, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &apiErr) == nil && strings.TrimSpace(apiErr.Error) != "" {
			msg = strings.TrimSpace(apiErr.Error)
		}
		if msg == "" {
			msg = resp.Status
		}
		return nil, sessionID, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}

	trimmedBody := bytes.TrimSpace(body)
	if len(trimmedBody) == 0 {
		return nil, sessionID, nil
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmedBody); err != nil {
		return nil, sessionID, fmt.Errorf("invalid JSON response from /mcp: %w", err)
	}
	return compact.Bytes(), sessionID, nil
}

func extractJSONRPCID(frame []byte) json.RawMessage {
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(frame, &env); err != nil {
		return nil
	}
	trimmed := bytes.TrimSpace(env.ID)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return trimmed
}

func buildBridgeErrorFrame(id json.RawMessage, code int, message string) []byte {
	out, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Error: struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{
			Code:    code,
			Message: message,
		},
	})
	return out
}
