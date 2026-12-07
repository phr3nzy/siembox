package ingest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	maxEnvelopeDepth        = 2
	maxDecodedEnvelopeBytes = 16 << 20
	maxBatchEvents          = 50_000
)

var errEnvelopeBounds = errors.New("ingest: batch envelope exceeds safety limits")

// ExpandJSONPayload unwraps common cloud log batch envelopes (CloudTrail Records[],
// Azure Event Hub/Diagnostics records[], Kinesis Firehose base64 records[],
// CloudWatch Logs DATA_MESSAGE logEvents[], GCP Pub/Sub base64 push messages,
// and JSON arrays) into individual JSON object lines for ParseNDJSONLine.
func ExpandJSONPayload(payload []byte) ([][]byte, error) {
	var state struct {
		events int
		bytes  int
	}
	var out [][]byte
	if err := expandPayloadInto(bytes.TrimSpace(payload), 0, &state.events, &state.bytes, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func expandPayloadInto(
	trimmed []byte,
	depth int,
	totalEvents, totalBytes *int,
	out *[][]byte,
) error {
	if len(trimmed) == 0 {
		return nil
	}
	if depth > maxEnvelopeDepth {
		return fmt.Errorf("%w: nesting depth %d", errEnvelopeBounds, depth)
	}

	// JSON array of events
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return fmt.Errorf("invalid JSON array: %w", err)
		}
		for _, item := range arr {
			if err := appendOrRecurseRecord(bytes.TrimSpace(item), depth, totalEvents, totalBytes, out); err != nil {
				return err
			}
		}
		return nil
	}

	// Single JSON object (possibly a batch envelope) or NDJSON stream
	if trimmed[0] == '{' {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err == nil {
			handled, err := tryUnwrapObjectEnvelope(obj, trimmed, depth, totalEvents, totalBytes, out)
			if err != nil {
				return err
			}
			if handled {
				return nil
			}
			return emitRawRecord(trimmed, totalEvents, totalBytes, out)
		}
	}

	// Split NDJSON lines
	rem := trimmed
	for len(rem) > 0 {
		var line []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			line = rem[:idx]
			rem = rem[idx+1:]
		} else {
			line = rem
			rem = nil
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if line[0] == '{' {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(line, &obj); err == nil && depth < maxEnvelopeDepth {
				handled, err := tryUnwrapObjectEnvelope(obj, line, depth, totalEvents, totalBytes, out)
				if err != nil {
					return err
				}
				if handled {
					continue
				}
			}
		}
		if err := emitRawRecord(line, totalEvents, totalBytes, out); err != nil {
			return err
		}
	}
	return nil
}

func tryUnwrapObjectEnvelope(
	obj map[string]json.RawMessage,
	_ []byte,
	depth int,
	totalEvents, totalBytes *int,
	out *[][]byte,
) (bool, error) {
	// 1. AWS CloudTrail S3/SNS Records[] (only unwrap when outer object itself is the wrapper)
	if rawRecs, ok := obj["Records"]; ok && isJSONArray(rawRecs) {
		var recs []json.RawMessage
		if err := json.Unmarshal(rawRecs, &recs); err == nil {
			for _, rec := range recs {
				if err := appendOrRecurseRecord(bytes.TrimSpace(rec), depth, totalEvents, totalBytes, out); err != nil {
					return true, err
				}
			}
			return true, nil
		}
	}

	// 2. Azure Event Hub / Diagnostic Settings records[] or Kinesis Firehose records[{data}]
	if rawRecs, ok := obj["records"]; ok && isJSONArray(rawRecs) {
		var recs []json.RawMessage
		if err := json.Unmarshal(rawRecs, &recs); err == nil {
			for _, rec := range recs {
				var fh struct {
					Data string `json:"data"`
				}
				if json.Unmarshal(rec, &fh) == nil && fh.Data != "" {
					decoded, err := decodeBase64Bounded(fh.Data)
					if err != nil {
						return true, fmt.Errorf("invalid firehose base64 record: %w", err)
					}
					if err := appendOrRecurseRecord(bytes.TrimSpace(decoded), depth, totalEvents, totalBytes, out); err != nil {
						return true, err
					}
					continue
				}
				if err := appendOrRecurseRecord(bytes.TrimSpace(rec), depth, totalEvents, totalBytes, out); err != nil {
					return true, err
				}
			}
			return true, nil
		}
	}

	// 3. AWS CloudWatch Logs Subscription DATA_MESSAGE
	if rawEvents, ok := obj["logEvents"]; ok && isJSONArray(rawEvents) {
		var logGroup string
		if rawLG, okLG := obj["logGroup"]; okLG {
			_ = json.Unmarshal(rawLG, &logGroup)
		}
		var evs []struct {
			Timestamp int64  `json:"timestamp"`
			Message   string `json:"message"`
		}
		if err := json.Unmarshal(rawEvents, &evs); err == nil {
			for _, ev := range evs {
				msg := bytes.TrimSpace([]byte(ev.Message))
				if len(msg) > 0 && msg[0] == '{' {
					var inner map[string]any
					if json.Unmarshal(msg, &inner) == nil {
						if logGroup != "" {
							if _, hasLG := inner["cloudwatch.log.group.name"]; !hasLG {
								inner["cloudwatch.log.group.name"] = logGroup
							}
						}
						if ev.Timestamp > 0 {
							if _, hasTS := inner["timestamp"]; !hasTS {
								inner["timestamp"] = ev.Timestamp
							}
						}
						b, mErr := json.Marshal(inner)
						if mErr == nil {
							if err := emitRawRecord(b, totalEvents, totalBytes, out); err != nil {
								return true, err
							}
							continue
						}
					}
				}
				wrapped := map[string]any{
					"timestamp": ev.Timestamp,
					"message":   ev.Message,
				}
				if logGroup != "" {
					wrapped["cloudwatch.log.group.name"] = logGroup
				}
				b, mErr := json.Marshal(wrapped)
				if mErr == nil {
					if err := emitRawRecord(b, totalEvents, totalBytes, out); err != nil {
						return true, err
					}
				}
			}
			return true, nil
		}
	}

	// 4. GCP Pub/Sub Push {"message": {"data": "<base64>"}, "subscription": "..."}
	if _, hasSub := obj["subscription"]; hasSub {
		if rawMsg, ok := obj["message"]; ok {
			var ps struct {
				Data        string `json:"data"`
				PublishTime string `json:"publishTime"`
			}
			if err := json.Unmarshal(rawMsg, &ps); err == nil && ps.Data != "" {
				decoded, err := decodeBase64Bounded(ps.Data)
				if err != nil {
					return true, fmt.Errorf("invalid pubsub base64 message: %w", err)
				}
				if err := appendOrRecurseRecord(bytes.TrimSpace(decoded), depth, totalEvents, totalBytes, out); err != nil {
					return true, err
				}
				return true, nil
			}
		}
	}

	return false, nil
}

func appendOrRecurseRecord(
	item []byte,
	depth int,
	totalEvents, totalBytes *int,
	out *[][]byte,
) error {
	if len(item) == 0 {
		return nil
	}
	if item[0] == '{' || item[0] == '[' || bytes.IndexByte(item, '\n') >= 0 {
		return expandPayloadInto(item, depth+1, totalEvents, totalBytes, out)
	}
	return emitRawRecord(item, totalEvents, totalBytes, out)
}

func emitRawRecord(line []byte, totalEvents, totalBytes *int, out *[][]byte) error {
	if *totalEvents >= maxBatchEvents {
		return fmt.Errorf("%w: event count exceeded %d", errEnvelopeBounds, maxBatchEvents)
	}
	if len(line) > maxDecodedEnvelopeBytes || *totalBytes > maxDecodedEnvelopeBytes-len(line) {
		return fmt.Errorf("%w: decoded payload exceeded %d bytes", errEnvelopeBounds, maxDecodedEnvelopeBytes)
	}
	*totalEvents++
	*totalBytes += len(line)
	*out = append(*out, line)
	return nil
}

func isJSONArray(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) > 0 && b[0] == '['
}

func decodeBase64Bounded(encoded string) ([]byte, error) {
	if len(encoded) > base64.StdEncoding.EncodedLen(maxDecodedEnvelopeBytes) {
		return nil, errEnvelopeBounds
	}
	dec, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		dec, err = base64.RawStdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, err
		}
	}
	if len(dec) > maxDecodedEnvelopeBytes {
		return nil, errEnvelopeBounds
	}
	return dec, nil
}
