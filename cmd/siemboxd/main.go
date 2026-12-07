package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/phr3nzy/siembox/internal/api"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/scans"
	"github.com/phr3nzy/siembox/internal/tenant"
)

var version = "v3.2.0"

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" || arg == "-v" {
			fmt.Printf("siemboxd version %s\n", version)
			return
		}
	}

	cfg, err := config.Load(os.Args[1:], os.Getenv)
	if err != nil {
		log.Fatalf("siemboxd: %v", err)
	}
	if strings.TrimSpace(cfg.MappersDir) != "" {
		mappers, mErr := ingest.LoadLogMappersFromDir(cfg.MappersDir)
		if mErr != nil {
			log.Fatalf("siemboxd: load log mappers: %v", mErr)
		}
		ingest.SetCustomLogMappers(mappers)
	}
	if strings.TrimSpace(cfg.ScanMappersDir) != "" {
		scanMappers, sErr := scans.LoadScanMappersFromDir(cfg.ScanMappersDir)
		if sErr != nil {
			log.Fatalf("siemboxd: load scan mappers: %v", sErr)
		}
		scans.SetCustomScanParsers(scanMappers)
	}

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		log.Fatalf("siemboxd: init coordinator: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := coord.Start(ctx); err != nil {
		_ = coord.Close()
		log.Fatalf("siemboxd: start coordinator: %v", err)
	}

	if res := coord.BootstrapResult(); res != nil && res.Created {
		fmt.Printf("siemboxd: provisioned single-org tenant %q (%s)\n", res.Tenant.Slug, res.Tenant.ID)
		if res.AdminAPIKey != "" || res.IngestAPIKey != "" {
			keysPath := filepath.Join(cfg.DataDir, "bootstrap.keys")
			var lines []string
			if res.AdminAPIKey != "" {
				lines = append(lines, "ADMIN_API_KEY="+res.AdminAPIKey)
			}
			if res.IngestAPIKey != "" {
				lines = append(lines, "INGEST_API_KEY="+res.IngestAPIKey)
			}
			if wErr := os.WriteFile(keysPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); wErr != nil {
				log.Printf("siemboxd: warning: failed writing bootstrap keys file: %v", wErr)
			} else {
				fmt.Printf("siemboxd: bootstrap keys written to %s (mode 0600)\n", keysPath)
			}
		}
	}
	if cfg.DemoWorkspace {
		fmt.Printf("siemboxd: demo workspace enabled (readonly key = %s)\n", tenant.DemoPublicAPIKey)
	}

	apiSrv := api.NewServer(coord, cfg)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var metricsSrv *http.Server
	metricsAddr := strings.TrimSpace(cfg.MetricsAddr)
	if metricsAddr != "" {
		metricsSrv = &http.Server{
			Addr:              metricsAddr,
			Handler:           apiSrv.PrometheusHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}

	grpcLn, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		_ = coord.Close()
		log.Fatalf("siemboxd: listen grpc %s: %v", cfg.GRPCAddr, err)
	}
	grpcSrv := ingest.NewOTLPGRPCServer(coord, coord.Tenants(), coord.Meta())

	errCh := make(chan error, 3)
	go func() {
		log.Printf("siemboxd %s: HTTP/OTLP/SPA listening on %s (data_dir=%s)", version, cfg.ListenAddr, cfg.DataDir)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
		}
	}()
	if metricsSrv != nil {
		go func() {
			log.Printf("siemboxd: Prometheus self-metrics listening on %s/metrics", metricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("metrics server: %w", err)
			}
		}()
	}
	go func() {
		log.Printf("siemboxd: OTLP gRPC listening on %s", cfg.GRPCAddr)
		if err := grpcSrv.Serve(grpcLn); err != nil {
			errCh <- fmt.Errorf("grpc server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		log.Println("siemboxd: shutting down...")
	case srvErr := <-errCh:
		log.Printf("siemboxd: fatal server error: %v", srvErr)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	grpcDone := make(chan struct{})
	go func() {
		grpcSrv.GracefulStop()
		close(grpcDone)
	}()
	grpcTimer := time.NewTimer(10 * time.Second)
	select {
	case <-grpcDone:
		grpcTimer.Stop()
	case <-grpcTimer.C:
		log.Println("siemboxd: grpc graceful stop timed out, forcing stop")
		grpcSrv.Stop()
		<-grpcDone
	}
	if err := coord.Close(); err != nil {
		log.Printf("siemboxd: close error: %v", err)
	}
}
