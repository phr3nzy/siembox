package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds runtime configuration for siemboxd.
type Config struct {
	ListenAddr              string        `yaml:"listen_addr"`
	GRPCAddr                string        `yaml:"grpc_addr"`
	DataDir                 string        `yaml:"data_dir"`
	SingleOrg               bool          `yaml:"single_org"`
	DemoWorkspace           bool          `yaml:"demo_workspace"`
	AllowPrivateWebhooks    bool          `yaml:"allow_private_webhooks"`
	GlobalHotRingBytes      int64         `yaml:"global_hot_ring_bytes"`
	TenantHotRingBytes      int64         `yaml:"tenant_hot_ring_bytes"`
	TenantDiskQuotaBytes    int64         `yaml:"tenant_disk_quota_bytes"`
	TenantIngestBytesPerSec int64         `yaml:"tenant_ingest_bytes_per_sec"`
	TenantIngestBurstBytes  int64         `yaml:"tenant_ingest_burst_bytes"`
	FlushInterval           time.Duration `yaml:"flush_interval"`
	FlushMaxBytes           int64         `yaml:"flush_max_bytes"`
	RuleMaxGroupKeys        int           `yaml:"rule_max_group_keys"`
	RetentionLogsDays       int           `yaml:"retention_logs_days"`
	RetentionMetricsDays    int           `yaml:"retention_metrics_days"`
	AnomalyWarmupEvents     int           `yaml:"anomaly_warmup_events"`
	AnomalyWarmupDuration   time.Duration `yaml:"anomaly_warmup_duration"`
	AdminBootstrapToken     string        `yaml:"admin_bootstrap_token"`
	AdminEmail              string        `yaml:"admin_email"`
	AdminPassword           string        `yaml:"admin_password"`
	MetricsAddr             string        `yaml:"metrics_addr"`
	MetricsToken            string        `yaml:"metrics_token"`
	AllowedOrigins          []string      `yaml:"allowed_origins"`
	EncryptionKey           string        `yaml:"encryption_key"`

	// Tiered cold object storage (local | s3 | r2) with bounded local LRU disk cache.
	StorageBackend   string `yaml:"storage_backend"`
	S3Endpoint       string `yaml:"s3_endpoint"`
	S3Region         string `yaml:"s3_region"`
	S3Bucket         string `yaml:"s3_bucket"`
	S3Prefix         string `yaml:"s3_prefix"`
	S3AccessKey      string `yaml:"s3_access_key"`
	S3SecretKey      string `yaml:"s3_secret_key"`
	S3SessionToken   string `yaml:"s3_session_token"`
	S3PathStyle      *bool  `yaml:"s3_path_style"`
	ObjectCacheBytes int64  `yaml:"object_cache_bytes"`

	// Optional Cloudflare K2 Streams durable log consumer & mirror producer.
	K2StreamID       string   `yaml:"k2_stream_id"`
	K2Endpoint       string   `yaml:"k2_endpoint"`
	K2Token          string   `yaml:"k2_token"`
	K2TenantSlug     string   `yaml:"k2_tenant_slug"`
	K2Subscription   string   `yaml:"k2_subscription"`
	K2StartAt        string   `yaml:"k2_start_at"`
	K2ConsumeEnabled bool     `yaml:"k2_consume_enabled"`
	K2ProduceEnabled bool     `yaml:"k2_produce_enabled"`
	K2MirrorSignals  []string `yaml:"k2_mirror_signals"`
}

// DefaultAllowedOrigins returns the default CORS and WebSocket allowed origin list.
func DefaultAllowedOrigins() []string {
	return []string{
		"https://app.siembox.com",
		"https://siembox.com",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://localhost:5173",
		"http://127.0.0.1:5173",
	}
}

// Default returns a Config populated with production-safe bounded defaults.
func Default() *Config {
	return &Config{
		ListenAddr:              ":8080",
		GRPCAddr:                ":4317",
		DataDir:                 "./data",
		SingleOrg:               false,
		DemoWorkspace:           false,
		AllowPrivateWebhooks:    false,
		GlobalHotRingBytes:      256 << 20, // 256 MiB
		TenantHotRingBytes:      64 << 20,  // 64 MiB
		TenantDiskQuotaBytes:    10 << 30,  // 10 GiB
		TenantIngestBytesPerSec: 32 << 20,  // 32 MiB/s
		TenantIngestBurstBytes:  64 << 20,  // 64 MiB
		FlushInterval:           10 * time.Second,
		FlushMaxBytes:           32 << 20, // 32 MiB
		RuleMaxGroupKeys:        50000,
		RetentionLogsDays:       30,
		RetentionMetricsDays:    90,
		AnomalyWarmupEvents:     50,
		AnomalyWarmupDuration:   10 * time.Minute,
		AdminBootstrapToken:     "",
		MetricsAddr:             "127.0.0.1:9090",
		AllowedOrigins:          DefaultAllowedOrigins(),
		StorageBackend:          "local",
		S3Region:                "auto",
		ObjectCacheBytes:        1 << 30, // 1 GiB
		K2StartAt:               "latest",
		K2MirrorSignals:         []string{"signals", "stories"},
	}
}

// Load builds a validated Config with precedence: defaults < YAML file < env < CLI flags.
func Load(args []string, env func(string) string) (*Config, error) {
	if env == nil {
		env = func(string) string { return "" }
	}
	cfg := Default()

	// Pre-scan for --config/-config flag or SIEMBOX_CONFIG env before applying layers.
	cfgFile := strings.TrimSpace(env("SIEMBOX_CONFIG"))
	if flagPath, err := extractConfigPath(args); err != nil {
		return nil, err
	} else if flagPath != "" {
		cfgFile = flagPath
	}

	if cfgFile != "" {
		raw, err := os.ReadFile(cfgFile)
		if err != nil {
			return nil, fmt.Errorf("config: read %s: %w", cfgFile, err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("config: parse yaml %s: %w", cfgFile, err)
		}
	}

	if err := applyEnv(cfg, env); err != nil {
		return nil, err
	}
	if err := applyFlags(cfg, args); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks memory, disk, and network configuration bounds.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("config: listen_addr must not be empty")
	}
	if strings.TrimSpace(c.GRPCAddr) == "" {
		return errors.New("config: grpc_addr must not be empty")
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("config: data_dir must not be empty")
	}
	if c.GlobalHotRingBytes <= 0 {
		return errors.New("config: global_hot_ring_bytes must be > 0")
	}
	if c.TenantHotRingBytes <= 0 {
		return errors.New("config: tenant_hot_ring_bytes must be > 0")
	}
	if c.TenantHotRingBytes > c.GlobalHotRingBytes {
		return errors.New("config: tenant_hot_ring_bytes must not exceed global_hot_ring_bytes")
	}
	if c.TenantDiskQuotaBytes <= 0 {
		return errors.New("config: tenant_disk_quota_bytes must be > 0")
	}
	if c.TenantIngestBytesPerSec <= 0 || c.TenantIngestBurstBytes <= 0 {
		return errors.New("config: tenant ingest rate limit and burst bytes must be > 0")
	}
	if c.FlushInterval <= 0 {
		return errors.New("config: flush_interval must be > 0")
	}
	if c.FlushMaxBytes <= 0 {
		return errors.New("config: flush_max_bytes must be > 0")
	}
	if c.RuleMaxGroupKeys <= 0 {
		return errors.New("config: rule_max_group_keys must be > 0")
	}
	if c.RetentionLogsDays <= 0 || c.RetentionMetricsDays <= 0 {
		return errors.New("config: retention days must be > 0")
	}
	if c.AnomalyWarmupEvents < 0 || c.AnomalyWarmupDuration < 0 {
		return errors.New("config: anomaly warmup thresholds must be >= 0")
	}
	backend := strings.ToLower(strings.TrimSpace(c.StorageBackend))
	if backend == "" {
		c.StorageBackend = "local"
	} else if backend != "local" && backend != "s3" && backend != "r2" {
		return fmt.Errorf("config: unsupported storage_backend %q (expected local, s3, or r2)", c.StorageBackend)
	} else {
		c.StorageBackend = backend
	}
	if c.ObjectCacheBytes < 0 {
		return errors.New("config: object_cache_bytes must be >= 0")
	}
	if c.ObjectCacheBytes == 0 {
		c.ObjectCacheBytes = 1 << 30
	}
	return nil
}

func extractConfigPath(args []string) (string, error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" || a == "-config" {
			if i+1 >= len(args) {
				return "", errors.New("config: --config requires a file path")
			}
			return args[i+1], nil
		}
		if strings.HasPrefix(a, "--config=") {
			return strings.TrimPrefix(a, "--config="), nil
		}
		if strings.HasPrefix(a, "-config=") {
			return strings.TrimPrefix(a, "-config="), nil
		}
	}
	return "", nil
}

func applyEnv(cfg *Config, env func(string) string) error {
	setStr := func(key string, dst *string) {
		if v := strings.TrimSpace(env(key)); v != "" {
			*dst = v
		}
	}
	setBool := func(key string, dst *bool) error {
		v := strings.TrimSpace(env(key))
		if v == "" {
			return nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: invalid bool for %s=%q: %w", key, v, err)
		}
		*dst = b
		return nil
	}
	setInt64 := func(key string, dst *int64) error {
		v := strings.TrimSpace(env(key))
		if v == "" {
			return nil
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("config: invalid int64 for %s=%q: %w", key, v, err)
		}
		*dst = n
		return nil
	}
	setInt := func(key string, dst *int) error {
		v := strings.TrimSpace(env(key))
		if v == "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("config: invalid int for %s=%q: %w", key, v, err)
		}
		*dst = n
		return nil
	}

	setStr("SIEMBOX_LISTEN_ADDR", &cfg.ListenAddr)
	setStr("SIEMBOX_GRPC_ADDR", &cfg.GRPCAddr)
	setStr("SIEMBOX_DATA_DIR", &cfg.DataDir)
	setStr("SIEMBOX_ADMIN_BOOTSTRAP_TOKEN", &cfg.AdminBootstrapToken)
	setStr("SIEMBOX_ADMIN_EMAIL", &cfg.AdminEmail)
	setStr("SIEMBOX_ADMIN_PASSWORD", &cfg.AdminPassword)
	if rawMetricsAddr := strings.TrimSpace(env("SIEMBOX_METRICS_ADDR")); rawMetricsAddr != "" {
		switch strings.ToLower(rawMetricsAddr) {
		case "off", "none", "disabled":
			cfg.MetricsAddr = ""
		default:
			cfg.MetricsAddr = rawMetricsAddr
		}
	}
	setStr("SIEMBOX_METRICS_TOKEN", &cfg.MetricsToken)
	if rawOrigins := strings.TrimSpace(env("SIEMBOX_ALLOWED_ORIGINS")); rawOrigins != "" {
		var origins []string
		for _, part := range strings.Split(rawOrigins, ",") {
			if p := strings.TrimSpace(part); p != "" {
				origins = append(origins, p)
			}
		}
		if len(origins) > 0 {
			cfg.AllowedOrigins = origins
		}
	}

	if err := setBool("SIEMBOX_SINGLE_ORG", &cfg.SingleOrg); err != nil {
		return err
	}
	if err := setBool("SIEMBOX_DEMO_WORKSPACE", &cfg.DemoWorkspace); err != nil {
		return err
	}
	if err := setBool("SIEMBOX_ALLOW_PRIVATE_WEBHOOKS", &cfg.AllowPrivateWebhooks); err != nil {
		return err
	}
	if err := setInt64("SIEMBOX_GLOBAL_HOT_RING_BYTES", &cfg.GlobalHotRingBytes); err != nil {
		return err
	}
	if err := setInt64("SIEMBOX_TENANT_HOT_RING_BYTES", &cfg.TenantHotRingBytes); err != nil {
		return err
	}
	if err := setInt64("SIEMBOX_TENANT_DISK_QUOTA_BYTES", &cfg.TenantDiskQuotaBytes); err != nil {
		return err
	}
	if err := setInt64("SIEMBOX_TENANT_INGEST_BYTES_PER_SEC", &cfg.TenantIngestBytesPerSec); err != nil {
		return err
	}
	if err := setInt64("SIEMBOX_TENANT_INGEST_BURST_BYTES", &cfg.TenantIngestBurstBytes); err != nil {
		return err
	}
	if v := strings.TrimSpace(env("SIEMBOX_FLUSH_INTERVAL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("config: invalid duration for SIEMBOX_FLUSH_INTERVAL=%q: %w", v, err)
		}
		cfg.FlushInterval = d
	}
	if err := setInt64("SIEMBOX_FLUSH_MAX_BYTES", &cfg.FlushMaxBytes); err != nil {
		return err
	}
	if err := setInt("SIEMBOX_RULE_MAX_GROUP_KEYS", &cfg.RuleMaxGroupKeys); err != nil {
		return err
	}
	if err := setInt("SIEMBOX_RETENTION_LOGS_DAYS", &cfg.RetentionLogsDays); err != nil {
		return err
	}
	if err := setInt("SIEMBOX_RETENTION_METRICS_DAYS", &cfg.RetentionMetricsDays); err != nil {
		return err
	}
	if err := setInt("SIEMBOX_ANOMALY_WARMUP_EVENTS", &cfg.AnomalyWarmupEvents); err != nil {
		return err
	}
	if v := strings.TrimSpace(env("SIEMBOX_ANOMALY_WARMUP_DURATION")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("config: invalid duration for SIEMBOX_ANOMALY_WARMUP_DURATION=%q: %w", v, err)
		}
		cfg.AnomalyWarmupDuration = d
	}

	setStr("SIEMBOX_ENCRYPTION_KEY", &cfg.EncryptionKey)
	setStr("SIEMBOX_STORAGE_BACKEND", &cfg.StorageBackend)
	setStr("SIEMBOX_S3_ENDPOINT", &cfg.S3Endpoint)
	setStr("SIEMBOX_S3_REGION", &cfg.S3Region)
	setStr("SIEMBOX_S3_BUCKET", &cfg.S3Bucket)
	setStr("SIEMBOX_S3_PREFIX", &cfg.S3Prefix)
	setStr("SIEMBOX_S3_ACCESS_KEY", &cfg.S3AccessKey)
	setStr("SIEMBOX_S3_SECRET_KEY", &cfg.S3SecretKey)
	setStr("SIEMBOX_S3_SESSION_TOKEN", &cfg.S3SessionToken)
	if v := strings.TrimSpace(env("SIEMBOX_S3_PATH_STYLE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("config: invalid bool for SIEMBOX_S3_PATH_STYLE=%q: %w", v, err)
		}
		cfg.S3PathStyle = &b
	}
	if err := setInt64("SIEMBOX_OBJECT_CACHE_BYTES", &cfg.ObjectCacheBytes); err != nil {
		return err
	}

	setStr("SIEMBOX_K2_STREAM_ID", &cfg.K2StreamID)
	setStr("SIEMBOX_K2_ENDPOINT", &cfg.K2Endpoint)
	setStr("SIEMBOX_K2_TOKEN", &cfg.K2Token)
	setStr("SIEMBOX_K2_TENANT_SLUG", &cfg.K2TenantSlug)
	setStr("SIEMBOX_K2_SUBSCRIPTION", &cfg.K2Subscription)
	setStr("SIEMBOX_K2_START_AT", &cfg.K2StartAt)
	if err := setBool("SIEMBOX_K2_CONSUME_ENABLED", &cfg.K2ConsumeEnabled); err != nil {
		return err
	}
	if err := setBool("SIEMBOX_K2_PRODUCE_ENABLED", &cfg.K2ProduceEnabled); err != nil {
		return err
	}
	if rawMirrors := strings.TrimSpace(env("SIEMBOX_K2_MIRROR_SIGNALS")); rawMirrors != "" {
		var sigs []string
		for _, part := range strings.Split(rawMirrors, ",") {
			if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
				sigs = append(sigs, p)
			}
		}
		if len(sigs) > 0 {
			cfg.K2MirrorSignals = sigs
		}
	}
	return nil
}

func applyFlags(cfg *Config, args []string) error {
	if len(args) == 0 {
		return nil
	}
	fs := flag.NewFlagSet("siembox", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var ignoredConfigPath string
	fs.StringVar(&ignoredConfigPath, "config", "", "path to yaml config file")
	fs.StringVar(&cfg.ListenAddr, "listen-addr", cfg.ListenAddr, "HTTP listen address")
	fs.StringVar(&cfg.GRPCAddr, "grpc-addr", cfg.GRPCAddr, "OTLP gRPC listen address")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "data directory")
	fs.BoolVar(&cfg.SingleOrg, "single-org", cfg.SingleOrg, "provision single-org workspace")
	fs.BoolVar(&cfg.DemoWorkspace, "demo-workspace", cfg.DemoWorkspace, "enable read-only demo workspace")
	fs.BoolVar(&cfg.AllowPrivateWebhooks, "allow-private-webhooks", cfg.AllowPrivateWebhooks, "allow private/loopback webhook targets")
	fs.Int64Var(&cfg.GlobalHotRingBytes, "global-hot-ring-bytes", cfg.GlobalHotRingBytes, "global hot ring cap in bytes")
	fs.Int64Var(&cfg.TenantHotRingBytes, "tenant-hot-ring-bytes", cfg.TenantHotRingBytes, "per-tenant hot ring cap in bytes")
	fs.Int64Var(&cfg.TenantDiskQuotaBytes, "tenant-disk-quota-bytes", cfg.TenantDiskQuotaBytes, "per-tenant disk quota in bytes")
	fs.Int64Var(&cfg.TenantIngestBytesPerSec, "tenant-ingest-bytes-per-sec", cfg.TenantIngestBytesPerSec, "per-tenant ingest rate limit bytes/sec")
	fs.Int64Var(&cfg.TenantIngestBurstBytes, "tenant-ingest-burst-bytes", cfg.TenantIngestBurstBytes, "per-tenant ingest burst bytes")
	fs.DurationVar(&cfg.FlushInterval, "flush-interval", cfg.FlushInterval, "columnar segment flush interval")
	fs.Int64Var(&cfg.FlushMaxBytes, "flush-max-bytes", cfg.FlushMaxBytes, "max bytes per tenant before segment flush")
	fs.IntVar(&cfg.RuleMaxGroupKeys, "rule-max-group-keys", cfg.RuleMaxGroupKeys, "max active correlation group keys per SIEM rule")
	fs.IntVar(&cfg.RetentionLogsDays, "retention-logs-days", cfg.RetentionLogsDays, "retention in days for logs and spans")
	fs.IntVar(&cfg.RetentionMetricsDays, "retention-metrics-days", cfg.RetentionMetricsDays, "retention in days for metrics and security signals")
	fs.IntVar(&cfg.AnomalyWarmupEvents, "anomaly-warmup-events", cfg.AnomalyWarmupEvents, "events per service baseline scope before firing behavioral anomalies")
	fs.DurationVar(&cfg.AnomalyWarmupDuration, "anomaly-warmup-duration", cfg.AnomalyWarmupDuration, "elapsed warm-up duration per service baseline scope before firing behavioral anomalies")
	fs.StringVar(&cfg.AdminBootstrapToken, "admin-bootstrap-token", cfg.AdminBootstrapToken, "deterministic admin bootstrap API key")
	fs.StringVar(&cfg.MetricsAddr, "metrics-addr", cfg.MetricsAddr, "dedicated Prometheus self-metrics listen address (empty to disable)")
	fs.StringVar(&cfg.MetricsToken, "metrics-token", cfg.MetricsToken, "bearer token for GET /api/v1/prometheus/metrics")
	fs.StringVar(&cfg.StorageBackend, "storage-backend", cfg.StorageBackend, "cold storage backend: local, s3, or r2")
	fs.Int64Var(&cfg.ObjectCacheBytes, "object-cache-bytes", cfg.ObjectCacheBytes, "local disk LRU cache cap for S3/R2 cold objects in bytes")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("config: parse flags: %w", err)
	}
	return nil
}
