package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
)

func TestLoadDefaults(t *testing.T) {
	cfg, err := config.Load(nil, func(string) string { return "" })
	if err != nil {
		t.Fatalf("Load defaults failed: %v", err)
	}

	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", cfg.ListenAddr)
	}
	if cfg.GRPCAddr != ":4317" {
		t.Errorf("GRPCAddr = %q, want :4317", cfg.GRPCAddr)
	}
	if cfg.DataDir != "./data" {
		t.Errorf("DataDir = %q, want ./data", cfg.DataDir)
	}
	if cfg.SingleOrg || cfg.DemoWorkspace || cfg.AllowPrivateWebhooks {
		t.Errorf("expected boolean flags false by default, got single=%v demo=%v privateWebhooks=%v",
			cfg.SingleOrg, cfg.DemoWorkspace, cfg.AllowPrivateWebhooks)
	}
	if want := int64(256 << 20); cfg.GlobalHotRingBytes != want {
		t.Errorf("GlobalHotRingBytes = %d, want %d", cfg.GlobalHotRingBytes, want)
	}
	if want := int64(64 << 20); cfg.TenantHotRingBytes != want {
		t.Errorf("TenantHotRingBytes = %d, want %d", cfg.TenantHotRingBytes, want)
	}
	if want := int64(10 << 30); cfg.TenantDiskQuotaBytes != want {
		t.Errorf("TenantDiskQuotaBytes = %d, want %d", cfg.TenantDiskQuotaBytes, want)
	}
	if want := 10 * time.Second; cfg.FlushInterval != want {
		t.Errorf("FlushInterval = %v, want %v", cfg.FlushInterval, want)
	}
	if want := int64(32 << 20); cfg.FlushMaxBytes != want {
		t.Errorf("FlushMaxBytes = %d, want %d", cfg.FlushMaxBytes, want)
	}
	if cfg.RuleMaxGroupKeys != 50000 {
		t.Errorf("RuleMaxGroupKeys = %d, want 50000", cfg.RuleMaxGroupKeys)
	}
	if cfg.RetentionLogsDays != 30 {
		t.Errorf("RetentionLogsDays = %d, want 30", cfg.RetentionLogsDays)
	}
	if cfg.RetentionMetricsDays != 90 {
		t.Errorf("RetentionMetricsDays = %d, want 90", cfg.RetentionMetricsDays)
	}
	if cfg.AdminBootstrapToken != "" {
		t.Errorf("AdminBootstrapToken = %q, want empty", cfg.AdminBootstrapToken)
	}
	if len(cfg.AllowedOrigins) != 6 || cfg.AllowedOrigins[0] != "https://app.siembox.com" {
		t.Errorf("AllowedOrigins = %v, want 6 default origins", cfg.AllowedOrigins)
	}
}

func TestLoadYAMLAndEnvAndFlagPrecedence(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "siembox.yaml")
	yamlBody := `
listen_addr: "127.0.0.1:9000"
grpc_addr: "127.0.0.1:14317"
data_dir: "/var/lib/siembox-yaml"
single_org: true
rule_max_group_keys: 25000
retention_logs_days: 14
`
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	envMap := map[string]string{
		"SIEMBOX_CONFIG":                  yamlPath,
		"SIEMBOX_LISTEN_ADDR":             "127.0.0.1:9090",
		"SIEMBOX_DATA_DIR":                "/var/lib/siembox-env",
		"SIEMBOX_DEMO_WORKSPACE":          "true",
		"SIEMBOX_ALLOW_PRIVATE_WEBHOOKS":  "1",
		"SIEMBOX_GLOBAL_HOT_RING_BYTES":   "536870912",
		"SIEMBOX_TENANT_HOT_RING_BYTES":   "134217728",
		"SIEMBOX_TENANT_DISK_QUOTA_BYTES": "21474836480",
		"SIEMBOX_FLUSH_INTERVAL":          "5s",
		"SIEMBOX_FLUSH_MAX_BYTES":         "16777216",
		"SIEMBOX_RETENTION_METRICS_DAYS":  "120",
		"SIEMBOX_ADMIN_BOOTSTRAP_TOKEN":   "sbx_adm_envtoken1234567890",
		"SIEMBOX_ALLOWED_ORIGINS":         "https://custom.example, http://localhost:3000",
	}

	args := []string{
		"--listen-addr=0.0.0.0:8181",
		"--rule-max-group-keys=75000",
		"--admin-bootstrap-token=sbx_adm_flagtoken1234567890",
	}

	cfg, err := config.Load(args, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("Load with overrides failed: %v", err)
	}

	// Flag beats env and YAML.
	if cfg.ListenAddr != "0.0.0.0:8181" {
		t.Errorf("ListenAddr = %q, want 0.0.0.0:8181", cfg.ListenAddr)
	}
	if cfg.RuleMaxGroupKeys != 75000 {
		t.Errorf("RuleMaxGroupKeys = %d, want 75000", cfg.RuleMaxGroupKeys)
	}
	if cfg.AdminBootstrapToken != "sbx_adm_flagtoken1234567890" {
		t.Errorf("AdminBootstrapToken = %q, want flag override", cfg.AdminBootstrapToken)
	}

	// Env beats YAML.
	if cfg.DataDir != "/var/lib/siembox-env" {
		t.Errorf("DataDir = %q, want /var/lib/siembox-env", cfg.DataDir)
	}
	if !cfg.DemoWorkspace {
		t.Errorf("DemoWorkspace = false, want true from env")
	}
	if !cfg.AllowPrivateWebhooks {
		t.Errorf("AllowPrivateWebhooks = false, want true from env")
	}
	if cfg.GlobalHotRingBytes != 536870912 {
		t.Errorf("GlobalHotRingBytes = %d, want 536870912", cfg.GlobalHotRingBytes)
	}
	if cfg.TenantHotRingBytes != 134217728 {
		t.Errorf("TenantHotRingBytes = %d, want 134217728", cfg.TenantHotRingBytes)
	}
	if cfg.TenantDiskQuotaBytes != 21474836480 {
		t.Errorf("TenantDiskQuotaBytes = %d, want 21474836480", cfg.TenantDiskQuotaBytes)
	}
	if cfg.FlushInterval != 5*time.Second {
		t.Errorf("FlushInterval = %v, want 5s", cfg.FlushInterval)
	}
	if cfg.FlushMaxBytes != 16777216 {
		t.Errorf("FlushMaxBytes = %d, want 16777216", cfg.FlushMaxBytes)
	}
	if cfg.RetentionMetricsDays != 120 {
		t.Errorf("RetentionMetricsDays = %d, want 120", cfg.RetentionMetricsDays)
	}
	if len(cfg.AllowedOrigins) != 2 || cfg.AllowedOrigins[0] != "https://custom.example" || cfg.AllowedOrigins[1] != "http://localhost:3000" {
		t.Errorf("AllowedOrigins = %v, want [https://custom.example http://localhost:3000]", cfg.AllowedOrigins)
	}

	// YAML beats defaults when untouched by env/flags.
	if cfg.GRPCAddr != "127.0.0.1:14317" {
		t.Errorf("GRPCAddr = %q, want 127.0.0.1:14317 from yaml", cfg.GRPCAddr)
	}
	if !cfg.SingleOrg {
		t.Errorf("SingleOrg = false, want true from yaml")
	}
	if cfg.RetentionLogsDays != 14 {
		t.Errorf("RetentionLogsDays = %d, want 14 from yaml", cfg.RetentionLogsDays)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "tenant ring larger than global ring",
			args: []string{"--global-hot-ring-bytes=1048576", "--tenant-hot-ring-bytes=2097152"},
		},
		{
			name: "non-positive disk quota",
			args: []string{"--tenant-disk-quota-bytes=0"},
		},
		{
			name: "non-positive rule max group keys",
			args: []string{"--rule-max-group-keys=0"},
		},
		{
			name: "unsupported storage backend",
			args: []string{"--storage-backend=gcs"},
		},
		{
			name: "negative object cache bytes",
			args: []string{"--object-cache-bytes=-1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.Load(tc.args, nil); err == nil {
				t.Fatalf("expected validation error for %v, got nil", tc.args)
			}
		})
	}
}

func TestLoadStorageVaultAndK2Env(t *testing.T) {
	envMap := map[string]string{
		"SIEMBOX_ENCRYPTION_KEY":     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"SIEMBOX_STORAGE_BACKEND":    "R2",
		"SIEMBOX_S3_ENDPOINT":        "https://acct.r2.cloudflarestorage.com",
		"SIEMBOX_S3_REGION":          "auto",
		"SIEMBOX_S3_BUCKET":          "siembox-cold",
		"SIEMBOX_S3_PREFIX":          "prod/v2",
		"SIEMBOX_S3_ACCESS_KEY":      "AKIAEXAMPLE",
		"SIEMBOX_S3_SECRET_KEY":      "secret-key",
		"SIEMBOX_S3_SESSION_TOKEN":   "sts-tok",
		"SIEMBOX_S3_PATH_STYLE":      "true",
		"SIEMBOX_OBJECT_CACHE_BYTES": "268435456",
		"SIEMBOX_K2_STREAM_ID":       "siembox-events",
		"SIEMBOX_K2_ENDPOINT":        "https://k2.example.invalid",
		"SIEMBOX_K2_TOKEN":           "cf-k2-token",
		"SIEMBOX_K2_TENANT_SLUG":     "default",
		"SIEMBOX_K2_SUBSCRIPTION":    "sub-primary",
		"SIEMBOX_K2_START_AT":        "earliest",
		"SIEMBOX_K2_CONSUME_ENABLED": "true",
		"SIEMBOX_K2_PRODUCE_ENABLED": "true",
		"SIEMBOX_K2_MIRROR_SIGNALS":  "logs, signals, stories",
	}

	cfg, err := config.Load(nil, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("Load storage/k2 env failed: %v", err)
	}
	if cfg.StorageBackend != "r2" {
		t.Fatalf("StorageBackend = %q, want r2", cfg.StorageBackend)
	}
	if cfg.S3PathStyle == nil || !*cfg.S3PathStyle {
		t.Fatalf("S3PathStyle = %v, want *true", cfg.S3PathStyle)
	}
	if cfg.ObjectCacheBytes != 268435456 {
		t.Fatalf("ObjectCacheBytes = %d, want 268435456", cfg.ObjectCacheBytes)
	}
	if cfg.S3SessionToken != "sts-tok" || cfg.EncryptionKey != envMap["SIEMBOX_ENCRYPTION_KEY"] {
		t.Fatalf("unexpected S3SessionToken/EncryptionKey")
	}
	if !cfg.K2ConsumeEnabled || !cfg.K2ProduceEnabled || cfg.K2StreamID != "siembox-events" || cfg.K2StartAt != "earliest" {
		t.Fatalf("unexpected K2 config: %+v", cfg)
	}
	if len(cfg.K2MirrorSignals) != 3 || cfg.K2MirrorSignals[0] != "logs" || cfg.K2MirrorSignals[2] != "stories" {
		t.Fatalf("K2MirrorSignals = %v, want [logs signals stories]", cfg.K2MirrorSignals)
	}
}
