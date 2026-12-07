package meta

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phr3nzy/siembox/internal/crypto"
	"github.com/phr3nzy/siembox/internal/model"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a requested control-plane or SIEM record does not exist.
var ErrNotFound = errors.New("meta: record not found")

// ErrLastActiveOwner is returned when an operation would demote, disable, or delete the sole active owner of a tenant.
var ErrLastActiveOwner = errors.New("meta: cannot demote, disable, or delete the last active owner")

// SignalFilter aliases model.SignalFilter for ergonomic callers in either package.
type SignalFilter = model.SignalFilter

// Store manages Siembox control-plane and SIEM state in pure-Go SQLite (WAL mode)
// with a dedicated 1-connection serialized writer pool, a concurrent read-only pool,
// and prepared-statement caching.
type Store struct {
	db             *sql.DB // dedicated serialized writer pool (MaxOpenConns=1, _txlock=immediate)
	readDB         *sql.DB // concurrent read-only pool (mode=ro / query_only=ON)
	readStmts      *stmtCache
	writeStmts     *stmtCache
	cache          *metaReadCache
	vault          atomic.Pointer[crypto.Vault]
	writeMu        sync.Mutex
	storageBytesMu sync.RWMutex
	storageBytes   map[string]int64
	apiKeyEpoch    atomic.Uint64
	sessionEpoch   atomic.Uint64
	baselineEpoch  atomic.Uint64
	writeEpoch     atomic.Uint64
}

// BaselineEpoch returns the monotonic mutation counter for tenant_baselines.
func (s *Store) BaselineEpoch() uint64 {
	if s == nil {
		return 0
	}
	return s.baselineEpoch.Load()
}

// Open opens or initializes the SQLite metadata database at dbPath with WAL,
// foreign keys, busy_timeout, split RO/RW pools, and prepared-statement caches.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("meta: dbPath must not be empty")
	}

	inMemory := dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:")
	if !inMemory && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("meta: mkdir %s: %w", filepath.Dir(dbPath), err)
		}
	}

	dsn := buildWriteDSN(dbPath, inMemory)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("meta: open sqlite: %w", err)
	}

	// Dedicated single writer connection eliminates writer/writer lock contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA cache_size=-32000;",
		"PRAGMA temp_store=MEMORY;",
		"PRAGMA mmap_size=134217728;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("meta: exec %s: %w", p, err)
		}
	}

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	readDB := db
	if !inMemory {
		readDSN := buildReadDSN(dbPath)
		rdb, rErr := sql.Open("sqlite", readDSN)
		if rErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("meta: open sqlite read pool: %w", rErr)
		}
		readConns := min(max(runtime.NumCPU(), 8), 32)
		rdb.SetMaxOpenConns(readConns)
		rdb.SetMaxIdleConns(readConns)
		if err := rdb.Ping(); err != nil {
			_ = rdb.Close()
			// Fallback to non-URI DSN with query_only=ON pragma if dbPath contains special characters.
			rdb, rErr = sql.Open("sqlite", buildFallbackReadDSN(dbPath))
			if rErr != nil {
				_ = db.Close()
				return nil, fmt.Errorf("meta: open sqlite fallback read pool: %w", rErr)
			}
			rdb.SetMaxOpenConns(readConns)
			rdb.SetMaxIdleConns(readConns)
			if err := rdb.Ping(); err != nil {
				_ = rdb.Close()
				_ = db.Close()
				return nil, fmt.Errorf("meta: ping sqlite read pool: %w", err)
			}
		}
		readDB = rdb
	}

	return &Store{
		db:           db,
		readDB:       readDB,
		readStmts:    newStmtCache(readDB),
		writeStmts:   newStmtCache(db),
		cache:        newMetaReadCache(),
		storageBytes: make(map[string]int64),
	}, nil
}

// SetVault configures the AES-256-GCM secret vault used for encrypting sensitive columns at rest.
func (s *Store) SetVault(v *crypto.Vault) {
	if s != nil {
		s.vault.Store(v)
	}
}

// PingContext verifies connectivity to the SQLite metadata write and read pools.
func (s *Store) PingContext(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("meta: store not initialized")
	}
	if err := s.db.PingContext(ctx); err != nil {
		return err
	}
	if s.readDB != nil && s.readDB != s.db {
		if err := s.readDB.PingContext(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Vault returns the configured secret vault, or nil if encryption at rest is not wired.
func (s *Store) Vault() *crypto.Vault {
	if s == nil {
		return nil
	}
	return s.vault.Load()
}

func (s *Store) encryptField(plain string) (string, error) {
	if plain == "" || crypto.IsEncrypted(plain) {
		return plain, nil
	}
	v := s.Vault()
	if v == nil {
		return plain, nil
	}
	return v.Encrypt(plain)
}

func (s *Store) decryptField(raw string) (string, error) {
	if raw == "" || !crypto.IsEncrypted(raw) {
		return raw, nil
	}
	v := s.Vault()
	if v == nil {
		return "", errors.New("meta: encrypted field requires initialized crypto vault")
	}
	return v.Decrypt(raw)
}

// APIKeyEpoch returns a monotonic counter incremented whenever an API key or owner-bootstrap state changes.
func (s *Store) APIKeyEpoch() uint64 {
	if s == nil {
		return 0
	}
	return s.apiKeyEpoch.Load()
}

// BumpAPIKeyEpoch increments the API key cache invalidation epoch.
func (s *Store) BumpAPIKeyEpoch() {
	if s != nil {
		s.apiKeyEpoch.Add(1)
	}
}

// SessionEpoch returns a monotonic counter incremented whenever sessions or user auth state changes.
func (s *Store) SessionEpoch() uint64 {
	if s == nil {
		return 0
	}
	return s.sessionEpoch.Load()
}

// BumpSessionEpoch increments the session cache invalidation epoch.
func (s *Store) BumpSessionEpoch() {
	if s != nil {
		s.sessionEpoch.Add(1)
	}
}

// WriteEpoch returns a monotonic counter incremented on every SQLite write commit.
func (s *Store) WriteEpoch() uint64 {
	if s == nil {
		return 0
	}
	return s.writeEpoch.Load()
}

// Close closes prepared statements and both SQLite connection pools.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.readStmts.closeAll()
	s.writeStmts.closeAll()
	var err error
	if s.readDB != nil && s.readDB != s.db {
		err = s.readDB.Close()
	}
	if wErr := s.db.Close(); wErr != nil && err == nil {
		err = wErr
	}
	return err
}

func buildWriteDSN(dbPath string, inMemory bool) string {
	params := "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=cache_size(-32000)&_pragma=temp_store(MEMORY)&_pragma=mmap_size(134217728)"
	if !inMemory {
		params = "_txlock=immediate&" + params
	}
	if strings.Contains(dbPath, "?") {
		return dbPath + "&" + params
	}
	return dbPath + "?" + params
}

func buildReadDSN(dbPath string) string {
	const params = "mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(5000)&_pragma=cache_size(-32000)&_pragma=temp_store(MEMORY)&_pragma=mmap_size(134217728)"
	uri := dbPath
	if !strings.HasPrefix(uri, "file:") {
		uri = "file:" + filepath.ToSlash(uri)
	}
	if strings.Contains(uri, "?") {
		return uri + "&" + params
	}
	return uri + "?" + params
}

func buildFallbackReadDSN(dbPath string) string {
	const params = "_pragma=query_only(ON)&_pragma=busy_timeout(5000)&_pragma=cache_size(-32000)&_pragma=temp_store(MEMORY)&_pragma=mmap_size(134217728)"
	if strings.Contains(dbPath, "?") {
		return dbPath + "&" + params
	}
	return dbPath + "?" + params
}

func migrate(db *sql.DB) error {
	const schema = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	name       TEXT PRIMARY KEY,
	applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
	id          TEXT PRIMARY KEY,
	slug        TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL,
	quota_bytes INTEGER NOT NULL,
	is_demo     INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
	id            TEXT PRIMARY KEY,
	tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	email         TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	role          TEXT NOT NULL,
	created_at    INTEGER NOT NULL,
	disabled_at   INTEGER NOT NULL DEFAULT 0,
	last_login_at INTEGER NOT NULL DEFAULT 0,
	UNIQUE(tenant_id, email)
);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users(tenant_id, email);

CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant ON sessions(tenant_id);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user ON sessions(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
	id           TEXT PRIMARY KEY,
	tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	prefix       TEXT NOT NULL,
	key_hash     TEXT NOT NULL,
	scope        TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	revoked_at   INTEGER NOT NULL DEFAULT 0,
	last_used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(prefix);
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);

CREATE TABLE IF NOT EXISTS segments (
	id         TEXT PRIMARY KEY,
	tenant_id  TEXT NOT NULL,
	signal     TEXT NOT NULL,
	level      INTEGER NOT NULL,
	min_ts     INTEGER NOT NULL,
	max_ts     INTEGER NOT NULL,
	min_seq    INTEGER NOT NULL,
	max_seq    INTEGER NOT NULL,
	row_count  INTEGER NOT NULL,
	size_bytes INTEGER NOT NULL,
	raw_bytes  INTEGER NOT NULL DEFAULT 0,
	object_key TEXT NOT NULL,
	index_key  TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_segments_lookup ON segments(tenant_id, signal, max_ts, min_ts);

CREATE TABLE IF NOT EXISTS rules (
	id         TEXT NOT NULL,
	tenant_id  TEXT NOT NULL,
	name       TEXT NOT NULL,
	yaml_body  TEXT NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS signals (
	id                 TEXT NOT NULL,
	tenant_id          TEXT NOT NULL,
	timestamp          INTEGER NOT NULL,
	rule_id            TEXT NOT NULL,
	rule_title         TEXT NOT NULL,
	severity           TEXT NOT NULL,
	dedup_key          TEXT NOT NULL,
	status             TEXT NOT NULL,
	mitre_tactics      TEXT NOT NULL DEFAULT '[]',
	mitre_techniques   TEXT NOT NULL DEFAULT '[]',
	entity_type        TEXT NOT NULL DEFAULT '',
	entity_id          TEXT NOT NULL DEFAULT '',
	summary            TEXT NOT NULL DEFAULT '',
	matched_log_seqs   TEXT NOT NULL DEFAULT '[]',
	matched_trace_ids  TEXT NOT NULL DEFAULT '[]',
	attrs              TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_signals_tenant_ts ON signals(tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_signals_dedup ON signals(tenant_id, dedup_key, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_signals_tenant_status ON signals(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_signals_tenant_rule ON signals(tenant_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_signals_tenant_entity ON signals(tenant_id, entity_id);

CREATE TABLE IF NOT EXISTS cases (
	id          TEXT NOT NULL,
	tenant_id   TEXT NOT NULL,
	title       TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	severity    TEXT NOT NULL,
	status      TEXT NOT NULL,
	assignee    TEXT NOT NULL DEFAULT '',
	signal_ids  TEXT NOT NULL DEFAULT '[]',
	log_seqs    TEXT NOT NULL DEFAULT '[]',
	trace_ids   TEXT NOT NULL DEFAULT '[]',
	ioc_tags    TEXT NOT NULL DEFAULT '[]',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_cases_tenant_updated ON cases(tenant_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS case_comments (
	id         TEXT PRIMARY KEY,
	case_id    TEXT NOT NULL,
	tenant_id  TEXT NOT NULL,
	author     TEXT NOT NULL,
	body       TEXT NOT NULL,
	kind       TEXT NOT NULL DEFAULT 'comment',
	created_at INTEGER NOT NULL,
	FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_case_comments_lookup ON case_comments(tenant_id, case_id, created_at ASC);

CREATE TABLE IF NOT EXISTS entity_risk (
	tenant_id    TEXT NOT NULL,
	entity_type  TEXT NOT NULL,
	entity_id    TEXT NOT NULL,
	score        REAL NOT NULL,
	signal_count INTEGER NOT NULL,
	last_seen_ts INTEGER NOT NULL,
	recent_rules TEXT NOT NULL DEFAULT '[]',
	updated_at   INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, entity_type, entity_id)
);
CREATE INDEX IF NOT EXISTS idx_entity_risk_score ON entity_risk(tenant_id, score DESC);

CREATE TABLE IF NOT EXISTS rule_checkpoints (
	tenant_id  TEXT NOT NULL,
	rule_id    TEXT NOT NULL,
	state_json BLOB NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, rule_id)
);

CREATE TABLE IF NOT EXISTS scan_runs (
	id                TEXT NOT NULL,
	tenant_id         TEXT NOT NULL,
	timestamp         INTEGER NOT NULL,
	scanner           TEXT NOT NULL,
	format            TEXT NOT NULL,
	repo              TEXT NOT NULL DEFAULT '',
	branch            TEXT NOT NULL DEFAULT '',
	commit_sha        TEXT NOT NULL DEFAULT '',
	pipeline_id       TEXT NOT NULL DEFAULT '',
	service           TEXT NOT NULL DEFAULT '',
	environment       TEXT NOT NULL DEFAULT '',
	target            TEXT NOT NULL DEFAULT '',
	image_digest      TEXT NOT NULL DEFAULT '',
	total_findings    INTEGER NOT NULL DEFAULT 0,
	new_findings      INTEGER NOT NULL DEFAULT 0,
	resolved_findings INTEGER NOT NULL DEFAULT 0,
	critical_count    INTEGER NOT NULL DEFAULT 0,
	high_count        INTEGER NOT NULL DEFAULT 0,
	medium_count      INTEGER NOT NULL DEFAULT 0,
	low_count         INTEGER NOT NULL DEFAULT 0,
	secret_count      INTEGER NOT NULL DEFAULT 0,
	gate_failed       INTEGER NOT NULL DEFAULT 0,
	attrs             TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_scan_runs_tenant_ts ON scan_runs(tenant_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS scan_findings (
	id                TEXT NOT NULL,
	tenant_id         TEXT NOT NULL,
	fingerprint       TEXT NOT NULL,
	last_scan_id      TEXT NOT NULL DEFAULT '',
	scanner           TEXT NOT NULL,
	category          TEXT NOT NULL,
	rule_id           TEXT NOT NULL,
	title             TEXT NOT NULL,
	description       TEXT NOT NULL DEFAULT '',
	severity          TEXT NOT NULL,
	status            TEXT NOT NULL,
	cve               TEXT NOT NULL DEFAULT '',
	cwe               TEXT NOT NULL DEFAULT '',
	owasp             TEXT NOT NULL DEFAULT '',
	cvss_score        REAL NOT NULL DEFAULT 0,
	package           TEXT NOT NULL DEFAULT '',
	installed_version TEXT NOT NULL DEFAULT '',
	fixed_version     TEXT NOT NULL DEFAULT '',
	purl              TEXT NOT NULL DEFAULT '',
	file_path         TEXT NOT NULL DEFAULT '',
	start_line        INTEGER NOT NULL DEFAULT 0,
	end_line          INTEGER NOT NULL DEFAULT 0,
	repo              TEXT NOT NULL DEFAULT '',
	branch            TEXT NOT NULL DEFAULT '',
	commit_sha        TEXT NOT NULL DEFAULT '',
	service           TEXT NOT NULL DEFAULT '',
	environment       TEXT NOT NULL DEFAULT '',
	target            TEXT NOT NULL DEFAULT '',
	image_digest      TEXT NOT NULL DEFAULT '',
	occurrences       INTEGER NOT NULL DEFAULT 1,
	first_seen_ts     INTEGER NOT NULL,
	last_seen_ts      INTEGER NOT NULL,
	resolved_at       INTEGER NOT NULL DEFAULT 0,
	attrs             TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY (tenant_id, id),
	UNIQUE (tenant_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_posture ON scan_findings(tenant_id, status, severity, last_seen_ts DESC);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scope ON scan_findings(tenant_id, repo, branch, scanner, target);

CREATE TABLE IF NOT EXISTS runtime_assets (
	tenant_id                 TEXT NOT NULL,
	asset_type                TEXT NOT NULL,
	asset_id                  TEXT NOT NULL,
	service                   TEXT NOT NULL DEFAULT '',
	environment               TEXT NOT NULL DEFAULT '',
	host                      TEXT NOT NULL DEFAULT '',
	region                    TEXT NOT NULL DEFAULT '',
	cloud_account             TEXT NOT NULL DEFAULT '',
	container_id              TEXT NOT NULL DEFAULT '',
	ecs_task_arn              TEXT NOT NULL DEFAULT '',
	image_name                TEXT NOT NULL DEFAULT '',
	image_digest              TEXT NOT NULL DEFAULT '',
	commit_sha                TEXT NOT NULL DEFAULT '',
	version                   TEXT NOT NULL DEFAULT '',
	internet_facing           INTEGER NOT NULL DEFAULT 0,
	observed_hosts_json       TEXT NOT NULL DEFAULT '[]',
	observed_egress_json      TEXT NOT NULL DEFAULT '[]',
	observed_tls_issuers_json TEXT NOT NULL DEFAULT '[]',
	first_seen_ts             INTEGER NOT NULL,
	last_seen_ts              INTEGER NOT NULL,
	attrs                     TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY (tenant_id, asset_type, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_runtime_assets_tenant_seen ON runtime_assets(tenant_id, asset_type, last_seen_ts DESC);
CREATE INDEX IF NOT EXISTS idx_runtime_assets_service ON runtime_assets(tenant_id, service, asset_type);

CREATE TABLE IF NOT EXISTS waf_hourly_stats (
	tenant_id     TEXT NOT NULL,
	hour_ts       INTEGER NOT NULL,
	waf_id        TEXT NOT NULL,
	service       TEXT NOT NULL,
	blocked_count INTEGER NOT NULL DEFAULT 0,
	allowed_count INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (tenant_id, hour_ts, waf_id, service)
);
CREATE INDEX IF NOT EXISTS idx_waf_hourly_window ON waf_hourly_stats(tenant_id, hour_ts DESC);

CREATE TABLE IF NOT EXISTS asset_mappings (
	id                TEXT NOT NULL,
	tenant_id         TEXT NOT NULL,
	match_kind        TEXT NOT NULL,
	pattern           TEXT NOT NULL,
	target_asset_type TEXT NOT NULL,
	target_asset_id   TEXT NOT NULL,
	created_at        INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, id),
	UNIQUE (tenant_id, match_kind, pattern)
);
CREATE INDEX IF NOT EXISTS idx_asset_mappings_tenant_kind ON asset_mappings(tenant_id, match_kind);

CREATE TABLE IF NOT EXISTS tenant_baselines (
	tenant_id     TEXT NOT NULL,
	scope_key     TEXT NOT NULL,
	kind          TEXT NOT NULL,
	value         TEXT NOT NULL,
	state         TEXT NOT NULL DEFAULT 'baseline',
	first_seen_ts INTEGER NOT NULL,
	last_seen_ts  INTEGER NOT NULL,
	last_alert_ts INTEGER NOT NULL DEFAULT 0,
	hit_count     INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY (tenant_id, scope_key, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_tenant_baselines_scope ON tenant_baselines(tenant_id, scope_key, kind);

CREATE TABLE IF NOT EXISTS attack_stories (
	id                TEXT NOT NULL,
	tenant_id         TEXT NOT NULL,
	cluster_key       TEXT NOT NULL,
	title             TEXT NOT NULL,
	severity          TEXT NOT NULL,
	status            TEXT NOT NULL DEFAULT 'open',
	suppressed_until  INTEGER NOT NULL DEFAULT 0,
	primary_actor     TEXT NOT NULL DEFAULT '',
	affected_services TEXT NOT NULL DEFAULT '[]',
	affected_assets   TEXT NOT NULL DEFAULT '[]',
	mitre_tactics     TEXT NOT NULL DEFAULT '[]',
	mitre_techniques  TEXT NOT NULL DEFAULT '[]',
	signal_ids        TEXT NOT NULL DEFAULT '[]',
	trace_ids         TEXT NOT NULL DEFAULT '[]',
	finding_ids       TEXT NOT NULL DEFAULT '[]',
	timeline_json     TEXT NOT NULL DEFAULT '[]',
	signal_count      INTEGER NOT NULL DEFAULT 0,
	first_seen_ts     INTEGER NOT NULL,
	last_seen_ts      INTEGER NOT NULL,
	case_id           TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_attack_stories_active ON attack_stories(tenant_id, status, last_seen_ts DESC);
CREATE INDEX IF NOT EXISTS idx_attack_stories_cluster ON attack_stories(tenant_id, cluster_key);

CREATE TABLE IF NOT EXISTS alert_webhooks (
	id               TEXT NOT NULL,
	tenant_id        TEXT NOT NULL,
	name             TEXT NOT NULL,
	provider         TEXT NOT NULL,
	url              TEXT NOT NULL,
	secret_enc       TEXT NOT NULL DEFAULT '',
	min_severity     TEXT NOT NULL DEFAULT 'high',
	events           TEXT NOT NULL DEFAULT '[]',
	enabled          INTEGER NOT NULL DEFAULT 1,
	last_status_code INTEGER NOT NULL DEFAULT 0,
	last_error       TEXT NOT NULL DEFAULT '',
	last_sent_ts     INTEGER NOT NULL DEFAULT 0,
	created_at       INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_alert_webhooks_tenant ON alert_webhooks(tenant_id, enabled);

CREATE TABLE IF NOT EXISTS audit_logs (
	id            TEXT PRIMARY KEY,
	tenant_id     TEXT NOT NULL,
	seq           INTEGER NOT NULL,
	timestamp     INTEGER NOT NULL,
	actor_type    TEXT NOT NULL,
	actor_id      TEXT NOT NULL DEFAULT '',
	actor_name    TEXT NOT NULL DEFAULT '',
	role          TEXT NOT NULL DEFAULT '',
	action        TEXT NOT NULL,
	resource_type TEXT NOT NULL DEFAULT '',
	resource_id   TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL DEFAULT 'ok',
	ip            TEXT NOT NULL DEFAULT '',
	before_json   TEXT NOT NULL DEFAULT '',
	after_json    TEXT NOT NULL DEFAULT '',
	prev_hash     TEXT NOT NULL,
	entry_hash    TEXT NOT NULL,
	UNIQUE(tenant_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_ts ON audit_logs(tenant_id, timestamp DESC, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_actor ON audit_logs(tenant_id, actor_type, actor_id, seq DESC);

CREATE TABLE IF NOT EXISTS integrations (
	id              TEXT NOT NULL,
	tenant_id       TEXT NOT NULL,
	provider        TEXT NOT NULL,
	name            TEXT NOT NULL,
	config_json     TEXT NOT NULL DEFAULT '{}',
	secret_enc      TEXT NOT NULL DEFAULT '',
	status          TEXT NOT NULL DEFAULT 'pending',
	last_sync_ts    INTEGER NOT NULL DEFAULT 0,
	last_error      TEXT NOT NULL DEFAULT '',
	discovered_json TEXT NOT NULL DEFAULT '[]',
	selected_json   TEXT NOT NULL DEFAULT '[]',
	created_at      INTEGER NOT NULL,
	updated_at      INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_integrations_tenant_provider ON integrations(tenant_id, provider);

CREATE TABLE IF NOT EXISTS tenant_settings (
	tenant_id              TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
	retention_logs_days    INTEGER NOT NULL DEFAULT 30,
	retention_spans_days   INTEGER NOT NULL DEFAULT 30,
	retention_metrics_days INTEGER NOT NULL DEFAULT 90,
	onboarding_completed   INTEGER NOT NULL DEFAULT 0,
	updated_at             INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS instance_settings (
	id                  INTEGER PRIMARY KEY CHECK (id = 1),
	storage_backend     TEXT NOT NULL DEFAULT 'local',
	s3_endpoint         TEXT NOT NULL DEFAULT '',
	s3_region           TEXT NOT NULL DEFAULT 'auto',
	s3_bucket           TEXT NOT NULL DEFAULT '',
	s3_prefix           TEXT NOT NULL DEFAULT '',
	s3_access_key_enc   TEXT NOT NULL DEFAULT '',
	s3_secret_key_enc   TEXT NOT NULL DEFAULT '',
	s3_session_tok_enc  TEXT NOT NULL DEFAULT '',
	s3_path_style       INTEGER,
	object_cache_bytes  INTEGER NOT NULL DEFAULT 1073741824,
	updated_at          INTEGER NOT NULL DEFAULT 0
);
`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("meta: migrate schema: %w", err)
	}
	if err := migrateUsersTableV2(db); err != nil {
		return err
	}
	if err := ensureColumnExists(db, "segments", "raw_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := ensureColumnExists(db, "segments", "storage_backend", "TEXT NOT NULL DEFAULT 'local'"); err != nil {
		return err
	}
	for _, col := range []struct {
		table string
		name  string
		def   string
	}{
		{"scan_runs", "artifact_type", "TEXT NOT NULL DEFAULT ''"},
		{"scan_findings", "code_snippet", "TEXT NOT NULL DEFAULT ''"},
		{"scan_findings", "snippet_start_line", "INTEGER NOT NULL DEFAULT 0"},
		{"scan_findings", "endpoint_url", "TEXT NOT NULL DEFAULT ''"},
		{"scan_findings", "resource_id", "TEXT NOT NULL DEFAULT ''"},
		{"scan_findings", "remediation", "TEXT NOT NULL DEFAULT ''"},
		{"api_keys", "agent_name", "TEXT NOT NULL DEFAULT ''"},
		{"api_keys", "agent_permissions", "TEXT NOT NULL DEFAULT 'read'"},
		{"api_keys", "expires_at", "INTEGER NOT NULL DEFAULT 0"},
		{"api_keys", "rate_limit_rpm", "INTEGER NOT NULL DEFAULT 120"},
		{"api_keys", "created_by_user_id", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumnExists(db, col.table, col.name, col.def); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_runs_container_lookup ON scan_runs(tenant_id, service, environment, artifact_type, timestamp DESC);`); err != nil {
		return fmt.Errorf("meta: create idx_scan_runs_container_lookup: %w", err)
	}
	// Sargable COLLATE NOCASE & covering indexes for high-concurrency posture & drift reads.
	for _, idxSQL := range []string{
		`CREATE INDEX IF NOT EXISTS idx_runtime_assets_tenant_type_svc_nc ON runtime_assets(tenant_id, asset_type, service COLLATE NOCASE, last_seen_ts DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_scan_runs_container_nc ON scan_runs(tenant_id, service COLLATE NOCASE, environment COLLATE NOCASE, timestamp DESC) WHERE image_digest != '' OR artifact_type = 'container';`,
		`CREATE INDEX IF NOT EXISTS idx_scan_runs_digest_nc ON scan_runs(tenant_id, service COLLATE NOCASE, image_digest COLLATE NOCASE, timestamp DESC) WHERE image_digest != '' OR artifact_type = 'container';`,
		`CREATE INDEX IF NOT EXISTS idx_scan_findings_summary ON scan_findings(tenant_id, status, severity, category, scanner, service);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user ON sessions(tenant_id, user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);`,
		`CREATE INDEX IF NOT EXISTS idx_signals_tenant_status ON signals(tenant_id, status);`,
		`CREATE INDEX IF NOT EXISTS idx_signals_tenant_rule ON signals(tenant_id, rule_id);`,
		`CREATE INDEX IF NOT EXISTS idx_signals_tenant_entity ON signals(tenant_id, entity_id);`,
	} {
		if _, err := db.Exec(idxSQL); err != nil {
			return fmt.Errorf("meta: create index: %w", err)
		}
	}
	if err := migrateScanFindingsDedup(db); err != nil {
		return err
	}
	return nil
}

func migrateScanFindingsDedup(db *sql.DB) error {
	const migrationName = "v3_1_scan_findings_cross_target_dedup"
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, migrationName).Scan(&applied); err != nil {
		return fmt.Errorf("meta: check migration %s: %w", migrationName, err)
	}
	if applied > 0 {
		return nil
	}
	if _, err := dedupeRepoFindingsSQL(context.Background(), db); err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)`, migrationName, time.Now().UTC().UnixNano()); err != nil {
		return fmt.Errorf("meta: record migration %s: %w", migrationName, err)
	}
	return nil
}

// DeduplicateRepoFindings merges duplicate open/triaging findings sharing the same
// (tenant_id, repo, branch, scanner, category, rule_id, file_path, package, cve, start_line).
func (s *Store) DeduplicateRepoFindings(ctx context.Context) (int, error) {
	var merged int
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		merged, txErr = dedupeRepoFindingsExec(ctx, tx)
		return txErr
	})
	if err == nil && merged > 0 {
		s.cache.invalidateScans("")
	}
	return merged, err
}

func dedupeRepoFindingsSQL(ctx context.Context, db *sql.DB) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("meta: begin scan dedup tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	merged, err := dedupeRepoFindingsExec(ctx, tx)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("meta: commit scan dedup tx: %w", err)
	}
	return merged, nil
}

func dedupeRepoFindingsExec(ctx context.Context, tx *sql.Tx) (int, error) {
	type dupKey struct {
		tenantID, repo, branch, scanner, cat, ruleID, filePath, pkg, cve string
		startLine                                                        int
	}
	grpRows, err := tx.QueryContext(ctx, `
		SELECT tenant_id, repo, branch, scanner, category, rule_id, file_path, package, cve, start_line
		FROM scan_findings
		WHERE repo != '' AND file_path != '' AND status IN ('open', 'triaging')
		GROUP BY tenant_id, repo, branch, scanner, category, rule_id, file_path, package, cve, start_line
		HAVING COUNT(*) > 1
	`)
	if err != nil {
		return 0, fmt.Errorf("meta: find duplicate scan findings: %w", err)
	}
	var groups []dupKey
	for grpRows.Next() {
		var g dupKey
		if sErr := grpRows.Scan(&g.tenantID, &g.repo, &g.branch, &g.scanner, &g.cat, &g.ruleID, &g.filePath, &g.pkg, &g.cve, &g.startLine); sErr != nil {
			_ = grpRows.Close()
			return 0, sErr
		}
		groups = append(groups, g)
	}
	_ = grpRows.Close()
	if err := grpRows.Err(); err != nil {
		return 0, err
	}
	if len(groups) == 0 {
		return 0, nil
	}

	deletedTotal := 0
	for _, g := range groups {
		rows, qErr := tx.QueryContext(ctx, `
			SELECT id, occurrences, first_seen_ts, last_seen_ts
			FROM scan_findings
			WHERE tenant_id = ? AND repo = ? AND branch = ? AND scanner = ? AND category = ?
			  AND rule_id = ? AND file_path = ? AND package = ? AND cve = ? AND start_line = ?
			  AND status IN ('open', 'triaging')
			ORDER BY
				CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
				last_seen_ts DESC,
				id ASC
		`, g.tenantID, g.repo, g.branch, g.scanner, g.cat, g.ruleID, g.filePath, g.pkg, g.cve, g.startLine)
		if qErr != nil {
			return 0, qErr
		}
		var (
			keepID   string
			sumOcc   int64
			minFirst int64
			maxLast  int64
			delIDs   []string
		)
		for rows.Next() {
			var (
				id              string
				occ, first, lst int64
			)
			if sErr := rows.Scan(&id, &occ, &first, &lst); sErr != nil {
				_ = rows.Close()
				return 0, sErr
			}
			if keepID == "" {
				keepID = id
				minFirst = first
				maxLast = lst
			} else {
				delIDs = append(delIDs, id)
				if first > 0 && (minFirst == 0 || first < minFirst) {
					minFirst = first
				}
				if lst > maxLast {
					maxLast = lst
				}
			}
			sumOcc += occ
		}
		_ = rows.Close()
		if rErr := rows.Err(); rErr != nil {
			return 0, rErr
		}
		if keepID == "" || len(delIDs) == 0 {
			continue
		}
		for _, did := range delIDs {
			if _, dErr := tx.ExecContext(ctx, `DELETE FROM scan_findings WHERE id = ?`, did); dErr != nil {
				return 0, dErr
			}
			deletedTotal++
		}
		if _, uErr := tx.ExecContext(ctx, `
			UPDATE scan_findings SET occurrences = ?, first_seen_ts = ?, last_seen_ts = ?
			WHERE id = ?
		`, sumOcc, minFirst, maxLast, keepID); uErr != nil {
			return 0, uErr
		}
	}
	return deletedTotal, nil
}

func ensureColumnExists(db *sql.DB, table, column, colDef string) error {
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil {
		return fmt.Errorf("meta: pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid     int
			name    string
			colType string
			notNull int
			dfltVal sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltVal, &pk); err != nil {
			return fmt.Errorf("meta: scan table_info(%s): %w", table, err)
		}
		if strings.EqualFold(name, column) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s;", table, column, colDef)); err != nil {
		return fmt.Errorf("meta: alter table %s add column %s: %w", table, column, err)
	}
	return nil
}

func migrateUsersTableV2(db *sql.DB) error {
	const migrationName = "v2_users_rbac_migrated"

	if err := ensureColumnExists(db, "users", "disabled_at", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := ensureColumnExists(db, "users", "last_login_at", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	var alreadyApplied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, migrationName).Scan(&alreadyApplied); err != nil {
		return fmt.Errorf("meta: check migration %s: %w", migrationName, err)
	}
	if alreadyApplied > 0 {
		return nil
	}

	var tableSQL string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'`).Scan(&tableSQL); err != nil {
		return fmt.Errorf("meta: inspect users schema: %w", err)
	}
	compact := strings.ToLower(strings.Join(strings.Fields(tableSQL), " "))
	hasCompositeUnique := strings.Contains(compact, "unique(tenant_id, email)") || strings.Contains(compact, "unique (tenant_id, email)")

	nowNS := time.Now().UTC().UnixNano()
	if hasCompositeUnique {
		if _, err := db.Exec(`INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)`, migrationName, nowNS); err != nil {
			return fmt.Errorf("meta: record migration %s: %w", migrationName, err)
		}
		return nil
	}

	// Legacy pre-v2.0.0 schema: rebuild users with UNIQUE(tenant_id, email) while preserving sessions
	// and upgrading legacy role='admin' operators to role='owner'.
	if _, err := db.Exec(`PRAGMA foreign_keys=OFF;`); err != nil {
		return fmt.Errorf("meta: disable foreign_keys for users v2 migration: %w", err)
	}
	defer func() {
		_, _ = db.Exec(`PRAGMA foreign_keys=ON;`)
	}()

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("meta: begin users v2 migration: %w", err)
	}
	defer tx.Rollback()

	stmts := []string{
		`CREATE TABLE users_v2 (
			id            TEXT PRIMARY KEY,
			tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
			email         TEXT NOT NULL,
			password_hash TEXT NOT NULL,
			role          TEXT NOT NULL,
			created_at    INTEGER NOT NULL,
			disabled_at   INTEGER NOT NULL DEFAULT 0,
			last_login_at INTEGER NOT NULL DEFAULT 0,
			UNIQUE(tenant_id, email)
		);`,
		`INSERT INTO users_v2 (id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at)
		 SELECT id, tenant_id, LOWER(TRIM(email)), password_hash,
		        CASE WHEN LOWER(TRIM(role)) = 'admin' THEN 'owner' ELSE LOWER(TRIM(role)) END,
		        created_at, COALESCE(disabled_at, 0), COALESCE(last_login_at, 0)
		 FROM users;`,
		`DROP TABLE users;`,
		`ALTER TABLE users_v2 RENAME TO users;`,
		`CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);`,
		`CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users(tenant_id, email);`,
	}
	for _, st := range stmts {
		if _, err := tx.Exec(st); err != nil {
			return fmt.Errorf("meta: users v2 migration step: %w", err)
		}
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)`, migrationName, nowNS); err != nil {
		return fmt.Errorf("meta: record migration %s: %w", migrationName, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("meta: commit users v2 migration: %w", err)
	}
	return nil
}

func (s *Store) withWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return s.withWriteTxPost(ctx, fn, nil)
}

func (s *Store) withWriteTxPost(ctx context.Context, fn func(tx *sql.Tx) error, onCommit func()) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.writeEpoch.Add(1)
	if onCommit != nil {
		onCommit()
	}
	return nil
}

func (s *Store) execWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	res, err := s.db.ExecContext(ctx, query, args...)
	if err == nil {
		s.writeEpoch.Add(1)
	}
	return res, err
}

// --- Tenants ---

func (s *Store) CreateTenant(ctx context.Context, t model.Tenant) error {
	if t.ID == "" || t.Slug == "" {
		return errors.New("meta: tenant id and slug are required")
	}
	if t.CreatedAt == 0 {
		t.CreatedAt = time.Now().UnixNano()
	}
	_, err := s.execWrite(ctx,
		`INSERT INTO tenants (id, slug, name, quota_bytes, is_demo, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, t.Slug, t.Name, t.QuotaBytes, boolToInt(t.IsDemo), t.CreatedAt,
	)
	return err
}

func (s *Store) GetTenant(ctx context.Context, id string) (*model.Tenant, error) {
	row := s.queryRowRead(ctx,
		`SELECT id, slug, name, quota_bytes, is_demo, created_at FROM tenants WHERE id = ?`, id,
	)
	return scanTenant(row)
}

func (s *Store) GetTenantBySlug(ctx context.Context, slug string) (*model.Tenant, error) {
	row := s.queryRowRead(ctx,
		`SELECT id, slug, name, quota_bytes, is_demo, created_at FROM tenants WHERE slug = ?`, slug,
	)
	return scanTenant(row)
}

func (s *Store) ListTenants(ctx context.Context) ([]model.Tenant, error) {
	rows, err := s.queryRead(ctx,
		`SELECT id, slug, name, quota_bytes, is_demo, created_at FROM tenants ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Tenant
	for rows.Next() {
		var t model.Tenant
		var isDemo int
		if err := rows.Scan(&t.ID, &t.Slug, &t.Name, &t.QuotaBytes, &isDemo, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.IsDemo = isDemo != 0
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateTenantQuota updates the persisted byte quota guardrail for tenantID.
func (s *Store) UpdateTenantQuota(ctx context.Context, tenantID string, quotaBytes int64) error {
	if strings.TrimSpace(tenantID) == "" || quotaBytes <= 0 {
		return errors.New("meta: tenant_id and positive quota_bytes are required")
	}
	res, err := s.execWrite(ctx, `UPDATE tenants SET quota_bytes = ? WHERE id = ?`, quotaBytes, tenantID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateTenantName updates the display name for tenantID.
func (s *Store) UpdateTenantName(ctx context.Context, tenantID, name string) error {
	tenantID = strings.TrimSpace(tenantID)
	name = strings.TrimSpace(name)
	if tenantID == "" || name == "" {
		return errors.New("meta: tenant_id and name are required")
	}
	res, err := s.execWrite(ctx, `UPDATE tenants SET name = ? WHERE id = ?`, name, tenantID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanTenant(row *sql.Row) (*model.Tenant, error) {
	var t model.Tenant
	var isDemo int
	if err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.QuotaBytes, &isDemo, &t.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.IsDemo = isDemo != 0
	return &t, nil
}

// --- Users & Sessions ---

func (s *Store) CreateUser(ctx context.Context, u model.User) error {
	if u.ID == "" || u.TenantID == "" || u.Email == "" {
		return errors.New("meta: user id, tenant_id, and email are required")
	}
	if u.CreatedAt == 0 {
		u.CreatedAt = time.Now().UnixNano()
	}
	email := strings.ToLower(strings.TrimSpace(u.Email))
	role := model.NormalizeRole(u.Role)
	if role == "" {
		role = model.RoleViewer
	}
	_, err := s.execWrite(ctx,
		`INSERT INTO users (id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.TenantID, email, u.PasswordHash, role, u.CreatedAt, u.DisabledAt, u.LastLoginAt,
	)
	if err == nil {
		s.sessionEpoch.Add(1)
		s.apiKeyEpoch.Add(1)
	}
	return err
}

func (s *Store) GetUser(ctx context.Context, id string) (*model.User, error) {
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at FROM users WHERE id = ?`, id,
	)
	return scanUser(row)
}

func (s *Store) GetUserByTenant(ctx context.Context, tenantID, userID string) (*model.User, error) {
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at FROM users WHERE tenant_id = ? AND id = ?`,
		tenantID, userID,
	)
	return scanUser(row)
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*model.User, error) {
	norm := strings.ToLower(strings.TrimSpace(email))
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at FROM users WHERE email = ? ORDER BY created_at ASC LIMIT 1`, norm,
	)
	return scanUser(row)
}

func (s *Store) GetUserByTenantAndEmail(ctx context.Context, tenantID, email string) (*model.User, error) {
	norm := strings.ToLower(strings.TrimSpace(email))
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at FROM users WHERE tenant_id = ? AND email = ?`,
		tenantID, norm,
	)
	return scanUser(row)
}

func (s *Store) ListUsers(ctx context.Context, tenantID string) ([]model.User, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx,
		`SELECT id, tenant_id, email, password_hash, role, created_at, disabled_at, last_login_at
		 FROM users WHERE tenant_id = ? ORDER BY created_at ASC, email ASC`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.User
	for rows.Next() {
		var u model.User
		if err := rows.Scan(&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.DisabledAt, &u.LastLoginAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, tenantID, userID, role string, disabledAt int64) error {
	role = model.NormalizeRole(role)
	if !model.ValidRole(role) {
		return fmt.Errorf("meta: invalid role %q", role)
	}
	err := s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		var curRole string
		var curDisabled int64
		if err := tx.QueryRowContext(ctx,
			`SELECT role, disabled_at FROM users WHERE tenant_id = ? AND id = ?`,
			tenantID, userID,
		).Scan(&curRole, &curDisabled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if model.NormalizeRole(curRole) == model.RoleOwner && curDisabled == 0 && (role != model.RoleOwner || disabledAt > 0) {
			var activeOwners int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM users WHERE tenant_id = ? AND role = ? AND disabled_at = 0`,
				tenantID, model.RoleOwner,
			).Scan(&activeOwners); err != nil {
				return err
			}
			if activeOwners <= 1 {
				return ErrLastActiveOwner
			}
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET role = ?, disabled_at = ? WHERE tenant_id = ? AND id = ?`,
			role, disabledAt, tenantID, userID,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if disabledAt > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?`, tenantID, userID); err != nil {
				return err
			}
		}
		return nil
	}, func() {
		s.sessionEpoch.Add(1)
		s.apiKeyEpoch.Add(1)
	})
	return err
}

func (s *Store) UpdateUserPassword(ctx context.Context, tenantID, userID, passwordHash string) error {
	err := s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = ? WHERE tenant_id = ? AND id = ?`,
			passwordHash, tenantID, userID,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?`, tenantID, userID); err != nil {
			return err
		}
		return nil
	}, func() {
		s.sessionEpoch.Add(1)
	})
	return err
}

func (s *Store) UpdateUserLastLogin(ctx context.Context, tenantID, userID string, ts int64) error {
	if ts <= 0 {
		ts = time.Now().UTC().UnixNano()
	}
	_, err := s.execWriteCached(ctx,
		`UPDATE users SET last_login_at = ? WHERE tenant_id = ? AND id = ?`,
		ts, tenantID, userID,
	)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, tenantID, userID string) error {
	return s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		var curRole string
		var curDisabled int64
		if err := tx.QueryRowContext(ctx,
			`SELECT role, disabled_at FROM users WHERE tenant_id = ? AND id = ?`,
			tenantID, userID,
		).Scan(&curRole, &curDisabled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if model.NormalizeRole(curRole) == model.RoleOwner && curDisabled == 0 {
			var activeOwners int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM users WHERE tenant_id = ? AND role = ? AND disabled_at = 0`,
				tenantID, model.RoleOwner,
			).Scan(&activeOwners); err != nil {
				return err
			}
			if activeOwners <= 1 {
				return ErrLastActiveOwner
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?`, tenantID, userID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE tenant_id = ? AND id = ?`, tenantID, userID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	}, func() {
		s.sessionEpoch.Add(1)
		s.apiKeyEpoch.Add(1)
	})
}

func (s *Store) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	_, err := s.execWrite(ctx, `DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?`, tenantID, userID)
	if err == nil {
		s.sessionEpoch.Add(1)
	}
	return err
}

func (s *Store) CountActiveOwners(ctx context.Context, tenantID string) (int, error) {
	if strings.TrimSpace(tenantID) == "" {
		return 0, errors.New("meta: tenant_id is required")
	}
	var count int
	if err := s.queryRowRead(ctx,
		`SELECT COUNT(*) FROM users WHERE tenant_id = ? AND role = ? AND disabled_at = 0`,
		tenantID, model.RoleOwner,
	).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) CountUsers(ctx context.Context, tenantID string) (int, error) {
	if strings.TrimSpace(tenantID) == "" {
		return 0, errors.New("meta: tenant_id is required")
	}
	var count int
	if err := s.queryRowRead(ctx,
		`SELECT COUNT(*) FROM users WHERE tenant_id = ?`,
		tenantID,
	).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) PruneExpiredSessions(ctx context.Context, nowNS int64) (int64, error) {
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	res, err := s.execWrite(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, nowNS)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.sessionEpoch.Add(1)
	}
	return n, nil
}

func scanUser(row *sql.Row) (*model.User, error) {
	var u model.User
	if err := row.Scan(&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.DisabledAt, &u.LastLoginAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (s *Store) CreateSession(ctx context.Context, sess model.Session) error {
	if sess.TokenHash == "" || sess.UserID == "" || sess.TenantID == "" {
		return errors.New("meta: session token_hash, user_id, and tenant_id are required")
	}
	if sess.CreatedAt == 0 {
		sess.CreatedAt = time.Now().UnixNano()
	}
	_, err := s.execWriteCached(ctx,
		`INSERT INTO sessions (token_hash, user_id, tenant_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, sess.TenantID, sess.ExpiresAt, sess.CreatedAt,
	)
	return err
}

func (s *Store) GetSession(ctx context.Context, tokenHash string) (*model.Session, error) {
	var sess model.Session
	err := s.queryRowRead(ctx,
		`SELECT token_hash, user_id, tenant_id, expires_at, created_at FROM sessions WHERE token_hash = ?`,
		tokenHash,
	).Scan(&sess.TokenHash, &sess.UserID, &sess.TenantID, &sess.ExpiresAt, &sess.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sess, nil
}

// GetSessionWithUserAndTenant resolves session + user + tenant in a single prepared JOIN query.
func (s *Store) GetSessionWithUserAndTenant(ctx context.Context, tokenHash string) (*model.Session, *model.User, *model.Tenant, error) {
	var (
		sess   model.Session
		u      model.User
		t      model.Tenant
		isDemo int
	)
	err := s.queryRowRead(ctx, `
		SELECT s.token_hash, s.user_id, s.tenant_id, s.expires_at, s.created_at,
		       u.id, u.tenant_id, u.email, u.password_hash, u.role, u.created_at, u.disabled_at, u.last_login_at,
		       t.id, t.slug, t.name, t.quota_bytes, t.is_demo, t.created_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		JOIN tenants t ON t.id = s.tenant_id
		WHERE s.token_hash = ?
	`, tokenHash).Scan(
		&sess.TokenHash, &sess.UserID, &sess.TenantID, &sess.ExpiresAt, &sess.CreatedAt,
		&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.Role, &u.CreatedAt, &u.DisabledAt, &u.LastLoginAt,
		&t.ID, &t.Slug, &t.Name, &t.QuotaBytes, &isDemo, &t.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, ErrNotFound
		}
		return nil, nil, nil, err
	}
	t.IsDemo = isDemo != 0
	return &sess, &u, &t, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.execWriteCached(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	if err == nil {
		s.sessionEpoch.Add(1)
	}
	return err
}

// --- API Keys ---

func (s *Store) CreateAPIKeyRecord(ctx context.Context, rec model.APIKey) error {
	if rec.ID == "" || rec.TenantID == "" || rec.Prefix == "" || rec.KeyHash == "" {
		return errors.New("meta: api key id, tenant_id, prefix, and key_hash are required")
	}
	if rec.CreatedAt == 0 {
		rec.CreatedAt = time.Now().UnixNano()
	}
	if rec.AgentPermissions == "" {
		rec.AgentPermissions = model.AgentPermRead
	}
	if rec.RateLimitRPM <= 0 {
		rec.RateLimitRPM = 120
	}
	_, err := s.execWrite(ctx,
		`INSERT INTO api_keys (
			id, tenant_id, name, prefix, key_hash, scope,
			agent_name, agent_permissions, expires_at, rate_limit_rpm, created_by_user_id,
			created_at, revoked_at, last_used_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.TenantID, rec.Name, rec.Prefix, rec.KeyHash, string(rec.Scope),
		rec.AgentName, rec.AgentPermissions, rec.ExpiresAt, rec.RateLimitRPM, rec.CreatedByUserID,
		rec.CreatedAt, rec.RevokedAt, rec.LastUsedAt,
	)
	return err
}

func (s *Store) ListAPIKeyRecordsByPrefix(ctx context.Context, prefix string) ([]model.APIKey, error) {
	rows, err := s.queryRead(ctx,
		`SELECT id, tenant_id, name, prefix, key_hash, scope,
		        agent_name, agent_permissions, expires_at, rate_limit_rpm, created_by_user_id,
		        created_at, revoked_at, last_used_at
		 FROM api_keys WHERE prefix = ?`,
		prefix,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAPIKeys(rows)
}

func (s *Store) GetAPIKey(ctx context.Context, tenantID, keyID string) (*model.APIKey, error) {
	var k model.APIKey
	var scope string
	err := s.queryRowRead(ctx,
		`SELECT id, tenant_id, name, prefix, key_hash, scope,
		        agent_name, agent_permissions, expires_at, rate_limit_rpm, created_by_user_id,
		        created_at, revoked_at, last_used_at
		 FROM api_keys WHERE tenant_id = ? AND id = ?`,
		tenantID, keyID,
	).Scan(
		&k.ID, &k.TenantID, &k.Name, &k.Prefix, &k.KeyHash, &scope,
		&k.AgentName, &k.AgentPermissions, &k.ExpiresAt, &k.RateLimitRPM, &k.CreatedByUserID,
		&k.CreatedAt, &k.RevokedAt, &k.LastUsedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	k.Scope = model.KeyScope(scope)
	return &k, nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, tenantID, keyID string) error {
	res, err := s.execWrite(ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE tenant_id = ? AND id = ? AND revoked_at = 0`,
		time.Now().UnixNano(), tenantID, keyID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	s.apiKeyEpoch.Add(1)
	return nil
}

func (s *Store) ListAPIKeysForTenant(ctx context.Context, tenantID string) ([]model.APIKey, error) {
	rows, err := s.queryRead(ctx,
		`SELECT id, tenant_id, name, prefix, key_hash, scope,
		        agent_name, agent_permissions, expires_at, rate_limit_rpm, created_by_user_id,
		        created_at, revoked_at, last_used_at
		 FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC, id ASC`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAPIKeys(rows)
}

// BatchUpdateAPIKeyLastUsed flushes queued last_used_at timestamps in a single SQLite write transaction.
func (s *Store) BatchUpdateAPIKeyLastUsed(ctx context.Context, updates map[string]int64) error {
	if len(updates) == 0 {
		return nil
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE api_keys SET last_used_at = MAX(last_used_at, ?) WHERE id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for keyID, ts := range updates {
			if keyID == "" || ts <= 0 {
				continue
			}
			if _, err := stmt.ExecContext(ctx, ts, keyID); err != nil {
				return err
			}
		}
		return nil
	})
}

func scanAPIKeys(rows *sql.Rows) ([]model.APIKey, error) {
	var out []model.APIKey
	for rows.Next() {
		var k model.APIKey
		var scope string
		if err := rows.Scan(
			&k.ID, &k.TenantID, &k.Name, &k.Prefix, &k.KeyHash, &scope,
			&k.AgentName, &k.AgentPermissions, &k.ExpiresAt, &k.RateLimitRPM, &k.CreatedByUserID,
			&k.CreatedAt, &k.RevokedAt, &k.LastUsedAt,
		); err != nil {
			return nil, err
		}
		k.Scope = model.KeyScope(scope)
		out = append(out, k)
	}
	return out, rows.Err()
}

// --- Segments ---

// SignalStorageStats summarizes cold segment rows, compressed bytes, and uncompressed raw bytes for a single signal stream.
type SignalStorageStats struct {
	Signal       model.SignalType `json:"signal"`
	SegmentCount int              `json:"segment_count"`
	L0Segments   int              `json:"l0_segments"`
	L1Segments   int              `json:"l1_segments"`
	RowCount     int64            `json:"row_count"`
	StorageBytes int64            `json:"storage_bytes"`
	RawBytes     int64            `json:"raw_bytes"`
	MinTS        int64            `json:"min_ts"`
	MaxTS        int64            `json:"max_ts"`
}

// TenantStorageSummary aggregates cold segment posture across all telemetry streams for a tenant.
type TenantStorageSummary struct {
	StorageBytes int64                                   `json:"storage_bytes"`
	RawBytes     int64                                   `json:"raw_bytes"`
	RowCount     int64                                   `json:"row_count"`
	SegmentCount int                                     `json:"segment_count"`
	L0Segments   int                                     `json:"l0_segments"`
	L1Segments   int                                     `json:"l1_segments"`
	MinTS        int64                                   `json:"min_ts"`
	MaxTS        int64                                   `json:"max_ts"`
	BySignal     map[model.SignalType]SignalStorageStats `json:"by_signal"`
}

func normalizeStorageBackend(raw string) string {
	b := strings.ToLower(strings.TrimSpace(raw))
	if b == "" {
		return "local"
	}
	return b
}

func (s *Store) RegisterSegment(ctx context.Context, seg model.SegmentMeta) error {
	if seg.ID == "" || seg.TenantID == "" || seg.Signal == "" {
		return errors.New("meta: segment id, tenant_id, and signal are required")
	}
	backend := normalizeStorageBackend(seg.StorageBackend)
	const q = `INSERT INTO segments (id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var err error
	if st, pErr := s.writeStmts.get(q); pErr == nil {
		_, err = st.ExecContext(ctx,
			seg.ID, seg.TenantID, string(seg.Signal), seg.Level, seg.MinTS, seg.MaxTS,
			int64(seg.MinSeq), int64(seg.MaxSeq), seg.RowCount, seg.SizeBytes, seg.RawBytes, seg.ObjectKey, seg.IndexKey, backend, time.Now().UnixNano(),
		)
	} else {
		_, err = s.db.ExecContext(ctx, q,
			seg.ID, seg.TenantID, string(seg.Signal), seg.Level, seg.MinTS, seg.MaxTS,
			int64(seg.MinSeq), int64(seg.MaxSeq), seg.RowCount, seg.SizeBytes, seg.RawBytes, seg.ObjectKey, seg.IndexKey, backend, time.Now().UnixNano(),
		)
	}
	if err != nil {
		return err
	}
	s.writeEpoch.Add(1)
	s.storageBytesMu.Lock()
	if cur, ok := s.storageBytes[seg.TenantID]; ok {
		s.storageBytes[seg.TenantID] = cur + seg.SizeBytes
	}
	s.storageBytesMu.Unlock()
	return nil
}

// ListSegmentsDesc lists segments overlapping [minTS, maxTS] ordered newest-first (max_ts DESC, max_seq DESC).
func (s *Store) ListSegmentsDesc(ctx context.Context, tenantID string, signal model.SignalType, minTS, maxTS int64) ([]model.SegmentMeta, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if maxTS < minTS {
		return nil, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if signal == "" {
		rows, err = s.queryRead(ctx,
			`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
			 FROM segments
			 WHERE tenant_id = ? AND max_ts >= ? AND min_ts <= ?
			 ORDER BY max_ts DESC, max_seq DESC, id DESC`,
			tenantID, minTS, maxTS,
		)
	} else {
		rows, err = s.queryRead(ctx,
			`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
			 FROM segments
			 WHERE tenant_id = ? AND signal = ? AND max_ts >= ? AND min_ts <= ?
			 ORDER BY max_ts DESC, max_seq DESC, id DESC`,
			tenantID, string(signal), minTS, maxTS,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSegments(rows)
}

func (s *Store) ListSegments(ctx context.Context, tenantID string, signal model.SignalType, minTS, maxTS int64) ([]model.SegmentMeta, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if maxTS < minTS {
		return nil, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if signal == "" {
		rows, err = s.queryRead(ctx,
			`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
			 FROM segments
			 WHERE tenant_id = ? AND max_ts >= ? AND min_ts <= ?
			 ORDER BY min_ts ASC, min_seq ASC, id ASC`,
			tenantID, minTS, maxTS,
		)
	} else {
		rows, err = s.queryRead(ctx,
			`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
			 FROM segments
			 WHERE tenant_id = ? AND signal = ? AND max_ts >= ? AND min_ts <= ?
			 ORDER BY min_ts ASC, min_seq ASC, id ASC`,
			tenantID, string(signal), minTS, maxTS,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSegments(rows)
}

func (s *Store) ReplaceCompactedSegments(ctx context.Context, tenantID string, oldIDs []string, newSeg model.SegmentMeta) error {
	if tenantID == "" {
		return errors.New("meta: tenant_id is required")
	}
	if len(oldIDs) == 0 {
		return errors.New("meta: oldIDs must not be empty")
	}
	if newSeg.TenantID != tenantID {
		return fmt.Errorf("meta: new segment tenant_id %q does not match %q", newSeg.TenantID, tenantID)
	}
	backend := normalizeStorageBackend(newSeg.StorageBackend)
	return s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		for _, oldID := range oldIDs {
			res, err := tx.ExecContext(ctx, `DELETE FROM segments WHERE tenant_id = ? AND id = ?`, tenantID, oldID)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return fmt.Errorf("meta: compacted segment %q missing for tenant %q: %w", oldID, tenantID, ErrNotFound)
			}
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO segments (id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newSeg.ID, newSeg.TenantID, string(newSeg.Signal), newSeg.Level, newSeg.MinTS, newSeg.MaxTS,
			int64(newSeg.MinSeq), int64(newSeg.MaxSeq), newSeg.RowCount, newSeg.SizeBytes, newSeg.RawBytes, newSeg.ObjectKey, newSeg.IndexKey, backend, time.Now().UnixNano(),
		)
		return err
	}, func() {
		s.storageBytesMu.Lock()
		delete(s.storageBytes, tenantID)
		s.storageBytesMu.Unlock()
	})
}

func (s *Store) DeleteSegments(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `DELETE FROM segments WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	}, func() {
		s.storageBytesMu.Lock()
		clear(s.storageBytes)
		s.storageBytesMu.Unlock()
	})
}

func (s *Store) ListExpiredSegments(ctx context.Context, tenantID string, signal model.SignalType, beforeTS int64) ([]model.SegmentMeta, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	var (
		rows *sql.Rows
		err  error
	)
	if signal == "" {
		rows, err = s.queryRead(ctx,
			`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
			 FROM segments
			 WHERE tenant_id = ? AND max_ts < ?
			 ORDER BY max_ts ASC, id ASC`,
			tenantID, beforeTS,
		)
	} else {
		rows, err = s.queryRead(ctx,
			`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
			 FROM segments
			 WHERE tenant_id = ? AND signal = ? AND max_ts < ?
			 ORDER BY max_ts ASC, id ASC`,
			tenantID, string(signal), beforeTS,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSegments(rows)
}

// ListSegmentsMissingRawBytes returns legacy segments whose raw_bytes column is <= 0 for one-time startup backfill.
func (s *Store) ListSegmentsMissingRawBytes(ctx context.Context, limit int) ([]model.SegmentMeta, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := s.queryRead(ctx,
		`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
		 FROM segments
		 WHERE raw_bytes <= 0
		 ORDER BY created_at ASC, id ASC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSegments(rows)
}

// UpdateSegmentRawBytes updates the uncompressed raw_bytes total on an existing legacy segment record by primary key.
func (s *Store) UpdateSegmentRawBytes(ctx context.Context, segID string, rawBytes int64) (bool, error) {
	if segID == "" || rawBytes <= 0 {
		return false, nil
	}
	res, err := s.execWriteCached(ctx,
		`UPDATE segments SET raw_bytes = ? WHERE id = ? AND raw_bytes <= 0`,
		rawBytes, segID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetTenantStorageSummary computes compressed bytes, uncompressed raw bytes, row counts, and L0/L1 segment counts per signal in a single SQL query.
// Legacy segments still awaiting background raw_bytes backfill (raw_bytes <= 0) fall back neutrally to size_bytes so compression ratios never underflow mid-backfill.
func (s *Store) GetTenantStorageSummary(ctx context.Context, tenantID string) (*TenantStorageSummary, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	sum := &TenantStorageSummary{
		BySignal: make(map[model.SignalType]SignalStorageStats),
	}
	rows, err := s.queryRead(ctx,
		`SELECT signal, level, COUNT(*), COALESCE(SUM(row_count), 0), COALESCE(SUM(size_bytes), 0), COALESCE(SUM(CASE WHEN raw_bytes > 0 THEN raw_bytes ELSE size_bytes END), 0), COALESCE(MIN(min_ts), 0), COALESCE(MAX(max_ts), 0)
		 FROM segments
		 WHERE tenant_id = ?
		 GROUP BY signal, level`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			sigRaw                string
			level, cnt            int
			rowCnt, sizeB, rawB   int64
			minTS, maxTS          int64
		)
		if err := rows.Scan(&sigRaw, &level, &cnt, &rowCnt, &sizeB, &rawB, &minTS, &maxTS); err != nil {
			return nil, err
		}
		sig := model.SignalType(sigRaw)
		st := sum.BySignal[sig]
		st.Signal = sig
		st.SegmentCount += cnt
		if level <= 0 {
			st.L0Segments += cnt
			sum.L0Segments += cnt
		} else {
			st.L1Segments += cnt
			sum.L1Segments += cnt
		}
		st.RowCount += rowCnt
		st.StorageBytes += sizeB
		st.RawBytes += rawB
		if minTS > 0 && (st.MinTS == 0 || minTS < st.MinTS) {
			st.MinTS = minTS
		}
		if maxTS > st.MaxTS {
			st.MaxTS = maxTS
		}
		sum.BySignal[sig] = st

		sum.SegmentCount += cnt
		sum.RowCount += rowCnt
		sum.StorageBytes += sizeB
		sum.RawBytes += rawB
		if minTS > 0 && (sum.MinTS == 0 || minTS < sum.MinTS) {
			sum.MinTS = minTS
		}
		if maxTS > sum.MaxTS {
			sum.MaxTS = maxTS
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sum, nil
}

func (s *Store) TenantStorageBytes(ctx context.Context, tenantID string) (int64, error) {
	if tenantID == "" {
		return 0, errors.New("meta: tenant_id is required")
	}
	s.storageBytesMu.RLock()
	if cached, ok := s.storageBytes[tenantID]; ok {
		s.storageBytesMu.RUnlock()
		return cached, nil
	}
	s.storageBytesMu.RUnlock()

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.storageBytesMu.RLock()
	if cached, ok := s.storageBytes[tenantID]; ok {
		s.storageBytesMu.RUnlock()
		return cached, nil
	}
	s.storageBytesMu.RUnlock()

	var total int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(size_bytes), 0) FROM segments WHERE tenant_id = ?`,
		tenantID,
	).Scan(&total)
	if err != nil {
		return 0, err
	}
	s.storageBytesMu.Lock()
	s.storageBytes[tenantID] = total
	s.storageBytesMu.Unlock()
	return total, nil
}

// CountTenantSegments returns the exact segment count for tenantID without loading segment metadata rows.
func (s *Store) CountTenantSegments(ctx context.Context, tenantID string) (int, error) {
	if tenantID == "" {
		return 0, errors.New("meta: tenant_id is required")
	}
	var count int
	if err := s.queryRowRead(ctx, `SELECT COUNT(*) FROM segments WHERE tenant_id = ?`, tenantID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func scanSegments(rows *sql.Rows) ([]model.SegmentMeta, error) {
	var out []model.SegmentMeta
	for rows.Next() {
		var seg model.SegmentMeta
		var sig string
		var minSeq, maxSeq int64
		if err := rows.Scan(
			&seg.ID, &seg.TenantID, &sig, &seg.Level, &seg.MinTS, &seg.MaxTS,
			&minSeq, &maxSeq, &seg.RowCount, &seg.SizeBytes, &seg.RawBytes, &seg.ObjectKey, &seg.IndexKey, &seg.StorageBackend,
		); err != nil {
			return nil, err
		}
		seg.Signal = model.SignalType(sig)
		seg.MinSeq = uint64(minSeq)
		seg.MaxSeq = uint64(maxSeq)
		seg.StorageBackend = normalizeStorageBackend(seg.StorageBackend)
		out = append(out, seg)
	}
	return out, rows.Err()
}

// --- SIEM Rules ---

func (s *Store) UpsertRule(ctx context.Context, r model.RuleRecord) error {
	if r.ID == "" || r.TenantID == "" {
		return errors.New("meta: rule id and tenant_id are required")
	}
	now := time.Now().UnixNano()
	if r.CreatedAt == 0 {
		r.CreatedAt = now
	}
	if r.UpdatedAt == 0 {
		r.UpdatedAt = now
	}
	_, err := s.execWrite(ctx,
		`INSERT INTO rules (id, tenant_id, name, yaml_body, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(tenant_id, id) DO UPDATE SET
		   name = excluded.name,
		   yaml_body = excluded.yaml_body,
		   enabled = excluded.enabled,
		   updated_at = excluded.updated_at`,
		r.ID, r.TenantID, r.Name, r.YAMLBody, boolToInt(r.Enabled), r.CreatedAt, r.UpdatedAt,
	)
	return err
}

func (s *Store) GetRule(ctx context.Context, tenantID, ruleID string) (*model.RuleRecord, error) {
	var r model.RuleRecord
	var enabled int
	err := s.queryRowRead(ctx,
		`SELECT id, tenant_id, name, yaml_body, enabled, created_at, updated_at
		 FROM rules WHERE tenant_id = ? AND id = ?`,
		tenantID, ruleID,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.YAMLBody, &enabled, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.Enabled = enabled != 0
	return &r, nil
}

func (s *Store) ListRules(ctx context.Context, tenantID string) ([]model.RuleRecord, error) {
	rows, err := s.queryRead(ctx,
		`SELECT id, tenant_id, name, yaml_body, enabled, created_at, updated_at
		 FROM rules WHERE tenant_id = ? ORDER BY created_at ASC, id ASC`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.RuleRecord
	for rows.Next() {
		var r model.RuleRecord
		var enabled int
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.YAMLBody, &enabled, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRule(ctx context.Context, tenantID, ruleID string) error {
	res, err := s.execWrite(ctx, `DELETE FROM rules WHERE tenant_id = ? AND id = ?`, tenantID, ruleID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Security Signals ---

func (s *Store) InsertSignal(ctx context.Context, sig model.SecuritySignal) error {
	if sig.ID == "" || sig.TenantID == "" {
		return errors.New("meta: signal id and tenant_id are required")
	}
	if sig.Status == "" {
		sig.Status = model.SignalStatusOpen
	}
	tacticsJSON, err := marshalSlice(sig.MITRETactics)
	if err != nil {
		return err
	}
	techsJSON, err := marshalSlice(sig.MITRETechniques)
	if err != nil {
		return err
	}
	seqsJSON, err := marshalSlice(sig.MatchedLogSeqs)
	if err != nil {
		return err
	}
	tracesJSON, err := marshalSlice(sig.MatchedTraceIDs)
	if err != nil {
		return err
	}
	attrsJSON, err := marshalMap(sig.Attrs)
	if err != nil {
		return err
	}

	_, err = s.execWrite(ctx,
		`INSERT INTO signals (
			id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
			mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
			matched_log_seqs, matched_trace_ids, attrs
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sig.ID, sig.TenantID, sig.Timestamp, sig.RuleID, sig.RuleTitle, sig.Severity, sig.DedupKey, sig.Status,
		tacticsJSON, techsJSON, sig.EntityType, sig.EntityID, sig.Summary,
		seqsJSON, tracesJSON, attrsJSON,
	)
	return err
}

// InsertSignalWithDedup atomically checks for an open/triaging duplicate signal since sinceTS
// and inserts sig inside a single SQLite write transaction.
func (s *Store) InsertSignalWithDedup(ctx context.Context, sig model.SecuritySignal, sinceTS int64) (bool, *model.SecuritySignal, error) {
	if sig.ID == "" || sig.TenantID == "" {
		return false, nil, errors.New("meta: signal id and tenant_id are required")
	}
	if sig.Status == "" {
		sig.Status = model.SignalStatusOpen
	}
	tacticsJSON, err := marshalSlice(sig.MITRETactics)
	if err != nil {
		return false, nil, err
	}
	techsJSON, err := marshalSlice(sig.MITRETechniques)
	if err != nil {
		return false, nil, err
	}
	seqsJSON, err := marshalSlice(sig.MatchedLogSeqs)
	if err != nil {
		return false, nil, err
	}
	tracesJSON, err := marshalSlice(sig.MatchedTraceIDs)
	if err != nil {
		return false, nil, err
	}
	attrsJSON, err := marshalMap(sig.Attrs)
	if err != nil {
		return false, nil, err
	}

	var (
		inserted bool
		existing *model.SecuritySignal
	)
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if sinceTS > 0 && sig.DedupKey != "" {
			row := tx.QueryRowContext(ctx,
				`SELECT id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
				        mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
				        matched_log_seqs, matched_trace_ids, attrs
				 FROM signals
				 WHERE tenant_id = ? AND dedup_key = ? AND timestamp >= ? AND status IN (?, ?)
				 ORDER BY timestamp DESC LIMIT 1`,
				sig.TenantID, sig.DedupKey, sinceTS, model.SignalStatusOpen, model.SignalStatusTriaging,
			)
			dup, sErr := scanSignalRow(row)
			if sErr == nil && dup != nil {
				existing = dup
				return nil
			}
			if sErr != nil && !errors.Is(sErr, ErrNotFound) {
				return sErr
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO signals (
				id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
				mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
				matched_log_seqs, matched_trace_ids, attrs
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sig.ID, sig.TenantID, sig.Timestamp, sig.RuleID, sig.RuleTitle, sig.Severity, sig.DedupKey, sig.Status,
			tacticsJSON, techsJSON, sig.EntityType, sig.EntityID, sig.Summary,
			seqsJSON, tracesJSON, attrsJSON,
		); err != nil {
			return err
		}
		inserted = true
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	return inserted, existing, nil
}

// FindOpenDuplicateSignal returns the newest open or triaging signal matching dedupKey
// with timestamp >= sinceTS for tenantID, or (nil, nil) if none exists.
func (s *Store) FindOpenDuplicateSignal(ctx context.Context, tenantID, dedupKey string, sinceTS int64) (*model.SecuritySignal, error) {
	if tenantID == "" || dedupKey == "" {
		return nil, nil
	}
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
		        mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
		        matched_log_seqs, matched_trace_ids, attrs
		 FROM signals
		 WHERE tenant_id = ? AND dedup_key = ? AND timestamp >= ? AND status IN (?, ?)
		 ORDER BY timestamp DESC LIMIT 1`,
		tenantID, dedupKey, sinceTS, model.SignalStatusOpen, model.SignalStatusTriaging,
	)
	sig, err := scanSignalRow(row)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return sig, err
}

func (s *Store) GetSignal(ctx context.Context, tenantID, signalID string) (*model.SecuritySignal, error) {
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
		        mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
		        matched_log_seqs, matched_trace_ids, attrs
		 FROM signals
		 WHERE tenant_id = ? AND id = ?`,
		tenantID, signalID,
	)
	return scanSignalRow(row)
}

func (s *Store) UpdateSignalStatus(ctx context.Context, tenantID, signalID, status string) error {
	res, err := s.execWrite(ctx,
		`UPDATE signals SET status = ? WHERE tenant_id = ? AND id = ?`,
		status, tenantID, signalID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListSignals(ctx context.Context, tenantID string, filter SignalFilter) ([]model.SecuritySignal, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}

	var (
		sb   strings.Builder
		args []any
	)
	sb.WriteString(`SELECT id, tenant_id, timestamp, rule_id, rule_title, severity, dedup_key, status,
		mitre_tactics, mitre_techniques, entity_type, entity_id, summary,
		matched_log_seqs, matched_trace_ids, attrs
		FROM signals WHERE tenant_id = ?`)
	args = append(args, tenantID)

	if filter.Status != "" {
		sb.WriteString(` AND status = ?`)
		args = append(args, filter.Status)
	}
	if filter.Severity != "" {
		sb.WriteString(` AND severity = ?`)
		args = append(args, filter.Severity)
	}
	if filter.RuleID != "" {
		sb.WriteString(` AND rule_id = ?`)
		args = append(args, filter.RuleID)
	}
	if filter.EntityID != "" {
		sb.WriteString(` AND entity_id = ?`)
		args = append(args, filter.EntityID)
	}
	if filter.MinTS > 0 {
		sb.WriteString(` AND timestamp >= ?`)
		args = append(args, filter.MinTS)
	}
	if filter.MaxTS > 0 {
		sb.WriteString(` AND timestamp <= ?`)
		args = append(args, filter.MaxTS)
	}
	sb.WriteString(` ORDER BY timestamp DESC, id DESC`)

	limit := filter.Limit
	if limit <= 0 {
		limit = 500
	}
	sb.WriteString(` LIMIT ?`)
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.SecuritySignal
	for rows.Next() {
		sig, err := scanSignalRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sig)
	}
	return out, rows.Err()
}

// CountActiveSignalsBySeverity aggregates non-benign signal counts per severity directly in SQLite
// without deserializing signal JSON payloads or imposing arbitrary row caps.
func (s *Store) CountActiveSignalsBySeverity(ctx context.Context, tenantID string) (map[string]int, error) {
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}
	if tenantID == "" {
		return counts, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx,
		`SELECT LOWER(TRIM(severity)), COUNT(*)
		 FROM signals
		 WHERE tenant_id = ? AND status != ?
		 GROUP BY LOWER(TRIM(severity))`,
		tenantID, model.SignalStatusBenign,
	)
	if err != nil {
		return counts, err
	}
	defer rows.Close()

	for rows.Next() {
		var sev string
		var cnt int
		if err := rows.Scan(&sev, &cnt); err != nil {
			return counts, err
		}
		if sev == "info" || sev == "informational" {
			sev = "low"
		}
		counts[sev] += cnt
	}
	return counts, rows.Err()
}

// CountSignalsByStatus aggregates security signal counts grouped by lifecycle status directly in SQLite.
func (s *Store) CountSignalsByStatus(ctx context.Context, tenantID string) (map[string]int, error) {
	counts := map[string]int{
		model.SignalStatusOpen:      0,
		model.SignalStatusTriaging:  0,
		model.SignalStatusEscalated: 0,
		model.SignalStatusBenign:    0,
	}
	if tenantID == "" {
		return counts, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx,
		`SELECT LOWER(TRIM(status)), COUNT(*)
		 FROM signals
		 WHERE tenant_id = ?
		 GROUP BY LOWER(TRIM(status))`,
		tenantID,
	)
	if err != nil {
		return counts, err
	}
	defer rows.Close()

	for rows.Next() {
		var st string
		var cnt int
		if err := rows.Scan(&st, &cnt); err != nil {
			return counts, err
		}
		counts[st] += cnt
	}
	return counts, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSignalRow(r *sql.Row) (*model.SecuritySignal, error) {
	sig, err := decodeSignal(r)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sig, err
}

func scanSignalRows(r *sql.Rows) (*model.SecuritySignal, error) {
	return decodeSignal(r)
}

func decodeSignal(sc rowScanner) (*model.SecuritySignal, error) {
	var (
		sig        model.SecuritySignal
		tacticsRaw string
		techsRaw   string
		seqsRaw    string
		tracesRaw  string
		attrsRaw   string
	)
	if err := sc.Scan(
		&sig.ID, &sig.TenantID, &sig.Timestamp, &sig.RuleID, &sig.RuleTitle,
		&sig.Severity, &sig.DedupKey, &sig.Status,
		&tacticsRaw, &techsRaw, &sig.EntityType, &sig.EntityID, &sig.Summary,
		&seqsRaw, &tracesRaw, &attrsRaw,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(tacticsRaw), &sig.MITRETactics); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(techsRaw), &sig.MITRETechniques); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(seqsRaw), &sig.MatchedLogSeqs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(tracesRaw), &sig.MatchedTraceIDs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(attrsRaw), &sig.Attrs); err != nil {
		return nil, err
	}
	return &sig, nil
}

// --- Cases & Comments ---

func (s *Store) CreateCase(ctx context.Context, c model.Case) error {
	if c.ID == "" || c.TenantID == "" || c.Title == "" {
		return errors.New("meta: case id, tenant_id, and title are required")
	}
	now := time.Now().UnixNano()
	if c.CreatedAt == 0 {
		c.CreatedAt = now
	}
	if c.UpdatedAt == 0 {
		c.UpdatedAt = c.CreatedAt
	}
	if c.Status == "" {
		c.Status = model.CaseStatusOpen
	}
	sigJSON, err := marshalSlice(c.SignalIDs)
	if err != nil {
		return err
	}
	seqJSON, err := marshalSlice(c.LogSeqs)
	if err != nil {
		return err
	}
	traceJSON, err := marshalSlice(c.TraceIDs)
	if err != nil {
		return err
	}
	iocJSON, err := marshalSlice(c.IOCTags)
	if err != nil {
		return err
	}

	_, err = s.execWrite(ctx,
		`INSERT INTO cases (
			id, tenant_id, title, description, severity, status, assignee,
			signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.TenantID, c.Title, c.Description, c.Severity, c.Status, c.Assignee,
		sigJSON, seqJSON, traceJSON, iocJSON, c.CreatedAt, c.UpdatedAt,
	)
	return err
}

func (s *Store) GetCase(ctx context.Context, tenantID, caseID string) (*model.Case, error) {
	row := s.queryRowRead(ctx,
		`SELECT id, tenant_id, title, description, severity, status, assignee,
		        signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
		 FROM cases WHERE tenant_id = ? AND id = ?`,
		tenantID, caseID,
	)
	c, err := decodeCase(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func (s *Store) ListCases(ctx context.Context, tenantID string) ([]model.Case, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx,
		`SELECT id, tenant_id, title, description, severity, status, assignee,
		        signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at
		 FROM cases WHERE tenant_id = ? ORDER BY updated_at DESC, id DESC`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Case
	for rows.Next() {
		c, err := decodeCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// CountOpenCases counts open and investigating cases for tenantID directly in SQLite.
func (s *Store) CountOpenCases(ctx context.Context, tenantID string) (int, error) {
	if tenantID == "" {
		return 0, errors.New("meta: tenant_id is required")
	}
	var count int
	err := s.queryRowRead(ctx,
		`SELECT COUNT(*) FROM cases WHERE tenant_id = ? AND status IN (?, ?)`,
		tenantID, model.CaseStatusOpen, model.CaseStatusInvestigating,
	).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

// CountCasesByStatus aggregates incident case counts grouped by lifecycle status directly in SQLite.
func (s *Store) CountCasesByStatus(ctx context.Context, tenantID string) (map[string]int, error) {
	counts := map[string]int{
		model.CaseStatusOpen:          0,
		model.CaseStatusInvestigating: 0,
		model.CaseStatusResolved:      0,
		model.CaseStatusFalsePositive: 0,
	}
	if tenantID == "" {
		return counts, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx,
		`SELECT LOWER(TRIM(status)), COUNT(*)
		 FROM cases
		 WHERE tenant_id = ?
		 GROUP BY LOWER(TRIM(status))`,
		tenantID,
	)
	if err != nil {
		return counts, err
	}
	defer rows.Close()

	for rows.Next() {
		var st string
		var cnt int
		if err := rows.Scan(&st, &cnt); err != nil {
			return counts, err
		}
		counts[st] += cnt
	}
	return counts, rows.Err()
}

func (s *Store) UpdateCaseStatus(ctx context.Context, tenantID, caseID, status string) error {
	res, err := s.execWrite(ctx,
		`UPDATE cases SET status = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
		status, time.Now().UnixNano(), tenantID, caseID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateCase(ctx context.Context, c model.Case) error {
	if c.UpdatedAt == 0 {
		c.UpdatedAt = time.Now().UnixNano()
	}
	sigJSON, err := marshalSlice(c.SignalIDs)
	if err != nil {
		return err
	}
	seqJSON, err := marshalSlice(c.LogSeqs)
	if err != nil {
		return err
	}
	traceJSON, err := marshalSlice(c.TraceIDs)
	if err != nil {
		return err
	}
	iocJSON, err := marshalSlice(c.IOCTags)
	if err != nil {
		return err
	}
	res, err := s.execWrite(ctx,
		`UPDATE cases
		 SET title = ?, description = ?, severity = ?, status = ?, assignee = ?,
		     signal_ids = ?, log_seqs = ?, trace_ids = ?, ioc_tags = ?, updated_at = ?
		 WHERE tenant_id = ? AND id = ?`,
		c.Title, c.Description, c.Severity, c.Status, c.Assignee,
		sigJSON, seqJSON, traceJSON, iocJSON, c.UpdatedAt, c.TenantID, c.ID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func decodeCase(sc rowScanner) (*model.Case, error) {
	var (
		c        model.Case
		sigRaw   string
		seqRaw   string
		traceRaw string
		iocRaw   string
	)
	if err := sc.Scan(
		&c.ID, &c.TenantID, &c.Title, &c.Description, &c.Severity, &c.Status, &c.Assignee,
		&sigRaw, &seqRaw, &traceRaw, &iocRaw, &c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(sigRaw), &c.SignalIDs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(seqRaw), &c.LogSeqs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(traceRaw), &c.TraceIDs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(iocRaw), &c.IOCTags); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) AddCaseComment(ctx context.Context, comment model.CaseComment) error {
	if comment.ID == "" || comment.CaseID == "" || comment.TenantID == "" {
		return errors.New("meta: comment id, case_id, and tenant_id are required")
	}
	if comment.CreatedAt == 0 {
		comment.CreatedAt = time.Now().UnixNano()
	}
	if comment.Kind == "" {
		comment.Kind = "comment"
	}
	_, err := s.execWrite(ctx,
		`INSERT INTO case_comments (id, case_id, tenant_id, author, body, kind, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		comment.ID, comment.CaseID, comment.TenantID, comment.Author, comment.Body, comment.Kind, comment.CreatedAt,
	)
	return err
}

func (s *Store) ListCaseComments(ctx context.Context, tenantID, caseID string) ([]model.CaseComment, error) {
	rows, err := s.queryRead(ctx,
		`SELECT id, case_id, tenant_id, author, body, kind, created_at
		 FROM case_comments WHERE tenant_id = ? AND case_id = ? ORDER BY created_at ASC, id ASC`,
		tenantID, caseID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.CaseComment
	for rows.Next() {
		var c model.CaseComment
		if err := rows.Scan(&c.ID, &c.CaseID, &c.TenantID, &c.Author, &c.Body, &c.Kind, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- Entity Risk ---

func (s *Store) UpsertEntityRisk(ctx context.Context, er model.EntityRisk) error {
	if er.TenantID == "" || er.EntityType == "" || er.EntityID == "" {
		return errors.New("meta: entity_risk tenant_id, entity_type, and entity_id are required")
	}
	if er.UpdatedAt == 0 {
		er.UpdatedAt = time.Now().UnixNano()
	}
	rulesJSON, err := marshalSlice(er.RecentRules)
	if err != nil {
		return err
	}
	_, err = s.execWrite(ctx,
		`INSERT INTO entity_risk (tenant_id, entity_type, entity_id, score, signal_count, last_seen_ts, recent_rules, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(tenant_id, entity_type, entity_id) DO UPDATE SET
		   score = excluded.score,
		   signal_count = excluded.signal_count,
		   last_seen_ts = excluded.last_seen_ts,
		   recent_rules = excluded.recent_rules,
		   updated_at = excluded.updated_at`,
		er.TenantID, er.EntityType, er.EntityID, er.Score, er.SignalCount, er.LastSeenTS, rulesJSON, er.UpdatedAt,
	)
	return err
}

// ApplySignalEntityRisk atomically applies time-decayed risk delta for sig's entity inside a single SQLite write transaction.
func (s *Store) ApplySignalEntityRisk(ctx context.Context, sig model.SecuritySignal, delta float64, evalTS int64, maxScore float64) error {
	if sig.TenantID == "" || sig.EntityType == "" || sig.EntityID == "" {
		return nil
	}
	if maxScore <= 0 {
		maxScore = 100.0
	}
	if sig.Timestamp > evalTS {
		evalTS = sig.Timestamp
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var (
			exScore    float64
			exCount    int64
			exLastSeen int64
			rulesRaw   string
			exUpdated  int64
		)
		rowErr := tx.QueryRowContext(ctx,
			`SELECT score, signal_count, last_seen_ts, recent_rules, updated_at
			 FROM entity_risk
			 WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?`,
			sig.TenantID, sig.EntityType, sig.EntityID,
		).Scan(&exScore, &exCount, &exLastSeen, &rulesRaw, &exUpdated)

		if errors.Is(rowErr, sql.ErrNoRows) {
			score := math.Min(maxScore, delta)
			rulesJSON, err := marshalSlice([]string{sig.RuleID})
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx,
				`INSERT INTO entity_risk (tenant_id, entity_type, entity_id, score, signal_count, last_seen_ts, recent_rules, updated_at)
				 VALUES (?, ?, ?, ?, 1, ?, ?, ?)`,
				sig.TenantID, sig.EntityType, sig.EntityID, score, sig.Timestamp, rulesJSON, evalTS,
			)
			return err
		}
		if rowErr != nil {
			return rowErr
		}

		baseTS := exUpdated
		if baseTS == 0 {
			baseTS = exLastSeen
		}
		nextEvalTS := evalTS
		if nextEvalTS < baseTS {
			nextEvalTS = baseTS
		}

		decayed := exScore
		if exScore <= 0 || math.IsNaN(exScore) {
			decayed = 0
		} else if nextEvalTS > baseTS && baseTS > 0 {
			elapsedHours := float64(nextEvalTS-baseTS) / float64(time.Hour)
			decayed = exScore * math.Pow(0.5, elapsedHours/24.0)
			if decayed < 0.001 {
				decayed = 0
			} else if decayed > maxScore {
				decayed = maxScore
			}
		}
		newScore := math.Min(maxScore, decayed+delta)
		lastSeen := exLastSeen
		if sig.Timestamp > lastSeen {
			lastSeen = sig.Timestamp
		}

		var existingRules []string
		_ = json.Unmarshal([]byte(rulesRaw), &existingRules)
		nextRules := make([]string, 0, len(existingRules)+1)
		if sig.RuleID != "" {
			nextRules = append(nextRules, sig.RuleID)
		}
		for _, r := range existingRules {
			if r != sig.RuleID && r != "" {
				nextRules = append(nextRules, r)
			}
			if len(nextRules) >= 10 {
				break
			}
		}
		rulesJSON, err := marshalSlice(nextRules)
		if err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx,
			`UPDATE entity_risk
			 SET score = ?, signal_count = ?, last_seen_ts = ?, recent_rules = ?, updated_at = ?
			 WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?`,
			newScore, exCount+1, lastSeen, rulesJSON, nextEvalTS,
			sig.TenantID, sig.EntityType, sig.EntityID,
		)
		return err
	})
}

func (s *Store) GetEntityRisk(ctx context.Context, tenantID, entityType, entityID string) (*model.EntityRisk, error) {
	var er model.EntityRisk
	var rulesRaw string
	err := s.queryRowRead(ctx,
		`SELECT tenant_id, entity_type, entity_id, score, signal_count, last_seen_ts, recent_rules, updated_at
		 FROM entity_risk WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?`,
		tenantID, entityType, entityID,
	).Scan(&er.TenantID, &er.EntityType, &er.EntityID, &er.Score, &er.SignalCount, &er.LastSeenTS, &rulesRaw, &er.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := json.Unmarshal([]byte(rulesRaw), &er.RecentRules); err != nil {
		return nil, err
	}
	return &er, nil
}

func (s *Store) ListTopEntityRisks(ctx context.Context, tenantID string, limit int) ([]model.EntityRisk, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.queryRead(ctx,
		`SELECT tenant_id, entity_type, entity_id, score, signal_count, last_seen_ts, recent_rules, updated_at
		 FROM entity_risk WHERE tenant_id = ?
		 ORDER BY score DESC, last_seen_ts DESC, entity_id ASC
		 LIMIT ?`,
		tenantID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.EntityRisk
	for rows.Next() {
		var er model.EntityRisk
		var rulesRaw string
		if err := rows.Scan(&er.TenantID, &er.EntityType, &er.EntityID, &er.Score, &er.SignalCount, &er.LastSeenTS, &rulesRaw, &er.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(rulesRaw), &er.RecentRules); err != nil {
			return nil, err
		}
		out = append(out, er)
	}
	return out, rows.Err()
}

// CountTrackedEntities returns the total number of entities tracked in entity_risk for tenantID.
func (s *Store) CountTrackedEntities(ctx context.Context, tenantID string) (int, error) {
	if tenantID == "" {
		return 0, errors.New("meta: tenant_id is required")
	}
	var count int
	if err := s.queryRowRead(ctx, `SELECT COUNT(*) FROM entity_risk WHERE tenant_id = ?`, tenantID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// --- Rule Checkpoints ---

func (s *Store) SaveRuleCheckpoint(ctx context.Context, tenantID, ruleID string, stateJSON []byte, updatedAt int64) error {
	if tenantID == "" || ruleID == "" {
		return errors.New("meta: tenant_id and rule_id are required")
	}
	if updatedAt == 0 {
		updatedAt = time.Now().UnixNano()
	}
	_, err := s.execWrite(ctx,
		`INSERT INTO rule_checkpoints (tenant_id, rule_id, state_json, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(tenant_id, rule_id) DO UPDATE SET
		   state_json = excluded.state_json,
		   updated_at = excluded.updated_at`,
		tenantID, ruleID, stateJSON, updatedAt,
	)
	return err
}

func (s *Store) LoadRuleCheckpoints(ctx context.Context, tenantID string) (map[string][]byte, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx,
		`SELECT rule_id, state_json FROM rule_checkpoints WHERE tenant_id = ?`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string][]byte)
	for rows.Next() {
		var ruleID string
		var raw []byte
		if err := rows.Scan(&ruleID, &raw); err != nil {
			return nil, err
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		out[ruleID] = cp
	}
	return out, rows.Err()
}

// DeleteTenantDemoState removes all demo-generated telemetry metadata, scans, assets, baselines,
// signals, attack stories, cases, and segment records for tenantID while preserving tenant identity,
// users, API keys, custom rules, and webhooks. Returns deleted segments so the caller can purge blobs.
func (s *Store) DeleteTenantDemoState(ctx context.Context, tenantID string) ([]model.SegmentMeta, error) {
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, tenant_id, signal, level, min_ts, max_ts, min_seq, max_seq, row_count, size_bytes, raw_bytes, object_key, index_key, storage_backend
		 FROM segments WHERE tenant_id = ?`,
		tenantID,
	)
	if err != nil {
		return nil, err
	}
	segs, err := scanSegments(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM case_comments WHERE case_id IN (SELECT id FROM cases WHERE tenant_id = ?)`, tenantID); err != nil {
		return nil, err
	}
	tables := []string{
		"cases",
		"signals",
		"attack_stories",
		"entity_risk",
		"rule_checkpoints",
		"scan_findings",
		"scan_runs",
		"runtime_assets",
		"waf_hourly_stats",
		"asset_mappings",
		"tenant_baselines",
		"segments",
	}
	for _, tbl := range tables {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+tbl+` WHERE tenant_id = ?`, tenantID); err != nil {
			return nil, fmt.Errorf("meta: purge %s: %w", tbl, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.writeEpoch.Add(1)

	s.storageBytesMu.Lock()
	s.storageBytes[tenantID] = 0
	s.storageBytesMu.Unlock()
	s.cache.invalidateScans(tenantID)
	s.cache.invalidateAssets(tenantID)
	return segs, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func marshalSlice[T any](s []T) (string, error) {
	if s == nil {
		return "[]", nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func marshalMap(m map[string]string) (string, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
