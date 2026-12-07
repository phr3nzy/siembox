package meta_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	_ "modernc.org/sqlite"
)

func computeLegacyV1Hash(prevHash string, seq, ts int64, actorType, actorID, action, resType, resID, status, beforeJSON, afterJSON string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(
		h,
		"%s\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		prevHash, seq, ts, actorType, actorID, action, resType, resID, status, beforeJSON, afterJSON,
	)
	return hex.EncodeToString(h.Sum(nil))
}

func TestAuditV2HashAndV1BackwardCompatibility(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "meta.db")
	st, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	defer st.Close()

	// 1. Seed a legacy v1 entry (seq=1) directly in SQLite, then append a v2 entry (seq=2) via Store.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer rawDB.Close()

	ts1 := time.Now().UTC().Add(-time.Minute).UnixNano()
	v1Hash := computeLegacyV1Hash(meta.GenesisAuditHash, 1, ts1, "user", "u1", "auth.login", "session", "s1", "ok", "", "")
	if _, err := rawDB.Exec(`
		INSERT INTO audit_logs (
			id, tenant_id, seq, timestamp, actor_type, actor_id, actor_name, role,
			action, resource_type, resource_id, status, ip, before_json, after_json,
			prev_hash, entry_hash
		) VALUES ('id-v1', 't-compat', 1, ?, 'user', 'u1', 'legacy@acme.io', 'admin', 'auth.login', 'session', 's1', 'ok', '10.0.0.1', '', '', ?, ?)
	`, ts1, meta.GenesisAuditHash, v1Hash); err != nil {
		t.Fatalf("insert legacy v1: %v", err)
	}

	v2Entry, err := st.AppendAuditLog(ctx, model.AuditLog{
		TenantID:     "t-compat",
		ActorType:    "user",
		ActorID:      "u2",
		ActorName:    "owner@acme.io",
		Role:         model.RoleOwner,
		Action:       "user.create",
		ResourceType: "user",
		ResourceID:   "u3",
		Status:       "ok",
		IP:           "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("AppendAuditLog v2: %v", err)
	}
	if !strings.HasPrefix(v2Entry.EntryHash, "v2:") {
		t.Fatalf("expected v2: hash prefix, got %q", v2Entry.EntryHash)
	}
	if v2Entry.PrevHash != v1Hash {
		t.Fatalf("expected v2 prev_hash to link to v1 hash %q, got %q", v1Hash, v2Entry.PrevHash)
	}

	// Mixed v1 + v2 chain MUST verify cleanly.
	res, err := st.VerifyAuditChain(ctx, "t-compat")
	if err != nil || !res.Valid || res.CheckedEntries != 2 {
		t.Fatalf("expected valid mixed v1+v2 chain, got %+v (err=%v)", res, err)
	}

	// Tampering with IP, Role, or ActorName on v2 entry MUST be caught!
	if _, err := rawDB.Exec(`UPDATE audit_logs SET ip = '1.2.3.4' WHERE tenant_id = 't-compat' AND seq = 2`); err != nil {
		t.Fatalf("tamper IP: %v", err)
	}
	tampered, err := st.VerifyAuditChain(ctx, "t-compat")
	if err != nil {
		t.Fatalf("VerifyAuditChain after IP tamper: %v", err)
	}
	if tampered.Valid || tampered.BrokenAtSeq != 2 {
		t.Fatalf("expected tamper detected on v2 IP change at seq=2, got %+v", tampered)
	}
}
