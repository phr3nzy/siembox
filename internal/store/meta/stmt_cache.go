package meta

import (
	"context"
	"database/sql"
	"errors"
	"sync"
)

const maxCachedStmts = 256

var errStmtCacheFull = errors.New("meta: prepared statement cache full")

// stmtCache maintains a bounded thread-safe registry of prepared *sql.Stmt instances for a *sql.DB pool,
// eliminating repeated pure-Go SQLite SQL parsing (_sqlite3Prepare) on hot paths.
type stmtCache struct {
	db    *sql.DB
	mu    sync.RWMutex
	stmts map[string]*sql.Stmt
}

func newStmtCache(db *sql.DB) *stmtCache {
	return &stmtCache{
		db:    db,
		stmts: make(map[string]*sql.Stmt, 32),
	}
}

func (c *stmtCache) get(query string) (*sql.Stmt, error) {
	if c == nil || c.db == nil {
		return nil, sql.ErrConnDone
	}
	c.mu.RLock()
	st, ok := c.stmts[query]
	c.mu.RUnlock()
	if ok {
		return st, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.stmts[query]; ok {
		return st, nil
	}
	if len(c.stmts) >= maxCachedStmts {
		return nil, errStmtCacheFull
	}
	st, err := c.db.Prepare(query)
	if err != nil {
		return nil, err
	}
	c.stmts[query] = st
	return st, nil
}

func (c *stmtCache) closeAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, st := range c.stmts {
		_ = st.Close()
		delete(c.stmts, k)
	}
}

func (s *Store) queryRead(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if st, err := s.readStmts.get(query); err == nil {
		return st.QueryContext(ctx, args...)
	}
	return s.readDB.QueryContext(ctx, query, args...)
}

func (s *Store) queryRowRead(ctx context.Context, query string, args ...any) *sql.Row {
	if st, err := s.readStmts.get(query); err == nil {
		return st.QueryRowContext(ctx, args...)
	}
	return s.readDB.QueryRowContext(ctx, query, args...)
}

func (s *Store) execWriteCached(ctx context.Context, query string, args ...any) (sql.Result, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var (
		res sql.Result
		err error
	)
	if st, pErr := s.writeStmts.get(query); pErr == nil {
		res, err = st.ExecContext(ctx, args...)
	} else {
		res, err = s.db.ExecContext(ctx, query, args...)
	}
	if err == nil {
		s.writeEpoch.Add(1)
	}
	return res, err
}
