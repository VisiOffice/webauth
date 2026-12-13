// Package pgstore implements webauth.SessionStore backed by PostgreSQL using
// pgx/v5. Keeping it in a subpackage ensures applications that do not use it
// never compile or link pgx.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/VisiOffice/webauth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultTable is the table name used when an empty table name is passed to
// New or Schema.
const DefaultTable = "webauth_sessions"

var _ webauth.SessionStore = (*Store)(nil)

// Store persists webauth sessions in a PostgreSQL table.
type Store struct {
	pool  *pgxpool.Pool
	table string
}

// New returns a Postgres-backed SessionStore writing to table (default
// "webauth_sessions" when empty). table must be a plain lowercase SQL
// identifier matching [a-z_][a-z0-9_]{0,62}.
func New(pool *pgxpool.Pool, table string) (*Store, error) {
	if pool == nil {
		return nil, errors.New("pgstore: pool is required")
	}
	if table == "" {
		table = DefaultTable
	}
	if !validTable(table) {
		return nil, fmt.Errorf("pgstore: invalid table name %q", table)
	}
	return &Store{pool: pool, table: table}, nil
}

func validTable(table string) bool {
	if len(table) == 0 || len(table) > 63 {
		return false
	}
	for i := 0; i < len(table); i++ {
		c := table[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

// Schema returns the idempotent SQL DDL that creates the sessions table and
// its expiry index. An empty table defaults to DefaultTable. It panics if
// table is not a plain SQL identifier matching [a-z_][a-z0-9_]{0,62}.
func Schema(table string) string {
	if table == "" {
		table = DefaultTable
	}
	if !validTable(table) {
		panic(fmt.Sprintf("pgstore: invalid table name %q", table))
	}
	return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	id text primary key,
	issuer text not null,
	subject text not null,
	email text not null,
	name text not null default '',
	created_at timestamptz not null,
	expires_at timestamptz not null
);

CREATE INDEX IF NOT EXISTS %s_expires_at_idx
	ON %s (expires_at);

ALTER TABLE %s ADD COLUMN IF NOT EXISTS sid text not null default '';

CREATE INDEX IF NOT EXISTS %s_sid_idx
	ON %s (issuer, sid) WHERE sid <> '';

CREATE INDEX IF NOT EXISTS %s_subject_idx
	ON %s (issuer, subject);
`, table, table, table, table, table, table, table, table)
}

// Migrate creates the sessions table and index if they do not already exist.
// It is idempotent.
func (s *Store) Migrate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, Schema(s.table))
	return err
}

// Get returns the live session for id, or nil, nil when absent or expired.
func (s *Store) Get(ctx context.Context, id string) (*webauth.Session, error) {
	if id == "" {
		return nil, nil
	}
	var sess webauth.Session
	query := fmt.Sprintf(
		`SELECT `+columns+` FROM %s WHERE id = $1 AND expires_at > now()`,
		s.table,
	)
	err := scan(s.pool.QueryRow(ctx, query, id), &sess)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

// Put inserts or replaces sess in the sessions table.
func (s *Store) Put(ctx context.Context, sess *webauth.Session) error {
	if sess == nil || sess.ID == "" {
		return errors.New("pgstore: session with non-empty ID is required")
	}
	query := fmt.Sprintf(`INSERT INTO %s (`+columns+`)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (id) DO UPDATE SET
	issuer = EXCLUDED.issuer,
	subject = EXCLUDED.subject,
	email = EXCLUDED.email,
	name = EXCLUDED.name,
	sid = EXCLUDED.sid,
	created_at = EXCLUDED.created_at,
	expires_at = EXCLUDED.expires_at`, s.table)
	_, err := s.pool.Exec(ctx, query,
		sess.ID,
		sess.Identity.Issuer,
		sess.Identity.Subject,
		sess.Identity.Email,
		sess.Identity.Name,
		sess.Identity.SID,
		sess.Created.UTC(),
		sess.Expires.UTC(),
	)
	return err
}

// Delete removes the session for id and returns it, or nil, nil if absent.
func (s *Store) Delete(ctx context.Context, id string) (*webauth.Session, error) {
	if id == "" {
		return nil, nil
	}
	var sess webauth.Session
	query := fmt.Sprintf(
		`DELETE FROM %s WHERE id = $1 RETURNING `+columns,
		s.table,
	)
	err := scan(s.pool.QueryRow(ctx, query, id), &sess)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

// DeleteExpired removes all sessions whose expires_at is at or before now.
func (s *Store) DeleteExpired(ctx context.Context, now time.Time) error {
	query := fmt.Sprintf(`DELETE FROM %s WHERE expires_at <= $1`, s.table)
	_, err := s.pool.Exec(ctx, query, now.UTC())
	return err
}

const columns = `id, issuer, subject, email, name, sid, created_at, expires_at`

func scan(row pgx.Row, sess *webauth.Session) error {
	err := row.Scan(&sess.ID, &sess.Identity.Issuer, &sess.Identity.Subject, &sess.Identity.Email,
		&sess.Identity.Name, &sess.Identity.SID, &sess.Created, &sess.Expires)
	sess.Created = sess.Created.UTC()
	sess.Expires = sess.Expires.UTC()
	return err
}

// EndSessions removes the sessions a back-channel logout names and returns
// them, by the rule of webauth.EndsSession: with sid set, those of issuer
// whose sid is sid (and whose subject is sub, when sub is set); with sid
// empty, every session of (issuer, sub). It ends nothing when both are
// empty. Use it as Hooks.BackchannelLogout.
func (s *Store) EndSessions(ctx context.Context, issuer, sub, sid string) ([]*webauth.Session, error) {
	var query string
	var args []any
	switch {
	case sid != "":
		query = fmt.Sprintf(`DELETE FROM %s WHERE issuer = $1 AND sid = $2 AND ($3 = '' OR subject = $3) RETURNING `+columns, s.table)
		args = []any{issuer, sid, sub}
	case sub != "":
		query = fmt.Sprintf(`DELETE FROM %s WHERE issuer = $1 AND subject = $2 RETURNING `+columns, s.table)
		args = []any{issuer, sub}
	default:
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ended []*webauth.Session
	for rows.Next() {
		var sess webauth.Session
		if err := scan(rows, &sess); err != nil {
			return nil, err
		}
		ended = append(ended, &sess)
	}
	return ended, rows.Err()
}
