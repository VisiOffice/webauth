package pgstore_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/webauth"
	"github.com/VisiOffice/webauth/fixture"
	"github.com/VisiOffice/webauth/pgstore"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	pgOnce    sync.Once
	pgURL     string
	pgSkipMsg string
	pgErr     error
	pgCleanup func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	if pgCleanup != nil {
		pgCleanup()
	}
	os.Exit(code)
}

// startTestPostgres returns a Postgres connection URL backed by a real local
// PostgreSQL server. If WEBAUTH_TEST_DATABASE_URL is set, it uses that;
// otherwise it initializes a temporary cluster on a free loopback port.
// Without either it skips unless CI is set, in which case it fails.
func startTestPostgres(t *testing.T) string {
	t.Helper()
	if envURL := os.Getenv("WEBAUTH_TEST_DATABASE_URL"); envURL != "" {
		return envURL
	}
	pgOnce.Do(func() {
		initdbPath, err := exec.LookPath("initdb")
		if err != nil {
			pgSkipMsg = "initdb not installed and WEBAUTH_TEST_DATABASE_URL not set"
			return
		}
		pgCtlPath, err := exec.LookPath("pg_ctl")
		if err != nil {
			pgSkipMsg = "pg_ctl not installed and WEBAUTH_TEST_DATABASE_URL not set"
			return
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			pgErr = fmt.Errorf("pick free port for postgres: %w", err)
			return
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		dir, err := os.MkdirTemp("", "webauth-pgtest-*")
		if err != nil {
			pgErr = fmt.Errorf("create temp dir for postgres: %w", err)
			return
		}
		dataDir := filepath.Join(dir, "pgdata")
		logFile := filepath.Join(dir, "pg.log")

		initCmd := exec.Command(initdbPath, "-D", dataDir, "--auth=trust", "--no-locale", "--encoding=UTF8")
		if out, err := initCmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			pgErr = fmt.Errorf("initdb failed: %w\n%s", err, out)
			return
		}

		opts := fmt.Sprintf("-k %s -h 127.0.0.1 -p %d", dir, port)
		startCmd := exec.Command(pgCtlPath, "-D", dataDir, "-o", opts, "-l", logFile, "start")
		if out, err := startCmd.CombinedOutput(); err != nil {
			logBytes, _ := os.ReadFile(logFile)
			_ = os.RemoveAll(dir)
			pgErr = fmt.Errorf("pg_ctl start failed: %w\n%s\nlog:\n%s", err, out, logBytes)
			return
		}

		pgCleanup = func() {
			stopCmd := exec.Command(pgCtlPath, "-D", dataDir, "-m", "fast", "stop")
			_ = stopCmd.Run()
			_ = os.RemoveAll(dir)
		}
		pgURL = fmt.Sprintf("postgres://127.0.0.1:%d/postgres?sslmode=disable", port)
	})
	if pgSkipMsg != "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI is set but Postgres is unavailable: %s", pgSkipMsg)
		}
		t.Skip(pgSkipMsg)
	}
	if pgErr != nil {
		t.Fatal(pgErr)
	}
	return pgURL
}

func openTestPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dbURL := startTestPostgres(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("pool.Ping: %v", err)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	table := "webauth_test_" + hex.EncodeToString(b[:])
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP TABLE IF EXISTS %s", table))
		pool.Close()
	})
	return pool, table
}

func TestTableNameValidation(t *testing.T) {
	pool, _ := openTestPool(t)

	// Empty defaults to webauth_sessions.
	if _, err := pgstore.New(pool, ""); err != nil {
		t.Fatalf("empty table name refused: %v", err)
	}
	if !strings.Contains(pgstore.Schema(""), "CREATE TABLE IF NOT EXISTS webauth_sessions") {
		t.Fatalf("Schema(\"\") did not default to webauth_sessions: %s", pgstore.Schema(""))
	}

	// Nil pool refused.
	if _, err := pgstore.New(nil, "good_name"); err == nil {
		t.Fatal("nil pool was accepted")
	}

	// Valid edge cases.
	for _, good := range []string{"a", "_sessions", "s1_2", strings.Repeat("a", 63)} {
		if _, err := pgstore.New(pool, good); err != nil {
			t.Errorf("valid table name %q refused: %v", good, err)
		}
	}

	// Bad table names refused.
	badNames := []string{
		"Sessions",
		"1sessions",
		"my-sessions",
		"public.sessions",
		"sessions; DROP TABLE users;--",
		"sessions name",
		`"sessions"`,
		strings.Repeat("a", 64),
	}
	for _, bad := range badNames {
		if _, err := pgstore.New(pool, bad); err == nil {
			t.Errorf("bad table name %q was accepted by New", bad)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("bad table name %q did not panic in Schema", bad)
				}
			}()
			_ = pgstore.Schema(bad)
		}()
	}
}

func TestStoreCRUDExpirySweepAndMigrateTwice(t *testing.T) {
	ctx := context.Background()
	pool, table := openTestPool(t)

	store, err := pgstore.New(pool, table)
	if err != nil {
		t.Fatalf("pgstore.New: %v", err)
	}
	// Migrate twice must be idempotent.
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	live := &webauth.Session{
		ID: "hash-live-1",
		Identity: webauth.Identity{
			Issuer:  "https://app.visigrid.app",
			Subject: "sub-alice-1",
			Email:   "alice@example.test",
			Name:    "Alice Example",
		},
		Created: now,
		Expires: now.Add(time.Hour),
	}
	expired := &webauth.Session{
		ID: "hash-expired-1",
		Identity: webauth.Identity{
			Issuer:  "https://app.visigrid.app",
			Subject: "sub-bob-1",
			Email:   "bob@example.test",
			Name:    "Bob Example",
		},
		Created: now.Add(-2 * time.Hour),
		Expires: now.Add(-time.Minute),
	}

	if err := store.Put(ctx, live); err != nil {
		t.Fatalf("Put live: %v", err)
	}
	if err := store.Put(ctx, expired); err != nil {
		t.Fatalf("Put expired: %v", err)
	}

	// Get returns live session with matching fields.
	got, err := store.Get(ctx, live.ID)
	if err != nil || got == nil {
		t.Fatalf("Get live = %+v, %v", got, err)
	}
	if got.ID != live.ID || got.Identity != live.Identity || !got.Created.Equal(live.Created) || !got.Expires.Equal(live.Expires) {
		t.Fatalf("Get live mismatch: got %+v, want %+v", got, live)
	}

	// Absent ID returns nil, nil.
	if absent, err := store.Get(ctx, "does-not-exist"); err != nil || absent != nil {
		t.Fatalf("Get absent = %+v, %v, want nil, nil", absent, err)
	}

	// Expired session is not returned by Get (filtered by expires_at > now()).
	if gotExp, err := store.Get(ctx, expired.ID); err != nil || gotExp != nil {
		t.Fatalf("Get expired = %+v, %v, want nil, nil", gotExp, err)
	}

	// Verify expired row is still in table before sweep, then swept by DeleteExpired.
	var countBefore int
	if err := pool.QueryRow(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id = $1", table), expired.ID).Scan(&countBefore); err != nil {
		t.Fatal(err)
	}
	if countBefore != 1 {
		t.Fatalf("expected expired row in table before sweep, count=%d", countBefore)
	}
	if err := store.DeleteExpired(ctx, time.Now()); err != nil {
		t.Fatalf("DeleteExpired: %v", err)
	}
	var countAfter int
	if err := pool.QueryRow(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id = $1", table), expired.ID).Scan(&countAfter); err != nil {
		t.Fatal(err)
	}
	if countAfter != 0 {
		t.Fatalf("DeleteExpired did not remove expired row, count=%d", countAfter)
	}

	// Live session survived sweep; Delete removes and returns it via RETURNING.
	removed, err := store.Delete(ctx, live.ID)
	if err != nil || removed == nil {
		t.Fatalf("Delete live = %+v, %v", removed, err)
	}
	if removed.ID != live.ID || removed.Identity != live.Identity {
		t.Fatalf("Delete returned %+v, want %+v", removed, live)
	}
	// Second delete returns nil, nil.
	if again, err := store.Delete(ctx, live.ID); err != nil || again != nil {
		t.Fatalf("second Delete = %+v, %v, want nil, nil", again, err)
	}
}

func TestSessionSurvivesAuthRestart(t *testing.T) {
	ctx := context.Background()
	pool, table := openTestPool(t)

	store1, err := pgstore.New(pool, table)
	if err != nil {
		t.Fatalf("pgstore.New: %v", err)
	}
	if err := store1.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	const (
		clientID = "vgc_pgstore_test"
		secret   = "pgstore-test-secret"
	)

	var issuerHandler http.Handler = http.NotFoundHandler()
	issuerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuerHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(issuerSrv.Close)

	iss, err := fixture.New(issuerSrv.URL, fixture.Client{ID: clientID, Secret: secret}, map[string]fixture.User{
		"alice": {Subject: "sub-alice-pg", Email: "alice@example.test", Name: "Alice PG", EmailVerified: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	issuerHandler = iss

	var appHandler http.Handler = http.NotFoundHandler()
	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(appSrv.Close)
	iss.SetRedirectURI(appSrv.URL + webauth.CallbackPath)

	mountAuth := func(store webauth.SessionStore) *webauth.Auth {
		auth, err := webauth.New(ctx, webauth.Config{
			Issuer:       issuerSrv.URL,
			ClientID:     clientID,
			ClientSecret: secret,
			PublicOrigin: appSrv.URL,
			SessionTTL:   time.Hour,
			Sessions:     store,
		}, webauth.Hooks{})
		if err != nil {
			t.Fatalf("webauth.New: %v", err)
		}
		t.Cleanup(auth.Close)
		mux := http.NewServeMux()
		auth.Routes(mux)
		mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
			s, ok := auth.Current(r)
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			webauth.WriteJSON(w, http.StatusOK, map[string]string{
				"id":      s.ID,
				"issuer":  s.Identity.Issuer,
				"subject": s.Identity.Subject,
				"email":   s.Identity.Email,
			})
		})
		appHandler = mux
		return auth
	}

	// First server instance: sign in.
	auth1 := mountAuth(store1)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	r1, err := client.Get(appSrv.URL + webauth.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	r2, err := client.Get(r1.Header.Get("Location") + "&login_hint=alice")
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	r3, err := client.Get(r2.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusSeeOther || r3.Header.Get("Location") != "/" {
		t.Fatalf("callback = %d %q", r3.StatusCode, r3.Header.Get("Location"))
	}

	// Verify the raw cookie value is NOT stored in Postgres.
	u, _ := url.Parse(appSrv.URL)
	var rawCookie string
	for _, c := range jar.Cookies(u) {
		if c.Name == "visi_session" {
			rawCookie = c.Value
		}
	}
	if rawCookie == "" {
		t.Fatal("missing session cookie")
	}
	var rawCount int
	if err := pool.QueryRow(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE id = $1", table), rawCookie).Scan(&rawCount); err != nil {
		t.Fatal(err)
	}
	if rawCount != 0 {
		t.Fatal("raw cookie value was stored directly in id column")
	}

	// Shut down first Auth and construct a brand-new Auth on a fresh Store instance (a restart).
	auth1.Close()
	store2, err := pgstore.New(pool, table)
	if err != nil {
		t.Fatal(err)
	}
	auth2 := mountAuth(store2)

	// The existing browser cookie must still be signed in on the new Auth.
	meResp, err := client.Get(appSrv.URL + "/me")
	if err != nil {
		t.Fatal(err)
	}
	defer meResp.Body.Close()
	raw, _ := io.ReadAll(meResp.Body)
	if meResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /me after restart = %d: %s", meResp.StatusCode, raw)
	}
	var me map[string]string
	if err := json.Unmarshal(raw, &me); err != nil {
		t.Fatal(err)
	}
	if me["subject"] != "sub-alice-pg" || me["email"] != "alice@example.test" || me["issuer"] != issuerSrv.URL {
		t.Fatalf("unexpected identity after restart: %v", me)
	}
	if !auth2.Valid(me["id"]) {
		t.Fatal("session not Valid on restarted Auth")
	}
}

func TestEndSessionsAndUpgradeFromTableWithoutSID(t *testing.T) {
	pool, table := openTestPool(t)
	ctx := context.Background()
	// A table as v0.4.0 created it, with one live session and no sid column.
	if _, err := pool.Exec(ctx, fmt.Sprintf(`CREATE TABLE %s (
	id text primary key, issuer text not null, subject text not null, email text not null,
	name text not null default '', created_at timestamptz not null, expires_at timestamptz not null)`, table)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := pool.Exec(ctx, fmt.Sprintf(`INSERT INTO %s VALUES ('old', 'iss', 'alice', 'a@x', '', $1, $2)`, table), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	store, err := pgstore.New(pool, table)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrating a table without sid: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	old, err := store.Get(ctx, "old")
	if err != nil || old == nil || old.SID != "" {
		t.Fatalf("pre-upgrade session after migrate: %+v %v", old, err)
	}
	put := func(id, issuer, subject, sid string) {
		t.Helper()
		if err := store.Put(ctx, &webauth.Session{ID: id, Identity: webauth.Identity{Issuer: issuer, Subject: subject, Email: subject + "@x"}, SID: sid, Created: now, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	put("a1", "iss", "alice", "s1")
	put("a2", "iss", "alice", "s2")
	put("a3", "iss", "alice", "s1")
	put("b1", "iss", "bob", "s3")
	put("x1", "other-iss", "alice", "s1")
	if got, _ := store.Get(ctx, "a1"); got == nil || got.SID != "s1" {
		t.Fatalf("sid not stored: %+v", got)
	}

	ids := func(ss []*webauth.Session) string {
		var out []string
		for _, s := range ss {
			out = append(out, s.ID)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	ended, err := store.EndSessions(ctx, "iss", "bob", "s1")
	if err != nil || len(ended) != 0 {
		t.Fatalf("sid s1 with sub bob ended %v %v", ids(ended), err)
	}
	ended, err = store.EndSessions(ctx, "iss", "alice", "s1")
	if err != nil || ids(ended) != "a1,a3" || ended[0].SID != "s1" {
		t.Fatalf("sid s1 ended %q %v", ids(ended), err)
	}
	ended, err = store.EndSessions(ctx, "iss", "alice", "")
	if err != nil || ids(ended) != "a2,old" {
		t.Fatalf("no-sid alice ended %q %v", ids(ended), err)
	}
	for _, id := range []string{"b1", "x1"} {
		if s, _ := store.Get(ctx, id); s == nil {
			t.Fatalf("%s was ended", id)
		}
	}
	if ended, err := store.EndSessions(ctx, "iss", "", ""); err != nil || len(ended) != 0 {
		t.Fatalf("empty subject and sid ended %v %v", ids(ended), err)
	}
}
