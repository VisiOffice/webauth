package webauth_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VisiOffice/webauth"
)

func TestMemoryStoreOperations(t *testing.T) {
	ctx := context.Background()
	store := webauth.NewMemoryStore()

	now := time.Now().UTC().Truncate(time.Second)
	live := &webauth.Session{
		ID:       "id-live",
		Identity: webauth.Identity{Issuer: "https://grid.example", Subject: "sub-1", Email: "a@example.test", Name: "Alice"},
		Created:  now,
		Expires:  now.Add(time.Hour),
	}
	expired := &webauth.Session{
		ID:       "id-expired",
		Identity: webauth.Identity{Issuer: "https://grid.example", Subject: "sub-2", Email: "b@example.test", Name: "Bob"},
		Created:  now.Add(-2 * time.Hour),
		Expires:  now.Add(-time.Minute),
	}

	if err := store.Put(ctx, live); err != nil {
		t.Fatalf("Put live: %v", err)
	}
	if err := store.Put(ctx, expired); err != nil {
		t.Fatalf("Put expired: %v", err)
	}

	got, err := store.Get(ctx, live.ID)
	if err != nil || got == nil || got.Identity != live.Identity {
		t.Fatalf("Get live = %+v, %v", got, err)
	}
	// Mutating the returned copy must not affect the stored session.
	got.Identity.Email = "mutated@example.test"
	got2, err := store.Get(ctx, live.ID)
	if err != nil || got2 == nil || got2.Identity.Email != live.Identity.Email {
		t.Fatalf("stored session was mutated: %+v, %v", got2, err)
	}

	if gotExp, err := store.Get(ctx, expired.ID); err != nil || gotExp != nil {
		t.Fatalf("Get expired = %+v, %v, want nil, nil", gotExp, err)
	}

	// Re-insert expired and sweep.
	if err := store.Put(ctx, expired); err != nil {
		t.Fatalf("Put expired: %v", err)
	}
	if err := store.DeleteExpired(ctx, now); err != nil {
		t.Fatalf("DeleteExpired: %v", err)
	}
	if delExp, err := store.Delete(ctx, expired.ID); err != nil || delExp != nil {
		t.Fatalf("Delete after sweep = %+v, %v, want nil, nil", delExp, err)
	}

	removed, err := store.Delete(ctx, live.ID)
	if err != nil || removed == nil || removed.ID != live.ID {
		t.Fatalf("Delete live = %+v, %v", removed, err)
	}
	if again, err := store.Delete(ctx, live.ID); err != nil || again != nil {
		t.Fatalf("second Delete = %+v, %v, want nil, nil", again, err)
	}
}

type failingStore struct {
	mu      sync.Mutex
	inner   webauth.SessionStore
	getErr  error
	putErr  error
	delErr  error
	gets    int
	deletes int
}

func (f *failingStore) Get(ctx context.Context, id string) (*webauth.Session, error) {
	f.mu.Lock()
	f.gets++
	err := f.getErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.inner.Get(ctx, id)
}

func (f *failingStore) Put(ctx context.Context, s *webauth.Session) error {
	f.mu.Lock()
	err := f.putErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.inner.Put(ctx, s)
}

func (f *failingStore) Delete(ctx context.Context, id string) (*webauth.Session, error) {
	f.mu.Lock()
	f.deletes++
	err := f.delErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.inner.Delete(ctx, id)
}

func (f *failingStore) DeleteExpired(ctx context.Context, now time.Time) error {
	return f.inner.DeleteExpired(ctx, now)
}

func TestStoreErrorsLogAndTreatAsSignedOut(t *testing.T) {
	fs := &failingStore{inner: webauth.NewMemoryStore()}
	h := start(t, func(c *webauth.Config) {
		c.Sessions = fs
		c.ValidCache = -1 // bypass cache so Get error is observed immediately
	})
	t.Cleanup(h.auth.Close)

	b := h.browser()
	b.signIn("/auth/login", "alice")
	me := b.get("/me")
	expectStatus(t, "/me before error", me, 200)
	id := fmt.Sprint(me.fields["id"])

	// Inject Get failure: Current and Valid treat as signed out and log.
	fs.mu.Lock()
	fs.getErr = errors.New("db down")
	fs.mu.Unlock()

	if b.signedIn() {
		t.Fatal("Current reported signed in when store errored")
	}
	if h.auth.Valid(id) {
		t.Fatal("Valid reported true when store errored")
	}

	h.mu.Lock()
	logs := append([]string(nil), h.failures...)
	h.mu.Unlock()
	if len(logs) < 2 {
		t.Fatalf("expected at least 2 logged store errors, got %q", logs)
	}
	for _, line := range logs {
		if !strings.Contains(line, "db down") {
			t.Fatalf("expected store error in log, got %q", line)
		}
	}

	// Inject Delete failure: SessionEnded must NOT run.
	fs.mu.Lock()
	fs.getErr = nil
	fs.delErr = errors.New("delete boom")
	fs.mu.Unlock()
	expectStatus(t, "logout during delete error", b.post(webauth.LogoutPath), 204)
	h.mu.Lock()
	endedCount := len(h.ended)
	h.mu.Unlock()
	if endedCount != 0 {
		t.Fatalf("SessionEnded ran despite Delete error: %v", h.ended)
	}

	// Inject Put failure: sign-in fails cleanly without setting a session.
	fs.mu.Lock()
	fs.delErr = nil
	fs.putErr = errors.New("put boom")
	fs.mu.Unlock()
	b2 := h.browser()
	if loc := b2.signIn("/auth/login", "bob"); loc != webauth.FailedPath {
		t.Fatalf("sign-in during Put error landed on %q, want %q", loc, webauth.FailedPath)
	}
	if b2.signedIn() {
		t.Fatal("sign-in created session despite Put error")
	}
}

func TestValidCache(t *testing.T) {
	t.Run("logout-and-external-delete", func(t *testing.T) {
		store := &failingStore{inner: webauth.NewMemoryStore()}
		h := start(t, func(c *webauth.Config) {
			c.Sessions = store
			c.ValidCache = 5 * time.Second
		})
		t.Cleanup(h.auth.Close)

		// 1. Logout on the same Auth clears the cache immediately.
		b1 := h.browser()
		b1.signIn("/auth/login", "alice")
		id1 := fmt.Sprint(b1.get("/me").fields["id"])

		if !h.auth.Valid(id1) {
			t.Fatal("expected id1 valid")
		}
		store.mu.Lock()
		getsAfterFirst := store.gets
		store.mu.Unlock()
		// Second call within ValidCache hits the cache, not the store.
		if !h.auth.Valid(id1) {
			t.Fatal("expected cached id1 valid")
		}
		store.mu.Lock()
		getsAfterSecond := store.gets
		store.mu.Unlock()
		if getsAfterSecond != getsAfterFirst {
			t.Fatalf("Valid did not use cache: gets %d -> %d", getsAfterFirst, getsAfterSecond)
		}

		expectStatus(t, "logout", b1.post(webauth.LogoutPath), 204)
		if h.auth.Valid(id1) {
			t.Fatal("logout on same Auth did not invalidate Valid cache immediately")
		}

		// 2. Delete made directly in the store takes effect within ValidCache.
		b2 := h.browser()
		b2.signIn("/auth/login", "bob")
		id2 := fmt.Sprint(b2.get("/me").fields["id"])
		if !h.auth.Valid(id2) {
			t.Fatal("expected id2 valid")
		}
		removed, err := store.Delete(context.Background(), id2)
		if err != nil || removed == nil {
			t.Fatalf("direct store Delete: %+v, %v", removed, err)
		}
		// Still valid while within cache TTL.
		h.clock.advance(4 * time.Second)
		if !h.auth.Valid(id2) {
			t.Fatal("expected cached id2 still valid before cache TTL expires")
		}
		// Once cache TTL passes, Valid sees the deletion.
		h.clock.advance(2 * time.Second)
		if h.auth.Valid(id2) {
			t.Fatal("expected id2 invalid after cache TTL elapsed")
		}
	})

	t.Run("negative-disables-cache", func(t *testing.T) {
		store := webauth.NewMemoryStore()
		h := start(t, func(c *webauth.Config) {
			c.Sessions = store
			c.ValidCache = -1
		})
		t.Cleanup(h.auth.Close)

		b := h.browser()
		b.signIn("/auth/login", "alice")
		id := fmt.Sprint(b.get("/me").fields["id"])
		if !h.auth.Valid(id) {
			t.Fatal("expected valid")
		}
		if _, err := store.Delete(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		if h.auth.Valid(id) {
			t.Fatal("expected immediate invalidation when ValidCache < 0")
		}
	})
}

func TestCloseIsSafe(t *testing.T) {
	// Zero-value Auth whose timer never started.
	var zero webauth.Auth
	zero.Close()
	zero.Close()

	// Nil pointer.
	var nilAuth *webauth.Auth
	nilAuth.Close()

	// Normal Auth closed multiple times.
	h := start(t)
	h.auth.Close()
	h.auth.Close()
}
