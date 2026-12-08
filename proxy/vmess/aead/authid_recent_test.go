package aead

import (
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
)

func recentTestKeys(n int) [][16]byte {
	keys := make([][16]byte, n)
	for i := range keys {
		common.Must2(rand.Read(keys[i][:]))
	}
	return keys
}

func withRecentMax(t testing.TB, max int) {
	old := RecentUsersMax
	RecentUsersMax = max
	t.Cleanup(func() { RecentUsersMax = old })
}

// The recent list must never change the answer: replay the same mixed stream of valid,
// unknown and replayed AuthIDs through a holder with the list and one without.
func TestRecentMatchesFullScan(t *testing.T) {
	const users = 400
	keys := recentTestKeys(users)
	stranger := recentTestKeys(20)

	build := func() *AuthIDDecoderHolder {
		h := NewAuthIDDecoderHolder()
		for i, k := range keys {
			h.AddUser(k, fmt.Sprintf("user-%d", i))
		}
		return h
	}

	for _, max := range []int{4096, 16, 1} {
		t.Run(fmt.Sprintf("max=%d", max), func(t *testing.T) {
			withRecentMax(t, max)
			with := build()
			RecentUsersMax = 0
			without := build()
			RecentUsersMax = max

			rng := mrand.New(mrand.NewSource(int64(max)))
			now := time.Now().Unix()
			var last [16]byte
			for i := 0; i < 6000; i++ {
				var id [16]byte
				switch r := rng.Intn(100); {
				case r < 70: // a small active set reconnecting, like production
					id = CreateAuthID(keys[rng.Intn(40)][:], now)
				case r < 85: // any configured user
					id = CreateAuthID(keys[rng.Intn(users)][:], now)
				case r < 93: // not a configured user
					id = CreateAuthID(stranger[rng.Intn(len(stranger))][:], now)
				case r < 97: // garbage
					common.Must2(rand.Read(id[:]))
				default: // replay of the previous AuthID
					id = last
				}
				last = id

				RecentUsersMax = 0
				wantTicket, wantErr := without.Match(id)
				RecentUsersMax = max
				gotTicket, gotErr := with.Match(id)
				if gotTicket != wantTicket || gotErr != wantErr {
					t.Fatalf("step %d: with list (%v, %v), full scan (%v, %v)", i, gotTicket, gotErr, wantTicket, wantErr)
				}
			}
			if n := len(with.recent.load()); n == 0 || n > max {
				t.Fatalf("recent list size %d, want 1..%d", n, max)
			}
			if n := len(without.recent.load()); n != 0 {
				t.Fatalf("disabled list has %d entries", n)
			}
		})
	}
}

// A removed user must stop matching at once, even if they were in the recent list, and a
// re-added key must return the new ticket.
func TestRecentRemoveAndReplace(t *testing.T) {
	withRecentMax(t, 4096)
	keys := recentTestKeys(50)
	h := NewAuthIDDecoderHolder()
	for i, k := range keys {
		h.AddUser(k, fmt.Sprintf("user-%d", i))
	}
	now := time.Now().Unix()

	for round := 0; round < 3; round++ { // make sure user 7 is in the recent list
		if ticket, err := h.Match(CreateAuthID(keys[7][:], now)); err != nil || ticket != "user-7" {
			t.Fatalf("before remove: (%v, %v)", ticket, err)
		}
	}
	if len(h.recent.load()) != 1 {
		t.Fatalf("recent list size %d, want 1", len(h.recent.load()))
	}

	h.RemoveUser(keys[7])
	if len(h.recent.load()) != 0 {
		t.Fatal("removed user still in recent list")
	}
	if ticket, err := h.Match(CreateAuthID(keys[7][:], now)); err != ErrNotFound {
		t.Fatalf("after remove: (%v, %v), want ErrNotFound", ticket, err)
	}

	// Replace a listed user's ticket by re-adding the same key.
	if _, err := h.Match(CreateAuthID(keys[9][:], now)); err != nil {
		t.Fatal(err)
	}
	h.AddUser(keys[9], "user-9-new")
	if ticket, err := h.Match(CreateAuthID(keys[9][:], now)); err != nil || ticket != "user-9-new" {
		t.Fatalf("after replace: (%v, %v), want user-9-new", ticket, err)
	}

	// Removing a user that was never listed, or does not exist, is harmless.
	h.RemoveUser(keys[11])
	var unknown [16]byte
	h.RemoveUser(unknown)
	if ticket, err := h.Match(CreateAuthID(keys[12][:], now)); err != nil || ticket != "user-12" {
		t.Fatalf("unrelated user: (%v, %v)", ticket, err)
	}
}

// Same locking discipline as TimedUserValidator: Match under a shared lock from many
// goroutines, AddUser/RemoveUser under the exclusive lock. Every Match must return the
// right ticket, and a user must not match after RemoveUser returned.
func TestRecentConcurrent(t *testing.T) {
	withRecentMax(t, 64) // small, so eviction happens too
	const users = 300
	keys := recentTestKeys(users)
	h := NewAuthIDDecoderHolder()
	var lock sync.RWMutex
	for i, k := range keys {
		h.AddUser(k, i)
	}
	removed := make([]bool, users) // guarded by lock
	now := time.Now().Unix()

	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := mrand.New(mrand.NewSource(int64(w)))
			for i := 0; i < 2000; i++ {
				u := rng.Intn(users)
				id := CreateAuthID(keys[u][:], now)
				lock.RLock()
				ticket, err := h.Match(id)
				gone := removed[u]
				lock.RUnlock()
				switch {
				case gone && err != ErrNotFound:
					t.Errorf("removed user %d matched: (%v, %v)", u, ticket, err)
					return
				case !gone && (err != nil || ticket != u):
					t.Errorf("user %d: (%v, %v)", u, ticket, err)
					return
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		rng := mrand.New(mrand.NewSource(99))
		for i := 0; i < 400; i++ {
			u := rng.Intn(users)
			lock.Lock()
			if removed[u] {
				h.AddUser(keys[u], u)
			} else {
				h.RemoveUser(keys[u])
			}
			removed[u] = !removed[u]
			lock.Unlock()
		}
	}()
	wg.Wait()
}

func BenchmarkMatch26kUsers(b *testing.B) {
	const users = 26000
	const active = 600
	keys := recentTestKeys(users)
	for _, max := range []int{0, 4096} {
		b.Run(fmt.Sprintf("recentMax=%d", max), func(b *testing.B) {
			withRecentMax(b, max)
			h := NewAuthIDDecoderHolder()
			for i, k := range keys {
				h.AddUser(k, i)
			}
			now := time.Now().Unix()
			ids := make([][16]byte, b.N)
			for i := range ids {
				ids[i] = CreateAuthID(keys[i%active][:], now)
			}
			for i := 0; i < active; i++ { // steady state: every active user has connected once
				common.Must2(h.Match(CreateAuthID(keys[i][:], now)))
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := h.Match(ids[i]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
