package vmess_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"hash/crc64"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	. "github.com/xtls/xray-core/proxy/vmess"
)

func newSeedTestUser(i int) *protocol.MemoryUser {
	id := uuid.New()
	return &protocol.MemoryUser{
		Email:   fmt.Sprintf("u%d@test", i),
		Account: toAccount(&Account{Id: id.String()}),
	}
}

// referenceSeed recomputes the behavior seed the way Add does, from the users alone.
func referenceSeed(users []*protocol.MemoryUser) uint64 {
	var seed uint64
	for _, u := range users {
		h := hmac.New(sha256.New, []byte("VMESSBSKDF"))
		h.Write(u.Account.(*MemoryAccount).ID.Bytes())
		seed = crc64.Update(seed, crc64.MakeTable(crc64.ECMA), h.Sum(nil))
	}
	return seed
}

func TestBehaviorSeedUnchangedSemantics(t *testing.T) {
	v := NewTimedUserValidator()
	var users []*protocol.MemoryUser
	for i := 0; i < 50; i++ {
		u := newSeedTestUser(i)
		users = append(users, u)
		if err := v.Add(u); err != nil {
			t.Fatal(err)
		}
	}
	want := referenceSeed(users)

	if got := v.GetBehaviorSeed(); got != want {
		t.Fatalf("first call: got %d want %d", got, want)
	}
	// Frozen after first use: later Add/Remove must not move it.
	for i := 50; i < 80; i++ {
		if err := v.Add(newSeedTestUser(i)); err != nil {
			t.Fatal(err)
		}
	}
	v.Remove(users[3].Email)
	for i := 0; i < 1000; i++ {
		if got := v.GetBehaviorSeed(); got != want {
			t.Fatalf("call %d after fuse: got %d want %d", i, got, want)
		}
	}
}

func TestBehaviorSeedEmptyValidator(t *testing.T) {
	v := NewTimedUserValidator()
	first := v.GetBehaviorSeed()
	if first == 0 {
		t.Skip("rolled a zero seed (1 in 2^64); nothing to compare")
	}
	if err := v.Add(newSeedTestUser(0)); err != nil {
		t.Fatal(err)
	}
	if got := v.GetBehaviorSeed(); got != first {
		t.Fatalf("seed moved after fuse: %d -> %d", first, got)
	}
}

// Many handshakes, lookups and user add/remove calls at once: every caller must see the
// same seed, and (under -race) there must be no data race.
func TestBehaviorSeedConcurrent(t *testing.T) {
	v := NewTimedUserValidator()
	for i := 0; i < 200; i++ {
		if err := v.Add(newSeedTestUser(i)); err != nil {
			t.Fatal(err)
		}
	}
	const workers = 64
	seeds := make([]uint64, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			var hash [16]byte
			for i := 0; i < 300; i++ {
				s := v.GetBehaviorSeed()
				if seeds[w] == 0 {
					seeds[w] = s
				} else if seeds[w] != s {
					t.Errorf("worker %d saw seed change %d -> %d", w, seeds[w], s)
					return
				}
				hash[0], hash[1] = byte(w), byte(i)
				v.GetAEAD(hash[:]) // full scan, no match
				if w%8 == 0 {
					u := newSeedTestUser(100000 + w*1000 + i)
					v.Add(u)
					v.Remove(u.Email)
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	for w := 1; w < workers; w++ {
		if seeds[w] != seeds[0] {
			t.Fatalf("worker %d seed %d != worker 0 seed %d", w, seeds[w], seeds[0])
		}
	}
}
