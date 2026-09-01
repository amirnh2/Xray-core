package outbound

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport"
)

type stubHandler struct{ tag string }

func (h *stubHandler) Tag() string                                        { return h.tag }
func (h *stubHandler) Dispatch(ctx context.Context, link *transport.Link) {}
func (h *stubHandler) Start() error                                       { return nil }
func (h *stubHandler) Close() error                                       { return nil }
func (h *stubHandler) SenderSettings() *serial.TypedMessage               { return nil }
func (h *stubHandler) ProxySettings() *serial.TypedMessage                { return nil }

func forceWarm(r *hostRankRegistry) {
	r.mu.Lock()
	r.lastChange = time.Now().Add(-2 * hostRankWarmupPeriod)
	r.mu.Unlock()
}

func TestHostRankRegistryAlphabeticalRanks(t *testing.T) {
	r := newHostRankRegistry()
	// Arrival order must not matter — only alphabetical order does.
	r.Register("c.example.ir")
	r.Register("a.example.ir")
	r.Register("b.example.ir")

	if _, _, ok := r.Rank("a.example.ir"); ok {
		t.Fatal("registry must not serve ranks during warm-up")
	}
	forceWarm(r)

	for host, want := range map[string]int{
		"a.example.ir": 0,
		"b.example.ir": 1,
		"c.example.ir": 2,
	} {
		got, _, ok := r.Rank(host)
		if !ok || got != want {
			t.Fatalf("Rank(%q) = %d, %v; want %d, true", host, got, ok, want)
		}
	}
	if _, _, ok := r.Rank("unknown.example.ir"); ok {
		t.Fatal("unknown host must not resolve to a rank")
	}
	if _, _, ok := r.Rank(""); ok {
		t.Fatal("empty host must not resolve to a rank")
	}
}

func TestHostRankRegistryInsertResetsWarmup(t *testing.T) {
	r := newHostRankRegistry()
	r.Register("b.example.ir")
	forceWarm(r)
	if _, _, ok := r.Rank("b.example.ir"); !ok {
		t.Fatal("expected warm registry to serve rank")
	}
	gen1 := r.generation

	// A new host re-ranks and must re-enter warm-up with a new generation.
	r.Register("a.example.ir")
	if _, _, ok := r.Rank("b.example.ir"); ok {
		t.Fatal("insert must reset warm-up")
	}
	forceWarm(r)
	rank, gen2, ok := r.Rank("b.example.ir")
	if !ok || rank != 1 {
		t.Fatalf("Rank(b) after insert = %d, %v; want 1, true", rank, ok)
	}
	if gen2 == gen1 {
		t.Fatal("generation must change when the seen-set changes")
	}
}

func TestSelectOutboundByNameFilterUUIDAndHost(t *testing.T) {
	m, err := New(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"us-1", "us-2", "us-3", "de-1"} {
		if err := m.AddHandler(context.Background(), &stubHandler{tag: tag}); err != nil {
			t.Fatal(err)
		}
	}
	// last 3 hex of uuid = "001" => base index 1 of the sorted us candidates.
	uuid := "11111111-2222-3333-4444-555555555001"

	legacy, err := m.SelectOutboundByNameFilterAndUUID("us", uuid)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Tag() != "us-2" {
		t.Fatalf("legacy pick = %q; want us-2", legacy.Tag())
	}

	// During warm-up the host-aware pick must equal the legacy pick.
	warm, err := m.SelectOutboundByNameFilterUUIDAndHost("us", uuid, "b.example.ir")
	if err != nil {
		t.Fatal(err)
	}
	if warm.Tag() != legacy.Tag() {
		t.Fatalf("warm-up pick = %q; want legacy %q", warm.Tag(), legacy.Tag())
	}

	m.hostRanks.Register("a.example.ir")
	m.hostRanks.Register("c.example.ir")
	forceWarm(m.hostRanks)

	// rank(a)=0, rank(b)=1, rank(c)=2 => indexes 1, 2, 0 of [us-1 us-2 us-3].
	for host, want := range map[string]string{
		"a.example.ir": "us-2",
		"b.example.ir": "us-3",
		"c.example.ir": "us-1",
	} {
		got, err := m.SelectOutboundByNameFilterUUIDAndHost("us", uuid, host)
		if err != nil {
			t.Fatal(err)
		}
		if got.Tag() != want {
			t.Fatalf("pick for host %q = %q; want %q", host, got.Tag(), want)
		}
		// Second call exercises the generation-keyed cache path.
		again, err := m.SelectOutboundByNameFilterUUIDAndHost("us", uuid, host)
		if err != nil {
			t.Fatal(err)
		}
		if again.Tag() != want {
			t.Fatalf("cached pick for host %q = %q; want %q", host, again.Tag(), want)
		}
	}

	// Empty host stays on the legacy pick.
	empty, err := m.SelectOutboundByNameFilterUUIDAndHost("us", uuid, "")
	if err != nil {
		t.Fatal(err)
	}
	if empty.Tag() != legacy.Tag() {
		t.Fatalf("empty-host pick = %q; want legacy %q", empty.Tag(), legacy.Tag())
	}
}
