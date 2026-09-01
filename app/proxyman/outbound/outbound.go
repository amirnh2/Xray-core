package outbound

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// Manager is to manage all outbound handlers.
type Manager struct {
	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	running          bool
	tagsCache        *sync.Map
	selectCache      *sync.Map
	hostRanks        *hostRankRegistry
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandler: make(map[string]outbound.Handler),
		tagsCache:     &sync.Map{},
		selectCache:   &sync.Map{},
		hostRanks:     newHostRankRegistry(),
	}
	return m, nil
}

// hostRankWarmupPeriod is how long the seen-hosts set must stay unchanged before
// ranks are used. Until then host-aware selection falls back to uuid-only.
const hostRankWarmupPeriod = 60 * time.Second

// hostRankRegistry learns the config hostnames from live traffic and gives each one
// a stable index by alphabetical order. Under production load every worker sees all
// config domains within seconds, so after warm-up the sorted set — and therefore
// every rank — is identical on every worker with no coordination. Insert-only:
// entries are never expired (restart the fleet's xray after retiring a domain).
// Hosts are only ever registered from authenticated pixelated-country connections,
// so probes and scanners never enter the set.
type hostRankRegistry struct {
	mu         sync.RWMutex
	hosts      map[string]struct{}
	ranks      map[string]int
	lastChange time.Time
	generation uint64
}

func newHostRankRegistry() *hostRankRegistry {
	return &hostRankRegistry{
		hosts: make(map[string]struct{}),
		ranks: make(map[string]int),
	}
}

// Register records a seen hostname. Re-sorting on insert re-ranks existing hosts,
// and lastChange resets the warm-up so all workers flip to the new ranks together.
func (r *hostRankRegistry) Register(host string) {
	if host == "" {
		return
	}
	r.mu.RLock()
	_, found := r.hosts[host]
	r.mu.RUnlock()
	if found {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, found := r.hosts[host]; found {
		return
	}
	r.hosts[host] = struct{}{}
	sorted := make([]string, 0, len(r.hosts))
	for h := range r.hosts {
		sorted = append(sorted, h)
	}
	sort.Strings(sorted)
	r.ranks = make(map[string]int, len(sorted))
	for i, h := range sorted {
		r.ranks[h] = i
	}
	r.lastChange = time.Now()
	r.generation++
}

// Rank returns the host's alphabetical index once the seen-set has been stable for
// the warm-up period. ok is false during warm-up or for unknown/empty hosts.
func (r *hostRankRegistry) Rank(host string) (rank int, generation uint64, ok bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if host == "" || r.lastChange.IsZero() || time.Since(r.lastChange) < hostRankWarmupPeriod {
		return 0, r.generation, false
	}
	rank, found := r.ranks[host]
	return rank, r.generation, found
}

// Type implements common.HasType.
func (m *Manager) Type() interface{} {
	return outbound.ManagerType()
}

// Start implements core.Feature
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = true

	for _, h := range m.taggedHandler {
		if err := h.Start(); err != nil {
			return err
		}
	}

	for _, h := range m.untaggedHandlers {
		if err := h.Start(); err != nil {
			return err
		}
	}

	return nil
}

// Close implements core.Feature
func (m *Manager) Close() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = false

	var errs []error
	for _, h := range m.taggedHandler {
		errs = append(errs, h.Close())
	}

	for _, h := range m.untaggedHandlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

// GetDefaultHandler implements outbound.Manager.
func (m *Manager) GetDefaultHandler() outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	if m.defaultHandler == nil {
		return nil
	}
	return m.defaultHandler
}

// GetHandler implements outbound.Manager.
func (m *Manager) GetHandler(tag string) outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()
	if handler, found := m.taggedHandler[tag]; found {
		return handler
	}
	return nil
}

// AddHandler implements outbound.Manager.
func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	m.access.Lock()
	defer m.access.Unlock()

	m.tagsCache = &sync.Map{}
	m.selectCache = &sync.Map{}

	if m.defaultHandler == nil {
		m.defaultHandler = handler
	}

	tag := handler.Tag()
	if len(tag) > 0 {
		if _, found := m.taggedHandler[tag]; found {
			return errors.New("existing tag found: " + tag)
		}
		m.taggedHandler[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	if m.running {
		return handler.Start()
	}

	return nil
}

// RemoveHandler implements outbound.Manager.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}
	m.access.Lock()
	defer m.access.Unlock()

	m.tagsCache = &sync.Map{}
	m.selectCache = &sync.Map{}

	delete(m.taggedHandler, tag)
	if m.defaultHandler != nil && m.defaultHandler.Tag() == tag {
		m.defaultHandler = nil
	}

	return nil
}

// ListHandlers implements outbound.Manager.
func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response
}

// Select implements outbound.HandlerSelector.
func (m *Manager) Select(selectors []string) []string {
	key := strings.Join(selectors, ",")
	if cache, ok := m.tagsCache.Load(key); ok {
		return cache.([]string)
	}

	m.access.RLock()
	defer m.access.RUnlock()

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			if strings.HasPrefix(tag, selector) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	m.tagsCache.Store(key, tags)

	return tags
}

// SelectOutboundByNameFilterAndUUID picks one outbound handler among those whose tag
// contains outboundName (case-insensitive), deterministically by uuid: the last 3 hex
// digits of uuid modulo the number of candidates (sorted by tag). This keeps a given
// user stuck to the same outbound for a given filter, spreading users across matches.
// The result is memoized; the cache is reset whenever handlers are added or removed.
func (m *Manager) SelectOutboundByNameFilterAndUUID(outboundName string, uuid string) (outbound.Handler, error) {
	if len(uuid) < 3 {
		return nil, errors.New("UUID is too short: " + uuid)
	}

	cacheKey := outboundName + "|" + uuid
	if h, ok := m.selectCache.Load(cacheKey); ok {
		return h.(outbound.Handler), nil
	}

	m.access.RLock()
	defer m.access.RUnlock()

	filter := strings.ToLower(outboundName)
	var matchedTags []string
	for tag := range m.taggedHandler {
		if strings.Contains(strings.ToLower(tag), filter) {
			matchedTags = append(matchedTags, tag)
		}
	}
	if len(matchedTags) == 0 {
		return nil, errors.New("no outbound found for outbound name: " + outboundName)
	}
	sort.Strings(matchedTags)

	lastThreeHex := uuid[len(uuid)-3:]
	selector, err := strconv.ParseInt(lastThreeHex, 16, 64)
	if err != nil {
		return nil, errors.New("invalid UUID suffix: " + lastThreeHex).Base(err)
	}

	selected := m.taggedHandler[matchedTags[int(selector)%len(matchedTags)]]
	m.selectCache.Store(cacheKey, selected)
	return selected, nil
}

// SelectOutboundByNameFilterUUIDAndHost is SelectOutboundByNameFilterAndUUID with the
// pick offset by the connection hostname's rank in the seen-hosts registry, so one
// user's different config domains land on different outbounds:
//
//	index = (last-3-hex-of-uuid + rank(host)) % len(candidates)
//
// While the registry is warming up, or when host is empty or unknown, rank is 0 and
// the result matches the legacy uuid-only selection exactly. Results are memoized in
// selectCache (reset on Add/RemoveHandler); ranked entries are additionally keyed by
// the registry generation so they die whenever the seen-set — and thus any rank —
// changes. Warm-up selections are not cached.
func (m *Manager) SelectOutboundByNameFilterUUIDAndHost(outboundName string, uuid string, host string) (outbound.Handler, error) {
	if len(uuid) < 3 {
		return nil, errors.New("UUID is too short: " + uuid)
	}

	m.hostRanks.Register(host)
	rank, generation, rankOK := m.hostRanks.Rank(host)

	cacheKey := ""
	if rankOK {
		cacheKey = outboundName + "|" + uuid + "|" + host + "|" + strconv.FormatUint(generation, 10)
	} else if host == "" {
		cacheKey = outboundName + "|" + uuid + "|"
	}
	if cacheKey != "" {
		if h, ok := m.selectCache.Load(cacheKey); ok {
			return h.(outbound.Handler), nil
		}
	}

	m.access.RLock()
	defer m.access.RUnlock()

	filter := strings.ToLower(outboundName)
	var matchedTags []string
	for tag := range m.taggedHandler {
		if strings.Contains(strings.ToLower(tag), filter) {
			matchedTags = append(matchedTags, tag)
		}
	}
	if len(matchedTags) == 0 {
		return nil, errors.New("no outbound found for outbound name: " + outboundName)
	}
	sort.Strings(matchedTags)

	lastThreeHex := uuid[len(uuid)-3:]
	selector, err := strconv.ParseInt(lastThreeHex, 16, 64)
	if err != nil {
		return nil, errors.New("invalid UUID suffix: " + lastThreeHex).Base(err)
	}

	selected := m.taggedHandler[matchedTags[(int(selector)+rank)%len(matchedTags)]]
	if cacheKey != "" {
		m.selectCache.Store(cacheKey, selected)
	}
	return selected, nil
}

func init() {
	common.Must(common.RegisterConfig((*proxyman.OutboundConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*proxyman.OutboundConfig))
	}))
	common.Must(common.RegisterConfig((*core.OutboundHandlerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewHandler(ctx, config.(*core.OutboundHandlerConfig))
	}))
}
