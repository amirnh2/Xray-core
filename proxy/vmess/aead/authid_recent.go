package aead

import (
	"sync"
	"sync/atomic"
)

// CONFIG
//
// RecentUsersMax bounds the "recently matched users" list that Match tries before walking
// every user. On a server with a large user list only a small fraction of users is
// connecting at any time, and they reconnect constantly, so trying them first turns the
// usual full scan into a short one. 0 disables the list (Match then behaves exactly like
// the plain full scan).
var RecentUsersMax = 4096

// recentUsers is the list of decoder items that matched recently, oldest first.
//
// Readers (Match) only load an immutable snapshot, so they never block each other and take
// no lock. Writers replace the snapshot under mu. An item is only ever in the list while it
// is also the current entry in AuthIDDecoderHolder.decoders: AddUser and RemoveUser drop it
// from here before they change the map, so a removed or replaced user can never be matched
// through the list.
type recentUsers struct {
	mu   sync.Mutex
	snap atomic.Pointer[[]*AuthIDDecoderItem]
}

// load returns the current snapshot (possibly nil). It must not be modified.
func (r *recentUsers) load() []*AuthIDDecoderItem {
	if p := r.snap.Load(); p != nil {
		return *p
	}
	return nil
}

// add appends item unless it is already listed. When the list is full the oldest quarter
// is dropped; a dropped user simply costs one full scan the next time they connect.
func (r *recentUsers) add(item *AuthIDDecoderItem) {
	max := RecentUsersMax
	if max <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	cur := r.load()
	for _, it := range cur {
		if it == item {
			return
		}
	}
	if len(cur) >= max {
		cur = cur[len(cur)-max+max/4+1:]
	}
	next := make([]*AuthIDDecoderItem, len(cur), len(cur)+1)
	copy(next, cur)
	next = append(next, item)
	r.snap.Store(&next)
}

// drop removes item from the list if present.
func (r *recentUsers) drop(item *AuthIDDecoderItem) {
	if item == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	cur := r.load()
	for i, it := range cur {
		if it == item {
			next := make([]*AuthIDDecoderItem, 0, len(cur)-1)
			next = append(next, cur[:i]...)
			next = append(next, cur[i+1:]...)
			r.snap.Store(&next)
			return
		}
	}
}
