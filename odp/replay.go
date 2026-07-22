package odp

import (
	"sync"
	"time"
)

// ReplayGuard enforces the single-use property of ODP packets. Verification
// consults it as the final step: a signature that has already been recorded is
// a replay and must be rejected.
//
// Implementations MUST:
//   - be atomic — [ReplayGuard.Seen] checks and records in one step, so that
//     two concurrent verifications of the same packet cannot both succeed;
//   - persist records at least until each signature's expiry, across process
//     restarts (the specification requires the record to survive reboots).
type ReplayGuard interface {
	// Seen reports whether signature was recorded before this call. If it was
	// not, Seen records it (with the given expiry, so the record may later be
	// purged) and returns false. A true result means the packet is a replay.
	Seen(signature []byte, expiry time.Time) (bool, error)
}

// MemoryReplayGuard is an in-memory [ReplayGuard] suitable for tests and
// single-process deployments that can tolerate losing replay state on restart.
// It is safe for concurrent use.
//
// It is NOT persistent: restarting the process forgets every recorded
// signature, which violates the specification's durability requirement. Use a
// storage-backed guard in production.
type MemoryReplayGuard struct {
	mu   sync.Mutex
	seen map[string]time.Time // signature -> expiry
}

// NewMemoryReplayGuard returns an empty in-memory guard.
func NewMemoryReplayGuard() *MemoryReplayGuard {
	return &MemoryReplayGuard{seen: make(map[string]time.Time)}
}

// Seen implements [ReplayGuard].
func (g *MemoryReplayGuard) Seen(signature []byte, expiry time.Time) (bool, error) {
	key := string(signature)
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.seen[key]; ok {
		return true, nil
	}
	g.seen[key] = expiry
	return false, nil
}

// Purge drops every recorded signature whose expiry is at or before now,
// returning how many were removed. Call it periodically to bound memory.
func (g *MemoryReplayGuard) Purge(now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	removed := 0
	for k, exp := range g.seen {
		if !exp.After(now) {
			delete(g.seen, k)
			removed++
		}
	}
	return removed
}

// Len reports how many signatures are currently recorded.
func (g *MemoryReplayGuard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}
