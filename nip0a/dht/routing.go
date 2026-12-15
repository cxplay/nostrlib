package dht

import (
	"bytes"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	// k is the maximum number of nodes in a k-bucket. nostrline uses 20.
	k = 20
	// alpha is the number of concurrent queries in one lookup round.
	alpha = 20
	// maxLookupQueries bounds the number of requests of one iterative lookup.
	maxLookupQueries = 16 * alpha
	// maxMessageSize bounds a KRPC datagram. A BEP44 response may contain a
	// 1000-byte value plus 20 compact nodes.
	maxMessageSize = 4096
	// maxCandidates bounds the candidate set of one iterative lookup.
	maxCandidates = 2048

	// staleTime is how long a node can be unseen before it is removed from
	// the routing table (or evicted early by a full bucket).
	staleTime = 15 * time.Minute
	// minPingInterval is how recently a node must have been seen to skip the
	// periodic routing table ping.
	minPingInterval = 10 * time.Second
	// maxConcurrentTablePings bounds the pings sent by one maintenance pass.
	maxConcurrentTablePings = 32
)

// Peer is a node in the routing table.
type Peer struct {
	ID       [20]byte
	Addr     *net.UDPAddr
	Token    []byte
	TokenAt  time.Time
	LastSeen time.Time
	Known    bool
}

func (p Peer) clone() Peer {
	p.Token = append([]byte(nil), p.Token...)
	if p.Addr != nil {
		addr := *p.Addr
		p.Addr = &addr
	}
	return p
}

func (p Peer) isStale() bool {
	return p.LastSeen.IsZero() || time.Since(p.LastSeen) > staleTime
}

func (p Peer) tokenValid() bool {
	return len(p.Token) > 0 && !p.TokenAt.IsZero() &&
		time.Since(p.TokenAt) <= tokenRotateInterval
}

func (p Peer) isSecure() bool {
	return p.Addr != nil && isValidForIPv4(p.ID, p.Addr.IP)
}

func (p Peer) sameIP(other Peer) bool {
	return p.Addr != nil && other.Addr != nil && p.Addr.IP.Equal(other.Addr.IP)
}

// alreadyExists implements the nostrline/Mainline rule that a routing table
// stores at most one non-secure node per IP, or up to eight secure nodes per IP.
func (p Peer) alreadyExists(nodes []Peer) bool {
	for _, existing := range nodes {
		if !p.sameIP(existing) {
			continue
		}
		if !existing.isSecure() || first21Bits(p.ID[:]) == first21Bits(existing.ID[:]) {
			return true
		}
	}
	return false
}

type kbucket struct {
	peers []Peer
}

type routingTable struct {
	mu      sync.Mutex
	id      [idSize]byte
	buckets [maxDistance + 1]*kbucket
}

func newRoutingTable(id [idSize]byte) *routingTable {
	return &routingTable{id: id}
}

func (t *routingTable) ID() [idSize]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.id
}

// resetID changes the local ID and repopulates the buckets using the new
// distance ordering.
func (t *routingTable) resetID(id [idSize]byte) {
	t.mu.Lock()
	old := t.allLocked()
	t.id = id
	t.buckets = [maxDistance + 1]*kbucket{}
	t.mu.Unlock()

	for _, p := range old {
		t.add(p)
	}
}

// add inserts or refreshes a node. It returns true when the node is present in
// the table afterwards.
func (t *routingTable) add(p Peer) bool {
	if p.Addr == nil || p.Addr.IP.To4() == nil || p.Addr.Port == 0 {
		return false
	}
	if p.ID == t.id {
		return false
	}
	if p.LastSeen.IsZero() {
		p.LastSeen = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	d := distance(t.id, p.ID)
	if d == 0 {
		return false
	}
	b := t.buckets[d]
	if b == nil {
		b = &kbucket{}
		t.buckets[d] = b
	}

	if i := b.indexOf(p.ID); i >= 0 {
		existing := b.peers[i]
		if p.isSecure() || (!existing.isSecure() && existing.sameIP(p)) {
			if len(p.Token) == 0 && len(existing.Token) > 0 {
				p.Token = append([]byte(nil), existing.Token...)
				p.TokenAt = existing.TokenAt
			}
			b.peers = append(b.peers[:i], b.peers[i+1:]...)
			b.peers = append(b.peers, p)
			return true
		}
		return false
	}

	if p.alreadyExists(t.allLocked()) {
		return false
	}

	if len(b.peers) < k {
		b.peers = append(b.peers, p)
		return true
	}
	if b.peers[0].isStale() {
		b.peers = append(b.peers[1:], p)
		return true
	}
	return false
}

func (b *kbucket) indexOf(id [idSize]byte) int {
	for i := range b.peers {
		if b.peers[i].ID == id {
			return i
		}
	}
	return -1
}

func (t *routingTable) allLocked() []Peer {
	var out []Peer
	for _, b := range t.buckets {
		if b == nil {
			continue
		}
		out = append(out, b.peers...)
	}
	return out
}

func (t *routingTable) all() []Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.allLocked()
	for i := range out {
		out[i] = out[i].clone()
	}
	return out
}

func (t *routingTable) closest(target [idSize]byte, count int) []Peer {
	out := t.all()
	sort.SliceStable(out, func(i, j int) bool {
		return peerLess(out[i], out[j], target)
	})
	if count > 0 && len(out) > count {
		out = out[:count]
	}
	return out
}

func (t *routingTable) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, b := range t.buckets {
		if b != nil {
			n += len(b.peers)
		}
	}
	return n
}

func (t *routingTable) hasAddr(addr *net.UDPAddr) bool {
	if addr == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, b := range t.buckets {
		if b == nil {
			continue
		}
		for _, p := range b.peers {
			if p.Addr != nil && p.Addr.String() == addr.String() {
				return true
			}
		}
	}
	return false
}

// removeStale drops every node that has not responded for staleTime, so dead
// nodes are neither queried nor handed to other peers in find_node replies.
func (t *routingTable) removeStale() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for _, b := range t.buckets {
		if b == nil {
			continue
		}
		kept := b.peers[:0]
		for _, p := range b.peers {
			if p.isStale() {
				removed++
				continue
			}
			kept = append(kept, p)
		}
		clear(b.peers[len(kept):])
		b.peers = kept
	}
	return removed
}

func (t *routingTable) remove(id [idSize]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := distance(t.id, id)
	if d == 0 || t.buckets[d] == nil {
		return
	}
	b := t.buckets[d]
	if i := b.indexOf(id); i >= 0 {
		b.peers = append(b.peers[:i], b.peers[i+1:]...)
	}
}

// peerLess sorts secure nodes first, then by XOR distance to target, then by
// address for a deterministic order.
func peerLess(a, b Peer, target [idSize]byte) bool {
	if as, bs := a.isSecure(), b.isSecure(); as != bs {
		return as
	}
	da := xorDistance(a.ID, target)
	db := xorDistance(b.ID, target)
	if cmp := bytes.Compare(da[:], db[:]); cmp != 0 {
		return cmp < 0
	}
	if a.Addr == nil || b.Addr == nil {
		return a.Addr != nil
	}
	return a.Addr.String() < b.Addr.String()
}
