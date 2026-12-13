package pakrr

import (
	"container/list"
	"context"
	"sync"

	"fiatjaf.com/nostr"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
)

// PacketCache stores recently observed signed packets. A miss is represented
// by (nil, nil).
type PacketCache interface {
	Get(ctx context.Context, pubkey nostr.PubKey) (*nipakrr.CachedPacket, error)
	Put(ctx context.Context, packet *nipakrr.CachedPacket) error
	Delete(ctx context.Context, pubkey nostr.PubKey) error
}

type cacheEntry struct {
	pubkey nostr.PubKey
	packet *nipakrr.CachedPacket
}

// MemoryCache is an in-memory LRU packet cache.
type MemoryCache struct {
	mu    sync.Mutex
	max   int
	ll    *list.List
	items map[nostr.PubKey]*list.Element
}

// NewMemoryCache creates an LRU cache holding at most max packets. A
// non-positive max uses 10000.
func NewMemoryCache(max int) *MemoryCache {
	if max <= 0 {
		max = 10000
	}
	return &MemoryCache{
		max:   max,
		ll:    list.New(),
		items: make(map[nostr.PubKey]*list.Element, max),
	}
}

func (c *MemoryCache) Get(_ context.Context, pubkey nostr.PubKey) (*nipakrr.CachedPacket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[pubkey]
	if !ok {
		return nil, nil
	}
	c.ll.MoveToFront(el)
	return el.Value.(*cacheEntry).packet, nil
}

func (c *MemoryCache) Put(_ context.Context, packet *nipakrr.CachedPacket) error {
	if packet == nil || packet.Packet == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	pubkey := packet.Packet.PublicKey
	if el, ok := c.items[pubkey]; ok {
		el.Value.(*cacheEntry).packet = packet
		c.ll.MoveToFront(el)
		return nil
	}

	el := c.ll.PushFront(&cacheEntry{pubkey: pubkey, packet: packet})
	c.items[pubkey] = el
	if c.ll.Len() > c.max {
		oldest := c.ll.Back()
		if oldest != nil {
			c.ll.Remove(oldest)
			delete(c.items, oldest.Value.(*cacheEntry).pubkey)
		}
	}
	return nil
}

func (c *MemoryCache) Delete(_ context.Context, pubkey nostr.PubKey) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[pubkey]; ok {
		c.ll.Remove(el)
		delete(c.items, pubkey)
	}
	return nil
}

// Len returns the number of cached packets.
func (c *MemoryCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}
