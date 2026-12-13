package dht

import (
	"sync"
	"time"
)

const (
	lookupCacheTTL  = 30 * time.Second
	lookupCacheSize = 512
)

type cachedLookup struct {
	responders []Peer
	expires    time.Time
}

// lookupCache remembers the token-bearing responders from a recent get
// lookup. Tokens are valid for five minutes, so a short cache is safe and
// avoids repeating discovery for rapid updates to the same key.
type lookupCache struct {
	mu    sync.Mutex
	items map[[20]byte]cachedLookup
	max   int
}

func newLookupCache(max int) *lookupCache {
	if max <= 0 {
		max = lookupCacheSize
	}
	return &lookupCache{items: make(map[[20]byte]cachedLookup, max), max: max}
}

func (c *lookupCache) get(target [20]byte) []Peer {
	c.mu.Lock()
	defer c.mu.Unlock()
	item, ok := c.items[target]
	if !ok {
		return nil
	}
	if time.Now().After(item.expires) {
		delete(c.items, target)
		return nil
	}
	out := make([]Peer, len(item.responders))
	for i := range item.responders {
		out[i] = item.responders[i].clone()
	}
	return out
}

func (c *lookupCache) put(target [20]byte, responders []Peer) {
	now := time.Now()
	filtered := make([]Peer, 0, len(responders))
	for _, p := range responders {
		if p.Known && p.tokenValid() && p.Addr != nil {
			filtered = append(filtered, p.clone())
		}
	}
	if len(filtered) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= c.max {
		for key, item := range c.items {
			if now.After(item.expires) {
				delete(c.items, key)
			}
		}
		if len(c.items) >= c.max {
			for key := range c.items {
				delete(c.items, key)
				break
			}
		}
	}
	c.items[target] = cachedLookup{responders: filtered, expires: now.Add(lookupCacheTTL)}
}

func (c *lookupCache) delete(target [20]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, target)
}
