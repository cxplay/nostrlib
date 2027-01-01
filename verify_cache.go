package nostr

import "sync"

const defaultVerifiedEventCacheSize = 8192

type verifiedEventKey struct {
	id     ID
	pubKey PubKey
	sig    [64]byte
}

type verifiedEventCache struct {
	mu   sync.Mutex
	max  int
	keys map[verifiedEventKey]struct{}
	ring []verifiedEventKey
	next int
}

func newVerifiedEventCache(max int) *verifiedEventCache {
	return &verifiedEventCache{
		max:  max,
		keys: make(map[verifiedEventKey]struct{}),
	}
}

func verifiedEventKeyFor(evt *Event) verifiedEventKey {
	return verifiedEventKey{
		id:     evt.GetID(),
		pubKey: evt.PubKey,
		sig:    evt.Sig,
	}
}

func (c *verifiedEventCache) contains(key verifiedEventKey) bool {
	c.mu.Lock()
	_, ok := c.keys[key]
	c.mu.Unlock()
	return ok
}

func (c *verifiedEventCache) add(key verifiedEventKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.keys[key]; ok {
		return
	}
	if c.max <= 0 {
		c.keys[key] = struct{}{}
		return
	}
	if len(c.ring) < c.max {
		c.ring = append(c.ring, key)
		c.keys[key] = struct{}{}
		return
	}
	old := c.ring[c.next]
	delete(c.keys, old)
	c.ring[c.next] = key
	c.keys[key] = struct{}{}
	c.next = (c.next + 1) % c.max
}

var globalVerifiedEventCache = newVerifiedEventCache(defaultVerifiedEventCacheSize)

// verifyEventSignature verifies evt while reusing earlier positive verification
// results for the same body-derived ID, pubkey and signature.
func verifyEventSignature(evt *Event) bool {
	key := verifiedEventKeyFor(evt)
	if globalVerifiedEventCache.contains(key) {
		return true
	}
	if !evt.VerifySignature() {
		return false
	}
	globalVerifiedEventCache.add(key)
	return true
}
