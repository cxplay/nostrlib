package dht

import (
	"net"
	"testing"
	"time"
)

func TestLookupCache(t *testing.T) {
	cache := newLookupCache(2)
	target := [20]byte{1}
	peer := Peer{
		ID:       [20]byte{2},
		Addr:     &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234},
		Known:    true,
		Token:    []byte{1, 2, 3, 4},
		TokenAt:  time.Now(),
		LastSeen: time.Now(),
	}
	cache.put(target, []Peer{peer})

	got := cache.get(target)
	if len(got) != 1 || string(got[0].Token) != string(peer.Token) {
		t.Fatalf("cached responders = %#v", got)
	}

	cache.mu.Lock()
	item := cache.items[target]
	item.expires = time.Now().Add(-time.Second)
	cache.items[target] = item
	cache.mu.Unlock()
	if got := cache.get(target); len(got) != 0 {
		t.Fatal("expired lookup was returned")
	}

	// Responders without tokens cannot be used for puts and are not cached.
	cache.put([20]byte{3}, []Peer{{
		ID:       [20]byte{4},
		Addr:     &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321},
		Known:    true,
		LastSeen: time.Now(),
	}})
	if got := cache.get([20]byte{3}); len(got) != 0 {
		t.Fatal("tokenless responder was cached")
	}
}
