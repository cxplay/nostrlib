package dht

import (
	"net"
	"testing"
	"time"
)

func TestRoutingAdmissionPerIP(t *testing.T) {
	rt := newRoutingTable([20]byte{})
	ip := net.IPv4(203, 0, 113, 10)

	p1 := Peer{ID: [20]byte{1}, Addr: &net.UDPAddr{IP: ip, Port: 1001}, Known: true, LastSeen: time.Now()}
	if !rt.add(p1) {
		t.Fatal("first node was not added")
	}
	p2 := Peer{ID: [20]byte{2}, Addr: &net.UDPAddr{IP: ip, Port: 1002}, Known: true, LastSeen: time.Now()}
	if rt.add(p2) {
		t.Fatal("a second non-secure node from the same IP was added")
	}
	p3 := Peer{ID: [20]byte{3}, Addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 11), Port: 1003}, Known: true, LastSeen: time.Now()}
	if !rt.add(p3) {
		t.Fatal("a node from a different IP was not added")
	}
}

func TestRoutingAllowsSeveralSecureNodesPerIP(t *testing.T) {
	rt := newRoutingTable([20]byte{})
	ip := net.IPv4(203, 0, 113, 10)

	first := Peer{ID: idFromIPv4(ip, 1), Addr: &net.UDPAddr{IP: ip, Port: 1001}, Known: true, LastSeen: time.Now()}
	second := Peer{ID: idFromIPv4(ip, 2), Addr: &net.UDPAddr{IP: ip, Port: 1002}, Known: true, LastSeen: time.Now()}
	if !first.isSecure() || !second.isSecure() {
		t.Fatal("test IDs are not secure")
	}
	if !rt.add(first) {
		t.Fatal("first secure node was not added")
	}
	if !rt.add(second) {
		t.Fatal("second secure node from the same IP was not added")
	}
}

func TestRoutingSecureNodesSortFirst(t *testing.T) {
	target := [20]byte{}
	rt := newRoutingTable(target)
	nonSecure := Peer{
		ID:       [20]byte{1},
		Addr:     &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 1001},
		Known:    true,
		LastSeen: time.Now(),
	}
	secure := Peer{
		ID:       idFromIPv4(net.IPv4(203, 0, 113, 11), 1),
		Addr:     &net.UDPAddr{IP: net.IPv4(203, 0, 113, 11), Port: 1002},
		Known:    true,
		LastSeen: time.Now(),
	}
	if !rt.add(nonSecure) || !rt.add(secure) {
		t.Fatal("nodes were not added")
	}
	closest := rt.closest(target, 2)
	if len(closest) != 2 {
		t.Fatalf("closest returned %d nodes", len(closest))
	}
	if !closest[0].isSecure() {
		t.Fatal("secure node was not sorted first")
	}
}

func TestRoutingEvictsStaleNode(t *testing.T) {
	rt := newRoutingTable([20]byte{})
	for i := 0; i < k; i++ {
		p := Peer{
			ID:       [20]byte{0x80, byte(i), byte(i + 1)},
			Addr:     &net.UDPAddr{IP: net.IPv4(203, 0, 113, byte(i+1)), Port: 1000 + i},
			Known:    true,
			LastSeen: time.Now(),
		}
		if !rt.add(p) {
			t.Fatalf("node %d was not added", i)
		}
	}
	if got := rt.size(); got != k {
		t.Fatalf("routing table size = %d, want %d", got, k)
	}

	rt.mu.Lock()
	rt.buckets[maxDistance].peers[0].LastSeen = time.Now().Add(-staleTime - time.Minute)
	rt.mu.Unlock()

	replacement := Peer{
		ID:       [20]byte{0x80, 0xff, 0xfe},
		Addr:     &net.UDPAddr{IP: net.IPv4(203, 0, 113, 200), Port: 2000},
		Known:    true,
		LastSeen: time.Now(),
	}
	if !rt.add(replacement) {
		t.Fatal("stale node was not evicted")
	}
	if got := rt.size(); got != k {
		t.Fatalf("routing table size = %d, want %d", got, k)
	}
}

func TestPingTableRefreshesLiveAndRemovesStale(t *testing.T) {
	n := newTestNode(t, Config{Bootstrap: []string{}})
	live := newTestNode(t, Config{Serve: true, Bootstrap: []string{}})

	// A port with nothing listening on it stands in for a dead node.
	deadConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadConn.LocalAddr().(*net.UDPAddr)
	deadConn.Close()

	minuteAgo := time.Now().Add(-time.Minute)
	n.routing.add(Peer{ID: live.ID(), Addr: live.Addr(), Known: true, LastSeen: minuteAgo})
	n.routing.add(Peer{ID: [20]byte{1}, Addr: deadAddr, Known: true, LastSeen: minuteAgo})
	n.routing.add(Peer{ID: [20]byte{2}, Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9},
		Known: true, LastSeen: time.Now().Add(-staleTime - time.Minute)})
	if got := n.RoutingLen(); got != 3 {
		t.Fatalf("routing table size = %d, want 3", got)
	}

	n.pingTable()
	if got := n.RoutingLen(); got != 2 {
		t.Fatalf("routing table size after pass = %d, want 2 (stale node removed)", got)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		var liveSeen, deadSeen time.Time
		for _, p := range n.routing.all() {
			switch p.ID {
			case live.ID():
				liveSeen = p.LastSeen
			case [20]byte{1}:
				deadSeen = p.LastSeen
			}
		}
		if liveSeen.After(minuteAgo) {
			if deadSeen.After(minuteAgo) {
				t.Fatal("an unresponsive node was refreshed")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("ping did not refresh the live node")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
