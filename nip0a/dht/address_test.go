package dht

import (
	"net"
	"testing"
	"time"
)

func TestSetPublicAddressRotatesID(t *testing.T) {
	n := newTestNode(t, Config{Serve: true})
	oldID := n.ID()
	publicIP := net.IPv4(203, 0, 113, 10)

	n.setPublicAddress(&net.UDPAddr{IP: publicIP, Port: 6881})

	if n.Firewalled() {
		t.Fatal("node is still firewalled after verifying a public address")
	}
	if got := n.PublicAddr(); got == nil || !got.IP.Equal(publicIP) || got.Port != 6881 {
		t.Fatalf("public address = %v", got)
	}
	newID := n.ID()
	if newID == oldID {
		t.Fatal("node ID was not rotated")
	}
	if !isValidForIPv4(newID, publicIP) {
		t.Fatal("rotated ID is not secure for the public address")
	}
}

func TestAddressVotes(t *testing.T) {
	n := newTestNode(t, Config{Serve: true})
	public := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 40000}

	// Votes arrive in the 6-byte compact form used by nostrline.
	vote := parseCompactAddr(compactAddr(public))
	n.noteAddressVote(vote)
	n.noteAddressVote(vote)
	n.noteAddressVote(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 40001})
	n.noteAddressVote(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}) // private, ignored

	addr := n.bestAddressVote()
	if addr == nil || addr.String() != public.String() {
		t.Fatalf("best vote = %v, want %v (the port peers saw)", addr, public)
	}
	n.clearAddressVotes()
	if addr := n.bestAddressVote(); addr != nil {
		t.Fatalf("votes were not cleared: %v", addr)
	}
}

func TestRoutingResetPreservesNodes(t *testing.T) {
	n := newTestNode(t, Config{Serve: true})
	peer := Peer{
		ID:       [20]byte{1, 2, 3},
		Addr:     &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321},
		Known:    true,
		LastSeen: time.Now(),
	}
	if !n.routing.add(peer) {
		t.Fatal("peer was not added")
	}
	n.setID([20]byte{9, 9, 9})
	if got := n.RoutingLen(); got != 1 {
		t.Fatalf("routing table size after reset = %d, want 1", got)
	}
}

func TestNoteSelfPing(t *testing.T) {
	n := newTestNode(t, Config{Serve: true})
	publicIP := net.IPv4(203, 0, 113, 10)
	n.setPublicAddress(&net.UDPAddr{IP: publicIP, Port: 6881})

	n.addrMu.Lock()
	n.firewalled = true
	n.addrMu.Unlock()

	n.noteSelfPing(&net.UDPAddr{IP: publicIP, Port: 1234})
	if n.Firewalled() {
		t.Fatal("self-ping did not clear the firewalled flag")
	}
}

func TestResponsesCarryRequesterIP(t *testing.T) {
	n := newTestNode(t, Config{Serve: true, Bootstrap: []string{}})
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var id [20]byte
	for _, q := range []map[string]any{
		{"t": []byte("aa"), "y": []byte("q"), "q": []byte("ping"), "a": map[string]any{"id": id[:]}},
		{"t": []byte("bb"), "y": []byte("q"), "q": []byte("nope"), "a": map[string]any{"id": id[:]}},
	} {
		req, err := encodeBencode(q)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteToUDP(req, n.Addr()); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1500)
		size, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := parseMessage(buf[:size])
		if err != nil {
			t.Fatal(err)
		}
		if got := parseCompactAddr(msg.IP); got == nil || got.String() != conn.LocalAddr().String() {
			t.Fatalf("%s reply (y=%s) ip = %v, want %v", q["q"], msg.Y, got, conn.LocalAddr())
		}
	}
}
