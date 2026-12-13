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
	publicIP := net.IPv4(203, 0, 113, 10).To4()

	n.noteAddressVote(publicIP)
	n.noteAddressVote(publicIP)
	n.noteAddressVote(net.IPv4(127, 0, 0, 1).To4()) // private, ignored

	addr := n.bestAddressVote()
	if addr == nil || !addr.IP.Equal(publicIP) {
		t.Fatalf("best vote = %v", addr)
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
