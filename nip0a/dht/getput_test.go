package dht

import (
	"net"
	"testing"
)

func TestSelectPutCandidates(t *testing.T) {
	makePeers := func(firstBytes []byte) []Peer {
		peers := make([]Peer, len(firstBytes))
		for i, first := range firstBytes {
			peers[i] = Peer{
				ID:   [20]byte{byte(i + 1)},
				Addr: &net.UDPAddr{IP: net.IPv4(first, 0, 0, byte(i+1)), Port: 1000 + i},
			}
		}
		return peers
	}

	// All nodes are in two /6 subnets, so the selection expands past k to
	// improve subnet diversity, but never past 2*k.
	concentrated := make([]byte, 30)
	for i := range concentrated {
		concentrated[i] = []byte{0, 4}[i%2]
	}
	got := selectPutCandidates(makePeers(concentrated))
	if len(got) <= k {
		t.Fatalf("selected %d nodes, want more than k=%d", len(got), k)
	}
	if len(got) > putFanoutMax {
		t.Fatalf("selected %d nodes, want at most %d", len(got), putFanoutMax)
	}

	// With enough distinct subnets the selection stops at k.
	diverse := make([]byte, 30)
	for i := range diverse {
		diverse[i] = byte(i * 4)
	}
	got = selectPutCandidates(makePeers(diverse))
	if len(got) != k {
		t.Fatalf("selected %d nodes, want %d", len(got), k)
	}
}
