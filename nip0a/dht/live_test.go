package dht

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

// Live tests talk to the public nostrline network. They are skipped unless
// NIP0A_LIVE is set; NIP0A_BOOTSTRAP optionally overrides the seed nodes with
// a comma-separated list.
func liveBootstrap(t *testing.T) []string {
	t.Helper()
	if os.Getenv("NIP0A_LIVE") == "" {
		t.Skip("set NIP0A_LIVE=1 to run tests against the public DHT")
	}
	if raw := os.Getenv("NIP0A_BOOTSTRAP"); raw != "" {
		return strings.Split(raw, ",")
	}
	return DefaultBootstrap
}

func TestLiveBootstrapNodes(t *testing.T) {
	seeds := liveBootstrap(t)
	c, err := New(Config{Bootstrap: []string{}, QueryTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	for _, seed := range seeds {
		addr, err := net.ResolveUDPAddr("udp4", seed)
		if err != nil {
			t.Errorf("%s: %v", seed, err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var target [20]byte
		fillRandom(target[:])
		reply, err := c.query(ctx, addr, "find_node", map[string]any{"target": target[:]})
		cancel()
		if err != nil {
			t.Errorf("%s (%s): %v", seed, addr, err)
			continue
		}
		nodes := parseCompactNodes(asBytes(reply["nodes"]))
		t.Logf("%s (%s): id=%s v=%q nodes=%d", seed, addr,
			hex.EncodeToString(asBytes(reply["id"])), reply["v"], len(nodes))
	}
}

func TestLiveMutableRoundTrip(t *testing.T) {
	seeds := liveBootstrap(t)
	c, err := New(Config{Bootstrap: seeds, Log: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	sk := nostr.Generate()
	pk := sk.Public()
	value := []byte("nip0a live round trip " + time.Now().String())
	seq := time.Now().UnixMicro()
	sig, err := bep44.Sign(sk, seq, value)
	if err != nil {
		t.Fatal(err)
	}
	item := &MutableItem{
		Target: bep44.TargetFromKey(pk[:], nil),
		Key:    pk,
		Value:  value,
		Seq:    seq,
		Sig:    sig,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	n, err := c.PutMutable(ctx, item)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	t.Logf("put stored on %d nodes in %s (routing table %d)", n, time.Since(start), c.RoutingLen())

	// Use a fresh node so the result cannot come from local state.
	reader, err := New(Config{Bootstrap: seeds})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	start = time.Now()
	got, err := reader.GetMutable(ctx, pk, nil)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(got.Value, value) || got.Seq != seq {
		t.Fatalf("got seq=%d value=%q", got.Seq, got.Value)
	}
	t.Logf("get found the item in %s", time.Since(start))
}

func TestLiveAddressVotes(t *testing.T) {
	seeds := liveBootstrap(t)
	c, err := New(Config{Bootstrap: seeds, Serve: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var target [20]byte
	fillRandom(target[:])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.FindNode(ctx, target); err != nil {
		t.Fatal(err)
	}
	addr := c.bestAddressVote()
	if addr == nil {
		t.Fatal("public nodes did not report our address")
	}
	t.Logf("peers see us as %s", addr)
}
