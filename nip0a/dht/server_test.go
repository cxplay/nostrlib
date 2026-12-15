package dht

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

func newTestNode(t *testing.T, cfg Config) *Node {
	t.Helper()
	cfg.BindIP = net.IPv4(127, 0, 0, 1)
	if cfg.Bootstrap == nil {
		// Unit tests must not depend on the public network.
		cfg.Bootstrap = []string{}
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 300 * time.Millisecond
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func testItem(t *testing.T, sk nostr.SecretKey, value []byte, seq int64) *MutableItem {
	t.Helper()
	pk := sk.Public()
	sig, err := bep44.Sign(sk, seq, value)
	if err != nil {
		t.Fatal(err)
	}
	return &MutableItem{
		Target: bep44.TargetFromKey(pk[:], nil),
		Key:    pk,
		Value:  value,
		Seq:    seq,
		Sig:    sig,
	}
}

func TestServerPutAndGet(t *testing.T) {
	seed := newTestNode(t, Config{Serve: true})

	client := newTestNode(t, Config{
		Serve:     false,
		Bootstrap: []string{seed.Addr().String()},
	})

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000011")
	item := testItem(t, sk, []byte("hello"), 100)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	n, err := client.PutMutable(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("stored on %d nodes, want 1", n)
	}
	if got := seed.StoreLen(); got != 1 {
		t.Fatalf("server store len = %d, want 1", got)
	}

	got, err := client.GetMutable(ctx, sk.Public(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Value, item.Value) || got.Seq != item.Seq {
		t.Fatal("get returned the wrong item")
	}
}

func TestServerRejectsOldSequence(t *testing.T) {
	seed := newTestNode(t, Config{Serve: true})
	client := newTestNode(t, Config{
		Bootstrap: []string{seed.Addr().String()},
	})

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000012")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := client.PutMutable(ctx, testItem(t, sk, []byte("new"), 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PutMutable(ctx, testItem(t, sk, []byte("old"), 50)); err != ErrConflict {
		t.Fatalf("old put error = %v, want ErrConflict", err)
	}
}

func TestServerCAS(t *testing.T) {
	seed := newTestNode(t, Config{Serve: true})
	client := newTestNode(t, Config{
		Bootstrap: []string{seed.Addr().String()},
	})

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000013")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := client.PutMutable(ctx, testItem(t, sk, []byte("one"), 1)); err != nil {
		t.Fatal(err)
	}

	cas := int64(1)
	if _, err := client.PutMutableCAS(ctx, testItem(t, sk, []byte("two"), 2), &cas); err != nil {
		t.Fatal(err)
	}

	wrong := int64(1)
	if _, err := client.PutMutableCAS(ctx, testItem(t, sk, []byte("three"), 3), &wrong); err != ErrCASMismatch {
		t.Fatalf("wrong cas error = %v, want ErrCASMismatch", err)
	}
}

func TestServerGetHonorsSequenceFloor(t *testing.T) {
	seed := newTestNode(t, Config{Serve: true})
	client := newTestNode(t, Config{
		Bootstrap: []string{seed.Addr().String()},
	})

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000014")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := client.PutMutable(ctx, testItem(t, sk, []byte("value"), 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetMutableAfter(ctx, sk.Public(), nil, 10); err != ErrNotFound {
		t.Fatalf("GetMutableAfter(10) error = %v, want ErrNotFound", err)
	}
	got, err := client.GetMutableAfter(ctx, sk.Public(), nil, 9)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seq != 10 {
		t.Fatalf("seq = %d, want 10", got.Seq)
	}
}

func TestBEP42ID(t *testing.T) {
	ip := net.IPv4(203, 0, 113, 10)
	id := idFromIPv4(ip, 7)
	if !isValidForIPv4(id, ip) {
		t.Fatal("generated ID is not valid for its IP")
	}
	id[0] ^= 1
	if isValidForIPv4(id, ip) {
		t.Fatal("tampered ID accepted")
	}
	if !isValidForIPv4([idSize]byte{}, net.IPv4(127, 0, 0, 1)) {
		t.Fatal("loopback IDs should be accepted")
	}
}
