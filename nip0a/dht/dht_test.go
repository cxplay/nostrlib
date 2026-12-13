package dht

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

func TestBencodeRoundTrip(t *testing.T) {
	in := map[string]any{
		"t": []byte("ab"),
		"y": []byte("q"),
		"a": map[string]any{
			"id":    bytes.Repeat([]byte{7}, 20),
			"seq":   int64(123),
			"want":  []any{[]byte("n4")},
			"token": []byte{0, 1, 2},
		},
	}
	encoded, err := encodeBencode(in)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeBencode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got := asMap(decoded)
	if string(asBytes(got["t"])) != "ab" {
		t.Fatal("transaction id did not round trip")
	}
	args := asMap(got["a"])
	if seq, _ := asInt(args["seq"]); seq != 123 {
		t.Fatalf("seq = %v", args["seq"])
	}
}

func TestCompactNodes(t *testing.T) {
	raw := make([]byte, 26)
	copy(raw[0:20], bytes.Repeat([]byte{9}, 20))
	copy(raw[20:24], []byte{1, 2, 3, 4})
	raw[24], raw[25] = 0x1a, 0xe1
	nodes := parseCompactNodes(raw)
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes", len(nodes))
	}
	if !nodes[0].Known {
		t.Fatal("id should be known")
	}
	if nodes[0].Addr.String() != "1.2.3.4:6881" {
		t.Fatalf("addr = %s", nodes[0].Addr)
	}
}

func TestGetAndPut(t *testing.T) {
	server, addr := newFakeNode(t)
	defer server.Close()

	c, err := New(Config{Bootstrap: []string{addr}, QueryTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000007")
	pk := sk.Public()
	value := []byte("hello")
	seq := int64(99)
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
	server.setItem(item)

	got, err := c.GetMutable(context.Background(), pk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Value, value) || got.Seq != seq {
		t.Fatal("get returned the wrong item")
	}

	server.setItem(nil)
	n, err := c.PutMutable(context.Background(), item)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("put succeeded on %d nodes, want 1", n)
	}
	if server.item() == nil {
		t.Fatal("put did not reach the fake node")
	}
}

func TestPutUsesCachedLookup(t *testing.T) {
	server, addr := newFakeNode(t)
	defer server.Close()

	c, err := New(Config{Bootstrap: []string{addr}, QueryTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000008")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for seq := int64(1); seq <= 2; seq++ {
		value := []byte("hello")
		pk := sk.Public()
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
		if _, err := c.PutMutable(ctx, item); err != nil {
			t.Fatal(err)
		}
	}

	gets, puts := server.counts()
	if gets != 1 {
		t.Fatalf("get queries = %d, want 1 (second put should use the lookup cache)", gets)
	}
	if puts != 2 {
		t.Fatalf("put queries = %d, want 2", puts)
	}
}

type fakeNode struct {
	conn *net.UDPConn
	id   [20]byte

	mu     sync.Mutex
	stored *MutableItem
	gets   int
	puts   int
}

func newFakeNode(t *testing.T) (*fakeNode, string) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNode{conn: conn}
	copy(f.id[:], []byte("01234567890123456789"))
	go f.loop()
	return f, conn.LocalAddr().String()
}

func (f *fakeNode) Close() { f.conn.Close() }

func (f *fakeNode) setItem(item *MutableItem) {
	f.mu.Lock()
	f.stored = item
	f.mu.Unlock()
}

func (f *fakeNode) item() *MutableItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stored
}

func (f *fakeNode) counts() (gets, puts int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets, f.puts
}

func (f *fakeNode) loop() {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := parseMessage(buf[:n])
		if err != nil || msg.Y != "q" {
			continue
		}
		reply := map[string]any{
			"id":    f.id[:],
			"token": []byte("token"),
		}
		switch msg.Q {
		case "get":
			f.mu.Lock()
			f.gets++
			item := f.stored
			f.mu.Unlock()
			if item != nil {
				reply["v"] = item.Value
				reply["k"] = item.Key[:]
				reply["seq"] = item.Seq
				reply["sig"] = item.Sig[:]
			}
		case "put":
			v := asBytes(msg.A["v"])
			k := asBytes(msg.A["k"])
			seq, _ := asInt(msg.A["seq"])
			sig := asBytes(msg.A["sig"])
			if len(k) != 32 || len(sig) != 64 {
				continue
			}
			var item MutableItem
			copy(item.Key[:], k)
			item.Value = append([]byte(nil), v...)
			item.Seq = seq
			copy(item.Sig[:], sig)
			item.Target = bep44.TargetFromKey(item.Key[:], nil)
			if !item.Verify() {
				continue
			}
			f.mu.Lock()
			f.puts++
			f.stored = &item
			f.mu.Unlock()
		default:
			continue
		}
		out, err := encodeBencode(map[string]any{"t": msg.T, "y": []byte("r"), "r": reply})
		if err != nil {
			continue
		}
		f.conn.WriteToUDP(out, addr)
	}
}
