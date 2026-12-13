package nip0a

import (
	"context"
	"sync"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/keyer"
	"fiatjaf.com/nostr/nip0a/pakrr"
	"fiatjaf.com/nostr/nip19"
	"golang.org/x/net/dns/dnsmessage"
)

type fakeBackend struct {
	mu     sync.Mutex
	packet *pakrr.Packet
	puts   int
}

func (f *fakeBackend) Resolve(context.Context, nostr.PubKey) (*pakrr.Packet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.packet == nil {
		return nil, ErrNotFound
	}
	return f.packet, nil
}

func (f *fakeBackend) Publish(_ context.Context, packet *pakrr.Packet) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.packet = packet
	f.puts++
	return 1, nil
}

func TestPublishAndResolveRelays(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000009")
	signer := keyer.NewPlainKeySigner(sk)
	backend := &fakeBackend{}
	client, err := NewClient(Config{Backends: []Backend{backend}, TTL: 60})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"wss://relay.one.example", "wss://relay.two.example"}
	if err := client.PublishWriteRelays(context.Background(), signer, want); err != nil {
		t.Fatal(err)
	}
	if backend.puts != 1 {
		t.Fatalf("puts = %d", backend.puts)
	}

	got, err := client.ResolveWriteRelays(context.Background(), sk.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("relays = %#v, want %#v", got, want)
	}

	// Everything should live at the canonical name.
	_, canonical, _ := canonicalName(sk.Public())
	resources, err := backend.packet.Resources()
	if err != nil {
		t.Fatal(err)
	}
	for _, rr := range resources {
		if rr.Header.Name.String() != canonical+"." {
			t.Fatalf("record name = %q, want %q", rr.Header.Name, canonical)
		}
	}
}

func TestPublishMergesOtherRecords(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("000000000000000000000000000000000000000000000000000000000000000a")
	signer := keyer.NewPlainKeySigner(sk)
	pk := sk.Public()

	otherName, _ := dnsmessage.NewName("_other." + nip19.EncodeNpub(pk) + ".")
	old, err := pakrr.Build(context.Background(), signer, []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: otherName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.TXTResource{TXT: []string{"keep me"}},
	}}, 10)
	if err != nil {
		t.Fatal(err)
	}

	backend := &fakeBackend{packet: old}
	client, err := NewClient(Config{Backends: []Backend{backend}})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.PublishWriteRelays(context.Background(), signer, []string{"wss://relay.example"}); err != nil {
		t.Fatal(err)
	}

	resources, err := backend.packet.Resources()
	if err != nil {
		t.Fatal(err)
	}
	var kept bool
	for _, rr := range resources {
		if txt, ok := rr.Body.(*dnsmessage.TXTResource); ok && len(txt.TXT) == 1 && txt.TXT[0] == "keep me" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("unrelated record was not preserved")
	}
	if backend.packet.Timestamp <= old.Timestamp {
		t.Fatal("timestamp was not advanced")
	}
}

func TestParseRelayValue(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"wss://relay.example", []string{"wss://relay.example"}},
		{"write wss://relay.example", []string{"wss://relay.example"}},
		{"write=wss://relay.example", []string{"wss://relay.example"}},
		{"read wss://relay.example", nil},
		{"r=wss://relay.example", nil},
		{"wss://a wss://b", []string{"wss://a", "wss://b"}},
	}
	for _, tc := range cases {
		got := parseRelayValue(tc.in)
		if len(got) != len(tc.want) {
			t.Fatalf("parseRelayValue(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("parseRelayValue(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
		}
	}
}
