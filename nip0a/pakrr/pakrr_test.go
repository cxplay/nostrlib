package pakrr

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/keyer"
	"fiatjaf.com/nostr/nip19"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPacketRoundTrip(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000003")
	signer := keyer.NewPlainKeySigner(sk)
	pk := sk.Public()

	name, err := dnsmessage.NewName("_write." + nip19.EncodeNpub(pk) + ".")
	if err != nil {
		t.Fatal(err)
	}
	rr := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.TXTResource{TXT: []string{"wss://relay.example.com"}},
	}

	packet, err := Build(context.Background(), signer, []dnsmessage.Resource{rr}, 123456789)
	if err != nil {
		t.Fatal(err)
	}
	if err := packet.Verify(); err != nil {
		t.Fatal(err)
	}

	fromBytes, err := FromBytes(packet.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if fromBytes.Timestamp != packet.Timestamp || fromBytes.PublicKey != packet.PublicKey {
		t.Fatal("bytes round trip changed packet")
	}

	fromRelay, err := FromRelayPayload(pk, packet.RelayPayload())
	if err != nil {
		t.Fatal(err)
	}
	if fromRelay.Hash() != packet.Hash() {
		t.Fatal("relay payload round trip changed packet")
	}

	tampered := packet.RelayPayload()
	tampered[0] ^= 1
	if _, err := FromRelayPayload(pk, tampered); err == nil {
		t.Fatal("tampered packet was accepted")
	}
}

func TestRelayClient(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000004")
	signer := keyer.NewPlainKeySigner(sk)
	pk := sk.Public()

	packet, err := Build(context.Background(), signer, nil, 42)
	if err != nil {
		t.Fatal(err)
	}

	var putBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+nip19.EncodeNpub(pk) {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		switch r.Method {
		case http.MethodPut:
			putBody, _ = io.ReadAll(r.Body)
			w.Header().Set(storedNodesHeader, "3")
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			w.Write(packet.RelayPayload())
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL, server.Client(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	n, err := client.Put(context.Background(), packet)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("stored nodes = %d, want 3", n)
	}

	got, err := client.Get(context.Background(), pk)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash() != packet.Hash() {
		t.Fatal("GET returned a different packet")
	}
	if string(putBody) != string(packet.RelayPayload()) {
		t.Fatal("PUT body was not the relay payload")
	}
}

func TestRelayNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()

	client, err := NewClient(server.URL, server.Client(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(context.Background(), nostr.ZeroPK); err != ErrNotFound {
		t.Fatalf("Get() error = %v, want ErrNotFound", err)
	}
}
