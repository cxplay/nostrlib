package pakrr

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/keyer"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip0a/dht"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
	"fiatjaf.com/nostr/nip19"
	"golang.org/x/net/dns/dnsmessage"
)

func newTestGateway(t *testing.T) (*Server, *httptest.Server, *dht.Node) {
	t.Helper()
	seed, err := dht.New(dht.Config{
		BindIP:       net.IPv4(127, 0, 0, 1),
		Serve:        true,
		QueryTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { seed.Close() })

	relay := khatru.NewRelay()
	gw, err := New(relay, Config{
		DHT: dht.Config{
			BindIP:       net.IPv4(127, 0, 0, 1),
			Bootstrap:    []string{seed.Addr().String()},
			QueryTimeout: 300 * time.Millisecond,
		},
		CacheMinTTL:    60,
		CacheMaxTTL:    3600,
		ResolveTimeout: 2 * time.Second,
		PublishTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Close() })

	server := httptest.NewServer(relay)
	t.Cleanup(server.Close)
	return gw, server, seed
}

func testPacket(t *testing.T, sk nostr.SecretKey, timestamp uint64) *nipakrr.Packet {
	t.Helper()
	signer := keyer.NewPlainKeySigner(sk)
	pk := sk.Public()
	name, err := dnsmessage.NewName("_write." + nip19.EncodeNpub(pk) + ".")
	if err != nil {
		t.Fatal(err)
	}
	packet, err := nipakrr.Build(context.Background(), signer, []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{
			Name:  name,
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassINET,
			TTL:   120,
		},
		Body: &dnsmessage.TXTResource{TXT: []string{"wss://relay.example.com"}},
	}}, timestamp)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func putPacket(t *testing.T, url string, packet *nipakrr.Packet) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut,
		url+"/"+nip19.EncodeNpub(packet.PublicKey), bytes.NewReader(packet.RelayPayload()))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestGatewayPutAndGet(t *testing.T) {
	_, server, seed := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000021")
	packet := testPacket(t, sk, 20_000_000)

	res := putPacket(t, server.URL, packet)
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("PUT status = %d (%s)", res.StatusCode, body)
	}
	if got := res.Header.Get(nipakrr.StoredNodesHeader); got != "1" {
		t.Fatalf("%s = %q, want 1", nipakrr.StoredNodesHeader, got)
	}
	if seed.StoreLen() != 1 {
		t.Fatalf("seed store len = %d, want 1", seed.StoreLen())
	}

	res, err := http.Get(server.URL + "/" + nip19.EncodeNpub(packet.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("GET status = %d (%s)", res.StatusCode, body)
	}
	if got := res.Header.Get("Content-Type"); got != nipakrr.GatewayContentType {
		t.Fatalf("content type = %q", got)
	}
	if got := res.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("CORS origin = %q", got)
	}
	body, _ := io.ReadAll(res.Body)
	if !bytes.Equal(body, packet.RelayPayload()) {
		t.Fatal("GET body was not the relay payload")
	}

	lastModified := res.Header.Get("Last-Modified")
	if lastModified == "" {
		t.Fatal("missing Last-Modified")
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/"+nip19.EncodeNpub(packet.PublicKey), nil)
	req.Header.Set("If-Modified-Since", lastModified)
	res2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional GET status = %d, want 304", res2.StatusCode)
	}
}

func TestGatewayRejectsOlderPacket(t *testing.T) {
	_, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000022")

	newer := testPacket(t, sk, 20_000_000)
	res := putPacket(t, server.URL, newer)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("newer PUT status = %d", res.StatusCode)
	}

	older := testPacket(t, sk, 10_000_000)
	res = putPacket(t, server.URL, older)
	defer res.Body.Close()
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("older PUT status = %d, want 409", res.StatusCode)
	}
}

func TestGatewayNotFound(t *testing.T) {
	_, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000023")

	res, err := http.Get(server.URL + "/" + nip19.EncodeNpub(sk.Public()) + "?policy=NetworkOnly")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("GET status = %d, want 404", res.StatusCode)
	}
}

func TestGatewayRejectsLargeBody(t *testing.T) {
	_, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000024")

	req, _ := http.NewRequest(http.MethodPut,
		server.URL+"/"+nip19.EncodeNpub(sk.Public()), bytes.NewReader(make([]byte, nipakrr.MaxPayload+1)))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT status = %d, want 413", res.StatusCode)
	}
}

func TestGatewayCacheOnly(t *testing.T) {
	_, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000025")
	packet := testPacket(t, sk, 20_000_000)

	res := putPacket(t, server.URL, packet)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status = %d", res.StatusCode)
	}

	res, err := http.Get(server.URL + "/" + nip19.EncodeNpub(packet.PublicKey) + "?policy=CacheOnly")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("CacheOnly GET status = %d, want 200", res.StatusCode)
	}
}

func TestGatewayWithoutDHT(t *testing.T) {
	relay := khatru.NewRelay()
	gw, err := New(relay, Config{DisableDHT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Close() })

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000026")
	packet := testPacket(t, sk, 20_000_000)
	if err := gw.Cache().Put(context.Background(), nipakrr.NewCachedPacket(packet)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(relay)
	defer server.Close()

	res, err := http.Get(server.URL + "/" + nip19.EncodeNpub(packet.PublicKey) + "?policy=CacheOnly")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("CacheOnly GET status = %d, want 200", res.StatusCode)
	}

	put := putPacket(t, server.URL, packet)
	defer put.Body.Close()
	if put.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("PUT status = %d, want 503", put.StatusCode)
	}
}

func TestGatewayWithClient(t *testing.T) {
	gw, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000027")
	packet := testPacket(t, sk, 20_000_000)

	client, err := nipakrr.NewClient(server.URL, server.Client(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	storedOn, err := client.Put(ctx, packet)
	if err != nil {
		t.Fatal(err)
	}
	if storedOn != 1 {
		t.Fatalf("stored on %d nodes, want 1", storedOn)
	}
	if stats := gw.Stats(); stats.CacheSize != 1 || stats.DHT == nil {
		t.Fatalf("stats = %+v", stats)
	}

	cached, err := client.GetWithPolicy(ctx, packet.PublicKey, nipakrr.NetworkOnly)
	if err != nil {
		t.Fatal(err)
	}
	if cached.Packet.Hash() != packet.Hash() {
		t.Fatal("client GET returned a different packet")
	}

	if _, err := client.GetAfter(ctx, packet.PublicKey, packet.Timestamp); err != nipakrr.ErrNotFound {
		t.Fatalf("GetAfter(current) error = %v, want ErrNotFound", err)
	}
}

func TestGatewayInvalidSignedPacketSeq(t *testing.T) {
	gw, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000028")
	pk := sk.Public()
	value := []byte("this is not a dns packet")
	event := nostr.Event{
		PubKey:    pk,
		CreatedAt: 0,
		Kind:      20007,
		Content:   base64.StdEncoding.EncodeToString(value),
	}
	if err := event.Sign(sk); err != nil {
		t.Fatal(err)
	}
	targetHash := sha1.Sum(pk[:])
	var target [20]byte
	copy(target[:], targetHash[:])
	item := &dht.MutableItem{
		Target: target,
		Key:    pk,
		Value:  value,
		Seq:    42,
		Sig:    event.Sig,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := gw.Node().PutMutable(ctx, item); err != nil {
		t.Fatal(err)
	}

	res, err := http.Get(server.URL + "/" + nip19.EncodeNpub(pk) + "?policy=NetworkOnly")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("GET status = %d, want 404", res.StatusCode)
	}
	if got := res.Header.Get(nipakrr.InvalidSignedPacketSeqHeader); got != "42" {
		t.Fatalf("%s = %q, want 42", nipakrr.InvalidSignedPacketSeqHeader, got)
	}
}

func TestGatewayRefreshesExpiredCache(t *testing.T) {
	gw, server, _ := newTestGateway(t)
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000029")
	packet := testPacket(t, sk, 30_000_000)

	res := putPacket(t, server.URL, packet)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status = %d", res.StatusCode)
	}

	// Age the cached copy past its TTL. The DHT still has the same packet, so
	// a CacheFirst GET must find it again instead of reporting not found.
	expired := &nipakrr.CachedPacket{Packet: packet, LastSeen: time.Now().Add(-time.Hour)}
	if err := gw.cache.Put(context.Background(), expired); err != nil {
		t.Fatal(err)
	}

	res, err := http.Get(server.URL + "/" + nip19.EncodeNpub(packet.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if !bytes.Equal(body, packet.RelayPayload()) {
		t.Fatal("GET body was not the relay payload")
	}
	cached, err := gw.cache.Get(context.Background(), packet.PublicKey)
	if err != nil || cached == nil || time.Since(cached.LastSeen) > time.Minute {
		t.Fatal("cache entry was not refreshed")
	}
}
