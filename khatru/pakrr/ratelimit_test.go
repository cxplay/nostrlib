package pakrr

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip0a/dht"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
	"fiatjaf.com/nostr/nip19"
)

func TestIPRateLimiter(t *testing.T) {
	l := newIPRateLimiter(1, 1)
	now := time.Unix(1000, 0)

	if !l.allow("a", now) {
		t.Fatal("first request denied")
	}
	if l.allow("a", now) {
		t.Fatal("second request in the same instant allowed")
	}
	if !l.allow("a", now.Add(time.Second)) {
		t.Fatal("request after refill denied")
	}
	if !l.allow("b", now) {
		t.Fatal("separate IP denied")
	}
}

func TestGatewayHTTPRateLimit(t *testing.T) {
	relay := khatru.NewRelay()
	gw, err := New(relay, Config{
		DisableDHT: true,
		RateLimit: &RateLimitConfig{
			HTTPRequestsPerSecond: 0.0001,
			HTTPBurst:             1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Close() })

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000031")
	packet := testPacket(t, sk, 20_000_000)
	if err := gw.Cache().Put(context.Background(), nipakrr.NewCachedPacket(packet)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(relay)
	defer server.Close()

	url := server.URL + "/" + nip19.EncodeNpub(packet.PublicKey) + "?policy=CacheOnly"
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("first GET status = %d, want 200", res.StatusCode)
	}

	res, err = http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second GET status = %d, want 429", res.StatusCode)
	}
}

func TestGatewayUserDHTRateLimit(t *testing.T) {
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
		RateLimit: &RateLimitConfig{
			HTTPRequestsPerSecond:          1000,
			HTTPBurst:                      1000,
			UserDHTOperationsPerSecond:     0.0001,
			UserDHTOperationsBurst:         1,
			IncomingDHTOperationsPerSecond: 1000,
			IncomingDHTOperationsBurst:     1000,
		},
		ResolveTimeout: 2 * time.Second,
		PublishTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Close() })

	server := httptest.NewServer(relay)
	defer server.Close()

	first := testPacket(t, nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000032"), 20_000_000)
	res := putPacket(t, server.URL, first)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("first PUT status = %d, want 204", res.StatusCode)
	}

	second := testPacket(t, nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000033"), 20_000_000)
	res = putPacket(t, server.URL, second)
	defer res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second PUT status = %d, want 429", res.StatusCode)
	}
}
