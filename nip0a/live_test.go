package nip0a

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/keyer"
)

// TestLiveDHTAndRelays publishes through one transport and resolves through
// the other, against the public nostrline DHT and the default pakrr relays.
// It is skipped unless NIP0A_LIVE is set.
func TestLiveDHTAndRelays(t *testing.T) {
	if os.Getenv("NIP0A_LIVE") == "" {
		t.Skip("set NIP0A_LIVE=1 to run tests against the public DHT and relays")
	}

	dhtOnly, err := NewClient(Config{RelayURLs: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	defer dhtOnly.Close()

	for _, relay := range DefaultRelayURLs {
		t.Run(relay, func(t *testing.T) {
			relayOnly, err := NewClient(Config{Bootstrap: []string{}, RelayURLs: []string{relay}})
			if err != nil {
				t.Fatal(err)
			}

			for _, dir := range []struct {
				name     string
				pub, res *Client
			}{
				{"dht->relay", dhtOnly, relayOnly},
				{"relay->dht", relayOnly, dhtOnly},
			} {
				sk := nostr.Generate()
				want := []string{"wss://" + sk.Public().Hex()[:12] + ".example.com"}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				start := time.Now()
				if err := dir.pub.PublishWriteRelays(ctx, keyer.NewPlainKeySigner(sk), want); err != nil {
					cancel()
					t.Fatalf("%s: publish: %v", dir.name, err)
				}
				t.Logf("%s: published in %s", dir.name, time.Since(start))

				start = time.Now()
				got, err := dir.res.ResolveWriteRelays(ctx, sk.Public())
				cancel()
				if err != nil {
					t.Fatalf("%s: resolve: %v", dir.name, err)
				}
				if !slices.Equal(got, want) {
					t.Fatalf("%s: got %v, want %v", dir.name, got, want)
				}
				t.Logf("%s: resolved in %s", dir.name, time.Since(start))
			}
		})
	}
}
