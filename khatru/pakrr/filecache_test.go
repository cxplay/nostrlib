package pakrr

import (
	"context"
	"os"
	"testing"

	"fiatjaf.com/nostr"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
)

func TestFileCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cache, err := NewFileCache(dir)
	if err != nil {
		t.Fatal(err)
	}

	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000041")
	packet := testPacket(t, sk, 20_000_000)
	if err := cache.Put(context.Background(), nipakrr.NewCachedPacket(packet)); err != nil {
		t.Fatal(err)
	}
	if got := cache.Len(); got != 1 {
		t.Fatalf("cache len = %d, want 1", got)
	}

	got, err := cache.Get(context.Background(), packet.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Packet.Hash() != packet.Hash() {
		t.Fatal("cache did not return the stored packet")
	}

	// A new FileCache over the same directory sees the packet.
	reopened, err := NewFileCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = reopened.Get(context.Background(), packet.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Packet.Hash() != packet.Hash() {
		t.Fatal("persisted packet was not returned after reopen")
	}

	if err := reopened.Delete(context.Background(), packet.PublicKey); err != nil {
		t.Fatal(err)
	}
	got, err = reopened.Get(context.Background(), packet.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("deleted packet was returned")
	}
}

func TestFileCacheIgnoresCorruptFile(t *testing.T) {
	dir := t.TempDir()
	cache, err := NewFileCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000042")
	pk := sk.Public()
	if err := os.WriteFile(cache.path(pk), []byte("not a cache entry"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := cache.Get(context.Background(), pk)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("corrupt cache entry was returned")
	}
	if _, err := os.Stat(cache.path(pk)); !os.IsNotExist(err) {
		t.Fatal("corrupt cache entry was not removed")
	}
}
