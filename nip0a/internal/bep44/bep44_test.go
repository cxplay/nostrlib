package bep44

import (
	"bytes"
	"fmt"
	"testing"

	"fiatjaf.com/nostr"
)

func TestSignable(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000001")
	pk := sk.Public()

	got := Signable(pk, 1_700_000_000_123_456, []byte("value"))
	want := fmt.Sprintf(`[0,"%s",1700000000,20007,[],"dmFsdWU="]`, pk.Hex())
	if string(got) != want {
		t.Fatalf("Signable() = %q, want %q", got, want)
	}
}

func TestSignVerify(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000001")
	pk := sk.Public()
	seq := int64(1_700_000_000_123_456)

	sig, err := Sign(sk, seq, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pk, seq, []byte("value"), sig) {
		t.Fatal("signature did not verify")
	}
	if Verify(pk, seq, []byte("other"), sig) {
		t.Fatal("signature verified for the wrong value")
	}

	// The event created_at binds the timestamp at whole-second precision.
	if !Verify(pk, seq+1, []byte("value"), sig) {
		t.Fatal("signature did not verify within the same second")
	}
	if Verify(pk, seq+1_000_000, []byte("value"), sig) {
		t.Fatal("signature verified for a different second")
	}
}

func TestTargetFromKey(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	got := TargetFromKey(key, nil)
	want := TargetFromKey(key, []byte{})
	if got != want {
		t.Fatal("empty and nil salts should hash the same")
	}
	if TargetFromKey(key, []byte("salt")) == got {
		t.Fatal("salt did not change the target")
	}
}
