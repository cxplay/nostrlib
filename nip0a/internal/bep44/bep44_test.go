package bep44

import (
	"bytes"
	"testing"

	"fiatjaf.com/nostr"
)

func TestSignable(t *testing.T) {
	got := Signable(4, []byte("Hello world!"))
	want := []byte("3:seqi4e1:v12:Hello world!")
	if !bytes.Equal(got, want) {
		t.Fatalf("Signable() = %q, want %q", got, want)
	}
}

func TestSignVerify(t *testing.T) {
	sk := nostr.MustSecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000001")
	pk := sk.Public()

	sig, err := Sign(sk, 123, []byte("value"))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pk, 123, []byte("value"), sig) {
		t.Fatal("signature did not verify")
	}
	if Verify(pk, 124, []byte("value"), sig) {
		t.Fatal("signature verified for the wrong sequence")
	}
	if Verify(pk, 123, []byte("other"), sig) {
		t.Fatal("signature verified for the wrong value")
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
