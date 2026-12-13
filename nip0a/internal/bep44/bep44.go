// Package bep44 implements the parts of BEP44 that masterline and pakrr need:
// the sha1 target of a mutable item and the NIP-01 Nostr event used as the
// signing envelope for its value.
package bep44

import (
	"crypto/sha1"
	"encoding/base64"

	"fiatjaf.com/nostr"
)

// SignedPacketKind is the kind of the Nostr event used to sign pakrr packets.
const SignedPacketKind nostr.Kind = 20007

// Target is the 20-byte DHT target for a mutable item.
type Target = [20]byte

// TargetFromKey returns sha1(key [+ salt]), the DHT target of a mutable item.
func TargetFromKey(key, salt []byte) Target {
	h := sha1.New()
	h.Write(key)
	h.Write(salt)
	var target Target
	copy(target[:], h.Sum(nil))
	return target
}

// SigningEvent builds the NIP-01 event that authenticates a pakrr packet.
//
// The event has kind 20007, no tags, created_at equal to seq in seconds (seq is
// in microseconds), and the packet bytes base64-encoded in content. The event
// itself is never stored or published; it is reconstructed from the packet
// when verifying.
func SigningEvent(publicKey [32]byte, seq int64, value []byte) *nostr.Event {
	if seq < 0 {
		seq = 0
	}
	return &nostr.Event{
		PubKey:    nostr.PubKey(publicKey),
		CreatedAt: nostr.Timestamp(seq / 1_000_000),
		Kind:      SignedPacketKind,
		Content:   base64.StdEncoding.EncodeToString(value),
	}
}

// Signable returns the canonical serialization of SigningEvent. It is the byte
// string whose SHA-256 is signed by the Nostr signature.
func Signable(publicKey [32]byte, seq int64, value []byte) []byte {
	return SigningEvent(publicKey, seq, value).Serialize()
}

// Sign signs value at seq with secretKey.
func Sign(secretKey [32]byte, seq int64, value []byte) ([64]byte, error) {
	event := SigningEvent(nostr.GetPublicKey(secretKey), seq, value)
	if err := event.Sign(secretKey); err != nil {
		var sig [64]byte
		return sig, err
	}
	return event.Sig, nil
}

// Verify checks the Nostr event signature over value at seq for the given
// x-only public key.
func Verify(publicKey [32]byte, seq int64, value []byte, sig [64]byte) bool {
	event := SigningEvent(publicKey, seq, value)
	event.Sig = sig
	return event.VerifySignature()
}
