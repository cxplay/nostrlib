// Package bep44 implements the small part of BEP44 that masterline and pakrr
// need: the canonical signable byte string and secp256k1/BIP340 signatures over
// its SHA-256 hash.
package bep44

import (
	"crypto/sha1"
	"crypto/sha256"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Target is the 20-byte DHT target for a mutable item.
type Target = [20]byte

// Signable returns the exact bytes covered by a BEP44 mutable item signature.
// Masterline (and therefore pakrr) signs the SHA-256 hash of this string, as
// k256's schnorr::Signer does, rather than the string itself.
func Signable(seq int64, value []byte) []byte {
	prefix := fmt.Sprintf("3:seqi%de1:v%d:", seq, len(value))
	out := make([]byte, 0, len(prefix)+len(value))
	out = append(out, prefix...)
	out = append(out, value...)
	return out
}

// TargetFromKey returns sha1(key [+ salt]), the DHT target of a mutable item.
func TargetFromKey(key, salt []byte) Target {
	h := sha1.New()
	h.Write(key)
	h.Write(salt)
	var target Target
	copy(target[:], h.Sum(nil))
	return target
}

// SignDigest signs message, hashing it with SHA-256 first (matching k256's
// schnorr::Signer used by masterline and pakrr).
func SignDigest(secretKey [32]byte, message []byte) ([64]byte, error) {
	var sig [64]byte
	priv, _ := btcec.PrivKeyFromBytes(secretKey[:])
	digest := sha256.Sum256(message)
	s, err := schnorr.Sign(priv, digest[:])
	if err != nil {
		return sig, err
	}
	copy(sig[:], s.Serialize())
	return sig, nil
}

// VerifyDigest checks a BIP340 signature over SHA-256(message).
func VerifyDigest(publicKey [32]byte, message []byte, sig [64]byte) bool {
	pk, err := schnorr.ParsePubKey(publicKey[:])
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig[:])
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return s.Verify(digest[:], pk)
}

// Sign signs value at seq with secretKey.
func Sign(secretKey [32]byte, seq int64, value []byte) ([64]byte, error) {
	return SignDigest(secretKey, Signable(seq, value))
}

// Verify checks a BIP340 signature over value at seq for the given x-only key.
func Verify(publicKey [32]byte, seq int64, value []byte, sig [64]byte) bool {
	return VerifyDigest(publicKey, Signable(seq, value), sig)
}
