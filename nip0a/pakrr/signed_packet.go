// Package pakrr implements just enough of the pakrr protocol for nip0a:
// signed DNS packets, relay payload encoding, and an HTTP relay client.
package pakrr

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip0a/internal/bep44"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	// MaxDNSPacket is the maximum encoded DNS packet size accepted by pakrr.
	MaxDNSPacket = 1000
	// MaxPayload is the maximum relay payload size: signature + timestamp + DNS.
	MaxPayload = 64 + 8 + MaxDNSPacket
)

// Packet is a pakrr signed DNS packet.
type Packet struct {
	PublicKey nostr.PubKey
	Signature [64]byte
	// Timestamp is the BEP44 sequence number, in microseconds since the Unix
	// epoch, encoded big-endian in the wire format.
	Timestamp uint64
	DNS       []byte
}

// FromParts creates a Packet from its wire parts without verifying the
// signature. Call Verify before trusting it.
func FromParts(pubkey nostr.PubKey, sig [64]byte, timestamp uint64, dns []byte) *Packet {
	return &Packet{
		PublicKey: pubkey,
		Signature: sig,
		Timestamp: timestamp,
		DNS:       append([]byte(nil), dns...),
	}
}

// Signable is the canonical Nostr event serialization covered by the packet
// signature.
func Signable(publicKey nostr.PubKey, timestamp uint64, dns []byte) []byte {
	return bep44.Signable(publicKey, int64(timestamp), dns)
}

// Verify checks the packet signature and DNS packet structure.
func (p *Packet) Verify() error {
	if p == nil {
		return fmt.Errorf("pakrr: nil packet")
	}
	if p.Timestamp > uint64(^uint64(0)>>1) {
		return fmt.Errorf("pakrr: timestamp out of range")
	}
	if len(p.DNS) > MaxDNSPacket {
		return fmt.Errorf("pakrr: DNS packet too large")
	}
	if !bep44.Verify(p.PublicKey, int64(p.Timestamp), p.DNS, p.Signature) {
		return fmt.Errorf("pakrr: invalid signature")
	}
	if _, err := p.Resources(); err != nil {
		return fmt.Errorf("pakrr: invalid DNS packet: %w", err)
	}
	return nil
}

// Bytes returns the full serialized packet:
// public key | signature | timestamp | DNS packet.
func (p *Packet) Bytes() []byte {
	out := make([]byte, 32+64+8+len(p.DNS))
	copy(out[0:32], p.PublicKey[:])
	copy(out[32:96], p.Signature[:])
	binary.BigEndian.PutUint64(out[96:104], p.Timestamp)
	copy(out[104:], p.DNS)
	return out
}

// RelayPayload returns signature | timestamp | DNS packet.
func (p *Packet) RelayPayload() []byte {
	out := make([]byte, 64+8+len(p.DNS))
	copy(out[0:64], p.Signature[:])
	binary.BigEndian.PutUint64(out[64:72], p.Timestamp)
	copy(out[72:], p.DNS)
	return out
}

// FromRelayPayload parses and verifies a relay payload for the given key.
func FromRelayPayload(pubkey nostr.PubKey, payload []byte) (*Packet, error) {
	if len(payload) < 72 {
		return nil, fmt.Errorf("pakrr: relay payload too short")
	}
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("pakrr: relay payload too large")
	}
	var sig [64]byte
	copy(sig[:], payload[0:64])
	ts := binary.BigEndian.Uint64(payload[64:72])
	p := FromParts(pubkey, sig, ts, payload[72:])
	if err := p.Verify(); err != nil {
		return nil, err
	}
	return p, nil
}

// FromBytes parses a full serialized packet and verifies it.
func FromBytes(data []byte) (*Packet, error) {
	if len(data) < 104 {
		return nil, fmt.Errorf("pakrr: packet too short")
	}
	var pubkey nostr.PubKey
	copy(pubkey[:], data[0:32])
	var sig [64]byte
	copy(sig[:], data[32:96])
	ts := binary.BigEndian.Uint64(data[96:104])
	p := FromParts(pubkey, sig, ts, data[104:])
	if err := p.Verify(); err != nil {
		return nil, err
	}
	return p, nil
}

// Resources parses the DNS answer records.
func (p *Packet) Resources() ([]dnsmessage.Resource, error) {
	var parser dnsmessage.Parser
	if _, err := parser.Start(p.DNS); err != nil {
		return nil, err
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, err
	}
	return parser.AllAnswers()
}

// Build creates and signs a packet from DNS answer resources.
func Build(ctx context.Context, signer nostr.Signer, resources []dnsmessage.Resource, timestamp uint64) (*Packet, error) {
	pubkey, err := signer.GetPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	if timestamp > uint64(^uint64(0)>>1) {
		return nil, fmt.Errorf("pakrr: timestamp out of range")
	}

	header := dnsmessage.Header{
		Response:      true,
		Authoritative: true,
	}
	builder := dnsmessage.NewBuilder(nil, header)
	builder.EnableCompression()
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	for _, rr := range resources {
		if err := addAnswer(&builder, rr); err != nil {
			return nil, err
		}
	}
	dnsPacket, err := builder.Finish()
	if err != nil {
		return nil, err
	}
	if len(dnsPacket) > MaxDNSPacket {
		return nil, fmt.Errorf("pakrr: DNS packet is %d bytes (max %d)", len(dnsPacket), MaxDNSPacket)
	}

	event := bep44.SigningEvent(pubkey, int64(timestamp), dnsPacket)
	if err := signer.SignEvent(ctx, event); err != nil {
		return nil, err
	}
	if !bep44.Verify(pubkey, int64(timestamp), dnsPacket, event.Sig) {
		return nil, fmt.Errorf("pakrr: signer produced an invalid signature")
	}
	return &Packet{
		PublicKey: pubkey,
		Signature: event.Sig,
		Timestamp: timestamp,
		DNS:       dnsPacket,
	}, nil
}

// Hash returns a stable representation for caches and logs.
func (p *Packet) Hash() [32]byte {
	return sha256.Sum256(p.Bytes())
}

func addAnswer(builder *dnsmessage.Builder, rr dnsmessage.Resource) error {
	h := rr.Header
	switch body := rr.Body.(type) {
	case *dnsmessage.AResource:
		return builder.AResource(h, *body)
	case *dnsmessage.AAAAResource:
		return builder.AAAAResource(h, *body)
	case *dnsmessage.CNAMEResource:
		return builder.CNAMEResource(h, *body)
	case *dnsmessage.TXTResource:
		return builder.TXTResource(h, *body)
	case *dnsmessage.NSResource:
		return builder.NSResource(h, *body)
	case *dnsmessage.PTRResource:
		return builder.PTRResource(h, *body)
	case *dnsmessage.MXResource:
		return builder.MXResource(h, *body)
	case *dnsmessage.SOAResource:
		return builder.SOAResource(h, *body)
	case *dnsmessage.SRVResource:
		return builder.SRVResource(h, *body)
	case *dnsmessage.UnknownResource:
		return builder.UnknownResource(h, *body)
	default:
		return fmt.Errorf("pakrr: unsupported DNS resource body %T", rr.Body)
	}
}
