package pakrr

import (
	"bytes"
	"fmt"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip0a/dht"
	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

const (
	// InvalidSignedPacketSeqHeader is set on a 404 when the DHT has a newer
	// mutable item that is not a valid pakrr packet.
	InvalidSignedPacketSeqHeader = "Pakrr-Invalid-Signed-Packet-Seq"
	// GatewayContentType is the content type of a pakrr gateway payload.
	GatewayContentType = "application/pakrr.org/gateways#payload"
	// DefaultMinimumTTL is the default lower bound for gateway cache TTLs.
	DefaultMinimumTTL uint32 = 300
	// DefaultMaximumTTL is the default upper bound for gateway cache TTLs.
	DefaultMaximumTTL uint32 = 24 * 60 * 60
)

// MutableItem converts a packet into a BEP44 mutable item. Pakrr ignores the
// salt, so the item's target is sha1(public key).
func (p *Packet) MutableItem() (*dht.MutableItem, error) {
	if p == nil {
		return nil, fmt.Errorf("pakrr: nil packet")
	}
	if p.Timestamp > uint64(^uint64(0)>>1) {
		return nil, fmt.Errorf("pakrr: timestamp out of range")
	}
	if err := p.Verify(); err != nil {
		return nil, err
	}
	item := &dht.MutableItem{
		Target: bep44.TargetFromKey(p.PublicKey[:], nil),
		Key:    p.PublicKey,
		Value:  append([]byte(nil), p.DNS...),
		Seq:    int64(p.Timestamp),
		Sig:    p.Signature,
	}
	if !item.Verify() {
		return nil, fmt.Errorf("pakrr: packet cannot be represented as a mutable item")
	}
	return item, nil
}

// FromMutableItem converts a DHT mutable item into a verified pakrr packet.
// Items with a salt are rejected because pakrr lookups never use one.
func FromMutableItem(item *dht.MutableItem) (*Packet, error) {
	if item == nil {
		return nil, fmt.Errorf("pakrr: nil mutable item")
	}
	if len(item.Salt) != 0 {
		return nil, fmt.Errorf("pakrr: mutable item has a salt")
	}
	if item.Seq < 0 {
		return nil, fmt.Errorf("pakrr: negative sequence number")
	}
	packet := FromParts(nostr.PubKey(item.Key), item.Sig, uint64(item.Seq), item.Value)
	if err := packet.Verify(); err != nil {
		return nil, err
	}
	return packet, nil
}

// ValidateMutableItem is suitable as dht.Config.Validate for a pakrr node. It
// rejects values that are not signed DNS packets.
func ValidateMutableItem(item *dht.MutableItem) error {
	_, err := FromMutableItem(item)
	return err
}

// NewNode creates a DHT node that accepts only valid pakrr packets. Serve is
// left as configured; set cfg.Serve for a full node.
func NewNode(cfg dht.Config) (*dht.Node, error) {
	if cfg.Validate == nil {
		cfg.Validate = ValidateMutableItem
	} else {
		previous := cfg.Validate
		cfg.Validate = func(item *dht.MutableItem) error {
			if err := ValidateMutableItem(item); err != nil {
				return err
			}
			return previous(item)
		}
	}
	return dht.New(cfg)
}

// TTL returns the smallest DNS answer TTL clamped to [min, max]. Packets with
// no answers use min.
func (p *Packet) TTL(min, max uint32) uint32 {
	if max < min {
		max = min
	}
	resources, err := p.Resources()
	if err != nil || len(resources) == 0 {
		return min
	}
	ttl := resources[0].Header.TTL
	for _, rr := range resources[1:] {
		if rr.Header.TTL < ttl {
			ttl = rr.Header.TTL
		}
	}
	if ttl < min {
		return min
	}
	if ttl > max {
		return max
	}
	return ttl
}

// CachedPacket is a signed packet plus the local time it was last observed.
// LastSeen is not part of the signed packet and must not be sent on the wire.
type CachedPacket struct {
	Packet   *Packet
	LastSeen time.Time
}

// NewCachedPacket wraps a packet with the current time.
func NewCachedPacket(p *Packet) *CachedPacket {
	return &CachedPacket{Packet: p, LastSeen: time.Now()}
}

func (c *CachedPacket) Timestamp() uint64 {
	if c == nil || c.Packet == nil {
		return 0
	}
	return c.Packet.Timestamp
}

// MoreRecentThan compares packet timestamps and breaks ties with the encoded
// DNS packet, matching the Rust implementation.
func (c *CachedPacket) MoreRecentThan(other *CachedPacket) bool {
	if other == nil || other.Packet == nil {
		return c != nil && c.Packet != nil
	}
	if c.Timestamp() != other.Timestamp() {
		return c.Timestamp() > other.Timestamp()
	}
	return bytes.Compare(c.Packet.DNS, other.Packet.DNS) > 0
}

// IsSameAs reports whether both packets have the same signed contents.
func (c *CachedPacket) IsSameAs(other *CachedPacket) bool {
	if c == nil || other == nil || c.Packet == nil || other.Packet == nil {
		return c == other
	}
	return c.Packet.Timestamp == other.Packet.Timestamp &&
		bytes.Equal(c.Packet.DNS, other.Packet.DNS) &&
		c.Packet.PublicKey == other.Packet.PublicKey &&
		c.Packet.Signature == other.Packet.Signature
}

func (c *CachedPacket) TTL(min, max uint32) uint32 {
	if c == nil || c.Packet == nil {
		return min
	}
	return c.Packet.TTL(min, max)
}

// Expired reports whether the packet has outlived its TTL relative to
// LastSeen.
func (c *CachedPacket) Expired(min, max uint32, now time.Time) bool {
	if c == nil || c.LastSeen.IsZero() {
		return true
	}
	elapsed := now.Sub(c.LastSeen)
	if elapsed < 0 {
		return false
	}
	return elapsed >= time.Duration(c.TTL(min, max))*time.Second
}
