package dht

import (
	"encoding/binary"
	"hash/crc32"
	"math/bits"
	"net"
)

const (
	idSize = 20
	// maxDistance is the number of bits in a node ID.
	maxDistance = idSize * 8
)

// distance returns the number of leading matching bits between a and b, i.e.
// 0 for the same ID and 160 for IDs that differ in the first bit.
func distance(a, b [idSize]byte) int {
	var x [idSize]byte
	for i := range x {
		x[i] = a[i] ^ b[i]
	}
	for i, v := range x {
		if v != 0 {
			return maxDistance - (i*8 + bits.LeadingZeros8(v))
		}
	}
	return 0
}

func xorDistance(a, b [idSize]byte) [idSize]byte {
	var out [idSize]byte
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func first21Bits(id []byte) [3]byte {
	if len(id) < 3 {
		return [3]byte{}
	}
	return [3]byte{id[0], id[1], id[2] & 0xf8}
}

const ipv4Mask = 0x030f_3fff

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// idFromIPv4 creates a BEP42-secure node ID for an IPv4 address. r is a random
// byte stored in the last byte of the ID.
func idFromIPv4(ip net.IP, r byte) [idSize]byte {
	var id [idSize]byte
	fillRandom(id[:])
	ip4 := ip.To4()
	if ip4 == nil {
		return id
	}
	prefix := idPrefixIPv4(ip4, r)
	id[0] = prefix[0]
	id[1] = prefix[1]
	id[2] = (prefix[2] & 0xf8) | (id[2] & 0x07)
	id[idSize-1] = r
	return id
}

func idPrefixIPv4(ip net.IP, r byte) [3]byte {
	var masked [4]byte
	copy(masked[:], ip.To4())
	ipInt := binary.BigEndian.Uint32(masked[:])
	ipInt = (ipInt & ipv4Mask) | (uint32(r) << 29)
	binary.BigEndian.PutUint32(masked[:], ipInt)
	crc := crc32.Checksum(masked[:], castagnoli)
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], crc)
	return [3]byte{be[0], be[1], be[2]}
}

// isValidForIPv4 reports whether id is a BEP42-secure ID for ip. Private,
// loopback and link-local addresses are always considered valid because they
// are commonly used by local test networks.
func isValidForIPv4(id [idSize]byte, ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil || isNonPublicIP(ip4) {
		return true
	}
	prefix := idPrefixIPv4(ip4, id[idSize-1])
	expected := first21Bits(prefix[:])
	return first21Bits(id[:]) == expected
}

func isNonPublicIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsPrivate() || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() ||
		ip4.IsUnspecified() || ip4.IsMulticast() {
		return true
	}
	// 255.255.255.255
	if ip4[0] == 255 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 255 {
		return true
	}
	// 100.64.0.0/10, shared address space (RFC 6598).
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}
