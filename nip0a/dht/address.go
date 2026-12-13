package dht

import (
	"context"
	"net"
)

// PublicAddr returns the verified public UDP address, if one is known.
func (c *Node) PublicAddr() *net.UDPAddr {
	c.addrMu.Lock()
	defer c.addrMu.Unlock()
	if c.publicAddress == nil {
		return nil
	}
	addr := *c.publicAddress
	return &addr
}

// Firewalled reports whether the node has not yet verified a public address.
func (c *Node) Firewalled() bool {
	c.addrMu.Lock()
	defer c.addrMu.Unlock()
	return c.firewalled
}

// noteAddressVote records an address suggested by a peer's BEP42 "ip" field.
// Suggestions are only used by serving nodes that have not yet verified their
// public address.
func (c *Node) noteAddressVote(raw []byte) {
	if !c.serve {
		return
	}
	ip := net.IP(raw).To4()
	if ip == nil || isNonPublicIP(ip) {
		return
	}

	c.addrMu.Lock()
	defer c.addrMu.Unlock()
	if c.publicAddress != nil && !c.firewalled {
		return
	}
	if len(c.addressVotes) >= 64 {
		c.addressVotes = make(map[[4]byte]int, 64)
	}
	var key [4]byte
	copy(key[:], ip)
	c.addressVotes[key]++
}

func (c *Node) bestAddressVote() *net.UDPAddr {
	c.addrMu.Lock()
	defer c.addrMu.Unlock()
	var best [4]byte
	max := 0
	for ip, count := range c.addressVotes {
		if count > max {
			max = count
			best = ip
		}
	}
	if max == 0 {
		return nil
	}
	return &net.UDPAddr{
		IP:   net.IPv4(best[0], best[1], best[2], best[3]),
		Port: c.Addr().Port,
	}
}

func (c *Node) clearAddressVotes() {
	c.addrMu.Lock()
	defer c.addrMu.Unlock()
	c.addressVotes = make(map[[4]byte]int, 8)
}

// maybeVerifyPublicAddress self-pings the most popular address suggested by
// peers. If the ping succeeds, that address becomes our verified public
// address and the node gets a BEP42-secure ID for it if necessary.
func (c *Node) maybeVerifyPublicAddress() {
	if !c.serve {
		return
	}
	addr := c.bestAddressVote()
	if addr == nil {
		return
	}
	c.clearAddressVotes()

	ctx, cancel := context.WithTimeout(context.Background(), 2*c.queryTimeout)
	defer cancel()
	if _, err := c.query(ctx, addr, "ping", nil); err != nil {
		c.log("dht: self-ping to %s failed: %v", addr, err)
		return
	}
	c.setPublicAddress(addr)
}

// setPublicAddress marks addr as our verified public address and rotates to a
// secure node ID when the current one is not valid for the address.
func (c *Node) setPublicAddress(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	ip := addr.IP.To4()
	if ip == nil {
		return
	}
	public := *addr
	public.IP = ip

	c.addrMu.Lock()
	old := c.publicAddress
	changed := old == nil || old.String() != public.String()
	c.publicAddress = &public
	c.firewalled = false
	c.addrMu.Unlock()

	id := c.nodeID()
	if !isValidForIPv4(id, ip) {
		var r [1]byte
		fillRandom(r[:])
		c.setID(idFromIPv4(ip, r[0]))
		c.log("dht: rotated to a secure id for public address %s", &public)
	}
	if changed {
		c.log("dht: public address is %s", &public)
	}
}

// noteSelfPing clears the firewalled flag when an inbound ping appears to
// originate from our own public address.
func (c *Node) noteSelfPing(from *net.UDPAddr) {
	c.addrMu.Lock()
	defer c.addrMu.Unlock()
	if c.publicAddress != nil && from.IP.Equal(c.publicAddress.IP) {
		c.firewalled = false
	}
}

func (c *Node) nodeID() [20]byte {
	c.idMu.RLock()
	defer c.idMu.RUnlock()
	return c.id
}

func (c *Node) setID(id [20]byte) {
	c.idMu.Lock()
	c.id = id
	c.idMu.Unlock()
	c.routing.resetID(id)
}
