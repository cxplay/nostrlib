package dht

import "net"

// Stats is a point-in-time snapshot of a node.
type Stats struct {
	ID               [20]byte
	Addr             *net.UDPAddr
	PublicAddr       *net.UDPAddr
	Firewalled       bool
	RoutingTableSize int
	StoreSize        int
}

// Stats returns a snapshot of the node's state.
func (c *Node) Stats() Stats {
	addr := c.Addr()
	if addr != nil {
		cp := *addr
		addr = &cp
	}
	return Stats{
		ID:               c.nodeID(),
		Addr:             addr,
		PublicAddr:       c.PublicAddr(),
		Firewalled:       c.Firewalled(),
		RoutingTableSize: c.routing.size(),
		StoreSize:        c.store.len(),
	}
}
