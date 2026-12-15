package dht

import (
	"context"
	"sort"
	"time"
)

type lookupResult struct {
	peers      []Peer
	responders []Peer
	item       *MutableItem
}

// lookup performs an iterative Kademlia lookup. method is "find_node" or
// "get". For "get", seq optionally asks peers to omit values that are not
// newer than seq.
func (c *Node) lookup(ctx context.Context, target [idSize]byte, method string, seq *int64, salt []byte) (lookupResult, error) {
	byAddr := map[string]*Peer{}
	add := func(p Peer) {
		if p.Addr == nil || p.Addr.IP.To4() == nil || p.Addr.Port == 0 {
			return
		}
		if p.Addr.IP.Equal(c.Addr().IP) && p.Addr.Port == c.Addr().Port {
			return
		}
		if p.ID == c.nodeID() {
			return
		}
		key := p.Addr.String()
		existing := byAddr[key]
		if existing == nil {
			if len(byAddr) >= maxCandidates {
				return
			}
			cp := p.clone()
			byAddr[key] = &cp
			return
		}
		if p.Known {
			existing.ID = p.ID
			existing.Known = true
		}
		if len(p.Token) > 0 {
			existing.Token = append([]byte(nil), p.Token...)
			existing.TokenAt = p.TokenAt
		}
		if p.LastSeen.After(existing.LastSeen) {
			existing.LastSeen = p.LastSeen
		}
	}

	for _, addr := range c.bootstrap {
		add(Peer{Addr: addr})
	}
	for _, p := range c.routing.all() {
		add(p)
	}

	queried := map[string]bool{}
	failed := map[string]bool{}
	respondersByAddr := map[string]Peer{}
	var best *MutableItem
	var lastErr error
	queriedAny := false
	responded := false

	type queryOutcome struct {
		peer  Peer
		reply map[string]any
		err   error
	}
	// Buffered for every query this lookup can send, so stragglers never block
	// after we return.
	results := make(chan queryOutcome, maxLookupQueries)
	inflight := 0
	sent := 0

	// launch keeps up to alpha queries in flight to the closest k live
	// candidates that have not been queried yet. Unlike lock-step rounds, a
	// slow or dead node only delays its own slot, not the whole lookup.
	launch := func() {
		all := make([]Peer, 0, len(byAddr))
		for _, p := range byAddr {
			all = append(all, *p)
		}
		sort.SliceStable(all, func(i, j int) bool {
			return peerLess(all[i], all[j], target)
		})

		live := 0
		for _, p := range all {
			if inflight >= alpha || sent >= maxLookupQueries || live >= k {
				return
			}
			key := p.Addr.String()
			if failed[key] {
				continue
			}
			live++
			if queried[key] {
				continue
			}
			queried[key] = true
			queriedAny = true
			inflight++
			sent++
			go func(p Peer) {
				args := map[string]any{"target": target[:]}
				if method == "get" {
					args["want"] = []any{[]byte("n4")}
					if seq != nil {
						args["seq"] = *seq
					}
				}
				reply, err := c.query(ctx, p.Addr, method, args)
				results <- queryOutcome{peer: p, reply: reply, err: err}
			}(p)
		}
	}

	for launch(); inflight > 0; launch() {
		var out queryOutcome
		select {
		case <-ctx.Done():
			if best != nil {
				// Return what we have; a resolver prefers a value to an error.
				return lookupResult{item: best}, nil
			}
			return lookupResult{}, ctx.Err()
		case out = <-results:
		}
		inflight--
		if out.err != nil {
			failed[out.peer.Addr.String()] = true
			lastErr = out.err
			continue
		}
		responded = true

		if id := asBytes(out.reply["id"]); len(id) == idSize {
			copy(out.peer.ID[:], id)
			out.peer.Known = true
		}
		if token := asBytes(out.reply["token"]); len(token) > 0 {
			out.peer.Token = append([]byte(nil), token...)
			out.peer.TokenAt = time.Now()
		}
		out.peer.LastSeen = time.Now()
		add(out.peer)

		if len(out.peer.Token) > 0 {
			respondersByAddr[out.peer.Addr.String()] = out.peer.clone()
		}

		for _, n := range parseCompactNodes(asBytes(out.reply["nodes"])) {
			// An Internet node must not be able to point a lookup at a
			// private or local network.
			if !isNonPublicIP(out.peer.Addr.IP) && isNonPublicIP(n.Addr.IP) {
				continue
			}
			add(n)
		}

		if method != "get" {
			continue
		}
		item := mutableFromReply(out.reply, target, salt)
		if item == nil {
			continue
		}
		if seq != nil && item.Seq <= *seq {
			continue
		}
		if best == nil || itemMoreRecent(item, best) {
			best = item
		}
	}

	if best == nil && !responded && lastErr != nil {
		return lookupResult{}, lastErr
	}
	if !queriedAny {
		return lookupResult{}, ErrNoNodes
	}

	peers := make([]Peer, 0, len(byAddr))
	for _, p := range byAddr {
		peers = append(peers, *p)
	}
	sort.SliceStable(peers, func(i, j int) bool {
		return peerLess(peers[i], peers[j], target)
	})

	responders := make([]Peer, 0, len(respondersByAddr))
	for _, p := range respondersByAddr {
		responders = append(responders, p)
	}
	sort.SliceStable(responders, func(i, j int) bool {
		return peerLess(responders[i], responders[j], target)
	})

	return lookupResult{peers: peers, responders: responders, item: best}, nil
}

func mutableFromReply(reply map[string]any, target [idSize]byte, salt []byte) *MutableItem {
	seq, ok := asInt(reply["seq"])
	if !ok || seq < 0 {
		return nil
	}
	v := asBytes(reply["v"])
	k := asBytes(reply["k"])
	sig := asBytes(reply["sig"])
	if len(v) == 0 || len(k) != 32 || len(sig) != 64 {
		return nil
	}

	var item MutableItem
	item.Target = target
	copy(item.Key[:], k)
	item.Value = append([]byte(nil), v...)
	item.Seq = seq
	copy(item.Sig[:], sig)
	item.Salt = append([]byte(nil), salt...)
	if !item.Verify() {
		return nil
	}
	return &item
}
