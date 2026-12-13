package dht

import (
	"context"
	"errors"
	"net"
	"time"

	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

func (c *Node) handleQuery(from *net.UDPAddr, msg *message) {
	if c.filter != nil && !c.filter(from, msg.Q, msg.A) {
		return
	}

	switch msg.Q {
	case "ping":
		c.noteSelfPing(from)
		id := c.nodeID()
		c.respond(from, msg.T, map[string]any{"id": id[:]})

	case "find_node":
		target, ok := targetArg(msg.A)
		if !ok {
			c.respondError(from, msg.T, 203, "Missing or invalid target")
			return
		}
		c.maybePingRequester(from, msg)
		id := c.nodeID()
		c.respond(from, msg.T, map[string]any{
			"id":    id[:],
			"nodes": compactNodes(c.routing.closest(target, k)),
		})

	case "get":
		target, ok := targetArg(msg.A)
		if !ok {
			c.respondError(from, msg.T, 203, "Missing or invalid target")
			return
		}
		token := c.tokens.generate(from.IP, target)
		id := c.nodeID()
		reply := map[string]any{
			"id":    id[:],
			"token": token,
			"nodes": compactNodes(c.routing.closest(target, k)),
		}
		if item, found := c.store.get(target); found {
			seq, hasSeq := asInt(msg.A["seq"])
			if hasSeq && item.Seq <= seq {
				// BEP44: the item exists, but it is not newer than the one the
				// requester already knows. Report its sequence number only.
				reply["seq"] = item.Seq
			} else {
				reply["k"] = item.Key[:]
				reply["v"] = item.Value
				reply["seq"] = item.Seq
				reply["sig"] = item.Sig[:]
			}
		}
		c.respond(from, msg.T, reply)

	case "put":
		c.handlePut(from, msg)

	default:
		c.respondError(from, msg.T, 204, "Method Unknown")
	}
}

func (c *Node) handlePut(from *net.UDPAddr, msg *message) {
	token := asBytes(msg.A["token"])
	k := asBytes(msg.A["k"])
	v := asBytes(msg.A["v"])
	sig := asBytes(msg.A["sig"])
	salt := asBytes(msg.A["salt"])
	seq, hasSeq := asInt(msg.A["seq"])

	if len(k) != 32 || len(sig) != 64 || !hasSeq || seq < 0 {
		c.respondError(from, msg.T, 203, "Invalid mutable item")
		return
	}
	if len(v) > maxValueSize {
		c.respondError(from, msg.T, 205, "Message (v field) too big.")
		return
	}
	if len(salt) > maxSaltSize {
		c.respondError(from, msg.T, 207, "salt (salt field) too big.")
		return
	}

	var target [idSize]byte
	bepTarget := bep44.TargetFromKey(k, salt)
	copy(target[:], bepTarget[:])
	if !c.tokens.validate(from.IP, token, target) {
		c.respondError(from, msg.T, 203, "Bad token")
		return
	}

	var item MutableItem
	item.Target = target
	copy(item.Key[:], k)
	item.Value = append([]byte(nil), v...)
	item.Seq = seq
	copy(item.Sig[:], sig)
	item.Salt = append([]byte(nil), salt...)

	var cas *int64
	if n, ok := asInt(msg.A["cas"]); ok {
		cas = &n
	}

	// Reject stale or CAS-mismatched puts before doing signature verification.
	if err := c.store.check(&item, cas); err != nil {
		c.respondStoreError(from, msg.T, err)
		return
	}

	if !item.Verify() {
		c.respondError(from, msg.T, 206, "Invalid signature")
		return
	}
	if c.validate != nil {
		if err := c.validate(&item); err != nil {
			c.respondError(from, msg.T, 203, "Invalid value: "+err.Error())
			return
		}
	}

	if err := c.store.putIfNewer(&item, cas); err != nil {
		c.respondStoreError(from, msg.T, err)
		return
	}

	id := c.nodeID()
	c.respond(from, msg.T, map[string]any{"id": id[:]})
}

func targetArg(args map[string]any) ([idSize]byte, bool) {
	var target [idSize]byte
	b := asBytes(args["target"])
	if len(b) != idSize {
		return target, false
	}
	copy(target[:], b)
	return target, true
}

func (c *Node) respond(to *net.UDPAddr, t []byte, r map[string]any) {
	out, err := encodeBencode(map[string]any{
		"t": t,
		"y": []byte("r"),
		"r": r,
	})
	if err != nil {
		return
	}
	_, _ = c.conn.WriteToUDP(out, to)
}

func (c *Node) respondError(to *net.UDPAddr, t []byte, code int64, description string) {
	out, err := encodeBencode(errorResponse(t, code, description))
	if err != nil {
		return
	}
	_, _ = c.conn.WriteToUDP(out, to)
}

func (c *Node) respondStoreError(to *net.UDPAddr, t []byte, err error) {
	switch {
	case errors.Is(err, ErrCASMismatch):
		c.respondError(to, t, 301, "CAS mismatched, re-read value and try again.")
	case errors.Is(err, ErrConflict):
		c.respondError(to, t, 302, "Sequence number less than current.")
	default:
		c.respondError(to, t, 203, "Store failed")
	}
}

// maybePingRequester verifies that a find_node requester is reachable before
// its ID is allowed into the routing table. A request's source address can be
// forged, so it is never added directly.
func (c *Node) maybePingRequester(from *net.UDPAddr, msg *message) {
	if msg.ReadOnly || c.routing.hasAddr(from) {
		return
	}
	now := time.Now()
	key := from.String()

	c.mu.Lock()
	if at, ok := c.recentlyPinged[key]; ok && now.Sub(at) < 10*time.Second {
		c.mu.Unlock()
		return
	}
	c.recentlyPinged[key] = now
	c.mu.Unlock()

	select {
	case c.requesterPingSem <- struct{}{}:
	default:
		return
	}

	go func() {
		defer func() { <-c.requesterPingSem }()
		ctx, cancel := context.WithTimeout(context.Background(), c.queryTimeout)
		defer cancel()
		_, _ = c.query(ctx, from, "ping", nil)
	}()
}
