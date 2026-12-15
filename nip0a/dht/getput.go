package dht

import (
	"context"
	"errors"
	"fmt"

	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

// GetMutable resolves the mutable item for key and optional salt.
func (c *Node) GetMutable(ctx context.Context, key [32]byte, salt []byte) (*MutableItem, error) {
	return c.GetMutableAfter(ctx, key, salt, -1)
}

// GetMutableAfter resolves the mutable item for key and optional salt, asking
// peers to omit values whose sequence number is not greater than after. A
// negative after disables the lower bound.
func (c *Node) GetMutableAfter(ctx context.Context, key [32]byte, salt []byte, after int64) (*MutableItem, error) {
	target := bep44.TargetFromKey(key[:], salt)
	var seq *int64
	if after >= 0 {
		seq = &after
	}
	res, err := c.lookup(ctx, target, "get", seq, salt)
	if err != nil {
		return nil, err
	}
	// A get is usually followed by a put to the same target (read, modify,
	// publish), which can then reuse these tokens instead of looking up again.
	c.lookups.put(target, selectPutCandidates(filterResponders(res.responders)))
	if res.item == nil {
		return nil, ErrNotFound
	}
	if res.item.Seq < 0 {
		return nil, fmt.Errorf("dht: negative sequence number")
	}
	if res.item.Key != key || res.item.Target != target || !res.item.Verify() {
		return nil, fmt.Errorf("dht: returned item does not match requested key")
	}
	res.item.Salt = append([]byte(nil), salt...)
	return res.item, nil
}

// PutMutable stores an already-signed mutable item on the closest nodes. It
// returns the number of nodes that acknowledged the put.
func (c *Node) PutMutable(ctx context.Context, item *MutableItem) (int, error) {
	return c.PutMutableCAS(ctx, item, nil)
}

// PutMutableCAS is PutMutable with an optional BEP44 CAS value.
func (c *Node) PutMutableCAS(ctx context.Context, item *MutableItem, cas *int64) (int, error) {
	if item == nil || !item.Verify() {
		return 0, fmt.Errorf("dht: invalid mutable item")
	}
	target := bep44.TargetFromKey(item.Key[:], item.Salt)
	if target != item.Target {
		return 0, fmt.Errorf("dht: item target mismatch")
	}

	// A recent get lookup gives us tokens for the same target. Use them first
	// to avoid repeating discovery for rapid updates.
	if candidates := c.lookups.get(target); len(candidates) > 0 {
		successes, err := c.putToCandidates(ctx, item, cas, candidates)
		if successes > 0 {
			return successes, nil
		}
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrCASMismatch) {
			return 0, err
		}
	}

	res, err := c.lookup(ctx, target, "get", nil, item.Salt)
	if err != nil {
		return 0, err
	}

	candidates := filterResponders(res.responders)
	candidates = selectPutCandidates(candidates)
	if len(candidates) == 0 {
		return 0, ErrNoNodes
	}
	c.lookups.put(target, candidates)
	return c.putToCandidates(ctx, item, cas, candidates)
}

func filterResponders(responders []Peer) []Peer {
	out := make([]Peer, 0, len(responders))
	for _, p := range responders {
		if p.Known && p.tokenValid() && p.Addr != nil {
			out = append(out, p)
		}
	}
	return out
}

const putFanoutMax = 2 * k

// selectPutCandidates keeps the secure-first, closest ordering, but expands
// past k when the closest nodes are concentrated in a few /6 IPv4 subnets.
// This is a lightweight version of nostrline's closest_secure selection.
func selectPutCandidates(responders []Peer) []Peer {
	if len(responders) <= k {
		return responders
	}

	selected := make([]Peer, 0, putFanoutMax)
	subnets := make(map[byte]struct{}, k)
	for _, p := range responders {
		selected = append(selected, p)
		if ip4 := p.Addr.IP.To4(); ip4 != nil {
			subnets[ip4[0]>>2] = struct{}{}
		}
		if len(selected) >= putFanoutMax {
			break
		}
		if len(selected) >= k && len(subnets) >= k {
			break
		}
	}
	return selected
}

func (c *Node) putToCandidates(ctx context.Context, item *MutableItem, cas *int64, candidates []Peer) (int, error) {
	candidates = selectPutCandidates(filterResponders(candidates))
	if len(candidates) == 0 {
		return 0, ErrNoNodes
	}

	args := map[string]any{
		"v":   item.Value,
		"k":   item.Key[:],
		"seq": item.Seq,
		"sig": item.Sig[:],
	}
	if len(item.Salt) > 0 {
		args["salt"] = item.Salt
	}
	if cas != nil {
		args["cas"] = *cas
	}

	type putOutcome struct {
		peer Peer
		err  error
	}
	results := make(chan putOutcome, len(candidates))
	for _, p := range candidates {
		p := p
		go func() {
			qargs := map[string]any{
				"v":     args["v"],
				"k":     args["k"],
				"seq":   args["seq"],
				"sig":   args["sig"],
				"token": p.Token,
			}
			if salt, ok := args["salt"]; ok {
				qargs["salt"] = salt
			}
			if cas, ok := args["cas"]; ok {
				qargs["cas"] = cas
			}
			_, err := c.query(ctx, p.Addr, "put", qargs)
			results <- putOutcome{peer: p, err: err}
		}()
	}

	successes := 0
	var errs []error
	for range candidates {
		out := <-results
		if out.err == nil {
			successes++
		} else {
			errs = append(errs, out.err)
		}
	}
	if successes > 0 {
		return successes, nil
	}

	for _, err := range errs {
		if isErrorCode(err, 302) {
			return 0, ErrConflict
		}
	}
	for _, err := range errs {
		if isErrorCode(err, 301) {
			return 0, ErrCASMismatch
		}
	}
	return 0, errors.Join(errs...)
}
