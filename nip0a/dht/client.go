package dht

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

var (
	// DefaultBootstrap holds the masterline/pakrr bootstrap nodes.
	DefaultBootstrap = []string{
		"njump.me:6881",
		"cantillon.fiatjaf.com:6881",
	}

	ErrNotFound = errors.New("dht: value not found")
)

const (
	alpha        = 8
	k            = 8
	maxLookupRds = 16
)

// Config configures a Client.
type Config struct {
	// Bootstrap is a list of host:port DHT nodes. A nil slice uses
	// DefaultBootstrap; a non-nil empty slice disables bootstrapping.
	Bootstrap []string
	// Port is the local UDP port. Zero picks an ephemeral port.
	Port int
	// QueryTimeout is the timeout for each individual peer query.
	QueryTimeout time.Duration
}

// Node is a DHT peer.
type Node struct {
	ID    [20]byte
	Addr  *net.UDPAddr
	Token []byte
	Known bool
}

// MutableItem is a BEP44 mutable item whose signature is the Nostr event
// signature described by the pakrr spec.
type MutableItem struct {
	Target bep44.Target
	Key    [32]byte
	Value  []byte
	Seq    int64
	Sig    [64]byte
	Salt   []byte
}

// Verify reports whether the item's signature and target are valid.
func (i *MutableItem) Verify() bool {
	if i == nil {
		return false
	}
	if bep44.TargetFromKey(i.Key[:], i.Salt) != i.Target {
		return false
	}
	return bep44.Verify(i.Key, i.Seq, i.Value, i.Sig)
}

type pendingQuery struct {
	addr string
	ch   chan map[string]any
}

// Client is a small DHT node and client. It does not serve queries from other
// nodes; it only sends them and processes replies.
type Client struct {
	conn         *net.UDPConn
	id           [20]byte
	queryTimeout time.Duration
	bootstrap    []*net.UDPAddr

	mu      sync.Mutex
	pending map[string]*pendingQuery
	nodes   map[string]*Node
	closed  bool
}

// New creates a DHT client and starts its read loop.
func New(cfg Config) (*Client, error) {
	if cfg.Bootstrap == nil {
		cfg.Bootstrap = DefaultBootstrap
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 2 * time.Second
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: cfg.Port})
	if err != nil {
		return nil, err
	}

	c := &Client{
		conn:         conn,
		queryTimeout: cfg.QueryTimeout,
		pending:      map[string]*pendingQuery{},
		nodes:        map[string]*Node{},
	}
	if _, err := rand.Read(c.id[:]); err != nil {
		conn.Close()
		return nil, err
	}

	for _, host := range cfg.Bootstrap {
		addr, err := net.ResolveUDPAddr("udp4", host)
		if err != nil || addr.IP.To4() == nil {
			continue
		}
		c.bootstrap = append(c.bootstrap, addr)
	}
	if len(cfg.Bootstrap) > 0 && len(c.bootstrap) == 0 {
		conn.Close()
		return nil, fmt.Errorf("dht: could not resolve any bootstrap node")
	}

	go c.readLoop()
	return c, nil
}

// Close shuts down the client.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	return c.conn.Close()
}

// ID returns the local node ID.
func (c *Client) ID() [20]byte { return c.id }

// Addr returns the local UDP address.
func (c *Client) Addr() *net.UDPAddr { return c.conn.LocalAddr().(*net.UDPAddr) }

func (c *Client) readLoop() {
	buf := make([]byte, 64*1024)
	for {
		n, src, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if closed {
				return
			}
			continue
		}

		msg, err := parseMessage(buf[:n])
		if err != nil {
			continue
		}
		if msg.Y != "r" && msg.Y != "e" {
			continue
		}

		c.mu.Lock()
		p := c.pending[string(msg.T)]
		c.mu.Unlock()
		if p == nil || src.String() != p.addr {
			continue
		}
		reply := msg.R
		if reply == nil {
			// Preserve errors as an empty map with a sentinel key; the
			// query method turns this into an error.
			reply = map[string]any{"__error__": msg.E}
		}
		select {
		case p.ch <- reply:
		default:
		}
	}
}

func (c *Client) nextTransactionID() (string, error) {
	var tid [4]byte
	for {
		if _, err := rand.Read(tid[:]); err != nil {
			return "", err
		}
		key := string(tid[:])
		c.mu.Lock()
		_, busy := c.pending[key]
		c.mu.Unlock()
		if !busy {
			return key, nil
		}
	}
}

func (c *Client) query(ctx context.Context, addr *net.UDPAddr, method string, args map[string]any) (map[string]any, error) {
	tid, err := c.nextTransactionID()
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	if _, ok := args["id"]; !ok {
		args["id"] = c.id[:]
	}

	msg := map[string]any{
		"t": []byte(tid),
		"y": []byte("q"),
		"q": []byte(method),
		"a": args,
	}
	encoded, err := encodeBencode(msg)
	if err != nil {
		return nil, err
	}

	p := &pendingQuery{addr: addr.String(), ch: make(chan map[string]any, 1)}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.pending[tid] = p
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, tid)
		c.mu.Unlock()
	}()

	// Send immediately, then retry periodically until the context expires.
	// This mirrors Mainline's resend behavior closely enough for a client.
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	if _, err := c.conn.WriteToUDP(encoded, addr); err != nil {
		return nil, err
	}

	for {
		select {
		case reply := <-p.ch:
			if _, ok := reply["__error__"]; ok {
				return nil, fmt.Errorf("dht: peer returned an error")
			}
			if got := asBytes(reply["id"]); len(got) != 20 {
				return nil, fmt.Errorf("dht: reply missing node id")
			}
			return reply, nil
		case <-ticker.C:
			if _, err := c.conn.WriteToUDP(encoded, addr); err != nil {
				return nil, err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Client) bootstrapNodes() []Node {
	out := make([]Node, 0, len(c.bootstrap))
	for _, addr := range c.bootstrap {
		out = append(out, Node{Addr: addr})
	}
	return out
}

func (c *Client) knownNodes() []Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Node, 0, len(c.nodes))
	for _, n := range c.nodes {
		addr := *n.Addr
		out = append(out, Node{ID: n.ID, Addr: &addr, Token: append([]byte(nil), n.Token...), Known: n.Known})
	}
	return out
}

type lookupResult struct {
	nodes []Node
	item  *MutableItem
}

func xorDistance(a, b [20]byte) [20]byte {
	var out [20]byte
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func sortNodes(nodes []Node, target [20]byte) {
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Known != nodes[j].Known {
			return nodes[i].Known
		}
		if !nodes[i].Known {
			return nodes[i].Addr.String() < nodes[j].Addr.String()
		}
		di := xorDistance(nodes[i].ID, target)
		dj := xorDistance(nodes[j].ID, target)
		if cmp := bytes.Compare(di[:], dj[:]); cmp != 0 {
			return cmp < 0
		}
		return nodes[i].Addr.String() < nodes[j].Addr.String()
	})
}

func (c *Client) lookup(ctx context.Context, target [20]byte) (lookupResult, error) {
	byAddr := map[string]*Node{}
	add := func(n Node) {
		if n.Addr == nil || n.Addr.Port == 0 || n.Addr.IP.To4() == nil {
			return
		}
		if n.Addr.IP.Equal(c.Addr().IP) && n.Addr.Port == c.Addr().Port {
			return
		}
		key := n.Addr.String()
		if existing := byAddr[key]; existing != nil {
			if n.Known {
				existing.ID = n.ID
				existing.Known = true
			}
			if len(n.Token) > 0 {
				existing.Token = n.Token
			}
			return
		}
		copyAddr := *n.Addr
		n.Addr = &copyAddr
		n.Token = append([]byte(nil), n.Token...)
		byAddr[key] = &n
	}

	for _, n := range c.bootstrapNodes() {
		add(n)
	}
	for _, n := range c.knownNodes() {
		add(n)
	}

	queried := map[string]bool{}
	var best *MutableItem
	var lastErr error

	for round := 0; round < maxLookupRds; round++ {
		all := make([]Node, 0, len(byAddr))
		for _, n := range byAddr {
			all = append(all, *n)
		}
		sortNodes(all, target)

		batch := make([]*Node, 0, alpha)
		for i := range all {
			key := all[i].Addr.String()
			if queried[key] {
				continue
			}
			batch = append(batch, byAddr[key])
			if len(batch) >= alpha {
				break
			}
		}
		if len(batch) == 0 {
			break
		}

		type queryResult struct {
			node *Node
			rev  map[string]any
			err  error
		}
		results := make(chan queryResult, len(batch))
		for _, n := range batch {
			queried[n.Addr.String()] = true
			go func(n *Node) {
				qctx, cancel := context.WithTimeout(ctx, c.queryTimeout)
				defer cancel()
				rev, err := c.query(qctx, n.Addr, "get", map[string]any{
					"target": target[:],
					"want":   []any{[]byte("n4")},
				})
				results <- queryResult{node: n, rev: rev, err: err}
			}(n)
		}

		for range batch {
			var res queryResult
			select {
			case <-ctx.Done():
				return lookupResult{}, ctx.Err()
			case res = <-results:
			}
			if res.err != nil {
				lastErr = res.err
				continue
			}

			if id := asBytes(res.rev["id"]); len(id) == 20 {
				copy(res.node.ID[:], id)
				res.node.Known = true
			}
			if token := asBytes(res.rev["token"]); len(token) > 0 {
				res.node.Token = token
			}

			for _, n := range parseCompactNodes(asBytes(res.rev["nodes"])) {
				add(n)
			}

			if seq, ok := asInt(res.rev["seq"]); ok {
				v := asBytes(res.rev["v"])
				key := asBytes(res.rev["k"])
				sig := asBytes(res.rev["sig"])
				if len(v) > 0 && len(key) == 32 && len(sig) == 64 {
					var item MutableItem
					item.Target = target
					copy(item.Key[:], key)
					item.Value = append([]byte(nil), v...)
					item.Seq = seq
					copy(item.Sig[:], sig)
					if item.Verify() {
						if best == nil || item.Seq > best.Seq ||
							(item.Seq == best.Seq && bytes.Compare(item.Value, best.Value) > 0) {
							cp := item
							best = &cp
						}
					}
				}
			}
		}
	}

	c.mu.Lock()
	for _, n := range byAddr {
		c.nodes[n.Addr.String()] = n
	}
	c.mu.Unlock()

	if best == nil && lastErr != nil && len(byAddr) == 0 {
		return lookupResult{}, lastErr
	}
	return lookupResult{nodes: func() []Node {
		out := make([]Node, 0, len(byAddr))
		for _, n := range byAddr {
			out = append(out, *n)
		}
		return out
	}(), item: best}, nil
}

// GetMutable resolves the mutable item for key and optional salt.
func (c *Client) GetMutable(ctx context.Context, key [32]byte, salt []byte) (*MutableItem, error) {
	target := bep44.TargetFromKey(key[:], salt)
	res, err := c.lookup(ctx, target)
	if err != nil {
		return nil, err
	}
	if res.item == nil {
		return nil, ErrNotFound
	}
	res.item.Salt = append([]byte(nil), salt...)
	if !bytes.Equal(res.item.Key[:], key[:]) || !res.item.Verify() {
		return nil, fmt.Errorf("dht: returned item does not match requested key")
	}
	return res.item, nil
}

// PutMutable stores an already-signed mutable item on the closest nodes.
// It returns the number of nodes that acknowledged the put.
func (c *Client) PutMutable(ctx context.Context, item *MutableItem) (int, error) {
	if item == nil || !item.Verify() {
		return 0, fmt.Errorf("dht: invalid mutable item")
	}
	target := bep44.TargetFromKey(item.Key[:], item.Salt)
	if target != item.Target {
		return 0, fmt.Errorf("dht: item target mismatch")
	}

	res, err := c.lookup(ctx, target)
	if err != nil {
		return 0, err
	}

	candidates := make([]Node, 0, len(res.nodes))
	for _, n := range res.nodes {
		if n.Known && len(n.Token) > 0 && n.Addr != nil {
			candidates = append(candidates, n)
		}
	}
	sortNodes(candidates, target)
	if len(candidates) > k {
		candidates = candidates[:k]
	}
	if len(candidates) == 0 {
		return 0, fmt.Errorf("dht: no write-token-bearing nodes found")
	}

	args := map[string]any{
		"v":     item.Value,
		"k":     item.Key[:],
		"seq":   item.Seq,
		"sig":   item.Sig[:],
		"token": nil,
	}
	if len(item.Salt) > 0 {
		args["salt"] = item.Salt
	}

	var wg sync.WaitGroup
	results := make(chan error, len(candidates))
	for _, n := range candidates {
		n := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			qargs := map[string]any{
				"v":     args["v"],
				"k":     args["k"],
				"seq":   args["seq"],
				"sig":   args["sig"],
				"token": n.Token,
			}
			if salt, ok := args["salt"]; ok {
				qargs["salt"] = salt
			}
			qctx, cancel := context.WithTimeout(ctx, c.queryTimeout)
			defer cancel()
			_, err := c.query(qctx, n.Addr, "put", qargs)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	var errs []error
	for err := range results {
		if err == nil {
			successes++
		} else {
			errs = append(errs, err)
		}
	}
	if successes == 0 {
		return 0, errors.Join(errs...)
	}
	return successes, nil
}

func parseCompactNodes(b []byte) []Node {
	if len(b)%26 != 0 {
		return nil
	}
	out := make([]Node, 0, len(b)/26)
	for len(b) >= 26 {
		var n Node
		copy(n.ID[:], b[:20])
		n.Known = true
		ip := net.IPv4(b[20], b[21], b[22], b[23])
		port := binary.BigEndian.Uint16(b[24:26])
		n.Addr = &net.UDPAddr{IP: ip, Port: int(port)}
		out = append(out, n)
		b = b[26:]
	}
	return out
}
