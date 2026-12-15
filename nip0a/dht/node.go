package dht

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// DefaultBootstrap holds the nostrline bootstrap nodes, the same ones used by
// the Rust implementation. nostrline is a separate network from BitTorrent
// Mainline: Mainline nodes verify items with ed25519 and reject every pakrr
// packet, so they must never be used for bootstrapping.
var DefaultBootstrap = []string{
	"direct.njump.me:6881",
	"cantillon.fiatjaf.com:6881",
}

// Config configures a Node.
type Config struct {
	// Bootstrap is a list of host:port DHT nodes. A nil slice uses
	// DefaultBootstrap; a non-nil empty slice disables bootstrapping.
	Bootstrap []string
	// BindIP is the local IPv4 address to bind to. Zero uses all interfaces.
	BindIP net.IP
	// Port is the local UDP port. Zero picks an ephemeral port.
	Port int
	// QueryTimeout is a fixed timeout for each individual peer query. Zero
	// derives it from observed round-trip times, between 500ms and 5s.
	QueryTimeout time.Duration
	// ID is the local node ID. Zero generates one, preferably from PublicIP.
	ID [20]byte
	// Serve enables answering inbound queries. A node behind NAT that cannot
	// receive UDP traffic should leave this false.
	Serve bool
	// PublicIP is used to create a BEP42-secure node ID when ID is zero.
	PublicIP net.IP
	// Validate is called for every mutable item before it is stored. The pakrr
	// layer uses it to reject values that are not valid signed DNS packets.
	Validate func(*MutableItem) error
	// Filter is called for every inbound query before it is handled. Returning
	// false drops the query without a response.
	Filter func(from *net.UDPAddr, method string, args map[string]any) bool
	// MaxValues is the maximum number of mutable items to store. Zero uses 1000.
	MaxValues int
	// Log is an optional logger.
	Log func(string, ...any)
}

// Node is a small DHT node and client. When Serve is enabled it answers
// BEP5/BEP44 queries for the pakrr mutable-item subset.
type Node struct {
	conn         *net.UDPConn
	id           [idSize]byte
	queryTimeout time.Duration
	rtt          *rttEstimator
	bootstrap    []*net.UDPAddr
	serve        bool
	validate     func(*MutableItem) error
	filter       func(from *net.UDPAddr, method string, args map[string]any) bool
	log          func(string, ...any)

	routing *routingTable
	tokens  *tokenManager
	store   *itemStore
	lookups *lookupCache

	mu               sync.Mutex
	pending          map[string]*pendingQuery
	recentlyPinged   map[string]time.Time
	closed           bool
	closeCh          chan struct{}
	querySem         chan struct{}
	requesterPingSem chan struct{}

	idMu   sync.RWMutex
	addrMu sync.Mutex

	publicAddress *net.UDPAddr
	firewalled    bool
	addressVotes  map[[6]byte]int
}

type pendingQuery struct {
	addr string
	ch   chan queryResult
}

type queryResult struct {
	reply    map[string]any
	err      error
	readOnly bool
	// seenAs is the responder's view of our address, from the top-level
	// BEP42 "ip" field.
	seenAs []byte
}

// ErrorResponse is a BEP5 error reply from a peer.
type ErrorResponse struct {
	Code    int64
	Message string
}

func (e *ErrorResponse) Error() string {
	return fmt.Sprintf("dht: peer error %d: %s", e.Code, e.Message)
}

// New creates a DHT node and starts its read loop and maintenance goroutine.
func New(cfg Config) (*Node, error) {
	if cfg.Bootstrap == nil {
		cfg.Bootstrap = DefaultBootstrap
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}

	ip := cfg.BindIP
	if ip == nil {
		ip = net.IPv4zero
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("dht: BindIP must be IPv4")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip4, Port: cfg.Port})
	if err != nil {
		return nil, err
	}

	c := &Node{
		conn:             conn,
		queryTimeout:     cfg.QueryTimeout,
		rtt:              newRTTEstimator(),
		serve:            cfg.Serve,
		validate:         cfg.Validate,
		filter:           cfg.Filter,
		log:              cfg.Log,
		pending:          map[string]*pendingQuery{},
		recentlyPinged:   map[string]time.Time{},
		closeCh:          make(chan struct{}),
		querySem:         make(chan struct{}, 256),
		requesterPingSem: make(chan struct{}, 64),
		firewalled:       true,
		addressVotes:     make(map[[6]byte]int, 8),
	}
	c.id = cfg.ID
	if c.id == ([idSize]byte{}) {
		if ip4 := cfg.PublicIP.To4(); ip4 != nil {
			var r [1]byte
			fillRandom(r[:])
			c.id = idFromIPv4(ip4, r[0])
		} else {
			fillRandom(c.id[:])
		}
	}
	c.routing = newRoutingTable(c.id)
	c.tokens = newTokenManager()
	c.store = newItemStore(cfg.MaxValues)
	c.lookups = newLookupCache(lookupCacheSize)

	if ip4 := cfg.PublicIP.To4(); ip4 != nil {
		port := cfg.Port
		if port == 0 {
			port = conn.LocalAddr().(*net.UDPAddr).Port
		}
		c.publicAddress = &net.UDPAddr{IP: ip4, Port: port}
		c.firewalled = false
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
	go c.maintain()
	return c, nil
}

// Close shuts down the node.
func (c *Node) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)
	c.mu.Unlock()
	return c.conn.Close()
}

// ID returns the local node ID.
func (c *Node) ID() [20]byte { return c.nodeID() }

// Addr returns the local UDP address.
func (c *Node) Addr() *net.UDPAddr { return c.conn.LocalAddr().(*net.UDPAddr) }

// StoreLen returns the number of mutable items currently stored by a serving
// node.
func (c *Node) StoreLen() int { return c.store.len() }

// RoutingLen returns the number of nodes in the routing table.
func (c *Node) RoutingLen() int { return c.routing.size() }

func fillRandom(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("dht: crypto/rand failed: %v", err))
	}
}

func (c *Node) readLoop() {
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
		if n > maxMessageSize {
			// Allow for a BEP44 item plus a full set of compact nodes, but
			// reject oversized datagrams before parsing.
			continue
		}

		// The bencode decoder returns slices into data, so each packet gets its
		// own allocation before a handler runs in another goroutine.
		data := append([]byte(nil), buf[:n]...)
		msg, err := parseMessage(data)
		if err != nil {
			continue
		}

		switch msg.Y {
		case "q":
			if !c.serve {
				continue
			}
			select {
			case c.querySem <- struct{}{}:
				go func() {
					defer func() { <-c.querySem }()
					c.handleQuery(src, msg)
				}()
			default:
				// Too many concurrent requests; drop instead of amplifying.
			}
		case "r", "e":
			c.mu.Lock()
			p := c.pending[string(msg.T)]
			c.mu.Unlock()
			if p == nil || src.String() != p.addr {
				continue
			}
			res := queryResult{reply: msg.R, readOnly: msg.ReadOnly, seenAs: msg.IP}
			if msg.Y == "e" {
				res.err = parseError(msg.E)
			}
			select {
			case p.ch <- res:
			default:
			}
		}
	}
}

func parseError(e []any) error {
	if len(e) < 2 {
		return &ErrorResponse{Code: 201, Message: "malformed error"}
	}
	code, _ := asInt(e[0])
	msg := string(asBytes(e[1]))
	return &ErrorResponse{Code: code, Message: msg}
}

func (c *Node) nextTransactionID() (string, error) {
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

// maxAttempts is how many times a request is sent before giving up on it.
const maxAttempts = 3

func (c *Node) requestTimeout() time.Duration {
	if c.queryTimeout > 0 {
		return c.queryTimeout
	}
	return c.rtt.timeout()
}

// query sends one KRPC request and waits for its reply, bounded by ctx and the
// request timeout.
func (c *Node) query(ctx context.Context, addr *net.UDPAddr, method string, args map[string]any) (map[string]any, error) {
	tid, err := c.nextTransactionID()
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	if _, ok := args["id"]; !ok {
		id := c.nodeID()
		args["id"] = id[:]
	}

	msg := map[string]any{
		"t": []byte(tid),
		"y": []byte("q"),
		"q": []byte(method),
		"a": args,
	}
	if !c.serve {
		// Tell peers that we will not answer queries so they do not try to
		// add us to their routing tables, as nostrline does in client mode.
		msg["ro"] = int64(1)
	}
	encoded, err := encodeBencode(msg)
	if err != nil {
		return nil, err
	}

	p := &pendingQuery{addr: addr.String(), ch: make(chan queryResult, 1)}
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

	// Each attempt waits one request timeout. Public nodes drop a noticeable
	// share of requests, and on a small network a single lost datagram can
	// otherwise fail a whole lookup, so the request is sent up to
	// maxAttempts times. A late reply to an earlier attempt still matches.
	rto := c.requestTimeout()
	timer := time.NewTimer(rto)
	defer timer.Stop()
	sentAt := time.Now()
	attempts := 1
	if _, err := c.conn.WriteToUDP(encoded, addr); err != nil {
		return nil, err
	}

	for {
		select {
		case res := <-p.ch:
			if attempts == 1 {
				// A reply to a retransmitted request is an ambiguous sample.
				c.rtt.sample(time.Since(sentAt))
			}
			if res.err != nil {
				return nil, res.err
			}
			if got := asBytes(res.reply["id"]); len(got) != idSize {
				return nil, fmt.Errorf("dht: reply missing node id")
			}
			if !res.readOnly {
				c.addResponder(addr, res.reply)
			}
			c.noteAddressVote(parseCompactAddr(res.seenAs))
			return res.reply, nil
		case <-timer.C:
			if attempts >= maxAttempts {
				return nil, context.DeadlineExceeded
			}
			attempts++
			if _, err := c.conn.WriteToUDP(encoded, addr); err != nil {
				return nil, err
			}
			timer.Reset(rto)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// addResponder inserts a node that responded to one of our queries into the
// routing table. Inbound requesters are never added directly.
func (c *Node) addResponder(addr *net.UDPAddr, reply map[string]any) {
	id := asBytes(reply["id"])
	if len(id) != idSize {
		return
	}
	var pid [idSize]byte
	copy(pid[:], id)

	peer := Peer{
		ID:       pid,
		Addr:     addr,
		Known:    true,
		LastSeen: time.Now(),
	}
	if token := asBytes(reply["token"]); len(token) > 0 {
		peer.Token = append([]byte(nil), token...)
		peer.TokenAt = time.Now()
	}
	c.routing.add(peer)
}

func (c *Node) maintain() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	lastRefresh := time.Now()
	lastPing := time.Now()

	// Bootstrap immediately, in the background.
	c.bootstrapSelf()

	for {
		select {
		case <-c.closeCh:
			return
		case now := <-ticker.C:
			if now.Sub(lastRefresh) >= 15*time.Minute {
				c.bootstrapSelf()
				lastRefresh = now
			}
			if now.Sub(lastPing) >= 5*time.Minute {
				go c.pingTable()
				lastPing = now
			}
			c.pruneRecentlyPinged(now)
			c.maybeVerifyPublicAddress()
		}
	}
}

func (c *Node) bootstrapSelf() {
	if len(c.bootstrap) == 0 && c.routing.size() == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	id := c.nodeID()
	if _, err := c.findNode(ctx, id); err != nil && len(c.bootstrap) > 0 && c.routing.size() == 0 {
		c.log("dht: bootstrap failed: %v", err)
	}
}

// pingTable removes nodes that have been silent for staleTime and pings every
// other node not heard from recently, like nostrline. A reply refreshes the
// node's LastSeen through addResponder; a node that keeps failing becomes
// stale and is removed by a later pass.
func (c *Node) pingTable() {
	if removed := c.routing.removeStale(); removed > 0 {
		c.log("dht: removed %d stale nodes from the routing table", removed)
	}

	sem := make(chan struct{}, maxConcurrentTablePings)
	for _, p := range c.routing.all() {
		if p.Addr == nil || time.Since(p.LastSeen) < minPingInterval {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-c.closeCh:
			return
		}
		go func(addr *net.UDPAddr) {
			defer func() { <-sem }()
			_, _ = c.query(context.Background(), addr, "ping", nil)
		}(p.Addr)
	}
}

func (c *Node) pruneRecentlyPinged(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for addr, at := range c.recentlyPinged {
		if now.Sub(at) > time.Minute {
			delete(c.recentlyPinged, addr)
		}
	}
}

func compactNodes(peers []Peer) []byte {
	out := make([]byte, 0, len(peers)*26)
	for _, p := range peers {
		if p.Addr == nil {
			continue
		}
		ip := p.Addr.IP.To4()
		if ip == nil || p.Addr.Port <= 0 || p.Addr.Port > 65535 {
			continue
		}
		out = append(out, p.ID[:]...)
		out = append(out, ip...)
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], uint16(p.Addr.Port))
		out = append(out, port[:]...)
	}
	return out
}

func parseCompactNodes(b []byte) []Peer {
	if len(b)%26 != 0 {
		return nil
	}
	now := time.Now()
	out := make([]Peer, 0, len(b)/26)
	for len(b) >= 26 {
		var p Peer
		copy(p.ID[:], b[:20])
		p.Known = true
		p.LastSeen = now
		p.Addr = &net.UDPAddr{
			IP:   net.IPv4(b[20], b[21], b[22], b[23]),
			Port: int(binary.BigEndian.Uint16(b[24:26])),
		}
		out = append(out, p)
		b = b[26:]
	}
	return out
}

// findNode performs an iterative lookup and returns the closest known nodes.
func (c *Node) findNode(ctx context.Context, target [idSize]byte) ([]Peer, error) {
	res, err := c.lookup(ctx, target, "find_node", nil, nil)
	if err != nil {
		return nil, err
	}
	return res.peers, nil
}

// FindNode performs an iterative lookup and returns the closest known nodes.
func (c *Node) FindNode(ctx context.Context, target [20]byte) ([]Peer, error) {
	return c.findNode(ctx, target)
}

// ErrorsIs is a small helper so callers can use errors.Is with typed errors.
func isErrorCode(err error, code int64) bool {
	var resp *ErrorResponse
	return errors.As(err, &resp) && resp.Code == code
}
