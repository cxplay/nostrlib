// Package pakrr implements a pakrr gateway and DHT node that can be mounted on
// a khatru relay. It serves the HTTP gateway API described by the pakrr design
// documents and, by default, runs a full DHT node that stores and resolves
// signed packets.
package pakrr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip0a/dht"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
	"fiatjaf.com/nostr/nip19"
)

// Config configures a pakrr gateway.
type Config struct {
	// ServiceURL is the public origin of the gateway. It is informational.
	ServiceURL string

	// DHT configures the DHT node created by New. Serve is forced to true
	// unless Node or DisableDHT is set.
	//
	// A publicly reachable node should set DHT.Port (usually 6881), DHT.BindIP,
	// and DHT.PublicIP, and forward the UDP port. The default binds an
	// ephemeral port, which still works as a gateway client but cannot receive
	// inbound DHT queries.
	DHT dht.Config
	// Node optionally supplies an already-running DHT node. The caller is
	// responsible for setting a Validate hook that accepts pakrr packets.
	Node *dht.Node
	// DisableDHT runs the gateway in cache-only mode. PUT requests return 503.
	DisableDHT bool

	// Cache stores recently observed packets. A nil cache uses an in-memory
	// LRU with CacheSize entries.
	Cache     PacketCache
	CacheSize int
	// CacheMinTTL and CacheMaxTTL clamp the HTTP Cache-Control max-age derived
	// from DNS record TTLs. Zero uses 300 and 86400 seconds.
	CacheMinTTL uint32
	CacheMaxTTL uint32

	// ResolveTimeout bounds a GET's DHT lookup.
	ResolveTimeout time.Duration
	// PublishTimeout bounds a PUT's DHT store operation.
	PublishTimeout time.Duration

	// AllowPublish can reject a verified packet before it is stored.
	AllowPublish func(context.Context, *nipakrr.Packet) error
	// AllowRequest can rate limit HTTP requests. Returning false yields 429.
	AllowRequest func(*http.Request) bool
	// RateLimit enables built-in per-IP rate limiting. Nil disables it.
	RateLimit *RateLimitConfig
	// Log is an optional logger.
	Log func(string, ...any)
}

// Server is a running pakrr gateway mounted on a khatru relay.
type Server struct {
	Relay *khatru.Relay

	cfg                Config
	node               *dht.Node
	ownsNode           bool
	cache              PacketCache
	cacheMu            sync.Mutex
	httpLimiter        *ipRateLimiter
	userDHTLimiter     *ipRateLimiter
	incomingDHTLimiter *ipRateLimiter
	log                func(string, ...any)
}

// New creates a pakrr gateway and registers its HTTP handlers on rl.
func New(rl *khatru.Relay, cfg Config) (*Server, error) {
	if rl == nil {
		return nil, fmt.Errorf("pakrr: nil relay")
	}
	if cfg.CacheMinTTL == 0 {
		cfg.CacheMinTTL = nipakrr.DefaultMinimumTTL
	}
	if cfg.CacheMaxTTL == 0 {
		cfg.CacheMaxTTL = nipakrr.DefaultMaximumTTL
	}
	if cfg.CacheMaxTTL < cfg.CacheMinTTL {
		cfg.CacheMaxTTL = cfg.CacheMinTTL
	}
	if cfg.CacheSize <= 0 {
		cfg.CacheSize = 10000
	}
	if cfg.ResolveTimeout <= 0 {
		cfg.ResolveTimeout = 10 * time.Second
	}
	if cfg.PublishTimeout <= 0 {
		cfg.PublishTimeout = 10 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.Cache == nil {
		cfg.Cache = NewMemoryCache(cfg.CacheSize)
	}

	s := &Server{
		Relay: rl,
		cfg:   cfg,
		cache: cfg.Cache,
		log:   cfg.Log,
	}

	if cfg.RateLimit != nil {
		limits := cfg.RateLimit.normalized()
		s.httpLimiter = newIPRateLimiter(limits.HTTPRequestsPerSecond, limits.HTTPBurst)
		s.userDHTLimiter = newIPRateLimiter(limits.UserDHTOperationsPerSecond, limits.UserDHTOperationsBurst)
		s.incomingDHTLimiter = newIPRateLimiter(limits.IncomingDHTOperationsPerSecond, limits.IncomingDHTOperationsBurst)
	}

	switch {
	case cfg.Node != nil:
		s.node = cfg.Node
	case !cfg.DisableDHT:
		dhtCfg := cfg.DHT
		dhtCfg.Serve = true
		if s.incomingDHTLimiter != nil {
			previous := dhtCfg.Filter
			dhtCfg.Filter = func(from *net.UDPAddr, method string, args map[string]any) bool {
				if previous != nil && !previous(from, method, args) {
					return false
				}
				return s.incomingDHTLimiter.allow(from.IP.String(), time.Now())
			}
		}
		node, err := nipakrr.NewNode(dhtCfg)
		if err != nil {
			return nil, err
		}
		s.node = node
		s.ownsNode = true
	}

	rl.Info.AddSupportedNIP("0a")

	base := rl.Router()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{npub}", func(w http.ResponseWriter, r *http.Request) {
		s.handleGet(w, r, base)
	})
	mux.HandleFunc("PUT /{npub}", func(w http.ResponseWriter, r *http.Request) {
		s.handlePut(w, r, base)
	})
	mux.HandleFunc("OPTIONS /{npub}", func(w http.ResponseWriter, r *http.Request) {
		s.handleOptions(w, r, base)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		base.ServeHTTP(w, r)
	})

	rl.SetRouter(mux)
	return s, nil
}

// Close shuts down the DHT node if this server created it and closes the cache
// if it implements io.Closer.
func (s *Server) Close() error {
	var errs []error
	if s.ownsNode && s.node != nil {
		errs = append(errs, s.node.Close())
	}
	if closer, ok := s.cache.(interface{ Close() error }); ok {
		errs = append(errs, closer.Close())
	}
	return errors.Join(errs...)
}

// Node returns the DHT node backing this gateway, or nil in cache-only mode.
func (s *Server) Node() *dht.Node { return s.node }

// Cache returns the gateway's packet cache.
func (s *Server) Cache() PacketCache { return s.cache }

// Stats is a point-in-time snapshot of the gateway.
type Stats struct {
	CacheSize int
	DHT       *dht.Stats
}

// Stats returns a snapshot of the gateway's cache and DHT node.
func (s *Server) Stats() Stats {
	stats := Stats{}
	if cache, ok := s.cache.(interface{ Len() int }); ok {
		stats.CacheSize = cache.Len()
	}
	if s.node != nil {
		dhtStats := s.node.Stats()
		stats.DHT = &dhtStats
	}
	return stats
}

func decodePubkey(raw string) (nostr.PubKey, bool) {
	if raw == "" {
		return nostr.ZeroPK, false
	}
	if _, value, err := nip19.Decode(raw); err == nil {
		if pk, ok := value.(nostr.PubKey); ok {
			return pk, true
		}
	}
	if len(raw) == 64 {
		if pk, err := nostr.PubKeyFromHex(strings.ToLower(raw)); err == nil {
			return pk, true
		}
	}
	return nostr.ZeroPK, false
}
