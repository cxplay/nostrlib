// Package nip0a publishes and resolves Nostr write-relay lists in pakrr DNS
// records.
//
// The canonical record name is "_nostr" below the npub TLD, matching the
// pkarr-based Nostr discovery convention. Each TXT record contains one relay
// URL; a bare URL means the relay is a write relay. For forward compatibility,
// values may also be prefixed with "write " (or "write=") and "read " (or
// "read=") markers.
package nip0a

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip0a/dht"
	"fiatjaf.com/nostr/nip0a/internal/bep44"
	"fiatjaf.com/nostr/nip0a/pakrr"
	"fiatjaf.com/nostr/nip19"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	// RelayRecordName is the canonical DNS record name for the relay list.
	RelayRecordName = "_nostr"
	// DefaultTTL is used for published TXT records.
	DefaultTTL = 300
)

// DefaultRelayURLs are pakrr HTTP relays used when no custom relays are given.
var DefaultRelayURLs = []string{"https://pakrr.fiatjaf.com", "https://pakrr.njump.me"}

// ErrNotFound means no pakrr packet was found.
var ErrNotFound = errors.New("nip0a: relay list not found")

// Signer is the raw BIP340 signer required to sign pakrr packets. A Nostr
// event signer cannot be used directly because pakrr signs its own byte
// strings rather than Nostr events.
type Signer = pakrr.Signer

// NewSigner returns an in-memory signer for a secret key.
func NewSigner(sk nostr.SecretKey) Signer {
	return pakrr.NewSecretKeySigner(sk)
}

// Backend stores and retrieves pakrr packets. DHT and HTTP relay backends are
// provided, and tests or applications can use their own.
type Backend interface {
	Resolve(ctx context.Context, pubkey nostr.PubKey) (*pakrr.Packet, error)
	Publish(ctx context.Context, packet *pakrr.Packet) (int, error)
}

// Config configures a Client.
type Config struct {
	// Backends overrides the default DHT and relay backends when non-nil.
	Backends []Backend

	// Bootstrap is passed to the default DHT backend. A nil slice uses
	// dht.DefaultBootstrap; a non-nil empty slice disables the DHT backend.
	Bootstrap []string
	// RelayURLs are pakrr HTTP relays for the default backends. A nil slice
	// uses DefaultRelayURLs; a non-nil empty slice disables relay backends.
	RelayURLs []string

	// HTTPClient is used by relay backends.
	HTTPClient *http.Client
	// Timeout bounds a complete resolve or publish operation.
	Timeout time.Duration
	// TTL is used for published TXT records.
	TTL uint32
}

// Client resolves and publishes nip0a relay lists.
type Client struct {
	backends []Backend
	timeout  time.Duration
	ttl      uint32
}

// NewClient creates a client. With Backends nil it builds a DHT client plus
// clients for every configured pakrr relay.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}

	backends := cfg.Backends
	if backends == nil {
		var err error
		backends, err = defaultBackends(cfg)
		if err != nil {
			return nil, err
		}
	}
	if len(backends) == 0 {
		return nil, fmt.Errorf("nip0a: no backends configured")
	}
	return &Client{backends: backends, timeout: cfg.Timeout, ttl: cfg.TTL}, nil
}

func defaultBackends(cfg Config) ([]Backend, error) {
	var backends []Backend

	if cfg.Bootstrap == nil {
		cfg.Bootstrap = dht.DefaultBootstrap
	}
	if len(cfg.Bootstrap) > 0 {
		// A failed DHT bootstrap should not prevent relay use (for example on
		// a network where UDP or the bootstrap DNS names are blocked).
		if dc, err := dht.New(dht.Config{Bootstrap: cfg.Bootstrap}); err == nil {
			backends = append(backends, &dhtBackend{client: dc})
		}
	}

	if cfg.RelayURLs == nil {
		cfg.RelayURLs = DefaultRelayURLs
	}
	for _, raw := range cfg.RelayURLs {
		rc, err := pakrr.NewClient(raw, cfg.HTTPClient, cfg.Timeout)
		if err != nil {
			return nil, err
		}
		backends = append(backends, &relayBackend{client: rc})
	}
	return backends, nil
}

var (
	defaultOnce   sync.Once
	defaultClient *Client
	defaultErr    error
)

func getDefaultClient() (*Client, error) {
	defaultOnce.Do(func() {
		defaultClient, defaultErr = NewClient(Config{})
	})
	return defaultClient, defaultErr
}

// ResolveWriteRelays returns the write relays of pubkey using a default client.
func ResolveWriteRelays(ctx context.Context, pubkey nostr.PubKey) ([]string, error) {
	c, err := getDefaultClient()
	if err != nil {
		return nil, err
	}
	return c.ResolveWriteRelays(ctx, pubkey)
}

// PublishWriteRelays stores relays as the write-relay list of signer's public
// key using a default client.
func PublishWriteRelays(ctx context.Context, signer Signer, relays []string) error {
	c, err := getDefaultClient()
	if err != nil {
		return err
	}
	return c.PublishWriteRelays(ctx, signer, relays)
}

// Close releases any resources owned by the backends, such as the DHT socket.
func (c *Client) Close() error {
	var errs []error
	for _, b := range c.backends {
		if closer, ok := b.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// ResolveWriteRelays returns the deduplicated write relays of pubkey.
func (c *Client) ResolveWriteRelays(ctx context.Context, pubkey nostr.PubKey) ([]string, error) {
	packet, err := c.resolvePacket(ctx, pubkey)
	if err != nil {
		return nil, err
	}
	return writeRelays(packet)
}

// PublishWriteRelays merges relays into the existing packet for signer's key
// and publishes the result. Other DNS records already in the packet are kept.
func (c *Client) PublishWriteRelays(ctx context.Context, signer Signer, relays []string) error {
	if signer == nil {
		return fmt.Errorf("nip0a: nil signer")
	}
	pubkey, err := signer.GetPublicKey(ctx)
	if err != nil {
		return err
	}
	relays, err = normalizeRelays(relays)
	if err != nil {
		return err
	}

	var existing *pakrr.Packet
	lookupCtx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		lookupCtx, cancel = context.WithTimeout(ctx, minDuration(c.timeout, 4*time.Second))
		defer cancel()
	}
	// Existing data is only used for merging and for advancing the sequence
	// number, so a lookup failure is not fatal.
	if p, err := c.resolvePacket(lookupCtx, pubkey); err == nil {
		existing = p
	}

	for attempt := 0; attempt < 2; attempt++ {
		timestamp := uint64(time.Now().UnixMicro())
		if existing != nil && existing.Timestamp >= timestamp {
			timestamp = existing.Timestamp + 1
		}

		resources, err := mergedResources(existing, pubkey, relays, c.ttl)
		if err != nil {
			return err
		}
		packet, err := pakrr.Build(ctx, signer, resources, timestamp)
		if err != nil {
			return err
		}

		count, err := c.publishPacket(ctx, packet)
		if count > 0 {
			return nil
		}

		conflict := errors.Is(err, pakrr.ErrConflict)
		if !conflict || attempt == 1 {
			if err == nil {
				err = fmt.Errorf("nip0a: no backend accepted the packet")
			}
			return err
		}

		// A relay reported a newer sequence number; re-resolve and retry.
		resolveCtx, cancel := context.WithTimeout(ctx, minDuration(c.timeout, 4*time.Second))
		if p, err := c.resolvePacket(resolveCtx, pubkey); err == nil {
			existing = p
		}
		cancel()
	}
	return nil
}

type resolveResult struct {
	packet *pakrr.Packet
	err    error
}

func (c *Client) resolvePacket(ctx context.Context, pubkey nostr.PubKey) (*pakrr.Packet, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, c.timeout)
		defer cancelTimeout()
	}

	results := make(chan resolveResult, len(c.backends))
	for _, b := range c.backends {
		b := b
		go func() {
			p, err := b.Resolve(ctx, pubkey)
			results <- resolveResult{packet: p, err: err}
		}()
	}

	var best *pakrr.Packet
	var errs []error
	allNotFound := true
	received := 0
	var grace <-chan time.Time
	var graceTimer *time.Timer
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	for received < len(c.backends) {
		var res resolveResult
		if grace != nil {
			select {
			case res = <-results:
			case <-grace:
				// One backend already answered. Give the others a short
				// window to return something newer, then stop waiting.
				return best, nil
			case <-ctx.Done():
				if best != nil {
					return best, nil
				}
				return nil, ctx.Err()
			}
		} else {
			select {
			case res = <-results:
			case <-ctx.Done():
				if best != nil {
					return best, nil
				}
				return nil, ctx.Err()
			}
		}
		received++

		if res.err != nil {
			errs = append(errs, res.err)
			if !errors.Is(res.err, ErrNotFound) && !errors.Is(res.err, dht.ErrNotFound) && !errors.Is(res.err, pakrr.ErrNotFound) {
				allNotFound = false
			}
			continue
		}
		allNotFound = false
		if res.packet == nil {
			continue
		}
		if err := res.packet.Verify(); err != nil {
			errs = append(errs, err)
			continue
		}
		if res.packet.PublicKey != pubkey {
			errs = append(errs, fmt.Errorf("nip0a: backend returned a packet for the wrong key"))
			continue
		}
		if best == nil || betterPacket(res.packet, best) {
			best = res.packet
		}
		if grace == nil {
			graceTimer = time.NewTimer(500 * time.Millisecond)
			grace = graceTimer.C
		}
	}

	if best == nil {
		if allNotFound {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("nip0a: all backends failed: %w", errors.Join(errs...))
	}
	return best, nil
}

func betterPacket(a, b *pakrr.Packet) bool {
	if a.Timestamp != b.Timestamp {
		return a.Timestamp > b.Timestamp
	}
	return bytes.Compare(a.DNS, b.DNS) > 0
}

func (c *Client) publishPacket(ctx context.Context, packet *pakrr.Packet) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, c.timeout)
		defer cancelTimeout()
	}

	type publishResult struct {
		count int
		err   error
	}
	results := make(chan publishResult, len(c.backends))
	for _, b := range c.backends {
		b := b
		go func() {
			n, err := b.Publish(ctx, packet)
			results <- publishResult{count: n, err: err}
		}()
	}

	total := 0
	var errs []error
	received := 0
	var stopWaiting <-chan time.Time
	var stopTimer *time.Timer
	defer func() {
		if stopTimer != nil {
			stopTimer.Stop()
		}
	}()

	for received < len(c.backends) {
		var res publishResult
		if stopWaiting != nil {
			select {
			case res = <-results:
			case <-stopWaiting:
				return total, nil
			case <-ctx.Done():
				return total, ctx.Err()
			}
		} else {
			select {
			case res = <-results:
			case <-ctx.Done():
				return total, ctx.Err()
			}
		}
		received++

		if res.err != nil {
			errs = append(errs, res.err)
		} else {
			total += res.count
			if stopWaiting == nil {
				// Once one backend accepted the packet, do not wait a full
				// timeout for the others.
				stopTimer = time.NewTimer(time.Second)
				stopWaiting = stopTimer.C
			}
		}
	}
	return total, errors.Join(errs...)
}

func canonicalName(pubkey nostr.PubKey) (dnsmessage.Name, string, error) {
	full := RelayRecordName + "." + nip19.EncodeNpub(pubkey) + "."
	name, err := dnsmessage.NewName(full)
	if err != nil {
		return dnsmessage.Name{}, "", err
	}
	return name, strings.TrimSuffix(strings.ToLower(full), "."), nil
}

func writeRelays(packet *pakrr.Packet) ([]string, error) {
	_, canonical, err := canonicalName(packet.PublicKey)
	if err != nil {
		return nil, err
	}
	resources, err := packet.Resources()
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var relays []string
	for _, rr := range resources {
		name := strings.TrimSuffix(strings.ToLower(rr.Header.Name.String()), ".")
		if name != canonical && name != RelayRecordName {
			continue
		}
		txt, ok := rr.Body.(*dnsmessage.TXTResource)
		if !ok {
			continue
		}
		value := strings.Join(txt.TXT, "")
		for _, relay := range parseRelayValue(value) {
			normalized := nostr.NormalizeURL(relay)
			if !nostr.IsValidRelayURL(normalized) || seen[normalized] {
				continue
			}
			seen[normalized] = true
			relays = append(relays, normalized)
		}
	}
	return relays, nil
}

func parseRelayValue(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	lower := strings.ToLower(value)
	switch {
	case strings.HasPrefix(lower, "write "):
		return fields(value[len("write "):])
	case strings.HasPrefix(lower, "write="):
		return fields(value[len("write="):])
	case strings.HasPrefix(lower, "w="):
		return fields(value[len("w="):])
	case strings.HasPrefix(lower, "read "), strings.HasPrefix(lower, "read="), strings.HasPrefix(lower, "r="):
		return nil
	default:
		return fields(value)
	}
}

func fields(s string) []string {
	return strings.Fields(strings.TrimSpace(s))
}

func normalizeRelays(relays []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(relays))
	for _, relay := range relays {
		normalized := nostr.NormalizeURL(strings.TrimSpace(relay))
		if !nostr.IsValidRelayURL(normalized) {
			return nil, fmt.Errorf("nip0a: invalid relay URL %q", relay)
		}
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		out = append(out, normalized)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nip0a: no relays given")
	}
	return out, nil
}

func mergedResources(existing *pakrr.Packet, pubkey nostr.PubKey, relays []string, ttl uint32) ([]dnsmessage.Resource, error) {
	name, canonical, err := canonicalName(pubkey)
	if err != nil {
		return nil, err
	}

	var resources []dnsmessage.Resource
	if existing != nil {
		old, err := existing.Resources()
		if err != nil {
			return nil, err
		}
		for _, rr := range old {
			oldName := strings.TrimSuffix(strings.ToLower(rr.Header.Name.String()), ".")
			if oldName == canonical || oldName == RelayRecordName {
				continue
			}
			resources = append(resources, rr)
		}
	}

	for _, relay := range relays {
		resources = append(resources, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  name,
				Type:  dnsmessage.TypeTXT,
				Class: dnsmessage.ClassINET,
				TTL:   ttl,
			},
			Body: &dnsmessage.TXTResource{TXT: txtChunks(relay)},
		})
	}
	return resources, nil
}

func txtChunks(s string) []string {
	if s == "" {
		return []string{""}
	}
	chunks := make([]string, 0, len(s)/255+1)
	for len(s) > 255 {
		chunks = append(chunks, s[:255])
		s = s[255:]
	}
	return append(chunks, s)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

type dhtBackend struct {
	client *dht.Client
}

func (b *dhtBackend) Close() error { return b.client.Close() }

func (b *dhtBackend) Resolve(ctx context.Context, pubkey nostr.PubKey) (*pakrr.Packet, error) {
	var key [32]byte
	copy(key[:], pubkey[:])
	item, err := b.client.GetMutable(ctx, key, nil)
	if err != nil {
		return nil, err
	}
	if item.Seq < 0 {
		return nil, fmt.Errorf("nip0a: negative DHT sequence number")
	}
	packet := pakrr.FromParts(pubkey, item.Sig, uint64(item.Seq), item.Value)
	if err := packet.Verify(); err != nil {
		return nil, err
	}
	return packet, nil
}

func (b *dhtBackend) Publish(ctx context.Context, packet *pakrr.Packet) (int, error) {
	if packet.Timestamp > uint64(^uint64(0)>>1) {
		return 0, fmt.Errorf("nip0a: timestamp out of range")
	}
	item := &dht.MutableItem{
		Target: bep44.TargetFromKey(packet.PublicKey[:], nil),
		Key:    packet.PublicKey,
		Value:  packet.DNS,
		Seq:    int64(packet.Timestamp),
		Sig:    packet.Signature,
	}
	return b.client.PutMutable(ctx, item)
}

type relayBackend struct {
	client *pakrr.Client
}

func (b *relayBackend) Resolve(ctx context.Context, pubkey nostr.PubKey) (*pakrr.Packet, error) {
	return b.client.Get(ctx, pubkey)
}

func (b *relayBackend) Publish(ctx context.Context, packet *pakrr.Packet) (int, error) {
	return b.client.Put(ctx, packet)
}
