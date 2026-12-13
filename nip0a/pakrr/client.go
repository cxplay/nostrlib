package pakrr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

var (
	ErrNotFound = errors.New("pakrr: packet not found")
	ErrConflict = errors.New("pakrr: packet sequence is not newer")
)

// InvalidSignedPacketError means the DHT has a newer mutable item for the key
// that is not a valid pakrr packet.
type InvalidSignedPacketError struct {
	Seq int64
}

func (e *InvalidSignedPacketError) Error() string {
	return fmt.Sprintf("pakrr: DHT item at seq %d is not a valid signed packet", e.Seq)
}

const (
	// StoredNodesHeader reports how many DHT nodes acknowledged a PUT.
	StoredNodesHeader = "Pakrr-Dht-Stored-Nodes"
	storedNodesHeader = StoredNodesHeader
	// MementoDatetimeHeader reports when the gateway last observed a packet.
	MementoDatetimeHeader = "Memento-Datetime"
)

// Policy controls how a gateway resolves a packet.
type Policy int

const (
	// CacheFirst uses a fresh cached packet, otherwise asks the DHT. This is
	// the default on gateways.
	CacheFirst Policy = iota
	// CacheOnly never asks the DHT.
	CacheOnly
	// NetworkOnly always asks the DHT and ignores the gateway cache as a lower
	// bound.
	NetworkOnly
)

func (p Policy) String() string {
	switch p {
	case CacheOnly:
		return "CacheOnly"
	case NetworkOnly:
		return "NetworkOnly"
	default:
		return "CacheFirst"
	}
}

// GetOptions controls a gateway GET.
type GetOptions struct {
	// Policy defaults to CacheFirst.
	Policy Policy
	// NewerThan, when non-nil, asks the gateway to only return packets with a
	// timestamp greater than *NewerThan. It is also sent as If-Modified-Since.
	NewerThan *uint64
}

// Client is an HTTP client for one pakrr relay.
type Client struct {
	baseURL *url.URL
	http    *http.Client
	timeout time.Duration
}

// NewClient creates a relay client. baseURL should be the relay origin, for
// example "https://relay.pakrr.org".
func NewClient(baseURL string, httpClient *http.Client, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("pakrr: relay URL must use http or https")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("pakrr: relay URL has no host")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Client{baseURL: u, http: httpClient, timeout: timeout}, nil
}

// BaseURL returns the relay origin.
func (c *Client) BaseURL() string { return c.baseURL.String() }

func (c *Client) packetURL(pubkey nostr.PubKey, policy *Policy) string {
	u := *c.baseURL
	u.Path = strings.TrimRight(u.Path, "/") + "/" + nip19.EncodeNpub(pubkey)
	if policy != nil {
		q := u.Query()
		q.Set("policy", policy.String())
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// Get resolves a packet for pubkey using the gateway's default policy. It
// returns ErrNotFound for a 404 or 304.
func (c *Client) Get(ctx context.Context, pubkey nostr.PubKey) (*Packet, error) {
	cached, err := c.GetWithOptions(ctx, pubkey, GetOptions{})
	if err != nil {
		return nil, err
	}
	return cached.Packet, nil
}

// GetWithPolicy resolves a packet using an explicit gateway policy.
func (c *Client) GetWithPolicy(ctx context.Context, pubkey nostr.PubKey, policy Policy) (*CachedPacket, error) {
	return c.GetWithOptions(ctx, pubkey, GetOptions{Policy: policy})
}

// GetAfter resolves a packet only if it is newer than newerThan.
func (c *Client) GetAfter(ctx context.Context, pubkey nostr.PubKey, newerThan uint64) (*CachedPacket, error) {
	return c.GetWithOptions(ctx, pubkey, GetOptions{NewerThan: &newerThan})
}

// GetWithOptions resolves a packet with explicit gateway options.
func (c *Client) GetWithOptions(ctx context.Context, pubkey nostr.PubKey, opts GetOptions) (*CachedPacket, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	policy := opts.Policy
	url := c.packetURL(pubkey, &policy)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if opts.NewerThan != nil {
		req.Header.Set("If-Modified-Since", formatHTTPDateSaturating(*opts.NewerThan))
	}

	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusNotModified:
		if raw := res.Header.Get(InvalidSignedPacketSeqHeader); raw != "" {
			seq, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("pakrr: invalid %s header", InvalidSignedPacketSeqHeader)
			}
			if opts.NewerThan != nil && seq >= 0 && uint64(seq) <= *opts.NewerThan {
				return nil, ErrNotFound
			}
			return nil, &InvalidSignedPacketError{Seq: seq}
		}
		return nil, ErrNotFound
	case http.StatusConflict:
		return nil, ErrConflict
	default:
		return nil, fmt.Errorf("pakrr: relay GET returned %s", res.Status)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, MaxPayload+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxPayload {
		return nil, fmt.Errorf("pakrr: relay response too large")
	}
	packet, err := FromRelayPayload(pubkey, body)
	if err != nil {
		return nil, err
	}
	if opts.NewerThan != nil && packet.Timestamp <= *opts.NewerThan {
		return nil, ErrNotFound
	}

	lastSeen := time.Now()
	if raw := res.Header.Get(MementoDatetimeHeader); raw != "" {
		if t, err := http.ParseTime(raw); err == nil && !t.After(time.Now().Add(60*time.Second)) {
			lastSeen = t
		}
	}
	return &CachedPacket{Packet: packet, LastSeen: lastSeen}, nil
}

// Put publishes a packet and returns the number of DHT nodes reported by the
// relay. Relays that omit the header are treated as having stored on one node.
func (c *Client) Put(ctx context.Context, packet *Packet) (int, error) {
	if packet == nil {
		return 0, fmt.Errorf("pakrr: nil packet")
	}
	if err := packet.Verify(); err != nil {
		return 0, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	body := bytes.NewReader(packet.RelayPayload())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, c.packetURL(packet.PublicKey, nil), body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	res, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusConflict:
		return 0, ErrConflict
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return 0, fmt.Errorf("pakrr: relay PUT returned %s", res.Status)
	}

	value := res.Header.Get(storedNodesHeader)
	if value == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("pakrr: invalid %s header", storedNodesHeader)
	}
	return n, nil
}

func formatHTTPDateSaturating(micros uint64) string {
	seconds := int64(micros / 1_000_000)
	if seconds >= 0 {
		t := time.Unix(seconds, 0).UTC()
		if t.Year() <= 9999 {
			return t.Format(http.TimeFormat)
		}
	}
	return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Format(http.TimeFormat)
}
