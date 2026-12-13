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

const (
	storedNodesHeader = "Pakrr-Dht-Stored-Nodes"
)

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

func (c *Client) packetURL(pubkey nostr.PubKey) string {
	u := *c.baseURL
	u.Path = strings.TrimRight(u.Path, "/") + "/" + nip19.EncodeNpub(pubkey)
	return u.String()
}

// Get resolves a packet for pubkey. It returns ErrNotFound for a 404.
func (c *Client) Get(ctx context.Context, pubkey nostr.PubKey) (*Packet, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.packetURL(pubkey), nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusNotModified:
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
	return FromRelayPayload(pubkey, body)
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
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, c.packetURL(packet.PublicKey), body)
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
