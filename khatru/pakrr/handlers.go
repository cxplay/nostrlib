package pakrr

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip0a/dht"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
)

type resolvePolicy int

const (
	policyCacheOnly resolvePolicy = iota
	policyCacheFirst
	policyNetworkOnly
)

var errDHTUnavailable = errors.New("pakrr: DHT unavailable")

func parsePolicy(raw string) resolvePolicy {
	switch strings.ToLower(raw) {
	case "cacheonly", "cache-only":
		return policyCacheOnly
	case "networkonly", "network-only":
		return policyNetworkOnly
	default:
		return policyCacheFirst
	}
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request, base http.Handler) {
	pubkey, ok := decodePubkey(r.PathValue("npub"))
	if !ok {
		base.ServeHTTP(w, r)
		return
	}
	setCORS(w)
	if !s.allowHTTP(r) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	ctx := r.Context()
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.ResolveTimeout)
		defer cancel()
	}

	policy := parsePolicy(r.URL.Query().Get("policy"))
	cached, err := s.cache.Get(ctx, pubkey)
	if err != nil {
		http.Error(w, "cache error", http.StatusInternalServerError)
		return
	}

	var packet *nipakrr.CachedPacket
	invalidSeq := int64(-1)

	switch policy {
	case policyCacheOnly:
		if cached == nil {
			s.notFound(w, -1)
			return
		}
		packet = cached
	case policyNetworkOnly:
		if !s.allowUserDHT(r) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		packet, invalidSeq, err = s.resolveDHT(ctx, pubkey, nil)
	default: // policyCacheFirst
		if cached != nil && !cached.Expired(s.cfg.CacheMinTTL, s.cfg.CacheMaxTTL, time.Now()) {
			packet = cached
		} else {
			if !s.allowUserDHT(r) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			packet, invalidSeq, err = s.resolveDHT(ctx, pubkey, cached)
		}
	}

	if err != nil {
		if errors.Is(err, errDHTUnavailable) {
			http.Error(w, "DHT unavailable", http.StatusServiceUnavailable)
		} else {
			s.log("pakrr: GET %s failed: %v", pubkey.Hex(), err)
			http.Error(w, "DHT query failed", http.StatusInternalServerError)
		}
		return
	}
	if packet == nil {
		s.notFound(w, invalidSeq)
		return
	}
	// A cached packet is never replaced by an older DHT result, except in
	// NetworkOnly mode, which reports the DHT's current state.
	if policy != policyNetworkOnly && cached != nil && cached.MoreRecentThan(packet) {
		s.notFound(w, -1)
		return
	}

	s.updateCache(ctx, pubkey, packet)
	s.writePacket(w, r, packet)
}

func (s *Server) handlePut(w http.ResponseWriter, r *http.Request, base http.Handler) {
	pubkey, ok := decodePubkey(r.PathValue("npub"))
	if !ok {
		base.ServeHTTP(w, r)
		return
	}
	setCORS(w)
	if !s.allowHTTP(r) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, nipakrr.MaxPayload+1))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	if len(body) > nipakrr.MaxPayload {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	packet, err := nipakrr.FromRelayPayload(pubkey, body)
	if err != nil {
		http.Error(w, "invalid packet: "+err.Error(), http.StatusBadRequest)
		return
	}
	if s.cfg.AllowPublish != nil {
		if err := s.cfg.AllowPublish(r.Context(), packet); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	cached, err := s.cache.Get(r.Context(), pubkey)
	if err != nil {
		http.Error(w, "cache error", http.StatusInternalServerError)
		return
	}
	if cached != nil && cached.MoreRecentThan(nipakrr.NewCachedPacket(packet)) {
		http.Error(w, "a newer packet is already known", http.StatusConflict)
		return
	}

	if s.node == nil {
		http.Error(w, "DHT unavailable", http.StatusServiceUnavailable)
		return
	}
	if !s.allowUserDHT(r) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	item, err := packet.MutableItem()
	if err != nil {
		http.Error(w, "invalid packet: "+err.Error(), http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.PublishTimeout)
		defer cancel()
	}

	storedOn, err := s.node.PutMutable(ctx, item)
	if err != nil {
		switch {
		case errors.Is(err, dht.ErrConflict), errors.Is(err, dht.ErrCASMismatch):
			http.Error(w, "a newer packet is already known", http.StatusConflict)
		case errors.Is(err, dht.ErrNoNodes):
			http.Error(w, "DHT unavailable", http.StatusServiceUnavailable)
		default:
			s.log("pakrr: PUT %s failed: %v", pubkey.Hex(), err)
			http.Error(w, "DHT store failed", http.StatusInternalServerError)
		}
		return
	}

	s.updateCache(ctx, pubkey, &nipakrr.CachedPacket{Packet: packet, LastSeen: time.Now()})
	w.Header().Set(nipakrr.StoredNodesHeader, strconv.Itoa(storedOn))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleOptions(w http.ResponseWriter, r *http.Request, base http.Handler) {
	if _, ok := decodePubkey(r.PathValue("npub")); !ok {
		base.ServeHTTP(w, r)
		return
	}
	setCORS(w)
	if !s.allowHTTP(r) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, If-Modified-Since")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) allowHTTP(r *http.Request) bool {
	if s.cfg.AllowRequest != nil && !s.cfg.AllowRequest(r) {
		return false
	}
	if s.httpLimiter != nil {
		return s.httpLimiter.allow(khatru.GetIPFromRequest(r), time.Now())
	}
	return true
}

func (s *Server) allowUserDHT(r *http.Request) bool {
	if s.userDHTLimiter == nil {
		return true
	}
	return s.userDHTLimiter.allow(khatru.GetIPFromRequest(r), time.Now())
}

func (s *Server) resolveDHT(ctx context.Context, pubkey nostr.PubKey, floor *nipakrr.CachedPacket) (*nipakrr.CachedPacket, int64, error) {
	if s.node == nil {
		return nil, -1, errDHTUnavailable
	}

	// Ask for anything at least as recent as the floor, not strictly newer:
	// when the floor is an expired cache entry, the DHT returning that same
	// packet is what confirms it is still current.
	after := int64(-1)
	if floor != nil && floor.Timestamp() > 0 {
		after = int64(floor.Timestamp()) - 1
	}
	item, err := s.node.GetMutableAfter(ctx, pubkey, nil, after)
	if err != nil {
		if errors.Is(err, dht.ErrNotFound) {
			return nil, -1, nil
		}
		return nil, -1, err
	}

	packet, err := nipakrr.FromMutableItem(item)
	if err != nil {
		if floor != nil && item.Seq >= 0 && uint64(item.Seq) <= floor.Timestamp() {
			// Not newer than the packet we already have, so it does not matter.
			return nil, -1, nil
		}
		// A newer mutable item exists, but it is not a valid pakrr packet. Tell
		// clients so they do not keep retrying as if the key were unknown.
		return nil, item.Seq, nil
	}
	return &nipakrr.CachedPacket{Packet: packet, LastSeen: time.Now()}, -1, nil
}

func (s *Server) updateCache(ctx context.Context, pubkey nostr.PubKey, packet *nipakrr.CachedPacket) {
	if packet == nil || packet.Packet == nil {
		return
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	existing, err := s.cache.Get(ctx, pubkey)
	if err != nil {
		return
	}
	if existing != nil && !packet.MoreRecentThan(existing) && !packet.IsSameAs(existing) {
		return
	}
	_ = s.cache.Put(ctx, &nipakrr.CachedPacket{Packet: packet.Packet, LastSeen: time.Now()})
}

func (s *Server) notFound(w http.ResponseWriter, invalidSeq int64) {
	if invalidSeq >= 0 {
		w.Header().Set(nipakrr.InvalidSignedPacketSeqHeader, strconv.FormatInt(invalidSeq, 10))
	}
	http.Error(w, "not found", http.StatusNotFound)
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, OPTIONS")
	w.Header().Set("Access-Control-Expose-Headers",
		nipakrr.StoredNodesHeader+", "+nipakrr.InvalidSignedPacketSeqHeader)
}

func (s *Server) writePacket(w http.ResponseWriter, r *http.Request, cached *nipakrr.CachedPacket) {
	packet := cached.Packet
	w.Header().Set("Content-Type", nipakrr.GatewayContentType)
	w.Header().Set("Cache-Control", "public, max-age="+strconv.FormatUint(uint64(cached.TTL(s.cfg.CacheMinTTL, s.cfg.CacheMaxTTL)), 10))
	if lastModified, ok := httpDate(packet.Timestamp); ok {
		w.Header().Set("Last-Modified", lastModified)
	}
	w.Header().Set("Memento-Datetime", httpDateClamped(uint64(cached.LastSeen.UnixMicro())))

	if ims := r.Header.Get("If-Modified-Since"); ims != "" {
		if condition, err := http.ParseTime(ims); err == nil {
			if int64(packet.Timestamp) <= condition.UnixMicro() {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packet.RelayPayload())
}

func httpDate(micros uint64) (string, bool) {
	seconds := int64(micros / 1_000_000)
	if seconds < 0 {
		return "", false
	}
	t := time.Unix(seconds, 0).UTC()
	if t.Year() > 9999 {
		return "", false
	}
	return t.Format(http.TimeFormat), true
}

func httpDateClamped(micros uint64) string {
	if s, ok := httpDate(micros); ok {
		return s
	}
	return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Format(http.TimeFormat)
}
