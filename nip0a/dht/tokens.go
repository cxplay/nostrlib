package dht

import (
	"crypto/sha1"
	"crypto/subtle"
	"net"
	"sync"
	"time"
)

const (
	tokenSize           = 4
	tokenSecretSize     = 20
	tokenRotateInterval = 5 * time.Minute
)

// tokenManager issues BEP5 write tokens bound to the requester IP and target.
// The construction matches nostrline/libtorrent:
//
//	SHA1(ip string || secret || target)[:4]
type tokenManager struct {
	mu         sync.Mutex
	prevSecret [tokenSecretSize]byte
	currSecret [tokenSecretSize]byte
	lastRotate time.Time
}

func newTokenManager() *tokenManager {
	t := &tokenManager{lastRotate: time.Now()}
	fillRandom(t.prevSecret[:])
	fillRandom(t.currSecret[:])
	return t
}

func (t *tokenManager) maybeRotate(now time.Time) {
	if now.Sub(t.lastRotate) <= tokenRotateInterval {
		return
	}
	t.prevSecret = t.currSecret
	fillRandom(t.currSecret[:])
	t.lastRotate = now
}

func (t *tokenManager) generate(ip net.IP, target [idSize]byte) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.maybeRotate(time.Now())
	return tokenFor(ip, t.currSecret, target)
}

func (t *tokenManager) validate(ip net.IP, token []byte, target [idSize]byte) bool {
	if len(token) != tokenSize {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.maybeRotate(time.Now())
	curr := tokenFor(ip, t.currSecret, target)
	prev := tokenFor(ip, t.prevSecret, target)
	return subtle.ConstantTimeCompare(token, curr) == 1 ||
		subtle.ConstantTimeCompare(token, prev) == 1
}

func tokenFor(ip net.IP, secret [tokenSecretSize]byte, target [idSize]byte) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	h := sha1.New()
	h.Write([]byte(ip.String()))
	h.Write(secret[:])
	h.Write(target[:])
	sum := h.Sum(nil)
	return append([]byte(nil), sum[:tokenSize]...)
}
