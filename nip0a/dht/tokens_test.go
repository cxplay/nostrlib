package dht

import (
	"net"
	"testing"
	"time"
)

func TestTokenBindingAndRotation(t *testing.T) {
	tokens := newTokenManager()
	ip := net.IPv4(203, 0, 113, 10)
	otherIP := net.IPv4(203, 0, 113, 11)
	target := [20]byte{1}
	otherTarget := [20]byte{2}

	token := tokens.generate(ip, target)
	if len(token) != tokenSize {
		t.Fatalf("token length = %d", len(token))
	}
	if !tokens.validate(ip, token, target) {
		t.Fatal("token did not validate")
	}
	if tokens.validate(ip, token, otherTarget) {
		t.Fatal("token validated for the wrong target")
	}
	if tokens.validate(otherIP, token, target) {
		t.Fatal("token validated for the wrong IP")
	}
	if tokens.validate(ip, token[:tokenSize-1], target) {
		t.Fatal("short token validated")
	}

	// Rotating once keeps the previous secret valid.
	tokens.mu.Lock()
	tokens.lastRotate = time.Now().Add(-2 * tokenRotateInterval)
	tokens.mu.Unlock()
	second := tokens.generate(ip, target)
	if !tokens.validate(ip, token, target) {
		t.Fatal("token from the previous secret was rejected")
	}
	if !tokens.validate(ip, second, target) {
		t.Fatal("new token was rejected")
	}

	// Rotating a second time drops the oldest secret.
	tokens.mu.Lock()
	tokens.lastRotate = time.Now().Add(-2 * tokenRotateInterval)
	tokens.mu.Unlock()
	third := tokens.generate(ip, target)
	if tokens.validate(ip, token, target) {
		t.Fatal("two-generations-old token was accepted")
	}
	if !tokens.validate(ip, second, target) {
		t.Fatal("previous token was rejected")
	}
	if !tokens.validate(ip, third, target) {
		t.Fatal("current token was rejected")
	}
}
