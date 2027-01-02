package nostr

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPoolEvictIdleSkipsActiveAndKeptRelays(t *testing.T) {
	mock := newAdmissionMockRelay(t, nil, nil)
	pool := NewPool()
	defer pool.Close("test cleanup")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	relay, err := pool.EnsureRelayContext(ctx, mock.url)
	cancel()
	if err != nil {
		t.Fatalf("EnsureRelayContext: %v", err)
	}
	if pool.RelayCount() != 1 {
		t.Fatalf("RelayCount = %d, want 1", pool.RelayCount())
	}
	if last := relay.LastUsed(); last.IsZero() || time.Since(last) > time.Second {
		t.Fatalf("LastUsed = %v, want recent timestamp", last)
	}

	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()
	sub, err := relay.Subscribe(subCtx, Filter{Kinds: []Kind{KindTextNote}}, SubscriptionOptions{})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	waitForAdmissionMock(t, mock, "active REQ", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 1
	})
	if relay.ActiveSubscriptions() != 1 {
		t.Fatalf("ActiveSubscriptions = %d, want 1", relay.ActiveSubscriptions())
	}
	if n := pool.EvictIdle(time.Now().Add(time.Hour), 5*time.Minute, nil, 0); n != 0 {
		t.Fatalf("evicted active relay: %d", n)
	}
	if pool.RelayCount() != 1 || mock.Snapshot().ActiveConnections != 1 {
		t.Fatalf("active relay connection was closed: count=%d snapshot=%+v", pool.RelayCount(), mock.Snapshot())
	}

	sub.Unsub()
	_ = sub
	waitForAdmissionMock(t, mock, "active REQ closed", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 0 && s.ClosedREQ >= 1
	})
	normalized := NormalizeURL(mock.url)
	if n := pool.EvictIdle(time.Now().Add(time.Hour), 5*time.Minute, func(url string) bool {
		return url == normalized
	}, 0); n != 0 {
		t.Fatalf("evicted kept relay: %d", n)
	}
	if pool.RelayCount() != 1 {
		t.Fatalf("kept relay removed: count=%d", pool.RelayCount())
	}

	if n := pool.EvictIdle(time.Now().Add(time.Hour), 5*time.Minute, nil, 0); n != 1 {
		t.Fatalf("EvictIdle = %d, want 1", n)
	}
	if pool.RelayCount() != 0 {
		t.Fatalf("RelayCount after eviction = %d, want 0", pool.RelayCount())
	}
	waitForAdmissionMock(t, mock, "evicted connection closed", func(s admissionMockSnapshot) bool {
		return s.ActiveConnections == 0
	})
}

func TestPoolMaxConcurrentDialsLimitsSimultaneousHandshakes(t *testing.T) {
	gate := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate) }) }
	t.Cleanup(release)
	first := newAdmissionMockRelay(t, nil, gate)
	second := newAdmissionMockRelay(t, nil, gate)

	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.MaxConcurrentDials = 1

	firstResult := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := pool.EnsureRelayContext(ctx, first.url)
		firstResult <- err
	}()
	select {
	case <-first.dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first dial did not start")
	}

	secondResult := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := pool.EnsureRelayContext(ctx, second.url)
		secondResult <- err
	}()
	select {
	case <-second.dialStarted:
		t.Fatal("second dial bypassed MaxConcurrentDials=1")
	case <-time.After(100 * time.Millisecond):
	}

	release()
	for i, ch := range []chan error{firstResult, secondResult} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("dial %d error: %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("dial %d did not finish", i)
		}
	}
	if pool.RelayCount() != 2 {
		t.Fatalf("RelayCount = %d, want 2", pool.RelayCount())
	}
}

func TestPoolSuccessClearsExpiredPenaltyBoxEntry(t *testing.T) {
	mock := newAdmissionMockRelay(t, nil, nil)
	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.StartPenaltyBox()
	defer pool.StopPenaltyBox()

	normalized := NormalizeURL(mock.url)
	pool.penaltyBox.Store(normalized, [2]float64{3, 67.5})
	if remaining := pool.RelayPenaltyRemaining(mock.url); remaining <= 0 || remaining > 68*time.Second || remaining < 67*time.Second {
		t.Fatalf("RelayPenaltyRemaining = %s, want ~67.5s", remaining)
	}
	// Mark the penalty as expired so the next EnsureRelayContext attempts a dial.
	pool.penaltyBox.Store(normalized, [2]float64{3, 0})
	pool.Relays.Store(normalized, nil)
	if remaining := pool.RelayPenaltyRemaining(mock.url); remaining != 0 {
		t.Fatalf("expired RelayPenaltyRemaining = %s, want 0", remaining)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := pool.EnsureRelayContext(ctx, mock.url); err != nil {
		t.Fatalf("EnsureRelayContext: %v", err)
	}
	if value, ok := pool.penaltyBox.Load(normalized); ok {
		t.Fatalf("successful connect left penalty box entry: %+v", value)
	}
}

func ensureTestRelay(t *testing.T, pool *Pool, url string) *Relay {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	relay, err := pool.EnsureRelayContext(ctx, url)
	if err != nil {
		t.Fatalf("EnsureRelayContext(%s): %v", url, err)
	}
	return relay
}

func TestPoolMaxConnectionsHardCapEvictsOldestIdleAndHonorsKeep(t *testing.T) {
	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.MaxConnections = 2

	a := newAdmissionMockRelay(t, nil, nil)
	b := newAdmissionMockRelay(t, nil, nil)
	c := newAdmissionMockRelay(t, nil, nil)
	d := newAdmissionMockRelay(t, nil, nil)
	ensureTestRelay(t, pool, a.url)
	time.Sleep(20 * time.Millisecond)
	ensureTestRelay(t, pool, b.url)

	// At capacity a third dial evicts the oldest idle connection (a).
	ensureTestRelay(t, pool, c.url)
	if pool.RelayCount() != 2 {
		t.Fatalf("RelayCount = %d, want 2", pool.RelayCount())
	}
	if _, ok := pool.Relays.Load(NormalizeURL(a.url)); ok {
		t.Fatal("oldest idle connection was not evicted at capacity")
	}
	if _, ok := pool.Relays.Load(NormalizeURL(c.url)); !ok {
		t.Fatal("new connection missing after capacity eviction")
	}
	waitForAdmissionMock(t, a, "evicted connection closed", func(s admissionMockSnapshot) bool {
		return s.ActiveConnections == 0
	})

	// Kept connections are skipped; the next-oldest idle connection is evicted.
	pool.KeepConnection = func(url string) bool { return url == NormalizeURL(b.url) }
	ensureTestRelay(t, pool, d.url)
	if pool.RelayCount() != 2 {
		t.Fatalf("RelayCount after kept eviction = %d, want 2", pool.RelayCount())
	}
	if _, ok := pool.Relays.Load(NormalizeURL(b.url)); !ok {
		t.Fatal("kept connection was evicted")
	}
	if _, ok := pool.Relays.Load(NormalizeURL(c.url)); ok {
		t.Fatal("idle connection should have been evicted instead of kept one")
	}
	if _, ok := pool.Relays.Load(NormalizeURL(d.url)); !ok {
		t.Fatal("new connection missing after kept eviction")
	}
}

func TestPoolMaxConnectionsRejectsWhenOnlyPinnedOrActiveRemain(t *testing.T) {
	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.MaxConnections = 1

	a := newAdmissionMockRelay(t, nil, nil)
	b := newAdmissionMockRelay(t, nil, nil)
	relayA := ensureTestRelay(t, pool, a.url)
	pool.KeepConnection = func(url string) bool { return url == NormalizeURL(a.url) }

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, err := pool.EnsureRelayContext(ctx, b.url)
	cancel()
	if !errors.Is(err, ErrPoolMaxConnections) {
		t.Fatalf("EnsureRelayContext error = %v, want ErrPoolMaxConnections", err)
	}
	if pool.RelayCount() != 1 {
		t.Fatalf("RelayCount = %d, want 1", pool.RelayCount())
	}

	// An active subscription also protects a connection even without keep.
	pool.KeepConnection = nil
	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()
	sub, err := relayA.Subscribe(subCtx, Filter{Kinds: []Kind{KindTextNote}}, SubscriptionOptions{})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	waitForAdmissionMock(t, a, "active REQ", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 1
	})
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	_, err = pool.EnsureRelayContext(ctx, b.url)
	cancel()
	if !errors.Is(err, ErrPoolMaxConnections) {
		t.Fatalf("EnsureRelayContext with active connection error = %v, want ErrPoolMaxConnections", err)
	}
	if pool.RelayCount() != 1 {
		t.Fatalf("RelayCount with active connection = %d, want 1", pool.RelayCount())
	}

	sub.Unsub()
	waitForAdmissionMock(t, a, "active REQ closed", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 0 && s.ClosedREQ >= 1
	})
	ensureTestRelay(t, pool, b.url)
	if pool.RelayCount() != 1 {
		t.Fatalf("RelayCount after replacing idle connection = %d, want 1", pool.RelayCount())
	}
	if _, ok := pool.Relays.Load(NormalizeURL(b.url)); !ok {
		t.Fatal("new connection missing after replacing idle connection")
	}
}

func TestPoolEvictIdleEnforcesMaxConnectionsOldestFirst(t *testing.T) {
	pool := NewPool()
	defer pool.Close("test cleanup")

	var mocks []*admissionMockRelay
	var urls []string
	for i := 0; i < 3; i++ {
		mock := newAdmissionMockRelay(t, nil, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if _, err := pool.EnsureRelayContext(ctx, mock.url); err != nil {
			cancel()
			t.Fatalf("EnsureRelayContext %d: %v", i, err)
		}
		cancel()
		mocks = append(mocks, mock)
		urls = append(urls, NormalizeURL(mock.url))
		time.Sleep(15 * time.Millisecond)
	}
	if pool.RelayCount() != 3 {
		t.Fatalf("RelayCount = %d, want 3", pool.RelayCount())
	}
	if n := pool.EvictIdle(time.Now(), 0, nil, 1); n != 2 {
		t.Fatalf("EvictIdle = %d, want 2", n)
	}
	if pool.RelayCount() != 1 {
		t.Fatalf("RelayCount after max eviction = %d, want 1", pool.RelayCount())
	}
	if _, ok := pool.Relays.Load(urls[2]); !ok {
		t.Fatalf("newest relay was evicted; remaining should be %s", urls[2])
	}
	_ = mocks
}
