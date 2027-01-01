package nostr

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type admissionMockSnapshot struct {
	Connections       int
	ActiveConnections int
	TotalREQ          int
	ActiveREQ         int
	MaxActiveREQ      int
	ClosedREQ         int
}

type admissionMockRelay struct {
	srv         *httptest.Server
	url         string
	hold        <-chan struct{}
	dialGate    <-chan struct{}
	dialStarted chan struct{}

	stop     chan struct{}
	stopOnce sync.Once

	mu                sync.Mutex
	conns             map[*websocket.Conn]struct{}
	connections       int
	activeConnections int
	totalREQ          int
	activeREQ         int
	maxActiveREQ      int
	closedREQ         int
}

func newAdmissionMockRelay(t *testing.T, hold <-chan struct{}, dialGate <-chan struct{}) *admissionMockRelay {
	t.Helper()
	m := &admissionMockRelay{
		hold:        hold,
		dialGate:    dialGate,
		dialStarted: make(chan struct{}, 1),
		stop:        make(chan struct{}),
		conns:       make(map[*websocket.Conn]struct{}),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handleWS))
	m.url = "ws://" + strings.TrimPrefix(m.srv.URL, "http://")
	t.Cleanup(m.Close)
	return m
}

func (m *admissionMockRelay) Close() {
	m.stopOnce.Do(func() {
		close(m.stop)
		m.mu.Lock()
		conns := make([]*websocket.Conn, 0, len(m.conns))
		for conn := range m.conns {
			conns = append(conns, conn)
		}
		m.mu.Unlock()
		for _, conn := range conns {
			_ = conn.CloseNow()
		}
		m.srv.Close()
	})
}

func (m *admissionMockRelay) Snapshot() admissionMockSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return admissionMockSnapshot{
		Connections:       m.connections,
		ActiveConnections: m.activeConnections,
		TotalREQ:          m.totalREQ,
		ActiveREQ:         m.activeREQ,
		MaxActiveREQ:      m.maxActiveREQ,
		ClosedREQ:         m.closedREQ,
	}
}

func (m *admissionMockRelay) handleWS(w http.ResponseWriter, r *http.Request) {
	if m.dialGate != nil {
		select {
		case m.dialStarted <- struct{}{}:
		default:
		}
		select {
		case <-m.dialGate:
		case <-m.stop:
			return
		case <-r.Context().Done():
			return
		}
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.conns[conn] = struct{}{}
	m.connections++
	m.activeConnections++
	m.mu.Unlock()

	localSubs := make(map[string]struct{})
	var writeMu sync.Mutex
	defer func() {
		_ = conn.CloseNow()
		m.mu.Lock()
		delete(m.conns, conn)
		m.activeConnections--
		for range localSubs {
			m.activeREQ--
			m.closedREQ++
		}
		m.mu.Unlock()
	}()

	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		env, err := ParseMessage(string(data))
		if err != nil {
			continue
		}
		switch envelope := env.(type) {
		case *ReqEnvelope:
			subID := envelope.SubscriptionID
			localSubs[subID] = struct{}{}
			m.mu.Lock()
			m.totalREQ++
			m.activeREQ++
			if m.activeREQ > m.maxActiveREQ {
				m.maxActiveREQ = m.activeREQ
			}
			m.mu.Unlock()
			go m.sendEOSE(conn, &writeMu, subID)
		case *CloseEnvelope:
			subID := string(*envelope)
			if _, ok := localSubs[subID]; !ok {
				continue
			}
			delete(localSubs, subID)
			m.mu.Lock()
			m.activeREQ--
			m.closedREQ++
			m.mu.Unlock()
		}
	}
}

func (m *admissionMockRelay) sendEOSE(conn *websocket.Conn, writeMu *sync.Mutex, subID string) {
	if m.hold != nil {
		select {
		case <-m.hold:
		case <-m.stop:
			return
		}
	}
	data, err := (&EOSEEnvelope{SubscriptionID: subID}).MarshalJSON()
	if err != nil {
		return
	}
	writeMu.Lock()
	defer writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = conn.Write(ctx, websocket.MessageText, data)
}

func waitForAdmissionMock(t *testing.T, m *admissionMockRelay, what string, cond func(admissionMockSnapshot) bool) admissionMockSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		snap := m.Snapshot()
		if cond(snap) {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; snapshot=%+v", what, snap)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type testSubscriptionAdmission struct {
	limit int

	mu       sync.Mutex
	gates    map[string]chan struct{}
	active   map[string]int
	max      map[string]int
	released int
}

func newTestSubscriptionAdmission(limit int) *testSubscriptionAdmission {
	return &testSubscriptionAdmission{
		limit:  limit,
		gates:  make(map[string]chan struct{}),
		active: make(map[string]int),
		max:    make(map[string]int),
	}
}

func (a *testSubscriptionAdmission) Admit(ctx context.Context, relayURL string) (func(), error) {
	a.mu.Lock()
	gate := a.gates[relayURL]
	if gate == nil {
		gate = make(chan struct{}, a.limit)
		a.gates[relayURL] = gate
	}
	a.mu.Unlock()

	select {
	case gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-gate
			return nil, err
		}
		a.mu.Lock()
		a.active[relayURL]++
		if a.active[relayURL] > a.max[relayURL] {
			a.max[relayURL] = a.active[relayURL]
		}
		a.mu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				a.mu.Lock()
				a.active[relayURL]--
				a.released++
				a.mu.Unlock()
				<-gate
			})
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (a *testSubscriptionAdmission) Snapshot(relayURL string) (active, max, released int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.active[relayURL], a.max[relayURL], a.released
}

func TestSubscriptionAdmissionSharedAcrossPoolFetchMany(t *testing.T) {
	hold := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(hold) }) }
	t.Cleanup(release)
	mock := newAdmissionMockRelay(t, hold, nil)
	normalized := NormalizeURL(mock.url)
	admission := newTestSubscriptionAdmission(2)

	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.RelayOptions = RelayOptions{SubscriptionAdmission: admission.Admit}

	const concurrent = 6
	var wg sync.WaitGroup
	wg.Add(concurrent)
	start := make(chan struct{})
	for i := 0; i < concurrent; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			opts := SubscriptionOptions{
				Label:          fmt.Sprintf("admission-%d", i),
				MaxWaitForEOSE: 2 * time.Second,
			}
			for range pool.FetchMany(ctx, []string{mock.url}, Filter{Kinds: []Kind{KindTextNote}}, opts) {
			}
		}(i)
	}
	close(start)

	waitForAdmissionMock(t, mock, "limited concurrent REQs", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 2
	})
	time.Sleep(100 * time.Millisecond)
	if snap := mock.Snapshot(); snap.ActiveREQ != 2 || snap.MaxActiveREQ != 2 || snap.TotalREQ != 2 || snap.Connections != 1 {
		t.Fatalf("mock snapshot = %+v, want 1 connection with 2 active REQs", snap)
	}
	if _, max, _ := admission.Snapshot(normalized); max != 2 {
		t.Fatalf("admission max = %d, want 2", max)
	}

	release()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("concurrent fetches did not finish")
	}
	final := waitForAdmissionMock(t, mock, "all REQs closed", func(s admissionMockSnapshot) bool {
		return s.TotalREQ == concurrent && s.ActiveREQ == 0 && s.ClosedREQ >= concurrent
	})
	if final.MaxActiveREQ != 2 {
		t.Fatalf("max active REQ = %d, want 2", final.MaxActiveREQ)
	}
	active, max, released := admission.Snapshot(normalized)
	if active != 0 || max != 2 || released != concurrent {
		t.Fatalf("admission snapshot = active:%d max:%d released:%d", active, max, released)
	}
}

func TestSubscriptionAdmissionHonorsContext(t *testing.T) {
	hold := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(hold) }) }
	t.Cleanup(release)
	mock := newAdmissionMockRelay(t, hold, nil)
	normalized := NormalizeURL(mock.url)
	admission := newTestSubscriptionAdmission(1)

	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.RelayOptions = RelayOptions{SubscriptionAdmission: admission.Admit}

	connectCtx, connectCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer connectCancel()
	relay, err := pool.EnsureRelayContext(connectCtx, mock.url)
	if err != nil {
		t.Fatalf("EnsureRelayContext: %v", err)
	}
	sub, err := relay.Subscribe(context.Background(), Filter{Kinds: []Kind{KindTextNote}}, SubscriptionOptions{})
	if err != nil {
		t.Fatalf("first Subscribe: %v", err)
	}
	defer sub.Unsub()
	waitForAdmissionMock(t, mock, "first REQ", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 1
	})

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	start := time.Now()
	_, err = relay.Subscribe(shortCtx, Filter{Kinds: []Kind{KindTextNote}}, SubscriptionOptions{})
	shortCancel()
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second Subscribe error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("blocked admission took %s, want prompt cancellation", elapsed)
	}
	if snap := mock.Snapshot(); snap.TotalREQ != 1 {
		t.Fatalf("mock received unexpected REQ: %+v", snap)
	}

	sub.Unsub()
	waitForAdmissionMock(t, mock, "first REQ closed", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 0 && s.ClosedREQ >= 1
	})
	active, _, released := admission.Snapshot(normalized)
	if active != 0 || released != 1 {
		t.Fatalf("admission snapshot = active:%d released:%d, want 0/1", active, released)
	}
}

func TestPoolFetchManyCancelsDuringDialWithoutPenalty(t *testing.T) {
	dialGate := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(dialGate) }) }
	t.Cleanup(release)
	mock := newAdmissionMockRelay(t, nil, dialGate)
	normalized := NormalizeURL(mock.url)

	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.StartPenaltyBox()
	defer pool.StopPenaltyBox()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range pool.FetchMany(ctx, []string{mock.url}, Filter{Kinds: []Kind{KindTextNote}}, SubscriptionOptions{Label: "dial-cancel"}) {
		}
	}()

	select {
	case <-mock.dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("mock relay did not receive dial attempt")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("FetchMany did not return after caller context cancellation")
	}

	if snap := mock.Snapshot(); snap.TotalREQ != 0 {
		t.Fatalf("canceled dial sent REQ: %+v", snap)
	}
	if v, ok := pool.penaltyBox.Load(normalized); ok && v[1] > 0 {
		t.Fatalf("canceled dial should not penalize relay: %+v", v)
	}
}

func TestQueryEventsContextCancelsSubscription(t *testing.T) {
	hold := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(hold) }) }
	t.Cleanup(release)
	mock := newAdmissionMockRelay(t, hold, nil)
	normalized := NormalizeURL(mock.url)
	admission := newTestSubscriptionAdmission(1)

	pool := NewPool()
	defer pool.Close("test cleanup")
	pool.RelayOptions = RelayOptions{SubscriptionAdmission: admission.Admit}

	connectCtx, connectCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer connectCancel()
	relay, err := pool.EnsureRelayContext(connectCtx, mock.url)
	if err != nil {
		t.Fatalf("EnsureRelayContext: %v", err)
	}

	queryCtx, cancelQuery := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range relay.QueryEventsContext(queryCtx, Filter{Kinds: []Kind{KindTextNote}}) {
		}
	}()
	waitForAdmissionMock(t, mock, "QueryEventsContext REQ", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 1
	})

	cancelQuery()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("QueryEventsContext did not stop after caller cancellation")
	}
	waitForAdmissionMock(t, mock, "QueryEventsContext REQ closed", func(s admissionMockSnapshot) bool {
		return s.ActiveREQ == 0 && s.ClosedREQ >= 1
	})
	active, _, released := admission.Snapshot(normalized)
	if active != 0 || released != 1 {
		t.Fatalf("admission snapshot = active:%d released:%d, want 0/1", active, released)
	}
}
