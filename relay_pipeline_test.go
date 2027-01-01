package nostr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestVerifyEventSignatureCacheAndBodyBinding(t *testing.T) {
	sk := Generate()
	evt := Event{Kind: KindTextNote, CreatedAt: Now(), Content: "cache test"}
	if err := evt.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if !verifyEventSignature(&evt) {
		t.Fatal("valid event failed verification")
	}
	if !globalVerifiedEventCache.contains(verifiedEventKeyFor(&evt)) {
		t.Fatal("verified event not cached")
	}

	tampered := evt
	tampered.Content = "tampered content"
	if verifyEventSignature(&tampered) {
		t.Fatal("tampered event passed verification via cache")
	}

	cache := newVerifiedEventCache(2)
	key := func(b byte) verifiedEventKey {
		var k verifiedEventKey
		k.id[0] = b
		k.pubKey[0] = b
		k.sig[0] = b
		return k
	}
	k1, k2, k3 := key(1), key(2), key(3)
	cache.add(k1)
	cache.add(k2)
	cache.add(k3)
	if cache.contains(k1) {
		t.Fatal("oldest cache entry was not evicted")
	}
	if !cache.contains(k2) || !cache.contains(k3) {
		t.Fatal("newer cache entries missing")
	}
}

func TestRelayClosedHandlerReceivesReason(t *testing.T) {
	closed := make(chan string, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		env, err := ParseMessage(string(data))
		if err != nil {
			return
		}
		req, ok := env.(*ReqEnvelope)
		if !ok {
			return
		}
		closedEnv := ClosedEnvelope{SubscriptionID: req.SubscriptionID, Reason: "rate-limited: slow down"}
		out, err := closedEnv.MarshalJSON()
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = conn.Write(ctx, websocket.MessageText, out)
			cancel()
		}
	}))
	defer ts.Close()
	relayURL := "ws://" + strings.TrimPrefix(ts.URL, "http://")

	relay := NewRelay(context.Background(), relayURL, RelayOptions{
		ClosedHandler: func(_ *Relay, _ string, reason string) {
			select {
			case closed <- reason:
			default:
			}
		},
	})
	defer relay.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if err := relay.Connect(ctx); err != nil {
		cancel()
		t.Fatalf("Connect: %v", err)
	}
	cancel()
	subCtx, subCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer subCancel()
	if _, err := relay.Subscribe(subCtx, Filter{Kinds: []Kind{KindTextNote}}, SubscriptionOptions{}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	select {
	case reason := <-closed:
		if !strings.Contains(reason, "rate-limited") {
			t.Fatalf("closed reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("ClosedHandler was not called")
	}
}

func TestRelayMessageHandlingDoesNotBlockWrites(t *testing.T) {
	noticeStarted := make(chan struct{})
	releaseNotice := make(chan struct{})
	var noticeOnce sync.Once
	received := make(chan string, 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		notice := NoticeEnvelope("slow notice")
		data, err := notice.MarshalJSON()
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = conn.Write(ctx, websocket.MessageText, data)
			cancel()
		}
		_, msg, err := conn.Read(context.Background())
		if err == nil {
			received <- string(msg)
		}
	}))
	defer ts.Close()
	relayURL := "ws://" + strings.TrimPrefix(ts.URL, "http://")

	relay := NewRelay(context.Background(), relayURL, RelayOptions{
		NoticeHandler: func(*Relay, string) {
			noticeOnce.Do(func() { close(noticeStarted) })
			<-releaseNotice
		},
	})
	defer relay.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if err := relay.Connect(ctx); err != nil {
		cancel()
		t.Fatalf("Connect: %v", err)
	}
	cancel()

	select {
	case <-noticeStarted:
	case <-time.After(time.Second):
		t.Fatal("notice handler did not start")
	}
	relay.Write([]byte("write-while-handler-blocked"))
	select {
	case got := <-received:
		if got != "write-while-handler-blocked" {
			t.Fatalf("server received %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("write was blocked by message handling")
	}
	close(releaseNotice)
}
