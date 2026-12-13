package dht

import (
	"bytes"
	"container/list"
	"errors"
	"fmt"
	"sync"

	"fiatjaf.com/nostr/nip0a/internal/bep44"
)

const (
	maxValueSize = 1000
	maxSaltSize  = 64
	maxValues    = 1000
)

var (
	// ErrNotFound means no value was stored for a target.
	ErrNotFound = errors.New("dht: value not found")
	// ErrConflict means the item's sequence number is not newer than the stored
	// item.
	ErrConflict = errors.New("dht: item sequence is not newer")
	// ErrCASMismatch means a put used a cas value that did not match the stored
	// sequence number.
	ErrCASMismatch = errors.New("dht: cas mismatch")
	// ErrNoNodes means no suitable DHT nodes were available for an operation.
	ErrNoNodes = errors.New("dht: no nodes")
)

// MutableItem is a BEP44 mutable item whose signature is the Nostr event
// signature described by the pakrr spec.
type MutableItem struct {
	Target [20]byte
	Key    [32]byte
	Value  []byte
	Seq    int64
	Sig    [64]byte
	Salt   []byte
}

// Verify reports whether the item's signature and target are valid.
func (i *MutableItem) Verify() bool {
	if i == nil {
		return false
	}
	if i.Seq < 0 || len(i.Value) > maxValueSize || len(i.Salt) > maxSaltSize {
		return false
	}
	if bep44.TargetFromKey(i.Key[:], i.Salt) != i.Target {
		return false
	}
	return bep44.Verify(i.Key, i.Seq, i.Value, i.Sig)
}

func (i *MutableItem) clone() *MutableItem {
	cp := *i
	cp.Value = append([]byte(nil), i.Value...)
	cp.Salt = append([]byte(nil), i.Salt...)
	return &cp
}

// itemMoreRecent reports whether a should replace b. Higher seq wins; for
// equal seq the lexicographically larger value wins so all nodes converge.
func itemMoreRecent(a, b *MutableItem) bool {
	if a.Seq != b.Seq {
		return a.Seq > b.Seq
	}
	return bytes.Compare(a.Value, b.Value) > 0
}

func itemEqual(a, b *MutableItem) bool {
	return a.Seq == b.Seq && bytes.Equal(a.Value, b.Value)
}

type storedItem struct {
	target [idSize]byte
	item   *MutableItem
}

type itemStore struct {
	mu    sync.Mutex
	max   int
	ll    *list.List
	items map[[idSize]byte]*list.Element
}

func newItemStore(max int) *itemStore {
	if max <= 0 {
		max = maxValues
	}
	return &itemStore{
		max:   max,
		ll:    list.New(),
		items: make(map[[idSize]byte]*list.Element, max),
	}
}

func (s *itemStore) get(target [idSize]byte) (*MutableItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.items[target]
	if !ok {
		return nil, false
	}
	s.ll.MoveToFront(el)
	return el.Value.(*storedItem).item.clone(), true
}

// check reports whether item could replace the existing value. It is used
// before expensive signature verification so stale puts can be rejected
// cheaply. putIfNewer repeats the check atomically.
func (s *itemStore) check(item *MutableItem, cas *int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.items[item.Target]
	if !ok {
		return nil
	}
	existing := el.Value.(*storedItem).item
	if cas != nil && existing.Seq != *cas {
		return ErrCASMismatch
	}
	if itemEqual(item, existing) {
		return nil
	}
	if !itemMoreRecent(item, existing) {
		return ErrConflict
	}
	return nil
}

// putIfNewer stores item if it is newer than the existing value. A nil cas
// ignores CAS. It returns nil when the item is stored or already current.
func (s *itemStore) putIfNewer(item *MutableItem, cas *int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.items[item.Target]
	if !ok {
		s.insert(item)
		return nil
	}

	existing := el.Value.(*storedItem).item
	if cas != nil && existing.Seq != *cas {
		return ErrCASMismatch
	}
	if itemEqual(item, existing) {
		s.ll.MoveToFront(el)
		return nil
	}
	if !itemMoreRecent(item, existing) {
		return ErrConflict
	}
	el.Value.(*storedItem).item = item.clone()
	s.ll.MoveToFront(el)
	return nil
}

func (s *itemStore) insert(item *MutableItem) {
	el := s.ll.PushFront(&storedItem{target: item.Target, item: item.clone()})
	s.items[item.Target] = el
	if s.ll.Len() > s.max {
		oldest := s.ll.Back()
		if oldest != nil {
			s.ll.Remove(oldest)
			delete(s.items, oldest.Value.(*storedItem).target)
		}
	}
}

func (s *itemStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ll.Len()
}

func (s *itemStore) String() string {
	return fmt.Sprintf("itemStore(%d items)", s.len())
}
