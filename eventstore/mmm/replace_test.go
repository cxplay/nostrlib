package mmm

import (
	"fmt"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/stretchr/testify/require"
)

// A replace that deletes several previous events in one transaction must remove all of their
// index entries; otherwise stale entries point at freed space that later events get written into.
func TestReplaceDeletingSeveralEvents(t *testing.T) {
	mmmm := &MultiMmapManager{Dir: t.TempDir()}
	require.NoError(t, mmmm.Init())
	defer mmmm.Close()

	il, err := mmmm.EnsureLayer("main")
	require.NoError(t, err)

	sk := nostr.Generate()
	pk := nostr.GetPublicKey(sk)

	for round := range 20 {
		base := nostr.Timestamp(1000 + round*100)

		// SaveEvent doesn't replace, so these coexist and the next ReplaceEvent has to delete all of them
		for i := range 3 {
			evt := nostr.Event{Kind: 0, CreatedAt: base + nostr.Timestamp(i), Content: fmt.Sprintf("old %d %d", round, i)}
			require.NoError(t, evt.Sign(sk))
			require.NoError(t, il.SaveEvent(evt))
		}

		latest := nostr.Event{Kind: 0, CreatedAt: base + 50, Content: fmt.Sprintf("new %d", round)}
		require.NoError(t, latest.Sign(sk))
		deleted, err := il.ReplaceEvent(latest)
		require.NoError(t, err)

		// the previous round's latest event plus this round's three
		expected := 4
		if round == 0 {
			expected = 3
		}
		require.Len(t, deleted, expected, "round %d: replace saw stale index entries", round)

		// CountEvents isn't capped by the theoretical limit of 1 for replaceables like QueryEvents is
		count, err := il.CountEvents(nostr.Filter{Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{0}})
		require.NoError(t, err)
		require.Equal(t, uint32(1), count, "round %d: stale index entries survived the replace", round)
	}
}

// An event already stored by one layer must still be stored on another layer when replaced there,
// with the older version on that layer removed, and deleting it from one layer must keep it on the other.
func TestReplaceEventAlreadyOnAnotherLayer(t *testing.T) {
	mmmm := &MultiMmapManager{Dir: t.TempDir()}
	require.NoError(t, mmmm.Init())
	defer mmmm.Close()

	main, err := mmmm.EnsureLayer("main")
	require.NoError(t, err)
	system, err := mmmm.EnsureLayer("system")
	require.NoError(t, err)

	sk := nostr.Generate()
	pk := nostr.GetPublicKey(sk)
	filter := nostr.Filter{Authors: []nostr.PubKey{pk}, Kinds: []nostr.Kind{3}}

	old := nostr.Event{Kind: 3, CreatedAt: 1000, Content: "old"}
	require.NoError(t, old.Sign(sk))
	_, err = system.ReplaceEvent(old)
	require.NoError(t, err)

	evt := nostr.Event{Kind: 3, CreatedAt: 2000, Content: "new"}
	require.NoError(t, evt.Sign(sk))
	_, err = main.ReplaceEvent(evt)
	require.NoError(t, err)

	deleted, err := system.ReplaceEvent(evt)
	require.NoError(t, err)
	require.Len(t, deleted, 1)
	require.Equal(t, old.ID, deleted[0].ID)

	count, err := system.CountEvents(filter)
	require.NoError(t, err)
	require.Equal(t, uint32(1), count)
	for found := range system.QueryEvents(filter, 1) {
		require.Equal(t, evt.ID, found.ID)
	}

	// replacing again on the same layer is a no-op
	deleted, err = system.ReplaceEvent(evt)
	require.NoError(t, err)
	require.Empty(t, deleted)

	// removing it from one layer keeps it on the other
	require.NoError(t, main.DeleteEvent(evt.ID))
	count, err = system.CountEvents(filter)
	require.NoError(t, err)
	require.Equal(t, uint32(1), count)
	count, err = main.CountEvents(filter)
	require.NoError(t, err)
	require.Equal(t, uint32(0), count)
}
