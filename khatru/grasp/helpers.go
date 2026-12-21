package grasp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip34"
	"github.com/go-git/go-git/v5/plumbing/format/pktline"
)

const zeroRef = "0000000000000000000000000000000000000000"

// getRepositoryAnnouncement returns the latest repository announcement by the
// repository owner (the URL npub).
func (gs *GraspServer) getRepositoryAnnouncement(
	ctx context.Context,
	owner nostr.PubKey,
	repoName string,
) (nip34.Repository, error) {
	var announcement nip34.Repository
	found := false
	for evt := range gs.Relay.QueryStored(ctx, nostr.Filter{
		Kinds:   []nostr.Kind{nostr.KindRepositoryAnnouncement},
		Authors: []nostr.PubKey{owner},
		Tags:    nostr.TagMap{"d": []string{repoName}},
	}) {
		if evt.PubKey != owner {
			continue
		}
		repo := nip34.ParseRepository(evt)
		if !found || repo.CreatedAt > announcement.CreatedAt ||
			(repo.CreatedAt == announcement.CreatedAt && bytes.Compare(repo.Event.ID[:], announcement.Event.ID[:]) < 0) {
			announcement = repo
			found = true
		}
	}
	if !found || announcement.Event.ID == nostr.ZeroID {
		return nip34.Repository{}, fmt.Errorf("no announcement found for repository '%s'", repoName)
	}
	return announcement, nil
}

// getRepositoryMaintainers returns the owner plus the maintainers listed in the
// repository announcement.
func getRepositoryMaintainers(owner nostr.PubKey, announcement nip34.Repository) []nostr.PubKey {
	maintainers := make([]nostr.PubKey, 0, 1+len(announcement.Maintainers))
	maintainers = append(maintainers, owner)
	for _, maintainer := range announcement.Maintainers {
		if !slices.Contains(maintainers, maintainer) {
			maintainers = append(maintainers, maintainer)
		}
	}
	return maintainers
}

// getLatestRepositoryState returns the newest repository state event authored
// by the owner or one of the repository maintainers.
func (gs *GraspServer) getLatestRepositoryState(
	ctx context.Context,
	repoName string,
	maintainers []nostr.PubKey,
) (nip34.RepositoryState, error) {
	var state nip34.RepositoryState
	found := false
	for evt := range gs.Relay.QueryStored(ctx, nostr.Filter{
		Kinds:   []nostr.Kind{nostr.KindRepositoryState},
		Authors: maintainers,
		Tags:    nostr.TagMap{"d": []string{repoName}},
	}) {
		if !slices.Contains(maintainers, evt.PubKey) {
			continue
		}
		candidate := nip34.ParseRepositoryState(evt)
		if !found || candidate.CreatedAt > state.CreatedAt ||
			(candidate.CreatedAt == state.CreatedAt && bytes.Compare(candidate.Event.ID[:], state.Event.ID[:]) < 0) {
			state = candidate
			found = true
		}
	}
	if !found || state.Event.ID == nostr.ZeroID {
		return nip34.RepositoryState{}, fmt.Errorf("no state found for repository '%s'", repoName)
	}
	return state, nil
}

// validatePush checks if a push is authorized via NIP-34 repository state events
func (gs *GraspServer) validatePush(
	ctx context.Context,
	pubkey nostr.PubKey,
	repoName string,
	bodyBytes []byte,
) error {
	// query for repository state events (kind 30618)
	if gs.Relay.QueryStored == nil {
		return errors.New("relay has no QueryStored function")
	}

	// the URL pubkey identifies the repository owner; the signed state event
	// may be authored by the owner or any maintainer listed in the announcement.
	announcement, err := gs.getRepositoryAnnouncement(ctx, pubkey, repoName)
	if err != nil {
		return err
	}
	maintainers := getRepositoryMaintainers(pubkey, announcement)

	var state nip34.RepositoryState
	state, err = gs.getLatestRepositoryState(ctx, repoName, maintainers)
	if err != nil {
		return err
	}

	// parse pktline to extract and validate all push refs
	pkt := pktline.NewScanner(bytes.NewReader(bodyBytes))
	for pkt.Scan() {
		if err := pkt.Err(); err != nil {
			return fmt.Errorf("invalid pkt: %v", err)
		}
		// strip the NUL-separated capability list that follows the first ref
		line, _, _ := bytes.Cut(pkt.Bytes(), []byte{0})
		spl := strings.SplitN(string(line), " ", 3)
		if len(spl) != 3 {
			// non-command pkt-lines (shallow/deepen/etc)
			continue
		}
		from, to, ref := spl[0], spl[1], spl[2]
		if ref == "" {
			return fmt.Errorf("push rejected: empty ref name")
		}

		switch {
		case strings.HasPrefix(ref, "refs/nostr/"):
			// handle refs/nostr/<event-id> pushes
			eventId := ref[11:]
			id, err := nostr.IDFromHex(eventId)
			if err != nil {
				return fmt.Errorf("push rejected: invalid event id %s", eventId)
			}
			var foundEvent bool
			for evt := range gs.Relay.QueryStored(ctx, nostr.Filter{
				IDs: []nostr.ID{id},
			}) {
				// check if event has a "c" tag matching the commit
				hasMatchingCommit := false
				for _, tag := range evt.Tags {
					if tag[0] == "c" && len(tag) > 1 && tag[1] == to {
						hasMatchingCommit = true
						break
					}
				}
				if !hasMatchingCommit {
					return fmt.Errorf("push rejected: event %s has different tip (expected %s)", eventId, to)
				}
				foundEvent = true
				break
			}
			if !foundEvent {
				return fmt.Errorf("push rejected: event %s not found", eventId)
			}

		case strings.HasPrefix(ref, "refs/heads/"):
			// validate branch pushes
			branchName := ref[11:]
			if branchName == "" {
				return fmt.Errorf("push rejected: invalid branch ref %s", ref)
			}
			// pushing a branch
			if commitId, exists := state.Branches[branchName]; exists && to == commitId {
				continue
			}
			// deleting a branch
			if _, exists := state.Branches[branchName]; !exists && to == zeroRef {
				continue
			}
			return fmt.Errorf("push unauthorized: ref %s %s->%s does not match state", ref, from, to)

		case strings.HasPrefix(ref, "refs/tags/"):
			// validate tag pushes
			tagName := ref[10:]
			if tagName == "" {
				return fmt.Errorf("push rejected: invalid tag ref %s", ref)
			}
			// pushing a tag
			if commitId, exists := state.Tags[tagName]; exists && to == commitId {
				continue
			}
			// deleting a tag
			if _, exists := state.Tags[tagName]; !exists && to == zeroRef {
				continue
			}
			return fmt.Errorf("push unauthorized: ref %s %s->%s does not match state", ref, from, to)

		default:
			return fmt.Errorf("push rejected: ref %s is not in an allowed namespace", ref)
		}
	}

	return nil
}

func (gs *GraspServer) getRepositoryPath(pubkey nostr.PubKey, repoName string) string {
	return filepath.Join(gs.RepositoryDir, pubkey.Hex(), repoName)
}

// repoExists checks if a repository has an announcement event (kind 30617)
func (gs *GraspServer) repoExists(ctx context.Context, pubkey nostr.PubKey, repoName string) bool {
	for range gs.Relay.QueryStored(ctx, nostr.Filter{
		Kinds:   []nostr.Kind{nostr.KindRepositoryAnnouncement},
		Authors: []nostr.PubKey{pubkey},
		Tags:    nostr.TagMap{"d": []string{repoName}},
	}) {
		return true
	}
	return false
}

// newWriteFlusher creates a write flusher for streaming responses
func (gs *GraspServer) newWriteFlusher(w http.ResponseWriter) io.Writer {
	return writeFlusher{w.(interface {
		io.Writer
		http.Flusher
	})}
}

type writeFlusher struct {
	wf interface {
		io.Writer
		http.Flusher
	}
}

func (w writeFlusher) Write(p []byte) (int, error) {
	defer w.wf.Flush()
	return w.wf.Write(p)
}
