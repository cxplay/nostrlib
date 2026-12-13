package pakrr

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	nipakrr "fiatjaf.com/nostr/nip0a/pakrr"
)

// FileCache is a simple persistent PacketCache that stores one file per
// public key. Writes are atomic. It is intended for small and medium gateways;
// for very large caches use an embedded key-value store instead.
type FileCache struct {
	dir string
}

// NewFileCache opens or creates a file cache directory.
func NewFileCache(dir string) (*FileCache, error) {
	if dir == "" {
		return nil, errors.New("pakrr: empty cache directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FileCache{dir: dir}, nil
}

func (c *FileCache) path(pubkey nostr.PubKey) string {
	return filepath.Join(c.dir, hex.EncodeToString(pubkey[:])+".pakrr")
}

func (c *FileCache) Get(ctx context.Context, pubkey nostr.PubKey) (*nipakrr.CachedPacket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := c.path(pubkey)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(data) < 8+104 {
		_ = os.Remove(path)
		return nil, nil
	}

	lastSeen := int64(binary.BigEndian.Uint64(data[:8]))
	packet, err := nipakrr.FromBytes(data[8:])
	if err != nil || packet.PublicKey != pubkey {
		_ = os.Remove(path)
		return nil, nil
	}
	return &nipakrr.CachedPacket{
		Packet:   packet,
		LastSeen: time.UnixMicro(lastSeen),
	}, nil
}

func (c *FileCache) Put(ctx context.Context, packet *nipakrr.CachedPacket) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if packet == nil || packet.Packet == nil {
		return nil
	}
	lastSeen := packet.LastSeen
	if lastSeen.IsZero() {
		lastSeen = time.Now()
	}

	encoded := packet.Packet.Bytes()
	data := make([]byte, 8+len(encoded))
	binary.BigEndian.PutUint64(data[:8], uint64(lastSeen.UnixMicro()))
	copy(data[8:], encoded)

	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, c.path(packet.Packet.PublicKey))
}

func (c *FileCache) Delete(ctx context.Context, pubkey nostr.PubKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := os.Remove(c.path(pubkey))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Len returns the number of cached packets.
func (c *FileCache) Len() int {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".pakrr") {
			n++
		}
	}
	return n
}

// Close implements io.Closer. FileCache has no open handles.
func (c *FileCache) Close() error { return nil }
