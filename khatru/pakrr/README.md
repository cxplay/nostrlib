# khatru/pakrr

A [pakrr](https://github.com/fiatjaf/pakrr) HTTP gateway plus DHT node that can
be mounted on a [khatru](https://pkg.go.dev/fiatjaf.com/nostr/khatru) relay.

It serves the gateway API (`GET /<npub>`, `PUT /<npub>`, `OPTIONS /<npub>`) and,
by default, runs a full DHT node that answers `ping`, `find_node`, `get`, and
`put` for the pakrr mutable-item subset.

```go
relay := khatru.NewRelay()
relay.Info.Name = "pakrr gateway"

gw, err := pakrr.New(relay, pakrr.Config{
    DHT: dht.Config{
        Port:     6881,
        PublicIP: net.ParseIP("203.0.113.10"),
    },
    RateLimit: &pakrr.RateLimitConfig{},
})
if err != nil {
    log.Fatal(err)
}
defer gw.Close()

http.ListenAndServe(":8080", relay)
```

## DHT node

`New` creates a node with `Serve: true`. For a publicly reachable node:

- set `DHT.Port` (usually `6881`),
- set `DHT.BindIP` if needed,
- set `DHT.PublicIP` so the node gets a BEP42-secure ID,
- forward the UDP port.

The default binds an ephemeral UDP port. That still works as a gateway client,
but other nodes cannot query it.

Set `DisableDHT: true` for a cache-only gateway. PUT requests then return `503`.

## Cache and policies

GET supports the pakrr gateway policies:

- `?policy=CacheFirst` (default)
- `?policy=CacheOnly`
- `?policy=NetworkOnly`

The default cache is an in-memory LRU. Supply `Config.Cache` to plug in a
persistent implementation of `PacketCache`. `NewFileCache` provides a simple
one-file-per-key persistent cache:

```go
cache, err := pakrr.NewFileCache("/var/lib/pakrr-cache")
if err != nil {
    log.Fatal(err)
}
gw, err := pakrr.New(relay, pakrr.Config{
    Cache: cache,
    DHT:   dht.Config{Port: 6881, PublicIP: net.ParseIP("203.0.113.10")},
})
```

## Rate limits

`Config.RateLimit` enables per-IP token buckets for:

- HTTP requests,
- user-initiated DHT operations (PUT, GET cache misses, `NetworkOnly`),
- inbound DHT queries.

Leave it nil to disable built-in limiting and use `Config.AllowRequest` or the
relay's own policies instead.

## HTTP details

- `Pakrr-Dht-Stored-Nodes` on PUT.
- `Pakrr-Invalid-Signed-Packet-Seq` on 404 when a newer DHT item is not a valid
  pakrr packet.
- `Last-Modified`, `Memento-Datetime`, `Cache-Control`, and
  `If-Modified-Since` → `304`.
- CORS headers expose both Pakrr headers.
- PUT bodies are capped at the pakrr relay payload size.
