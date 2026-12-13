package main

import (
	"log"
	"net"
	"net/http"
	"os"

	"fiatjaf.com/nostr/khatru"
	pakrr "fiatjaf.com/nostr/khatru/pakrr"
	"fiatjaf.com/nostr/nip0a/dht"
)

func main() {
	relay := khatru.NewRelay()
	relay.Info.Name = "pakrr gateway"
	relay.Info.Description = "pakrr HTTP gateway and DHT node"

	gw, err := pakrr.New(relay, pakrr.Config{
		DHT: dht.Config{
			Port:     6881,
			PublicIP: net.ParseIP(os.Getenv("PAKRR_PUBLIC_IP")),
		},
		RateLimit: &pakrr.RateLimitConfig{},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer gw.Close()

	log.Println("running pakrr gateway on :8080")
	log.Fatal(http.ListenAndServe(":8080", relay))
}
