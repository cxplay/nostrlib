package dht

import (
	"fmt"
	"net"
)

type message struct {
	T        []byte
	Y        string
	Q        string
	A        map[string]any
	R        map[string]any
	E        []any
	ReadOnly bool
	IP       []byte
	Version  []byte
}

func parseMessage(b []byte) (*message, error) {
	v, err := decodeBencode(b)
	if err != nil {
		return nil, err
	}
	m := asMap(v)
	if m == nil {
		return nil, fmt.Errorf("dht: message is not a dictionary")
	}
	msg := &message{
		T:        asBytes(m["t"]),
		Y:        string(asBytes(m["y"])),
		Q:        string(asBytes(m["q"])),
		A:        asMap(m["a"]),
		R:        asMap(m["r"]),
		IP:       asBytes(m["ip"]),
		Version:  asBytes(m["v"]),
		ReadOnly: false,
	}
	if n, ok := asInt(m["ro"]); ok && n != 0 {
		msg.ReadOnly = true
	}
	if e, ok := m["e"].([]any); ok {
		msg.E = e
	}
	if len(msg.T) == 0 || msg.Y == "" {
		return nil, fmt.Errorf("dht: malformed message")
	}
	return msg, nil
}

// errorResponse builds a BEP5 error message.
func errorResponse(t []byte, code int64, description string) map[string]any {
	return map[string]any{
		"t": t,
		"y": []byte("e"),
		"e": []any{code, description},
	}
}

// withRequesterIP adds the BEP42 "ip" field, telling the requester which
// address its request came from so it can learn its public address.
func withRequesterIP(msg map[string]any, to *net.UDPAddr) map[string]any {
	if ip := compactAddr(to); ip != nil {
		msg["ip"] = ip
	}
	return msg
}
