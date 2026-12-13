package dht

import "fmt"

type message struct {
	T []byte
	Y string
	Q string
	A map[string]any
	R map[string]any
	E []any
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
		T: asBytes(m["t"]),
		Y: string(asBytes(m["y"])),
		Q: string(asBytes(m["q"])),
		A: asMap(m["a"]),
		R: asMap(m["r"]),
	}
	if e, ok := m["e"].([]any); ok {
		msg.E = e
	}
	if len(msg.T) == 0 || msg.Y == "" {
		return nil, fmt.Errorf("dht: malformed message")
	}
	return msg, nil
}
