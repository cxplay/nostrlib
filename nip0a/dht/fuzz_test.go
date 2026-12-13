package dht

import "testing"

func FuzzParseMessage(f *testing.F) {
	seed, err := encodeBencode(map[string]any{
		"t": []byte("aa"),
		"y": []byte("q"),
		"q": []byte("ping"),
		"a": map[string]any{
			"id": make([]byte, idSize),
		},
	})
	if err == nil {
		f.Add(seed)
	}
	f.Add([]byte("d1:ad2:id20:aaaaaaaaaaaaaaaaaaaa1:q4:ping1:t2:aa1:y1:qe"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseMessage(data)
	})
}
