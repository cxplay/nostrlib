package dht

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

// This is a deliberately small bencode codec. The DHT only needs the subset of
// bencode used by KRPC messages and BEP44 values, and keeping it here avoids
// pulling a large BitTorrent library into nostrlib.

const maxBencodeDepth = 32

var errBencode = errors.New("invalid bencode")

type bencodeDecoder struct {
	data  []byte
	pos   int
	depth int
}

func decodeBencode(data []byte) (any, error) {
	d := &bencodeDecoder{data: data}
	v, err := d.value()
	if err != nil {
		return nil, err
	}
	if d.pos != len(data) {
		return nil, fmt.Errorf("%w: trailing bytes", errBencode)
	}
	return v, nil
}

func (d *bencodeDecoder) value() (any, error) {
	if d.depth >= maxBencodeDepth {
		return nil, fmt.Errorf("%w: too deeply nested", errBencode)
	}
	if d.pos >= len(d.data) {
		return nil, fmt.Errorf("%w: unexpected end", errBencode)
	}

	switch c := d.data[d.pos]; {
	case c == 'i':
		return d.integer()
	case c == 'l':
		return d.list()
	case c == 'd':
		return d.dict()
	case c >= '0' && c <= '9':
		return d.string()
	default:
		return nil, fmt.Errorf("%w: unexpected byte %q", errBencode, c)
	}
}

func (d *bencodeDecoder) integer() (int64, error) {
	d.pos++ // i
	start := d.pos
	for d.pos < len(d.data) && d.data[d.pos] != 'e' {
		d.pos++
	}
	if d.pos >= len(d.data) {
		return 0, fmt.Errorf("%w: unterminated integer", errBencode)
	}
	body := d.data[start:d.pos]
	d.pos++ // e
	if len(body) == 0 {
		return 0, fmt.Errorf("%w: empty integer", errBencode)
	}
	n, err := strconv.ParseInt(string(body), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errBencode, err)
	}
	return n, nil
}

func (d *bencodeDecoder) string() ([]byte, error) {
	start := d.pos
	for d.pos < len(d.data) && d.data[d.pos] != ':' {
		if d.data[d.pos] < '0' || d.data[d.pos] > '9' {
			return nil, fmt.Errorf("%w: invalid string length", errBencode)
		}
		d.pos++
	}
	if d.pos >= len(d.data) {
		return nil, fmt.Errorf("%w: unterminated string length", errBencode)
	}
	n, err := strconv.Atoi(string(d.data[start:d.pos]))
	if err != nil || n < 0 {
		return nil, fmt.Errorf("%w: invalid string length", errBencode)
	}
	d.pos++ // :
	if n > len(d.data)-d.pos {
		return nil, fmt.Errorf("%w: string too long", errBencode)
	}
	out := d.data[d.pos : d.pos+n]
	d.pos += n
	return out, nil
}

func (d *bencodeDecoder) list() ([]any, error) {
	d.pos++ // l
	d.depth++
	defer func() { d.depth-- }()

	var out []any
	for {
		if d.pos >= len(d.data) {
			return nil, fmt.Errorf("%w: unterminated list", errBencode)
		}
		if d.data[d.pos] == 'e' {
			d.pos++
			return out, nil
		}
		v, err := d.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

func (d *bencodeDecoder) dict() (map[string]any, error) {
	d.pos++ // d
	d.depth++
	defer func() { d.depth-- }()

	out := map[string]any{}
	for {
		if d.pos >= len(d.data) {
			return nil, fmt.Errorf("%w: unterminated dictionary", errBencode)
		}
		if d.data[d.pos] == 'e' {
			d.pos++
			return out, nil
		}
		key, err := d.string()
		if err != nil {
			return nil, err
		}
		if d.pos >= len(d.data) || d.data[d.pos] == 'e' {
			return nil, fmt.Errorf("%w: dictionary key without value", errBencode)
		}
		val, err := d.value()
		if err != nil {
			return nil, err
		}
		out[string(key)] = val
	}
}

func encodeBencode(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := appendBencode(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func appendBencode(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		return fmt.Errorf("%w: nil is not encodable", errBencode)
	case []byte:
		buf.WriteString(strconv.Itoa(len(x)))
		buf.WriteByte(':')
		buf.Write(x)
	case string:
		buf.WriteString(strconv.Itoa(len(x)))
		buf.WriteByte(':')
		buf.WriteString(x)
	case int:
		buf.WriteByte('i')
		buf.WriteString(strconv.Itoa(x))
		buf.WriteByte('e')
	case int64:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatInt(x, 10))
		buf.WriteByte('e')
	case uint64:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatUint(x, 10))
		buf.WriteByte('e')
	case []any:
		buf.WriteByte('l')
		for _, elem := range x {
			if err := appendBencode(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('d')
		for _, k := range keys {
			buf.WriteString(strconv.Itoa(len(k)))
			buf.WriteByte(':')
			buf.WriteString(k)
			if err := appendBencode(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	default:
		return fmt.Errorf("%w: unsupported type %T", errBencode, v)
	}
	return nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asBytes(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		return []byte(x)
	default:
		return nil
	}
}

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case uint64:
		if x <= uint64(^uint64(0)>>1) {
			return int64(x), true
		}
	}
	return 0, false
}
