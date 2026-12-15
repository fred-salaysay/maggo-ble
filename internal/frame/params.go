package frame

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

// statusLimit is the first TLV tag; a lower first payload byte is a reply's
// status.
const statusLimit = 0xA1

// Param is one TLV parameter: a one-byte key (a1, a2, ...) and its data.
//
// Data is everything after the length byte. When it is longer than one byte
// upstream calls its first byte the type, but every field offset upstream
// uses (value_legacy) counts from the start of Data, so the type is kept
// inside it.
type Param struct {
	Key  byte
	Data []byte
}

// Raw returns a parameter with no type byte.
func Raw(key byte, value []byte) Param { return Param{Key: key, Data: value} }

// Typed returns a parameter whose data starts with a type byte.
func Typed(key, typ byte, value []byte) Param {
	return Param{Key: key, Data: append([]byte{typ}, value...)}
}

// Params is a decoded payload: an optional status byte (replies only) and the
// parameters in order.
type Params struct {
	HasStatus bool
	Status    byte
	List      []Param
}

// ParseParams decodes a payload. Like upstream it stops quietly at the first
// parameter that doesn't fit.
func ParseParams(b []byte) Params {
	var ps Params
	if len(b) > 0 && b[0] < statusLimit {
		ps.HasStatus, ps.Status = true, b[0]
		b = b[1:]
	}
	for len(b) >= 2 {
		n := int(b[1])
		if len(b) < 2+n {
			break
		}
		ps.List = append(ps.List, Param{Key: b[0], Data: append([]byte(nil), b[2:2+n]...)})
		b = b[2+n:]
	}
	return ps
}

// Marshal encodes the payload.
func (ps Params) Marshal() []byte {
	var b []byte
	if ps.HasStatus {
		b = append(b, ps.Status)
	}
	for _, p := range ps.List {
		b = append(b, p.Key, byte(len(p.Data)))
		b = append(b, p.Data...)
	}
	return b
}

// Get returns the parameter with a key.
func (ps Params) Get(key byte) (Param, bool) {
	for _, p := range ps.List {
		if p.Key == key {
			return p, true
		}
	}
	return Param{}, false
}

// Set replaces the parameter with the same key in place, or appends it.
func (ps *Params) Set(p Param) {
	for i := range ps.List {
		if ps.List[i].Key == p.Key {
			ps.List[i] = p
			return
		}
	}
	ps.List = append(ps.List, p)
}

// Equal reports whether two payloads carry the same status and parameters.
func (ps Params) Equal(o Params) bool {
	if ps.HasStatus != o.HasStatus || ps.Status != o.Status || len(ps.List) != len(o.List) {
		return false
	}
	for i := range ps.List {
		if ps.List[i].Key != o.List[i].Key || !bytes.Equal(ps.List[i].Data, o.List[i].Data) {
			return false
		}
	}
	return true
}

// String renders the parameters like upstream's to_str: {'a1': '31', ...}.
func (ps Params) String() string {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, p := range ps.List {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "'%02x': '%s'", p.Key, hex.EncodeToString(p.Data))
	}
	sb.WriteByte('}')
	return sb.String()
}

// ParseParamSpec reads a parameter written as key=hex or key:type=hex, for
// example "a1=21" or "a2:02=4742".
func ParseParamSpec(s string) (Param, error) {
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return Param{}, fmt.Errorf("frame: parameter %q is not key=hex", s)
	}
	key, typ, typed := strings.Cut(k, ":")
	kb, err := hex.DecodeString(key)
	if err != nil || len(kb) != 1 {
		return Param{}, fmt.Errorf("frame: parameter key %q is not one hex byte", key)
	}
	vb, err := hex.DecodeString(v)
	if err != nil {
		return Param{}, fmt.Errorf("frame: parameter value %q is not hex", v)
	}
	if !typed {
		return Raw(kb[0], vb), nil
	}
	tb, err := hex.DecodeString(typ)
	if err != nil || len(tb) != 1 {
		return Param{}, fmt.Errorf("frame: parameter type %q is not one hex byte", typ)
	}
	return Typed(kb[0], tb[0], vb), nil
}
