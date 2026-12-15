// Package frame encodes and decodes the ff09 packets Anker devices exchange:
// header, length, pattern, command, payload and XOR checksum, plus the TLV
// parameters inside a payload and reassembly of fragmented payloads.
//
// Ports SolixBLE/constructs.py (only what the A25X7 path uses).
package frame

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Channel is the dispatch channel of a packet, the last byte of its pattern.
type Channel byte

const (
	// ChannelNegotiation carries negotiation requests, replies and the grant.
	ChannelNegotiation Channel = 0x01
	// ChannelSession carries session commands, replies and pushes.
	ChannelSession Channel = 0x0F
	// ChannelApp carries app session pushes and relayed replies.
	ChannelApp Channel = 0x11
)

// Composer is the module that built a packet, the middle byte of its pattern.
type Composer byte

const (
	// ComposerReply marks a reply (requests carry it too).
	ComposerReply Composer = 0x00
	// ComposerSend marks a frame the device sends on its own.
	ComposerSend Composer = 0x01
)

// Negotiation message types on the negotiation channel, named after the app's.
const (
	Connect             uint16 = 0x001 // ConnectCmd, the opening request
	NegotiateCapability uint16 = 0x003 // capability bits, MTU and auth method
	SetCapability       uint16 = 0x005 // the method the client chose
	GetPublicKey        uint16 = 0x021 // the ECDH key exchange
	GetAesKey           uint16 = 0x022 // the clock
	BindUser            uint16 = 0x023 // the client's account and the device serial
	GetAuthentication   uint16 = 0x027 // registration of the client token
	GetDeviceInfo       uint16 = 0x029 // the device's serial and MAC
)

const (
	header     = 0xff09
	family     = 0x03
	overhead   = 10 // header 2 + length 2 + pattern 3 + command 2 + checksum 1
	minPacket  = overhead
	flagFrag   = 0x8000
	flagCrypt  = 0x4000
	maskMsg    = 0x07FF
	maskMsgRsp = 0x0FFF

	// ResponseBit is the bit of the 12-bit message type that marks a response.
	ResponseBit uint16 = 0x800
)

// Command is the 2-byte command field: fragmented (0x8000) and encrypted
// (0x4000) flags, two reserved bits, the response bit (0x0800) and an
// 11-bit message.
type Command uint16

// NewCommand returns an unfragmented command for a 12-bit message type
// (response bit included) with the given encrypted flag.
func NewCommand(msgtype uint16, encrypted bool) Command {
	c := Command(msgtype & maskMsgRsp)
	if encrypted {
		c |= flagCrypt
	}
	return c
}

// ParseCommand reads the older hex form of a command (e.g. "4200"), which
// keeps its flags as written.
func ParseCommand(s string) (Command, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 2 {
		return 0, fmt.Errorf("frame: command %q is not 2 hex bytes", s)
	}
	return Command(binary.BigEndian.Uint16(b)), nil
}

// Fragmented reports whether the payload is one fragment of several.
func (c Command) Fragmented() bool { return c&flagFrag != 0 }

// Encrypted reports whether the payload is encrypted.
func (c Command) Encrypted() bool { return c&flagCrypt != 0 }

// Response reports whether the response bit is set.
func (c Command) Response() bool { return uint16(c)&ResponseBit != 0 }

// Message is the 11-bit message without the response bit.
func (c Command) Message() uint16 { return uint16(c) & maskMsg }

// MsgType is the 12-bit message type, response bit included; replies and
// telemetry are matched on it.
func (c Command) MsgType() uint16 { return uint16(c) & maskMsgRsp }

func (c Command) String() string { return fmt.Sprintf("%04x", uint16(c)) }

// Packet is one ff09 frame.
type Packet struct {
	Composer Composer
	Channel  Channel
	Command  Command
	Payload  []byte // may be encrypted or a fragment
}

// Errors returned by Parse.
var (
	ErrShort    = errors.New("frame: packet too short")
	ErrHeader   = errors.New("frame: bad header")
	ErrFamily   = errors.New("frame: bad pattern family")
	ErrChecksum = errors.New("frame: bad checksum")
)

// Parse decodes a packet. Bytes after the declared length are ignored.
func Parse(b []byte) (Packet, error) {
	if len(b) < minPacket {
		return Packet{}, ErrShort
	}
	if binary.BigEndian.Uint16(b[0:2]) != header {
		return Packet{}, ErrHeader
	}
	length := int(binary.LittleEndian.Uint16(b[2:4]))
	if length < overhead || len(b) < length {
		return Packet{}, ErrShort
	}
	if b[4] != family {
		return Packet{}, ErrFamily
	}
	if checksum(b[:length-1]) != b[length-1] {
		return Packet{}, ErrChecksum
	}
	return Packet{
		Composer: Composer(b[5]),
		Channel:  Channel(b[6]),
		Command:  Command(binary.BigEndian.Uint16(b[7:9])),
		Payload:  append([]byte(nil), b[9:length-1]...),
	}, nil
}

// Marshal encodes the packet, computing its length and checksum.
func (p Packet) Marshal() []byte {
	length := overhead + len(p.Payload)
	b := make([]byte, 0, length)
	b = binary.BigEndian.AppendUint16(b, header)
	b = binary.LittleEndian.AppendUint16(b, uint16(length))
	b = append(b, family, byte(p.Composer), byte(p.Channel))
	b = binary.BigEndian.AppendUint16(b, uint16(p.Command))
	b = append(b, p.Payload...)
	return append(b, checksum(b))
}

func (p Packet) String() string {
	return fmt.Sprintf("ch=%02x comp=%02x cmd=%s payload=%x", byte(p.Channel), byte(p.Composer), p.Command, p.Payload)
}

func checksum(b []byte) byte {
	var x byte
	for _, v := range b {
		x ^= v
	}
	return x
}

type fragKey struct {
	channel Channel
	msgtype uint16
}

// Reassembler collects the fragments of payloads, keyed by channel and
// message type.
type Reassembler struct {
	buffers map[fragKey][][]byte
}

// Add stores one fragment and returns the whole payload once every fragment
// has arrived in order. A fragment out of order clears that payload's buffer.
func (r *Reassembler) Add(p Packet) ([]byte, bool) {
	if len(p.Payload) == 0 {
		return nil, false
	}
	if r.buffers == nil {
		r.buffers = map[fragKey][][]byte{}
	}
	index, total := int(p.Payload[0]>>4), int(p.Payload[0]&0x0F)
	key := fragKey{p.Channel, p.Command.MsgType()}
	frags := append(r.buffers[key], p.Payload[1:])
	r.buffers[key] = frags
	if index != len(frags) {
		delete(r.buffers, key)
		return nil, false
	}
	if total != len(frags) {
		return nil, false
	}
	var whole []byte
	for _, f := range frags {
		whole = append(whole, f...)
	}
	delete(r.buffers, key)
	return whole, true
}

// Reset drops every buffered fragment.
func (r *Reassembler) Reset() { r.buffers = nil }
