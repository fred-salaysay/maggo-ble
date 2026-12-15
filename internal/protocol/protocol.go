// Package protocol runs the session negotiation: the outer layer (AES-GCM
// under a static key, or clear), the ECDH key-establishment path and the
// negotiated session that encrypts commands afterwards.
//
// Ports SolixBLE/protocols/base.py, outer.py, ecdh.py and session.py. The
// legacy AES path (legacy.py) is left out: Prime devices announce ECDH.
package protocol

import (
	"crypto/ecdh"
	"encoding/binary"
	"fmt"

	"maggoble/internal/frame"
)

// Link is what the negotiation needs from the device that owns it.
type Link interface {
	// Write sends one encoded packet to the device.
	Write(packet []byte) error
	// Timestamp is the current Unix time as 4 bytes little-endian.
	Timestamp() []byte
	// TimezoneOffset is the local UTC offset as int32 LE seconds west.
	TimezoneOffset() []byte
	// PosixTimezone is the local POSIX time zone string.
	PosixTimezone() string
	// GenerateKey returns a fresh P-256 key for one negotiation.
	GenerateKey() (*ecdh.PrivateKey, error)
	// ClientID is the client identifier the plain outer sends as a2.
	ClientID() string
	// ClientToken is registered in GET_AUTHENTICATION a2. Firmware that pairs
	// clients remembers it, so it should stay stable across runs.
	ClientToken() string
}

const (
	// clientEncrypt is the client's a3 in NEGOTIATE_CAPABILITY and
	// SET_CAPABILITY; the device logs it and ignores it.
	clientEncrypt = 0x20
	// clientMTU is the client's MTU ceiling (61440 = no limit).
	clientMTU = 0xF000

	statusOK      = 0x00
	statusConfirm = 0x09 // the device waits for its button
	statusEmpty   = 0xFF // a reply without a status byte
)

// Keys is session key material: a 16-byte key, then the IV. GCM uses the
// first 12 IV bytes as its nonce, CBC the whole IV.
type Keys struct {
	Key []byte
	IV  []byte
}

// KeysFromBytes splits key material: the first 16 bytes are the key, the
// rest the IV.
func KeysFromBytes(b []byte) (Keys, error) {
	if len(b) < 16+12 {
		return Keys{}, fmt.Errorf("protocol: key material is %d bytes", len(b))
	}
	return Keys{Key: append([]byte(nil), b[:16]...), IV: append([]byte(nil), b[16:]...)}, nil
}

// Nonce is the GCM nonce.
func (k Keys) Nonce() []byte { return k.IV[:12] }

// Announcement is what a device declares during negotiation. Every field is
// nil until the device sends it.
type Announcement struct {
	MTU                *uint16
	BaseMethod         *uint8 // base capability bits
	EncryptMethod      *uint8 // advanced capability bits
	AuthMethod         *uint8
	Serial             []byte
	MAC                []byte
	RegistrationStatus *uint8 // the GET_AUTHENTICATION reply's status
	ConfirmationWindow *uint16
}

func u8(ps frame.Params, key byte) *uint8 {
	if p, ok := ps.Get(key); ok && len(p.Data) >= 1 {
		v := p.Data[0]
		return &v
	}
	return nil
}

func u16(ps frame.Params, key byte) *uint16 {
	if p, ok := ps.Get(key); ok && len(p.Data) >= 2 {
		v := binary.LittleEndian.Uint16(p.Data)
		return &v
	}
	return nil
}

func keep[T any](old, v *T) *T {
	if v != nil {
		return v
	}
	return old
}

func (a *Announcement) recordCapability(ps frame.Params) {
	a.BaseMethod = keep(a.BaseMethod, u8(ps, 0xa1))
	a.MTU = keep(a.MTU, u16(ps, 0xa2))
	a.EncryptMethod = keep(a.EncryptMethod, u8(ps, 0xa3))
	a.AuthMethod = keep(a.AuthMethod, u8(ps, 0xa5))
}

func (a *Announcement) recordDeviceInfo(ps frame.Params) {
	if p, ok := ps.Get(0xa4); ok {
		a.Serial = p.Data
	}
	if p, ok := ps.Get(0xa5); ok {
		a.MAC = p.Data
	}
}

func (a *Announcement) recordConfirmation(ps frame.Params) {
	a.ConfirmationWindow = keep(a.ConfirmationWindow, u16(ps, 0xa1))
}

func fmtU8(v *uint8) string {
	if v == nil {
		return "None"
	}
	return fmt.Sprintf("%#02x", *v)
}

// UnsupportedNegotiationError means the device announced, or rejected,
// something this port doesn't handle.
type UnsupportedNegotiationError struct {
	Announcement Announcement
	Detail       string
}

func (e *UnsupportedNegotiationError) Error() string {
	a := e.Announcement
	auth, mtu := "None", "None"
	if a.AuthMethod != nil {
		auth = fmt.Sprint(*a.AuthMethod)
	}
	if a.MTU != nil {
		mtu = fmt.Sprint(*a.MTU)
	}
	s := fmt.Sprintf("unsupported negotiation: base_method=%s, encrypt_method=%s, auth_method=%s, mtu=%s",
		fmtU8(a.BaseMethod), fmtU8(a.EncryptMethod), auth, mtu)
	if e.Detail != "" {
		s += " (" + e.Detail + ")"
	}
	return s
}
