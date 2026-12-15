package protocol

import (
	"encoding/binary"
	"encoding/hex"

	"maggoble/internal/crypt"
)

// Static key material of the encrypted outer before a path installs keys,
// published by upstream (const.py NEGOTIATION_*).
var (
	staticKeys = mustKeys("b8ff7422955d4eb6d554a2c470280559" + "6ba3e3f2f3a60f2971ce5d1fd821cfa3")
	staticAAD  = mustHex("3322110077665544bbaa9988ffeeddcc")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustKeys(s string) Keys {
	k, err := KeysFromBytes(mustHex(s))
	if err != nil {
		panic(err)
	}
	return k
}

// Outer is how the negotiation travels and which cipher the session uses.
// The device's advertisement says which one it accepts.
type Outer interface {
	Name() string
	// Encrypts reports whether every frame carries the encrypted flag
	// (the 0x40 of the opening 4001).
	Encrypts() bool
	// SendsClientID reports whether requests carry the client id as a2.
	SendsClientID() bool
	// AuthorizesAtKeyExchange reports whether the key exchange alone
	// authorizes the client.
	AuthorizesAtKeyExchange() bool
	// X005Tags returns SET_CAPABILITY's a4 and a6 (or nil) as the app sends them.
	X005Tags(a *Announcement) (a4, a6 []byte)
	// Encrypt seals a payload under the installed keys (nil before the key
	// exchange).
	Encrypt(payload []byte, keys *Keys) ([]byte, error)
	// Decrypt opens a payload under the installed keys (nil before the key
	// exchange).
	Decrypt(payload []byte, keys *Keys) ([]byte, error)
}

// PlainOuter negotiates in clear (0xxx) and uses AES-CBC once keys are
// installed.
type PlainOuter struct{}

func (PlainOuter) Name() string                  { return "plain" }
func (PlainOuter) Encrypts() bool                { return false }
func (PlainOuter) SendsClientID() bool           { return true }
func (PlainOuter) AuthorizesAtKeyExchange() bool { return true }

func (PlainOuter) X005Tags(*Announcement) ([]byte, []byte) {
	return binary.LittleEndian.AppendUint16(nil, clientMTU), nil
}

func (PlainOuter) Encrypt(payload []byte, keys *Keys) ([]byte, error) {
	if keys == nil {
		return payload, nil
	}
	return crypt.CBCEncrypt(keys.Key, keys.IV, payload)
}

func (PlainOuter) Decrypt(payload []byte, keys *Keys) ([]byte, error) {
	if keys == nil {
		return payload, nil
	}
	return crypt.CBCDecrypt(keys.Key, keys.IV, payload)
}

// EncryptedOuter negotiates (4xxx) under the static GCM key and uses AES-GCM
// under the path's keys once installed. Prime devices use this one.
type EncryptedOuter struct{}

func (EncryptedOuter) Name() string                  { return "encrypted" }
func (EncryptedOuter) Encrypts() bool                { return true }
func (EncryptedOuter) SendsClientID() bool           { return false }
func (EncryptedOuter) AuthorizesAtKeyExchange() bool { return false }

func (EncryptedOuter) X005Tags(a *Announcement) ([]byte, []byte) {
	mtu := uint16(clientMTU)
	if a.MTU != nil && *a.MTU != 0 {
		mtu = *a.MTU
	}
	var auth []byte
	if a.AuthMethod != nil {
		auth = []byte{*a.AuthMethod}
	}
	return binary.LittleEndian.AppendUint16(nil, mtu), auth
}

func (EncryptedOuter) Encrypt(payload []byte, keys *Keys) ([]byte, error) {
	k := staticKeys
	if keys != nil {
		k = *keys
	}
	return crypt.GCMSeal(k.Key, k.Nonce(), staticAAD, payload)
}

func (EncryptedOuter) Decrypt(payload []byte, keys *Keys) ([]byte, error) {
	k := staticKeys
	if keys != nil {
		k = *keys
	}
	return crypt.GCMOpen(k.Key, k.Nonce(), staticAAD, payload)
}
