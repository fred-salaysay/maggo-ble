// Package crypt wraps the Go standard library primitives the negotiation
// needs: AES-GCM, AES-CBC with PKCS7 padding and ECDH on P-256.
//
// Ports the crypto helpers of SolixBLE/utilities.py.
package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
)

// GCMSeal encrypts with AES-GCM and appends the 16-byte tag.
func GCMSeal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	aead, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// GCMOpen decrypts AES-GCM ciphertext whose last 16 bytes are the tag.
//
// Upstream decrypts anyway when the tag doesn't verify and logs it. This
// port returns the error instead, so a corrupted or forged frame is never
// treated as data.
func GCMOpen(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	aead, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("crypt: GCM tag check failed: %w", err)
	}
	return pt, nil
}

func newGCM(key, nonce []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, len(nonce))
}

// CBCEncrypt encrypts with AES-CBC after PKCS7 padding.
func CBCEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize {
		return nil, errors.New("crypt: CBC IV must be 16 bytes")
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

// CBCDecrypt decrypts AES-CBC and strips the PKCS7 padding.
func CBCDecrypt(key, iv, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize {
		return nil, errors.New("crypt: CBC IV must be 16 bytes")
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("crypt: CBC ciphertext is not whole blocks")
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("crypt: bad PKCS7 padding")
	}
	return out[:len(out)-pad], nil
}

// GenerateKey returns a fresh P-256 key for one negotiation.
func GenerateKey() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

// PrivateKeyFromBytes loads a fixed P-256 private scalar (used by tests).
func PrivateKeyFromBytes(b []byte) (*ecdh.PrivateKey, error) {
	return ecdh.P256().NewPrivateKey(b)
}

// PublicBytes returns the public point as raw X || Y (64 bytes): Anker
// devices exchange the uncompressed point without its 04 prefix.
func PublicBytes(k *ecdh.PrivateKey) []byte {
	return k.PublicKey().Bytes()[1:]
}

// SharedSecret derives the 32-byte ECDH secret from the device's raw X || Y
// point.
func SharedSecret(k *ecdh.PrivateKey, devicePoint []byte) ([]byte, error) {
	pub, err := ecdh.P256().NewPublicKey(append([]byte{0x04}, devicePoint...))
	if err != nil {
		return nil, fmt.Errorf("crypt: device public key: %w", err)
	}
	return k.ECDH(pub)
}
