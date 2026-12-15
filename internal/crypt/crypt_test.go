package crypt

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Recorded frame on the static negotiation key (upstream test_util_gcm_known_frame).
func TestGCMKnownFrame(t *testing.T) {
	key := unhex(t, "b8ff7422955d4eb6d554a2c470280559")
	nonce := unhex(t, "6ba3e3f2f3a60f2971ce5d1fd821cfa3")[:12]
	aad := unhex(t, "3322110077665544bbaa9988ffeeddcc")
	plain := unhex(t, "00a10101")
	sealed := unhex(t, "ab273ed3e27270c3f4d676ac7d69a00572793732")

	got, err := GCMSeal(key, nonce, aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sealed) {
		t.Errorf("seal = %x", got)
	}
	opened, err := GCMOpen(key, nonce, aad, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plain) {
		t.Errorf("open = %x", opened)
	}
	sealed[0] ^= 1
	if _, err := GCMOpen(key, nonce, aad, sealed); err == nil {
		t.Error("tampered frame opened")
	}
}

func TestCBCRoundTrip(t *testing.T) {
	key, iv := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	for _, n := range []int{0, 5, 16, 33} {
		plain := bytes.Repeat([]byte{0xab}, n)
		ct, err := CBCEncrypt(key, iv, plain)
		if err != nil {
			t.Fatal(err)
		}
		if len(ct)%16 != 0 || len(ct) <= n {
			t.Errorf("len %d -> %d", n, len(ct))
		}
		pt, err := CBCDecrypt(key, iv, ct)
		if err != nil || !bytes.Equal(pt, plain) {
			t.Errorf("round trip %d: %x %v", n, pt, err)
		}
	}
}

func TestECDHAgreement(t *testing.T) {
	a, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(PublicBytes(a)) != 64 {
		t.Fatalf("public point is %d bytes", len(PublicBytes(a)))
	}
	s1, err := SharedSecret(a, PublicBytes(b))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := SharedSecret(b, PublicBytes(a))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1, s2) || len(s1) != 32 {
		t.Errorf("secrets differ: %x %x", s1, s2)
	}
	if _, err := SharedSecret(a, make([]byte, 64)); err == nil {
		t.Error("invalid point accepted")
	}
}
