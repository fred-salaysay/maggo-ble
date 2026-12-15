package protocol

import (
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"testing"

	"maggoble/internal/crypt"
	"maggoble/internal/frame"
)

// Values upstream's tests pin for Prime devices (tests/conftest.py fake_time).
const (
	primeTimestamp  = "ef79b569"
	primePrivateKey = "754744d72984c378bc4fa77d7fcdf6bbb6d9df119fa9be4948eb8a3b4cd6071f"
	primeClientID   = "79ebed35-dc9c-4904-b40c-72c4e863aa10"
	fallbackTZ      = "GMT0BST,M3.5.0/1,M10.5.0"
)

// primeExchange is upstream's NEGOTIATION_RESPONSES_PRIME (tests/const.py):
// each request the library must send, and what a real Prime 160W answered.
var primeExchange = []struct{ request, reply string }{
	{"ff09200003000140010a82d0ab535303e3aa9f0c2f9c868465bc8476f556fb7d",
		"ff091e000300014801ab273ed3e27270c3f4d676ac7d69a00572793732a6"},
	{"ff09270003000140030a82d0ab53538ab3de100ac9bb87a0b8e36c1dd8167a9c25a9839d9a14d5",
		"ff092b000300014803ab273ed0443800b35db54c6d4a6ec3d48171a04ea7ebce8bf749e5e48c5d991a5e67"},
	{"ff09200003000140290a82d0ab535303e3aa9f0c2f9c868465bc8476f556fb55",
		"ff0958000300014829ab273ed144326ada9fc66fa02508c5ddf549ade014d1eeb252fea1057c15b00985ab8a724fa3830e8e5b27acbaa1224fd2172c0439d27aaf9e62a66bda5c41c424f23c5c8d7df8d3b89422ddff2266"},
	{"ff092d0003000140050a82d0ab53538ab3de100ae04aca6791257881a90164eac7460450e0c82f2c03de4f9604",
		"ff091b000300014805abab709a595a803dd04246b78a927453cf65"},
	{"ff095c0003000140210ac6ea31e4300bb2877d6ddeb628b0d7be8d768333f00ceab5454d20fbd97e091457b1f3b6efb6511eb9e98ac2b2c46eee211ae359ad246e1ae9886b4a29e41eddd5a5064d8b9ffdbfb43eb6b8e307fcde9de7",
		"ff095d000300014821ab277fc01de436d341de628c79c1384d0aea25ce030622fa3ca0808ce5d1b7365ec1b1753a11ab78fba3ca07dda95cd57c93d1267b1222bef9908f7633a758ab924eba63ee01e715be5b9c3b082e6d81c2204241"},
	{"ff094000030001402257ec76586f3500c8f858e0ba047f237f4e2ed8c50d2f39ba3587e4010275bea22242936f08784271e19d67a6275ff6bb50577acec0a068",
		"ff091b000300014822f60b45600839b2c171b33dc5790ed64ae32d"},
	{"ff094600030001402757ec76586f3501e8cf6185d8c4035707377af9af3a2e40b02b86e7531974f1c22440de6e43705566b77cf940280d70e86b1fa915ab5a360040237091b9",
		"ff091b000300014827f60b45600839b2c171b33dc5790ed64ae328"},
}

type fakeLink struct {
	t      *testing.T
	sent   []string
	key    string
	token  string
	offset []byte
}

func (l *fakeLink) Write(b []byte) error { l.sent = append(l.sent, hex.EncodeToString(b)); return nil }
func (l *fakeLink) Timestamp() []byte    { return mustHex(primeTimestamp) }
func (l *fakeLink) TimezoneOffset() []byte {
	if l.offset != nil {
		return l.offset
	}
	return make([]byte, 4)
}
func (l *fakeLink) PosixTimezone() string { return fallbackTZ }
func (l *fakeLink) ClientID() string      { return primeClientID }
func (l *fakeLink) ClientToken() string {
	if l.token != "" {
		return l.token
	}
	return primeClientID
}
func (l *fakeLink) GenerateKey() (*ecdh.PrivateKey, error) {
	if l.key == "" {
		return crypt.GenerateKey()
	}
	return crypt.PrivateKeyFromBytes(mustHex(l.key))
}

func (l *fakeLink) pop(t *testing.T) string {
	t.Helper()
	if len(l.sent) == 0 {
		t.Fatal("nothing sent")
	}
	s := l.sent[0]
	l.sent = l.sent[1:]
	return s
}

func feed(t *testing.T, s *Session, reply string) {
	t.Helper()
	p, err := frame.Parse(mustHex(reply))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.OnReply(p, p.Payload); err != nil {
		t.Fatal(err)
	}
}

func TestPrimeNegotiationReplay(t *testing.T) {
	link := &fakeLink{t: t, key: primePrivateKey}
	s := NewSession(EncryptedOuter{}, link)
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	for i, step := range primeExchange {
		if got := link.pop(t); got != step.request {
			t.Fatalf("step %d request\n got %s\nwant %s", i, got, step.request)
		}
		if s.Authorized() {
			t.Fatalf("authorized before step %d", i)
		}
		feed(t, s, step.reply)
	}
	if len(link.sent) != 0 {
		t.Errorf("unexpected extra requests: %v", link.sent)
	}
	if !s.Authorized() {
		t.Fatal("not authorized after the recorded exchange")
	}
	a := s.Announcement
	if a.EncryptMethod == nil || *a.EncryptMethod&ecdhMethods == 0 || a.AuthMethod == nil || a.MTU == nil {
		t.Errorf("capability not recorded: %+v", a)
	}
	if len(a.Serial) == 0 || len(a.MAC) == 0 {
		t.Errorf("device info not recorded: %+v", a)
	}
	if a.RegistrationStatus == nil || *a.RegistrationStatus != 0 {
		t.Errorf("registration status = %v", a.RegistrationStatus)
	}
}

// Upstream test_encrypted_outer_seals_with_static_key.
func TestEncryptedOuterStaticKey(t *testing.T) {
	s := NewSession(EncryptedOuter{}, &fakeLink{})
	sealed, err := s.Encrypt(mustHex("00a10101"))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(sealed); got != "ab273ed3e27270c3f4d676ac7d69a00572793732" {
		t.Errorf("sealed = %s", got)
	}
}

func TestPlainOuterIsClearBeforeKeys(t *testing.T) {
	s := NewSession(PlainOuter{}, &fakeLink{})
	if s.Encrypts() {
		t.Error("plain outer encrypts before keys")
	}
	out, _ := s.Encrypt([]byte{1, 2, 3})
	if hex.EncodeToString(out) != "010203" {
		t.Errorf("plain outer changed payload: %x", out)
	}
}

// The plain outer inserts the client id as a2 (upstream NEGOTIATION_COMMAND_0
// has a timestamp 42ad8c69 and a different client id, so only the layout is
// checked here).
func TestPlainOuterSendsClientID(t *testing.T) {
	link := &fakeLink{}
	s := NewSession(PlainOuter{}, link)
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	p, err := frame.Parse(mustHex(link.pop(t)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Command != 0x0001 {
		t.Errorf("command = %s", p.Command)
	}
	ps := frame.ParseParams(p.Payload)
	a2, ok := ps.Get(0xa2)
	if !ok || string(a2.Data) != primeClientID || ps.List[0].Key != 0xa1 || ps.List[1].Key != 0xa2 {
		t.Errorf("params = %s", ps)
	}
}

func TestRegistrationNeedsButton(t *testing.T) {
	s := NewSession(EncryptedOuter{}, &fakeLink{})
	s.pathChosen = true
	// Upstream CONFIRM_30S: status 09, a1 = 30 seconds.
	if err := s.onStage(frame.GetAuthentication, 0x09, frame.ParseParams(mustHex("09a1021e00"))); err != nil {
		t.Fatal(err)
	}
	if !s.PairingRequired() || *s.Announcement.ConfirmationWindow != 30 {
		t.Fatalf("pairing not required: %+v", s.Announcement)
	}
	// The grant pushed after the press is the same message with status 00.
	if err := s.onStage(frame.GetAuthentication, 0x00, frame.ParseParams(mustHex("00"))); err != nil {
		t.Fatal(err)
	}
	if !s.Authorized() || s.PairingRequired() {
		t.Error("grant did not authorize")
	}
}

func TestSessionPushAuthorizes(t *testing.T) {
	s := NewSession(EncryptedOuter{}, &fakeLink{})
	s.Announcement.ConfirmationWindow = new(uint16)
	s.OnSessionPush()
	if !s.Authorized() || s.PairingRequired() {
		t.Error("session push did not authorize")
	}
}

func TestUnsupportedCapability(t *testing.T) {
	s := NewSession(EncryptedOuter{}, &fakeLink{})
	// Capability reply offering only legacy AES (a1=02, a3=00).
	err := s.OnPlaintext(frame.Packet{Channel: frame.ChannelNegotiation, Command: frame.NewCommand(0x803, true)}, mustHex("00a10102a202fd00a30100a50102"))
	var un *UnsupportedNegotiationError
	if !errors.As(err, &un) {
		t.Fatalf("err = %v", err)
	}
	if un.Error() == "" {
		t.Error("empty message")
	}
}

func TestSetCapabilityRejected(t *testing.T) {
	s := NewSession(EncryptedOuter{}, &fakeLink{})
	s.pathChosen = true
	var un *UnsupportedNegotiationError
	if err := s.onStage(frame.SetCapability, 0x01, frame.Params{}); !errors.As(err, &un) {
		t.Fatalf("err = %v", err)
	}
}
