package maggoble

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"maggoble/internal/crypt"
	"maggoble/internal/frame"
	"maggoble/internal/protocol"
)

// Upstream NEGOTIATION_RESPONSES_PRIME (tests/const.py), recorded from a
// Prime 160W, plus the 4200 / 420a post-authorize commands upstream derived
// from that session.
var primeScript = []struct{ request, reply string }{
	{"ff09200003000140010a82d0ab535303e3aa9f0c2f9c868465bc8476f556fb7d", "ff091e000300014801ab273ed3e27270c3f4d676ac7d69a00572793732a6"},
	{"ff09270003000140030a82d0ab53538ab3de100ac9bb87a0b8e36c1dd8167a9c25a9839d9a14d5", "ff092b000300014803ab273ed0443800b35db54c6d4a6ec3d48171a04ea7ebce8bf749e5e48c5d991a5e67"},
	{"ff09200003000140290a82d0ab535303e3aa9f0c2f9c868465bc8476f556fb55", "ff0958000300014829ab273ed144326ada9fc66fa02508c5ddf549ade014d1eeb252fea1057c15b00985ab8a724fa3830e8e5b27acbaa1224fd2172c0439d27aaf9e62a66bda5c41c424f23c5c8d7df8d3b89422ddff2266"},
	{"ff092d0003000140050a82d0ab53538ab3de100ae04aca6791257881a90164eac7460450e0c82f2c03de4f9604", "ff091b000300014805abab709a595a803dd04246b78a927453cf65"},
	{"ff095c0003000140210ac6ea31e4300bb2877d6ddeb628b0d7be8d768333f00ceab5454d20fbd97e091457b1f3b6efb6511eb9e98ac2b2c46eee211ae359ad246e1ae9886b4a29e41eddd5a5064d8b9ffdbfb43eb6b8e307fcde9de7", "ff095d000300014821ab277fc01de436d341de628c79c1384d0aea25ce030622fa3ca0808ce5d1b7365ec1b1753a11ab78fba3ca07dda95cd57c93d1267b1222bef9908f7633a758ab924eba63ee01e715be5b9c3b082e6d81c2204241"},
	{"ff094000030001402257ec76586f3500c8f858e0ba047f237f4e2ed8c50d2f39ba3587e4010275bea22242936f08784271e19d67a6275ff6bb50577acec0a068", "ff091b000300014822f60b45600839b2c171b33dc5790ed64ae32d"},
	{"ff094600030001402757ec76586f3501e8cf6185d8c4035707377af9af3a2e40b02b86e7531974f1c22440de6e43705566b77cf940280d70e86b1fa915ab5a360040237091b9", "ff091b000300014827f60b45600839b2c171b33dc5790ed64ae328"},
	{"ff09240003000f420057e9b8dfdf5f4cb54d31ac87bed31d41ecb37d5d18230d9b61c029", ""},
	{"ff09500003000f420a57e9b883d95ee48e5b7de48d980206577e2dafbb3d604dea3686f3011969f0db2311906d142b5730ee2bfb11e3fbbe2f82a82600c80c7e7ffe9781ec3fecc686c7b90a05edf0a9", ""},
}

const primeTestKey = "754744d72984c378bc4fa77d7fcdf6bbb6d9df119fa9be4948eb8a3b4cd6071f"

// fakeConnector plays a device: every write must match a scripted request
// (any order), and the scripted reply is notified back.
type fakeConnector struct {
	t       *testing.T
	replies map[string]string
	conn    *fakeConn
}

type fakeConn struct {
	mu       sync.Mutex
	replies  map[string]string
	sent     []string
	unknown  []string
	notify   func([]byte)
	done     chan struct{}
	closeOne sync.Once
}

func (c *fakeConnector) Connect(_ context.Context, _ string, onNotify func([]byte)) (Conn, error) {
	c.conn = &fakeConn{replies: c.replies, notify: onNotify, done: make(chan struct{})}
	return c.conn, nil
}

func (c *fakeConn) Write(b []byte) error {
	h := hex.EncodeToString(b)
	c.mu.Lock()
	c.sent = append(c.sent, h)
	reply, ok := c.replies[h]
	if !ok {
		c.unknown = append(c.unknown, h)
	}
	c.mu.Unlock()
	if reply != "" {
		c.notify(mustHex(reply))
	}
	return nil
}

func (c *fakeConn) Done() <-chan struct{} { return c.done }
func (c *fakeConn) Close() error          { c.closeOne.Do(func() { close(c.done) }); return nil }

func (c *fakeConn) snapshot() (sent, unknown []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.sent...), append([]string(nil), c.unknown...)
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// pinTestValues gives the device upstream's fake_time values.
func pinTestValues(d *Device) {
	d.now = func() time.Time { return time.Unix(0x69b579ef, 0) } // ef79b569 LE
	d.generateKey = func() (*ecdh.PrivateKey, error) { return crypt.PrivateKeyFromBytes(mustHex(primeTestKey)) }
	d.tzOffset = func() []byte { return make([]byte, 4) }
	d.posixTZ = func() string { return FallbackTZ }
}

func TestMagGoConnectReplay(t *testing.T) {
	replies := map[string]string{}
	for _, s := range primeScript {
		replies[s.request] = s.reply
	}
	fc := &fakeConnector{t: t, replies: replies}
	m := NewMagGo3in1("AA:BB:CC:DD:EE:FF", fc, Options{Region: "GB", Logger: quietLogger()})
	pinTestValues(m.Device)

	updates := make(chan struct{}, 8)
	m.OnUpdate(func() { updates <- struct{}{} })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if !m.Negotiated() {
		t.Fatal("not negotiated")
	}

	sent, unknown := fc.conn.snapshot()
	if len(unknown) != 0 {
		t.Fatalf("unscripted writes: %v", unknown)
	}
	// Seven negotiation requests, 4200 + 420a (Prime post-authorize), then
	// the MagGo subscribe, which is the same 4200 again.
	want := []string{}
	for _, s := range primeScript {
		want = append(want, s.request)
	}
	want = append(want, primeScript[7].request)
	if len(sent) != len(want) {
		t.Fatalf("sent %d packets, want %d", len(sent), len(want))
	}
	for i := range want {
		if sent[i] != want[i] {
			t.Errorf("packet %d\n got %s\nwant %s", i, sent[i], want[i])
		}
	}

	// Upstream's MagGo telemetry vector is sealed under its own test secret.
	keys, err := protocol.KeysFromBytes(mustHex("5609bc39f79166da75139feb7c335fb7524b3bf0d730db96bf6ebf450d3e165b"))
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.session.InstallKeys(keys)
	m.mu.Unlock()

	<-updates // the connect update
	fc.conn.notify(mustHex("ff094e00030111430044014f7041bf9427bc0ef8117b960f68fd68b88f9b9279303d80490ea7888a709b12adb02ee81b269cc267c5f1c11b499e9c170a1514a45ceafe1bbd3925d3a766ac4aa32d"))
	select {
	case <-updates:
	case <-time.After(2 * time.Second):
		t.Fatal("no telemetry update")
	}
	ps, _ := m.Telemetry()
	if got := ps.String(); got != "{'a1': '31', 'a2': '04013a0232001d01', 'a3': '0401c60214008e00', 'a4': '0400f40100000000', 'a5': '04ffff', 'a6': '0400000000', 'fe': '0300000000'}" {
		t.Errorf("telemetry = %s", got)
	}
	pads, ok := m.Pads()
	if !ok {
		t.Fatal("no pads")
	}
	if pads[0] != (Pad{PortOutput, 2.85}) || pads[1] != (Pad{PortOutput, 1.42}) || pads[2] != (Pad{PortNotConnected, 0}) {
		t.Errorf("pads = %v", pads)
	}
	if p, _ := m.PowerOut(); p != 4.27 {
		t.Errorf("power out = %v", p)
	}
}

// Upstream test_devices.py MagGo cases.
func TestMagGoPads(t *testing.T) {
	for _, tc := range []struct {
		payload string
		pads    [3]Pad
		total   float64
	}{
		{"a10131a20804013a0232001d01a3080401c60214008e00a4080400f40100000000a50304ffffa6050400000000fe050300000000",
			[3]Pad{{PortOutput, 2.85}, {PortOutput, 1.42}, {PortNotConnected, 0}}, 4.27},
		{"a10131a20804013a0232001d01a3080401d0021e00d800a4080400f40100000000a50304ffffa6050400000000fe050300000000",
			[3]Pad{{PortOutput, 2.85}, {PortOutput, 2.16}, {PortNotConnected, 0}}, 5.01},
	} {
		pads := padsFrom(frame.ParseParams(mustHex(tc.payload)))
		if pads != tc.pads {
			t.Errorf("pads = %v, want %v", pads, tc.pads)
		}
		if got := powerOut(pads); got != tc.total {
			t.Errorf("total = %v, want %v", got, tc.total)
		}
	}
}

func TestSendBeforeConnect(t *testing.T) {
	m := NewMagGo3in1("AA:BB:CC:DD:EE:FF", &fakeConnector{}, Options{Logger: quietLogger()})
	if err := m.Send(0x200); err != ErrNotConnected {
		t.Errorf("err = %v", err)
	}
}

func TestOuterFromAdvertisement(t *testing.T) {
	plain := NewMagGo3in1("x", nil, Options{Record: &Record{HasCapability: true, Capability: 0}, Logger: quietLogger()})
	if plain.outer.Name() != "plain" {
		t.Errorf("outer = %s", plain.outer.Name())
	}
	enc := NewMagGo3in1("x", nil, Options{Record: &Record{HasCapability: true, Capability: CapabilityEncryptedECDH}, Logger: quietLogger()})
	if enc.outer.Name() != "encrypted" {
		t.Errorf("outer = %s", enc.outer.Name())
	}
	def := NewMagGo3in1("x", nil, Options{Logger: quietLogger()})
	if def.outer.Name() != "encrypted" {
		t.Errorf("default outer = %s", def.outer.Name())
	}
}
