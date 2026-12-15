package frame

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestParseCapabilityReply(t *testing.T) {
	// From upstream tests/test_constructs.py test_packet_fields.
	p, err := Parse(unhex(t, "ff091b00030001080300a10102a202fd00a30144a40101a50100fd"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Channel != ChannelNegotiation || p.Composer != ComposerReply {
		t.Errorf("channel/composer = %02x/%02x", p.Channel, p.Composer)
	}
	c := p.Command
	if !c.Response() || c.Encrypted() || c.Fragmented() || c.Message() != NegotiateCapability || c.MsgType() != 0x803 {
		t.Errorf("command fields wrong: %s", c)
	}
	if got := hex.EncodeToString(p.Payload); got != "00a10102a202fd00a30144a40101a50100" {
		t.Errorf("payload = %s", got)
	}
}

func TestPacketRoundTrip(t *testing.T) {
	for _, s := range []string{
		// Upstream NEGOTIATION_COMMAND_0 and the Prime capability request.
		"ff0936000300010001a10442ad8c69a22462326463306231372d623735642d346162662d626136652d656337633939376332336537b9",
		"ff09270003000140030a82d0ab53538ab3de100ac9bb87a0b8e36c1dd8167a9c25a9839d9a14d5",
		"ff094e00030111430044014f7041bf9427bc0ef8117b960f68fd68b88f9b9279303d80490ea7888a709b12adb02ee81b269cc267c5f1c11b499e9c170a1514a45ceafe1bbd3925d3a766ac4aa32d",
	} {
		raw := unhex(t, s)
		p, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if got := p.Marshal(); !bytes.Equal(got, raw) {
			t.Errorf("round trip\n got %x\nwant %x", got, raw)
		}
	}
}

func TestParseRejects(t *testing.T) {
	good := unhex(t, "ff090e00030001080100a1010152")
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), good...)
	bad[len(bad)-1] ^= 1
	if _, err := Parse(bad); err != ErrChecksum {
		t.Errorf("checksum: err = %v", err)
	}
	if _, err := Parse(good[:5]); err != ErrShort {
		t.Errorf("short: err = %v", err)
	}
	fam := append([]byte(nil), good...)
	fam[4] = 0x04
	if _, err := Parse(fam); err == nil {
		t.Error("family not checked")
	}
}

func TestCommands(t *testing.T) {
	c, err := ParseCommand("4200")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Encrypted() || c.MsgType() != 0x200 || c.Response() {
		t.Errorf("4200 = %+v", c)
	}
	if got := NewCommand(0x803, true); got != 0x4803 {
		t.Errorf("NewCommand = %s", got)
	}
	if c, _ := ParseCommand("c900"); !c.Fragmented() || !c.Encrypted() || c.MsgType() != 0x900 || c.Message() != 0x100 {
		t.Errorf("c900 = %+v", c)
	}
}

func TestReassembly(t *testing.T) {
	// Upstream SOLARBANK2_CLEAR_TELEMETRY: one clear 8405 in three fragments.
	frags := []string{
		"ff09fd0003010f840513a10131a2110041504347513830463038363030333530a302015ca4020102a503020000a6050301000524a705030000061fa8050300030208a9020100aa02011fab0503f8250000ac050308020000ad02015cae020100af020100b0050360670100b10503b86e0000b205036f830200b3050345670000b402010ab5020105b602010ab7050300000000b8020101b9020100ba050328000000bb020100bc050300000000bd050300000000be050300000000bf050300000000c0110000000000000000000000000000000000c1020100c203022003c4050308020000c5020100c6020101c703023200c8050300000000c9050315",
		"ff09fd0003010f84052300000000ca050300000000cb0503da0c0000cc0503a80c0000cd0503760c0000d2020100d3050308020000d4110000000000000000000000000000000000d503020000d6110000000000000000000000000000000000d703020000d8110000000000000000000000000000000000d903020000da110000000000000000000000000000000000db03020000dc110000000000000000000000000000000000dd03020000de110000000000000000000000000000000000df03020000e0020103e1020100e2020100e3020100e4020100e5020100e6020100e7020100e8020100e9020100ea020101fe0503c6423868fb05030099",
		"ff09260003010f840533000000fc160401010101000101010101000000000000000000000080",
	}
	var r Reassembler
	var whole []byte
	for i, s := range frags {
		p, err := Parse(unhex(t, s))
		if err != nil {
			t.Fatal(err)
		}
		if !p.Command.Fragmented() {
			t.Fatalf("fragment %d not flagged", i)
		}
		b, done := r.Add(p)
		if done != (i == len(frags)-1) {
			t.Fatalf("fragment %d: done = %v", i, done)
		}
		whole = b
	}
	ps := ParseParams(whole)
	a2, ok := ps.Get(0xa2)
	if !ok || string(a2.Data[1:]) != "APCGQ80F08600350" {
		t.Errorf("serial a2 = %q", a2.Data)
	}
	if _, ok := ps.Get(0xfc); !ok {
		t.Error("last fragment's fc missing")
	}
}

func TestReassemblyOutOfOrder(t *testing.T) {
	var r Reassembler
	p := Packet{Channel: ChannelSession, Command: 0x8405, Payload: []byte{0x23, 1, 2}}
	if _, done := r.Add(p); done {
		t.Fatal("out-of-order fragment completed")
	}
	p.Payload = []byte{0x12, 9}
	if _, done := r.Add(p); done {
		t.Fatal("first of two completed")
	}
	p.Payload = []byte{0x22, 8}
	b, done := r.Add(p)
	if !done || !bytes.Equal(b, []byte{9, 8}) {
		t.Errorf("got %x %v", b, done)
	}
}

func TestParams(t *testing.T) {
	ps := ParseParams(unhex(t, "00a10102a202fd00a30144a40101a50102"))
	if !ps.HasStatus || ps.Status != 0 || len(ps.List) != 5 {
		t.Fatalf("parsed %+v", ps)
	}
	if got := hex.EncodeToString(ps.Marshal()); got != "00a10102a202fd00a30144a40101a50102" {
		t.Errorf("round trip %s", got)
	}

	push := ParseParams(unhex(t, "a10131a20804013a0232001d01"))
	if push.HasStatus {
		t.Error("push has no status byte")
	}
	if got := push.String(); got != "{'a1': '31', 'a2': '04013a0232001d01'}" {
		t.Errorf("String = %s", got)
	}

	sub := Params{List: []Param{Raw(0xa1, []byte{0x21})}}
	if got := hex.EncodeToString(sub.Marshal()); got != "a10121" {
		t.Errorf("subscribe = %s", got)
	}
	typed := Params{List: []Param{Typed(0xfe, 3, unhex(t, "ef79b569"))}}
	if got := hex.EncodeToString(typed.Marshal()); got != "fe0503ef79b569" {
		t.Errorf("typed = %s", got)
	}
}

func TestParamSpec(t *testing.T) {
	for in, want := range map[string]string{"a1=21": "a10121", "a2:02=4742": "a203024742", "fe=": "fe00"} {
		p, err := ParseParamSpec(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := hex.EncodeToString(Params{List: []Param{p}}.Marshal()); got != want {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"a1", "zz=00", "a1=0", "a1:zz=00"} {
		if _, err := ParseParamSpec(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
