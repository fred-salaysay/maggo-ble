package maggoble

import (
	"encoding/binary"
	"fmt"
	"math"

	"maggoble/internal/frame"
)

// Ports SolixBLE/devices/maggo_3in1.py (MagGo3in1 by radzio).
//
// Reverse-engineered upstream from BLE captures. The charger uses the same
// encryption and telemetry framing as the other Prime devices, but streams
// nothing until it receives a subscribe command (4200 a1=21); telemetry then
// arrives on command 4300.
//
// The three wireless pads live in TLV parameters a2/a3/a4, each eight bytes
// shaped 04 <status> <2b> <2b> <power LE>. Per-pad power was confirmed on
// hardware; the two middle fields are present but their scaling wasn't
// confirmed, so only status and power are exposed. The report has no total
// (a5 is a constant 04ffff, a6 and fe are zeros), so PowerOut sums the pads.

// MagGo3in1 is the Anker Prime Wireless Charging Station (3-in-1, MagGo,
// AirCool, Dock Stand), model A25X7.
type MagGo3in1 struct {
	*Device
}

// NewMagGo3in1 returns a charger at a Bluetooth address. It doesn't connect.
func NewMagGo3in1(address string, c Connector, o Options) *MagGo3in1 {
	h := primeHooks()
	h.postConnect = maggoSubscribe
	h.telemetry = map[uint16]bool{0x300: true}
	return &MagGo3in1{Device: newDevice(address, c, o, h)}
}

// maggoSubscribe starts the telemetry stream. The charger streams nothing
// until it gets this, so it is sent after every (re)connection.
func maggoSubscribe(d *Device) error {
	cmd, _ := frame.ParseCommand("4200")
	return d.SendCommand(cmd, frame.Raw(0xa1, []byte{0x21}))
}

// Pad is one wireless pad.
type Pad struct {
	Status PortStatus
	Power  float64 // watts
}

// padKeys are the telemetry parameters of pad 1, 2 and 3.
var padKeys = [3]byte{0xa2, 0xa3, 0xa4}

// Pads returns the three pads (phone, watch and earbuds pad, in the
// charger's order) from the latest telemetry.
func (m *MagGo3in1) Pads() ([3]Pad, bool) {
	ps, ok := m.Telemetry()
	if !ok {
		return [3]Pad{}, false
	}
	return padsFrom(ps), true
}

func padsFrom(ps frame.Params) [3]Pad {
	var pads [3]Pad
	for i, k := range padKeys {
		pads[i] = Pad{Status: PortUnknown, Power: -1}
		p, ok := ps.Get(k)
		if !ok {
			continue
		}
		if len(p.Data) >= 2 {
			pads[i].Status = portStatusFrom(int(p.Data[1]))
		}
		if len(p.Data) >= 8 {
			pads[i].Power = float64(binary.LittleEndian.Uint16(p.Data[6:8])) / 100
		}
	}
	return pads
}

// PowerOut is the total power out in watts, the sum of the three pads.
func (m *MagGo3in1) PowerOut() (float64, bool) {
	pads, ok := m.Pads()
	if !ok {
		return 0, false
	}
	return powerOut(pads), true
}

func powerOut(pads [3]Pad) float64 {
	var sum float64
	for _, p := range pads {
		if p.Power > 0 {
			sum += p.Power
		}
	}
	return math.Round(sum*100) / 100
}

func (p Pad) String() string {
	if p.Power < 0 {
		return p.Status.String()
	}
	return fmt.Sprintf("%s %.2f W", p.Status, p.Power)
}
