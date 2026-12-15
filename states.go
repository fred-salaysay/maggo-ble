package maggoble

import "fmt"

// Ports PortStatus from SolixBLE/states.py.

// PortStatus is the status of a port, here a wireless pad.
type PortStatus int

const (
	PortUnknown      PortStatus = -1
	PortNotConnected PortStatus = 0 // nothing on the pad / off
	PortOutput       PortStatus = 1 // charging something
	PortInput        PortStatus = 2
)

// portStatusFrom maps a raw value, unknown values to PortUnknown.
func portStatusFrom(v int) PortStatus {
	switch s := PortStatus(v); s {
	case PortNotConnected, PortOutput, PortInput:
		return s
	default:
		return PortUnknown
	}
}

func (s PortStatus) String() string {
	switch s {
	case PortNotConnected:
		return "idle"
	case PortOutput:
		return "charging"
	case PortInput:
		return "input"
	case PortUnknown:
		return "unknown"
	default:
		return fmt.Sprintf("PortStatus(%d)", int(s))
	}
}
