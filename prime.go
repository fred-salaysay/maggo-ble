package maggoble

import (
	"maggoble/internal/frame"
	"maggoble/internal/protocol"
)

// Ports SolixBLE/prime_device.py.

// primeHooks are what every Anker Prime device shares: the encrypted outer
// unless the advertisement says otherwise, the Prime client id, and the
// post-authorize requests the app sends.
func primeHooks() hooks {
	return hooks{
		defaultOuter:  protocol.EncryptedOuter{},
		clientID:      PrimeClientID,
		postAuthorize: primePostAuthorize,
	}
}

// primePostAuthorize starts the session the way the app does once the client
// is authorized: 4200 asks for all device information; 420a sets the region
// and the owner, which the device stores. The device treats a different
// owner as a new one, so the owner sent is this client's token.
func primePostAuthorize(d *Device) error {
	cmd4200, _ := frame.ParseCommand("4200")
	if err := d.SendCommand(cmd4200, frame.Raw(0xa1, []byte{0x21})); err != nil {
		return err
	}
	cmd420a, _ := frame.ParseCommand("420a")
	return d.SendCommand(cmd420a,
		frame.Raw(0xa1, []byte{0x21}),
		frame.Typed(0xa2, 2, []byte(d.region)),
		frame.Typed(0xa3, 4, []byte(d.token)),
	)
}
