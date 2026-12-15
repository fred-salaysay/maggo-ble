package maggoble

import "time"

// Ports the parts of SolixBLE/const.py and transport.py the A25X7 uses.

// GATT UUIDs of the ff09 negotiating transport.
const (
	// ServiceUUID is the advertised service of negotiating Anker devices.
	ServiceUUID = "0000ff09-0000-1000-8000-00805f9b34fb"
	// CommandUUID is the characteristic commands are written to.
	CommandUUID = "8c850002-0302-41c5-b46e-cf057c562025"
	// TelemetryUUID is the characteristic replies and telemetry arrive on.
	TelemetryUUID = "8c850003-0302-41c5-b46e-cf057c562025"
)

// PrimeClientID is the client id upstream's Prime devices send during
// negotiation, and their default client token.
const PrimeClientID = "79ebed35-dc9c-4904-b40c-72c4e863aa10"

// Timing, from upstream const.py.
const (
	ReconnectDelay             = 3 * time.Second
	NegotiationTimeout         = 90 * time.Second
	NegotiationResponseTimeout = 15 * time.Second
	PairingConfirmationGrace   = 5 * time.Second
	ClientDisconnectTimeout    = 5 * time.Second
)

// FallbackTZ is sent when the local POSIX time zone can't be read.
const FallbackTZ = "GMT0BST,M3.5.0/1,M10.5.0"

// DefaultRegion is sent when neither a region is set nor the locale has one.
const DefaultRegion = "GB"

// telemetryMsgType is handled as telemetry on every model (0300 / 4300).
const telemetryMsgType = 0x300
