package maggoble

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"maggoble/internal/crypt"
	"maggoble/internal/frame"
	"maggoble/internal/protocol"
)

// Ports SolixBLE/device.py: connection lifecycle, negotiation, notification
// routing, commands and reconnection. Upstream's asyncio tasks become one
// goroutine per connection that handles notifications in order.

// Conn is one open BLE connection to a device.
type Conn interface {
	// Write sends one packet to the command characteristic.
	Write(packet []byte) error
	// Done is closed when the link drops or Close is called.
	Done() <-chan struct{}
	// Close disconnects.
	Close() error
}

// Connector opens BLE connections. NewBlueZConnector returns the real one.
type Connector interface {
	// Connect connects to address and calls onNotify with every
	// notification from the telemetry characteristic. onNotify must not block.
	Connect(ctx context.Context, address string, onNotify func([]byte)) (Conn, error)
}

// ErrNotConnected is returned when sending before a session is negotiated.
var ErrNotConnected = errors.New("maggoble: not connected to device")

// Message is a decrypted session or app frame from the device.
type Message struct {
	Channel frame.Channel
	Command frame.Command
	Params  frame.Params
}

// Options configure a Device.
type Options struct {
	// Name is the advertised name, used in logs.
	Name string
	// Record is the device's advertisement record, if seen. Its capability
	// byte says which negotiation the device accepts.
	Record *Record
	// ClientToken is registered with the device. Firmware that pairs clients
	// remembers it, so keep it stable to avoid repeat button presses.
	// Defaults to PrimeClientID.
	ClientToken string
	// Region is the two-letter country code sent after authorization.
	// Defaults to LocaleRegion().
	Region string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// hooks are the model-specific steps (upstream's overridable methods).
type hooks struct {
	defaultOuter  protocol.Outer
	clientID      string
	postAuthorize func(*Device) error
	postConnect   func(*Device) error
	telemetry     map[uint16]bool
}

// Device is a connection to one Anker device on the ff09 transport.
type Device struct {
	address   string
	name      string
	connector Connector
	hooks     hooks
	token     string
	region    string
	log       *slog.Logger

	// Replaceable for tests.
	now         func() time.Time
	generateKey func() (*ecdh.PrivateKey, error)
	tzOffset    func() []byte
	posixTZ     func() string

	mu         sync.Mutex
	outer      protocol.Outer
	conn       Conn
	session    *protocol.Session
	reasm      frame.Reassembler
	data       *frame.Params
	lastData   time.Time
	lastPacket time.Time
	negErr     error

	cbMu      sync.Mutex
	onUpdate  []func()
	onPairing []func()
	onMessage []func(Message)
}

func newDevice(address string, c Connector, o Options, h hooks) *Device {
	d := &Device{
		address:     address,
		name:        o.Name,
		connector:   c,
		hooks:       h,
		token:       o.ClientToken,
		region:      o.Region,
		log:         o.Logger,
		now:         time.Now,
		generateKey: crypt.GenerateKey,
		tzOffset:    func() []byte { return offsetSecondsWest(time.Now()) },
		posixTZ:     PosixTZ,
	}
	if d.token == "" {
		d.token = h.clientID
	}
	if d.region == "" {
		d.region = LocaleRegion()
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.name == "" {
		d.name = address
	}
	d.log = d.log.With("device", d.name)
	d.outer = h.defaultOuter
	if r := o.Record; r != nil && r.HasCapability {
		if r.Capability&CapabilityEncryptedECDH != 0 {
			d.outer = protocol.EncryptedOuter{}
		} else {
			d.outer = protocol.PlainOuter{}
		}
	}
	return d
}

// Address is the device's Bluetooth address.
func (d *Device) Address() string { return d.address }

// Name is the device's advertised name, or its address.
func (d *Device) Name() string { return d.name }

// OnUpdate registers a callback run when telemetry changes or the connection
// state changes. Callbacks run on the device's goroutine; keep them short.
func (d *Device) OnUpdate(f func()) {
	d.cbMu.Lock()
	d.onUpdate = append(d.onUpdate, f)
	d.cbMu.Unlock()
}

// OnPairing registers a callback run when the device asks for its button to
// be pressed to confirm this client.
func (d *Device) OnPairing(f func()) {
	d.cbMu.Lock()
	d.onPairing = append(d.onPairing, f)
	d.cbMu.Unlock()
}

// OnMessage registers a callback that sees every decrypted session or app
// frame, telemetry included. Useful for exploring commands.
func (d *Device) OnMessage(f func(Message)) {
	d.cbMu.Lock()
	d.onMessage = append(d.onMessage, f)
	d.cbMu.Unlock()
}

// Connected reports whether the BLE link is up.
func (d *Device) Connected() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connectedLocked()
}

func (d *Device) connectedLocked() bool {
	if d.conn == nil {
		return false
	}
	select {
	case <-d.conn.Done():
		return false
	default:
		return true
	}
}

// Negotiated reports whether the link is up and the session authorized.
func (d *Device) Negotiated() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.negotiatedLocked()
}

func (d *Device) negotiatedLocked() bool {
	return d.connectedLocked() && d.session != nil && d.session.Authorized()
}

// Available reports whether the device is negotiated and has sent telemetry.
func (d *Device) Available() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.negotiatedLocked() && d.data != nil
}

// Announcement is what the device declared in its latest negotiation.
func (d *Device) Announcement() (protocol.Announcement, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.session == nil {
		return protocol.Announcement{}, false
	}
	return d.session.Announcement, true
}

// LastUpdate is when telemetry last arrived.
func (d *Device) LastUpdate() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastData
}

// Telemetry returns the latest telemetry parameters.
func (d *Device) Telemetry() (frame.Params, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.data == nil {
		return frame.Params{}, false
	}
	return *d.data, true
}

// Connect connects, negotiates a session and runs the model's setup. It
// returns once the device accepts commands, or with an error. The
// connection then stays up until the link drops or Close is called; use Run
// to reconnect automatically.
func (d *Device) Connect(ctx context.Context) error {
	return d.connect(ctx, true)
}

func (d *Device) connect(ctx context.Context, mayReopen bool) error {
	d.Close()

	notes := make(chan []byte, 256)
	onNotify := func(b []byte) {
		select {
		case notes <- append([]byte(nil), b...):
		default:
			d.log.Warn("notification queue full, dropping packet")
		}
	}
	conn, err := d.connector.Connect(ctx, d.address, onNotify)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", d.name, err)
	}
	d.mu.Lock()
	d.conn = conn
	d.session = nil
	d.negErr = nil
	d.lastPacket = time.Time{}
	d.reasm.Reset()
	d.mu.Unlock()
	go d.serve(conn, notes)

	d.log.Debug("connected, negotiating", "outer", d.outer.Name())
	if err := d.negotiate(ctx); err != nil {
		replied := false
		d.mu.Lock()
		if d.session != nil {
			replied = d.session.Replied()
		}
		_, plain := d.outer.(protocol.PlainOuter)
		up := d.connectedLocked()
		d.mu.Unlock()
		// Hardened firmware refuses the plain opening by dropping the link
		// before replying; reopen once with the encrypted outer.
		if mayReopen && plain && !up && !replied && ctx.Err() == nil {
			d.log.Info("device refused the plain negotiation, reopening with the encrypted one")
			d.mu.Lock()
			d.outer = protocol.EncryptedOuter{}
			d.mu.Unlock()
			return d.connect(ctx, false)
		}
		d.Close()
		return err
	}
	d.log.Info("session negotiated")

	if d.hooks.postAuthorize != nil {
		if err := d.hooks.postAuthorize(d); err != nil {
			d.log.Error("post-authorize requests failed", "err", err)
		}
	}
	if d.hooks.postConnect != nil {
		if err := d.hooks.postConnect(d); err != nil {
			d.log.Error("post-connect setup failed", "err", err)
		}
	}
	d.runUpdate()
	return nil
}

// negotiate runs the negotiation until it succeeds, fails or the link drops.
// If the device asks for its button, a second phase waits for the press.
func (d *Device) negotiate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, NegotiationTimeout)
	defer cancel()

	for {
		d.mu.Lock()
		negotiated, up, pairing := d.negotiatedLocked(), d.connectedLocked(), d.pairingLocked()
		restart := !pairing && (d.lastPacket.IsZero() || d.now().Sub(d.lastPacket) > NegotiationResponseTimeout)
		var err error
		if !negotiated && up && !pairing && restart {
			d.log.Debug("sending negotiation opening")
			d.session = protocol.NewSession(d.outer, deviceLink{d})
			d.negErr = nil
			err = d.session.Open()
		}
		d.mu.Unlock()
		switch {
		case negotiated:
			return nil
		case !up:
			return errors.New("connection lost while negotiating")
		case pairing:
			return d.waitForPairing(ctx)
		case err != nil:
			return fmt.Errorf("send negotiation opening: %w", err)
		}

		// Wait for progress, up to the response timeout.
		deadline := time.After(NegotiationResponseTimeout)
	wait:
		for {
			select {
			case <-ctx.Done():
				return fmt.Errorf("negotiation timed out: %w", ctx.Err())
			case <-deadline:
				break wait
			case <-time.After(100 * time.Millisecond):
			}
			d.mu.Lock()
			done := d.negotiatedLocked() || !d.connectedLocked() || d.negErr != nil || d.pairingLocked()
			negErr := d.negErr
			d.mu.Unlock()
			if negErr != nil {
				return negErr
			}
			if done {
				break wait
			}
		}
	}
}

func (d *Device) pairingLocked() bool {
	return !d.negotiatedLocked() && d.session != nil && d.session.PairingRequired()
}

// waitForPairing runs the pairing callbacks, then waits for the grant for the
// window the device announced plus the grace the firmware allows.
func (d *Device) waitForPairing(ctx context.Context) error {
	d.cbMu.Lock()
	cbs := append([]func(){}, d.onPairing...)
	d.cbMu.Unlock()
	for _, f := range cbs {
		f()
	}
	window := PairingConfirmationGrace
	d.mu.Lock()
	if w := d.session.Announcement.ConfirmationWindow; w != nil {
		window += time.Duration(*w) * time.Second
	}
	d.mu.Unlock()
	d.log.Info("waiting for the device's button to be pressed", "window", window)

	timeout := time.After(window)
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("pairing: %w", ctx.Err())
		case <-timeout:
			return errors.New("device was not confirmed within the pairing window")
		case <-time.After(100 * time.Millisecond):
		}
		d.mu.Lock()
		negotiated, up := d.negotiatedLocked(), d.connectedLocked()
		d.mu.Unlock()
		if negotiated {
			return nil
		}
		if !up {
			return errors.New("connection lost awaiting pairing confirmation")
		}
	}
}

// Run keeps the device connected until ctx is cancelled, reconnecting after
// drops. It returns early only if the device announces a negotiation this
// port doesn't support.
func (d *Device) Run(ctx context.Context) error {
	defer d.Close()
	for {
		err := d.Connect(ctx)
		var un *protocol.UnsupportedNegotiationError
		if errors.As(err, &un) {
			return err
		}
		if err == nil {
			d.mu.Lock()
			conn := d.conn
			d.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-conn.Done():
				d.log.Warn("connection lost, reconnecting")
				d.runUpdate()
			}
		} else if ctx.Err() == nil {
			d.log.Error("connection attempt failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(ReconnectDelay):
		}
	}
}

// Close disconnects. Telemetry already received is kept.
func (d *Device) Close() {
	d.mu.Lock()
	conn := d.conn
	d.conn = nil
	d.mu.Unlock()
	if conn != nil {
		if err := conn.Close(); err != nil {
			d.log.Debug("disconnect", "err", err)
		}
	}
}

// serve handles one connection's notifications in order until it drops.
func (d *Device) serve(conn Conn, notes <-chan []byte) {
	for {
		select {
		case <-conn.Done():
			return
		case b := <-notes:
			d.process(conn, b)
		}
	}
}

// process handles one notification (upstream _process_notification).
func (d *Device) process(conn Conn, raw []byte) {
	d.mu.Lock()
	if d.conn != conn {
		d.mu.Unlock()
		return // from an old connection
	}
	d.lastPacket = d.now()
	pkt, err := frame.Parse(raw)
	if err != nil {
		d.mu.Unlock()
		d.log.Warn("bad packet", "err", err, "raw", fmt.Sprintf("%x", raw))
		return
	}
	d.log.Debug("received", "packet", pkt.String())

	payload := pkt.Payload
	if pkt.Command.Fragmented() {
		whole, ok := d.reasm.Add(pkt)
		if !ok {
			d.mu.Unlock()
			return
		}
		payload = whole
	}

	ch, msg := pkt.Channel, pkt.Command.Message()
	sessionCh := ch == frame.ChannelSession || ch == frame.ChannelApp
	// Some models answer the clock and the registration on the session or
	// app channel until the client is authorized (upstream #36).
	negotiationOnSession := sessionCh && pkt.Command.Response() &&
		(msg == frame.GetAesKey || msg == frame.GetAuthentication) &&
		d.session != nil && !d.session.Authorized()

	if ch == frame.ChannelNegotiation || negotiationOnSession {
		if d.session == nil {
			d.mu.Unlock()
			d.log.Warn("negotiation message before negotiating", "msgtype", fmt.Sprintf("%03x", pkt.Command.MsgType()))
			return
		}
		if err := d.session.OnReply(pkt, payload); err != nil {
			var un *protocol.UnsupportedNegotiationError
			if errors.As(err, &un) {
				d.negErr = err
			} else {
				d.log.Warn("negotiation reply", "err", err)
			}
		}
		d.mu.Unlock()
		return
	}
	if !sessionCh {
		d.mu.Unlock()
		d.log.Debug("unhandled channel", "channel", fmt.Sprintf("%02x", byte(ch)))
		return
	}

	if pkt.Command.Encrypted() {
		if d.session == nil {
			d.mu.Unlock()
			d.log.Warn("encrypted frame before negotiating")
			return
		}
		pt, err := d.session.Decrypt(payload)
		if err != nil {
			d.mu.Unlock()
			d.log.Warn("cannot decrypt session frame", "err", err)
			return
		}
		payload = pt
	}
	params := frame.ParseParams(payload)
	msgtype := pkt.Command.MsgType()
	isTelemetry := msgtype == telemetryMsgType || d.hooks.telemetry[msgtype]
	changed := false
	if isTelemetry {
		// A session push the client could decrypt proves it is authorized.
		if pkt.Command.Encrypted() && d.session != nil {
			d.session.OnSessionPush()
		}
		changed = d.data == nil || !d.data.Equal(params)
		d.data = &params
		d.lastData = d.now()
	}
	d.mu.Unlock()

	d.log.Debug("session message", "msgtype", fmt.Sprintf("%03x", msgtype), "params", params.String())
	d.cbMu.Lock()
	cbs := append([]func(Message){}, d.onMessage...)
	d.cbMu.Unlock()
	for _, f := range cbs {
		f(Message{Channel: ch, Command: pkt.Command, Params: params})
	}
	if changed {
		d.runUpdate()
	}
}

func (d *Device) runUpdate() {
	d.cbMu.Lock()
	cbs := append([]func(){}, d.onUpdate...)
	d.cbMu.Unlock()
	for _, f := range cbs {
		f()
	}
}

// SendCommand sends a session command, its flags as given (e.g. a command
// parsed from "4200"). A typed timestamp is added as fe, as the app does.
func (d *Device) SendCommand(cmd frame.Command, params ...frame.Param) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.negotiatedLocked() {
		return ErrNotConnected
	}
	ps := frame.Params{List: append([]frame.Param(nil), params...)}
	ps.Set(frame.Typed(0xfe, 3, timestamp(d.now())))
	payload := ps.Marshal()
	enc, err := d.session.Encrypt(payload)
	if err != nil {
		return err
	}
	pkt := frame.Packet{Composer: frame.ComposerReply, Channel: frame.ChannelSession, Command: cmd, Payload: enc}
	d.log.Debug("sending command", "cmd", cmd.String(), "params", ps.String())
	return d.conn.Write(pkt.Marshal())
}

// Send sends a session command by message type, with the encrypted flag the
// session sets on its own frames.
func (d *Device) Send(msgtype uint16, params ...frame.Param) error {
	d.mu.Lock()
	encrypted := d.session != nil && d.session.Encrypts()
	d.mu.Unlock()
	return d.SendCommand(frame.NewCommand(msgtype, encrypted), params...)
}

// deviceLink gives the negotiation what it needs from the device. Its
// methods run with d.mu held.
type deviceLink struct{ d *Device }

func (l deviceLink) Write(b []byte) error {
	if l.d.conn == nil {
		return ErrNotConnected
	}
	return l.d.conn.Write(b)
}
func (l deviceLink) Timestamp() []byte                      { return timestamp(l.d.now()) }
func (l deviceLink) TimezoneOffset() []byte                 { return l.d.tzOffset() }
func (l deviceLink) PosixTimezone() string                  { return l.d.posixTZ() }
func (l deviceLink) GenerateKey() (*ecdh.PrivateKey, error) { return l.d.generateKey() }
func (l deviceLink) ClientID() string                       { return l.d.hooks.clientID }
func (l deviceLink) ClientToken() string                    { return l.d.token }
