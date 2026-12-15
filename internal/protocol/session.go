package protocol

import (
	"crypto/ecdh"
	"fmt"
	"log/slog"

	"maggoble/internal/crypt"
	"maggoble/internal/frame"
)

const (
	// ecdhMethods are the advanced capability bits that mean ECDH (either
	// bit suffices).
	ecdhMethods = 0x44
)

// ecdhMethod is the SET_CAPABILITY a5 the app sends per outer. The firmware
// tests a5 & 0x44, so both select ECDH.
var ecdhMethod = map[string]byte{"plain": 0x40, "encrypted": 0x44}

// Session is one negotiation on one connection: an outer and the ECDH path
// that follows the shared opening. It is not safe for concurrent use; the
// device serialises calls.
type Session struct {
	outer        Outer
	link         Link
	Announcement Announcement

	pathChosen bool
	keys       *Keys
	pathAuth   bool
	key        *ecdh.PrivateKey

	replied bool
	pushed  bool
}

// NewSession starts a negotiation on an outer for the device behind link.
func NewSession(outer Outer, link Link) *Session {
	return &Session{outer: outer, link: link}
}

// Outer is the outer protocol this session runs on.
func (s *Session) Outer() Outer { return s.outer }

// Authorized reports whether the device accepts session commands: the path
// authorized, or the device pushed session data this client could decrypt.
func (s *Session) Authorized() bool { return s.pushed || s.pathAuth }

// Replied reports whether the device answered any negotiation request.
func (s *Session) Replied() bool { return s.replied }

// Encrypts reports whether frames sent now carry the encrypted flag: always
// on the encrypted outer, on the plain outer once keys are installed.
func (s *Session) Encrypts() bool { return s.outer.Encrypts() || s.keys != nil }

// PairingRequired reports whether the device asked for its button to be
// pressed and hasn't authorized this client yet.
func (s *Session) PairingRequired() bool {
	return !s.Authorized() && s.Announcement.ConfirmationWindow != nil
}

// InstallKeys sets session keys directly, as if the key exchange had run.
// It is meant for tests and for decoding captured traffic.
func (s *Session) InstallKeys(k Keys) { s.pathChosen, s.keys = true, &k }

// OnSessionPush records a session push, which proves authorization.
func (s *Session) OnSessionPush() { s.pushed = true }

// Encrypt seals a payload for the current negotiation state.
func (s *Session) Encrypt(payload []byte) ([]byte, error) {
	return s.outer.Encrypt(payload, s.keys)
}

// Decrypt opens a payload for the current negotiation state.
func (s *Session) Decrypt(payload []byte) ([]byte, error) {
	return s.outer.Decrypt(payload, s.keys)
}

// Open sends the opening CONNECT.
func (s *Session) Open() error {
	return s.send(frame.Connect, []frame.Param{frame.Raw(0xa1, s.link.Timestamp())}, true)
}

// OnReply handles one negotiation frame, decrypting it if flagged. It returns
// an *UnsupportedNegotiationError if the device declares something no path
// handles.
func (s *Session) OnReply(p frame.Packet, payload []byte) error {
	if p.Command.Encrypted() {
		pt, err := s.Decrypt(payload)
		if err != nil {
			return fmt.Errorf("negotiation reply %03x: %w", p.Command.MsgType(), err)
		}
		payload = pt
	}
	return s.OnPlaintext(p, payload)
}

// OnPlaintext handles one decrypted negotiation reply. A device-initiated
// frame, such as the grant after a button press, arrives the same way.
func (s *Session) OnPlaintext(p frame.Packet, plaintext []byte) error {
	s.replied = true
	if !p.Command.Response() {
		slog.Debug("ignoring negotiation request", "msgtype", fmt.Sprintf("%03x", p.Command.MsgType()))
		return nil
	}
	ps := frame.ParseParams(plaintext)
	status := byte(statusEmpty)
	if ps.HasStatus {
		status = ps.Status
	}
	slog.Debug("negotiation reply", "message", fmt.Sprintf("%03x", p.Command.Message()), "status", status, "params", ps.String())

	switch msg := p.Command.Message(); {
	case msg == frame.Connect:
		return s.send(frame.NegotiateCapability, []frame.Param{
			frame.Raw(0xa1, s.link.Timestamp()),
			frame.Raw(0xa3, []byte{clientEncrypt}),
			frame.Raw(0xa4, le16(clientMTU)),
		}, true)
	case msg == frame.NegotiateCapability:
		s.Announcement.recordCapability(ps)
		if err := s.choosePath(); err != nil {
			return err
		}
		return s.send(frame.GetDeviceInfo, []frame.Param{frame.Raw(0xa1, s.link.Timestamp())}, true)
	case s.pathChosen:
		return s.onStage(msg, status, ps)
	default:
		slog.Warn("negotiation reply before the capability exchange", "msgtype", fmt.Sprintf("%03x", p.Command.MsgType()))
		return nil
	}
}

func (s *Session) choosePath() error {
	a := s.Announcement
	if a.EncryptMethod != nil && *a.EncryptMethod&ecdhMethods != 0 && a.AuthMethod != nil {
		s.pathChosen = true
		return nil
	}
	return &UnsupportedNegotiationError{Announcement: a, Detail: "no ECDH path for the " + s.outer.Name() + " outer"}
}

// onStage runs the ECDH path from the device-info reply to registration:
// method, keys, clock, register.
func (s *Session) onStage(msg uint16, status byte, ps frame.Params) error {
	switch msg {
	case frame.GetDeviceInfo:
		s.Announcement.recordDeviceInfo(ps)
		a4, a6 := s.outer.X005Tags(&s.Announcement)
		params := []frame.Param{
			frame.Raw(0xa1, s.link.Timestamp()),
			frame.Raw(0xa3, []byte{clientEncrypt}),
			frame.Raw(0xa4, a4),
			frame.Raw(0xa5, []byte{ecdhMethod[s.outer.Name()]}),
		}
		if a6 != nil {
			params = append(params, frame.Raw(0xa6, a6))
		}
		return s.send(frame.SetCapability, params, true)

	case frame.SetCapability:
		if status != statusOK {
			return &UnsupportedNegotiationError{Announcement: s.Announcement, Detail: fmt.Sprintf("SET_CAPABILITY status %02x", status)}
		}
		key, err := s.link.GenerateKey()
		if err != nil {
			return err
		}
		s.key = key
		return s.send(frame.GetPublicKey, []frame.Param{frame.Raw(0xa1, crypt.PublicBytes(key))}, false)

	case frame.GetPublicKey:
		if err := s.exchangeKeys(ps); err != nil {
			return err
		}
		return s.SendClock()

	case frame.GetAesKey:
		if s.pathAuth {
			return nil
		}
		return s.send(frame.GetAuthentication, []frame.Param{
			frame.Raw(0xa1, s.link.Timestamp()),
			frame.Raw(0xa2, []byte(s.link.ClientToken())),
		}, false)

	case frame.GetAuthentication:
		st := status
		s.Announcement.RegistrationStatus = &st
		switch status {
		case statusOK:
			s.pathAuth = true
		case statusConfirm:
			s.Announcement.recordConfirmation(ps)
			slog.Info("device asks for its button to be pressed to confirm this client")
		default:
			slog.Info("client registration refused", "status", fmt.Sprintf("%02x", status))
		}
	}
	return nil
}

func (s *Session) exchangeKeys(ps frame.Params) error {
	if s.key == nil {
		return fmt.Errorf("protocol: GET_PUBLIC_KEY reply before the client key was generated")
	}
	p, ok := ps.Get(0xa1)
	if !ok {
		return &UnsupportedNegotiationError{Announcement: s.Announcement, Detail: "GET_PUBLIC_KEY reply without a device key"}
	}
	secret, err := crypt.SharedSecret(s.key, p.Data)
	if err != nil {
		return err
	}
	keys, err := KeysFromBytes(secret)
	if err != nil {
		return err
	}
	s.keys = &keys
	if s.outer.AuthorizesAtKeyExchange() {
		s.pathAuth = true
	}
	return nil
}

// SendClock sends GET_AES_KEY with the time, UTC offset and POSIX time zone.
func (s *Session) SendClock() error {
	return s.send(frame.GetAesKey, []frame.Param{
		frame.Raw(0xa1, s.link.Timestamp()),
		frame.Raw(0xa3, s.link.TimezoneOffset()),
		frame.Raw(0xa5, []byte(s.link.PosixTimezone())),
	}, true)
}

// send sends a negotiation request, flagged and wrapped for the current
// state. With clientID the outer may insert the client id as a2.
func (s *Session) send(msg uint16, params []frame.Param, clientID bool) error {
	if clientID && s.outer.SendsClientID() {
		id := frame.Raw(0xa2, []byte(s.link.ClientID()))
		params = append([]frame.Param{params[0], id}, params[1:]...)
	}
	payload := frame.Params{List: params}.Marshal()
	enc, err := s.Encrypt(payload)
	if err != nil {
		return err
	}
	pkt := frame.Packet{
		Composer: frame.ComposerReply,
		Channel:  frame.ChannelNegotiation,
		Command:  frame.NewCommand(msg, s.Encrypts()),
		Payload:  enc,
	}
	slog.Debug("negotiation request", "message", fmt.Sprintf("%03x", msg), "params", frame.Params{List: params}.String())
	return s.link.Write(pkt.Marshal())
}

func le16(v uint16) []byte { return []byte{byte(v), byte(v >> 8)} }
