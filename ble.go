package maggoble

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"tinygo.org/x/bluetooth"
)

// The BLE side, over BlueZ via tinygo.org/x/bluetooth (upstream uses bleak).

// BlueZ scans for and connects to devices through the system's Bluetooth
// adapter.
type BlueZ struct {
	adapter *bluetooth.Adapter
	scanMu  sync.Mutex
}

// NewBlueZConnector enables the default Bluetooth adapter.
func NewBlueZConnector() (*BlueZ, error) {
	a := bluetooth.DefaultAdapter
	if err := a.Enable(); err != nil {
		return nil, fmt.Errorf("enable Bluetooth adapter (is bluetoothd running?): %w", err)
	}
	return &BlueZ{adapter: a}, nil
}

// ScanResult is one advertisement seen while scanning.
type ScanResult struct {
	Address string
	Name    string
	RSSI    int16
	// Record is the Anker manufacturer record, if the advertisement has one.
	Record *Record
	// Anker reports whether the device carries the Anker record or service.
	Anker bool
}

var serviceUUID = mustUUID(ServiceUUID)

func mustUUID(s string) bluetooth.UUID {
	u, err := bluetooth.ParseUUID(s)
	if err != nil {
		panic(err)
	}
	return u
}

// Scan reports advertisements until ctx ends or found returns true.
func (b *BlueZ) Scan(ctx context.Context, found func(ScanResult) bool) error {
	b.scanMu.Lock()
	defer b.scanMu.Unlock()

	stop := make(chan struct{})
	var once sync.Once
	halt := func() {
		once.Do(func() {
			close(stop)
			_ = b.adapter.StopScan()
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			halt()
		case <-stop:
		}
	}()
	err := b.adapter.Scan(func(_ *bluetooth.Adapter, r bluetooth.ScanResult) {
		select {
		case <-stop:
			return
		default:
		}
		res := ScanResult{
			Address: r.Address.String(),
			Name:    r.LocalName(),
			RSSI:    r.RSSI,
			Anker:   r.HasServiceUUID(serviceUUID),
		}
		for _, m := range r.ManufacturerData() {
			if m.CompanyID == AnkerCompanyID {
				res.Anker = true
				if rec, err := ParseRecord(m.Data); err == nil {
					res.Record = &rec
				}
			}
		}
		if found(res) {
			halt()
		}
	})
	halt()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Connect connects to a device, finds the ff09 transport's characteristics
// and subscribes to notifications. BlueZ only connects to devices it has
// seen, so if it doesn't know the address yet this scans for it first.
func (b *BlueZ) Connect(ctx context.Context, address string, onNotify func([]byte)) (Conn, error) {
	mac, err := bluetooth.ParseMAC(address)
	if err != nil {
		return nil, fmt.Errorf("bad address %q: %w", address, err)
	}
	addr := bluetooth.Address{MACAddress: bluetooth.MACAddress{MAC: mac}}

	dev, err := b.adapter.Connect(addr, bluetooth.ConnectionParams{})
	if err != nil && (strings.Contains(err.Error(), "UnknownObject") || strings.Contains(err.Error(), "doesn't exist")) {
		if err := b.find(ctx, address); err != nil {
			return nil, err
		}
		dev, err = b.adapter.Connect(addr, bluetooth.ConnectionParams{})
	}
	if err != nil {
		return nil, err
	}

	c, err := b.setup(dev, onNotify)
	if err != nil {
		_ = dev.Disconnect()
		return nil, err
	}
	return c, nil
}

func (b *BlueZ) find(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	seen := false
	if err := b.Scan(ctx, func(r ScanResult) bool {
		seen = strings.EqualFold(r.Address, address)
		return seen
	}); err != nil {
		return err
	}
	if !seen {
		return fmt.Errorf("device %s not found; is it powered and in range?", address)
	}
	return nil
}

func (b *BlueZ) setup(dev bluetooth.Device, onNotify func([]byte)) (*bluezConn, error) {
	// ff09 is only the advertised service; the characteristics live in a
	// GATT service of their own (8c850001-... on the A25X7). Like bleak,
	// look them up by UUID in every service.
	svcs, err := dev.DiscoverServices(nil)
	if err != nil {
		return nil, fmt.Errorf("discover services: %w", err)
	}
	cmdUUID, telUUID := mustUUID(CommandUUID), mustUUID(TelemetryUUID)
	c := &bluezConn{dev: dev, done: make(chan struct{})}
	var haveCmd, haveTel bool
	for _, s := range svcs {
		chars, err := s.DiscoverCharacteristics(nil)
		if err != nil {
			continue
		}
		for _, ch := range chars {
			switch ch.UUID() {
			case cmdUUID:
				c.cmd, haveCmd = ch, true
			case telUUID:
				c.telemetry, haveTel = ch, true
			}
		}
	}
	if !haveCmd || !haveTel {
		return nil, fmt.Errorf("device has no Anker command/telemetry characteristics (%s, %s)", CommandUUID, TelemetryUUID)
	}
	if err := c.telemetry.EnableNotifications(onNotify); err != nil {
		return nil, fmt.Errorf("subscribe to notifications: %w", err)
	}
	go c.watch()
	return c, nil
}

type bluezConn struct {
	dev       bluetooth.Device
	cmd       bluetooth.DeviceCharacteristic
	telemetry bluetooth.DeviceCharacteristic

	mu         sync.Mutex
	noResponse bool // the command characteristic only takes write commands

	done      chan struct{}
	closeOnce sync.Once
}

// Write writes with response, falling back to write-without-response if the
// characteristic refuses it (bleak picks the same way from the properties).
func (c *bluezConn) Write(p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.noResponse {
		if _, err := c.cmd.Write(p); err == nil {
			return nil
		} else if !strings.Contains(err.Error(), "NotSupported") && !strings.Contains(err.Error(), "NotPermitted") {
			return err
		}
		c.noResponse = true
	}
	_, err := c.cmd.WriteWithoutResponse(p)
	return err
}

func (c *bluezConn) Done() <-chan struct{} { return c.done }

func (c *bluezConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.telemetry.EnableNotifications(nil)
		err = c.dev.Disconnect()
		close(c.done)
	})
	return err
}

// watch polls the link: on Linux tinygo reports no remote disconnects to a
// central.
func (c *bluezConn) watch() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			if up, err := c.dev.Connected(); err == nil && !up {
				c.closeOnce.Do(func() {
					_ = c.telemetry.EnableNotifications(nil)
					close(c.done)
				})
				return
			}
		}
	}
}
