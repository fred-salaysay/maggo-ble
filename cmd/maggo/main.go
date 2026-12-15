// Command maggo talks to an Anker Prime Wireless Charging Station (A25X7)
// over Bluetooth, without the Anker app.
//
//	maggo scan                   list nearby Anker devices
//	maggo monitor                show live pad status and power
//	maggo info                   show what the charger declares, then exit
//	maggo send CMD [PARAM...]    send a raw session command, print replies
//
// Ports SolixBLE/examples/monitor.py, plus tools for exploring commands.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"maggoble"
	"maggoble/internal/frame"
)

const usage = `maggo talks to an Anker Prime Wireless Charging Station (A25X7) over
Bluetooth, without the Anker app.

Usage:
  maggo scan    [flags]                 list nearby Anker devices
  maggo monitor [flags]                 show live pad status and power
  maggo info    [flags]                 show what the charger declares, then exit
  maggo send    [flags] CMD [PARAM...]  send a raw session command, print replies

CMD is the 2-byte command in hex as the app sends it (e.g. 4200).
PARAM is key=hex or key:type=hex (e.g. a1=21, a2:02=4742).

Run "maggo <command> -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "scan":
		err = runScan(ctx, args)
	case "monitor":
		err = runMonitor(ctx, args)
	case "info":
		err = runInfo(ctx, args)
	case "send":
		err = runSend(ctx, args)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "maggo: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "maggo:", err)
		os.Exit(1)
	}
}

// common holds the flags every connecting command takes.
type common struct {
	address string
	token   string
	region  string
	debug   bool
	scanFor time.Duration
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.address, "a", os.Getenv("MAGGO_ADDRESS"), "charger `address` (default: scan for an A25X7; env MAGGO_ADDRESS)")
	fs.StringVar(&c.token, "token", os.Getenv("MAGGO_TOKEN"), "client `token` registered with the charger; keep it stable (default: upstream's Prime id; env MAGGO_TOKEN)")
	fs.StringVar(&c.region, "region", "", "two-letter `country` sent to the charger (default: from the locale)")
	fs.BoolVar(&c.debug, "debug", false, "log every packet")
	fs.DurationVar(&c.scanFor, "scan", 15*time.Second, "how long to scan for the charger")
}

func setupLogging(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
}

func runScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	dur := fs.Duration("t", 10*time.Second, "scan `duration`")
	all := fs.Bool("all", false, "list every device, not only Anker ones")
	debug := fs.Bool("debug", false, "verbose logging")
	_ = fs.Parse(args)
	setupLogging(*debug)

	bz, err := maggoble.NewBlueZConnector()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Scanning for %s...\n", *dur)
	ctx, cancel := context.WithTimeout(ctx, *dur)
	defer cancel()

	seen := map[string]maggoble.ScanResult{}
	err = bz.Scan(ctx, func(r maggoble.ScanResult) bool {
		if !r.Anker && !*all {
			return false
		}
		old, ok := seen[r.Address]
		if ok && r.Name == "" {
			r.Name = old.Name
		}
		if ok && r.Record == nil {
			r.Record = old.Record
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "  found %s %s\n", r.Address, r.Name)
		}
		seen[r.Address] = r
		return false
	})
	if err != nil {
		return err
	}
	if len(seen) == 0 {
		fmt.Println("No Anker devices found. Is the charger powered and nearby?")
		return nil
	}
	list := make([]maggoble.ScanResult, 0, len(seen))
	for _, r := range seen {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].RSSI > list[j].RSSI })
	fmt.Printf("\n%-17s  %-5s  %-28s  %-7s  %-5s  %-4s  %s\n", "ADDRESS", "RSSI", "NAME", "PRODUCT", "SKU", "CAP", "A25X7?")
	for _, r := range list {
		product, sku, capb := "-", "-", "-"
		if rec := r.Record; rec != nil {
			product, sku = fmt.Sprintf("%x", rec.ProductType), rec.SKU
			if rec.HasCapability {
				capb = fmt.Sprintf("%02x", rec.Capability)
			}
		}
		guess := ""
		if r.IsA25X7() {
			guess = "yes"
		}
		fmt.Printf("%-17s  %-5d  %-28s  %-7s  %-5s  %-4s  %s\n", r.Address, r.RSSI, r.Name, product, sku, capb, guess)
	}
	return nil
}

// openCharger finds the charger (unless an address is given) and returns it,
// not yet connected.
func openCharger(ctx context.Context, c common) (*maggoble.MagGo3in1, error) {
	setupLogging(c.debug)
	bz, err := maggoble.NewBlueZConnector()
	if err != nil {
		return nil, err
	}
	opts := maggoble.Options{ClientToken: c.token, Region: strings.ToUpper(c.region)}

	fmt.Fprintf(os.Stderr, "Looking for the charger...\n")
	sctx, cancel := context.WithTimeout(ctx, c.scanFor)
	defer cancel()
	var match *maggoble.ScanResult
	anker := map[string]string{}
	err = bz.Scan(sctx, func(r maggoble.ScanResult) bool {
		if r.Anker {
			anker[r.Address] = r.Name
		}
		if c.address != "" {
			if strings.EqualFold(r.Address, c.address) {
				match = &r
				return true
			}
			return false
		}
		if r.IsA25X7() {
			match = &r
			return true
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch {
	case match != nil:
		opts.Name, opts.Record = match.Name, match.Record
		fmt.Fprintf(os.Stderr, "Found %s (%s)\n", match.Name, match.Address)
		return maggoble.NewMagGo3in1(match.Address, bz, opts), nil
	case c.address != "":
		// Not advertising right now (maybe already connected elsewhere);
		// BlueZ may still know it.
		fmt.Fprintf(os.Stderr, "%s not seen while scanning, trying to connect anyway\n", c.address)
		return maggoble.NewMagGo3in1(c.address, bz, opts), nil
	default:
		var b strings.Builder
		b.WriteString("no A25X7 found")
		if len(anker) > 0 {
			b.WriteString("; Anker devices seen:")
			for a, n := range anker {
				fmt.Fprintf(&b, "\n  %s %q", a, n)
			}
			b.WriteString("\npass the charger's address with -a")
		} else {
			b.WriteString(" and no other Anker devices either. Is the charger powered and nearby, and not connected to the Anker app?")
		}
		return nil, errors.New(b.String())
	}
}

func pairingPrompt() {
	fmt.Fprintln(os.Stderr, ">>> The charger wants to confirm this computer: press its button now.")
}

func runMonitor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("monitor", flag.ExitOnError)
	var c common
	c.register(fs)
	asJSON := fs.Bool("json", false, "print one JSON object per update")
	_ = fs.Parse(args)

	m, err := openCharger(ctx, c)
	if err != nil {
		return err
	}
	m.OnPairing(pairingPrompt)
	m.OnUpdate(func() {
		pads, ok := m.Pads()
		if !ok {
			if !m.Negotiated() {
				fmt.Fprintln(os.Stderr, "(disconnected)")
			}
			return
		}
		total, _ := m.PowerOut()
		now := time.Now()
		if *asJSON {
			type pad struct {
				Status string  `json:"status"`
				Power  float64 `json:"power_w"`
			}
			out := struct {
				Time  time.Time `json:"time"`
				Pads  [3]pad    `json:"pads"`
				Total float64   `json:"total_w"`
			}{Time: now, Total: total}
			for i, p := range pads {
				out.Pads[i] = pad{p.Status.String(), p.Power}
			}
			b, _ := json.Marshal(out)
			fmt.Println(string(b))
			return
		}
		fmt.Printf("%s  pad 1: %-17s pad 2: %-17s pad 3: %-17s total: %.2f W\n",
			now.Format("15:04:05"), pads[0], pads[1], pads[2], total)
	})
	fmt.Fprintln(os.Stderr, "Connecting (Ctrl-C to stop)...")
	return m.Run(ctx)
}

func runInfo(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	var c common
	c.register(fs)
	wait := fs.Duration("wait", 10*time.Second, "how long to wait for telemetry")
	_ = fs.Parse(args)

	m, err := openCharger(ctx, c)
	if err != nil {
		return err
	}
	m.OnPairing(pairingPrompt)
	got := make(chan struct{}, 1)
	m.OnUpdate(func() {
		if m.Available() {
			select {
			case got <- struct{}{}:
			default:
			}
		}
	})
	if err := m.Connect(ctx); err != nil {
		return err
	}
	defer m.Close()

	a, _ := m.Announcement()
	fmt.Printf("Name:          %s\n", m.Name())
	fmt.Printf("Address:       %s\n", m.Address())
	fmt.Printf("Serial:        %s\n", printable(a.Serial))
	fmt.Printf("MAC:           %x\n", a.MAC)
	fmt.Printf("MTU:           %s\n", ptr(a.MTU, "%d"))
	fmt.Printf("Base method:   %s\n", ptr(a.BaseMethod, "%#02x"))
	fmt.Printf("Encrypt meth.: %s\n", ptr(a.EncryptMethod, "%#02x"))
	fmt.Printf("Auth method:   %s\n", ptr(a.AuthMethod, "%d"))
	fmt.Printf("Registration:  %s\n", ptr(a.RegistrationStatus, "%02x"))

	select {
	case <-got:
	case <-time.After(*wait):
		fmt.Println("Telemetry:     none received")
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	ps, _ := m.Telemetry()
	pads, _ := m.Pads()
	total, _ := m.PowerOut()
	fmt.Printf("Telemetry:     %s\n", ps)
	for i, p := range pads {
		fmt.Printf("Pad %d:         %s\n", i+1, p)
	}
	fmt.Printf("Total:         %.2f W\n", total)
	return nil
}

func runSend(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	var c common
	c.register(fs)
	wait := fs.Duration("wait", 5*time.Second, "how long to print replies")
	telemetry := fs.Bool("telemetry", false, "also print telemetry pushes (4300)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: maggo send [flags] CMD [key=hex | key:type=hex ...]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fs.Usage()
		os.Exit(2)
	}
	cmd, err := frame.ParseCommand(fs.Arg(0))
	if err != nil {
		return err
	}
	var params []frame.Param
	for _, s := range fs.Args()[1:] {
		p, err := frame.ParseParamSpec(s)
		if err != nil {
			return err
		}
		params = append(params, p)
	}

	m, err := openCharger(ctx, c)
	if err != nil {
		return err
	}
	m.OnPairing(pairingPrompt)
	if err := m.Connect(ctx); err != nil {
		return err
	}
	defer m.Close()
	m.OnMessage(func(msg maggoble.Message) {
		if msg.Command.MsgType() == 0x300 && !*telemetry {
			return
		}
		fmt.Printf("<- ch=%02x cmd=%s %s\n", byte(msg.Channel), msg.Command, msg.Params)
	})
	fmt.Printf("-> cmd=%s %s\n", cmd, frame.Params{List: params})
	if err := m.SendCommand(cmd, params...); err != nil {
		return err
	}
	select {
	case <-time.After(*wait):
	case <-ctx.Done():
	}
	return nil
}

func printable(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return fmt.Sprintf("%x", b)
		}
	}
	return string(b)
}

func ptr[T any](v *T, format string) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf(format, *v)
}
