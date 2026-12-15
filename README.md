# maggo-ble

Talk to the **Anker Prime Wireless Charging Station (3-in-1, MagGo, AirCool, Dock Stand)**,
model **A25X7**, over Bluetooth Low Energy from Go, without the Anker app or an Anker account.

This is a Go port of the parts of [SolixBLE](https://github.com/flip-dots/SolixBLE)
(Python, MIT) that the A25X7 needs. The other Anker devices SolixBLE supports are out of scope.

> **Status:** works on a real A25X7 (firmware v0.0.5.1): pairing, live pad telemetry,
> reconnects, raw commands. Controls (fan, LEDs, pad on/off) aren't decoded yet.

## Quick start

```bash
go build -trimpath -o maggo ./cmd/maggo
./maggo scan       # find the charger
./maggo monitor    # live pad status and power, Ctrl-C to stop
```

On the first connection the charger asks you to confirm this computer: `maggo` prints
`press its button now`, and you have about 30 seconds. The charger remembers the client
token afterwards, so later connections need no press, as long as you keep the same `-token`.

```
12:00:00  pad 1: charging 3.42 W   pad 2: charging 16.20 W  pad 3: idle 0.00 W       total: 19.62 W
12:00:01  pad 1: charging 3.42 W   pad 2: charging 18.30 W  pad 3: idle 0.00 W       total: 21.72 W
```

## Commands

| Command | What it does |
|---|---|
| `maggo scan [-t 10s] [-all]` | List nearby Anker devices with address, RSSI, product type, SKU and capability byte |
| `maggo monitor [-json]` | Connect, keep reconnecting, print a line (or JSON object) per telemetry change |
| `maggo info` | Connect, print what the charger declares (serial, firmware info, MTU, methods), one telemetry report, then exit |
| `maggo send CMD [PARAM...]` | Send a raw session command and print every reply for `-wait` (default 5s) |

Flags shared by `monitor`, `info` and `send`:

- `-a ADDR` (or `$MAGGO_ADDRESS`): skip the scan for an A25X7 and use this address.
- `-token T` (or `$MAGGO_TOKEN`): client token registered with the charger. The default is
  upstream's fixed Prime client id. Changing it means pressing the button again.
- `-region CC`: two-letter country sent after pairing. The default comes from the locale
  (`en_US` gives `US`).
- `-debug`: log every packet, decrypted.

`send` takes the command the way the app writes it, `CMD` as 2 hex bytes (e.g. `4200`), and
parameters as `key=hex` or `key:type=hex`. A typed timestamp `fe` is added automatically, as
the app does.

```bash
./maggo send 4200 a1=21            # "send me everything" (prints the 4a00 status report)
./maggo send -telemetry 4200 a1=21 # also print the 4300 telemetry pushes
```

## What the charger exposes

Telemetry arrives as command `4300`, on the app channel, about once a second:

| Value | Where (TLV param, byte offsets count the type byte) |
|---|---|
| Pad 1/2/3 status (idle / charging) | `a2` / `a3` / `a4`, byte 1 |
| Pad 1/2/3 power, W | `a2` / `a3` / `a4`, bytes 6–7 little-endian ÷ 100 |
| Total power out, W | sum of the three pads (the device sends no total) |

Each pad is `04 <status> <2B> <2B> <power LE>`. The two middle fields probably hold voltage and
current, but their scaling isn't confirmed.

After `4200` the charger also sends a larger `4a00` report. On the test unit it contained
`b4`/`b5`/`b6` (the pads again), and `aa`, `ab`, `ad`, `ae`, `b0`, `b7`, `b8`, which may hold
settings such as fan, display or LEDs. That's the place to start decoding controls. Capture what the
Anker app sends when you flip a setting (see SolixBLE's
[new devices guide](https://solixble.readthedocs.io/en/latest/new_devices.html)), then replay it
with `maggo send`.

### Found on real hardware (not in upstream)

- **Product type `b408`**, SKU `DKXU`, capability `04` (encrypted ECDH). The charger advertises
  its **serial number as its name**, so name matching can't find it. `maggo` matches the product
  type instead.
- The `ff09` UUID is only advertised. The characteristics live in GATT service
  `8c850001-0302-41c5-b46e-cf057c562025`.
- `GET_DEVICE_INFO` reports device type `Charging` and firmware `v0.0.5.1`. The MTU is 297.
  The confirmation window is 30 s.

## How the connection works

1. **Scan.** The charger advertises service `ff09` and an Anker manufacturer record (company ID
   `0xffff`) with its MAC, product type and a capability byte.
2. **Connect.** Commands are written to `8c850002-…`, and replies and telemetry are notified on
   `8c850003-…`. Frames start with `ff09`, followed by a length, a pattern, a command, TLV
   parameters and an XOR checksum.
3. **Negotiate.** The opening exchange is AES-GCM under a static key published upstream. Then
   comes an ECDH (P-256) key exchange: the first 16 bytes of the shared secret are the session
   key and the next 12 the GCM nonce. The client then sends its clock and registers its token.
   An unknown token makes the charger ask for its button.
4. **Authorize.** Like the app, the client sends `4200` (device info) and `420a` (region and owner
   token). The charger stores the owner, so pairing this client may make the Anker app see the
   charger as owned by someone else.
5. **Subscribe.** The charger sends no telemetry until it gets `4200 a1=21`. After that it
   streams `4300`.

## Requirements

- Go 1.25+ (`sudo pacman -S go`)
- Linux with BlueZ running (`systemctl status bluetooth`). The BLE library,
  [tinygo.org/x/bluetooth](https://github.com/tinygo-org/bluetooth), also supports macOS and
  Windows, but only Linux has been tried.
- The Anker app must not be connected to the charger at the same time.

## Development

```bash
go test -race ./...
```

The tests replay upstream's recorded captures: a full Prime negotiation (a 160W; it uses the same
protocol), the post-authorize and subscribe commands, and encrypted MagGo telemetry. They check
every packet the port sends byte for byte, with upstream's pinned key, timestamp and time zone.

## Layout

Each Go file names the upstream Python file it ports (SolixBLE commit `85438515`, `4.0.0b5`).

| Go | Ports from SolixBLE | Notes |
|---|---|---|
| `internal/frame` | `constructs.py` | `ff09` packet, command bits, TLV params, fragment reassembly |
| `internal/crypt` | `utilities.py` (crypto) | Go stdlib `crypto/aes`, `crypto/cipher`, `crypto/ecdh` |
| `internal/protocol` | `protocols/base.py`, `outer.py`, `ecdh.py`, `session.py` | both outers, ECDH path |
| `const.go`, `states.go` | `const.py`, `transport.py`, `states.py` | only what the A25X7 uses |
| `advertisement.go` | `advertisement.py`, `factory.py` | Anker record, A25X7 matching |
| `region.go` | `utilities.py` (region / TZ) | locale region, POSIX TZ from the TZif footer |
| `device.go` | `device.py` | negotiation loop, notification routing, commands, `Run` reconnect loop |
| `prime.go` | `prime_device.py` | post-authorize `4200` / `420a` |
| `maggo.go` | `devices/maggo_3in1.py` | subscribe, pads, total |
| `ble.go` | (bleak) | BlueZ scan / connect / notify via tinygo bluetooth |
| `cmd/maggo` | `examples/monitor.py` | the CLI |

### Deliberate differences from upstream

- **Left out:** the legacy AES path, the `1780` and `2215` transports, and every other device. The
  A25X7 announces ECDH, so it doesn't need them.
- **GCM tag failures are errors.** Upstream decrypts anyway and logs a warning. Here a frame
  that fails its check is dropped.
- **Pairing grant and reconnect** follow upstream's timings: 90 s negotiation, 15 s response
  timeout, the device's window + 5 s for the button, and 3 s between reconnects.

## Credits and license

All the protocol work is by the SolixBLE authors: Harvey Lelliott (flip-dots), kb1ibt, and radzio
for the MagGo 3-in-1 support. This port keeps their MIT license; see [LICENSE](LICENSE).

This project is not affiliated with, endorsed by, or sponsored by Anker Innovations Limited.
ANKER is a registered trademark of Anker Innovations Limited.
