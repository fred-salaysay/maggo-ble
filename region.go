package maggoble

import (
	"bytes"
	"encoding/binary"
	"os"
	"regexp"
	"strings"
	"time"
)

// Ports the region, time zone and timestamp helpers of SolixBLE/utilities.py.

var twoLetters = regexp.MustCompile(`^[A-Za-z]{2}$`)

// LocaleRegion returns the territory of the host locale (en_US.UTF-8 -> US),
// else DefaultRegion. It reads LC_ALL, LC_CTYPE and LANG, in that order, like
// Python's locale.getlocale().
func LocaleRegion() string {
	for _, v := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		val := os.Getenv(v)
		if val == "" {
			continue
		}
		_, territory, _ := strings.Cut(val, "_")
		if len(territory) >= 2 && twoLetters.MatchString(territory[:2]) {
			return strings.ToUpper(territory[:2])
		}
		break
	}
	return DefaultRegion
}

// PosixTZ returns the local time zone as a POSIX TZ string, such as
// "CET-1CEST,M3.5.0,M10.5.0/3", or FallbackTZ.
//
// It uses $TZ when that already is a POSIX string, else the footer of the
// zone file ($TZ=:Zone, $TZ=Zone or /etc/localtime), which is where upstream
// reads it too.
func PosixTZ() string {
	tz, set := os.LookupEnv("TZ")
	path := "/etc/localtime"
	if set && tz != "" {
		name := strings.TrimPrefix(tz, ":")
		switch {
		case strings.HasPrefix(name, "/"):
			path = name
		case strings.ContainsAny(name, ",0123456789") && !strings.Contains(name, "/"):
			return name // already POSIX, e.g. CET-1CEST,M3.5.0,M10.5.0/3
		default:
			path = "/usr/share/zoneinfo/" + name
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return FallbackTZ
	}
	if s := tzifFooter(b); s != "" {
		return s
	}
	return FallbackTZ
}

// tzifFooter returns the POSIX string at the end of a version 2+ TZif file:
// the last line between two newlines.
func tzifFooter(b []byte) string {
	if !bytes.HasPrefix(b, []byte("TZif")) || len(b) < 5 || b[4] < '2' {
		return ""
	}
	b = bytes.TrimRight(b, "\n")
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 {
		return ""
	}
	return string(b[i+1:])
}

// offsetSecondsWest returns the UTC offset at t as int32 LE seconds west of
// UTC: a zone east of UTC gives a negative value.
func offsetSecondsWest(t time.Time) []byte {
	_, east := t.Zone()
	return binary.LittleEndian.AppendUint32(nil, uint32(int32(-east)))
}

// timestamp returns t as 4 bytes of little-endian Unix seconds.
func timestamp(t time.Time) []byte {
	return binary.LittleEndian.AppendUint32(nil, uint32(t.Unix()))
}
