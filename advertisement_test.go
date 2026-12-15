package maggoble

import (
	"testing"
	"time"
)

func TestParseRecord(t *testing.T) {
	// version 2, mac, bind type, product type b402, sku "A234", capability 04.
	r, err := ParseRecord(mustHex("02aabbccddeeff00b4024132333404"))
	if err != nil {
		t.Fatal(err)
	}
	if r.MAC != [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff} || r.ProductType != [2]byte{0xb4, 0x02} || r.SKU != "A234" {
		t.Errorf("record = %+v", r)
	}
	if !r.HasCapability || r.Capability != CapabilityEncryptedECDH {
		t.Errorf("capability = %v %02x", r.HasCapability, r.Capability)
	}
	r, err = ParseRecord(mustHex("01aabbccddeeff00b402413233"))
	if err != nil || r.HasCapability || r.SKU != "A23" {
		t.Errorf("v1 record = %+v, %v", r, err)
	}
	for _, bad := range []string{"02aabb", "03aabbccddeeff00b4024132333404", "02aabbccddeeff00b40241"} {
		if _, err := ParseRecord(mustHex(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestIsA25X7(t *testing.T) {
	// An A25X7 advertising its serial as its name (made-up serial), product type b408.
	r := ScanResult{Name: "ASHDKXU0000000000", Record: &Record{ProductType: [2]byte{0xb4, 0x08}, SKU: "DKXU"}}
	if !r.IsA25X7() {
		t.Error("real charger not recognised")
	}
	r.Record.ProductType = [2]byte{0xb4, 0x02} // A2345
	if r.IsA25X7() {
		t.Error("250W charger recognised as A25X7")
	}
}

func TestNames(t *testing.T) {
	for name, want := range map[string]bool{
		"A25X7_1A2B":         true,
		"A2345_1A2B":         false,
		"Anker MagGo 3-in-1": true,
		"Something A25X7":    true,
		"SOLIX C1000":        false,
		"":                   false,
	} {
		if got := LooksLikeA25X7(name); got != want {
			t.Errorf("%q = %v", name, got)
		}
	}
}

func TestOffsetAndTimestamp(t *testing.T) {
	jst := time.Date(2026, 7, 1, 12, 0, 0, 0, time.FixedZone("JST", 9*3600))
	if got := offsetSecondsWest(jst); string(got) != string(mustHex("7081ffff")) {
		t.Errorf("JST offset = %x", got)
	}
	if got := offsetSecondsWest(time.Unix(0, 0).UTC()); string(got) != string(make([]byte, 4)) {
		t.Errorf("UTC offset = %x", got)
	}
	if got := timestamp(time.Unix(0x69b579ef, 0)); string(got) != string(mustHex("ef79b569")) {
		t.Errorf("timestamp = %x", got)
	}
}

func TestLocaleRegion(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_CTYPE", "")
	t.Setenv("LANG", "ja_JP.UTF-8")
	if got := LocaleRegion(); got != "JP" {
		t.Errorf("region = %s", got)
	}
	t.Setenv("LC_ALL", "C.UTF-8")
	if got := LocaleRegion(); got != DefaultRegion {
		t.Errorf("C locale region = %s", got)
	}
}

func TestTZifFooter(t *testing.T) {
	if got := tzifFooter([]byte("TZif2....\nCET-1CEST,M3.5.0,M10.5.0/3\n")); got != "CET-1CEST,M3.5.0,M10.5.0/3" {
		t.Errorf("footer = %q", got)
	}
	if got := tzifFooter([]byte("TZif\x00old")); got != "" {
		t.Errorf("v1 footer = %q", got)
	}
	t.Setenv("TZ", "EST5EDT,M3.2.0,M11.1.0")
	if got := PosixTZ(); got != "EST5EDT,M3.2.0,M11.1.0" {
		t.Errorf("POSIX TZ env = %q", got)
	}
	t.Setenv("TZ", "Asia/Tokyo")
	if got := PosixTZ(); got != "JST-9" {
		t.Logf("Asia/Tokyo = %q (zoneinfo may be missing)", got)
	}
}
