package maggoble

import (
	"fmt"
	"regexp"
	"strings"
)

// Ports SolixBLE/advertisement.py and the name matching of factory.py.

// AnkerCompanyID is the BLE company identifier Anker publishes its record
// under.
const AnkerCompanyID = 0xFFFF

// CapabilityEncryptedECDH is the capability bit meaning the device accepts
// the encrypted 4xxx negotiation.
const CapabilityEncryptedECDH = 0x04

// Record is Anker's manufacturer advertisement record:
// version_code | mac(6) | bind_type | product_type(2) | sku(3-4) | capability(0-1).
type Record struct {
	VersionCode   byte
	MAC           [6]byte
	BindType      byte
	ProductType   [2]byte
	SKU           string
	Capability    byte
	HasCapability bool
}

// ParseRecord decodes an Anker 0xffff manufacturer record.
func ParseRecord(b []byte) (Record, error) {
	var r Record
	if len(b) < 10 {
		return r, fmt.Errorf("advertisement: record is %d bytes", len(b))
	}
	r.VersionCode = b[0]
	copy(r.MAC[:], b[1:7])
	r.BindType = b[7]
	copy(r.ProductType[:], b[8:10])
	skuLen := map[byte]int{1: 3, 2: 4}[r.VersionCode]
	if skuLen == 0 {
		return r, fmt.Errorf("advertisement: unknown record version %d", r.VersionCode)
	}
	if len(b) < 10+skuLen {
		return r, fmt.Errorf("advertisement: record too short for its sku")
	}
	r.SKU = strings.TrimRight(string(b[10:10+skuLen]), "\x00")
	if rest := b[10+skuLen:]; len(rest) > 0 {
		r.Capability, r.HasCapability = rest[0], true
	}
	return r, nil
}

// primeName matches a Prime-style local name: part number, then the last
// four MAC digits (e.g. A2345_1A2B).
var primeName = regexp.MustCompile(`^(A[0-9A-Z]{4})_[0-9A-F]{4}$`)

// PartNumber returns the part number in a Prime-style local name.
func PartNumber(localName string) (string, bool) {
	m := primeName.FindStringSubmatch(localName)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// ProductTypeA25X7 is the A25X7's advertised product type. Upstream doesn't
// list it; it was read from a real charger (SKU "DKXU", firmware v0.0.5.1),
// which advertises its serial number as its name.
var ProductTypeA25X7 = [2]byte{0xb4, 0x08}

// IsA25X7 reports whether a scan result is an A25X7: by the product type in
// its Anker record, else by its name.
func (r ScanResult) IsA25X7() bool {
	if r.Record != nil && r.Record.ProductType == ProductTypeA25X7 {
		return true
	}
	return LooksLikeA25X7(r.Name)
}

// LooksLikeA25X7 guesses from the advertised name whether a device is the
// A25X7: the Prime-style part number, or the model in the name.
func LooksLikeA25X7(localName string) bool {
	if pn, ok := PartNumber(localName); ok {
		return pn == "A25X7"
	}
	n := strings.ToUpper(localName)
	return strings.Contains(n, "A25X7") || strings.Contains(n, "MAGGO")
}
