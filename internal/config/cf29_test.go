package config

import (
	"net/netip"
	"strings"
	"testing"
)

// CF-29, D7: a host part keeps its meaning, the last octets of the
// address, and an error for a pin that misses the subnet names the
// subnet's usable addresses, also for a subnet that doesn't start on an
// octet boundary, where .1 is outside it.
func TestPinsKeepTheirLastOctets(t *testing.T) {
	for _, tc := range []struct {
		spec, subnet, want, err string
	}{
		{spec: ".10", subnet: "10.99.0.0/24", want: "10.99.0.10"},
		{spec: ".74", subnet: "10.99.0.64/26", want: "10.99.0.74"},
		{spec: ".1.10", subnet: "10.99.0.0/20", want: "10.99.1.10"},
		{spec: ".20.10", subnet: "10.99.16.0/20", want: "10.99.20.10"},
		{spec: ".1", subnet: "10.99.0.64/26",
			err: "10.99.0.1 (from .1) is outside subnet 10.99.0.64/26, whose usable addresses are 10.99.0.65 to 10.99.0.126; a host part is the address's last octets, not a count from the start of the subnet"},
		{spec: ".10", subnet: "10.99.0.64/26",
			err: "10.99.0.10 (from .10) is outside subnet 10.99.0.64/26, whose usable addresses are 10.99.0.65 to 10.99.0.126; a host part is the address's last octets, not a count from the start of the subnet"},
		{spec: ".1.10", subnet: "10.99.16.0/20",
			err: "10.99.1.10 (from .1.10) is outside subnet 10.99.16.0/20, whose usable addresses are 10.99.16.1 to 10.99.31.254; a host part is the address's last octets, not a count from the start of the subnet"},
		{spec: ".9", subnet: "10.99.0.0/29",
			err: "10.99.0.9 (from .9) is outside subnet 10.99.0.0/29, whose usable addresses are 10.99.0.1 to 10.99.0.6; a host part is the address's last octets, not a count from the start of the subnet"},
		{spec: "10.99.1.1", subnet: "10.99.0.0/24",
			err: "10.99.1.1 is outside subnet 10.99.0.0/24, whose usable addresses are 10.99.0.1 to 10.99.0.254"},
		{spec: ".64", subnet: "10.99.0.64/26",
			err: "10.99.0.64 is the network or broadcast address of 10.99.0.64/26, whose usable addresses are 10.99.0.65 to 10.99.0.126"},
		{spec: ".127", subnet: "10.99.0.64/26",
			err: "10.99.0.127 is the network or broadcast address of 10.99.0.64/26, whose usable addresses are 10.99.0.65 to 10.99.0.126"},
	} {
		a, err := ParseAddrSpec(tc.spec)
		if err != nil {
			t.Fatalf("ParseAddrSpec(%q): %v", tc.spec, err)
		}
		got, err := a.In(netip.MustParsePrefix(tc.subnet))
		switch {
		case tc.err != "" && (err == nil || err.Error() != tc.err):
			t.Errorf("%s in %s: err =\n%v\nwant\n%s", tc.spec, tc.subnet, err, tc.err)
		case tc.err == "" && (err != nil || got.String() != tc.want):
			t.Errorf("%s in %s = %v, %v; want %s", tc.spec, tc.subnet, got, err, tc.want)
		}
	}
}

// TestPinErrorInWglinkYAML: the error wglink.yaml gets for such a pin.
func TestPinErrorInWglinkYAML(t *testing.T) {
	yaml := `version: 1
nodes:
  pve1: {exec: [x], endpoint: 192.168.1.10}
  nas: {exec: [x], endpoint: 192.168.1.20}
networks:
  lab: {subnet: 10.99.0.64/26, members: {pve1: auto, nas: ".10"}}
`
	_, err := Parse("wglink.yaml", []byte(yaml))
	want := "10.99.0.10 (from .10) is outside subnet 10.99.0.64/26, whose usable addresses are 10.99.0.65 to 10.99.0.126"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v", err)
	}
}
