package policy_test

// Traffic descriptor encoding and rule rejection.
// Ref: TS 24.526 §5.2, Table 5.2.1; TS 23.003 §9.1.

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/policy"
	"github.com/francurieses/claudia-5gc/shared/types"
)

func tdRule(prec uint8, td types.TrafficDescriptor) types.URSPRule {
	return types.URSPRule{Precedence: prec, TrafficDescriptor: td,
		RouteSelDescriptors: []types.RouteSelectionDescriptor{{Precedence: 1}}}
}

func TestEncodeURSPRules_TrafficDescriptorBytes(t *testing.T) {
	const internet = "880908696e7465726e6574"
	label63 := strings.Repeat("a", 63)
	tests := []struct {
		name string
		td   types.TrafficDescriptor
		want string
	}{
		{"dnn only", types.TrafficDescriptor{DNNs: []string{"internet"}}, internet},
		{"two dnns", types.TrafficDescriptor{DNNs: []string{"internet", "ims"}}, internet + "880403696d73"},
		{"dnn with every other component", types.TrafficDescriptor{
			DNNs: []string{"internet"}, FQDNs: []string{"ims.example"}, IPv4Addrs: []string{"10.0.0.0/8"},
			ProtocolIDs: []uint8{17}, PortRanges: []types.PortRange{{Low: 5000, High: 5100}},
			ConnCapabilities: []uint8{1},
		}, "910c03696d73076578616d706c65" + "100a000000ff000000" + "3011" + "51138813ec" + internet + "900101"},
		{"label of 63 octets", types.TrafficDescriptor{DNNs: []string{label63}},
			"88403f" + strings.Repeat("61", 63)},
		{"prefix 0 and 32", types.TrafficDescriptor{IPv4Addrs: []string{"0.0.0.0/0", "255.255.255.255/32"}},
			"100000000000000000" + "10ffffffffffffffff"},
		{"single port range", types.TrafficDescriptor{PortRanges: []types.PortRange{{Low: 80, High: 80}}}, "5100500050"},
		{"explicit match-all", types.TrafficDescriptor{MatchAll: true}, "01"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := policy.EncodeURSPRules([]types.URSPRule{tdRule(10, tt.td)}, "00101")
			if err != nil {
				t.Fatalf("EncodeURSPRules: %v", err)
			}
			_, _, rules := parseContainer(t, c)
			if got := hex.EncodeToString(rules[0].td); got != tt.want {
				t.Errorf("td = %s, want %s", got, tt.want)
			}
		})
	}
}

// A rule without DNNs keeps the bytes of the previous encoder.
func TestEncodeURSPRules_NoDNNByteIdentity(t *testing.T) {
	const want = "80010053005100f110004c0001004801004532003b910c076578616d706c6503636f6d910c03696d73076578616d706c65" +
		"100a000000ff00000010c0a80101ffffffff3006301151005001bb9002010800050003010000"
	c, err := policy.EncodeURSPRules([]types.URSPRule{tdRule(50, types.TrafficDescriptor{
		FQDNs: []string{"example.com", "ims.example"}, IPv4Addrs: []string{"10.0.0.0/8", "192.168.1.1"},
		ProtocolIDs: []uint8{6, 17}, PortRanges: []types.PortRange{{Low: 80, High: 443}},
		ConnCapabilities: []uint8{1, 8},
	})}, "00101")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(c); got != want {
		t.Errorf("container = %s, want %s", got, want)
	}
}

// invalidTDs lists one descriptor per rejection reason.
func invalidTDs() map[string]types.TrafficDescriptor {
	dnn := func(s ...string) types.TrafficDescriptor { return types.TrafficDescriptor{DNNs: s} }
	ip := func(s string) types.TrafficDescriptor { return types.TrafficDescriptor{IPv4Addrs: []string{s}} }
	long := strings.Repeat("a", 63)
	return map[string]types.TrafficDescriptor{
		"no component":          {},
		"match-all with dnn":    {MatchAll: true, DNNs: []string{"internet"}},
		"match-all with fqdn":   {MatchAll: true, FQDNs: []string{"a.example"}},
		"match-all with ipv4":   {MatchAll: true, IPv4Addrs: []string{"10.0.0.1"}},
		"match-all with proto":  {MatchAll: true, ProtocolIDs: []uint8{6}},
		"match-all with ports":  {MatchAll: true, PortRanges: []types.PortRange{{Low: 1, High: 2}}},
		"match-all with caps":   {MatchAll: true, ConnCapabilities: []uint8{1}},
		"empty dnn":             dnn(""),
		"second dnn empty":      dnn("internet", ""),
		"dnn empty label":       dnn("internet..mnc001"),
		"dnn trailing dot":      dnn("internet."),
		"dnn label of 64":       dnn(long + "a"),
		"dnn over 100 octets":   dnn(long + "." + strings.Repeat("b", 36)),
		"empty fqdn":            {DNNs: []string{"internet"}, FQDNs: []string{""}},
		"fqdn empty label":      {FQDNs: []string{".example"}},
		"fqdn label of 64":      {FQDNs: []string{long + "a"}},
		"fqdn over 255 octets":  {FQDNs: []string{strings.Join([]string{long, long, long, long}, ".")}},
		"ipv4 octet 300":        ip("10.0.0.300"),
		"ipv4 negative octet":   ip("10.0.-1.1"),
		"ipv4 three octets":     ip("10.0.0"),
		"ipv4 five octets":      ip("10.0.0.1.2"),
		"ipv4 prefix 33":        ip("10.0.0.0/33"),
		"ipv4 negative prefix":  ip("10.0.0.0/-1"),
		"ipv4 empty prefix":     ip("10.0.0.0/"),
		"ipv4 trailing garbage": ip("10.0.0.1x"),
		"ipv4 prefix garbage":   ip("10.0.0.0/8x"),
		"ipv6 in ipv4 list":     ip("2001:db8::1"),
		"port low above high":   {PortRanges: []types.PortRange{{Low: 9000, High: 8000}}},
		"256 capabilities":      {ConnCapabilities: make([]uint8, 256)},
		"rule over 65535":       {DNNs: manyDNNs(7000)},
	}
}

func manyDNNs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "internet"
	}
	return out
}

func TestEncodeURSPRules_InvalidRule(t *testing.T) {
	for name, td := range invalidTDs() {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("panic: %v", p)
				}
			}()
			c, err := policy.EncodeURSPRules([]types.URSPRule{tdRule(10, td)}, "00101")
			if err == nil || !strings.Contains(err.Error(), "precedence 10") {
				t.Errorf("err = %v (container %.64x), want an error naming precedence 10", err, c)
			}
		})
	}
}

func TestSplitURSPRules(t *testing.T) {
	match := types.TrafficDescriptor{MatchAll: true}
	ims := types.TrafficDescriptor{DNNs: []string{"ims"}}
	ok, rejected := policy.SplitURSPRules([]types.URSPRule{
		tdRule(20, ims), tdRule(10, types.TrafficDescriptor{}), tdRule(255, match),
	})
	if len(ok) != 2 || ok[0].Precedence != 20 || ok[1].Precedence != 255 {
		t.Errorf("encodable = %+v", ok)
	}
	if len(rejected) != 1 || rejected[0].Precedence != 10 || rejected[0].Reason == nil {
		t.Errorf("rejected = %+v", rejected)
	}
	c, err := policy.EncodeURSPRules(ok, "00101")
	if err != nil {
		t.Fatal(err)
	}
	_, _, rules := parseContainer(t, c)
	if len(rules) != 2 || rules[0].precedence != 20 || rules[1].precedence != 255 {
		t.Errorf("rules = %+v", rules)
	}
	for name, td := range invalidTDs() {
		if ok, rej := policy.SplitURSPRules([]types.URSPRule{tdRule(10, td)}); len(ok) != 0 || len(rej) != 1 {
			t.Errorf("%s: encodable %d, rejected %d", name, len(ok), len(rej))
		}
	}
}
