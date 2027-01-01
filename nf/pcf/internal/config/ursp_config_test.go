package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Ref: TS 24.526 §5.2 traffic descriptor components.
func TestLoad_URSPPortRangesAndConnCapabilities(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pcf.yaml")
	yml := "default_ursp:\n  rules:\n    - precedence: 10\n      traffic_descriptor:\n" +
		"        port_ranges: [{low: 5000, high: 5100}]\n        conn_capabilities: [1, 8]\n"
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	td := loadFrom(t, p).DefaultURSP.Rules[0].TrafficDescriptor
	if want := []URSPPortRangeConfig{{Low: 5000, High: 5100}}; !reflect.DeepEqual(td.PortRanges, want) {
		t.Errorf("port_ranges = %+v", td.PortRanges)
	}
	if !reflect.DeepEqual(td.ConnCapabilities, []uint8{1, 8}) {
		t.Errorf("conn_capabilities = %v", td.ConnCapabilities)
	}
}
