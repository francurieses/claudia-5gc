package main

// overload_control configuration (docs/procedures/OverloadControl.md §8, T1, T14).

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
)

func loadOverloadConfig(t *testing.T, yml string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return loadConfig(p)
}

func TestOverloadControlConfig(t *testing.T) {
	cfg, err := loadOverloadConfig(t, "{}\n")
	if err != nil || cfg.OverloadControl.Enabled() {
		t.Fatalf("default must be off: %v %v", cfg, err)
	}
	dev, err := loadConfig("../../config/dev.yaml")
	if err != nil || dev.OverloadControl.Enabled() {
		t.Fatalf("dev.yaml must be off: %v", err)
	}
	for _, bad := range []string{
		"overload_control: {window_secs: 0}",
		"overload_control: {t3346_min_secs: 1}",
		"overload_control: {start_threshold: 5, stop_threshold: 5}",
		"overload_control: {overload_action: nope}",
		"overload_control: {start_treshold: 5}",
		"overload_control: {start_threshold: 5, windows_secs: 3}",
		"overload_control: {<<: {typo: 1}}",
		"overload_control: 5",
	} {
		if _, err := loadOverloadConfig(t, bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

// An empty or null block means the defaults; unknown keys elsewhere are not
// this block's business.
func TestOverloadControlEmptyBlock(t *testing.T) {
	for _, yml := range []string{
		"overload_control:\n", "overload_control: null", "overload_control: {}", "some_unknown_key: 1",
	} {
		cfg, err := loadOverloadConfig(t, yml)
		if err != nil || cfg.OverloadControl != (overload.Config{}) {
			t.Errorf("%q: %v", yml, err)
		}
	}
}

func TestStartOverloadControl(t *testing.T) {
	run := func(yml string) (bool, string) {
		cfg, err := loadOverloadConfig(t, yml)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		c, err := newOverloadControl(cfg, slog.New(slog.NewJSONHandler(&buf, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return c != nil, buf.String()
	}
	if on, out := run("{}"); on || out != "" {
		t.Fatalf("off: controller=%v log=%q", on, out)
	}
	on, out := run("overload_control: {start_threshold: 10}")
	if !on || !strings.Contains(out, `"INFO"`) || strings.Contains(out, `"WARN"`) {
		t.Fatalf("on: %v %q", on, out)
	}
	for action, word := range map[string]string{
		"permit-emergency-and-mt-only":     "high priority",
		"permit-high-priority-and-mt-only": "emergency",
	} {
		_, out = run("overload_control: {start_threshold: 10, overload_action: " + action + "}")
		if !strings.Contains(out, `"WARN"`) || !strings.Contains(out, word) {
			t.Errorf("%s: %q", action, out)
		}
	}
	_, out = run("overload_control: {start_threshold: 10}\noperator: {network_feature_support: {un_per: true}}")
	if !strings.Contains(out, `"WARN"`) || !strings.Contains(out, "un_per") {
		t.Errorf("un_per: %q", out)
	}
}
