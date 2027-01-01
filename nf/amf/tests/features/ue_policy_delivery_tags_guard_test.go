//go:build functional

// ue_policy_delivery_tags_guard_test.go - tag-drop guard for
// ue_policy_delivery.feature. TestFeatures excludes @ue-policy and the strict
// runner (nf/amf/cmd/amf, TestUEPolicyDeliveryFeatures) selects it, so every
// scenario must carry it (feature level or its own) to run exactly once.
package features_test

import (
	"os"
	"strings"
	"testing"
)

func TestUEPolicyDeliveryScenariosAreTagged(t *testing.T) {
	raw, err := os.ReadFile("ue_policy_delivery.feature")
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	feature, scenarios := false, 0
	has := func() bool {
		for _, tg := range tags {
			if tg == "@ue-policy" {
				return true
			}
		}
		return false
	}
	for i, line := range strings.Split(string(raw), "\n") {
		l := strings.TrimSpace(line)
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "@"):
			tags = append(tags, strings.Fields(l)...)
		case strings.HasPrefix(l, "Feature:"):
			feature, tags = has(), nil
		case strings.HasPrefix(l, "Scenario:") || strings.HasPrefix(l, "Scenario Outline:"):
			scenarios++
			if !feature && !has() {
				t.Errorf("line %d: %q does not carry @ue-policy", i+1, l)
			}
			tags = nil
		default:
			tags = nil
		}
	}
	if scenarios == 0 {
		t.Fatal("no scenario found")
	}
}
