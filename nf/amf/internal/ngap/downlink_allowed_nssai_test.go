package ngap

import (
	"encoding/hex"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// The builder without Allowed NSSAI keeps its bytes; the new one adds IE 0.
// Ref: TS 38.413 §9.2.5.2
func TestDownlinkNASTransportAllowedNSSAIGolden(t *testing.T) {
	nas := []byte{0x7e, 0x02}
	plain := hex.EncodeToString(BuildDownlinkNASTransport(1, 2, nas))
	withNSSAI := hex.EncodeToString(BuildDownlinkNASTransportWithAllowedNSSAI(1, 2, nas,
		[]amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}))
	if plain != "00044016000003000a0002000100550002000200260003027e02" {
		t.Fatalf("legacy DOWNLINK NAS TRANSPORT changed: %s", plain)
	}
	if withNSSAI != "0004401f000004000a0002000100550002000200260003027e02000000050201000001" {
		t.Fatalf("with Allowed NSSAI: %s", withNSSAI)
	}
	if BuildDownlinkNASTransportWithAllowedNSSAI(1, 2, nas, nil) != nil {
		t.Fatal("empty Allowed NSSAI must not be encoded")
	}
}
