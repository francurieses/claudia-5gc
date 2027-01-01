package context

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/amf/internal/store"
)

// am_data is optional: absent for rel17 contexts, and it round-trips the
// presence of an empty list.
func TestAMDataPersistence(t *testing.T) {
	legacy, err := json.Marshal(ueContextToRecord(&UEContext{SUPI: "imsi-1"}))
	if err != nil || strings.Contains(string(legacy), "am_data") {
		t.Fatalf("legacy record: %s %v", legacy, err)
	}
	empty := []string{}
	ue := &UEContext{SUPI: "imsi-1", GPSI: "msisdn-1",
		SubscribedNSSAI: []SNSSAISubscribed{{SST: 1, SubjectToNSSAA: true}},
		AMData:          &AMData{PrimaryRATRestrictions: &empty, CoreNetworkTypeRestrictions: []string{"EPC"}}}
	b, err := json.Marshal(ueContextToRecord(ue))
	if err != nil {
		t.Fatal(err)
	}
	var rec store.UERecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	got := recordToUEContext(&rec)
	if got.GPSI != "msisdn-1" || got.AMData == nil || got.AMData.PrimaryRATRestrictions == nil ||
		got.AMData.AllowedRATs != nil || !got.SubscribedNSSAI[0].SubjectToNSSAA {
		t.Fatalf("restored %+v %+v", got, got.AMData)
	}
}
