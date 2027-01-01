package context

import (
	"encoding/json"
	"testing"
)

// TestPDUSessionNotifyIDPersistence: the notifyId is stored and restored with
// the PDU session; without one (rel17) context_json carries no new key.
func TestPDUSessionNotifyIDPersistence(t *testing.T) {
	const legacy = `[{"pdu_session_id":5,"smf_instance_id":"ref","smf_address":"","snssai":{"sst":1,"sd":"000001"},"dnn":"internet","pdu_session_type":""}]`
	for _, tc := range []struct{ name, notifyID string }{
		{"rel17", ""},
		{"rel19", "01J0000000000000000000000A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := &UEContext{SUPI: "imsi-1", PDUSessions: map[uint8]*PDUSession{5: {
				PDUSessionID: 5, SMFInstanceID: "ref", DNN: "internet",
				SNSSAI: SNSSAISubscribed{SST: 1, SD: "000001"}, NotifyID: tc.notifyID,
			}}}
			rec := ueContextToRecord(ue)
			raw, err := json.Marshal(rec.PDUSessions)
			if err != nil {
				t.Fatal(err)
			}
			if tc.notifyID == "" && string(raw) != legacy {
				t.Fatalf("persisted session changed:\n got %s\nwant %s", raw, legacy)
			}
			if got := recordToUEContext(rec).PDUSessions[5].NotifyID; got != tc.notifyID {
				t.Fatalf("restored notifyId = %q, want %q", got, tc.notifyID)
			}
		})
	}
}
