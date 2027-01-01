package context

// configupdate_test.go - a pending configuration update and a missed am-data
// change survive the persisted record. Ref: TS 23.502 §4.2.4.2

import (
	"reflect"
	"testing"
)

func TestConfigUpdateRestartRoundTrip(t *testing.T) {
	s := []SNSSAISubscribed{{SST: 1, SD: "000002"}}
	ue := &UEContext{SUPI: "imsi-001010000000001", AMData: &AMData{}}
	ue.ConfigUpdate = &ConfigUpdate{CommandPending: true, WasIdle: true, Removed: s, NSSAA: s}
	ue.SetAMDataStale(true)
	got := recordToUEContext(ueContextToRecord(ue))
	cu, ok := got.GetConfigUpdate()
	if !ok || !reflect.DeepEqual(cu, *ue.ConfigUpdate) || !got.AMDataStale() {
		t.Fatalf("restored %+v stale=%v", cu, got.AMDataStale())
	}
}
