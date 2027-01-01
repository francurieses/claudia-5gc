package main

// amdata_refresh_test.go - the strict am-data Get of the change-notification
// path and the unchanged registration-time Get. Ref: TS 29.503 §5.2.2.2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchAMDataForUpdateStrict(t *testing.T) {
	status, body := 200, ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := &HTTPUDMClient{address: strings.TrimPrefix(srv.URL, "https://"), client: srv.Client()}

	for _, tc := range []struct {
		name      string
		status    int
		body      string
		strictErr bool
		legacyErr bool
	}{
		{"404 problem", 404, `{"cause":"USER_NOT_FOUND"}`, true, false},
		{"500 problem", 500, `{"cause":"SYSTEM_FAILURE"}`, true, false},
		{"bad json", 200, `{`, true, true},
		{"trailing garbage", 200, `{} x`, true, false},
		{"null", 200, `null`, true, false},
		{"nssai without defaults", 200, `{"nssai":{}}`, true, false},
		{"restriction of wrong type", 200, `{"ratRestrictions":"NR"}`, true, false},
		{"no attribute", 200, `{}`, true, false},
		{"negotiation only", 200, `{"supportedFeatures":"0"}`, true, false},
		{"empty nssai next to data", 200, `{"nssai":{},"gpsis":["msisdn-34600"]}`, false, false},
		{"no nssai", 200, `{"subscribedUeAmbr":{"uplink":"1 Mbps","downlink":"2 Mbps"}}`, false, false},
	} {
		status, body = tc.status, tc.body
		if _, err := c.FetchAMDataForUpdate(context.Background(), "imsi-1"); (err != nil) != tc.strictErr {
			t.Errorf("%s: strict err = %v", tc.name, err)
		}
		if _, err := c.GetAMSubscriptionData(context.Background(), "imsi-1"); (err != nil) != tc.legacyErr {
			t.Errorf("%s: registration err = %v", tc.name, err)
		}
	}

	status, body = 200, `{"ratRestrictions":["NR"],"primaryRatRestrictions":[],"allowedRATs":["EUTRA"],`+
		`"coreNetworkTypeRestrictions":["EPC"],"gpsis":["msisdn-34600"]}`
	sub, err := c.FetchAMDataForUpdate(context.Background(), "imsi-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(sub.RATRestrictions) != 1 || sub.PrimaryRATRestrictions == nil || len(*sub.PrimaryRATRestrictions) != 0 ||
		sub.AllowedRATs == nil || len(sub.CoreNetworkTypeRestrictions) != 1 || sub.GPSI != "msisdn-34600" {
		t.Errorf("decoded %+v", sub)
	}
}
