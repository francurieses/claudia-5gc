package api

// Subscriber routes with an in-memory store: these run everywhere. The SQL side
// (stored keys kept, no empty key row) is in subscribers_db_test.go.

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/tools/mgmt-portal/internal/store"
)

type fakeSubscribers struct {
	writes   []store.SubscriberWrite
	preserve []bool
	err      error
}

func fakeRecord() store.Subscriber {
	return store.Subscriber{SUPI: subTestSUPI, KSet: true, OPcSet: true, AMF: "8000", SQN: "000000000040"}
}

func (f *fakeSubscribers) ListSubscribers(context.Context) ([]store.Subscriber, error) {
	return []store.Subscriber{fakeRecord()}, f.err
}

func (f *fakeSubscribers) GetSubscriber(context.Context, string) (*store.Subscriber, error) {
	r := fakeRecord()
	return &r, f.err
}

func (f *fakeSubscribers) UpsertSubscriber(_ context.Context, s store.SubscriberWrite, preserveSQN bool) error {
	f.writes = append(f.writes, s)
	f.preserve = append(f.preserve, preserveSQN)
	return f.err
}

func (f *fakeSubscribers) DeleteSubscriber(context.Context, string) error { return f.err }

func subCall(t *testing.T, f *fakeSubscribers, method, path, body string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	NewRouter(Deps{Subscribers: f}, http.Dir(t.TempDir())).
		ServeHTTP(w, httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body)))
	assertNoKeyMaterial(t, method+" "+path, w.Body.String())
	return w.Code, w.Body.String()
}

func TestSubscriberRoutesNeverReturnKeys(t *testing.T) {
	const one = "/subscribers/" + subTestSUPI
	keys := `"k":"` + subTestK + `","opc":"` + subTestOPc + `"`
	routes := []struct {
		name, method, path, body string
		ok                       int
	}{
		{"list", http.MethodGet, "/subscribers", "", http.StatusOK},
		{"get", http.MethodGet, one, "", http.StatusOK},
		{"create", http.MethodPost, "/subscribers", `{"supi":"` + subTestSUPI + `",` + keys + `}`, http.StatusCreated},
		{"update", http.MethodPut, one, `{` + keys + `}`, http.StatusOK},
		{"delete", http.MethodDelete, one, "", http.StatusNoContent},
	}
	for _, r := range routes {
		t.Run(r.name, func(t *testing.T) {
			code, raw := subCall(t, &fakeSubscribers{}, r.method, r.path, r.body)
			if code != r.ok {
				t.Errorf("status %d, want %d: %s", code, r.ok, raw)
			}
			if r.method == http.MethodGet && !strings.Contains(raw, `"k_set":true,"opc_set":true`) {
				t.Errorf("answer does not say that the keys are set: %s", raw)
			}
			if code, _ := subCall(t, &fakeSubscribers{err: errors.New("store down")}, r.method, r.path, r.body); code != http.StatusInternalServerError {
				t.Errorf("store error: status %d", code)
			}
		})
	}
}

// The read type must not gain a key field: its JSON members are a fixed list.
func TestSubscriberReadMembers(t *testing.T) {
	rec := fakeRecord()
	rec.GPSIs = []string{"msisdn-490000008801"}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	want := []string{"ambr_dl", "ambr_ul", "amf", "gpsis", "k_set", "opc_set", "slices", "sqn", "supi"}
	if !slices.Equal(got, want) {
		t.Errorf("members %v, want %v", got, want)
	}
}

// Rejected bodies must not echo the key value they hold.
func TestSubscriberErrorsDoNotEchoKeys(t *testing.T) {
	bodies := map[string]string{
		"key too long":  `{"supi":"s","k":"` + subTestK + `00","opc":"` + subTestOPc + `"}`,
		"key not hex":   `{"supi":"s","k":"` + subTestK + `","opc":"` + subTestOPc + `x"}`,
		"key as object": `{"supi":"s","k":{"v":"` + subTestK + `"},"opc":"` + subTestOPc + `"}`,
		"cut JSON":      `{"supi":"s","k":"` + subTestK,
		"bad gpsi":      `{"supi":"s","k":"` + subTestK + `","opc":"` + subTestOPc + `","gpsis":["bad"]}`,
	}
	for name, body := range bodies {
		for method, path := range map[string]string{http.MethodPost: "/subscribers", http.MethodPut: "/subscribers/s"} {
			f := &fakeSubscribers{}
			if code, raw := subCall(t, f, method, path, body); code != http.StatusBadRequest {
				t.Errorf("%s %s: status %d: %s", method, name, code, raw)
			}
			if len(f.writes) != 0 {
				t.Errorf("%s %s: a refused body was written", method, name)
			}
		}
	}
}

func TestCreateSubscriberRequiresKeys(t *testing.T) {
	for _, keys := range []string{``, `,"k":"","opc":""`, `,"k":"` + subTestK + `"`, `,"opc":"` + subTestOPc + `"`} {
		f := &fakeSubscribers{}
		if code, _ := subCall(t, f, http.MethodPost, "/subscribers", `{"supi":"`+subTestSUPI+`"`+keys+`}`); code != http.StatusBadRequest {
			t.Errorf("create with keys %q: status %d, want 400", keys, code)
		}
		if len(f.writes) != 0 {
			t.Error("a create without both keys was written")
		}
	}
}

func TestUpdateSubscriberPassesKeysAndKeepsSQN(t *testing.T) {
	for _, tc := range []struct{ name, keys, k, opc string }{
		{"absent", ``, "", ""},
		{"empty", `"k":"","opc":"",`, "", ""},
		{"changed", `"k":"` + subTestK2 + `","opc":"` + subTestOPc2 + `",`, subTestK2, subTestOPc2},
	} {
		f := &fakeSubscribers{}
		code, _ := subCall(t, f, http.MethodPut, "/subscribers/"+subTestSUPI, `{`+tc.keys+`"amf":"8000","ambr_ul":5}`)
		if code != http.StatusOK || len(f.writes) != 1 {
			t.Fatalf("%s: status %d, writes %d", tc.name, code, len(f.writes))
		}
		w := f.writes[0]
		if w.K != tc.k || w.OPc != tc.opc || w.AMF != "8000" || w.SUPI != subTestSUPI || !f.preserve[0] {
			t.Errorf("%s: wrong write (k ok %v, opc ok %v, amf %q, preserveSQN %v)", tc.name, w.K == tc.k, w.OPc == tc.opc, w.AMF, f.preserve[0])
		}
	}
}

func TestUpdateUnknownSubscriber(t *testing.T) {
	if code, _ := subCall(t, &fakeSubscribers{err: store.ErrSubscriberNotFound}, http.MethodPut, "/subscribers/x", `{}`); code != http.StatusNotFound {
		t.Errorf("status %d, want 404", code)
	}
}
