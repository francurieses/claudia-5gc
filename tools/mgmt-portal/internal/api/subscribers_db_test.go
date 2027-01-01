package api

// Subscriber routes against a real PostgreSQL. The tests need PORTAL_TEST_DSN
// (a throw-away database, never the one of a running core) and are skipped
// without it. Each test works in its own schema, dropped at the end.
//
//	docker run -d --rm --name portal-test-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:16-alpine
//	PORTAL_TEST_DSN='postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable' go test ./internal/api/...

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/francurieses/claudia-5gc/tools/mgmt-portal/internal/store"
)

// Made-up key material: no real subscriber uses these values.
const (
	subTestSUPI = "imsi-001010000008801"
	subTestK    = "a1a2a3a4a5a6a7a8b1b2b3b4b5b6b7b8"
	subTestOPc  = "c1c2c3c4c5c6c7c8d1d2d3d4d5d6d7d8"
	subTestK2   = "0f0e0d0c0b0a09080706050403020100"
	subTestOPc2 = "1f1e1d1c1b1a19181716151413121110"
)

// subTestDDL mirrors the columns the portal uses (nf/udr/internal/store/migrations).
const subTestDDL = `
CREATE TABLE subscription_auth (
  supi TEXT PRIMARY KEY, authentication_method TEXT NOT NULL, enc_permanent_key TEXT NOT NULL,
  protection_parameter_id TEXT NOT NULL DEFAULT '', sqn TEXT NOT NULL, sqn_scheme TEXT NOT NULL,
  amf TEXT NOT NULL, algorithm_id TEXT NOT NULL, enc_opc_key TEXT NOT NULL DEFAULT '', enc_topc_key TEXT NOT NULL DEFAULT '');
CREATE TABLE subscription_am (
  supi TEXT PRIMARY KEY, gpsis JSONB NOT NULL DEFAULT '[]', snssais JSONB NOT NULL DEFAULT '[]',
  subscribed_ue_ambr_uplink BIGINT NOT NULL DEFAULT 0, subscribed_ue_ambr_downlink BIGINT NOT NULL DEFAULT 0);
CREATE TABLE subscription_smf (supi TEXT);
CREATE TABLE subscription_sm (supi TEXT);
CREATE TABLE subscription_sm_policy (supi TEXT);
CREATE TABLE subscription_policy (supi TEXT);
CREATE TABLE amf_ue_contexts (supi TEXT);
CREATE TABLE smf_sessions (supi TEXT);`

type subDB struct {
	t    *testing.T
	pool *pgxpool.Pool
	h    http.Handler
}

func newSubDB(t *testing.T) *subDB {
	t.Helper()
	dsn := os.Getenv("PORTAL_TEST_DSN")
	if dsn == "" {
		t.Skip("PORTAL_TEST_DSN not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("portal_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	st, err := store.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, subTestDDL); err != nil {
		t.Fatal(err)
	}
	return &subDB{t: t, pool: pool, h: NewRouter(Deps{Store: st}, http.Dir(t.TempDir()))}
}

// call sends one request and fails the test when the raw answer holds key material.
func (s *subDB) call(method, path, body string, want int) string {
	s.t.Helper()
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body)))
	raw := w.Body.String()
	if w.Code != want {
		s.t.Errorf("%s %s: status %d, want %d: %s", method, path, w.Code, want, raw)
	}
	assertNoKeyMaterial(s.t, method+" "+path, raw)
	return raw
}

func (s *subDB) row() (k, opc, amf, sqn string, ambrDL int64) {
	s.t.Helper()
	err := s.pool.QueryRow(context.Background(), `
		SELECT a.enc_permanent_key, a.enc_opc_key, a.amf, a.sqn, m.subscribed_ue_ambr_downlink
		FROM subscription_auth a JOIN subscription_am m USING (supi) WHERE supi = $1`, subTestSUPI).
		Scan(&k, &opc, &amf, &sqn, &ambrDL)
	if err != nil {
		s.t.Fatal(err)
	}
	return
}

func (s *subDB) create() {
	s.t.Helper()
	s.call(http.MethodPost, "/subscribers", `{"supi":"`+subTestSUPI+`","k":"`+subTestK+`","opc":"`+subTestOPc+
		`","amf":"8000","sqn":"000000000040","slices":[{"sst":1,"sd":"000001","dnn":"internet"}],"ambr_ul":1000,"ambr_dl":2000}`,
		http.StatusCreated)
}

// assertNoKeyMaterial checks the raw text of an answer: no key value and no key member.
func assertNoKeyMaterial(t *testing.T, what, raw string) {
	t.Helper()
	low := strings.ToLower(raw)
	for _, v := range []string{subTestK, subTestOPc, subTestK2, subTestOPc2} {
		if strings.Contains(low, v) {
			t.Errorf("%s: answer holds a key value", what)
		}
	}
	for _, m := range []string{`"k":`, `"opc":`, `"op":`} {
		if strings.Contains(low, m) {
			t.Errorf("%s: answer has a %s member", what, m)
		}
	}
}

func TestSubscriberRoutesNeverReturnKeysDB(t *testing.T) {
	s := newSubDB(t)
	s.create()
	list := s.call(http.MethodGet, "/subscribers", "", http.StatusOK)
	one := s.call(http.MethodGet, "/subscribers/"+subTestSUPI, "", http.StatusOK)
	for _, raw := range []string{list, one} {
		for _, w := range []string{`"k_set":true`, `"opc_set":true`, `"amf":"8000"`, `"sqn":"000000000040"`} {
			if !strings.Contains(raw, w) {
				t.Errorf("answer lacks %s: %s", w, raw)
			}
		}
	}
	s.call(http.MethodDelete, "/subscribers/"+subTestSUPI, "", http.StatusNoContent)
	s.call(http.MethodGet, "/subscribers/"+subTestSUPI, "", http.StatusNotFound)
}

func TestUpdateSubscriberKeysDB(t *testing.T) {
	const rest = `"amf":"8000","sqn":"000000000001","slices":[{"sst":1,"sd":"000001"}],"ambr_ul":1000,"ambr_dl":7000`
	tests := []struct {
		name, keys   string
		status       int
		wantK, wantO string
		wantDL       int64
	}{
		{"absent", ``, 200, subTestK, subTestOPc, 7000},
		{"empty", `"k":"","opc":"",`, 200, subTestK, subTestOPc, 7000},
		{"null", `"k":null,"opc":null,`, 200, subTestK, subTestOPc, 7000},
		{"both changed", `"k":"` + subTestK2 + `","opc":"` + subTestOPc2 + `",`, 200, subTestK2, subTestOPc2, 7000},
		{"only k changed", `"k":"` + subTestK2 + `","opc":"",`, 200, subTestK2, subTestOPc, 7000},
		{"only opc changed", `"opc":"` + subTestOPc2 + `",`, 200, subTestK, subTestOPc2, 7000},
		{"short k", `"k":"` + subTestK2[:30] + `","opc":"` + subTestOPc2 + `",`, 400, subTestK, subTestOPc, 2000},
		{"non-hex opc", `"opc":"zz` + subTestOPc2[2:] + `",`, 400, subTestK, subTestOPc, 2000},
		{"blank k", `"k":"   ",`, 400, subTestK, subTestOPc, 2000},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newSubDB(t)
			s.create()
			s.call(http.MethodPut, "/subscribers/"+subTestSUPI, "{"+tc.keys+rest+"}", tc.status)
			k, opc, amf, sqn, dl := s.row()
			if k != tc.wantK || opc != tc.wantO {
				t.Errorf("stored keys: k as wanted=%v, opc as wanted=%v", k == tc.wantK, opc == tc.wantO)
			}
			if amf != "8000" || sqn != "000000000040" {
				t.Errorf("amf %q sqn %q: the SQN of the database must be kept", amf, sqn)
			}
			if dl != tc.wantDL {
				t.Errorf("ambr_dl = %d, want %d", dl, tc.wantDL)
			}
		})
	}
}

// A body with neither keys nor amf keeps the stored authentication data.
func TestUpdateSubscriberWithoutAuthFieldsDB(t *testing.T) {
	s := newSubDB(t)
	s.create()
	s.call(http.MethodPut, "/subscribers/"+subTestSUPI, `{"ambr_ul":1000,"ambr_dl":7000}`, http.StatusOK)
	k, opc, amf, sqn, dl := s.row()
	if k != subTestK || opc != subTestOPc || amf != "8000" || sqn != "000000000040" || dl != 7000 {
		t.Errorf("k kept=%v opc kept=%v amf=%q sqn=%q ambr_dl=%d", k == subTestK, opc == subTestOPc, amf, sqn, dl)
	}
}

// A PUT without keys must not create a subscriber with empty key material.
func TestUpdateUnknownSubscriberWithoutKeysDB(t *testing.T) {
	s := newSubDB(t)
	s.call(http.MethodPut, "/subscribers/"+subTestSUPI, `{"amf":"8000","ambr_ul":1,"ambr_dl":1}`, http.StatusNotFound)
	var n int
	if err := s.pool.QueryRow(context.Background(),
		`SELECT (SELECT count(*) FROM subscription_auth) + (SELECT count(*) FROM subscription_am)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d row(s) written for an unknown subscriber", n)
	}
}
