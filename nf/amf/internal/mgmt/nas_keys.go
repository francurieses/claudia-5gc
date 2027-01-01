package mgmt

// nas_keys.go - dev-only export of the NAS keys for Wireshark decryption on the
// unauthenticated mgmt port. Off unless explicitly switched on. Ref: TS 33.501 §6.2.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"

	"github.com/francurieses/claudia-5gc/shared/logging"
)

// EnvExposeNASKeys is the environment override of security.expose_nas_keys.
const EnvExposeNASKeys = "AMF_EXPOSE_NAS_KEYS"

const (
	// nasKeysProcedure is the canonical procedure name of the key export logs.
	nasKeysProcedure = "NASKeyExport"
	// nasKeysSpecRef points to the 5G key hierarchy.
	nasKeysSpecRef = "TS 33.501 §6.2"
)

// ResolveExposeNASKeys applies the AMF_EXPOSE_NAS_KEYS override to the YAML
// value. Empty means off; anything strconv.ParseBool rejects is an error, so a
// typo never enables the export.
func ResolveExposeNASKeys(yamlValue string) (bool, error) {
	source, v := "security.expose_nas_keys", yamlValue
	if env := os.Getenv(EnvExposeNASKeys); env != "" {
		source, v = EnvExposeNASKeys, env
	}
	if v == "" {
		return false, nil
	}
	enabled, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("amf: %s %q invalid (want a boolean): %w", source, v, err)
	}
	return enabled, nil
}

// nasKeysResponse is the body of GET .../nas-keys.
//
// oapi: none O&M API on the plain-HTTP mgmt port :9002, not SBI
type nasKeysResponse struct {
	CipherAlgID   byte   `json:"cipher_alg_id"`
	CipherAlgName string `json:"cipher_alg_name"`
	KNASencHex    string `json:"k_nasenc_hex"`
	KNASintHex    string `json:"k_nasint_hex"`
	NASDLCount    uint32 `json:"nas_dl_count"`
	NASULCount    uint32 `json:"nas_ul_count"`
	SUPI          string `json:"supi"`
	WiresharkHint string `json:"wireshark_hint"`
}

var cipherAlgNames = map[byte]string{0: "NEA0 (null)", 1: "NEA1 (SNOW3G)", 2: "NEA2 (AES-CTR)", 3: "NEA3 (ZUC)"}

// RegisterNASKeys registers GET /amf/v1/ue-contexts/{supi}/nas-keys when enabled.
// When disabled it registers nothing, so the path is as unknown as any other.
// Responses: 200, 404 unknown UE, 409 no active security context. Key values are
// never logged.
func RegisterNASKeys(mux *http.ServeMux, ues UELookup, enabled bool, logger *slog.Logger) {
	if !enabled {
		return
	}
	logger.Warn("NAS key export ENABLED ("+EnvExposeNASKeys+" / security.expose_nas_keys): "+
		"NAS keys are readable without authentication on the management port (debug only)",
		"nf", "AMF", "procedure", nasKeysProcedure, "interface", "OAM", "spec_ref", nasKeysSpecRef)

	mux.HandleFunc("GET /amf/v1/ue-contexts/{supi}/nas-keys", func(w http.ResponseWriter, r *http.Request) {
		supi := r.PathValue("supi")
		ctx := logging.WithCorrelationID(r.Context(), r.Header.Get(correlationHeader))
		ctx = logging.WithSUPI(ctx, supi)
		l := logging.NewProcedureLogger(ctx, logger, nasKeysProcedure)
		logRead := func(result string, code int) {
			l.WarnContext(ctx, "NAS keys read", "nf", "AMF", "interface", "OAM", "direction", "IN",
				"spec_ref", nasKeysSpecRef, "result", result, "http_status", code)
		}
		reject := func(code int, msg string) {
			logRead("REJECT", code)
			http.Error(w, msg, code)
		}
		w.Header().Set("Cache-Control", "no-store")

		ue, found := ues.GetBySUPI(supi)
		if !found {
			reject(http.StatusNotFound, "UE not found")
			return
		}
		ue.Lock()
		sc := ue.SecurityCtx
		kEnc, kInt := bytes.Clone(sc.KNASenc), bytes.Clone(sc.KNASint)
		ue.Unlock()
		if !sc.Active {
			reject(http.StatusConflict, "no active security context for this UE")
			return
		}
		logRead("OK", http.StatusOK)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nasKeysResponse{
			SUPI:          supi,
			CipherAlgID:   sc.CipheringAlgID,
			CipherAlgName: cipherAlgNames[sc.CipheringAlgID],
			KNASencHex:    hex.EncodeToString(kEnc),
			KNASintHex:    hex.EncodeToString(kInt),
			NASDLCount:    sc.DownlinkCount,
			NASULCount:    sc.UplinkCount,
			WiresharkHint: "Edit → Preferences → Protocols → NAS-5GS → enter k_nasenc_hex as the NAS Encryption Key",
		})
	})
}
