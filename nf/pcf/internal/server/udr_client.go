package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"

	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
	"github.com/francurieses/claudia-5gc/shared/types"
)

// UDRClient is the PCF's interface to the UDR for policy data retrieval.
// Ref: TS 29.504 §5.2.2 (Nudr_DataRepository); TS 29.519 §5.2.4, §5.2.5
// (policy-data resources)
type UDRClient interface {
	// GetPolicySubscription returns URSP rules for a SUPI (TS 29.519 §5.2.4).
	// Returns nil, nil when no per-subscriber override exists.
	GetPolicySubscription(ctx context.Context, supi string) (*types.PolicySubscription, error)

	// GetSmPolicyData returns the subscriber's SM policy data (per-S-NSSAI/DNN
	// authorized QoS). Returns nil, nil when none is provisioned. TS 29.519
	// §5.2.5, data type §5.4.2.5.
	GetSmPolicyData(ctx context.Context, supi string) (*types.SmPolicyData, error)
	// PutSmPolicyData persists the subscriber's SM policy data through Nudr_DR.
	PutSmPolicyData(ctx context.Context, data *types.SmPolicyData) error
}

// HTTPUDRClient calls the UDR over mTLS HTTP/2.
type HTTPUDRClient struct {
	baseURL string
	client  *http.Client

	// profile and logger drive the supportedFeatures negotiation
	// (udr_features.go); a nil profile is Rel-17 and sends nothing.
	profile *capability.Profile
	logger  *slog.Logger
	cat     *features.Catalog
}

// NewHTTPUDRClient constructs a client pointing at the given UDR base URL.
// client must be an HTTP/2-enabled TLS client (e.g. from shared/sbi).
func NewHTTPUDRClient(baseURL string, client *http.Client) *HTTPUDRClient {
	return &HTTPUDRClient{baseURL: baseURL, client: client}
}

// suppFeatQuery renders the optional supp-feat query parameter ("" when the
// profile offers nothing, so the legacy URL stays byte-identical).
func suppFeatQuery(offer string) string {
	if offer == "" {
		return ""
	}
	return "?" + url.Values{udrQuerySuppFeat: {offer}}.Encode()
}

const (
	// udrPolicyDataRoot is the policy-data root of Nudr_DataRepository.
	udrPolicyDataRoot = "/nudr-dr/v2/policy-data/"
	// udrResUEPolicySet is the UEPolicySet resource (TS 29.519 §5.2.4).
	udrResUEPolicySet = "ue-policy-set"
	// udrResSMData is the SessionManagementPolicyData resource (TS 29.519 §5.2.5).
	udrResSMData = "sm-data"
	// udrProblemMediaType marks an application error from a UDR that knows
	// the route (TS 29.500 §5.2.7).
	udrProblemMediaType = "application/problem+json"
	// udrMaxDrainBytes bounds the read of a discarded response body.
	udrMaxDrainBytes = 4 << 10
)

// doPolicyData sends one policy-data request on the path of the TS 29.519
// OpenAPI (policy-data/ues/{ueId}/{resource}, identical in Rel-17 and Rel-19).
//
// Rolling upgrade: a 404 that is not application/problem+json means an old UDR
// without that route, so the request is repeated once on the deprecated path
// without the "ues" segment. Nothing is cached between requests. query is ""
// or starts with "?"; body is nil for GET. The caller closes the returned body.
func (c *HTTPUDRClient) doPolicyData(ctx context.Context, method, supi, resource, query string, body []byte) (*http.Response, error) {
	ueID := url.PathEscape(supi)
	send := func(prefix string) (*http.Response, error) {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+udrPolicyDataRoot+prefix+ueID+"/"+resource+query, rd)
		if err != nil {
			return nil, fmt.Errorf("new request: %w", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		return c.client.Do(req)
	}

	resp, err := send("ues/")
	if err != nil || !unknownRoute(resp) {
		return resp, err
	}
	// Best effort drain so the connection can be reused; the body is discarded.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, udrMaxDrainBytes))
	_ = resp.Body.Close()
	c.logLegacyFallback(ctx, method, supi, resource)
	return send("")
}

// unknownRoute reports a 404 that does not come from a UDR resource handler.
func unknownRoute(resp *http.Response) bool {
	if resp.StatusCode != http.StatusNotFound {
		return false
	}
	// A missing or unparsable Content-Type leaves mt empty or partial.
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return mt != udrProblemMediaType
}

// logLegacyFallback records the repeat on the deprecated policy-data path. The
// configured logger already carries "nf".
func (c *HTTPUDRClient) logLegacyFallback(ctx context.Context, method, supi, resource string) {
	base := c.logger
	if base == nil {
		base = slog.Default().With("nf", "PCF")
	}
	specRef := "TS 29.519 §5.2.5"
	if resource == udrResUEPolicySet {
		specRef = "TS 29.519 §5.2.4"
	}
	logging.NewProcedureLogger(logging.WithSUPI(ctx, supi), base, "PolicyDataAccess").WarnContext(ctx,
		"UDR does not serve the policy-data/ues path, repeating on the deprecated path",
		"interface", "N36", "direction", "OUT", "spec_ref", specRef,
		"method", method, "resource", resource)
}

func (c *HTTPUDRClient) GetPolicySubscription(ctx context.Context, supi string) (*types.PolicySubscription, error) {
	offer := c.offer()
	resp, err := c.doPolicyData(ctx, http.MethodGet, supi, udrResUEPolicySet, suppFeatQuery(offer), nil)
	if err != nil {
		return nil, fmt.Errorf("pcf: udr client: GET policy: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pcf: udr client: unexpected status %d", resp.StatusCode)
	}

	// UePolicySet.suppFeat is read next to the subscription (TS 29.519).
	var body struct {
		types.PolicySubscription
		SuppFeat json.RawMessage `json:"suppFeat"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("pcf: udr client: decode policy: %w", err)
	}
	c.negotiate(ctx, supi, offer, body.SuppFeat)
	return &body.PolicySubscription, nil
}

func (c *HTTPUDRClient) GetSmPolicyData(ctx context.Context, supi string) (*types.SmPolicyData, error) {
	offer := c.offer()
	resp, err := c.doPolicyData(ctx, http.MethodGet, supi, udrResSMData, suppFeatQuery(offer), nil)
	if err != nil {
		return nil, fmt.Errorf("pcf: udr client: GET sm-data: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pcf: udr client: unexpected status %d", resp.StatusCode)
	}

	// SmPolicyData.suppFeat is read next to the data (TS 29.519).
	var body struct {
		types.SmPolicyData
		SuppFeat json.RawMessage `json:"suppFeat"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("pcf: udr client: decode sm-data: %w", err)
	}
	c.negotiate(ctx, supi, offer, body.SuppFeat)
	return &body.SmPolicyData, nil
}

func (c *HTTPUDRClient) PutSmPolicyData(ctx context.Context, data *types.SmPolicyData) error {
	body, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("pcf: udr client: marshal sm-data: %w", err)
	}
	resp, err := c.doPolicyData(ctx, http.MethodPut, data.SUPI, udrResSMData, "", body)
	if err != nil {
		return fmt.Errorf("pcf: udr client: PUT sm-data: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pcf: udr client: PUT sm-data unexpected status %d", resp.StatusCode)
	}
	return nil
}
