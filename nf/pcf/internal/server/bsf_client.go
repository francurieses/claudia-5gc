// Package server implements the PCF SBI server and its SBI client stubs.
// This file provides the BSF client used by the PCF to register and deregister
// PCF bindings with the Binding Support Function over Nbsf_Management.
//
// Ref: TS 29.521 §5, TS 23.501 §6.2.16
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// BSFClient is the PCF's interface to the BSF for PCF binding management.
// All methods are fail-open: callers (handleCreateSmPolicy / handleDeleteSmPolicy)
// MUST NOT fail the SM policy operation when the BSF returns an error.
//
// Ref: TS 29.521 §5.2.2.2 (Register), §5.2.2.3 (Deregister)
type BSFClient interface {
	// RegisterBinding sends POST /nbsf-management/v1/pcfBindings with the given
	// PcfBindingRequest body. On success (201) it returns the bindingId parsed from
	// the Location header tail. On 403 it returns an empty bindingId and a
	// *BindingRejectedError: a bindingId in the 403 body is never adopted, since
	// deleting it later could remove another PCF's binding. Any other failure
	// returns a different error.
	//
	// Ref: TS 29.521 §4.2.2.2
	RegisterBinding(ctx context.Context, binding *PcfBindingRequest) (bindingID string, err error)

	// DeregisterBinding sends DELETE /nbsf-management/v1/pcfBindings/{bindingId}.
	// 204 No Content is success; 404 is treated as already-gone (no error).
	//
	// Ref: TS 29.521 §5.2.2.3
	DeregisterBinding(ctx context.Context, bindingID string) error
}

// PcfBindingRequest is the subset of TS 29.521 §5.6.2.2 PcfBinding sent by the PCF
// when registering a new binding. BindingID is not set by the requester; it is
// assigned and returned by the BSF.
//
// oapi: TS29521_Nbsf_Management.yaml#/components/schemas/PcfBinding
type PcfBindingRequest struct {
	// Supi is the UE Subscription Permanent Identifier. Optional.
	Supi string `json:"supi,omitempty"`
	// Gpsi is the Generic Public Subscription Identifier. Optional.
	Gpsi string `json:"gpsi,omitempty"`
	// Ipv4Addr is the UE IPv4 address. Conditional.
	// Ref: TS 29.521 §6.2.6
	Ipv4Addr string `json:"ipv4Addr,omitempty"`
	// Ipv6Prefix is the UE IPv6 prefix. Conditional.
	Ipv6Prefix string `json:"ipv6Prefix,omitempty"`
	// Dnn is the Data Network Name of the PDU session. Mandatory.
	Dnn string `json:"dnn"`
	// Snssai is the S-NSSAI of the PDU session. Mandatory.
	Snssai PcfBindingSnssai `json:"snssai"`
	// PcfFqdn is the FQDN of this PCF. Conditional (pcfFqdn or pcfIpEndPoints).
	// Ref: TS 29.521 §5.6.2.2
	PcfFqdn string `json:"pcfFqdn,omitempty"`
	// PcfIpEndPoints carries the port (and address, when specific) of the PCF
	// SBI. Conditional; sent under the rel19 profile only.
	// Ref: TS 29.521 §5.6.2.2
	PcfIpEndPoints []PcfBindingIpEndPoint `json:"pcfIpEndPoints,omitempty"`
	// PcfId is the NF instance ID of this PCF. Optional.
	PcfId string `json:"pcfId,omitempty"`
	// RecoveryTime is the start time of this PCF instance (DateTime), used by
	// the BSF to detect a restart; sent under the rel19 profile only.
	// Ref: TS 29.521 §5.6.2.2, TS 23.527 §6.4.2 step 4
	RecoveryTime string `json:"recoveryTime,omitempty"`
}

// causeExistingBindingInfoFound is assumed when a 403 register response carries
// no cause. Ref: TS 29.521 §4.2.2.2
const causeExistingBindingInfoFound = "EXISTING_BINDING_INFO_FOUND"

// BindingRejectedError reports a 403 answer to Nbsf_Management_Register: the
// BSF kept its existing binding and created none for this request.
// Ref: TS 29.521 §4.2.2.2
type BindingRejectedError struct {
	// Cause is the ProblemDetails cause of the response.
	Cause string
}

// Error implements error.
func (e *BindingRejectedError) Error() string {
	return "pcf: bsf register: 403 " + e.Cause
}

// PcfBindingIpEndPoint is the subset of the IpEndPoint type used in
// PcfBinding.pcfIpEndPoints.
// Ref: TS 29.510 §6.1.6.2.5
//
// oapi: TS29510_Nnrf_NFManagement.yaml#/components/schemas/IpEndPoint
type PcfBindingIpEndPoint struct {
	Ipv4Address string `json:"ipv4Address,omitempty"`
	Ipv6Address string `json:"ipv6Address,omitempty"`
	Port        int    `json:"port,omitempty"`
}

// pcfIPEndPoints builds pcfIpEndPoints from sbi.address and sbi.fqdn. It
// returns at most one entry, since https entries must not carry different ports
// (TS 29.510 §6.1.6.2.5 NOTE 5). It returns nil when the address has no
// numeric port 1..65535, or when there is neither an FQDN nor a specified IP
// literal to use the port with (NOTE 3). An unspecified address (0.0.0.0, ::)
// is never advertised.
func pcfIPEndPoints(address, fqdn string) []PcfBindingIpEndPoint {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil
	}
	ep := PcfBindingIpEndPoint{Port: int(port)}
	// A host name does not parse; a zoned (link-local) address is of no use to a peer.
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		switch ip = ip.Unmap(); {
		case ip.IsUnspecified():
		case ip.Is4():
			ep.Ipv4Address = ip.String()
		default:
			ep.Ipv6Address = ip.String()
		}
	}
	if fqdn == "" && ep.Ipv4Address == "" && ep.Ipv6Address == "" {
		return nil
	}
	return []PcfBindingIpEndPoint{ep}
}

// PcfBindingSnssai is the S-NSSAI (Slice/Service Type + optional Slice Differentiator)
// used within a PcfBindingRequest. Mirrors store.Snssai but lives in the server package
// to avoid an import cycle.
// Ref: TS 29.571 §5.4.4
//
// oapi: TS29571_CommonData.yaml#/components/schemas/Snssai
type PcfBindingSnssai struct {
	Sst int    `json:"sst"`
	Sd  string `json:"sd,omitempty"`
}

// HTTPBSFClient is the concrete implementation of BSFClient that sends requests
// over mTLS HTTP/2 to the BSF.
type HTTPBSFClient struct {
	// BaseURL is the BSF API root, e.g. "https://bsf:8010".
	BaseURL string
	// Client is an HTTP/2-capable (mTLS) http.Client shared with other SBI calls.
	Client *http.Client
	// Logger is the PCF's structured logger for Nbsf-direction log lines.
	Logger *slog.Logger
	// PcfFqdn is the PCF's own SBI FQDN, injected into every registered binding
	// so that consumers can discover and reach this PCF. Ref: TS 29.521 §6.2.6.
	PcfFqdn string
	// PcfId is the NF instance ID of this PCF for NRF correlation.
	PcfId string
}

// RegisterBinding implements BSFClient. Sends POST /nbsf-management/v1/pcfBindings.
// Returns the bindingId on success. A 403 returns an empty bindingId and a
// *BindingRejectedError; any network / parse error is returned too, so that the
// caller can log-and-continue (fail-open).
//
// Ref: TS 29.521 §4.2.2.2
func (c *HTTPBSFClient) RegisterBinding(ctx context.Context, binding *PcfBindingRequest) (string, error) {
	body, err := json.Marshal(binding)
	if err != nil {
		return "", fmt.Errorf("pcf: bsf register: marshal binding: %w", err)
	}

	url := c.BaseURL + "/nbsf-management/v1/pcfBindings"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("pcf: bsf register: new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.Client.Do(req)
	if err != nil {
		return "", fmt.Errorf("pcf: bsf register: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusCreated:
		// Prefer the Location header tail as the bindingId.
		if loc := resp.Header.Get("Location"); loc != "" {
			parts := strings.Split(strings.TrimRight(loc, "/"), "/")
			if id := parts[len(parts)-1]; id != "" {
				return id, nil
			}
		}
		// Fallback: parse bindingId from the response body.
		var respBody struct {
			BindingID string `json:"bindingId"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&respBody); err == nil && respBody.BindingID != "" {
			return respBody.BindingID, nil
		}
		return "", fmt.Errorf("pcf: bsf register: 201 but no bindingId in Location or body")

	case http.StatusForbidden:
		// Only the cause is read; a bindingId in the body is ignored.
		// Ref: TS 29.521 §4.2.2.2
		var problem struct {
			Cause string `json:"cause"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil || problem.Cause == "" {
			problem.Cause = causeExistingBindingInfoFound
		}
		return "", &BindingRejectedError{Cause: problem.Cause}

	default:
		return "", fmt.Errorf("pcf: bsf register: unexpected status %d", resp.StatusCode)
	}
}

// DeregisterBinding implements BSFClient. Sends DELETE /nbsf-management/v1/pcfBindings/{bindingId}.
// 204 No Content is success; 404 is treated as already-gone (benign). Any other
// error is returned so the caller can log-and-continue.
//
// Ref: TS 29.521 §5.2.2.3
func (c *HTTPBSFClient) DeregisterBinding(ctx context.Context, bindingID string) error {
	url := c.BaseURL + "/nbsf-management/v1/pcfBindings/" + bindingID
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return fmt.Errorf("pcf: bsf deregister: new request: %w", err)
	}

	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("pcf: bsf deregister: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		// Binding already gone — treat as success (idempotent deregister).
		// Ref: TS 29.521 §5.2.2.3.4
		return nil
	default:
		return fmt.Errorf("pcf: bsf deregister: unexpected status %d", resp.StatusCode)
	}
}
