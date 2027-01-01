// ue_policy_namf.go is the Namf_Communication consumer of the UE policy
// delivery: NRF discovery of the serving AMF, N1N2MessageSubscribe,
// N1N2MessageUnSubscribe and N1N2MessageTransfer (multipart/related).
// Ref: TS 29.518 §5.2.2.3, TS 29.510 §5.3.2.2.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nrf"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

const (
	namfRequestTimeout = 10 * time.Second // bound of one NRF or AMF request
	maxNamfBody        = 64 << 10         // bound of an AMF response body

	serviceNamfComm   = "namf-comm"
	n1ClassUPDP       = "UPDP"
	contentType5GNAS  = "application/vnd.3gpp.5gnas"
	n1ContentID       = "n1msg"
	queryTargetNFInst = "target-nf-instance-id" // TS 29.510 §6.2.3.2.3.1
)

// NFDiscoverer is the Nnrf_NFDiscovery operation the PCF uses; *nrf.Client
// implements it.
type NFDiscoverer interface {
	Discover(ctx context.Context, q nrf.DiscoveryQuery) (*nrf.SearchResult, error)
}

// ueN1N2SubscriptionCreateData is the N1N2MessageSubscribe request.
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/UeN1N2InfoSubscriptionCreateData
type ueN1N2SubscriptionCreateData struct {
	N1MessageClass      string `json:"n1MessageClass"`
	N1NotifyCallbackURI string `json:"n1NotifyCallbackUri"`
}

// ueN1N2SubscriptionCreatedData is the N1N2MessageSubscribe response.
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/UeN1N2InfoSubscriptionCreatedData
type ueN1N2SubscriptionCreatedData struct {
	N1N2NotifySubscriptionID string `json:"n1n2NotifySubscriptionId"`
}

// refToBinaryData references a binary part of a multipart message.
//
// oapi: TS29571_CommonData.yaml#/components/schemas/RefToBinaryData
type refToBinaryData struct {
	ContentID string `json:"contentId"`
}

// n1MessageContainer describes the N1 binary part.
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/N1MessageContainer
type n1MessageContainer struct {
	N1MessageClass   string          `json:"n1MessageClass"`
	N1MessageContent refToBinaryData `json:"n1MessageContent"`
}

// n1n2MessageTransferReqData is the JSON part of N1N2MessageTransfer.
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/N1N2MessageTransferReqData
type n1n2MessageTransferReqData struct {
	N1MessageContainer     n1MessageContainer `json:"n1MessageContainer"`
	N1N2FailureTxfNotifURI string             `json:"n1n2FailureTxfNotifURI"`
}

// n1n2MessageTransferError covers N1N2MessageTransferError and a plain
// ProblemDetails (top-level cause).
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/N1N2MessageTransferError
type n1n2MessageTransferError struct {
	Error struct {
		Cause string `json:"cause"`
	} `json:"error"`
	ErrInfo struct {
		RetryAfter uint32 `json:"retryAfter"`
	} `json:"errInfo"`
	Cause string `json:"cause"`
}

// transferResult is the outcome of an answered N1N2MessageTransfer.
type transferResult struct {
	status     int
	location   string
	problem    string
	retryAfter time.Duration
}

func (r transferResult) cause() string {
	if r.problem != "" {
		return r.problem
	}
	return "HTTP_" + strconv.Itoa(r.status)
}

func ueContextPath(supi string) string {
	return "/namf-comm/v1/ue-contexts/" + url.PathEscape(supi) + "/n1-n2-messages"
}

// resolveAMF returns the apiRoot of the namf-comm service of the AMF instance.
// The profile is selected by nfInstanceId: an NRF may ignore the
// target-nf-instance-id parameter. Ref: TS 29.525 §4.2.2.1 NOTE 10.
func (e *uePolicyEngine) resolveAMF(ctx context.Context, amfID string) (string, error) {
	if e.disc == nil || e.client == nil {
		return "", errors.New("pcf: discover AMF: NRF discovery not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, namfRequestTimeout)
	defer cancel()
	res, err := e.disc.Discover(ctx, nrf.DiscoveryQuery{
		TargetNFType:    "AMF",
		RequesterNFType: "PCF",
		ServiceNames:    []string{serviceNamfComm},
		Extra:           url.Values{queryTargetNFInst: {amfID}},
	})
	if err != nil {
		return "", fmt.Errorf("pcf: discover AMF: %w", err)
	}
	for _, p := range res.NFInstances {
		if p.NFInstanceID != amfID {
			continue
		}
		if root := amfAPIRoot(p); root != "" {
			return root, nil
		}
		return "", fmt.Errorf("pcf: discover AMF %s: profile has no %s address", amfID, serviceNamfComm)
	}
	return "", fmt.Errorf("pcf: discover AMF %s: not found", amfID)
}

// amfAPIRoot builds the apiRoot of the namf-comm service of a profile: service
// FQDN, else NF FQDN, else IP endpoint, else NF IPv4 address; port of the IP
// endpoint; optional apiPrefix. SBI is always https (mTLS). "" = no address.
// Ref: TS 29.510 §6.1.6.2.2, §6.1.6.2.3.
func amfAPIRoot(p nrf.NFProfile) string {
	for _, svc := range p.NFServices {
		if svc.ServiceName != serviceNamfComm {
			continue
		}
		var host, ip, prefix string
		var port int
		_ = json.Unmarshal(svc.Extra["fqdn"], &host) // absent: stays ""
		_ = json.Unmarshal(svc.Extra["apiPrefix"], &prefix)
		if len(svc.IPEndpoints) > 0 {
			ip, port = svc.IPEndpoints[0].IPv4Address, svc.IPEndpoints[0].Port
		}
		if host == "" {
			host = p.FQDN
		}
		if host == "" {
			host = ip
		}
		if host == "" && len(p.IPv4Addresses) > 0 {
			host = p.IPv4Addresses[0]
		}
		if host == "" {
			return ""
		}
		if port != 0 {
			host = net.JoinHostPort(host, strconv.Itoa(port))
		}
		if prefix = strings.Trim(prefix, "/"); prefix != "" {
			prefix = "/" + prefix
		}
		return "https://" + host + prefix
	}
	return ""
}

// do sends one request to the AMF and returns the status, headers and body.
func (e *uePolicyEngine) do(ctx context.Context, method, target, contentType string, body []byte) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, namfRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("pcf: namf request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if id := logging.CorrelationID(ctx); id != "" {
		req.Header.Set("X-Correlation-Id", id)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("pcf: namf request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNamfBody))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("pcf: namf response: %w", err)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

// postSubscription performs N1N2MessageSubscribe and returns the subscription
// id. Ref: TS 29.518 §5.2.2.3.3.1.
func (e *uePolicyEngine) postSubscription(ctx context.Context, root, supi, n1URI string) (string, error) {
	body, err := json.Marshal(ueN1N2SubscriptionCreateData{N1MessageClass: n1ClassUPDP, N1NotifyCallbackURI: n1URI})
	if err != nil {
		return "", fmt.Errorf("pcf: subscribe: %w", err)
	}
	status, _, raw, err := e.do(ctx, http.MethodPost, root+ueContextPath(supi)+"/subscriptions", "application/json", body)
	if err != nil {
		return "", fmt.Errorf("pcf: subscribe: %w", err)
	}
	if status != http.StatusCreated {
		return "", fmt.Errorf("pcf: subscribe: unexpected status %d", status)
	}
	var out ueN1N2SubscriptionCreatedData
	if err := json.Unmarshal(raw, &out); err != nil || out.N1N2NotifySubscriptionID == "" {
		return "", errors.New("pcf: subscribe: no n1n2NotifySubscriptionId in the response")
	}
	return out.N1N2NotifySubscriptionID, nil
}

// unsubscribe performs N1N2MessageUnSubscribe, best effort: the AMF drops the
// subscription with the UE context anyway. Ref: TS 29.518 §5.2.2.3.4.1.
func (e *uePolicyEngine) unsubscribe(supi, corrID, uri string) {
	if e.client == nil {
		return
	}
	l := e.log(supi, corrID, 0, dirOut, specUEPolicyUnsub)
	status, _, _, err := e.do(logging.WithCorrelationID(e.ctx, corrID), http.MethodDelete, uri, "", nil)
	switch {
	case err != nil:
		l.Warn("N1N2MessageUnSubscribe failed", "error", err, "result", "FAILURE")
	case status != http.StatusNoContent && status != http.StatusNotFound:
		l.Warn("N1N2MessageUnSubscribe failed", "status", status, "result", "FAILURE")
	default:
		l.Info("N1N2MessageUnSubscribe done", "result", "OK")
	}
}

// transfer performs N1N2MessageTransfer of the UE policy container. An error
// means no answer was received. Ref: TS 29.518 §5.2.2.3.1.
func (e *uePolicyEngine) transfer(ctx context.Context, root, supi, failureURI string, container []byte) (transferResult, error) {
	meta, err := json.Marshal(n1n2MessageTransferReqData{
		N1MessageContainer: n1MessageContainer{
			N1MessageClass: n1ClassUPDP, N1MessageContent: refToBinaryData{ContentID: n1ContentID}},
		N1N2FailureTxfNotifURI: failureURI,
	})
	if err != nil {
		return transferResult{}, fmt.Errorf("pcf: transfer: %w", err)
	}
	contentType, body, err := sbi.EncodeRelated("", []sbi.RelatedPart{
		{ContentType: "application/json", Body: meta},
		{ContentType: contentType5GNAS, ContentID: n1ContentID, Body: container},
	})
	if err != nil {
		return transferResult{}, fmt.Errorf("pcf: transfer: %w", err)
	}
	status, header, raw, err := e.do(ctx, http.MethodPost, root+ueContextPath(supi), contentType, body)
	if err != nil {
		return transferResult{}, fmt.Errorf("pcf: transfer: %w", err)
	}
	res := transferResult{status: status, location: header.Get("Location")}
	if status >= 300 {
		var pe n1n2MessageTransferError
		if json.Unmarshal(raw, &pe) == nil {
			res.problem = pe.Error.Cause
			if res.problem == "" {
				res.problem = pe.Cause
			}
			res.retryAfter = time.Duration(pe.ErrInfo.RetryAfter) * time.Second
		}
		if v, err := strconv.ParseUint(header.Get("Retry-After"), 10, 32); err == nil && res.retryAfter == 0 {
			res.retryAfter = time.Duration(v) * time.Second
		}
	}
	return res, nil
}
