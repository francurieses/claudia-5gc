// ue_policy_result.go decodes MANAGE UE POLICY COMMAND REJECT, the negative
// answer of the UE to a MANAGE UE POLICY COMMAND (TS 24.501 §D.5.3, §D.6.3).

package policy

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// UE policy delivery service message types of the UE answers (TS 24.501 §D.6.1).
const (
	MsgManageUEPolicyComplete      byte = 0x02
	MsgManageUEPolicyCommandReject byte = 0x03
)

// Sizes of the UE policy section management result IE (TS 24.501 §D.6.3).
const (
	plmnIDLen        = 3
	uePolicyResultSz = 5 // UPSC (2), failed instruction order (2), cause (1)
)

// errUEPolicyResult reports a malformed UE policy section management result.
var errUEPolicyResult = errors.New("policy: malformed UE policy section management result")

// UEPolicyResult is one instruction the UE could not execute. PLMN and UPSC
// form the UPSI. Ref: TS 24.501 §D.6.3.
type UEPolicyResult struct {
	PLMN             string
	UPSC             uint16
	InstructionOrder uint16
	Cause            byte
}

// DecodeUEPolicyCommandReject decodes a MANAGE UE POLICY COMMAND REJECT message:
// PTI, message type and the mandatory result IE (LV-E) holding, per PLMN, a
// number of results, the PLMN ID and the results. Octets after the IE are
// ignored. Ref: TS 24.501 §D.5.3, §D.6.3.
func DecodeUEPolicyCommandReject(msg []byte) ([]UEPolicyResult, error) {
	if len(msg) < 4 || msg[1] != MsgManageUEPolicyCommandReject {
		return nil, fmt.Errorf("%w: not a command reject", errUEPolicyResult)
	}
	n := int(binary.BigEndian.Uint16(msg[2:4]))
	if n == 0 || n > len(msg)-4 {
		return nil, fmt.Errorf("%w: IE length %d", errUEPolicyResult, n)
	}
	ie := msg[4 : 4+n]
	var out []UEPolicyResult
	for len(ie) > 0 {
		if len(ie) < 1+plmnIDLen {
			return nil, fmt.Errorf("%w: truncated sublist", errUEPolicyResult)
		}
		count := int(ie[0])
		plmn := decodePLMNID(ie[1 : 1+plmnIDLen])
		ie = ie[1+plmnIDLen:]
		if count == 0 || count*uePolicyResultSz > len(ie) {
			return nil, fmt.Errorf("%w: number of results %d", errUEPolicyResult, count)
		}
		for i := 0; i < count; i++ {
			out = append(out, UEPolicyResult{
				PLMN:             plmn,
				UPSC:             binary.BigEndian.Uint16(ie[0:2]),
				InstructionOrder: binary.BigEndian.Uint16(ie[2:4]),
				Cause:            ie[4],
			})
			ie = ie[uePolicyResultSz:]
		}
	}
	return out, nil
}

// decodePLMNID is the inverse of encodePLMNID (TS 24.008 §10.5.1.13).
func decodePLMNID(b []byte) string {
	digits := []byte{b[0] & 0x0F, b[0] >> 4, b[1] & 0x0F, b[2] & 0x0F, b[2] >> 4}
	if d := b[1] >> 4; d != 0x0F {
		digits = append(digits, d)
	}
	for i := range digits {
		digits[i] += '0'
	}
	return string(digits)
}
