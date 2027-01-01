package nasmsg

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// TestUEPolicyCommandReject_CauseFromResultIE: octet 2 of a MANAGE UE POLICY
// COMMAND REJECT is the result IE length, not the cause (TS 24.501 §D.5.3, §D.6.3).
func TestUEPolicyCommandReject_CauseFromResultIE(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(&fakeSender{}, nil, slog.New(slog.NewTextHandler(&buf, nil)))
	// PTI, type, length 9, 1 result, PLMN 001/01, UPSC 0x0001, order 2, cause 111.
	msg := []byte{0x80, 0x03, 0x00, 0x09, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0x02, 0x6f}
	if err := h.handleUEPolicyDelivery(context.Background(), newTestUE(t), msg); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cause=111", "upsc=1", "instruction_order=2", "result=REJECT"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q: %s", want, buf.String())
		}
	}
}
