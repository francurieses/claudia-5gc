package policy

import (
	"reflect"
	"testing"
)

func TestDecodeUEPolicyCommandReject(t *testing.T) {
	// PTI 0x81, type 0x03, LV-E result: 2 results in PLMN 001/01, then 1 in 310/260.
	ok := []byte{0x81, 0x03, 0x00, 0x17,
		0x02, 0x00, 0xF1, 0x10,
		0x00, 0x01, 0x00, 0x01, 0x6F,
		0x00, 0x02, 0x01, 0x00, 0x1F,
		0x01, 0x13, 0x00, 0x62,
		0x00, 0x03, 0x00, 0x02, 0x6F,
	}
	ok[3] = byte(len(ok) - 4)
	for _, tc := range []struct {
		name    string
		in      []byte
		want    []UEPolicyResult
		wantErr bool
	}{
		{name: "two PLMNs", in: ok, want: []UEPolicyResult{
			{PLMN: "00101", UPSC: 1, InstructionOrder: 1, Cause: 111},
			{PLMN: "00101", UPSC: 2, InstructionOrder: 256, Cause: 31},
			{PLMN: "310260", UPSC: 3, InstructionOrder: 2, Cause: 111},
		}},
		{name: "empty", in: nil, wantErr: true},
		{name: "header only", in: []byte{0x81, 0x03}, wantErr: true},
		{name: "wrong type", in: []byte{0x81, 0x02, 0x00, 0x00}, wantErr: true},
		{name: "empty list", in: []byte{0x81, 0x03, 0x00, 0x00}, wantErr: true},
		{name: "length over buffer", in: []byte{0x81, 0x03, 0xFF, 0xFF, 0x01}, wantErr: true},
		{name: "truncated PLMN", in: []byte{0x81, 0x03, 0x00, 0x02, 0x01, 0x00}, wantErr: true},
		{name: "count over results", in: []byte{0x81, 0x03, 0x00, 0x09, 0xFF, 0x00, 0xF1, 0x10, 0, 1, 0, 1, 111}, wantErr: true},
		{name: "zero count", in: []byte{0x81, 0x03, 0x00, 0x04, 0x00, 0x00, 0xF1, 0x10}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeUEPolicyCommandReject(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
