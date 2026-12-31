package bgp

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRoundTripSubSubTLV(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "SRv6SIDStructureSubSubTLV",
			input: []byte{0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sstlv := &SRv6SIDStructureSubSubTLV{}
			if err := sstlv.DecodeFromBytes(tt.input); err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			recovered, err := sstlv.Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(tt.input, recovered) {
				t.Fatalf("round trip conversion test failed as expected prefix sid attribute %+v does not match actual: %+v", tt.input, recovered)
			}
		})
	}
}

func TestRoundTripSubTLV(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "SRv6InformationSubTLV",
			input: []byte{0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stlv := &SRv6InformationSubTLV{}
			if err := stlv.DecodeFromBytes(tt.input); err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			recovered, err := stlv.Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(tt.input, recovered) {
				t.Fatalf("round trip conversion test failed as expected prefix sid attribute %+v does not match actual: %+v", tt.input, recovered)
			}
		})
	}
}

func TestRoundTripPrefixSID(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "srv6 prefix sid",
			input: []byte{0xc0, 0x28, 0x25, 0x05, 0x00, 0x22, 0x00, 0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
		{
			// RFC 8669 Section 3.1: Label-Index TLV (type 1). The type is
			// not implemented, so it must be propagated unmodified.
			name:  "label-index tlv",
			input: []byte{0xc0, 0x28, 0x0a, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8},
		},
		{
			// RFC 8669 Section 3.2: Originator SRGB TLV (type 3).
			name:  "originator srgb tlv",
			input: []byte{0xc0, 0x28, 0x0b, 0x03, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00},
		},
		{
			// An SRv6 L3 Service TLV holding a sub-TLV of an unrecognized
			// type (0xff).
			name:  "unknown sub-tlv",
			input: []byte{0xc0, 0x28, 0x0a, 0x05, 0x00, 0x07, 0x00, 0xff, 0x00, 0x03, 0x01, 0x02, 0x03},
		},
		{
			// An SRv6 SID Information Sub-TLV holding a sub-sub-TLV of an
			// unrecognized type (0xfe).
			name:  "unknown sub-sub-tlv",
			input: []byte{0xc0, 0x28, 0x21, 0x05, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x1a, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0xfe, 0x00, 0x02, 0xab, 0xcd},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attribute, err := GetPathAttribute(tt.input)
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if err := attribute.DecodeFromBytes(tt.input); err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			recovered, err := attribute.Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(tt.input, recovered) {
				t.Fatalf("round trip conversion test failed as expected prefix sid attribute %+v does not match actual: %+v", tt.input, recovered)
			}
		})
	}
}

func TestNewPathAttributePrefixSID(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:0:5:3::/64")
	tests := []struct {
		name string
		psid *PathAttributePrefixSID
		want []byte
	}{
		{
			name: "srv6 prefix sid",
			psid: NewPathAttributePrefixSID(
				NewSRv6ServiceTLV(
					TLVTypeSRv6L3Service,
					NewSRv6InformationSubTLV(
						prefix.Addr(),
						END_DT4,
						NewSRv6SIDStructureSubSubTLV(uint8(prefix.Bits()), 24, 16, 0, 16, 64),
					),
				),
			),
			want: []byte{0xc0, 0x28, 0x25, 0x05, 0x00, 0x22, 0x00, 0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0x06, 0x40, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.psid.Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Logf("psid: %s", tt.psid)
				t.Fatalf("got %x want %x", got, tt.want)
			}
		})
	}
}

func TestSRv6L3ServiceUnknownSubTLV(t *testing.T) {
	// SRv6L3ServiceAttribute with an unknown sub-TLV type (0xff).
	// Previously, the default branch advanced the wrong variable (data
	// instead of stlvs), causing an infinite loop.
	input := []byte{
		0x05,       // Type: TLVTypeSRv6L3Service
		0x00, 0x07, // Length: 7 (1 reserved + 6 sub-TLV)
		0x00, // Reserved
		// Unknown sub-TLV: Type=0xff, Length=3, Value=0x01,0x02,0x03
		0xff, 0x00, 0x03, 0x01, 0x02, 0x03,
	}
	s := &SRv6L3ServiceAttribute{}
	err := s.DecodeFromBytes(input)
	assert.NoError(t, err)
	assert.Equal(t, 0, len(s.SubTLVs))
}

func TestSRv6ServiceTLVUnknownSubTLV(t *testing.T) {
	// SRv6ServiceTLV with an unknown sub-TLV type (0xff).
	// Same bug as SRv6L3ServiceAttribute.
	input := []byte{
		0x05,       // Type: TLVTypeSRv6L3Service
		0x00, 0x07, // Length: 7 (1 reserved + 6 sub-TLV)
		0x00, // Reserved
		// Unknown sub-TLV: Type=0xff, Length=3, Value=0x01,0x02,0x03
		0xff, 0x00, 0x03, 0x01, 0x02, 0x03,
	}
	s := &SRv6ServiceTLV{}
	err := s.DecodeFromBytes(input)
	assert.NoError(t, err)

	// RFC 9252 Section 2: the unrecognized sub-TLV is kept so the TLV
	// propagates unmodified. Dropping it would make Serialize, whose buffer
	// is sized from the TLV's declared Length, write zero bytes in its
	// place.
	assert.Equal(t, 1, len(s.SubTLVs))
	recovered, err := s.Serialize()
	assert.NoError(t, err)
	assert.Equal(t, input, recovered)
}

func TestPathAttributePrefixSIDTrailingBytes(t *testing.T) {
	// RFC 8669 Section 6: an attribute that cannot be parsed is discarded.
	// Bytes left over after the last TLV used to be silently ignored, and
	// the attribute was re-advertised without them.
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "two stray bytes",
			input: []byte{0xc0, 0x28, 0x02, 0xde, 0xad},
		},
		{
			name:  "stray byte after a tlv",
			input: []byte{0xc0, 0x28, 0x04, 0x0a, 0x00, 0x00, 0xff},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attribute, err := GetPathAttribute(tt.input)
			assert.NoError(t, err)
			assert.Error(t, attribute.DecodeFromBytes(tt.input))
		})
	}
}

func TestPathAttributePrefixSIDTLVLength(t *testing.T) {
	// RFC 8669 Section 6: a TLV length that doesn't conform to the length
	// constraints for the TLV makes the attribute malformed.
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "label-index length 6",
			input: []byte{0xc0, 0x28, 0x09, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8},
		},
		{
			name:  "label-index length 8",
			input: []byte{0xc0, 0x28, 0x0b, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8},
		},
		{
			name:  "originator srgb without a range",
			input: []byte{0xc0, 0x28, 0x05, 0x03, 0x00, 0x02, 0x00, 0x00},
		},
		{
			name:  "originator srgb partial range",
			input: []byte{0xc0, 0x28, 0x0a, 0x03, 0x00, 0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attribute, err := GetPathAttribute(tt.input)
			assert.NoError(t, err)
			assert.Error(t, attribute.DecodeFromBytes(tt.input))
		})
	}
}

func TestSRv6SIDStructureSubSubTLVLength(t *testing.T) {
	// RFC 9252 Section 3.2.1 fixes the SRv6 SID Structure Sub-Sub-TLV
	// Length at 6 octets. A shorter one used to be accepted while the
	// decoder still consumed the six structure bytes, and Serialize then
	// wrote those six bytes into a buffer sized from Length.
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "length 1",
			input: []byte{0x01, 0x00, 0x01, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
		{
			name:  "length 5",
			input: []byte{0x01, 0x00, 0x05, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
		{
			name:  "length 7",
			input: []byte{0x01, 0x00, 0x07, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40, 0x00},
		},
		{
			name:  "truncated value",
			input: []byte{0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sstlv := &SRv6SIDStructureSubSubTLV{}
			assert.Error(t, sstlv.DecodeFromBytes(tt.input))
		})
	}
}

func TestSRv6InformationSubTLVLength(t *testing.T) {
	// RFC 9252 Section 7: the SRv6 SID Information Sub-TLV is malformed
	// when "The Sub-TLV Length is less than 21". A shorter one used to be
	// accepted while the decoder still consumed the 24 fixed bytes, and
	// Serialize then wrote them into a buffer sized from Length.
	sid := []byte{
		0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	for _, length := range []uint16{0, 1, 16, 20} {
		t.Run(fmt.Sprintf("length %d", length), func(t *testing.T) {
			input := []byte{0x01, byte(length >> 8), byte(length), 0x00}
			input = append(input, sid...)
			input = append(input, 0x00, 0x00, 0x13, 0x00)

			stlv := &SRv6InformationSubTLV{}
			assert.Error(t, stlv.DecodeFromBytes(input))
		})
	}
}

func TestPathAttributePrefixSIDMalformedLength(t *testing.T) {
	// Both TLVs are reached through a full Prefix-SID attribute here: a
	// malformed length must be rejected at decode time, because the
	// attribute is re-serialized on the receive path (the attrs hash in
	// table.ProcessMessage) and any panic there takes down the daemon.
	tests := []struct {
		name  string
		input []byte
	}{
		{
			// SRv6 SID Structure Sub-Sub-TLV Length = 5.
			name:  "sub-sub-tlv length 5",
			input: []byte{0xc0, 0x28, 0x25, 0x05, 0x00, 0x22, 0x00, 0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0x05, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
		{
			// SRv6 SID Information Sub-TLV Length = 16.
			name:  "sub-tlv length 16",
			input: []byte{0xc0, 0x28, 0x1c, 0x05, 0x00, 0x19, 0x00, 0x01, 0x00, 0x10, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attribute, err := GetPathAttribute(tt.input)
			assert.NoError(t, err)
			assert.Error(t, attribute.DecodeFromBytes(tt.input))

			// Serializing the partially decoded attribute must not
			// panic either. Whether it errors is not interesting; the
			// malformed TLV was never appended, so it may well succeed.
			assert.NotPanics(t, func() {
				_, _ = attribute.Serialize()
			})
		})
	}
}

func TestBGPUpdatePrefixSIDMalformedSubSubTLVLength(t *testing.T) {
	// A full UPDATE carrying an SRv6 SID Structure Sub-Sub-TLV that
	// declares Length = 5 while carrying the six structure bytes.
	raw, err := hex.DecodeString("ffffffffffffffffffffffffffffffff0073020000005c4001010040020602010000fdea800e2400015504c00002fe0001000317000000640000006418c000020000006409200a00000100c028250500220001001e002001000000050003000000000000000000001300010005281810001040")
	assert.NoError(t, err)

	msg, err := ParseBGPMessage(raw)
	assert.Error(t, err)
	if msg == nil {
		return
	}
	assert.NotPanics(t, func() {
		_, _ = msg.Serialize()
	})
}

func TestBGPUpdatePrefixSIDErrorHandling(t *testing.T) {
	// VPNv6 UPDATEs that differ only in the BGP Prefix-SID attribute.
	tests := []struct {
		name     string
		raw      string
		handling ErrorHandling
	}{
		{
			// RFC 9252 Section 7: SRv6 SID Information Sub-TLV Length 20
			// (< 21) makes the SRv6 Service TLV malformed, and that MUST
			// be treat-as-withdraw.
			name:     "srv6 sid information length 20",
			raw:      "ffffffffffffffffffffffffffffffff0083020000006c4001010040020040050400000064c010080002fde800000001900e0031000280180000000000000000fd97000100000000000000000000001000980001010000fde800000001fd00009700020000c0281b0500180001001400fc000000000100010000000000000000000012",
			handling: ERROR_HANDLING_TREAT_AS_WITHDRAW,
		},
		{
			// RFC 8669 Section 6: a Label-Index TLV with Length 6 (!= 7)
			// is still attribute discard.
			name:     "label-index length 6",
			raw:      "ffffffffffffffffffffffffffffffff0071020000005a4001010040020040050400000064c010080002fde800000001900e0031000280180000000000000000fd97000100000000000000000000001000980001010000fde800000001fd00009700020000c02809010006000000000000",
			handling: ERROR_HANDLING_ATTRIBUTE_DISCARD,
		},
		{
			name: "srv6 sid information length 21",
			raw:  "ffffffffffffffffffffffffffffffff0084020000006d4001010040020040050400000064c010080002fde800000001900e0031000280180000000000000000fd97000100000000000000000000001000980001010000fde800000001fd00009700020000c0281c0500190001001500fc00000000010001000000000000000000001200",
		},
		{
			name: "label-index length 7",
			raw:  "ffffffffffffffffffffffffffffffff0072020000005b4001010040020040050400000064c010080002fde800000001900e0031000280180000000000000000fd97000100000000000000000000001000980001010000fde800000001fd00009700020000c0280a01000700000000000064",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := hex.DecodeString(tt.raw)
			assert.NoError(t, err)
			_, err = ParseBGPMessage(raw)
			if tt.handling == ERROR_HANDLING_NONE {
				assert.NoError(t, err)
				return
			}
			if assert.Error(t, err) {
				assert.Equal(t, tt.handling, err.(*MessageError).ErrorHandling)
			}
		})
	}
}

// to make label with bottom of stack
type prefixSidLabel struct {
	Label uint32
	IPAddrPrefixDefault
}

func (l *prefixSidLabel) Serialize(options ...*MarshallingOption) ([]byte, error) {
	bits := 8*3 + l.Prefix.Bits()
	buf := []byte{byte(bits)}
	label := l.Label << 4
	lbuf := []byte{byte(label >> 16 & 0xff), byte(label >> 8 & 0xff), byte(label & 0xff)}
	buf = append(buf, lbuf...)
	buf = append(buf, l.serializePrefix()...)
	return buf, nil
}

func (l *prefixSidLabel) Flat() map[string]string {
	return map[string]string{}
}

func (l *prefixSidLabel) MarshalJSON() ([]byte, error) {
	return []byte{}, nil
}

func (l *prefixSidLabel) Len(options ...*MarshallingOption) int {
	return 0
}

func (l *prefixSidLabel) String() string {
	return ""
}

func TestLabelBottomWorkaround(t *testing.T) {
	assert := assert.New(t)
	label := uint32(16000)
	prefix := &prefixSidLabel{Label: label, IPAddrPrefixDefault: IPAddrPrefixDefault{Prefix: netip.MustParsePrefix("200.10.10.0/24")}}
	mpreach, _ := NewPathAttributeMpReachNLRI(RF_IPv4_MPLS, []PathNLRI{{NLRI: prefix}}, netip.MustParseAddr("4.4.4.4"))

	sid := NewPathAttributePrefixSID()

	binary, err := NewBGPUpdateMessage(nil, []PathAttributeInterface{mpreach, sid}, nil).Serialize()
	assert.NoError(err)

	msg, err := ParseBGPMessage(binary)
	assert.NoError(err)

	mpreach = msg.Body.(*BGPUpdate).PathAttributes[0].(*PathAttributeMpReachNLRI)
	assert.Equal(1, len(mpreach.Value))
	p := mpreach.Value[0].NLRI.(*LabeledIPAddrPrefix)
	assert.Equal(label, p.Labels.Labels[0])
}

func TestSRv6L3ServiceAttribute_LenMatchesSerialize(t *testing.T) {
	info := NewSRv6InformationSubTLV(netip.MustParseAddr("2001:db8:1::1"), END_DT6)
	attr := &SRv6L3ServiceAttribute{
		TLV: TLV{
			Type:   TLVTypeSRv6L3Service,
			Length: uint16(1 + info.Len()),
		},
		SubTLVs: []PrefixSIDTLVInterface{info},
	}
	wire, err := attr.Serialize()
	assert.NoError(t, err)
	assert.Equal(t, len(wire), attr.Len())
}
