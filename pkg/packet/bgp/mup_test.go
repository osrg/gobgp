package bgp

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_MUPExtended(t *testing.T) {
	mustMUPIPv4AddressSpecificExtended := func(subType ExtendedCommunityAttrSubType, ip netip.Addr, localAdmin uint16) *MUPIPv4AddressSpecificExtended {
		e, err := NewMUPIPv4AddressSpecificExtended(subType, ip, localAdmin)
		require.NoError(t, err)
		return e
	}
	tests := []struct {
		name string
		in   ExtendedCommunityInterface
	}{
		{
			name: "direct segment 2-octet AS",
			in:   NewMUPExtended(EC_SUBTYPE_MUP_DIRECT_SEG, 100, 10000),
		},
		{
			name: "direct segment IPv4",
			in:   mustMUPIPv4AddressSpecificExtended(EC_SUBTYPE_MUP_DIRECT_SEG_IPV4, netip.MustParseAddr("10.0.0.1"), 100),
		},
		{
			name: "direct segment 4-octet AS",
			in:   NewMUPFourOctetAsSpecificExtended(EC_SUBTYPE_MUP_DIRECT_SEG_4_OCTET_AS, 65550, 100),
		},
		{
			name: "interwork segment 2-octet AS",
			in:   NewMUPExtended(EC_SUBTYPE_MUP_INTERWORK_SEG, 100, 10000),
		},
		{
			name: "interwork segment IPv4",
			in:   mustMUPIPv4AddressSpecificExtended(EC_SUBTYPE_MUP_INTERWORK_SEG_IPV4, netip.MustParseAddr("10.0.0.1"), 100),
		},
		{
			name: "interwork segment 4-octet AS",
			in:   NewMUPFourOctetAsSpecificExtended(EC_SUBTYPE_MUP_INTERWORK_SEG_4_OCTET_AS, 65550, 100),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert := assert.New(t)
			m1 := NewPathAttributeExtendedCommunities([]ExtendedCommunityInterface{tt.in})
			buf1, err := m1.Serialize()
			require.NoError(t, err)

			m2 := NewPathAttributeExtendedCommunities(nil)
			err = m2.DecodeFromBytes(buf1)
			require.NoError(t, err)

			_, err = m2.Serialize()
			require.NoError(t, err)

			assert.Equal(m1, m2)
		})
	}
}

func Test_MUPExtendedUnknownSubType(t *testing.T) {
	assert := assert.New(t)

	raw := []byte{byte(EC_TYPE_MUP), 0x06, 0, 100, 0, 0, 0x27, 0x10}

	e, err := ParseExtended(raw)
	require.NoError(t, err)

	unknown, ok := e.(*UnknownExtended)
	require.True(t, ok, "expected *UnknownExtended")
	assert.Equal(EC_TYPE_MUP, unknown.Type)
	assert.Equal(raw[1:], unknown.Value)

	serialized, err := unknown.Serialize()
	require.NoError(t, err)
	assert.Equal(raw, serialized, "round-trip must be byte-for-byte identical")
}

func Test_MUPInterworkSegmentDiscoveryRouteIPv4(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	r := &MUPInterworkSegmentDiscoveryRoute{
		RD:     rd,
		Prefix: netip.MustParsePrefix("10.10.10.0/24"),
	}
	n1 := NewMUPNLRI(AFI_IP, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_INTERWORK_SEGMENT_DISCOVERY, r)
	buf1, err := n1.Serialize()
	assert.NoError(err)
	n2, err := NLRIFromSlice(RF_MUP_IPv4, buf1)
	assert.NoError(err)

	t.Logf("%s", n1)
	t.Logf("%s", n2)

	assert.Equal(n1, n2)
}

func Test_MUPInterworkSegmentDiscoveryRouteIPv6(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	r := &MUPInterworkSegmentDiscoveryRoute{
		RD:     rd,
		Prefix: netip.MustParsePrefix("2001::/64"),
	}
	n1 := NewMUPNLRI(AFI_IP6, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_INTERWORK_SEGMENT_DISCOVERY, r)
	buf1, err := n1.Serialize()
	assert.NoError(err)
	n2, err := NLRIFromSlice(RF_MUP_IPv6, buf1)
	assert.NoError(err)

	t.Logf("%s", n1)
	t.Logf("%s", n2)

	assert.Equal(n1, n2)
}

func Test_MUPUnknownRouteTypeIsDiscarded(t *testing.T) {
	rd, err := ParseRouteDistinguisher("100:100")
	require.NoError(t, err)
	known, err := NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("10.10.10.0/24")).Serialize()
	require.NoError(t, err)
	// architecture type 2, route type 1
	unknownArch := append([]byte{2, 0, 1, 10}, make([]byte, 10)...)
	// architecture type 1, route type 5
	unknownRoute := append([]byte{MUP_ARCH_TYPE_3GPP_5G, 0, 5, 10}, make([]byte, 10)...)

	value := []byte{0x00, 0x01, SAFI_MUP, 4, 10, 0, 0, 1, 0} // afi, safi, next hop, reserved
	value = append(value, unknownArch...)
	value = append(value, known...)
	value = append(value, unknownRoute...)
	reach := &PathAttributeMpReachNLRI{}
	require.NoError(t, reach.DecodeFromBytes(testMpAttr(BGP_ATTR_TYPE_MP_REACH_NLRI, value)))
	require.Len(t, reach.Value, 1)
	b, err := reach.Value[0].NLRI.Serialize()
	require.NoError(t, err)
	assert.Equal(t, known, b)

	value = []byte{0x00, 0x01, SAFI_MUP} // afi, safi
	value = append(value, unknownArch...)
	value = append(value, unknownRoute...)
	unreach := &PathAttributeMpUnreachNLRI{}
	require.NoError(t, unreach.DecodeFromBytes(testMpAttr(BGP_ATTR_TYPE_MP_UNREACH_NLRI, value)))
	assert.Empty(t, unreach.Value)
}

func Test_MUPDirectSegmentDiscoveryRouteIPv4(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	r := &MUPDirectSegmentDiscoveryRoute{
		RD:      rd,
		Address: netip.MustParseAddr("10.10.10.1"),
	}
	n1 := NewMUPNLRI(AFI_IP, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_DIRECT_SEGMENT_DISCOVERY, r)
	buf1, err := n1.Serialize()
	assert.NoError(err)
	n2, err := NLRIFromSlice(RF_MUP_IPv4, buf1)
	assert.NoError(err)

	t.Logf("%s", n1)
	t.Logf("%s", n2)

	assert.Equal(n1, n2)
}

func Test_MUPDirectSegmentDiscoveryRouteIPv6(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	r := &MUPDirectSegmentDiscoveryRoute{
		RD:      rd,
		Address: netip.MustParseAddr("2001::1"),
	}
	n1 := NewMUPNLRI(AFI_IP6, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_DIRECT_SEGMENT_DISCOVERY, r)
	buf1, err := n1.Serialize()
	assert.NoError(err)
	n2, err := NLRIFromSlice(RF_MUP_IPv6, buf1)
	assert.NoError(err)

	t.Logf("%s", n1)
	t.Logf("%s", n2)

	assert.Equal(n1, n2)
}

func Test_MUPType1SessionTransformedRoute(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	ipv4SA := netip.MustParseAddr("10.10.10.2")
	ipv6SA := netip.MustParseAddr("2001::2")
	tests := []struct {
		name string
		in   *MUPType1SessionTransformedRoute
		afi  uint16
		rf   Family
	}{
		{
			name: "IPv4",
			in: &MUPType1SessionTransformedRoute{
				RD:                    rd,
				Prefix:                netip.MustParsePrefix("192.100.0.0/24"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				QFI:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
		{
			name: "IPv4_with_SourceAddress",
			in: &MUPType1SessionTransformedRoute{
				RD:                    rd,
				Prefix:                netip.MustParsePrefix("192.100.0.0/24"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				QFI:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				SourceAddressLength:   32,
				SourceAddress:         &ipv4SA,
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
		{
			name: "IPv6",
			in: &MUPType1SessionTransformedRoute{
				RD:                    rd,
				Prefix:                netip.MustParsePrefix("2001:db8:1::/48"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				QFI:                   9,
				EndpointAddressLength: 128,
				EndpointAddress:       netip.MustParseAddr("2001::1"),
			},
			afi: AFI_IP6,
			rf:  RF_MUP_IPv6,
		},
		{
			name: "IPv6_with_SourceAddress",
			in: &MUPType1SessionTransformedRoute{
				RD:                    rd,
				Prefix:                netip.MustParsePrefix("2001:db8:1::/48"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				QFI:                   9,
				EndpointAddressLength: 128,
				EndpointAddress:       netip.MustParseAddr("2001::1"),
				SourceAddressLength:   128,
				SourceAddress:         &ipv6SA,
			},
			afi: AFI_IP6,
			rf:  RF_MUP_IPv6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n1 := NewMUPNLRI(tt.afi, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_1_SESSION_TRANSFORMED, tt.in)
			buf1, err := n1.Serialize()
			assert.NoError(err)
			n2, err := NLRIFromSlice(tt.rf, buf1)
			assert.NoError(err)

			t.Logf("%s", n1)
			t.Logf("%s", n2)

			assert.Equal(n1, n2)
		})
	}
}

func Test_MUPType2SessionTransformedRouteIPv4(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	tests := []struct {
		name string
		in   *MUPType2SessionTransformedRoute
	}{
		{
			name: "teid length = 32",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 64,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
			},
		},
		{
			name: "teid length = 10",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 42,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("100.64.0.0"), // /10
			},
		},
		{
			name: "teid length = 0",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 32,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.0"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n1 := NewMUPNLRI(AFI_IP, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_2_SESSION_TRANSFORMED, tt.in)
			buf1, err := n1.Serialize()
			assert.NoError(err)
			n2, err := NLRIFromSlice(RF_MUP_IPv4, buf1)
			assert.NoError(err)

			t.Logf("%s", n1)
			t.Logf("%s", n2)

			assert.Equal(n1, n2)
		})
	}
}

func Test_MUPType2SessionTransformedRouteIPv6(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	tests := []struct {
		name string
		in   *MUPType2SessionTransformedRoute
	}{
		{
			name: "teid length = 32",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 160,
				EndpointAddress:       netip.MustParseAddr("2001::1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
			},
		},
		{
			name: "teid length = 10",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 138,
				EndpointAddress:       netip.MustParseAddr("2001::1"),
				TEID:                  netip.MustParseAddr("100.64.0.0"), // /10
			},
		},
		{
			name: "teid length = 0",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 128,
				EndpointAddress:       netip.MustParseAddr("2001::1"),
				TEID:                  netip.MustParseAddr("0.0.0.0"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n1 := NewMUPNLRI(AFI_IP6, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_2_SESSION_TRANSFORMED, tt.in)
			buf1, err := n1.Serialize()
			assert.NoError(err)
			n2, err := NLRIFromSlice(RF_MUP_IPv6, buf1)
			assert.NoError(err)

			t.Logf("%s", n1)
			t.Logf("%s", n2)

			assert.Equal(n1, n2)
		})
	}
}

func Test_MUPType2SessionTransformedRouteRejectsShortEndpointAddressLength(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")

	// ArchType(1) + RouteType(2) + Length(1) + RD(8), so the Endpoint Address
	// Length octet sits at index 12.
	const ealOffset = 1 + 2 + 1 + 8

	v4 := NewMUPNLRI(AFI_IP, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_2_SESSION_TRANSFORMED,
		&MUPType2SessionTransformedRoute{
			RD:                    rd,
			EndpointAddressLength: 32,
			EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
			TEID:                  netip.MustParseAddr("0.0.0.0"),
		})
	buf, err := v4.Serialize()
	assert.NoError(err)
	buf[ealOffset] = 16 // below the 32-bit IPv4 endpoint address size
	_, err = NLRIFromSlice(RF_MUP_IPv4, buf)
	assert.Error(err)
	buf[ealOffset] = 32 // a legal length still decodes
	_, err = NLRIFromSlice(RF_MUP_IPv4, buf)
	assert.NoError(err)

	v6 := NewMUPNLRI(AFI_IP6, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_2_SESSION_TRANSFORMED,
		&MUPType2SessionTransformedRoute{
			RD:                    rd,
			EndpointAddressLength: 128,
			EndpointAddress:       netip.MustParseAddr("2001::1"),
			TEID:                  netip.MustParseAddr("0.0.0.0"),
		})
	buf6, err := v6.Serialize()
	assert.NoError(err)
	buf6[ealOffset] = 64 // below the 128-bit IPv6 endpoint address size
	_, err = NLRIFromSlice(RF_MUP_IPv6, buf6)
	assert.Error(err)
	buf6[ealOffset] = 128 // a legal length still decodes
	_, err = NLRIFromSlice(RF_MUP_IPv6, buf6)
	assert.NoError(err)
}

func Test_MUPType1SessionTransformedRouteTLVs(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	tests := []struct {
		name string
		in   *MUPType1SessionTransformedRoute
	}{
		{
			// No TLV is applicable to Type 1 ST routes, but received TLVs
			// must be kept and propagated unchanged.
			name: "session parameters",
			in: &MUPType1SessionTransformedRoute{
				RD:                    rd,
				Prefix:                netip.MustParsePrefix("192.100.0.0/24"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				QFI:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TLVs: []MUPTLVInterface{
					NewMUPSessionParametersTLV(netip.MustParseAddr("0.0.0.200"), 11),
				},
			},
		},
		{
			name: "unknown TLV",
			in: &MUPType1SessionTransformedRoute{
				RD:                    rd,
				Prefix:                netip.MustParsePrefix("192.100.0.0/24"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				QFI:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TLVs: []MUPTLVInterface{
					NewMUPUnknownTLV(200, []byte{0xde, 0xad, 0xbe, 0xef}),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n1 := NewMUPNLRI(AFI_IP, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_1_SESSION_TRANSFORMED, tt.in)
			buf1, err := n1.Serialize()
			assert.NoError(err)
			n2, err := NLRIFromSlice(RF_MUP_IPv4, buf1)
			assert.NoError(err)

			t.Logf("%s", n1)
			t.Logf("%s", n2)

			assert.Equal(n1, n2)
		})
	}
}

func Test_MUPType2SessionTransformedRouteTLVs(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	tests := []struct {
		name string
		in   *MUPType2SessionTransformedRoute
		afi  uint16
		rf   Family
	}{
		{
			name: "session parameters",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 64,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				TLVs: []MUPTLVInterface{
					NewMUPSessionParametersTLV(netip.MustParseAddr("0.0.0.200"), 9),
				},
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
		{
			name: "interwork endpoint IPv4",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 64,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				TLVs: []MUPTLVInterface{
					NewMUPInterworkEndpointTLV(netip.MustParseAddr("10.20.30.40")),
				},
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
		{
			name: "interwork endpoint IPv6",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 160,
				EndpointAddress:       netip.MustParseAddr("2001::1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				TLVs: []MUPTLVInterface{
					NewMUPInterworkEndpointTLV(netip.MustParseAddr("2001::100")),
				},
			},
			afi: AFI_IP6,
			rf:  RF_MUP_IPv6,
		},
		{
			name: "source address",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 64,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				TLVs: []MUPTLVInterface{
					NewMUPSourceAddressTLV(netip.MustParseAddr("10.0.0.1")),
				},
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
		{
			name: "multiple TLVs",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 64,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.100"),
				TLVs: []MUPTLVInterface{
					NewMUPSessionParametersTLV(netip.MustParseAddr("0.0.0.200"), 9),
					NewMUPInterworkEndpointTLV(netip.MustParseAddr("10.20.30.40")),
					NewMUPSourceAddressTLV(netip.MustParseAddr("2001::100")),
					NewMUPUnknownTLV(200, []byte{0xde, 0xad, 0xbe, 0xef}),
				},
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
		{
			name: "TLV after zero length TEID",
			in: &MUPType2SessionTransformedRoute{
				RD:                    rd,
				EndpointAddressLength: 32,
				EndpointAddress:       netip.MustParseAddr("10.10.10.1"),
				TEID:                  netip.MustParseAddr("0.0.0.0"),
				TLVs: []MUPTLVInterface{
					NewMUPSessionParametersTLV(netip.MustParseAddr("0.0.0.200"), 9),
				},
			},
			afi: AFI_IP,
			rf:  RF_MUP_IPv4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n1 := NewMUPNLRI(tt.afi, MUP_ARCH_TYPE_3GPP_5G, MUP_ROUTE_TYPE_TYPE_2_SESSION_TRANSFORMED, tt.in)
			buf1, err := n1.Serialize()
			assert.NoError(err)
			n2, err := NLRIFromSlice(tt.rf, buf1)
			assert.NoError(err)

			t.Logf("%s", n1)
			t.Logf("%s", n2)

			assert.Equal(n1, n2)
		})
	}
}

func Test_MUPTLVsNotPartOfRouteKey(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	ea := netip.MustParseAddr("10.10.10.1")
	teid := netip.MustParseAddr("0.0.0.100")
	without := NewMUPType2SessionTransformedRoute(rd, 64, ea, teid)
	with := NewMUPType2SessionTransformedRoute(rd, 64, ea, teid,
		NewMUPSessionParametersTLV(netip.MustParseAddr("0.0.0.200"), 9),
		NewMUPInterworkEndpointTLV(netip.MustParseAddr("10.20.30.40")),
	)
	assert.Equal(without.String(), with.String())

	prefix := netip.MustParsePrefix("192.100.0.0/24")
	t1without := NewMUPType1SessionTransformedRoute(rd, prefix, teid, 9, ea, nil)
	t1with := NewMUPType1SessionTransformedRoute(rd, prefix, teid, 9, ea, nil,
		NewMUPUnknownTLV(200, []byte{0xde, 0xad}))
	assert.Equal(t1without.String(), t1with.String())
}

func Test_MUPTLVsMalformed(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	base := NewMUPType2SessionTransformedRoute(rd, 64, netip.MustParseAddr("10.10.10.1"), netip.MustParseAddr("0.0.0.100"))
	tests := []struct {
		name string
		tail []byte // appended after the mandatory fields, added to the NLRI Length
	}{
		{
			// a single remaining octet cannot hold a TLV header
			name: "remaining 1 octet",
			tail: []byte{0x01},
		},
		{
			name: "declared length exceeds remaining octets",
			tail: []byte{0x01, 0x05, 0x00},
		},
		{
			name: "session parameters TLV with invalid length",
			tail: []byte{0x01, 0x04, 0x00, 0x00, 0x00, 0x64},
		},
		{
			name: "interwork endpoint TLV with invalid length",
			tail: []byte{0x02, 0x05, 0x0a, 0x14, 0x1e, 0x28, 0x00},
		},
		{
			name: "source address TLV with invalid length",
			tail: []byte{0x03, 0x05, 0x0a, 0x14, 0x1e, 0x28, 0x00},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf, err := base.Serialize()
			assert.NoError(err)
			buf = append(buf, tt.tail...)
			buf[3] += uint8(len(tt.tail))
			_, err = NLRIFromSlice(RF_MUP_IPv4, buf)
			assert.Error(err)
		})
	}

	t.Run("NLRI length shorter than mandatory fields", func(t *testing.T) {
		buf, err := base.Serialize()
		assert.NoError(err)
		buf[3] -= 1
		_, err = NLRIFromSlice(RF_MUP_IPv4, buf)
		assert.Error(err)
	})
}

func Test_MUPRouteKeyPaddingIsMasked(t *testing.T) {
	rd, err := ParseRouteDistinguisher("100:100")
	require.NoError(t, err)
	sa := netip.MustParseAddr("10.10.10.2")
	// Wire layout: ArchitectureType(1) + RouteType(2) + Length(1) + RD(8),
	// so the route type specific fields start at index 12.
	const route = 4 + 8
	tests := []struct {
		name  string
		n     *MUPNLRI
		rf    Family
		index int
		value byte
	}{
		// PrefixLength(1) + Prefix: the third octet of a /20.
		{"ISD_IPv4", NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("10.10.0.0/20")), RF_MUP_IPv4, route + 1 + 2, 0x0a},
		// PrefixLength(1) + Prefix: the eighth octet of a /60.
		{"ISD_IPv6", NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("2001::/60")), RF_MUP_IPv6, route + 1 + 7, 0x0f},
		// PrefixLength(1) + Prefix: the third octet of a /20.
		{"T1ST_IPv4", NewMUPType1SessionTransformedRoute(rd, netip.MustParsePrefix("192.100.0.0/20"), netip.MustParseAddr("0.0.0.100"), 9, netip.MustParseAddr("10.10.10.1"), &sa), RF_MUP_IPv4, route + 1 + 2, 0x0a},
		// EndpointAddressLength(1) + EndpointAddress(4) + TEID: the
		// second octet of a 12 bit TEID.
		{"T2ST_IPv4", NewMUPType2SessionTransformedRoute(rd, 44, netip.MustParseAddr("10.10.10.1"), netip.MustParseAddr("171.192.0.0")), RF_MUP_IPv4, route + 1 + 4 + 1, 0xcf},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want, err := tt.n.Serialize()
			require.NoError(t, err)
			// Set bits of the last octet of the field that its length
			// does not cover.
			padded := append([]byte{}, want...)
			padded[tt.index] = tt.value

			n, err := NLRIFromSlice(tt.rf, padded)
			require.NoError(t, err)
			assert.Equal(t, tt.n.String(), n.String())
			got, err := n.Serialize()
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func Test_MUPNLRILengthOverflow(t *testing.T) {
	assert := assert.New(t)
	rd, _ := ParseRouteDistinguisher("100:100")
	tlvs := make([]MUPTLVInterface, 3)
	for i := range tlvs {
		tlvs[i] = NewMUPUnknownTLV(200, make([]byte, 100))
	}
	n := NewMUPType2SessionTransformedRoute(rd, 64, netip.MustParseAddr("10.10.10.1"), netip.MustParseAddr("0.0.0.100"), tlvs...)
	_, err := n.Serialize()
	assert.ErrorContains(err, "length mismatch")
}

func Test_MUPNLRILongerThanRoute(t *testing.T) {
	rd, err := ParseRouteDistinguisher("100:100")
	require.NoError(t, err)
	sa := netip.MustParseAddr("10.10.10.2")
	tests := []struct {
		name string
		n    *MUPNLRI
		rf   Family
	}{
		{"ISD_IPv4", NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("10.10.10.0/24")), RF_MUP_IPv4},
		{"ISD_IPv6", NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("2001::/64")), RF_MUP_IPv6},
		{"DSD_IPv4", NewMUPDirectSegmentDiscoveryRoute(rd, netip.MustParseAddr("10.10.10.1")), RF_MUP_IPv4},
		{"T1ST_IPv4", NewMUPType1SessionTransformedRoute(rd, netip.MustParsePrefix("192.100.0.0/24"), netip.MustParseAddr("0.0.0.100"), 9, netip.MustParseAddr("10.10.10.1"), &sa), RF_MUP_IPv4},
		{"T2ST_IPv4", NewMUPType2SessionTransformedRoute(rd, 44, netip.MustParseAddr("10.10.10.1"), netip.MustParseAddr("0.0.1.0")), RF_MUP_IPv4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf, err := tt.n.Serialize()
			require.NoError(t, err)

			// The route uses all of Length.
			n, err := NLRIFromSlice(tt.rf, buf)
			require.NoError(t, err)
			b, err := n.Serialize()
			require.NoError(t, err)
			assert.Equal(t, buf, b)

			// Length covers five octets after the route. The route
			// decoders that check only a minimum length ignore them,
			// so the NLRI could not be sent again.
			long := append([]byte{}, buf...)
			long[3] += 5
			long = append(long, 0, 0, 0, 0, 0)
			_, err = NLRIFromSlice(tt.rf, long)
			assert.Error(t, err)
		})
	}
}
