// Copyright (C) 2015 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bmp

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"testing"

	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func verify(t *testing.T, m1 *BMPMessage) {
	buf1, err := m1.Serialize()
	require.NoError(t, err)
	m2, err := ParseBMPMessage(buf1)
	require.NoError(t, err)

	// Compare the wire form, not the two structs. A decoded message keeps
	// the length fields it read off the wire, and a message built in memory
	// does not, so the structs do not match.
	buf2, err := m2.Serialize()
	require.NoError(t, err)
	assert.Equal(t, buf1, buf2)
}

func Test_Initiation(t *testing.T) {
	verify(t, NewBMPInitiation(nil))
	m := NewBMPInitiation([]BMPInfoTLVInterface{
		NewBMPInfoTLVString(BMP_INIT_TLV_TYPE_STRING, "free-form UTF-8 string"),
		NewBMPInfoTLVUnknown(0xff, []byte{0x01, 0x02, 0x03, 0x04}),
	})
	verify(t, m)
}

func Test_Termination(t *testing.T) {
	verify(t, NewBMPTermination(nil))
	m := NewBMPTermination([]BMPTermTLVInterface{
		NewBMPTermTLVString(BMP_TERM_TLV_TYPE_STRING, "free-form UTF-8 string"),
		NewBMPTermTLV16(BMP_TERM_TLV_TYPE_REASON, BMP_TERM_REASON_ADMIN),
		NewBMPTermTLVUnknown(0xff, []byte{0x01, 0x02, 0x03, 0x04}),
	})
	verify(t, m)
}

func Test_PeerUpNotification(t *testing.T) {
	m := bgp.NewTestBGPOpenMessage()
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("10.0.0.1"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	verify(t, NewBMPPeerUpNotification(*p0, netip.MustParseAddr("10.0.0.3"), 10, 100, m, m))
	p1 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("fe80::6e40:8ff:feab:2c2a"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	verify(t, NewBMPPeerUpNotification(*p1, netip.MustParseAddr("fe80::6e40:8ff:feab:2c2a"), 10, 100, m, m))
}

func Test_PeerUpNotificationWithInfoTLVs(t *testing.T) {
	m := bgp.NewTestBGPOpenMessage()
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("10.0.0.1"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	verify(t, NewBMPPeerUpNotification(
		*p0,
		netip.MustParseAddr("10.0.0.3"),
		10,
		100,
		m,
		m,
		NewBMPInfoTLVString(BMP_INIT_TLV_TYPE_VRF_TABLE_NAME, "global"),
		NewBMPInfoTLVString(BMP_INIT_TLV_TYPE_VRF_TABLE_NAME, "blue"),
	))
}

func Test_NewBMPPeerHeader_LocalRIBDoesNotAutoSetVFlag(t *testing.T) {
	p := NewBMPPeerHeader(
		BMP_PEER_TYPE_LOCAL_RIB,
		0,
		1000,
		netip.MustParseAddr("2001:db8::1"),
		65000,
		netip.MustParseAddr("10.0.0.2"),
		1,
	)
	assert.Equal(t, BMP_PEER_TYPE_LOCAL_RIB, p.PeerType)
	assert.Equal(t, uint8(0), p.Flags)
}

func Test_LocalRIBPeerHeader_FilteredFlagRoundTrip(t *testing.T) {
	m := bgp.NewTestBGPUpdateMessage()
	p := NewBMPPeerHeader(
		BMP_PEER_TYPE_LOCAL_RIB,
		BMP_PEER_FLAG_IPV6, // RFC9069: F flag (Filtered) for peer type 3
		1000,
		netip.Addr{},
		0,
		netip.MustParseAddr("10.0.0.2"),
		1,
	)
	assert.True(t, p.isLocRIBInstancePeer())
	assert.True(t, p.isFilteredLocRIB())
	verify(t, NewBMPRouteMonitoring(*p, m))
}

func Test_PeerDownNotification(t *testing.T) {
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("10.0.0.1"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	verify(t, NewBMPPeerDownNotification(*p0, BMP_PEER_DOWN_REASON_LOCAL_NO_NOTIFICATION, nil, []byte{0x3, 0xb}))
	m := bgp.NewBGPNotificationMessage(1, 2, nil)
	verify(t, NewBMPPeerDownNotification(*p0, BMP_PEER_DOWN_REASON_LOCAL_BGP_NOTIFICATION, m, nil))
}

func Test_PeerDownNotificationWithInfoTLVs(t *testing.T) {
	p0 := NewBMPPeerHeader(
		BMP_PEER_TYPE_LOCAL_RIB,
		BMP_PEER_FLAG_IPV6,
		1000,
		netip.Addr{},
		0,
		netip.MustParseAddr("10.0.0.2"),
		1,
	)
	verify(t, NewBMPPeerDownNotification(
		*p0,
		BMP_PEER_DOWN_REASON_TLV_FOLLOWS,
		nil,
		nil,
		NewBMPInfoTLVString(BMP_INIT_TLV_TYPE_VRF_TABLE_NAME, "blue"),
		NewBMPInfoTLVString(BMP_INIT_TLV_TYPE_VRF_TABLE_NAME, "global"),
	))
}

func Test_RouteMonitoring(t *testing.T) {
	m := bgp.NewTestBGPUpdateMessage()
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("fe80::6e40:8ff:feab:2c2a"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	verify(t, NewBMPRouteMonitoring(*p0, m))
}

func Test_RouteMonitoringAdjRIBOut(t *testing.T) {
	m := bgp.NewTestBGPUpdateMessage()
	p0 := NewBMPPeerHeader(0, 16, 1000, netip.MustParseAddr("10.0.0.1"), 12345, netip.MustParseAddr("10.0.0.2"), 1)
	assert.True(t, p0.IsAdjRIBOut())
	verify(t, NewBMPRouteMonitoring(*p0, m))
}

func Test_RouteMonitoringAddPath(t *testing.T) {
	opt := &bgp.MarshallingOption{
		AddPath: map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_BOTH},
	}
	p1, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("129.1.1.2"))
	p := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(3),
		panh,
	}
	m := bgp.NewBGPUpdateMessage([]bgp.PathNLRI{}, p, []bgp.PathNLRI{{NLRI: p1, ID: 10}})
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("fe80::6e40:8ff:feab:2c2a"), 70000, netip.MustParseAddr("10.0.0.2"), 1)

	m1 := NewBMPRouteMonitoring(*p0, m)
	buf1, _ := m1.Serialize(opt)
	m2, err := ParseBMPMessageWithOptions(buf1, func(BMPPeerHeader) []*bgp.MarshallingOption {
		return []*bgp.MarshallingOption{opt}
	})
	require.NoError(t, err)

	// We need to fix tha path identifier (local/remote)
	u2 := m2.Body.(*BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate).NLRI[0]
	assert.Equal(t, u2.ID, uint32(10))

	// Compare the wire form, not the two structs. The decoded BGP UPDATE
	// keeps the length it read off the wire, and the one built in memory
	// does not.
	buf2, err := m2.Serialize(opt)
	require.NoError(t, err)
	assert.Equal(t, buf1, buf2)
}

func Test_StatisticsReport(t *testing.T) {
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("10.0.0.1"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	s0 := NewBMPStatisticsReport(
		*p0,
		[]BMPStatsTLVInterface{
			NewBMPStatsTLV32(BMP_STAT_TYPE_REJECTED, 100),
			NewBMPStatsTLV64(BMP_STAT_TYPE_ADJ_RIB_IN, 200),
			NewBMPStatsTLVPerAfiSafi64(BMP_STAT_TYPE_PER_AFI_SAFI_LOC_RIB, bgp.AFI_IP, bgp.SAFI_UNICAST, 300),
		},
	)
	verify(t, s0)
}

func Test_StatisticsReportAdjRIBOut(t *testing.T) {
	p0 := NewBMPPeerHeader(0, 8, 1000, netip.MustParseAddr("10.0.0.1"), 12345, netip.MustParseAddr("10.0.0.2"), 1)
	s0 := NewBMPStatisticsReport(
		*p0,
		[]BMPStatsTLVInterface{
			NewBMPStatsTLV64(BMP_STAT_TYPE_ADJ_RIB_OUT_POST_POLICY, 200),
			NewBMPStatsTLVPerAfiSafi64(BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_OUT_POST_POLICY, bgp.AFI_IP, bgp.SAFI_UNICAST, 300),
		},
	)
	verify(t, s0)
}

func Test_StatisticsReportRFC9972(t *testing.T) {
	// Check the assigned wire numbers independently of the named constants.
	for _, tt := range []struct {
		typ      uint16
		wireType uint16
		length   uint16
	}{
		{BMP_STAT_TYPE_ADJ_RIB_IN_PRE_POLICY, 18, 8},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_PRE_POLICY, 19, 11},
		{BMP_STAT_TYPE_ADJ_RIB_IN_POST_POLICY, 20, 8},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_POST_POLICY, 21, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_REJECTED, 22, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_ACCEPTED, 23, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ROUTES_SUPPRESSED, 26, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ROUTES_GR_STALE, 27, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ROUTES_LLGR_STALE, 28, 11},
		{BMP_STAT_TYPE_ADJ_RIB_IN_REMAINING_RECEIVED_ROUTES, 29, 8},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_REMAINING_RECEIVED_ROUTES, 30, 11},
		{BMP_STAT_TYPE_REMAINING_LICENSED_ROUTES, 31, 8},
		{BMP_STAT_TYPE_PER_AFI_SAFI_REMAINING_LICENSED_ROUTES, 32, 11},
		{BMP_STAT_TYPE_ADJ_RIB_IN_AS_PATH_TOO_LONG, 33, 8},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_AS_PATH_TOO_LONG, 34, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_RPKI_INVALID, 35, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_RPKI_VALID, 36, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_IN_RPKI_NOT_FOUND, 37, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_OUT_REJECTED, 38, 11},
		{BMP_STAT_TYPE_ADJ_RIB_OUT_AS_PATH_TOO_LONG, 39, 8},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_OUT_AS_PATH_TOO_LONG, 40, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_OUT_RPKI_INVALID, 41, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_OUT_RPKI_VALID, 42, 11},
		{BMP_STAT_TYPE_PER_AFI_SAFI_ADJ_RIB_OUT_RPKI_NOT_FOUND, 43, 11},
	} {
		t.Run(strconv.Itoa(int(tt.wireType)), func(t *testing.T) {
			const value uint64 = 0x0102030405060708
			var stat BMPStatsTLVInterface = NewBMPStatsTLV64(tt.typ, value)
			if tt.length == 11 {
				stat = NewBMPStatsTLVPerAfiSafi64(tt.typ, 2, 1, value)
			}
			report := BMPStatisticsReport{Stats: []BMPStatsTLVInterface{stat}}
			data, err := report.Serialize()
			require.NoError(t, err)
			require.Len(t, data, 8+int(tt.length))
			assert.Equal(t, tt.wireType, binary.BigEndian.Uint16(data[4:6]))
			assert.Equal(t, tt.length, binary.BigEndian.Uint16(data[6:8]))
			var decoded BMPStatisticsReport
			require.NoError(t, decoded.ParseBody(nil, data))
			assert.Equal(t, uint32(1), decoded.Count)
			assert.Equal(t, report.Stats, decoded.Stats)

			// Known types must reject a length that would select another fallback.
			wrongLength := uint16(8)
			if tt.length == 8 {
				wrongLength = 11
			}
			bad := make([]byte, 8+int(wrongLength))
			copy(bad, data)
			binary.BigEndian.PutUint16(bad[6:8], wrongLength)
			require.Error(t, (&BMPStatisticsReport{}).ParseBody(nil, bad))
		})
	}
}

func Test_StatisticsReportUnknownPerAFISAFI(t *testing.T) {
	// Experimental types use the AFI/SAFI and 64-bit gauge fallback.
	// A known TLV follows them.
	data := []byte{
		0, 0, 0, 3,
		0xff, 0xfb, 0, 11, 0, 2, 1, 1, 2, 3, 4, 5, 6, 7, 8,
		0xff, 0xfc, 0, 11, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 3,
		0, 0, 0, 4, 0, 0, 0, 7,
	}
	var report BMPStatisticsReport
	require.NoError(t, report.ParseBody(nil, data))
	assert.Equal(t, uint32(3), report.Count)
	assert.Equal(t, []BMPStatsTLVInterface{
		NewBMPStatsTLVPerAfiSafi64(65531, 2, 1, 0x0102030405060708),
		NewBMPStatsTLVPerAfiSafi64(65532, 1, 1, 3),
		NewBMPStatsTLV32(0, 7),
	}, report.Stats)
	encoded, err := report.Serialize()
	require.NoError(t, err)
	assert.Equal(t, data, encoded)

	// Reject an unknown 11-byte value that ends before its declared length.
	truncated := append([]byte{0, 0, 0, 1}, data[4:18]...)
	require.Error(t, (&BMPStatisticsReport{}).ParseBody(nil, truncated))
}

func Test_RouteMirroring(t *testing.T) {
	p0 := NewBMPPeerHeader(0, 0, 1000, netip.MustParseAddr("10.0.0.1"), 70000, netip.MustParseAddr("10.0.0.2"), 1)
	s0 := NewBMPRouteMirroring(
		*p0,
		[]BMPRouteMirrTLVInterface{
			NewBMPRouteMirrTLV16(BMP_ROUTE_MIRRORING_TLV_TYPE_INFO, BMP_ROUTE_MIRRORING_INFO_MSG_LOST),
			NewBMPRouteMirrTLVUnknown(0xff, []byte{0x01, 0x02, 0x03, 0x04}),
			// RFC7854: BGP Message TLV MUST occur last in the list of TLVs
			NewBMPRouteMirrTLVBGPMsg(BMP_ROUTE_MIRRORING_TLV_TYPE_BGP_MSG, bgp.NewTestBGPOpenMessage()),
		},
	)
	verify(t, s0)
}

func Test_BogusHeader(t *testing.T) {
	h, err := ParseBMPMessage(make([]byte, 10))
	assert.Nil(t, h)
	assert.NotNil(t, err)
}

func Test_RouteMonitoringUnknownType(t *testing.T) {
	data := []byte{0x03, 0x00, 0x00, 0x00, 0xe4, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01, 0x04, 0x70, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x1b, 0x1b, 0xd8, 0xda, 0xfc, 0xa4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2b, 0xb5, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2b, 0xb5, 0x7f, 0xff, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8, 0x80, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xeb, 0x80, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x80, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xeb, 0x80, 0x03, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0x80, 0x04, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x54, 0x80, 0x05, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8, 0x80, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xa0}
	_, err := ParseBMPMessage(data)
	require.NoError(t, err)
}

func Test_TLV16RejectsShortLength(t *testing.T) {
	// The Termination "Reason" and Route-Mirroring "Information" TLVs both
	// carry a fixed 2-octet value, but their value parsers read those two
	// octets without checking the declared TLV length. The enclosing loop
	// only guarantees len(data) >= Length, so a TLV announcing a length
	// below 2 made ParseValue read past its own value into the following
	// TLV. Reject the mismatched length up front, like the Stats TLV parsers.

	// type=Reason(1), length=1, then a String(0) TLV; the 2-octet read
	// straddles the TLV boundary.
	shortReason := []byte{0x00, 0x01, 0x00, 0x01, 0xaa, 0x00, 0x00, 0x00, 0x01, 0x58}
	require.Error(t, (&BMPTermination{}).ParseBody(nil, shortReason))
	// A correctly sized Reason still decodes.
	require.NoError(t, (&BMPTermination{}).ParseBody(nil, []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01}))

	// type=Information(1), length=1, followed by another Information TLV.
	shortInfo := []byte{0x00, 0x01, 0x00, 0x01, 0xaa, 0x00, 0x01, 0x00, 0x02, 0xbb, 0xcc}
	require.Error(t, (&BMPRouteMirroring{}).ParseBody(nil, shortInfo))
	require.NoError(t, (&BMPRouteMirroring{}).ParseBody(nil, []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01}))
}

//nolint:errcheck
func FuzzParseBMPMessage(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		ParseBMPMessage(data)
	})
}

// grep -r DecodeFromBytes pkg/packet/bmp/ | grep -e ":func " | perl -pe 's|func \(.* \*(.*?)\).*|(&\1\{\})\.DecodeFromBytes(data)|g' | awk -F ':' '{print $2}'
//
//nolint:errcheck
func FuzzDecodeFromBytes(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		(&BMPHeader{}).DecodeFromBytes(data)
		(&BMPPeerHeader{}).DecodeFromBytes(data)
	})
}

func Test_RouteMirroringBGPMsgTLVHonoursItsLength(t *testing.T) {
	// The BGP Message TLV carries a complete BGP message inside its own
	// value. Its parser handed the whole remainder of the body to
	// ParseBGPMessage instead of the Length octets it declared, so the
	// embedded BGP header's own length field decided where the mirrored
	// message ended. A message announcing more octets than the TLV holds
	// was decoded out of the bytes that follow it.

	// A 19-octet KEEPALIVE-shaped header whose length field claims 23.
	// The 4 extra octets it asks for are the next TLV's header.
	mirrored := make([]byte, 19)
	for i := range 16 {
		mirrored[i] = 0xff
	}
	binary.BigEndian.PutUint16(mirrored[16:18], 23)
	mirrored[18] = bgp.BGP_MSG_ROUTE_REFRESH

	data := []byte{0x00, 0x00, 0x00, 0x13} // type=BGP Message(0), length=19
	data = append(data, mirrored...)
	// Information TLV: type=1, length=2, value=0x0001 (message lost).
	data = append(data, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01)

	body := &BMPRouteMirroring{}
	require.Error(t, body.ParseBody(nil, data))

	// A mirrored message that fits inside its TLV still decodes, and the
	// TLV that follows it is parsed on its own.
	rr, err := bgp.NewBGPRouteRefreshMessage(1, 0, 1).Serialize()
	require.NoError(t, err)
	require.Len(t, rr, 23)
	good := []byte{0x00, 0x00, 0x00, 0x17}
	good = append(good, rr...)
	good = append(good, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01)

	body = &BMPRouteMirroring{}
	require.NoError(t, body.ParseBody(nil, good))
	require.Len(t, body.Info, 2)
	msg, ok := body.Info[0].(*BMPRouteMirrTLVBGPMsg)
	require.True(t, ok)
	require.Equal(t, uint8(bgp.BGP_MSG_ROUTE_REFRESH), msg.Value.Header.Type)
	info, ok := body.Info[1].(*BMPRouteMirrTLV16)
	require.True(t, ok)
	require.Equal(t, uint16(BMP_ROUTE_MIRRORING_INFO_MSG_LOST), info.Value)
}

func Test_RouteMirroringBGPMsgTLVPayloadIsUsedAsIs(t *testing.T) {
	// RFC 7854 4.7 asks for "verbatim duplication of messages as received".
	// A sender that kept the octets it received puts them in Payload, and
	// they go out untouched. Re-encoding Value cannot do this: the encoder
	// is not given the marshalling options the message was parsed with.
	msg := bgp.NewBGPRouteRefreshMessage(1, 0, 1)
	// Bytes that do not match Value, so the test can tell them apart.
	payload := []byte{0x01, 0x02, 0x03}

	tlv := NewBMPRouteMirrTLVBGPMsg(BMP_ROUTE_MIRRORING_TLV_TYPE_BGP_MSG, msg)
	tlv.Payload = payload
	buf, err := tlv.Serialize()
	require.NoError(t, err)
	require.Equal(t, uint16(len(payload)), binary.BigEndian.Uint16(buf[2:4]))
	require.Equal(t, payload, buf[4:])

	// Without a Payload the TLV still encodes Value, as it always did.
	tlv = NewBMPRouteMirrTLVBGPMsg(BMP_ROUTE_MIRRORING_TLV_TYPE_BGP_MSG, msg)
	buf, err = tlv.Serialize()
	require.NoError(t, err)
	want, err := msg.Serialize()
	require.NoError(t, err)
	require.Equal(t, want, buf[4:])
}

func Test_RouteMirroringIsParsedWithTheSessionOptions(t *testing.T) {
	// The mirrored message is a PDU of the monitored session. An UPDATE
	// from a peer that negotiated ADD-PATH carries a 4 octet path
	// identifier in front of every NLRI, so it can only be decoded with
	// that session's options. BMPRouteMirroring.ParseBody took the options
	// and threw them away, and the NLRIs were then read 4 octets out of
	// step. That produced a list of prefixes that were never advertised,
	// and it reported no error.
	options := []*bgp.MarshallingOption{{
		AddPath: map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_BOTH},
	}}
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.0.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	wire, err := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), nh,
	}, []bgp.PathNLRI{{NLRI: nlri, ID: 7}}).Serialize(options...)
	require.NoError(t, err)

	ph := NewBMPPeerHeader(BMP_PEER_TYPE_GLOBAL, 0, 0,
		netip.MustParseAddr("198.51.100.1"), 65001,
		netip.MustParseAddr("198.51.100.1"), 100)
	tlv := NewBMPRouteMirrTLVBGPMsg(BMP_ROUTE_MIRRORING_TLV_TYPE_BGP_MSG, nil)
	tlv.Payload = wire
	buf, err := NewBMPRouteMirroring(*ph, []BMPRouteMirrTLVInterface{tlv}).Serialize()
	require.NoError(t, err)

	m, err := ParseBMPMessageWithOptions(buf, func(BMPPeerHeader) []*bgp.MarshallingOption {
		return options
	})
	require.NoError(t, err)

	got := m.Body.(*BMPRouteMirroring).Info[0].(*BMPRouteMirrTLVBGPMsg)
	update := got.Value.Body.(*bgp.BGPUpdate)
	require.Len(t, update.NLRI, 1)
	require.Equal(t, uint32(7), update.NLRI[0].ID)
	require.Equal(t, "10.3.0.0/24", update.NLRI[0].NLRI.String())
}

func Test_RouteMonitoringTwoByteASFlag(t *testing.T) {
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("198.51.100.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)

	asPath2 := bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 23456}),
	})
	asPath2As4 := bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 4200000001}),
	})
	asPath4 := bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{4200000001, 4200000002}),
	})

	t.Run("a-flag decodes 2-byte AS_PATH", func(t *testing.T) {
		update := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), asPath2As4, nh,
		}, []bgp.PathNLRI{{NLRI: nlri}})
		ph := NewBMPPeerHeader(BMP_PEER_TYPE_GLOBAL, BMP_PEER_FLAG_TWO_AS, 0,
			netip.MustParseAddr("192.0.2.1"), 65001,
			netip.MustParseAddr("192.0.2.1"), 100)

		buf, err := NewBMPRouteMonitoring(*ph, update).Serialize()
		require.NoError(t, err)

		m, err := ParseBMPMessage(buf)
		require.NoError(t, err)

		gotUpdate := m.Body.(*BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate)
		gotAsPath := gotUpdate.PathAttributes[1].(*bgp.PathAttributeAsPath)
		require.Len(t, gotAsPath.Value, 1)
		// AS4_PATH is merged into AS_PATH.
		assert.Equal(t, []uint32{65001, 4200000001}, gotAsPath.Value[0].GetAS())
		assert.Len(t, gotUpdate.PathAttributes, 3)

		buf2, err := m.Serialize()
		require.NoError(t, err)
		assert.Equal(t, buf, buf2)
	})

	t.Run("a-flag combines with caller options without mutating slice", func(t *testing.T) {
		opt := &bgp.MarshallingOption{
			AddPath: map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_BOTH},
		}
		update := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), asPath2, nh,
		}, []bgp.PathNLRI{{NLRI: nlri, ID: 42}})
		ph := NewBMPPeerHeader(BMP_PEER_TYPE_GLOBAL, BMP_PEER_FLAG_TWO_AS, 0,
			netip.MustParseAddr("192.0.2.1"), 65001,
			netip.MustParseAddr("192.0.2.1"), 100)

		buf, err := NewBMPRouteMonitoring(*ph, update).Serialize(opt)
		require.NoError(t, err)

		callerOpts := make([]*bgp.MarshallingOption, 1, 4)
		callerOpts[0] = opt
		m, err := ParseBMPMessageWithOptions(buf, func(BMPPeerHeader) []*bgp.MarshallingOption {
			return callerOpts
		})
		require.NoError(t, err)
		assert.Len(t, callerOpts, 1)
		assert.Nil(t, callerOpts[:2][1])

		gotUpdate := m.Body.(*BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate)
		require.Len(t, gotUpdate.NLRI, 1)
		assert.Equal(t, uint32(42), gotUpdate.NLRI[0].ID)
		gotAsPath := gotUpdate.PathAttributes[1].(*bgp.PathAttributeAsPath)
		require.Len(t, gotAsPath.Value, 1)
		assert.Equal(t, []uint32{65001, 23456}, gotAsPath.Value[0].GetAS())
	})

	t.Run("a-flag unset decodes 4-byte AS_PATH", func(t *testing.T) {
		update := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), asPath4, nh,
		}, []bgp.PathNLRI{{NLRI: nlri}})
		ph := NewBMPPeerHeader(BMP_PEER_TYPE_GLOBAL, 0, 0,
			netip.MustParseAddr("192.0.2.1"), 4200000001,
			netip.MustParseAddr("192.0.2.1"), 100)

		buf, err := NewBMPRouteMonitoring(*ph, update).Serialize()
		require.NoError(t, err)

		m, err := ParseBMPMessage(buf)
		require.NoError(t, err)

		gotUpdate := m.Body.(*BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate)
		gotAsPath := gotUpdate.PathAttributes[1].(*bgp.PathAttributeAsPath)
		require.Len(t, gotAsPath.Value, 1)
		param, ok := gotAsPath.Value[0].(*bgp.As4PathParam)
		require.True(t, ok, "expected 4-byte As4PathParam, got %T", gotAsPath.Value[0])
		assert.Equal(t, []uint32{4200000001, 4200000002}, param.AS)
	})

	t.Run("loc-rib ignores reserved A-flag bit and keeps 4-byte AS_PATH", func(t *testing.T) {
		update := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), asPath4, nh,
		}, []bgp.PathNLRI{{NLRI: nlri}})
		ph := NewBMPPeerHeader(BMP_PEER_TYPE_LOCAL_RIB, BMP_PEER_FLAG_TWO_AS, 0,
			netip.Addr{}, 65001,
			netip.MustParseAddr("192.0.2.1"), 100)

		buf, err := NewBMPRouteMonitoring(*ph, update).Serialize()
		require.NoError(t, err)

		m, err := ParseBMPMessage(buf)
		require.NoError(t, err)

		gotUpdate := m.Body.(*BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate)
		gotAsPath := gotUpdate.PathAttributes[1].(*bgp.PathAttributeAsPath)
		require.Len(t, gotAsPath.Value, 1)
		param, ok := gotAsPath.Value[0].(*bgp.As4PathParam)
		require.True(t, ok, "expected 4-byte As4PathParam, got %T", gotAsPath.Value[0])
		assert.Equal(t, []uint32{4200000001, 4200000002}, param.AS)
	})

	t.Run("route mirroring ignores A-flag", func(t *testing.T) {
		wire, err := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), asPath4, nh,
		}, []bgp.PathNLRI{{NLRI: nlri}}).Serialize()
		require.NoError(t, err)

		ph := NewBMPPeerHeader(BMP_PEER_TYPE_GLOBAL, BMP_PEER_FLAG_TWO_AS, 0,
			netip.MustParseAddr("192.0.2.1"), 65001,
			netip.MustParseAddr("192.0.2.1"), 100)
		tlv := NewBMPRouteMirrTLVBGPMsg(BMP_ROUTE_MIRRORING_TLV_TYPE_BGP_MSG, nil)
		tlv.Payload = wire
		buf, err := NewBMPRouteMirroring(*ph, []BMPRouteMirrTLVInterface{tlv}).Serialize()
		require.NoError(t, err)

		m, err := ParseBMPMessage(buf)
		require.NoError(t, err)

		got := m.Body.(*BMPRouteMirroring).Info[0].(*BMPRouteMirrTLVBGPMsg)
		gotUpdate := got.Value.Body.(*bgp.BGPUpdate)
		gotAsPath := gotUpdate.PathAttributes[1].(*bgp.PathAttributeAsPath)
		require.Len(t, gotAsPath.Value, 1)
		param, ok := gotAsPath.Value[0].(*bgp.As4PathParam)
		require.True(t, ok, "expected 4-byte As4PathParam, got %T", gotAsPath.Value[0])
		assert.Equal(t, []uint32{4200000001, 4200000002}, param.AS)
	})
}

// A message is still parsed if only a path attribute is discarded. Here it is
// AS4_PATH in a message with four-octet AS numbers.
func TestParseDiscardedAttribute(t *testing.T) {
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("198.51.100.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	as4Path := []byte{0x02, 0x01, 0x00, 0x06, 0x1a, 0x80} // 400000
	update := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
			bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001}),
		}),
		nh,
		bgp.NewPathAttributeUnknown(bgp.PathAttrFlags[bgp.BGP_ATTR_TYPE_AS4_PATH], bgp.BGP_ATTR_TYPE_AS4_PATH, as4Path),
	}, []bgp.PathNLRI{{NLRI: nlri}})
	wire, err := update.Serialize()
	require.NoError(t, err)
	ph := NewBMPPeerHeader(BMP_PEER_TYPE_GLOBAL, 0, 0,
		netip.MustParseAddr("192.0.2.1"), 65001,
		netip.MustParseAddr("192.0.2.1"), 100)

	check := func(t *testing.T, msg *bgp.BGPMessage) {
		t.Helper()
		got := msg.Body.(*bgp.BGPUpdate)
		require.Len(t, got.NLRI, 1)
		require.Len(t, got.PathAttributes, 3)
		assert.Equal(t, []uint32{65001}, got.PathAttributes[1].(*bgp.PathAttributeAsPath).Value[0].GetAS())
	}

	t.Run("route monitoring", func(t *testing.T) {
		buf, err := NewBMPRouteMonitoring(*ph, update).Serialize()
		require.NoError(t, err)
		m, err := ParseBMPMessage(buf)
		require.NoError(t, err)
		check(t, m.Body.(*BMPRouteMonitoring).BGPUpdate)
	})

	t.Run("route mirroring", func(t *testing.T) {
		tlv := NewBMPRouteMirrTLVBGPMsg(BMP_ROUTE_MIRRORING_TLV_TYPE_BGP_MSG, nil)
		tlv.Payload = wire
		buf, err := NewBMPRouteMirroring(*ph, []BMPRouteMirrTLVInterface{tlv}).Serialize()
		require.NoError(t, err)
		m, err := ParseBMPMessage(buf)
		require.NoError(t, err)
		check(t, m.Body.(*BMPRouteMirroring).Info[0].(*BMPRouteMirrTLVBGPMsg).Value)
	})
}
