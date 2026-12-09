// Copyright (C) 2026 The GoBGP Authors.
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

package zebra

import (
	"encoding/hex"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The message bodies in this file are the bytes that zebra of FRRouting
// 10.5.1 (Ubuntu 26.04) and 10.7.0 (Alpine Linux 3.25) and GoBGP sent to each
// other over the zserv socket.

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func parseFrrBody(t *testing.T, softwareName string, command uint16, body string) *Message {
	t.Helper()
	data := mustDecodeHex(t, body)
	hdr := &Header{
		Len:     HeaderSize(6) + uint16(len(data)),
		Marker:  frrHeaderMarker,
		Version: 6,
		Command: APIType(command),
	}
	m, err := parseMessage(hdr, data, NewSoftware(6, softwareName))
	require.NoError(t, err)
	return m
}

// The values are the positions in zebra_message_types_t of lib/zclient.h of
// each FRRouting version.
func Test_apiTypeFrr9dot1AndFrr10(t *testing.T) {
	apiTypes := []APIType{
		interfaceAdd, interfaceDelete, interfaceAddressAdd, interfaceAddressDelete, interfaceUp, interfaceDown,
		RouteAdd, RouteDelete, redistributeAdd, routerIDAdd, routerIDUpdate, Hello,
		nexthopRegister, nexthopUnregister, nexthopUpdate, RedistributeRouteAdd, RedistributeRouteDel,
		vrfLabel, ipv4NexthopLookupMRIB,
		labelManagerConnect, labelManagerConnectAsync, getLabelChunk, releaseLabelChunk,
	}
	frr8dot2 := []APIType{0, 1, 2, 3, 4, 5, 8, 9, 11, 15, 17, 18, 20, 21, 22, 30, 31, 35, 41, 50, 51, 52, 53}
	frr9dot1 := []APIType{0, 1, 2, 3, 4, 5, 8, 9, 11, 15, 17, 18, 20, 21, 22, 30, 31, 35, 40, 49, 50, 51, 52}
	frr10dot0 := []APIType{0, 1, 2, 3, 4, 5, 9, 10, 12, 16, 18, 19, 21, 22, 23, 31, 32, 36, 41, 50, 51, 52, 53}
	frr10dot2 := []APIType{0, 1, 2, 3, 4, 5, 9, 10, 12, 16, 18, 19, 21, 22, 23, 31, 32, 35, 40, 49, 50, 51, 52}
	tests := []struct {
		softwareName string
		each         []APIType
	}{
		{"frr8.2", frr8dot2},
		{"frr8.5", frr8dot2},
		{"frr9.0", frr8dot2},
		{"frr9.1", frr9dot1},
		{"frr10.0", frr10dot0},
		{"frr10.1", frr10dot0},
		{"frr10.2", frr10dot2},
		{"frr10.3", frr10dot2},
		{"frr10.4", frr10dot2},
		{"frr10.5", frr10dot2},
		{"frr10.6", frr10dot2},
		{"frr10.7", frr10dot2},
	}
	for _, tt := range tests {
		t.Run(tt.softwareName, func(t *testing.T) {
			software := NewSoftware(6, tt.softwareName)
			for i, common := range apiTypes {
				assert.Equal(t, tt.each[i], common.ToEach(6, software), common.String())
				assert.Equal(t, common, tt.each[i].ToCommon(6, software), common.String())
			}
		})
	}
	// frr10 has ZEBRA_INTERFACE_SET_ARP at 8. GoBGP does not use it.
	assert.Equal(t, zebraError, APIType(8).ToCommon(6, NewSoftware(6, "frr10.7")))
}

// The values are the positions of the route types in lib/route_types.txt.
func Test_routeTypeFrr10(t *testing.T) {
	frr10 := NewSoftware(6, "frr10.7")
	frr9 := NewSoftware(6, "frr9.1")
	tests := []struct {
		common RouteType
		frr10  RouteType
	}{
		{routeSystem, 0},
		{routeKernel, 1},
		{routeConnect, 2},
		{routeLocal, 3},
		{RouteStatic, 4},
		{RouteBGP, 10},
		{routePIM, 11},
		{routeSRTE, 30},
		{routeTableDirect, 31},
		{routeAll, 32},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.frr10, tt.common.toFrr10(6, frr10), tt.common.String())
		assert.Equal(t, tt.common, tt.frr10.fromFrr10(6, frr10), tt.common.String())
		assert.Equal(t, tt.common, tt.common.toFrr10(6, frr9), tt.common.String())
		assert.Equal(t, tt.common, tt.common.fromFrr10(6, frr9), tt.common.String())
	}
	assert.Equal(t, routeMax, RouteType(33).fromFrr10(6, frr10))

	// The route types in the configuration stay the common values.
	for name, common := range map[string]RouteType{"connect": routeConnect, "static": RouteStatic, "bgp": RouteBGP, "wildcard": routeAll} {
		rt, err := RouteTypeFromString(name, 6, frr10)
		assert.NoError(t, err)
		assert.Equal(t, common, rt)
	}
}

func Test_HelloBodyFrr10(t *testing.T) {
	hello := &HelloBody{redistDefault: RouteBGP}

	// frr10.0 deletes receive_notify and ZEBRA_ROUTE_BGP is 10.
	frr10 := NewSoftware(6, "frr10.7")
	buf, err := hello.serialize(6, frr10)
	require.NoError(t, err)
	assert.Equal(t, mustDecodeHex(t, "0a00000000000000"), buf)
	decoded := &HelloBody{}
	require.NoError(t, decoded.decodeFromBytes(buf, 6, frr10))
	assert.Equal(t, RouteBGP, decoded.redistDefault)

	buf, err = hello.serialize(6, NewSoftware(6, "frr9.1"))
	require.NoError(t, err)
	assert.Equal(t, mustDecodeHex(t, "090000000000000000"), buf)
}

func Test_redistributeBodyFrr10(t *testing.T) {
	// ZEBRA_REDISTRIBUTE_ADD for AFI_IP and ZEBRA_ROUTE_STATIC, which is 4 in frr10.
	b := &redistributeBody{afi: afiIP, redist: RouteStatic}
	buf, err := b.serialize(6, NewSoftware(6, "frr10.7"))
	require.NoError(t, err)
	assert.Equal(t, mustDecodeHex(t, "01040000"), buf)
	buf, err = b.serialize(6, NewSoftware(6, "frr9.1"))
	require.NoError(t, err)
	assert.Equal(t, mustDecodeHex(t, "01030000"), buf)
}

func Test_interfaceUpdateBodyFrr10(t *testing.T) {
	// ZEBRA_INTERFACE_ADD (0) for a veth interface.
	tests := []struct {
		softwareName string
		body         string
		index        uint32
		linkIfindex  uint32
		zifType      uint32
		hardwareAddr string
	}{
		{ // frr10.5 has txqlen, which frr9.1 adds.
			softwareName: "frr10.5",
			body: "72696741000000000000000000000000" + "00000014" + "05" + "0000000000011043" + "00" + "02" +
				"00000000" + "00002710" + "000003e8" + "000005dc" + "000005dc" + "00000000" + "00000013" +
				"00000001" + "00000006" + "660805ce5ca0" + "00",
			index:        20,
			linkIfindex:  19,
			hardwareAddr: "66:08:05:ce:5c:a0",
		},
		{ // frr10.7 also has zif_type, which frr10.6 adds.
			softwareName: "frr10.7",
			body: "72696741000000000000000000000000" + "0000001c" + "05" + "0000000000011043" + "00" + "02" +
				"00000000" + "00002710" + "000003e8" + "000005dc" + "000005dc" + "00000000" + "0000001b" +
				"00000006" + "00000001" + "00000006" + "66be5094db9c" + "00",
			index:        28,
			linkIfindex:  27,
			zifType:      6, // ZEBRA_IF_VETH
			hardwareAddr: "66:be:50:94:db:9c",
		},
	}
	for _, tt := range tests {
		t.Run(tt.softwareName, func(t *testing.T) {
			m := parseFrrBody(t, tt.softwareName, 0, tt.body)
			b, ok := m.Body.(*interfaceUpdateBody)
			require.True(t, ok)
			hardwareAddr, err := net.ParseMAC(tt.hardwareAddr)
			require.NoError(t, err)
			assert.Equal(t, "rigA", b.name)
			assert.Equal(t, tt.index, b.index)
			assert.Equal(t, uint32(0), b.metric)
			assert.Equal(t, uint32(10000), b.speed)
			assert.Equal(t, uint32(1000), b.txqlen)
			assert.Equal(t, uint32(1500), b.mtu)
			assert.Equal(t, uint32(1500), b.mtu6)
			assert.Equal(t, tt.linkIfindex, b.linkIfindex)
			assert.Equal(t, tt.zifType, b.zifType)
			assert.Equal(t, linkTypeEther, b.linktype)
			assert.Equal(t, hardwareAddr, b.hardwareAddr)
		})
	}
}

func Test_IPRouteBodyFrr10(t *testing.T) {
	software := NewSoftware(6, "frr10.7")

	// ZEBRA_ROUTE_ADD (9) for 10.99.1.0/24 via 10.88.0.2 as GoBGP sends it.
	// ZEBRA_ROUTE_BGP is 10 in frr10.
	b := &IPRouteBody{
		Type:    RouteBGP,
		Message: MessageNexthop,
		Safi:    SafiUnicast,
		Prefix: Prefix{
			PrefixLen: 24,
			Prefix:    netip.MustParseAddr("10.99.1.0"),
		},
		Nexthops: []Nexthop{{Gate: netip.MustParseAddr("10.88.0.2")}},
	}
	buf, err := b.serialize(6, software)
	require.NoError(t, err)
	assert.Equal(t, mustDecodeHex(t, "0a"+"0000"+"00000000"+"00000001"+"01"+"02"+"18"+"0a6301"+
		"0001"+"00000000"+"02"+"00"+"0a580002"+"00000000"), buf)

	// ZEBRA_REDISTRIBUTE_ROUTE_ADD (31) for the static route 10.123.0.0/24
	// via 10.88.0.2. ZEBRA_ROUTE_STATIC is 4 in frr10, and the weight of the
	// nexthop has 64 bits since frr10.1.
	m := parseFrrBody(t, "frr10.7", 31, "04"+"0000"+"00000049"+"00000017"+"01"+"02"+"18"+"0a7b00"+
		"0001"+"00000000"+"03"+"04"+"0a580002"+"0000001c"+"0000000000000001"+
		"01"+"00000000"+"00000000")
	r, ok := m.Body.(*IPRouteBody)
	require.True(t, ok)
	assert.Equal(t, RouteStatic, r.Type)
	assert.Equal(t, netip.MustParseAddr("10.123.0.0"), r.Prefix.Prefix)
	assert.Equal(t, uint8(24), r.Prefix.PrefixLen)
	assert.Equal(t, uint8(1), r.Distance)
	assert.Equal(t, uint32(0), r.Metric)
	require.Len(t, r.Nexthops, 1)
	assert.Equal(t, netip.MustParseAddr("10.88.0.2"), r.Nexthops[0].Gate)
	assert.Equal(t, uint32(28), r.Nexthops[0].Ifindex)
	assert.Equal(t, uint32(1), r.Nexthops[0].Weight)

	// ZEBRA_ROUTE_LOCAL (3) and ZEBRA_ROUTE_TABLE_DIRECT (31) are valid in frr10.
	local := &IPRouteBody{API: RedistributeRouteAdd}
	require.NoError(t, local.decodeFromBytes(mustDecodeHex(t, "03"+"0000"+"00000000"+"00000000"+"01"+"02"+"20"+"0a580001"), 6, software))
	assert.Equal(t, routeLocal, local.Type)
	assert.Error(t, (&IPRouteBody{}).decodeFromBytes(mustDecodeHex(t, "21"+"0000"+"00000000"+"00000000"+"01"+"02"+"20"+"0a580001"), 6, software))
}

func Test_NexthopUpdateBodyFrr10(t *testing.T) {
	// ZEBRA_NEXTHOP_UPDATE (23) for the registered nexthop 10.123.0.9, which
	// zebra resolved with the static route 10.123.0.0/24 via 10.88.0.2.
	// The number of nexthops has 16 bits since frr10.3.
	m := parseFrrBody(t, "frr10.7", 23, "00000000"+"0001"+"0002"+"20"+"0a7b0009"+"0002"+"18"+"0a7b0000"+
		"04"+"0000"+"01"+"00000000"+"0001"+
		"00000000"+"03"+"04"+"0a580002"+"0000001c"+"0000000000000001")
	b, ok := m.Body.(*NexthopUpdateBody)
	require.True(t, ok)
	assert.Equal(t, uint8(syscall.AF_INET), b.Prefix.Family)
	assert.Equal(t, RouteStatic, b.Type)
	assert.Equal(t, uint8(1), b.Distance)
	assert.Equal(t, uint32(0), b.Metric)
	require.Len(t, b.Nexthops, 1)
	assert.Equal(t, netip.MustParseAddr("10.88.0.2"), b.Nexthops[0].Gate)
	assert.Equal(t, uint32(28), b.Nexthops[0].Ifindex)
	assert.Equal(t, uint32(1), b.Nexthops[0].Weight)

	// The same nexthop after the static route was deleted.
	m = parseFrrBody(t, "frr10.7", 23, "00000000"+"0001"+"0002"+"20"+"0a7b0009"+"0002"+"00"+"00000000"+
		"00"+"0000"+"00"+"00000000"+"0000")
	b, ok = m.Body.(*NexthopUpdateBody)
	require.True(t, ok)
	assert.Empty(t, b.Nexthops)

	// ZEBRA_NEXTHOP_REGISTER (21) for 10.88.0.2 as GoBGP sends it.
	r := &NexthopRegisterBody{Nexthops: []*RegisteredNexthop{{
		Family: syscall.AF_INET,
		Prefix: netip.MustParseAddr("10.88.0.2"),
	}}}
	buf, err := r.serialize(6, NewSoftware(6, "frr10.7"))
	require.NoError(t, err)
	assert.Equal(t, mustDecodeHex(t, "00"+"00"+"0001"+"0002"+"20"+"0a580002"), buf)
}

func Test_NexthopFrr9AndFrr10(t *testing.T) {
	processFlag := nexthopHasVrfID | nexthopHasType | nexthopHasFlag | nexthopProcessIPToIPIFindex
	nexthop := Nexthop{
		Type:       nexthopTypeIPv4IFIndex,
		Ifindex:    2,
		Gate:       netip.MustParseAddr("192.168.1.1"),
		LabelNum:   1,
		MplsLabels: []uint32{100},
		labelType:  lspBGP,
		Weight:     7,
	}
	prefix := "00000000" + "03" + "06" + "c0a80101" + "00000002" // vrf_id, type, flags, gate, ifindex
	tests := []struct {
		softwareName string
		body         string
		labelType    lspTYPE
	}{
		{"frr8.5", prefix + "01" + "64000000" + "00000007", lspNone},
		{"frr9.0", prefix + "01" + "03" + "64000000" + "00000007", lspBGP}, // frr9.0 adds label_type
		{"frr10.0", prefix + "01" + "03" + "64000000" + "00000007", lspBGP},
		{"frr10.1", prefix + "01" + "03" + "64000000" + "0000000000000007", lspBGP}, // the weight has 64 bits
		{"frr10.7", prefix + "01" + "03" + "64000000" + "0000000000000007", lspBGP},
	}
	for _, tt := range tests {
		t.Run(tt.softwareName, func(t *testing.T) {
			software := NewSoftware(6, tt.softwareName)
			n := nexthop
			want := mustDecodeHex(t, tt.body)
			assert.Equal(t, want, n.encode(6, software, processFlag, MessageNexthop, Flag(0)))

			decoded := Nexthop{}
			size, err := decoded.decode(want, 6, software, syscall.AF_INET, processFlag, MessageNexthop, Flag(0), nexthopType(0))
			require.NoError(t, err)
			assert.Equal(t, len(want), size)
			assert.Equal(t, nexthop.Gate, decoded.Gate)
			assert.Equal(t, nexthop.Ifindex, decoded.Ifindex)
			assert.Equal(t, nexthop.MplsLabels, decoded.MplsLabels)
			assert.Equal(t, tt.labelType, decoded.labelType)
			assert.Equal(t, nexthop.Weight, decoded.Weight)
		})
	}

	// A weight that is larger than 32 bits becomes the maximum.
	decoded := Nexthop{}
	_, err := decoded.decode(mustDecodeHex(t, "00000000"+"03"+"04"+"c0a80101"+"00000002"+"0000000100000000"),
		6, NewSoftware(6, "frr10.7"), syscall.AF_INET, processFlag, MessageNexthop, Flag(0), nexthopType(0))
	require.NoError(t, err)
	assert.Equal(t, uint32(0xffffffff), decoded.Weight)
}

func Test_NexthopRmacFrr8dot4(t *testing.T) {
	processFlag := nexthopHasVrfID | nexthopHasType | nexthopHasFlag | nexthopProcessIPToIPIFindex
	rmac := "0200000000aa"
	base := "c0a80101" + "00000002" // gate, ifindex

	// Until frr8.3, ZEBRA_FLAG_EVPN_ROUTE of the route shows that the
	// nexthop has the router MAC.
	frr8dot3 := NewSoftware(6, "frr8.3")
	decoded := Nexthop{}
	data := mustDecodeHex(t, "00000000"+"03"+"00"+base+rmac)
	size, err := decoded.decode(data, 6, frr8dot3, syscall.AF_INET, processFlag, MessageNexthop, flagEvpnRoute, nexthopType(0))
	require.NoError(t, err)
	assert.Equal(t, len(data), size)
	assert.Equal(t, [6]byte{0x02, 0, 0, 0, 0, 0xaa}, decoded.rmac)

	// Since frr8.4, ZAPI_NEXTHOP_FLAG_EVPN of the nexthop shows it.
	frr8dot4 := NewSoftware(6, "frr8.4")
	decoded = Nexthop{}
	data = mustDecodeHex(t, "00000000"+"03"+"40"+base+rmac)
	size, err = decoded.decode(data, 6, frr8dot4, syscall.AF_INET, processFlag, MessageNexthop, Flag(0), nexthopType(0))
	require.NoError(t, err)
	assert.Equal(t, len(data), size)
	assert.Equal(t, [6]byte{0x02, 0, 0, 0, 0, 0xaa}, decoded.rmac)

	decoded = Nexthop{}
	data = mustDecodeHex(t, "00000000"+"03"+"00"+base)
	size, err = decoded.decode(data, 6, frr8dot4, syscall.AF_INET, processFlag, MessageNexthop, flagEvpnRoute, nexthopType(0))
	require.NoError(t, err)
	assert.Equal(t, len(data), size)
	assert.Equal(t, [6]byte{}, decoded.rmac)
}
