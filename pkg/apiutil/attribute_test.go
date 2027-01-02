// Copyright (C) 2016 Nippon Telegraph and Telephone Corporation.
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

package apiutil

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_OriginAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.OriginAttribute{
		Origin: 0, // IGP
	}
	a := &api.Attribute{Attr: &api.Attribute_Origin{Origin: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewOriginAttributeFromNative(n.(*bgp.PathAttributeOrigin))
	assert.Equal(input.Origin, output.Origin)
}

func Test_LsAttributeDelayMetricRoundTrip(t *testing.T) {
	assert := assert.New(t)

	input := &api.LsAttribute{
		Link: &api.LsAttributeLink{
			UnidirectionalLinkDelayAnomalous:       true,
			UnidirectionalLinkDelay:                proto.Uint32(8516),
			MinMaxUnidirectionalLinkDelayAnomalous: true,
			MinUnidirectionalLinkDelay:             proto.Uint32(8511),
			MaxUnidirectionalLinkDelay:             proto.Uint32(8527),
			UnidirectionalDelayVariation:           proto.Uint32(51),
		},
	}

	native, err := UnmarshalLsAttribute(input)
	assert.NoError(err)

	if assert.NotNil(native.Link.UnidirectionalLinkDelay) {
		assert.True(native.Link.UnidirectionalLinkDelay.Flags.Anomalous)
		assert.Equal(uint32(8516), native.Link.UnidirectionalLinkDelay.Delay)
	}

	if assert.NotNil(native.Link.MinMaxUnidirectionalLinkDelay) {
		assert.True(native.Link.MinMaxUnidirectionalLinkDelay.Flags.Anomalous)
		assert.Equal(uint32(8511), native.Link.MinMaxUnidirectionalLinkDelay.MinDelay)
		assert.Equal(uint32(8527), native.Link.MinMaxUnidirectionalLinkDelay.MaxDelay)
	}

	if assert.NotNil(native.Link.UnidirectionalDelayVariation) {
		assert.Equal(uint32(51), *native.Link.UnidirectionalDelayVariation)
	}

	pathAttrLs := &bgp.PathAttributeLs{
		TLVs: bgp.NewLsAttributeTLVs(native),
	}
	output, err := NewLsAttributeFromNative(pathAttrLs)
	assert.NoError(err)
	if assert.NotNil(output.Link) {
		assert.True(output.Link.UnidirectionalLinkDelayAnomalous)
		assert.Equal(uint32(8516), output.Link.GetUnidirectionalLinkDelay())
		assert.True(output.Link.MinMaxUnidirectionalLinkDelayAnomalous)
		assert.Equal(uint32(8511), output.Link.GetMinUnidirectionalLinkDelay())
		assert.Equal(uint32(8527), output.Link.GetMaxUnidirectionalLinkDelay())
		assert.Equal(uint32(51), output.Link.GetUnidirectionalDelayVariation())
	}
}

// An unset field must not produce a TLV, and a field set to 0 must.
func Test_LsAttributeLinkPresence(t *testing.T) {
	tests := []struct {
		name string
		link *api.LsAttributeLink
		tlvs []bgp.LsTLVType
	}{
		{"unset", &api.LsAttributeLink{}, nil},
		{"admin group", &api.LsAttributeLink{AdminGroup: proto.Uint32(0)}, []bgp.LsTLVType{bgp.LS_TLV_ADMIN_GROUP}},
		{"TE metric", &api.LsAttributeLink{DefaultTeMetric: proto.Uint32(0)}, []bgp.LsTLVType{bgp.LS_TLV_TE_DEFAULT_METRIC}},
		{"IGP metric", &api.LsAttributeLink{IgpMetric: proto.Uint32(0)}, []bgp.LsTLVType{bgp.LS_TLV_IGP_METRIC}},
		{"bandwidth", &api.LsAttributeLink{Bandwidth: proto.Float32(0)}, []bgp.LsTLVType{bgp.LS_TLV_MAX_LINK_BANDWIDTH}},
		{"reservable bandwidth", &api.LsAttributeLink{ReservableBandwidth: proto.Float32(0)}, []bgp.LsTLVType{bgp.LS_TLV_MAX_RESERVABLE_BANDWIDTH}},
		{"delay", &api.LsAttributeLink{UnidirectionalLinkDelay: proto.Uint32(0)}, []bgp.LsTLVType{bgp.LS_TLV_UNIDIRECTIONAL_LINK_DELAY}},
		{"min and max delay", &api.LsAttributeLink{
			MinUnidirectionalLinkDelay: proto.Uint32(0),
			MaxUnidirectionalLinkDelay: proto.Uint32(0),
		}, []bgp.LsTLVType{bgp.LS_TLV_MIN_MAX_UNIDIRECTIONAL_LINK_DELAY}},
		{"delay variation", &api.LsAttributeLink{UnidirectionalDelayVariation: proto.Uint32(0)}, []bgp.LsTLVType{bgp.LS_TLV_UNIDIRECTIONAL_DELAY_VARIATION}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			native, err := UnmarshalLsAttribute(&api.LsAttribute{Link: tt.link})
			require.NoError(t, err)
			tlvs := bgp.NewLsAttributeTLVs(native)
			var types []bgp.LsTLVType
			for _, tlv := range tlvs {
				types = append(types, tlv.GetLsTLV().Type)
			}
			assert.Equal(t, tt.tlvs, types)

			out, err := NewLsAttributeFromNative(&bgp.PathAttributeLs{TLVs: tlvs})
			require.NoError(t, err)
			assert.True(t, proto.Equal(tt.link, out.Link), "got %v", out.Link)
		})
	}
}

func Test_LsAttributeLinkPartialDelay(t *testing.T) {
	tests := []struct {
		name string
		link *api.LsAttributeLink
		err  string
	}{
		{"min only", &api.LsAttributeLink{MinUnidirectionalLinkDelay: proto.Uint32(100)}, "must be set together"},
		{"max only", &api.LsAttributeLink{MaxUnidirectionalLinkDelay: proto.Uint32(100)}, "must be set together"},
		{"anomalous without min and max", &api.LsAttributeLink{MinMaxUnidirectionalLinkDelayAnomalous: true}, "requires min_unidirectional_link_delay"},
		{"anomalous without delay", &api.LsAttributeLink{UnidirectionalLinkDelayAnomalous: true}, "requires unidirectional_link_delay"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := UnmarshalLsAttribute(&api.LsAttribute{Link: tt.link})
			assert.ErrorContains(t, err, tt.err)
		})
	}
}

func Test_LsAttributeExtendedAdminGroupRoundTrip(t *testing.T) {
	assert := assert.New(t)

	input := &api.LsAttribute{
		Link: &api.LsAttributeLink{
			AdminGroup:         proto.Uint32(0x20),
			ExtendedAdminGroup: []uint32{0x20, 0, 0, 0x10},
		},
	}

	native, err := UnmarshalLsAttribute(input)
	assert.NoError(err)
	assert.Equal([]uint32{0x20, 0, 0, 0x10}, native.Link.ExtendedAdminGroup)

	output, err := NewLsAttributeFromNative(&bgp.PathAttributeLs{TLVs: bgp.NewLsAttributeTLVs(native)})
	assert.NoError(err)
	if assert.NotNil(output.Link) {
		assert.Equal(uint32(0x20), output.Link.GetAdminGroup())
		assert.Equal([]uint32{0x20, 0, 0, 0x10}, output.Link.ExtendedAdminGroup)
	}
}

func Test_LsAttributeSrv6CapabilitiesRoundTrip(t *testing.T) {
	for _, flags := range []uint32{0, 0x4000, 0xffff} {
		ls := &api.LsAttribute{Node: &api.LsAttributeNode{Srv6Capabilities: &api.LsSrv6Capabilities{Flags: flags}}}
		attrs, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
		require.NoError(t, err)
		require.Len(t, attrs, 1)
		wire, err := attrs[0].Serialize()
		require.NoError(t, err)
		var decoded bgp.PathAttributeLs
		require.NoError(t, decoded.DecodeFromBytes(wire))
		output, err := NewLsAttributeFromNative(&decoded)
		require.NoError(t, err)
		require.NotNil(t, output.Node.Srv6Capabilities)
		assert.Equal(t, flags, output.Node.Srv6Capabilities.Flags)
	}

	output, err := NewLsAttributeFromNative(&bgp.PathAttributeLs{})
	require.NoError(t, err)
	assert.Nil(t, output.Node.Srv6Capabilities)

	_, err = UnmarshalLsAttribute(&api.LsAttribute{Node: &api.LsAttributeNode{Srv6Capabilities: &api.LsSrv6Capabilities{Flags: 0x10000}}})
	assert.ErrorContains(t, err, "exceed 16 bits")
}

func Test_LsAttributeSrv6LocatorRoundTrip(t *testing.T) {
	for _, locator := range []*api.LsSrv6Locator{
		{},
		{Flags: 0x80, Algorithm: 128, Metric: 0xffffffff},
	} {
		ls := &api.LsAttribute{Prefix: &api.LsAttributePrefix{Srv6Locator: locator}}
		attrs, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
		require.NoError(t, err)
		require.Len(t, attrs, 1)
		wire, err := attrs[0].Serialize()
		require.NoError(t, err)
		var decoded bgp.PathAttributeLs
		require.NoError(t, decoded.DecodeFromBytes(wire))
		output, err := NewLsAttributeFromNative(&decoded)
		require.NoError(t, err)
		assert.True(t, proto.Equal(locator, output.Prefix.Srv6Locator), "%v != %v", locator, output.Prefix.Srv6Locator)
	}

	output, err := NewLsAttributeFromNative(&bgp.PathAttributeLs{})
	require.NoError(t, err)
	assert.Nil(t, output.Prefix.Srv6Locator)

	for _, locator := range []*api.LsSrv6Locator{{Flags: 0x100}, {Algorithm: 0x100}} {
		_, err = UnmarshalLsAttribute(&api.LsAttribute{Prefix: &api.LsAttributePrefix{Srv6Locator: locator}})
		assert.ErrorContains(t, err, "8-bit values")
	}
}

func TestLsAttributeSrv6EndXSIDRoundTrip(t *testing.T) {
	sids := []*api.LsAttributeLinkSrv6EndXSID{
		{
			EndpointBehavior: 57, Flags: 0xa0, Weight: 10, Sid: "2001:db8::11",
			Srv6SidStructure: &api.LsSrv6SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 24},
		},
		{EndpointBehavior: 57, Algorithm: 128, Weight: 1, Sid: "2001:db8::12", Srv6SidStructure: &api.LsSrv6SIDStructure{}},
		{EndpointBehavior: 57, Weight: 1, Sid: "::ffff:192.0.2.1"},
	}
	ls := &api.LsAttribute{Link: &api.LsAttributeLink{Srv6EndXSids: sids}}
	attrs, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
	require.NoError(t, err)
	require.Len(t, attrs, 1)
	wire, err := attrs[0].Serialize()
	require.NoError(t, err)
	var decoded bgp.PathAttributeLs
	require.NoError(t, decoded.DecodeFromBytes(wire))
	got, err := NewLsAttributeFromNative(&decoded)
	require.NoError(t, err)
	require.Len(t, got.Link.Srv6EndXSids, len(sids))
	for i := range sids {
		assert.True(t, proto.Equal(sids[i], got.Link.Srv6EndXSids[i]), "entry %d: %v", i, got.Link.Srv6EndXSids[i])
	}
}

func TestLsAttributeSrv6EndXSIDValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		sid  *api.LsAttributeLinkSrv6EndXSID
		err  string
	}{
		{name: "empty SID", sid: &api.LsAttributeLinkSrv6EndXSID{}, err: "requires an IPv6 SID"},
		{name: "malformed SID", sid: &api.LsAttributeLinkSrv6EndXSID{Sid: "invalid"}, err: `invalid SRv6 End.X SID "invalid"`},
		{name: "IPv4 SID", sid: &api.LsAttributeLinkSrv6EndXSID{Sid: "192.0.2.1"}, err: "requires an IPv6 SID"},
		{name: "IPv6 SID with zone", sid: &api.LsAttributeLinkSrv6EndXSID{Sid: "fe80::1%eth0"}, err: "address zones cannot be encoded"},
		{name: "endpoint behavior", sid: &api.LsAttributeLinkSrv6EndXSID{EndpointBehavior: 0x10000, Sid: "2001:db8::1"}, err: "out of range"},
		{name: "weight", sid: &api.LsAttributeLinkSrv6EndXSID{Weight: 0x100, Sid: "2001:db8::1"}, err: "out of range"},
		{name: "SID structure", sid: &api.LsAttributeLinkSrv6EndXSID{Sid: "2001:db8::1", Srv6SidStructure: &api.LsSrv6SIDStructure{LocalArg: 0x100}}, err: "out of range"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := UnmarshalLsAttribute(&api.LsAttribute{Link: &api.LsAttributeLink{
				Srv6EndXSids: []*api.LsAttributeLinkSrv6EndXSID{test.sid},
			}})
			require.ErrorContains(t, err, test.err)
		})
	}
}

func Test_LsAttributeSrv6LanEndXSIDRoundTrip(t *testing.T) {
	sids := []*api.LsAttributeLinkSrv6LanEndXSID{
		{
			EndpointBehavior: 57, Flags: 0xa0, Weight: 10, NeighborId: "0000.0000.0002", Sid: "2001:db8::11",
			Srv6SidStructure: &api.LsSrv6SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 24},
		},
		{EndpointBehavior: 57, Algorithm: 128, Weight: 1, NeighborId: "192.0.2.2", Sid: "2001:db8::13", Srv6SidStructure: &api.LsSrv6SIDStructure{}},
		{EndpointBehavior: 57, Weight: 1, NeighborId: "192.0.2.3", Sid: "2001:db8::14"},
	}
	ls := &api.LsAttribute{Link: &api.LsAttributeLink{Srv6LanEndXSids: sids}}
	attrs, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
	require.NoError(t, err)
	require.Len(t, attrs, 1)
	wire, err := attrs[0].Serialize()
	require.NoError(t, err)
	var decoded bgp.PathAttributeLs
	require.NoError(t, decoded.DecodeFromBytes(wire))
	require.Len(t, decoded.TLVs, 3)
	assert.Equal(t, bgp.LsTLVType(bgp.LS_TLV_ISIS_SRV6_LAN_END_X_SID), decoded.TLVs[0].GetLsTLV().Type)
	assert.Equal(t, bgp.LsTLVType(bgp.LS_TLV_OSPFV3_SRV6_LAN_END_X_SID), decoded.TLVs[1].GetLsTLV().Type)

	output, err := NewLsAttributeFromNative(&decoded)
	require.NoError(t, err)
	require.Len(t, output.Link.Srv6LanEndXSids, 3)
	for i := range sids {
		assert.True(t, proto.Equal(sids[i], output.Link.Srv6LanEndXSids[i]), "entry %d: %v", i, output.Link.Srv6LanEndXSids[i])
	}

	for _, test := range []struct {
		name string
		sid  *api.LsAttributeLinkSrv6LanEndXSID
		err  string
	}{
		{name: "unparsable Neighbor ID", sid: &api.LsAttributeLinkSrv6LanEndXSID{NeighborId: "abcdef", Sid: "2001:db8::1"}, err: "System-ID or an OSPFv3 Router-ID"},
		{name: "IPv4 SID", sid: &api.LsAttributeLinkSrv6LanEndXSID{NeighborId: "192.0.2.2", Sid: "192.0.2.1"}, err: "requires an IPv6 SID"},
		{name: "malformed SID", sid: &api.LsAttributeLinkSrv6LanEndXSID{NeighborId: "192.0.2.2", Sid: "invalid"}, err: "invalid SRv6 LAN End.X SID"},
		{name: "endpoint behavior", sid: &api.LsAttributeLinkSrv6LanEndXSID{EndpointBehavior: 0x10000, NeighborId: "192.0.2.2", Sid: "2001:db8::1"}, err: "SRv6 SID field out of range"},
		{name: "flags", sid: &api.LsAttributeLinkSrv6LanEndXSID{Flags: 0x100, NeighborId: "192.0.2.2", Sid: "2001:db8::1"}, err: "SRv6 SID field out of range"},
		{name: "algorithm", sid: &api.LsAttributeLinkSrv6LanEndXSID{Algorithm: 0x100, NeighborId: "192.0.2.2", Sid: "2001:db8::1"}, err: "SRv6 SID field out of range"},
		{name: "weight", sid: &api.LsAttributeLinkSrv6LanEndXSID{Weight: 0x100, NeighborId: "192.0.2.2", Sid: "2001:db8::1"}, err: "SRv6 SID field out of range"},
		{name: "SID structure", sid: &api.LsAttributeLinkSrv6LanEndXSID{NeighborId: "192.0.2.2", Sid: "2001:db8::1", Srv6SidStructure: &api.LsSrv6SIDStructure{LocalBlock: 0x100}}, err: "SRv6 SID structure field out of range"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ls := &api.LsAttribute{Link: &api.LsAttributeLink{Srv6LanEndXSids: []*api.LsAttributeLinkSrv6LanEndXSID{test.sid}}}
			_, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
			assert.ErrorContains(t, err, test.err)
		})
	}
}

func Test_LsAttributePrefixMetricRoundTrip(t *testing.T) {
	assert := assert.New(t)

	metric := uint32(0)
	input := &api.LsAttribute{
		Prefix: &api.LsAttributePrefix{
			IgpFlags:     &api.LsIGPFlags{},
			PrefixMetric: &metric,
		},
	}

	native, err := UnmarshalLsAttribute(input)
	assert.NoError(err)
	if assert.NotNil(native.Prefix.PrefixMetric) {
		assert.Equal(uint32(0), *native.Prefix.PrefixMetric)
	}

	pathAttrLs := &bgp.PathAttributeLs{
		TLVs: bgp.NewLsAttributeTLVs(native),
	}
	output, err := NewLsAttributeFromNative(pathAttrLs)
	assert.NoError(err)
	if assert.NotNil(output.Prefix) && assert.NotNil(output.Prefix.PrefixMetric) {
		assert.Equal(uint32(0), *output.Prefix.PrefixMetric)
	}

	// Without IGP Flags the metric alone still makes the trip.
	metric = 30
	native, err = UnmarshalLsAttribute(&api.LsAttribute{Prefix: &api.LsAttributePrefix{PrefixMetric: &metric}})
	assert.NoError(err)
	if assert.NotNil(native.Prefix.PrefixMetric) {
		assert.Equal(uint32(30), *native.Prefix.PrefixMetric)
	}
}

func Test_AsPathAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.AsPathAttribute{
		Segments: []*api.AsSegment{
			{
				Type:    1, // SET
				Numbers: []uint32{100, 200},
			},
			{
				Type:    2, // SEQ
				Numbers: []uint32{300, 400},
			},
		},
	}

	a := &api.Attribute{Attr: &api.Attribute_AsPath{AsPath: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewAsPathAttributeFromNative(n.(*bgp.PathAttributeAsPath))
	assert.True(proto.Equal(input, output))
}

func Test_NextHopAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.NextHopAttribute{
		NextHop: "192.168.0.1",
	}

	a := &api.Attribute{Attr: &api.Attribute_NextHop{NextHop: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewNextHopAttributeFromNative(n.(*bgp.PathAttributeNextHop))
	assert.True(proto.Equal(input, output))
}

func Test_MultiExitDiscAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.MultiExitDiscAttribute{
		Med: 100,
	}

	a := &api.Attribute{Attr: &api.Attribute_MultiExitDisc{MultiExitDisc: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMultiExitDiscAttributeFromNative(n.(*bgp.PathAttributeMultiExitDisc))
	assert.True(proto.Equal(input, output))
}

func Test_LocalPrefAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.LocalPrefAttribute{
		LocalPref: 100,
	}

	a := &api.Attribute{Attr: &api.Attribute_LocalPref{LocalPref: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewLocalPrefAttributeFromNative(n.(*bgp.PathAttributeLocalPref))
	assert.True(proto.Equal(input, output))
}

func Test_AtomicAggregateAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.AtomicAggregateAttribute{}

	a := &api.Attribute{Attr: &api.Attribute_AtomicAggregate{AtomicAggregate: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewAtomicAggregateAttributeFromNative(n.(*bgp.PathAttributeAtomicAggregate))
	// AtomicAggregateAttribute has no value
	assert.NotNil(output)
}

func Test_AggregatorAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.AggregatorAttribute{
		Asn:     65000,
		Address: "1.1.1.1",
	}

	a := &api.Attribute{Attr: &api.Attribute_Aggregator{Aggregator: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewAggregatorAttributeFromNative(n.(*bgp.PathAttributeAggregator))
	assert.True(proto.Equal(input, output))
}

func Test_CommunitiesAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.CommunitiesAttribute{
		Communities: []uint32{100, 200},
	}

	a := &api.Attribute{Attr: &api.Attribute_Communities{Communities: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewCommunitiesAttributeFromNative(n.(*bgp.PathAttributeCommunities))
	assert.True(proto.Equal(input, output))
}

func Test_OriginatorIdAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.OriginatorIdAttribute{
		Id: "1.1.1.1",
	}

	a := &api.Attribute{Attr: &api.Attribute_OriginatorId{OriginatorId: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewOriginatorIdAttributeFromNative(n.(*bgp.PathAttributeOriginatorId))
	assert.True(proto.Equal(input, output))
}

func Test_ClusterListAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.ClusterListAttribute{
		Ids: []string{"1.1.1.1", "2.2.2.2"},
	}

	a := &api.Attribute{Attr: &api.Attribute_ClusterList{ClusterList: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewClusterListAttributeFromNative(n.(*bgp.PathAttributeClusterList))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv4_UC(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			PrefixLen: 24,
			Prefix:    "192.168.101.0",
		}}},
		{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			PrefixLen: 24,
			Prefix:    "192.168.201.0",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_UNICAST,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv6_UC(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			PrefixLen: 64,
			Prefix:    "2001:db8:1::",
		}}},
		{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			PrefixLen: 64,
			Prefix:    "2001:db8:2::",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_UNICAST,
		},
		NextHops: []string{"2001:db8::1", "fe80::1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv4_MPLS(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_LabeledPrefix{LabeledPrefix: &api.LabeledIPAddressPrefix{
			Labels:    []uint32{100},
			PrefixLen: 24,
			Prefix:    "192.168.101.0",
		}}},
		{Nlri: &api.NLRI_LabeledPrefix{LabeledPrefix: &api.LabeledIPAddressPrefix{
			Labels:    []uint32{200},
			PrefixLen: 24,
			Prefix:    "192.168.201.0",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_MPLS_LABEL,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv6_MPLS(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_LabeledPrefix{LabeledPrefix: &api.LabeledIPAddressPrefix{
			Labels:    []uint32{100},
			PrefixLen: 64,
			Prefix:    "2001:db8:1::",
		}}},
		{Nlri: &api.NLRI_LabeledPrefix{LabeledPrefix: &api.LabeledIPAddressPrefix{
			Labels:    []uint32{200},
			PrefixLen: 64,
			Prefix:    "2001:db8:2::",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_MPLS_LABEL,
		},
		NextHops: []string{"2001:db8::1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv4_ENCAP(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_Encapsulation{Encapsulation: &api.EncapsulationNLRI{
			Address: "192.168.101.1",
		}}},
		{Nlri: &api.NLRI_Encapsulation{Encapsulation: &api.EncapsulationNLRI{
			Address: "192.168.201.1",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_ENCAPSULATION,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv6_ENCAP(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_Encapsulation{Encapsulation: &api.EncapsulationNLRI{
			Address: "2001:db8:1::1",
		}}},
		{Nlri: &api.NLRI_Encapsulation{Encapsulation: &api.EncapsulationNLRI{
			Address: "2001:db8:2::1",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_ENCAPSULATION,
		},
		NextHops: []string{"2001:db8::1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_VPLS(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{
		TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{
			Admin:    65000,
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_Vpls{Vpls: &api.VPLSNLRI{
		Rd:             rd,
		VeId:           101,
		VeBlockOffset:  100,
		VeBlockSize:    10,
		LabelBlockBase: 1000,
	}}}}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_VPLS,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_EVPN_AD_Route(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{
		TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{
			Admin:    65000,
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_EvpnEthernetAd{EvpnEthernetAd: &api.EVPNEthernetAutoDiscoveryRoute{
			Rd: rd,
			Esi: &api.EthernetSegmentIdentifier{
				Type:  0,
				Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
			},
			EthernetTag: 100,
			Label:       200,
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_EVPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_EVPN_MAC_IP_Route(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_EvpnMacadv{EvpnMacadv: &api.EVPNMACIPAdvertisementRoute{
			Rd: rd,
			Esi: &api.EthernetSegmentIdentifier{
				Type:  0,
				Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
			},
			EthernetTag: 100,
			MacAddress:  "aa:bb:cc:dd:ee:ff",
			IpAddress:   "192.168.101.1",
			Labels:      []uint32{200},
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_EVPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_EVPN_MAC_IP_Route_MacOnly(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_EvpnMacadv{EvpnMacadv: &api.EVPNMACIPAdvertisementRoute{
			Rd: rd,
			Esi: &api.EthernetSegmentIdentifier{
				Type:  0,
				Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
			},
			EthernetTag: 100,
			MacAddress:  "aa:bb:cc:dd:ee:ff",
			IpAddress:   "",
			Labels:      []uint32{200},
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_EVPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_EVPN_MC_Route(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_FourOctetAsn{
		FourOctetAsn: &api.RouteDistinguisherFourOctetASN{
			Admin:    65000,
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_EvpnMulticast{EvpnMulticast: &api.EVPNInclusiveMulticastEthernetTagRoute{
			Rd:          rd,
			EthernetTag: 100,
			IpAddress:   "192.168.101.1",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_EVPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_EVPN_ES_Route(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_EvpnEthernetSegment{EvpnEthernetSegment: &api.EVPNEthernetSegmentRoute{
			Rd: rd,
			Esi: &api.EthernetSegmentIdentifier{
				Type:  0,
				Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
			},
			IpAddress: "192.168.101.1",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_EVPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_EVPN_Prefix_Route(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_EvpnIpPrefix{EvpnIpPrefix: &api.EVPNIPPrefixRoute{
			Rd: rd,
			Esi: &api.EthernetSegmentIdentifier{
				Type:  0,
				Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9},
			},
			EthernetTag: 100,
			IpPrefixLen: 24,
			IpPrefix:    "192.168.101.0",
			Label:       200,
			GwAddress:   "172.16.101.1",
		}}},
	}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_EVPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv4_VPN(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_LabeledVpnIpPrefix{
		LabeledVpnIpPrefix: &api.LabeledVPNIPAddressPrefix{
			Labels:    []uint32{100, 200},
			Rd:        rd,
			PrefixLen: 24,
			Prefix:    "192.168.101.0",
		},
	}}}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_MPLS_VPN,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_IPv6_VPN(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_LabeledVpnIpPrefix{
		LabeledVpnIpPrefix: &api.LabeledVPNIPAddressPrefix{
			Labels:    []uint32{100, 200},
			Rd:        rd,
			PrefixLen: 64,
			Prefix:    "2001:db8:1::",
		},
	}}}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_MPLS_VPN,
		},
		NextHops: []string{"2001:db8::1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_RTC_UC(t *testing.T) {
	assert := assert.New(t)

	rt := &api.RouteTarget{Rt: &api.RouteTarget_Ipv4AddressSpecific{
		Ipv4AddressSpecific: &api.IPv4AddressSpecificExtended{
			IsTransitive: true,
			SubType:      0x02, // Route Target
			Address:      "1.1.1.1",
			LocalAdmin:   100,
		},
	}}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_RouteTargetMembership{
		RouteTargetMembership: &api.RouteTargetMembershipNLRI{
			Asn: 65000,
			Rt:  rt,
		},
	}}}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_ROUTE_TARGET_CONSTRAINTS,
		},
		NextHops: []string{"192.168.1.1"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_FS_IPv4_UC(t *testing.T) {
	assert := assert.New(t)

	rules := []*api.FlowSpecRule{
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      1, // Destination Prefix
			PrefixLen: 24,
			Prefix:    "192.168.101.0",
		}}},
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      2, // Source Prefix
			PrefixLen: 24,
			Prefix:    "192.168.201.0",
		}}},
		{Rule: &api.FlowSpecRule_Component{Component: &api.FlowSpecComponent{
			Type: 3, // IP Protocol
			Items: []*api.FlowSpecComponentItem{
				{
					Op:    0x80 | 0x01, // End, EQ
					Value: 6,           // TCP
				},
			},
		}}},
	}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_FlowSpec{FlowSpec: &api.FlowSpecNLRI{
		Rules: rules,
	}}}}
	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_FLOW_SPEC_UNICAST,
		},
		// NextHops: // No nexthop required
		Nlris: nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_FS_IPv4_VPN(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	rules := []*api.FlowSpecRule{
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      1, // Destination Prefix
			PrefixLen: 24,
			Prefix:    "192.168.101.0",
		}}},
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      2, // Source Prefix
			PrefixLen: 24,
			Prefix:    "192.168.201.0",
		}}},
		{Rule: &api.FlowSpecRule_Component{Component: &api.FlowSpecComponent{
			Type: 3, // IP Protocol
			Items: []*api.FlowSpecComponentItem{
				{
					Op:    0x80 | 0x01, // End, EQ
					Value: 6,           // TCP
				},
			},
		}}},
	}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_VpnFlowSpec{VpnFlowSpec: &api.VPNFlowSpecNLRI{
		Rd:    rd,
		Rules: rules,
	}}}}

	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_FLOW_SPEC_VPN,
		},
		// NextHops: // No nexthop required
		Nlris: nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_FS_IPv6_UC(t *testing.T) {
	assert := assert.New(t)

	rules := []*api.FlowSpecRule{
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      1, // Destination Prefix
			PrefixLen: 64,
			Prefix:    "2001:db8:1::",
		}}},
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      2, // Source Prefix
			PrefixLen: 64,
			Prefix:    "2001:db8:2::",
		}}},
		{Rule: &api.FlowSpecRule_Component{Component: &api.FlowSpecComponent{
			Type: 3, // Next Header
			Items: []*api.FlowSpecComponentItem{
				{
					Op:    0x80 | 0x01, // End, EQ
					Value: 6,           // TCP
				},
			},
		}}},
	}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_FlowSpec{FlowSpec: &api.FlowSpecNLRI{
		Rules: rules,
	}}}}

	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_FLOW_SPEC_UNICAST,
		},
		// NextHops: // No nexthop required
		Nlris: nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_FS_IPv6_VPN(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{
		IpAddress: &api.RouteDistinguisherIPAddress{
			Admin:    "1.1.1.1",
			Assigned: 100,
		},
	}}
	rules := []*api.FlowSpecRule{
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      1, // Destination Prefix
			PrefixLen: 64,
			Prefix:    "2001:db8:1::",
		}}},
		{Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      2, // Source Prefix
			PrefixLen: 64,
			Prefix:    "2001:db8:2::",
		}}},
		{Rule: &api.FlowSpecRule_Component{Component: &api.FlowSpecComponent{
			Type: 3, // Next Header
			Items: []*api.FlowSpecComponentItem{
				{
					Op:    0x80 | 0x01, // End, EQ
					Value: 6,           // TCP
				},
			},
		}}},
	}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_VpnFlowSpec{VpnFlowSpec: &api.VPNFlowSpecNLRI{
		Rd:    rd,
		Rules: rules,
	}}}}

	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_FLOW_SPEC_VPN,
		},
		// NextHops: // No nexthop required
		Nlris: nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_FS_L2_VPN(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_IpAddress{IpAddress: &api.RouteDistinguisherIPAddress{
		Admin:    "1.1.1.1",
		Assigned: 100,
	}}}
	rules := []*api.FlowSpecRule{
		{Rule: &api.FlowSpecRule_Mac{Mac: &api.FlowSpecMAC{
			Type:    15, // Source MAC
			Address: "aa:bb:cc:11:22:33",
		}}},
		{Rule: &api.FlowSpecRule_Mac{Mac: &api.FlowSpecMAC{
			Type:    16, // Destination MAC
			Address: "dd:ee:ff:11:22:33",
		}}},
		{Rule: &api.FlowSpecRule_Component{Component: &api.FlowSpecComponent{
			Type: 21, // VLAN ID
			Items: []*api.FlowSpecComponentItem{
				{
					Op:    0x80 | 0x01, // End, EQ
					Value: 100,
				},
			},
		}}},
	}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_VpnFlowSpec{VpnFlowSpec: &api.VPNFlowSpecNLRI{
		Rd:    rd,
		Rules: rules,
	}}}}

	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_L2VPN,
			Safi: api.Family_SAFI_FLOW_SPEC_VPN,
		},
		// NextHops: // No nexthop required
		Nlris: nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_MUPInterworkSegmentDiscoveryRoute(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{
		Admin:    65000,
		Assigned: 100,
	}}}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_MupInterworkSegmentDiscovery{MupInterworkSegmentDiscovery: &api.MUPInterworkSegmentDiscoveryRoute{
		Rd:     rd,
		Prefix: "10.0.0.0/24",
	}}}}

	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_MUP,
		},
		NextHops: []string{"0.0.0.0"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_MUPDirectSegmentDiscoveryRoute(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{
		Admin:    65000,
		Assigned: 100,
	}}}
	nlris := []*api.NLRI{{Nlri: &api.NLRI_MupDirectSegmentDiscovery{MupDirectSegmentDiscovery: &api.MUPDirectSegmentDiscoveryRoute{
		Rd:      rd,
		Address: "10.0.0.1",
	}}}}

	input := &api.MpReachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_MUP,
		},
		NextHops: []string{"0.0.0.0"},
		Nlris:    nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_MpReachNLRIAttribute_MUPType1SessionTransformedRoute(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{
		Admin:    65000,
		Assigned: 100,
	}}}
	tests := []struct {
		name string
		in   *api.MUPType1SessionTransformedRoute
	}{
		{
			name: "IPv4",
			in: &api.MUPType1SessionTransformedRoute{
				Rd:                    rd,
				Prefix:                "192.168.100.1/32",
				Teid:                  12345,
				Qfi:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       "10.0.0.1",
			},
		},
		{
			name: "IPv4_with_SourceAddress",
			in: &api.MUPType1SessionTransformedRoute{
				Rd:                    rd,
				Prefix:                "192.168.100.1/32",
				Teid:                  12345,
				Qfi:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       "10.0.0.1",
				SourceAddressLength:   32,
				SourceAddress:         "10.0.0.2",
			},
		},
		{
			name: "IPv4_with_TLVs",
			in: &api.MUPType1SessionTransformedRoute{
				Rd:                    rd,
				Prefix:                "192.168.100.1/32",
				Teid:                  12345,
				Qfi:                   9,
				EndpointAddressLength: 32,
				EndpointAddress:       "10.0.0.1",
				Tlvs: []*api.MUPTLV{
					{Tlv: &api.MUPTLV_Unknown{Unknown: &api.MUPUnknownTLV{
						Type:  200,
						Value: []byte{0xde, 0xad, 0xbe, 0xef},
					}}},
				},
			},
		},
	}
	for _, tt := range tests {
		nlris := []*api.NLRI{{Nlri: &api.NLRI_MupType_1SessionTransformed{MupType_1SessionTransformed: tt.in}}}

		input := &api.MpReachNLRIAttribute{
			Family: &api.Family{
				Afi:  api.Family_AFI_IP,
				Safi: api.Family_SAFI_MUP,
			},
			NextHops: []string{"0.0.0.0"},
			Nlris:    nlris,
		}

		a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
		n, err := UnmarshalAttribute(a)
		assert.NoError(err)

		output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
		assert.True(proto.Equal(input, output))
	}
}

func Test_MpReachNLRIAttribute_MUPType2SessionTransformedRoute(t *testing.T) {
	assert := assert.New(t)

	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{
		Admin:    65000,
		Assigned: 100,
	}}}
	tests := []struct {
		name string
		in   *api.MUPType2SessionTransformedRoute
	}{
		{
			name: "IPv4",
			in: &api.MUPType2SessionTransformedRoute{
				Rd:                    rd,
				Teid:                  12345,
				EndpointAddressLength: 64,
				EndpointAddress:       "10.0.0.1",
			},
		},
		{
			name: "IPv4_with_TLVs",
			in: &api.MUPType2SessionTransformedRoute{
				Rd:                    rd,
				Teid:                  12345,
				EndpointAddressLength: 64,
				EndpointAddress:       "10.0.0.1",
				Tlvs: []*api.MUPTLV{
					{Tlv: &api.MUPTLV_SessionParameters{SessionParameters: &api.MUPSessionParametersTLV{
						Teid: 54321,
						Qfi:  9,
					}}},
					{Tlv: &api.MUPTLV_InterworkEndpoint{InterworkEndpoint: &api.MUPInterworkEndpointTLV{
						Address: "10.20.30.40",
					}}},
					{Tlv: &api.MUPTLV_SourceAddress{SourceAddress: &api.MUPSourceAddressTLV{
						Address: "2001::100",
					}}},
					{Tlv: &api.MUPTLV_Unknown{Unknown: &api.MUPUnknownTLV{
						Type:  200,
						Value: []byte{0xde, 0xad, 0xbe, 0xef},
					}}},
				},
			},
		},
	}
	for _, tt := range tests {
		nlris := []*api.NLRI{{Nlri: &api.NLRI_MupType_2SessionTransformed{MupType_2SessionTransformed: tt.in}}}

		input := &api.MpReachNLRIAttribute{
			Family: &api.Family{
				Afi:  api.Family_AFI_IP,
				Safi: api.Family_SAFI_MUP,
			},
			NextHops: []string{"0.0.0.0"},
			Nlris:    nlris,
		}

		a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: input}}
		n, err := UnmarshalAttribute(a)
		assert.NoError(err)

		output, _ := NewMpReachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpReachNLRI))
		assert.True(proto.Equal(input, output), tt.name)
	}
}

func Test_MpUnreachNLRIAttribute_IPv4_UC(t *testing.T) {
	assert := assert.New(t)

	nlris := []*api.NLRI{
		{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			PrefixLen: 24,
			Prefix:    "192.168.101.0",
		}}},
		{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			PrefixLen: 24,
			Prefix:    "192.168.201.0",
		}}},
	}

	input := &api.MpUnreachNLRIAttribute{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_UNICAST,
		},
		Nlris: nlris,
	}

	a := &api.Attribute{Attr: &api.Attribute_MpUnreach{MpUnreach: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewMpUnreachNLRIAttributeFromNative(n.(*bgp.PathAttributeMpUnreachNLRI))
	assert.True(proto.Equal(input, output))
}

func Test_ExtendedCommunitiesAttribute(t *testing.T) {
	assert := assert.New(t)

	communities := []*api.ExtendedCommunity{
		{Extcom: &api.ExtendedCommunity_TwoOctetAsSpecific{TwoOctetAsSpecific: &api.TwoOctetAsSpecificExtended{
			IsTransitive: true,
			SubType:      0x02, // ROUTE_TARGET
			Asn:          65001,
			LocalAdmin:   100,
		}}},
		{Extcom: &api.ExtendedCommunity_Ipv4AddressSpecific{Ipv4AddressSpecific: &api.IPv4AddressSpecificExtended{
			IsTransitive: true,
			SubType:      0x02, // ROUTE_TARGET
			Address:      "2.2.2.2",
			LocalAdmin:   200,
		}}},
		{Extcom: &api.ExtendedCommunity_FourOctetAsSpecific{FourOctetAsSpecific: &api.FourOctetAsSpecificExtended{
			IsTransitive: true,
			SubType:      0x02, // ROUTE_TARGET
			Asn:          65003,
			LocalAdmin:   300,
		}}},
		{Extcom: &api.ExtendedCommunity_Validation{Validation: &api.ValidationExtended{
			State: 0, // VALID
		}}},
		{Extcom: &api.ExtendedCommunity_Color{Color: &api.ColorExtended{
			Color: 400,
		}}},
		{Extcom: &api.ExtendedCommunity_Encap{Encap: &api.EncapExtended{
			TunnelType: 8, // VXLAN
		}}},
		{Extcom: &api.ExtendedCommunity_DefaultGateway{DefaultGateway: &api.DefaultGatewayExtended{
			// No value
		}}},
		{Extcom: &api.ExtendedCommunity_Opaque{Opaque: &api.OpaqueExtended{
			IsTransitive: true,
			Value:        []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
		}}},
		{Extcom: &api.ExtendedCommunity_EsiLabel{EsiLabel: &api.ESILabelExtended{
			IsSingleActive: true,
			Label:          500,
		}}},
		{Extcom: &api.ExtendedCommunity_EsImport{EsImport: &api.ESImportRouteTarget{
			EsImport: "aa:bb:cc:dd:ee:ff",
		}}},
		{Extcom: &api.ExtendedCommunity_MacMobility{MacMobility: &api.MacMobilityExtended{
			IsSticky:    true,
			SequenceNum: 1,
		}}},
		{Extcom: &api.ExtendedCommunity_RouterMac{RouterMac: &api.RouterMacExtended{
			Mac: "ff:ee:dd:cc:bb:aa",
		}}},
		{Extcom: &api.ExtendedCommunity_TrafficRate{TrafficRate: &api.TrafficRateExtended{
			Asn:  65004,
			Rate: 100.0,
		}}},
		{Extcom: &api.ExtendedCommunity_TrafficAction{TrafficAction: &api.TrafficActionExtended{
			Terminal: true,
			Sample:   false,
		}}},
		{Extcom: &api.ExtendedCommunity_RedirectTwoOctetAsSpecific{RedirectTwoOctetAsSpecific: &api.RedirectTwoOctetAsSpecificExtended{
			Asn:        65005,
			LocalAdmin: 500,
		}}},
		{Extcom: &api.ExtendedCommunity_RedirectIpv4AddressSpecific{RedirectIpv4AddressSpecific: &api.RedirectIPv4AddressSpecificExtended{
			Address:    "6.6.6.6",
			LocalAdmin: 600,
		}}},
		{Extcom: &api.ExtendedCommunity_RedirectFourOctetAsSpecific{RedirectFourOctetAsSpecific: &api.RedirectFourOctetAsSpecificExtended{
			Asn:        65007,
			LocalAdmin: 700,
		}}},
		{Extcom: &api.ExtendedCommunity_TrafficRemark{TrafficRemark: &api.TrafficRemarkExtended{
			Dscp: 0x0a, // AF11
		}}},
		{Extcom: &api.ExtendedCommunity_MupTwoOctetAsSpecific{MupTwoOctetAsSpecific: &api.MUPTwoOctetAsSpecificExtended{
			SubType:    0x00, // Direct Segment
			Asn:        10,
			LocalAdmin: 100,
		}}},
		{Extcom: &api.ExtendedCommunity_MupIpv4AddressSpecific{MupIpv4AddressSpecific: &api.MUPIPv4AddressSpecificExtended{
			SubType:    0x04, // Interwork Segment
			Address:    "7.7.7.7",
			LocalAdmin: 100,
		}}},
		{Extcom: &api.ExtendedCommunity_MupFourOctetAsSpecific{MupFourOctetAsSpecific: &api.MUPFourOctetAsSpecificExtended{
			SubType:    0x05, // Interwork Segment
			Asn:        65550,
			LocalAdmin: 100,
		}}},
		{Extcom: &api.ExtendedCommunity_Unknown{Unknown: &api.UnknownExtended{
			Type:  0xff, // Max of uint8
			Value: []byte{1, 2, 3, 4, 5, 6, 7},
		}}},
		{Extcom: &api.ExtendedCommunity_LinkBandwidth{LinkBandwidth: &api.LinkBandwidthExtended{
			Asn:       65004,
			Bandwidth: 125000.0,
		}}},
		{Extcom: &api.ExtendedCommunity_LinkBandwidth{LinkBandwidth: &api.LinkBandwidthExtended{
			Asn:          65005,
			Bandwidth:    250000.0,
			IsTransitive: true,
		}}},
		{Extcom: &api.ExtendedCommunity_Vpls{Vpls: &api.VPLSExtended{
			ControlFlags: 0x00,
			Mtu:          1500,
		}}},
		{Extcom: &api.ExtendedCommunity_Etree{Etree: &api.ETreeExtended{
			IsLeaf: true,
			Label:  5001,
		}}},
		{Extcom: &api.ExtendedCommunity_MulticastFlags{MulticastFlags: &api.MulticastFlagsExtended{
			IsIgmpProxy: true,
			IsMldProxy:  false,
		}}},
		{Extcom: &api.ExtendedCommunity_ArpNd{ArpNd: &api.ArpNdExtended{
			IsRouter: true,
			IsProxy:  true,
		}}},
	}

	input := &api.ExtendedCommunitiesAttribute{
		Communities: communities,
	}

	a := &api.Attribute{Attr: &api.Attribute_ExtendedCommunities{ExtendedCommunities: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewExtendedCommunitiesAttributeFromNative(n.(*bgp.PathAttributeExtendedCommunities))
	assert.True(proto.Equal(input, output))
}

func Test_PmsiTunnelAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.PmsiTunnelAttribute{
		Flags: 0x47, // more bits than Leaf Information Required
		Type:  6,    // INGRESS_REPL
		Label: 100,
		Id:    netip.MustParseAddr("1.1.1.1").AsSlice(), // IngressReplTunnelID with IPv4
	}

	a := &api.Attribute{Attr: &api.Attribute_PmsiTunnel{PmsiTunnel: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewPmsiTunnelAttributeFromNative(n.(*bgp.PathAttributePmsiTunnel))
	assert.True(proto.Equal(input, output))
}

func Test_PmsiTunnelAttributeOutOfRange(t *testing.T) {
	for _, tc := range []struct {
		name string
		attr *api.PmsiTunnelAttribute
	}{
		{"flags", &api.PmsiTunnelAttribute{Flags: 0x100, Type: 6, Id: []byte{1, 1, 1, 1}}},
		{"type", &api.PmsiTunnelAttribute{Type: 0x106, Id: []byte{1, 1, 1, 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := UnmarshalAttribute(&api.Attribute{Attr: &api.Attribute_PmsiTunnel{PmsiTunnel: tc.attr}})
			assert.ErrorContains(t, err, "invalid pmsi tunnel "+tc.name)
		})
	}
}

func Test_TunnelEncapAttribute(t *testing.T) {
	assert := assert.New(t)

	subTlvs := []*api.TunnelEncapTLV_TLV{
		{Tlv: &api.TunnelEncapTLV_TLV_Encapsulation{Encapsulation: &api.TunnelEncapSubTLVEncapsulation{
			Key:    100,
			Cookie: []byte{0x11, 0x22, 0x33, 0x44},
		}}},
		{Tlv: &api.TunnelEncapTLV_TLV_Protocol{Protocol: &api.TunnelEncapSubTLVProtocol{
			Protocol: 200,
		}}},
		{Tlv: &api.TunnelEncapTLV_TLV_Color{Color: &api.TunnelEncapSubTLVColor{
			Color: 300,
		}}},
		{Tlv: &api.TunnelEncapTLV_TLV_UdpDestPort{UdpDestPort: &api.TunnelEncapSubTLVUDPDestPort{
			Port: 400,
		}}},
		{Tlv: &api.TunnelEncapTLV_TLV_Unknown{Unknown: &api.TunnelEncapSubTLVUnknown{
			Type:  0xff, // Max of uint8
			Value: []byte{0x55, 0x66, 0x77, 0x88},
		}}},
	}

	input := &api.TunnelEncapAttribute{
		Tlvs: []*api.TunnelEncapTLV{
			{
				Type: 8, // VXLAN
				Tlvs: subTlvs,
			},
		},
	}
	a := &api.Attribute{Attr: &api.Attribute_TunnelEncap{TunnelEncap: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewTunnelEncapAttributeFromNative(n.(*bgp.PathAttributeTunnelEncap))
	assert.True(proto.Equal(input, output))
}

func Test_SRBSIDLabelRoundTrip(t *testing.T) {
	// The API carries an SR-MPLS Binding SID as the plain label value.
	// UnmarshalSRBSID shifts it into the high 20 bits of the 4-octet label
	// stack entry (RFC 9830 Figure 6); MarshalSRBSID must undo that shift so
	// the label survives an unmarshal/marshal round trip.
	const label = 100
	sid := make([]byte, 4)
	binary.BigEndian.PutUint32(sid, label)

	native, err := UnmarshalSRBSID(&api.TunnelEncapSubTLVSRBindingSID{
		Bsid: &api.TunnelEncapSubTLVSRBindingSID_SrBindingSid{
			SrBindingSid: &api.SRBindingSID{Sid: sid, SFlag: true},
		},
	})
	require.NoError(t, err)

	// The native wire value has the label in the high 20 bits.
	srbsid := native.(*bgp.TunnelEncapSubTLVSRBSID)
	require.Equal(t, uint32(label<<12), binary.BigEndian.Uint32(srbsid.BSID.Value))

	out, err := MarshalSRBSID(srbsid)
	require.NoError(t, err)
	assert.Equal(t, uint32(label), binary.BigEndian.Uint32(out.Sid))
	assert.True(t, out.SFlag)
}

func Test_SRBSIDSRv6NotShifted(t *testing.T) {
	// A 16-octet SRv6 SID carried in the Binding SID sub-TLV must be copied
	// verbatim, without the SR-MPLS label shift.
	sid := netip.MustParseAddr("2001:db8::1").AsSlice()
	native := &bgp.TunnelEncapSubTLVSRBSID{
		TunnelEncapSubTLV: bgp.TunnelEncapSubTLV{Type: bgp.ENCAP_SUBTLV_TYPE_SRBINDING_SID, Length: 18},
		BSID:              &bgp.BSID{Value: sid},
	}
	out, err := MarshalSRBSID(native)
	require.NoError(t, err)
	assert.Equal(t, sid, out.Sid)
}

func Test_SRBSIDEmptySid(t *testing.T) {
	// An SR-MPLS Binding SID sub-TLV may carry no SID.
	native, err := UnmarshalSRBSID(&api.TunnelEncapSubTLVSRBindingSID{
		Bsid: &api.TunnelEncapSubTLVSRBindingSID_SrBindingSid{
			SrBindingSid: &api.SRBindingSID{},
		},
	})
	require.NoError(t, err)
	srbsid := native.(*bgp.TunnelEncapSubTLVSRBSID)
	assert.Equal(t, uint16(2), srbsid.Length)
	buf, err := srbsid.Serialize()
	require.NoError(t, err)
	assert.Equal(t, []byte{byte(bgp.ENCAP_SUBTLV_TYPE_SRBINDING_SID), 2, 0, 0}, buf)

	// An SRv6 Binding SID must be 16 octets.
	for _, sid := range [][]byte{nil, {0, 0, 0x64, 0}} {
		_, err := UnmarshalSRBSID(&api.TunnelEncapSubTLVSRBindingSID{
			Bsid: &api.TunnelEncapSubTLVSRBindingSID_Srv6BindingSid{
				Srv6BindingSid: &api.SRv6BindingSID{Sid: sid},
			},
		})
		assert.Error(t, err)
	}
}

func Test_EVPNNilESI(t *testing.T) {
	rd := &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{
		TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{Admin: 65000, Assigned: 100},
	}}
	macadv := func(esi *api.EthernetSegmentIdentifier) *api.NLRI {
		return &api.NLRI{Nlri: &api.NLRI_EvpnMacadv{EvpnMacadv: &api.EVPNMACIPAdvertisementRoute{
			Rd:         rd,
			Esi:        esi,
			MacAddress: "aa:bb:cc:dd:ee:ff",
			IpAddress:  "10.0.0.1",
			Labels:     []uint32{100},
		}}}
	}

	// A missing ESI and an empty value are the zero ESI.
	for _, esi := range []*api.EthernetSegmentIdentifier{nil, {}} {
		n, err := UnmarshalNLRI(bgp.RF_EVPN, macadv(esi))
		require.NoError(t, err)
		r := n.(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
		assert.Equal(t, bgp.ESI_ARBITRARY, r.ESI.Type)
		assert.Equal(t, make([]byte, 9), r.ESI.Value)
		assert.NotEmpty(t, n.String())
	}

	// A value of any other length is an error.
	_, err := UnmarshalNLRI(bgp.RF_EVPN, macadv(&api.EthernetSegmentIdentifier{
		Type:  uint32(bgp.ESI_LACP),
		Value: []byte{1, 2},
	}))
	assert.Error(t, err)
}

func Test_UnmarshalNLRIConstructorError(t *testing.T) {
	// A constructor error must be returned, not a typed nil NLRI.
	fs := &api.NLRI{Nlri: &api.NLRI_FlowSpec{FlowSpec: &api.FlowSpecNLRI{}}}
	n, err := UnmarshalNLRI(bgp.RF_IPv4_UC, fs)
	assert.Error(t, err)
	assert.Nil(t, n)
}

func Test_UnmarshalSRPolicyNLRILength(t *testing.T) {
	sp := func(l uint32, ep []byte) *api.NLRI {
		return &api.NLRI{Nlri: &api.NLRI_SrPolicy{SrPolicy: &api.SRPolicyNLRI{
			Length:        l,
			Distinguisher: 1,
			Color:         2,
			Endpoint:      ep,
		}}}
	}
	v4 := []byte{192, 0, 2, 1}
	v6 := netip.MustParseAddr("2001:db8::1").AsSlice()

	n, err := UnmarshalNLRI(bgp.RF_SR_POLICY_IPv4, sp(96, v4))
	require.NoError(t, err)
	_, err = n.Serialize()
	require.NoError(t, err)
	n, err = UnmarshalNLRI(bgp.RF_SR_POLICY_IPv6, sp(192, v6))
	require.NoError(t, err)
	_, err = n.Serialize()
	require.NoError(t, err)

	for _, tc := range []struct {
		rf bgp.Family
		l  uint32
		ep []byte
	}{
		{bgp.RF_SR_POLICY_IPv4, 0, v4},
		{bgp.RF_SR_POLICY_IPv4, 96, v6},
		{bgp.RF_SR_POLICY_IPv4, 192, v6},
		{bgp.RF_SR_POLICY_IPv6, 192, v4},
		{bgp.RF_IPv4_UC, 96, v4},
	} {
		_, err := UnmarshalNLRI(tc.rf, sp(tc.l, tc.ep))
		assert.Error(t, err, "%s length %d endpoint %d octets", tc.rf, tc.l, len(tc.ep))
	}
}

func Test_UnmarshalMUPType2EndpointAddressLength(t *testing.T) {
	t2st := func(ea string, l uint32) *api.NLRI {
		return &api.NLRI{Nlri: &api.NLRI_MupType_2SessionTransformed{
			MupType_2SessionTransformed: &api.MUPType2SessionTransformedRoute{
				Rd: &api.RouteDistinguisher{Rd: &api.RouteDistinguisher_TwoOctetAsn{
					TwoOctetAsn: &api.RouteDistinguisherTwoOctetASN{Admin: 100, Assigned: 100},
				}},
				EndpointAddressLength: l,
				EndpointAddress:       ea,
				Teid:                  12345,
			},
		}}
	}

	for _, tc := range []struct {
		rf bgp.Family
		ea string
		l  uint32
	}{
		{bgp.RF_MUP_IPv4, "10.0.0.1", 32},
		{bgp.RF_MUP_IPv4, "10.0.0.1", 64},
		{bgp.RF_MUP_IPv6, "2001:db8::1", 128},
		{bgp.RF_MUP_IPv6, "2001:db8::1", 160},
	} {
		n, err := UnmarshalNLRI(tc.rf, t2st(tc.ea, tc.l))
		require.NoError(t, err)
		_, err = n.Serialize()
		require.NoError(t, err)
	}

	for _, tc := range []struct {
		rf bgp.Family
		ea string
		l  uint32
	}{
		{bgp.RF_MUP_IPv4, "10.0.0.1", 31},
		{bgp.RF_MUP_IPv4, "10.0.0.1", 65},
		{bgp.RF_MUP_IPv4, "10.0.0.1", 288}, // 32 after uint8 truncation
		{bgp.RF_MUP_IPv6, "2001:db8::1", 127},
		{bgp.RF_MUP_IPv6, "2001:db8::1", 161},
	} {
		_, err := UnmarshalNLRI(tc.rf, t2st(tc.ea, tc.l))
		assert.Error(t, err, "%s length %d", tc.ea, tc.l)
	}
}

func Test_UnmarshalAttributeInvalidInput(t *testing.T) {
	// Each of these used to leave a nil value behind and panic later.
	extcom := func(c *api.ExtendedCommunity) *api.Attribute {
		return &api.Attribute{Attr: &api.Attribute_ExtendedCommunities{
			ExtendedCommunities: &api.ExtendedCommunitiesAttribute{
				Communities: []*api.ExtendedCommunity{c},
			},
		}}
	}
	ip6extcom := func(c *api.IP6ExtendedCommunitiesAttribute_Community) *api.Attribute {
		return &api.Attribute{Attr: &api.Attribute_Ip6ExtendedCommunities{
			Ip6ExtendedCommunities: &api.IP6ExtendedCommunitiesAttribute{
				Communities: []*api.IP6ExtendedCommunitiesAttribute_Community{c},
			},
		}}
	}

	for name, a := range map[string]*api.Attribute{
		"IPv4 address specific with IPv6": extcom(&api.ExtendedCommunity{
			Extcom: &api.ExtendedCommunity_Ipv4AddressSpecific{
				Ipv4AddressSpecific: &api.IPv4AddressSpecificExtended{Address: "2001:db8::1"},
			},
		}),
		"redirect IPv4 with IPv6": extcom(&api.ExtendedCommunity{
			Extcom: &api.ExtendedCommunity_RedirectIpv4AddressSpecific{
				RedirectIpv4AddressSpecific: &api.RedirectIPv4AddressSpecificExtended{Address: "2001:db8::1"},
			},
		}),
		"ES-Import with bad MAC": extcom(&api.ExtendedCommunity{
			Extcom: &api.ExtendedCommunity_EsImport{
				EsImport: &api.ESImportRouteTarget{EsImport: "x"},
			},
		}),
		"router MAC with bad MAC": extcom(&api.ExtendedCommunity{
			Extcom: &api.ExtendedCommunity_RouterMac{
				RouterMac: &api.RouterMacExtended{Mac: "x"},
			},
		}),
		"IPv6 address specific with IPv4": ip6extcom(&api.IP6ExtendedCommunitiesAttribute_Community{
			Extcom: &api.IP6ExtendedCommunitiesAttribute_Community_Ipv6AddressSpecific{
				Ipv6AddressSpecific: &api.IPv6AddressSpecificExtended{Address: "192.0.2.1"},
			},
		}),
		"redirect IPv6 with IPv4": ip6extcom(&api.IP6ExtendedCommunitiesAttribute_Community{
			Extcom: &api.IP6ExtendedCommunitiesAttribute_Community_RedirectIpv6AddressSpecific{
				RedirectIpv6AddressSpecific: &api.RedirectIPv6AddressSpecificExtended{Address: "192.0.2.1"},
			},
		}),
		"MP_UNREACH_NLRI without family": {Attr: &api.Attribute_MpUnreach{
			MpUnreach: &api.MpUnreachNLRIAttribute{},
		}},
	} {
		_, err := UnmarshalAttribute(a)
		assert.Error(t, err, name)
	}

	// An SR segment with neither type A nor type B.
	_, err := UnmarshalSRSegments([]*api.TunnelEncapSubTLVSRSegmentList_Segment{{}})
	assert.Error(t, err)

	// SRv6 service sub-TLV and sub-sub-TLV without a value.
	_, _, err = UnmarshalSubTLVs(map[uint32]*api.SRv6SubTLVs{
		1: {Tlvs: []*api.SRv6SubTLV{{}}},
	})
	assert.Error(t, err)
	_, _, err = UnmarshalSubSubTLVs(map[uint32]*api.SRv6SubSubTLVs{
		1: {Tlvs: []*api.SRv6SubSubTLV{{}}},
	})
	assert.Error(t, err)

	// SRv6 BGP peer node SID with a peer BGP ID that is not IPv4.
	for _, id := range []string{"", "2001:db8::1"} {
		_, err = UnmarshalLsAttribute(&api.LsAttribute{
			Srv6Sid: &api.LsAttributeSrv6SID{
				Srv6BgpPeerNodeSid: &api.LsSrv6BgpPeerNodeSID{PeerBgpId: id},
			},
		})
		assert.Error(t, err, id)
	}

	// FlowSpec prefix with a prefix length too long for the address.
	_, err = UnmarshalFlowSpecRules([]*api.FlowSpecRule{{
		Rule: &api.FlowSpecRule_IpPrefix{IpPrefix: &api.FlowSpecIPPrefix{
			Type:      uint32(bgp.FLOW_SPEC_TYPE_DST_PREFIX),
			Prefix:    "10.0.0.0",
			PrefixLen: 33,
		}},
	}})
	assert.Error(t, err)
}

func Test_AsPathSegmentLength(t *testing.T) {
	aspath := func(n int) *api.Attribute {
		return &api.Attribute{Attr: &api.Attribute_AsPath{AsPath: &api.AsPathAttribute{
			Segments: []*api.AsSegment{{
				Type:    api.AsSegment_TYPE_AS_SEQUENCE,
				Numbers: make([]uint32, n),
			}},
		}}}
	}
	_, err := UnmarshalAttribute(aspath(255))
	assert.NoError(t, err)
	_, err = UnmarshalAttribute(aspath(256))
	assert.Error(t, err)
}

func Test_IP6ExtendedCommunitiesAttribute(t *testing.T) {
	assert := assert.New(t)

	communities := []*api.IP6ExtendedCommunitiesAttribute_Community{
		{Extcom: &api.IP6ExtendedCommunitiesAttribute_Community_Ipv6AddressSpecific{
			Ipv6AddressSpecific: &api.IPv6AddressSpecificExtended{
				IsTransitive: true,
				SubType:      0xff, // Max of uint8
				Address:      "2001:db8:1::1",
				LocalAdmin:   100,
			},
		}},
		{Extcom: &api.IP6ExtendedCommunitiesAttribute_Community_RedirectIpv6AddressSpecific{
			RedirectIpv6AddressSpecific: &api.RedirectIPv6AddressSpecificExtended{
				Address:    "2001:db8:2::1",
				LocalAdmin: 200,
			},
		}},
	}

	input := &api.IP6ExtendedCommunitiesAttribute{
		Communities: communities,
	}

	a := &api.Attribute{Attr: &api.Attribute_Ip6ExtendedCommunities{Ip6ExtendedCommunities: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewIP6ExtendedCommunitiesAttributeFromNative(n.(*bgp.PathAttributeIP6ExtendedCommunities))
	assert.True(proto.Equal(input, output))
}

func Test_AigpAttribute(t *testing.T) {
	assert := assert.New(t)

	tlvs := []*api.AigpAttribute_TLV{
		{Tlv: &api.AigpAttribute_TLV_IgpMetric{IgpMetric: &api.AigpTLVIGPMetric{
			Metric: 50,
		}}},
		{Tlv: &api.AigpAttribute_TLV_Unknown{Unknown: &api.AigpTLVUnknown{
			Type:  0xff, // Max of uint8
			Value: []byte{0x11, 0x22, 0x33, 0x44},
		}}},
	}

	input := &api.AigpAttribute{
		Tlvs: tlvs,
	}

	a := &api.Attribute{Attr: &api.Attribute_Aigp{Aigp: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewAigpAttributeFromNative(n.(*bgp.PathAttributeAigp))
	assert.True(proto.Equal(input, output))
}

func Test_LargeCommunitiesAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.LargeCommunitiesAttribute{
		Communities: []*api.LargeCommunity{
			{
				GlobalAdmin: 65001,
				LocalData1:  100,
				LocalData2:  200,
			},
			{
				GlobalAdmin: 65002,
				LocalData1:  300,
				LocalData2:  400,
			},
		},
	}

	a := &api.Attribute{Attr: &api.Attribute_LargeCommunities{LargeCommunities: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewLargeCommunitiesAttributeFromNative(n.(*bgp.PathAttributeLargeCommunities))
	assert.True(proto.Equal(input, output))
}

func Test_UnknownAttribute(t *testing.T) {
	assert := assert.New(t)

	input := &api.UnknownAttribute{
		Flags: 1<<6 | 1<<7,
		Type:  0xff,
		Value: []byte{0x11, 0x22, 0x33, 0x44},
	}

	a := &api.Attribute{Attr: &api.Attribute_Unknown{Unknown: input}}
	n, err := UnmarshalAttribute(a)
	assert.NoError(err)

	output, _ := NewUnknownAttributeFromNative(n.(*bgp.PathAttributeUnknown))
	assert.True(proto.Equal(input, output))
}

func TestFullCyclePrefixSID(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "srv6 prefix sid",
			input: []byte{0xc0, 0x28, 0x25, 0x05, 0x00, 0x22, 0x00, 0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attribute := bgp.PathAttributePrefixSID{}
			if err := attribute.DecodeFromBytes(tt.input); err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			// Converting from Native to API
			apiPrefixSID, err := NewPrefixSIDAttributeFromNative(&attribute)
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			// Converting back from API to Native
			recoveredPrefixSID, err := UnmarshalPrefixSID(apiPrefixSID)
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if recoveredPrefixSID.Len() != attribute.Len() {
				t.Fatalf("recovered attribute length (%d) is not matching original attribute length (%d)", recoveredPrefixSID.Len(), attribute.Len())
			}
			recovered, err := recoveredPrefixSID.Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(tt.input, recovered) {
				t.Fatalf("round trip conversion test failed as expected prefix sid attribute %+v does not match actual: %+v", tt.input, recovered)
			}
		})
	}
}

func TestUnmarshalPrefixSID_SRv6L3Service(t *testing.T) {
	sid1 := netip.MustParseAddr("2001:db8:1::1").AsSlice()
	sid2 := netip.MustParseAddr("2001:db8:2::1").AsSlice()

	t.Run("multiple_subtlvs_roundtrip_and_update_parse", func(t *testing.T) {
		apiAttr := &api.PrefixSID{
			Tlvs: []*api.PrefixSID_TLV{
				{
					Tlv: &api.PrefixSID_TLV_L3Service{
						L3Service: &api.SRv6L3ServiceTLV{
							SubTlvs: map[uint32]*api.SRv6SubTLVs{
								1: {
									Tlvs: []*api.SRv6SubTLV{
										{
											Tlv: &api.SRv6SubTLV_Information{
												Information: &api.SRv6InformationSubTLV{
													Sid:              sid1,
													EndpointBehavior: 19,
												},
											},
										},
										{
											Tlv: &api.SRv6SubTLV_Information{
												Information: &api.SRv6InformationSubTLV{
													Sid:              sid2,
													EndpointBehavior: 19,
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		attr, err := UnmarshalPrefixSID(apiAttr)
		require.NoError(t, err)
		require.Len(t, attr.TLVs, 1)

		tlvWire, err := attr.TLVs[0].Serialize()
		require.NoError(t, err)
		assert.Equal(t, len(tlvWire), attr.TLVs[0].Len())

		wire, err := attr.Serialize()
		require.NoError(t, err)
		assert.Equal(t, len(wire), attr.Len())

		var decoded bgp.PathAttributePrefixSID
		require.NoError(t, decoded.DecodeFromBytes(wire))
		require.Len(t, decoded.TLVs, 1)
		svc, ok := decoded.TLVs[0].(*bgp.SRv6ServiceTLV)
		require.True(t, ok)
		require.Len(t, svc.SubTLVs, 2)

		// Verify full BGP UPDATE parsing preserves the Prefix-SID attribute.
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8:dead::/48"))
		require.NoError(t, err)
		mp, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("2001:db8::1"))
		require.NoError(t, err)
		msg := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001})}),
			mp,
			attr,
		}, nil)
		pkt, err := msg.Serialize()
		require.NoError(t, err)
		parsed, err := bgp.ParseBGPMessage(pkt)
		require.NoError(t, err)
		upd := parsed.Body.(*bgp.BGPUpdate)
		hasPSID := false
		for _, pa := range upd.PathAttributes {
			if pa.GetType() == bgp.BGP_ATTR_TYPE_PREFIX_SID {
				hasPSID = true
			}
		}
		assert.True(t, hasPSID)
	})

	t.Run("zero_subtlvs", func(t *testing.T) {
		apiAttr := &api.PrefixSID{
			Tlvs: []*api.PrefixSID_TLV{
				{
					Tlv: &api.PrefixSID_TLV_L3Service{
						L3Service: &api.SRv6L3ServiceTLV{},
					},
				},
			},
		}

		attr, err := UnmarshalPrefixSID(apiAttr)
		require.NoError(t, err)
		wire, err := attr.Serialize()
		require.NoError(t, err)
		assert.Equal(t, len(wire), attr.Len())

		var decoded bgp.PathAttributePrefixSID
		require.NoError(t, decoded.DecodeFromBytes(wire))
		require.Len(t, decoded.TLVs, 1)
	})

	t.Run("multiple_l3_service_tlvs", func(t *testing.T) {
		mkTLV := func(sid []byte) *api.PrefixSID_TLV {
			return &api.PrefixSID_TLV{
				Tlv: &api.PrefixSID_TLV_L3Service{
					L3Service: &api.SRv6L3ServiceTLV{
						SubTlvs: map[uint32]*api.SRv6SubTLVs{
							1: {
								Tlvs: []*api.SRv6SubTLV{
									{
										Tlv: &api.SRv6SubTLV_Information{
											Information: &api.SRv6InformationSubTLV{
												Sid:              sid,
												EndpointBehavior: 19,
											},
										},
									},
								},
							},
						},
					},
				},
			}
		}
		apiAttr := &api.PrefixSID{
			Tlvs: []*api.PrefixSID_TLV{mkTLV(sid1), mkTLV(sid2)},
		}

		attr, err := UnmarshalPrefixSID(apiAttr)
		require.NoError(t, err)
		wire, err := attr.Serialize()
		require.NoError(t, err)
		assert.Equal(t, len(wire), attr.Len())

		var decoded bgp.PathAttributePrefixSID
		require.NoError(t, decoded.DecodeFromBytes(wire))
		require.Len(t, decoded.TLVs, 2)
	})

	t.Run("unmarshal_subtlvs_length", func(t *testing.T) {
		l0, tlvs0, err := UnmarshalSubTLVs(nil)
		require.NoError(t, err)
		assert.Equal(t, uint16(1), l0)
		assert.Empty(t, tlvs0)

		l2, tlvs2, err := UnmarshalSubTLVs(map[uint32]*api.SRv6SubTLVs{
			1: {
				Tlvs: []*api.SRv6SubTLV{
					{Tlv: &api.SRv6SubTLV_Information{Information: &api.SRv6InformationSubTLV{Sid: sid1, EndpointBehavior: 19}}},
					{Tlv: &api.SRv6SubTLV_Information{Information: &api.SRv6InformationSubTLV{Sid: sid2, EndpointBehavior: 19}}},
				},
			},
		})
		require.NoError(t, err)
		assert.Len(t, tlvs2, 2)
		// 1 byte Reserved1 + 2 * (3 byte Sub-TLV header + 21 byte SRv6InformationSubTLV payload) = 49
		assert.Equal(t, uint16(49), l2)
	})
}

func Test_TunnelEncapSRSegmentListNoWeight(t *testing.T) {
	// The Weight sub-TLV is optional. A segment list received without
	// it must convert to the API type with a nil Weight.
	segList := &bgp.TunnelEncapSubTLVSRSegmentList{
		TunnelEncapSubTLV: bgp.TunnelEncapSubTLV{
			Type: bgp.ENCAP_SUBTLV_TYPE_SRSEGMENT_LIST,
		},
		Segments: []bgp.TunnelEncapSubTLVInterface{
			&bgp.SegmentTypeA{
				TunnelEncapSubTLV: bgp.TunnelEncapSubTLV{
					Type:   bgp.EncapSubTLVType(bgp.TypeA),
					Length: 6,
				},
				Label: 21431 << 12,
			},
		},
	}
	attr := bgp.NewPathAttributeTunnelEncap([]*bgp.TunnelEncapTLV{
		bgp.NewTunnelEncapTLV(bgp.TUNNEL_TYPE_SR_POLICY, []bgp.TunnelEncapSubTLVInterface{segList}),
	})
	buf, err := attr.Serialize()
	require.NoError(t, err)
	decoded, err := bgp.GetPathAttribute(buf)
	require.NoError(t, err)
	require.NoError(t, decoded.DecodeFromBytes(buf))

	output, err := NewTunnelEncapAttributeFromNative(decoded.(*bgp.PathAttributeTunnelEncap))
	require.NoError(t, err)
	require.Len(t, output.Tlvs, 1)
	require.Len(t, output.Tlvs[0].Tlvs, 1)
	list := output.Tlvs[0].Tlvs[0].GetSrSegmentList()
	require.NotNil(t, list)
	assert.Nil(t, list.Weight)
	require.Len(t, list.Segments, 1)
	assert.Equal(t, uint32(21431<<12), list.Segments[0].GetA().Label)
}

func TestUnmarshalSRSegments_NilFlags(t *testing.T) {
	// Flags is an optional protobuf sub-message. A caller that builds
	// api.SegmentTypeA or api.SegmentTypeB without setting Flags must
	// not cause a nil pointer dereference; the result should be all-zero
	// flag bits.
	t.Run("SegmentTypeA_nil_flags", func(t *testing.T) {
		segs := []*api.TunnelEncapSubTLVSRSegmentList_Segment{
			{Segment: &api.TunnelEncapSubTLVSRSegmentList_Segment_A{
				A: &api.SegmentTypeA{Label: 100},
				// Flags intentionally omitted (nil)
			}},
		}
		result, err := UnmarshalSRSegments(segs)
		assert.NoError(t, err)
		require.Len(t, result, 1)
		seg, ok := result[0].(*bgp.SegmentTypeA)
		require.True(t, ok)
		assert.Equal(t, uint32(100), seg.Label)
		assert.Equal(t, uint8(0), seg.Flags)
	})

	t.Run("SegmentTypeB_nil_flags", func(t *testing.T) {
		sid := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
		segs := []*api.TunnelEncapSubTLVSRSegmentList_Segment{
			{Segment: &api.TunnelEncapSubTLVSRSegmentList_Segment_B{
				B: &api.SegmentTypeB{Sid: sid},
				// Flags intentionally omitted (nil)
			}},
		}
		result, err := UnmarshalSRSegments(segs)
		assert.NoError(t, err)
		require.Len(t, result, 1)
		seg, ok := result[0].(*bgp.SegmentTypeB)
		require.True(t, ok)
		assert.Equal(t, sid, seg.SID)
		assert.Equal(t, uint8(0), seg.Flags)
	})
}

func TestUnmarshalSRSegments_RoundTrip(t *testing.T) {
	t.Run("SegmentTypeA", func(t *testing.T) {
		orig := []bgp.TunnelEncapSubTLVInterface{
			&bgp.SegmentTypeA{
				TunnelEncapSubTLV: bgp.TunnelEncapSubTLV{Type: bgp.EncapSubTLVType(bgp.TypeA), Length: 6},
				Label:             200,
				Flags:             0x80 | 0x10, // VFlag + BFlag
			},
		}
		marshaled, err := MarshalSRSegments(orig)
		require.NoError(t, err)
		result, err := UnmarshalSRSegments(marshaled)
		require.NoError(t, err)
		require.Len(t, result, 1)
		seg, ok := result[0].(*bgp.SegmentTypeA)
		require.True(t, ok)
		assert.Equal(t, uint32(200), seg.Label)
		assert.Equal(t, uint8(0x80|0x10), seg.Flags)
	})

	t.Run("SegmentTypeB", func(t *testing.T) {
		sid := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
		orig := []bgp.TunnelEncapSubTLVInterface{
			&bgp.SegmentTypeB{
				TunnelEncapSubTLV: bgp.TunnelEncapSubTLV{Type: bgp.EncapSubTLVType(bgp.TypeB), Length: 18},
				SID:               sid,
				Flags:             0x40 | 0x20, // AFlag + SFlag
			},
		}
		marshaled, err := MarshalSRSegments(orig)
		require.NoError(t, err)
		result, err := UnmarshalSRSegments(marshaled)
		require.NoError(t, err)
		require.Len(t, result, 1)
		seg, ok := result[0].(*bgp.SegmentTypeB)
		require.True(t, ok)
		assert.Equal(t, sid, seg.SID)
		assert.Equal(t, uint8(0x40|0x20), seg.Flags)
	})

	t.Run("SegmentTypeB_with_SRv6EBS", func(t *testing.T) {
		sid := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02}
		orig := []bgp.TunnelEncapSubTLVInterface{
			&bgp.SegmentTypeB{
				TunnelEncapSubTLV: bgp.TunnelEncapSubTLV{Type: bgp.EncapSubTLVType(bgp.TypeB), Length: 18},
				SID:               sid,
				Flags:             0x80,
				SRv6EBS: &bgp.SRv6EndpointBehaviorStructure{
					Behavior: bgp.END,
					BlockLen: 40,
					NodeLen:  24,
					FuncLen:  16,
					ArgLen:   0,
				},
			},
		}
		marshaled, err := MarshalSRSegments(orig)
		require.NoError(t, err)
		result, err := UnmarshalSRSegments(marshaled)
		require.NoError(t, err)
		require.Len(t, result, 1)
		seg, ok := result[0].(*bgp.SegmentTypeB)
		require.True(t, ok)
		assert.Equal(t, sid, seg.SID)
		assert.Equal(t, uint8(0x80), seg.Flags)
		require.NotNil(t, seg.SRv6EBS)
		assert.Equal(t, bgp.END, seg.SRv6EBS.Behavior)
		assert.Equal(t, uint8(40), seg.SRv6EBS.BlockLen)
		assert.Equal(t, uint8(24), seg.SRv6EBS.NodeLen)
		assert.Equal(t, uint8(16), seg.SRv6EBS.FuncLen)
	})
}

func TestFullCycleSRv6SIDStructureSubSubTLV(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "srv6 prefix sid",
			input: []byte{0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sstlv := bgp.SRv6SIDStructureSubSubTLV{}
			if err := sstlv.DecodeFromBytes(tt.input); err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			// Converting from Native to API
			apiPrefixSID, _ := MarshalSRv6SubSubTLVs([]bgp.PrefixSIDTLVInterface{&sstlv})
			// Converting back from API to Native
			_, recoveredPrefixSID, err := UnmarshalSubSubTLVs(apiPrefixSID)
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			recovered, err := recoveredPrefixSID[0].Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(tt.input, recovered) {
				t.Fatalf("round trip conversion test failed as expected prefix sid attribute %+v does not match actual: %+v", tt.input, recovered)
			}
		})
	}
}

// TestFullCycleFlexAlgoDefAndFAPM exercises the api <-> packet
// round-trip for the RFC 9351 Flex-Algorithm Definition (FAD) Node
// Attribute TLV and the FAPM (Prefix Attribute TLV 1044). The packet
// layer round-trip is covered in pkg/packet/bgp; here we confirm the
// apiutil mapping preserves every field on the way from bgp.LsAttribute
// down to api.LsAttribute and back.
func TestFullCycleFlexAlgoDefAndFAPM(t *testing.T) {
	srgbStart := uint32(16000)

	// Build a synthetic PathAttributeLs whose Extract output already
	// carries the FAD + multi-SID + FAPM fields we want to surface.
	// We bypass the wire by hand-building the TLV slice; the goal is
	// to drive NewLsAttributeFromNative and UnmarshalLsAttribute.
	tlvs := []bgp.LsTLVInterface{
		&bgp.LsTLVFlexAlgoDef{
			LsTLV:       bgp.LsTLV{Type: bgp.LS_TLV_FLEX_ALGO_DEF},
			Algorithm:   128,
			MetricType:  1, // Min-Delay
			CalcType:    0,
			Priority:    200,
			ExcludeAny:  []uint32{0x0F},
			IncludeAny:  []uint32{0xF0},
			IncludeAll:  []uint32{0xAA},
			Flags:       []byte{0x80, 0x00, 0x00, 0x00},
			ExcludeSRLG: []uint32{42, 43},
		},
		&bgp.LsTLVPrefixSID{
			LsTLV:     bgp.LsTLV{Type: bgp.LS_TLV_PREFIX_SID},
			Algorithm: 0,
			Flags:     0,
			SID:       srgbStart + 1,
		},
		&bgp.LsTLVPrefixSID{
			LsTLV:     bgp.LsTLV{Type: bgp.LS_TLV_PREFIX_SID},
			Algorithm: 128,
			Flags:     0x08,
			SID:       srgbStart + 128,
		},
		&bgp.LsTLVFADPrefixMetric{
			LsTLV:     bgp.LsTLV{Type: bgp.LS_TLV_FAD_PREFIX_METRIC},
			Algorithm: 128,
			Flags:     0,
			Metric:    10000,
		},
	}
	pa := &bgp.PathAttributeLs{TLVs: tlvs}

	apiAttr, err := NewLsAttributeFromNative(pa)
	require.NoError(t, err)
	require.NotNil(t, apiAttr)

	require.Len(t, apiAttr.Node.FlexAlgoDefs, 1)
	fad := apiAttr.Node.FlexAlgoDefs[0]
	assert.Equal(t, uint32(128), fad.Algorithm)
	assert.Equal(t, uint32(1), fad.MetricType)
	assert.True(t, fad.MetricTypeKnown)
	assert.Equal(t, uint32(200), fad.Priority)
	assert.Equal(t, []uint32{0x0F}, fad.ExcludeAnyAffinity)
	assert.Equal(t, []uint32{0xF0}, fad.IncludeAnyAffinity)
	assert.Equal(t, []uint32{0xAA}, fad.IncludeAllAffinity)
	assert.Equal(t, []byte{0x80, 0x00, 0x00, 0x00}, fad.DefinitionFlags)
	assert.Equal(t, []uint32{42, 43}, fad.ExcludeSrlg)

	require.Len(t, apiAttr.Prefix.SrPrefixSids, 2)
	assert.Equal(t, uint32(0), apiAttr.Prefix.SrPrefixSids[0].Algorithm)
	assert.Equal(t, srgbStart+1, apiAttr.Prefix.SrPrefixSids[0].Sid)
	assert.Equal(t, uint32(128), apiAttr.Prefix.SrPrefixSids[1].Algorithm)
	assert.Equal(t, uint32(0x08), apiAttr.Prefix.SrPrefixSids[1].Flags)
	assert.Equal(t, srgbStart+128, apiAttr.Prefix.SrPrefixSids[1].Sid)

	require.Len(t, apiAttr.Prefix.FadPrefixMetrics, 1)
	assert.Equal(t, uint32(128), apiAttr.Prefix.FadPrefixMetrics[0].Algorithm)
	assert.Equal(t, uint32(10000), apiAttr.Prefix.FadPrefixMetrics[0].Metric)

	// proto round-trip: marshal + unmarshal must preserve byte-for-byte.
	enc, err := proto.Marshal(apiAttr)
	require.NoError(t, err)
	clone := &api.LsAttribute{}
	require.NoError(t, proto.Unmarshal(enc, clone))
	assert.True(t, proto.Equal(apiAttr, clone))

	// api -> bgp rehydration: every FAD / SID / FAPM field round-trips.
	back, err := UnmarshalLsAttribute(clone)
	require.NoError(t, err)
	require.Len(t, back.Node.FlexAlgoDefs, 1)
	assert.Equal(t, uint8(128), back.Node.FlexAlgoDefs[0].Algorithm)
	assert.Equal(t, uint8(1), back.Node.FlexAlgoDefs[0].MetricType)
	assert.Equal(t, []uint32{42, 43}, back.Node.FlexAlgoDefs[0].ExcludeSRLG)
	require.Len(t, back.Prefix.SrPrefixSIDs, 2)
	assert.Equal(t, uint8(128), back.Prefix.SrPrefixSIDs[1].Algorithm)
	assert.Equal(t, srgbStart+128, back.Prefix.SrPrefixSIDs[1].SID)
	require.Len(t, back.Prefix.FadPrefixMetrics, 1)
	assert.Equal(t, uint32(10000), back.Prefix.FadPrefixMetrics[0].Metric)
}

func TestLsAttributeAdjacencySIDRoundTrip(t *testing.T) {
	sids := []*api.LsAttributeLinkAdjacencySID{
		{Flags: 0x30, Weight: 1, Sid: 100500},  // IS-IS, IPv4, label
		{Flags: 0xb0, Weight: 2, Sid: 100501},  // IS-IS, IPv6, label
		{Flags: 0x80, Weight: 3, Sid: 1 << 24}, // IS-IS, IPv6, index
	}
	ls := &api.LsAttribute{Link: &api.LsAttributeLink{SrAdjacencySids: sids}}
	attrs, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
	require.NoError(t, err)
	require.Len(t, attrs, 1)
	wire, err := attrs[0].Serialize()
	require.NoError(t, err)
	var decoded bgp.PathAttributeLs
	require.NoError(t, decoded.DecodeFromBytes(wire))
	got, err := NewLsAttributeFromNative(&decoded)
	require.NoError(t, err)
	require.Len(t, got.Link.SrAdjacencySids, len(sids))
	for i := range sids {
		assert.True(t, proto.Equal(sids[i], got.Link.SrAdjacencySids[i]), "entry %d: %v", i, got.Link.SrAdjacencySids[i])
	}
}

func TestLsAttributeAdjacencySIDValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		sid  *api.LsAttributeLinkAdjacencySID
		err  string
	}{
		{name: "flags", sid: &api.LsAttributeLinkAdjacencySID{Flags: 0x100}, err: "8-bit values"},
		{name: "weight", sid: &api.LsAttributeLinkAdjacencySID{Weight: 0x100}, err: "8-bit values"},
		{name: "label", sid: &api.LsAttributeLinkAdjacencySID{Flags: 0x30, Sid: 0x100000}, err: "larger than 20 bits"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := UnmarshalLsAttribute(&api.LsAttribute{Link: &api.LsAttributeLink{
				SrAdjacencySids: []*api.LsAttributeLinkAdjacencySID{test.sid},
			}})
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestLsAttributePrefixSIDRoundTrip(t *testing.T) {
	for _, test := range []struct {
		name string
		sids []*api.LsAttributePrefixSID
	}{
		// An IGP Flags TLV alone must not add a Prefix-SID TLV.
		{name: "none"},
		{name: "index and label", sids: []*api.LsAttributePrefixSID{
			{Flags: 0x40, Sid: 1 << 24},
			{Algorithm: 128, Flags: 0x4c, Sid: 100501},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ls := &api.LsAttribute{Prefix: &api.LsAttributePrefix{IgpFlags: &api.LsIGPFlags{}, SrPrefixSids: test.sids}}
			attrs, err := GetNativePathAttributes(&api.Path{Pattrs: []*api.Attribute{{Attr: &api.Attribute_Ls{Ls: ls}}}})
			require.NoError(t, err)
			require.Len(t, attrs, 1)
			wire, err := attrs[0].Serialize()
			require.NoError(t, err)
			var decoded bgp.PathAttributeLs
			require.NoError(t, decoded.DecodeFromBytes(wire))
			got, err := NewLsAttributeFromNative(&decoded)
			require.NoError(t, err)
			require.True(t, proto.Equal(ls.Prefix, got.Prefix), "got %v", got.Prefix)
		})
	}
}

func TestLsAttributePrefixSIDValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		sid  *api.LsAttributePrefixSID
		err  string
	}{
		{name: "algorithm", sid: &api.LsAttributePrefixSID{Algorithm: 0x100}, err: "8-bit values"},
		{name: "flags", sid: &api.LsAttributePrefixSID{Flags: 0x100}, err: "8-bit values"},
		{name: "label", sid: &api.LsAttributePrefixSID{Flags: 0x0c, Sid: 0x100000}, err: "larger than 20 bits"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := UnmarshalLsAttribute(&api.LsAttribute{Prefix: &api.LsAttributePrefix{
				SrPrefixSids: []*api.LsAttributePrefixSID{test.sid},
			}})
			require.ErrorContains(t, err, test.err)
		})
	}
}

// TestFlexAlgo_FullWirePath drives the full RFC 9351 / RFC 9085
// path end-to-end:
//
//	wire bytes -> PathAttributeLs.DecodeFromBytes
//	           -> Extract                 (structured fields)
//	           -> NewLsAttributeFromNative (api projection)
//	           -> proto.Marshal + proto.Unmarshal
//	           -> UnmarshalLsAttribute     (rehydrate bgp.LsAttribute)
//	           -> Serialize                (back to wire bytes)
//
// The fixture is a hand-built BGP-LS Attribute (MP_REACH stripped, we
// only test the attribute payload) carrying a Flex-Algo Definition
// (TLV 1039 with three nested sub-TLVs), two Prefix-SID TLVs (algo 0
// and algo 128) and one FAPM (TLV 1044). Every structured field on
// the way out matches the wire bytes on the way in.
func TestFlexAlgo_FullWirePath(t *testing.T) {
	const (
		srgbStart = uint32(16000)
	)

	// MP_REACH_NLRI is omitted; we test PathAttributeLs payload only.
	// Outer wrapper: flags 0x80 (Optional, Non-Transitive,
	// non-extended), type 41 (BGP_ATTR_TYPE_LS), 1-byte length.
	body := []byte{
		// TLV 1039 FAD, length 28 (4-byte fixed header + three
		// 8-byte sub-TLVs):
		//   algo=128 metric=0 (IGP) calc=0 (SPF) prio=200
		//   sub-TLV 1040 Exclude-Any 0x0000000F
		//   sub-TLV 1041 Include-Any 0x000000F0
		//   sub-TLV 1043 Definition Flags 0x80000000
		0x04, 0x0F, 0x00, 0x1C,
		0x80, 0x00, 0x00, 0xC8,
		0x04, 0x10, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0F,
		0x04, 0x11, 0x00, 0x04, 0x00, 0x00, 0x00, 0xF0,
		0x04, 0x13, 0x00, 0x04, 0x80, 0x00, 0x00, 0x00,

		// TLV 1158 Prefix-SID algo 0 (default SPF), SID 16001 in
		// 8-byte (4-byte SID) form: flags + algo + 2B reserved + 4B SID.
		0x04, 0x86, 0x00, 0x08,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x3E, 0x81,

		// TLV 1158 Prefix-SID algo 128, V-flag set (absolute label),
		// SID 16128 in 8-byte form.
		0x04, 0x86, 0x00, 0x08,
		0x08, 0x80, 0x00, 0x00,
		0x00, 0x00, 0x3F, 0x00,

		// TLV 1044 FAPM (Flexible Algorithm Prefix Metric): algo 128
		// metric 10000 (0x2710), flags 0, reserved 0.
		0x04, 0x14, 0x00, 0x08,
		0x80, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x27, 0x10,
	}
	hdr := []byte{0x80, 0x29, byte(len(body))}
	wire := append([]byte{}, hdr...)
	wire = append(wire, body...)

	// Decode the wire bytes into the structured PathAttributeLs.
	pa := &bgp.PathAttributeLs{}
	require.NoError(t, pa.DecodeFromBytes(wire))

	// Extract the structured LsAttribute and check every field.
	ls := pa.Extract()
	require.Len(t, ls.Node.FlexAlgoDefs, 1)
	fad := ls.Node.FlexAlgoDefs[0]
	assert.Equal(t, uint8(128), fad.Algorithm)
	assert.Equal(t, uint8(0), fad.MetricType)
	assert.True(t, fad.MetricTypeKnown)
	assert.Equal(t, uint8(0), fad.CalcType)
	assert.Equal(t, uint8(200), fad.Priority)
	assert.Equal(t, []uint32{0x0F}, fad.ExcludeAny)
	assert.Equal(t, []uint32{0xF0}, fad.IncludeAny)
	assert.Equal(t, []byte{0x80, 0x00, 0x00, 0x00}, fad.Flags)

	require.Len(t, ls.Prefix.SrPrefixSIDs, 2)
	assert.Equal(t, uint8(0), ls.Prefix.SrPrefixSIDs[0].Algorithm)
	assert.Equal(t, srgbStart+1, ls.Prefix.SrPrefixSIDs[0].SID)
	assert.Equal(t, uint8(128), ls.Prefix.SrPrefixSIDs[1].Algorithm)
	assert.Equal(t, uint8(0x08), ls.Prefix.SrPrefixSIDs[1].Flags)
	assert.Equal(t, srgbStart+128, ls.Prefix.SrPrefixSIDs[1].SID)

	require.Len(t, ls.Prefix.FadPrefixMetrics, 1)
	assert.Equal(t, uint8(128), ls.Prefix.FadPrefixMetrics[0].Algorithm)
	assert.Equal(t, uint32(10000), ls.Prefix.FadPrefixMetrics[0].Metric)

	// Cross the apiutil boundary in both directions.
	apiAttr, err := NewLsAttributeFromNative(pa)
	require.NoError(t, err)
	require.Len(t, apiAttr.Node.FlexAlgoDefs, 1)
	require.Len(t, apiAttr.Prefix.SrPrefixSids, 2)
	require.Len(t, apiAttr.Prefix.FadPrefixMetrics, 1)

	enc, err := proto.Marshal(apiAttr)
	require.NoError(t, err)
	clone := &api.LsAttribute{}
	require.NoError(t, proto.Unmarshal(enc, clone))
	assert.True(t, proto.Equal(apiAttr, clone))

	back, err := UnmarshalLsAttribute(clone)
	require.NoError(t, err)
	require.Len(t, back.Node.FlexAlgoDefs, 1)
	assert.Equal(t, uint8(128), back.Node.FlexAlgoDefs[0].Algorithm)
	require.Len(t, back.Prefix.SrPrefixSIDs, 2)
	assert.Equal(t, srgbStart+128, back.Prefix.SrPrefixSIDs[1].SID)
	require.Len(t, back.Prefix.FadPrefixMetrics, 1)

	// Re-serialise the original PathAttributeLs (its TLV slice still
	// carries the original wire-shaped sub-TLVs) and confirm the
	// byte sequence matches the input. This is the strongest
	// regression signal against silent re-encoding drift.
	out, err := pa.Serialize()
	require.NoError(t, err)
	assert.True(t, bytes.Equal(wire, out),
		"wire bytes round-trip mismatch:\n  in: % x\n out: % x", wire, out)
}

func TestFullCycleSRv6InformationSubTLV(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "srv6 prefix sid informationw sub tlv",
			input: []byte{0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stlv := bgp.SRv6InformationSubTLV{}
			if err := stlv.DecodeFromBytes(tt.input); err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			// Converting from Native to API
			apiPrefixSID, _ := MarshalSRv6SubTLVs([]bgp.PrefixSIDTLVInterface{&stlv})
			// Converting back from API to Native
			_, recoveredPrefixSID, err := UnmarshalSubTLVs(apiPrefixSID)
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			recovered, err := recoveredPrefixSID[0].Serialize()
			if err != nil {
				t.Fatalf("test failed with error: %+v", err)
			}
			if !bytes.Equal(tt.input, recovered) {
				t.Fatalf("round trip conversion test failed as expected prefix sid attribute %+v does not match actual: %+v", tt.input, recovered)
			}
		})
	}
}

func Test_ExtendedCommunitiesAttribute_MUPInvalidSubType(t *testing.T) {
	assert := assert.New(t)
	tests := []struct {
		name string
		in   *api.ExtendedCommunity
	}{
		{
			name: "two-octet AS with IPv4 sub type",
			in: &api.ExtendedCommunity{Extcom: &api.ExtendedCommunity_MupTwoOctetAsSpecific{MupTwoOctetAsSpecific: &api.MUPTwoOctetAsSpecificExtended{
				SubType:    0x01,
				Asn:        10,
				LocalAdmin: 100,
			}}},
		},
		{
			name: "IPv4 with two-octet AS sub type",
			in: &api.ExtendedCommunity{Extcom: &api.ExtendedCommunity_MupIpv4AddressSpecific{MupIpv4AddressSpecific: &api.MUPIPv4AddressSpecificExtended{
				SubType:    0x00,
				Address:    "10.0.0.1",
				LocalAdmin: 100,
			}}},
		},
		{
			name: "4-octet AS with IPv4 sub type",
			in: &api.ExtendedCommunity{Extcom: &api.ExtendedCommunity_MupFourOctetAsSpecific{MupFourOctetAsSpecific: &api.MUPFourOctetAsSpecificExtended{
				SubType:    0x04,
				Asn:        65550,
				LocalAdmin: 100,
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &api.Attribute{Attr: &api.Attribute_ExtendedCommunities{ExtendedCommunities: &api.ExtendedCommunitiesAttribute{
				Communities: []*api.ExtendedCommunity{tt.in},
			}}}
			_, err := UnmarshalAttribute(a)
			assert.ErrorContains(err, "sub type")
		})
	}
}

// A received NLRI that is read with the API and added again must stay the same
// NLRI, whether or not it has the optional node descriptor sub-TLVs.
func Test_LsNodeNLRIPresenceRoundTrip(t *testing.T) {
	asn := []byte{0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe9}
	bgpLsID := []byte{0x02, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}
	area := []byte{0x02, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}
	ospfID := []byte{0x02, 0x03, 0x00, 0x04, 0x0a, 0x00, 0x00, 0x01}
	isisID := []byte{0x02, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}

	tests := []struct {
		name    string
		subTLVs [][]byte
	}{
		{"OSPF without both", [][]byte{asn, ospfID}},
		{"OSPF with zero BGP-LS ID", [][]byte{asn, bgpLsID, ospfID}},
		{"OSPF with zero area", [][]byte{asn, area, ospfID}},
		{"OSPF with both zero", [][]byte{asn, bgpLsID, area, ospfID}},
		{"IS-IS with zero area", [][]byte{asn, area, isisID}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			desc := bytes.Join(tt.subTLVs, nil)
			// Protocol-ID OSPFv2 and Identifier 0, then the Local Node Descriptors.
			body := append([]byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x00, byte(len(desc))}, desc...)
			wire := append([]byte{0x00, 0x01, 0x00, byte(len(body))}, body...)

			received, err := bgp.NLRIFromSlice(bgp.RF_LS, wire)
			require.NoError(t, err)
			nlri, err := MarshalNLRI(received)
			require.NoError(t, err)
			added, err := UnmarshalNLRI(bgp.RF_LS, nlri)
			require.NoError(t, err)
			got, err := added.Serialize()
			require.NoError(t, err)
			assert.Equal(t, wire, got)
		})
	}
}

func Test_LsNodeDescriptorLocalRouterIDRoundTrip(t *testing.T) {
	in := &api.LsNodeDescriptor{Asn: 65001, BgpRouterId: "1.1.1.1", LocalRouterIdIpv4: "10.0.0.1", LocalRouterIdIpv6: "2001:db8::1"}

	// Only the SR Policy headend descriptor may carry the Router-IDs; any
	// other NLRI type would emit a sub-TLV RFC 9552 does not define there.
	_, err := UnmarshalLsNodeDescriptor(in)
	require.ErrorContains(t, err, "only valid for the SR Policy headend")

	native, err := unmarshalLsNodeDescriptor(in, true)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("10.0.0.1"), native.LocalRouterID)
	assert.Equal(t, netip.MustParseAddr("2001:db8::1"), native.LocalRouterIDv6)
	out, err := MarshalLsNodeDescriptor(native)
	require.NoError(t, err)
	assert.True(t, proto.Equal(in, out), "got %v", out)

	// Absent Router-IDs stay absent.
	out, err = MarshalLsNodeDescriptor(&bgp.LsNodeDescriptor{Asn: 65001})
	require.NoError(t, err)
	assert.Empty(t, out.LocalRouterIdIpv4)
	assert.Empty(t, out.LocalRouterIdIpv6)

	for _, tt := range []struct {
		name string
		nd   *api.LsNodeDescriptor
	}{
		{"unparseable", &api.LsNodeDescriptor{LocalRouterIdIpv4: "x"}},
		{"ipv6 in the ipv4 field", &api.LsNodeDescriptor{LocalRouterIdIpv4: "2001:db8::1"}},
		{"ipv4 in the ipv6 field", &api.LsNodeDescriptor{LocalRouterIdIpv6: "10.0.0.1"}},
		{"ipv4-mapped ipv6", &api.LsNodeDescriptor{LocalRouterIdIpv6: "::ffff:10.0.0.1"}},
		{"zone", &api.LsNodeDescriptor{LocalRouterIdIpv6: "fe80::1%eth0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := UnmarshalLsNodeDescriptor(tt.nd)
			assert.Error(t, err)
		})
	}
}

// A Link-State NLRI type that has no API representation must be reported
// rather than marshalled as an LsAddrPrefix without an NLRI.
func Test_MarshalLsNLRIUnhandledType(t *testing.T) {
	_, err := MarshalNLRI(&bgp.LsAddrPrefix{Type: bgp.LS_NLRI_TYPE_NODE})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported BGP-LS NLRI type")
}

// A Link-State NLRI whose mandatory sub-messages are omitted must be rejected
// with an error rather than nil-dereferencing while it is unmarshalled.
func Test_UnmarshalLsNLRIMissingSubMessages(t *testing.T) {
	localNode := &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: "10.0.0.1"}
	prefixDesc := &api.LsPrefixDescriptor{IpReachability: []string{"10.1.0.0/24"}}
	srv6SIDInfo := &api.LsSrv6SIDInformation{Sids: []string{"fd00::1"}}

	tests := []struct {
		name    string
		nlri    *api.LsAddrPrefix_LsNLRI
		errWant string
	}{
		{
			name:    "node without local_node",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Node{Node: &api.LsNodeNLRI{}}},
			errWant: "local_node",
		},
		{
			name:    "node without payload",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Node{}},
			errWant: "local_node",
		},
		{
			name:    "link without local_node",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{RemoteNode: localNode}}},
			errWant: "local_node",
		},
		{
			name:    "link without remote_node",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{LocalNode: localNode}}},
			errWant: "remote_node",
		},
		{
			name: "link without link_descriptor",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{
				LocalNode:  localNode,
				RemoteNode: localNode,
			}}},
		},
		{
			name:    "prefix v4 without local_node",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_PrefixV4{PrefixV4: &api.LsPrefixV4NLRI{PrefixDescriptor: prefixDesc}}},
			errWant: "local_node",
		},
		{
			name:    "prefix v4 without prefix_descriptor",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_PrefixV4{PrefixV4: &api.LsPrefixV4NLRI{LocalNode: localNode}}},
			errWant: "prefix_descriptor",
		},
		{
			name:    "prefix v6 without local_node",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_PrefixV6{PrefixV6: &api.LsPrefixV6NLRI{PrefixDescriptor: prefixDesc}}},
			errWant: "local_node",
		},
		{
			name:    "prefix v6 without prefix_descriptor",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_PrefixV6{PrefixV6: &api.LsPrefixV6NLRI{LocalNode: localNode}}},
			errWant: "prefix_descriptor",
		},
		{
			name:    "srv6 sid without local_node",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Srv6Sid{Srv6Sid: &api.LsSrv6SIDNLRI{Srv6SidInformation: srv6SIDInfo}}},
			errWant: "local_node",
		},
		{
			name:    "srv6 sid without srv6_sid_information",
			nlri:    &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Srv6Sid{Srv6Sid: &api.LsSrv6SIDNLRI{LocalNode: localNode}}},
			errWant: "srv6_sid_information",
		},
		{
			name: "srv6 sid without multi_topo_id",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Srv6Sid{Srv6Sid: &api.LsSrv6SIDNLRI{
				LocalNode:          localNode,
				Srv6SidInformation: srv6SIDInfo,
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := &api.NLRI{Nlri: &api.NLRI_LsAddrPrefix{LsAddrPrefix: &api.LsAddrPrefix{
				ProtocolId: api.LsProtocolID_LS_PROTOCOL_ID_ISIS_L2,
				Nlri:       tt.nlri,
			}}}

			got, err := UnmarshalNLRI(bgp.RF_LS, n)
			if tt.errWant == "" {
				assert.NoError(t, err)
				assert.NotNil(t, got)
				return
			}
			assert.ErrorContains(t, err, tt.errWant)
		})
	}
}

// An SRv6 SID NLRI received without the optional Multi-Topology Identifier TLV
// (RFC 9514, Section 6) must survive a native -> API -> native round-trip
// without gaining a zero-length TLV, which would change the NLRI key.
func Test_LsSrv6SIDNLRIMultiTopoIDRoundTrip(t *testing.T) {
	// Every node descriptor sub-TLV that the API path emits is present, so the
	// only round-trip difference this exercises is the Multi-Topology ID.
	base := []byte{
		0x00, 0x06, // NLRI Type: SRv6 SID
		0x00, 0x41, // Length
		0x02,                                           // Protocol ID: IS-IS Level 2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Identifier
		0x01, 0x00, 0x00, 0x20, // TLV Local Node Descriptor
		0x02, 0x00, 0x00, 0x04, // Sub-TLV Autonomous System
		0x00, 0x00, 0xfd, 0xe8, // AS: 65000
		0x02, 0x01, 0x00, 0x04, // Sub-TLV BGP-LS Identifier
		0x00, 0x00, 0x00, 0x00, // BGP-LS Identifier: 0
		0x02, 0x02, 0x00, 0x04, // Sub-TLV OSPF Area ID
		0x00, 0x00, 0x00, 0x00, // OSPF Area ID: 0
		0x02, 0x03, 0x00, 0x04, // Sub-TLV IGP Router ID
		0x0a, 0x00, 0x00, 0x01, // IGP Router ID: 10.0.0.1
		0x02, 0x06, 0x00, 0x10, // TLV SRv6 SID Information
		0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // SID: fd00::1
	}
	// TLVs are in ascending order by type (RFC 9552 Section 5.1), so the
	// Multi-Topology Identifier goes before the SRv6 SID Information TLV.
	sidInfo := len(base) - 20
	withMultiTopoID := append(append(append([]byte{}, base[:sidInfo]...),
		0x01, 0x07, 0x00, 0x02, // TLV Multi-Topology Identifier
		0x00, 0x02, // Multi-Topology ID: 2
	), base[sidInfo:]...)
	withMultiTopoID[3] += 6 // Length

	tests := []struct {
		name    string
		nlri    []byte
		present bool
	}{
		{"without Multi-Topology ID", base, false},
		{"with Multi-Topology ID", withMultiTopoID, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			native, err := bgp.NLRIFromSlice(bgp.RF_LS, tt.nlri)
			require.NoError(t, err)

			marshalled, err := MarshalNLRI(native)
			require.NoError(t, err)

			srv6 := marshalled.GetLsAddrPrefix().GetNlri().GetSrv6Sid()
			require.NotNil(t, srv6)
			if tt.present {
				assert.Equal(t, []uint32{2}, srv6.GetMultiTopoId().GetMultiTopoIds())
			} else {
				assert.Nil(t, srv6.MultiTopoId)
			}

			back, err := UnmarshalNLRI(bgp.RF_LS, marshalled)
			require.NoError(t, err)

			inner := back.(*bgp.LsAddrPrefix).NLRI.(*bgp.LsSrv6SIDNLRI)
			if tt.present {
				assert.NotNil(t, inner.MultiTopoID)
			} else {
				assert.Nil(t, inner.MultiTopoID)
			}

			got, err := back.Serialize()
			require.NoError(t, err)
			assert.Equal(t, tt.nlri, got)
		})
	}
}

// The exported Link-State helpers are part of the public API, so each must
// reject or default an absent message instead of panicking.
func Test_UnmarshalLsHelpersNilArgs(t *testing.T) {
	t.Run("UnmarshalLsNodeDescriptor", func(t *testing.T) {
		_, err := UnmarshalLsNodeDescriptor(nil)
		assert.Error(t, err)
	})
	t.Run("UnmarshalPrefixDescriptor", func(t *testing.T) {
		_, err := UnmarshalPrefixDescriptor(nil)
		assert.Error(t, err)
	})
	t.Run("UnmarshalLsTLVSrv6SIDInfo", func(t *testing.T) {
		_, err := UnmarshalLsTLVSrv6SIDInfo(nil)
		assert.Error(t, err)
	})
	t.Run("MarshalLsTLVSrv6SIDInfo", func(t *testing.T) {
		_, err := MarshalLsTLVSrv6SIDInfo(nil)
		assert.Error(t, err)
	})
	t.Run("UnmarshalLsLinkDescriptor", func(t *testing.T) {
		got, err := UnmarshalLsLinkDescriptor(nil)
		require.NoError(t, err)
		empty, err := UnmarshalLsLinkDescriptor(&api.LsLinkDescriptor{})
		require.NoError(t, err)
		assert.Equal(t, empty, got)
	})
	t.Run("UnmarshalLsTLVMultiTopoID", func(t *testing.T) {
		got, err := UnmarshalLsTLVMultiTopoID(nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("MarshalLsTLVMultiTopoID", func(t *testing.T) {
		got, err := MarshalLsTLVMultiTopoID(nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("UnmarshalLsBgpPeerSegmentSid", func(t *testing.T) {
		got, err := UnmarshalLsBgpPeerSegmentSid(&api.LsBgpPeerSegmentSID{})
		require.NoError(t, err)
		assert.Equal(t, bgp.LsAttributeBgpPeerSegmentSIDFlags{}, got.Flags)
	})
}

// The Link Local/Remote Identifiers TLV must appear only when the API request
// carries an identifier. Its presence distinguishes a PeerAdj-SID Link NLRI from
// a PeerNode-SID one (RFC 9086, Sections 5.1 and 5.2), so a fabricated TLV
// changes the NLRI key.
func Test_LsLinkNLRILinkIDPresence(t *testing.T) {
	localNode := &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: "10.0.0.1"}
	remoteNode := &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: "10.0.0.2"}

	tests := []struct {
		name string
		desc *api.LsLinkDescriptor
		want bool
	}{
		{"absent link descriptor", nil, false},
		{"empty link descriptor", &api.LsLinkDescriptor{}, false},
		{"addresses only", &api.LsLinkDescriptor{InterfaceAddrIpv4: "10.0.0.1"}, false},
		{"explicit zero link local id", &api.LsLinkDescriptor{LinkLocalId: proto.Uint32(0)}, true},
		{"link remote id only", &api.LsLinkDescriptor{LinkRemoteId: proto.Uint32(2)}, true},
		{"both identifiers", &api.LsLinkDescriptor{LinkLocalId: proto.Uint32(1), LinkRemoteId: proto.Uint32(2)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := &api.NLRI{Nlri: &api.NLRI_LsAddrPrefix{LsAddrPrefix: &api.LsAddrPrefix{
				ProtocolId: api.LsProtocolID_LS_PROTOCOL_ID_ISIS_L2,
				Nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{
					LocalNode:      localNode,
					RemoteNode:     remoteNode,
					LinkDescriptor: tt.desc,
				}}},
			}}}

			got, err := UnmarshalNLRI(bgp.RF_LS, n)
			require.NoError(t, err)

			link := got.(*bgp.LsAddrPrefix).NLRI.(*bgp.LsLinkNLRI)
			hasLinkID := false
			for _, tlv := range link.LinkDesc {
				if _, ok := tlv.(*bgp.LsTLVLinkID); ok {
					hasLinkID = true
				}
			}
			assert.Equal(t, tt.want, hasLinkID)
		})
	}
}

// An absent link identifier must stay absent on the way out too: 0 is a valid
// Link Remote Identifier meaning "unknown" (RFC 5307, Section 1.1), so it cannot
// double as "not set".
func Test_MarshalLsLinkDescriptorLinkIDPresence(t *testing.T) {
	absent, err := MarshalLsLinkDescriptor(&bgp.LsLinkDescriptor{})
	require.NoError(t, err)
	assert.Nil(t, absent.LinkLocalId)
	assert.Nil(t, absent.LinkRemoteId)

	zero := uint32(0)
	present, err := MarshalLsLinkDescriptor(&bgp.LsLinkDescriptor{LinkLocalID: &zero, LinkRemoteID: &zero})
	require.NoError(t, err)
	if assert.NotNil(t, present.LinkLocalId) {
		assert.Equal(t, uint32(0), present.GetLinkLocalId())
	}
	assert.NotNil(t, present.LinkRemoteId)
}

func Test_MarshalLsLinkDescriptorMultiTopoID(t *testing.T) {
	absent, err := MarshalLsLinkDescriptor(&bgp.LsLinkDescriptor{})
	require.NoError(t, err)
	assert.Nil(t, absent.MultiTopoIds)

	zero, err := MarshalLsLinkDescriptor(&bgp.LsLinkDescriptor{
		MultiTopoIDs: map[uint16]struct{}{0: {}},
	})
	require.NoError(t, err)
	assert.Equal(t, []uint32{0}, zero.GetMultiTopoIds())

	present, err := MarshalLsLinkDescriptor(&bgp.LsLinkDescriptor{
		MultiTopoIDs: map[uint16]struct{}{3: {}},
	})
	require.NoError(t, err)
	assert.Equal(t, []uint32{3}, present.GetMultiTopoIds())

	multiple, err := MarshalLsLinkDescriptor(&bgp.LsLinkDescriptor{
		MultiTopoIDs: map[uint16]struct{}{2: {}, 1: {}},
	})
	require.NoError(t, err)
	assert.Equal(t, []uint32{1, 2}, multiple.GetMultiTopoIds())
}

func Test_UnmarshalLsLinkDescriptorMultiTopoID(t *testing.T) {
	absent, err := UnmarshalLsLinkDescriptor(&api.LsLinkDescriptor{})
	require.NoError(t, err)
	assert.Nil(t, absent.MultiTopoIDs)

	zeroDesc, err := UnmarshalLsLinkDescriptor(&api.LsLinkDescriptor{
		MultiTopoIds: []uint32{0},
	})
	require.NoError(t, err)
	assert.Equal(t, map[uint16]struct{}{0: {}}, zeroDesc.MultiTopoIDs)

	present, err := UnmarshalLsLinkDescriptor(&api.LsLinkDescriptor{
		MultiTopoIds: []uint32{1},
	})
	require.NoError(t, err)
	assert.Equal(t, map[uint16]struct{}{1: {}}, present.MultiTopoIDs)

	multiple, err := UnmarshalLsLinkDescriptor(&api.LsLinkDescriptor{
		MultiTopoIds: []uint32{1, 2, 4095},
	})
	require.NoError(t, err)
	assert.Equal(t, map[uint16]struct{}{
		1:    {},
		2:    {},
		4095: {},
	}, multiple.MultiTopoIDs)

	outOfRangeID, err := UnmarshalLsLinkDescriptor(&api.LsLinkDescriptor{
		MultiTopoIds: []uint32{0x1000},
	})
	require.Error(t, err)
	assert.Nil(t, outOfRangeID)
}

func Test_LsLinkDescriptorMultiTopoIDRoundTrip(t *testing.T) {
	native := &bgp.LsLinkDescriptor{MultiTopoIDs: map[uint16]struct{}{1: {}, 2: {}, 3: {}}}

	marshalled, err := MarshalLsLinkDescriptor(native)
	require.NoError(t, err)

	back, err := UnmarshalLsLinkDescriptor(marshalled)
	require.NoError(t, err)
	assert.Equal(t, native.MultiTopoIDs, back.MultiTopoIDs)
}

// A malformed address or prefix must be reported, not silently dropped or kept
// as the zero value: every one of these fields takes part in the NLRI key, and
// an invalid ip_reachability used to reach NewLsPrefixTLVs, which cannot build a
// TLV for it.
func Test_UnmarshalLsInvalidAddresses(t *testing.T) {
	localNode := &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: "10.0.0.1"}

	tests := []struct {
		name    string
		nlri    *api.LsAddrPrefix_LsNLRI
		errWant string
	}{
		{
			name: "invalid bgp_router_id",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Node{Node: &api.LsNodeNLRI{
				LocalNode: &api.LsNodeDescriptor{Asn: 65000, BgpRouterId: "not-an-address"},
			}}},
			errWant: `invalid bgp_router_id "not-an-address"`,
		},
		{
			name: "empty bgp_router_id",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Node{Node: &api.LsNodeNLRI{
				LocalNode: localNode,
			}}},
		},
		{
			name: "invalid ip_reachability",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_PrefixV4{PrefixV4: &api.LsPrefixV4NLRI{
				LocalNode:        localNode,
				PrefixDescriptor: &api.LsPrefixDescriptor{IpReachability: []string{"10.0.0.0/33"}},
			}}},
			errWant: `invalid ip_reachability "10.0.0.0/33"`,
		},
		{
			name: "invalid interface_addr_ipv4",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{
				LocalNode:      localNode,
				RemoteNode:     localNode,
				LinkDescriptor: &api.LsLinkDescriptor{InterfaceAddrIpv4: "10.0.0.256"},
			}}},
			errWant: `invalid interface_addr_ipv4 "10.0.0.256"`,
		},
		{
			name: "invalid neighbor_addr_ipv6",
			nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{
				LocalNode:      localNode,
				RemoteNode:     localNode,
				LinkDescriptor: &api.LsLinkDescriptor{NeighborAddrIpv6: "fd00::/64"},
			}}},
			errWant: `invalid neighbor_addr_ipv6 "fd00::/64"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := &api.NLRI{Nlri: &api.NLRI_LsAddrPrefix{LsAddrPrefix: &api.LsAddrPrefix{
				ProtocolId: api.LsProtocolID_LS_PROTOCOL_ID_ISIS_L2,
				Nlri:       tt.nlri,
			}}}

			got, err := UnmarshalNLRI(bgp.RF_LS, n)
			if tt.errWant == "" {
				assert.NoError(t, err)
				assert.NotNil(t, got)
				return
			}
			assert.ErrorContains(t, err, tt.errWant)
		})
	}
}

// A node descriptor with no BGP Router-ID must marshal to an empty string. The
// zero Addr renders as "invalid IP", which the unmarshal side would then reject,
// breaking a plain read-then-reinject round-trip for every IGP-sourced NLRI.
func Test_LsNodeNLRIWithoutBgpRouterIDRoundTrip(t *testing.T) {
	data := []byte{
		0x00, 0x01, // NLRI Type: Node
		0x00, 0x1d, // Length
		0x02,                                           // Protocol ID: IS-IS Level 2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Identifier
		0x01, 0x00, 0x00, 0x10, // TLV Local Node Descriptor
		0x02, 0x00, 0x00, 0x04, // Sub-TLV Autonomous System
		0x00, 0x00, 0xfd, 0xe8, // AS: 65000
		0x02, 0x03, 0x00, 0x04, // Sub-TLV IGP Router ID
		0x0a, 0x00, 0x00, 0x01, // IGP Router ID: 10.0.0.1
	}

	native, err := bgp.NLRIFromSlice(bgp.RF_LS, data)
	require.NoError(t, err)

	marshalled, err := MarshalNLRI(native)
	require.NoError(t, err)
	assert.Equal(t, "", marshalled.GetLsAddrPrefix().GetNlri().GetNode().GetLocalNode().GetBgpRouterId())

	_, err = UnmarshalNLRI(bgp.RF_LS, marshalled)
	assert.NoError(t, err)
}

func Test_ExtendedCommunitiesAttribute_FlowSpecRedirectToIP(t *testing.T) {
	assert := assert.New(t)

	for _, isCopy := range []bool{false, true} {
		input := &api.ExtendedCommunitiesAttribute{
			Communities: []*api.ExtendedCommunity{
				{Extcom: &api.ExtendedCommunity_FlowSpecRedirectToIpv4{FlowSpecRedirectToIpv4: &api.FlowSpecRedirectToIPv4Extended{
					Address: "198.51.100.11",
					Copy:    isCopy,
				}}},
			},
		}

		a := &api.Attribute{Attr: &api.Attribute_ExtendedCommunities{ExtendedCommunities: input}}
		n, err := UnmarshalAttribute(a)
		assert.NoError(err)

		output, err := NewExtendedCommunitiesAttributeFromNative(n.(*bgp.PathAttributeExtendedCommunities))
		assert.NoError(err)
		assert.True(proto.Equal(input, output))
	}
}

func Test_IP6ExtendedCommunitiesAttribute_FlowSpecRedirectToIP(t *testing.T) {
	assert := assert.New(t)

	for _, isCopy := range []bool{false, true} {
		input := &api.IP6ExtendedCommunitiesAttribute{
			Communities: []*api.IP6ExtendedCommunitiesAttribute_Community{
				{Extcom: &api.IP6ExtendedCommunitiesAttribute_Community_FlowSpecRedirectToIpv6{FlowSpecRedirectToIpv6: &api.FlowSpecRedirectToIPv6Extended{
					Address: "2001:db8::1",
					Copy:    isCopy,
				}}},
			},
		}

		a := &api.Attribute{Attr: &api.Attribute_Ip6ExtendedCommunities{Ip6ExtendedCommunities: input}}
		n, err := UnmarshalAttribute(a)
		assert.NoError(err)

		output, err := NewIP6ExtendedCommunitiesAttributeFromNative(n.(*bgp.PathAttributeIP6ExtendedCommunities))
		assert.NoError(err)
		assert.True(proto.Equal(input, output))
	}
}
