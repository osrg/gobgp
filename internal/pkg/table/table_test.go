// Copyright (C) 2014 Nippon Telegraph and Telephone Corporation.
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

package table

import (
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelectExactAndHostIPv4UC(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	addPath := func(tbl *Table, s string) {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix(s))
		p := NewPath(bgp.RF_IPv4_UC, pi, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
		tbl.setDestination(newDestination(nlri, 0, p))
	}

	t.Run("CIDR exact match found", func(t *testing.T) {
		tbl := NewTable(logger, bgp.RF_IPv4_UC)
		addPath(tbl, "14.0.0.0/8")
		addPath(tbl, "14.14.0.0/16")
		result, err := tbl.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "14.0.0.0/8"}},
		})
		assert.NoError(t, err)
		assert.Equal(t, 1, len(result.GetDestinations()))
	})

	t.Run("CIDR exact match not found", func(t *testing.T) {
		tbl := NewTable(logger, bgp.RF_IPv4_UC)
		addPath(tbl, "14.14.0.0/16")
		result, err := tbl.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "14.0.0.0/8"}},
		})
		assert.NoError(t, err)
		assert.Equal(t, 0, len(result.GetDestinations()))
	})

	t.Run("host IP longest prefix match found", func(t *testing.T) {
		tbl := NewTable(logger, bgp.RF_IPv4_UC)
		addPath(tbl, "14.0.0.0/8")
		addPath(tbl, "14.14.0.0/16")
		// "14.14.14.14" is a bare host address -- should match 14.14.0.0/16 (longest)
		result, err := tbl.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "14.14.14.14"}},
		})
		assert.NoError(t, err)
		assert.Equal(t, 1, len(result.GetDestinations()))
	})

	t.Run("host IP longest prefix match not found", func(t *testing.T) {
		tbl := NewTable(logger, bgp.RF_IPv4_UC)
		addPath(tbl, "10.0.0.0/8")
		result, err := tbl.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "14.14.14.14"}},
		})
		assert.NoError(t, err)
		assert.Equal(t, 0, len(result.GetDestinations()))
	})
}

func TestSelectExactAndHostIPv6UC(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	addPath := func(tbl *Table, s string) {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix(s))
		p := NewPath(bgp.RF_IPv6_UC, pi, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
		tbl.setDestination(newDestination(nlri, 0, p))
	}

	t.Run("host IPv6 longest prefix match found", func(t *testing.T) {
		tbl := NewTable(logger, bgp.RF_IPv6_UC)
		addPath(tbl, "2001:db8::/32")
		addPath(tbl, "2001:db8:1::/48")
		result, err := tbl.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "2001:db8:1::1"}},
		})
		assert.NoError(t, err)
		assert.Equal(t, 1, len(result.GetDestinations()))
	})

	t.Run("host IPv6 longest prefix match not found", func(t *testing.T) {
		tbl := NewTable(logger, bgp.RF_IPv6_UC)
		addPath(tbl, "2001:db8::/32")
		result, err := tbl.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "2001:db9::1"}},
		})
		assert.NoError(t, err)
		assert.Equal(t, 0, len(result.GetDestinations()))
	})
}

func TestSelectLongerShorterIPv4UC(t *testing.T) {
	tbl := NewTable(logger, bgp.RF_IPv4_UC)
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	for _, s := range []string{"14.0.0.0/8", "14.14.0.0/16", "14.14.14.0/24"} {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix(s))
		p := NewPath(bgp.RF_IPv4_UC, pi, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
		tbl.setDestination(newDestination(nlri, 0, p))
	}

	tests := []struct {
		name   string
		prefix string
		option apiutil.LookupOption
		want   int
	}{
		{"longer from /8 returns all 3", "14.0.0.0/8", apiutil.LOOKUP_LONGER, 3},
		{"longer from /16 returns /16 and /24", "14.14.0.0/16", apiutil.LOOKUP_LONGER, 2},
		{"shorter from /24 returns all 3", "14.14.14.0/24", apiutil.LOOKUP_SHORTER, 3},
		{"shorter from /16 returns /8 and /16", "14.14.0.0/16", apiutil.LOOKUP_SHORTER, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := tbl.Select(TableSelectOption{
				LookupPrefixes: []*apiutil.LookupPrefix{{
					Prefix:       tt.prefix,
					LookupOption: tt.option,
				}},
			})
			assert.NoError(t, err)
			assert.Equal(t, tt.want, len(result.GetDestinations()))
		})
	}
}

func TestLookupLonger(t *testing.T) {
	tbl := NewTable(logger, bgp.RF_IPv4_UC)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.0/23"))
	tbl.setDestination(newDestination(nlri, 0))
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.0/24"))
	tbl.setDestination(newDestination(nlri, 0))
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.4/32"))
	tbl.setDestination(newDestination(nlri, 0))
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.129/32"))
	tbl.setDestination(newDestination(nlri, 0))
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.144/28"))
	tbl.setDestination(newDestination(nlri, 0))
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.144/29"))
	tbl.setDestination(newDestination(nlri, 0))
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("11.0.0.145/32"))
	tbl.setDestination(newDestination(nlri, 0))

	r, _ := tbl.GetLongerPrefixDestinations("11.0.0.128/25")
	assert.Equal(t, len(r), 4)
	r, _ = tbl.GetLongerPrefixDestinations("11.0.0.0/24")
	assert.Equal(t, len(r), 6)
}

func TestTableDeleteDest(t *testing.T) {
	peerT := TableCreatePeer()
	pathT := TableCreatePath(peerT)
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)
	for _, path := range pathT {
		dest := newDestination(path.GetNlri(), 0)
		ipv4t.setDestination(dest)
	}
	dest := newDestination(pathT[0].GetNlri(), 0)
	ipv4t.setDestination(dest)
	// Test deletion by removing directly
	shard := ipv4t.destinations.getShard(pathT[0].GetNlri())
	shard.mu.Lock()
	ipv4t.deleteDest(shard, dest)
	shard.mu.Unlock()
	gdest := ipv4t.GetDestination(pathT[0].GetNlri())
	assert.Nil(t, gdest)
}

func TestTableDeleteDestKeepsDestinationWhilePathIDsReserved(t *testing.T) {
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)

	dest := newDestination(nlri, 64)
	dest.localIdMap.Flag(1)
	ipv4t.setDestination(dest)

	shard := ipv4t.destinations.getShard(nlri)
	shard.mu.Lock()
	ipv4t.deleteDest(shard, dest)
	shard.mu.Unlock()

	gdest := ipv4t.GetDestination(nlri)
	assert.NotNil(t, gdest)
}

func TestTableGetFamily(t *testing.T) {
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)
	rf := ipv4t.GetFamily()
	assert.Equal(t, rf, bgp.RF_IPv4_UC)
}

func TestTableDestinationsCollision(t *testing.T) {
	peerT := TableCreatePeer()
	pathT := TableCreatePath(peerT)
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)

	// Fake a collision by inserting a destination with different NLRI but same hash key
	k := tableKey(pathT[0].GetNlri())
	shard := ipv4t.destinations.getShardForInsert(pathT[0].GetNlri())
	shard.mu.Lock()
	shard.add(k, newDestination(pathT[1].GetNlri(), 0))
	shard.mu.Unlock()

	for _, path := range pathT {
		dest := newDestination(path.GetNlri(), 0)
		ipv4t.setDestination(dest)
	}
	assert.Equal(t, 1, ipv4t.Info().NumCollision)
}

// lsNodeOfArea is a BGP-LS node NLRI of the OSPF protocol whose descriptor
// carries the given area, which NLRI.String omits.
func lsNodeOfArea(t *testing.T, area byte) bgp.NLRI {
	t.Helper()
	nlri, err := bgp.NLRIFromSlice(bgp.RF_LS, []byte{
		0x00, 0x01, 0x00, 0x25,
		0x03,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x18,
		0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8,
		0x02, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, area,
		0x02, 0x03, 0x00, 0x04, 0x0a, 0x00, 0x00, 0x01,
	})
	require.NoError(t, err)
	return nlri
}

// TestTableKeepsBgpLsNodesOfTwoAreasApart puts two BGP-LS nodes that differ
// only in their OSPF area under one hash key, as a collision of the 64-bit
// keys would, and checks that the RIB, which then tells destinations apart by
// AddrPrefixOnlyCompare, keeps them as two.
func TestTableKeepsBgpLsNodesOfTwoAreasApart(t *testing.T) {
	a, b := lsNodeOfArea(t, 1), lsNodeOfArea(t, 2)
	require.Equal(t, a.String(), b.String())
	assert.NotZero(t, AddrPrefixOnlyCompare(a, b))

	tbl := NewTable(logger, bgp.RF_LS)
	shard := tbl.destinations.getShardForInsert(a)
	shard.mu.Lock()
	shard.add(tableKey(a), newDestination(b, 0))
	shard.mu.Unlock()

	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh}
	src := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("192.0.2.1"), ID: netip.MustParseAddr("192.0.2.1")}
	path := NewPath(bgp.RF_LS, src, bgp.PathNLRI{NLRI: a}, false, attrs, time.Now(), false)
	require.NotNil(t, tbl.update(path, oc.RouteSelectionOptionsConfig{}))

	assert.Len(t, tbl.GetDestinations(), 2, "two nodes of different areas became one destination")
	da := tbl.GetDestination(a)
	require.NotNil(t, da)
	assert.Zero(t, AddrPrefixOnlyCompare(da.GetNlri(), a))
	assert.Equal(t, 1, tbl.Info().NumCollision)
}

func TestTableSetDestinations(t *testing.T) {
	peerT := TableCreatePeer()
	pathT := TableCreatePath(peerT)
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)
	destinations := make([]*destination, 0)
	for _, path := range pathT {
		dest := newDestination(path.GetNlri(), 0)
		destinations = append(destinations, dest)
		ipv4t.setDestination(dest)
	}
	// make them comparable
	slices.SortFunc(destinations, func(a, b *destination) int {
		return AddrPrefixOnlyCompare(a.GetNlri(), b.GetNlri())
	})
	ds := ipv4t.GetDestinations()
	slices.SortFunc(ds, func(a, b *destination) int {
		return AddrPrefixOnlyCompare(a.GetNlri(), b.GetNlri())
	})
	assert.Equal(t, len(destinations), len(ds))
	for i := range ds {
		assert.Equal(t, 0, AddrPrefixOnlyCompare(ds[i].GetNlri(), destinations[i].GetNlri()))
	}
}

func TestTableGetDestinations(t *testing.T) {
	peerT := DestCreatePeer()
	pathT := DestCreatePath(peerT)
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)
	destinations := make([]*destination, 0)
	for _, path := range pathT {
		dest := newDestination(path.GetNlri(), 0)
		destinations = append(destinations, dest)
		ipv4t.setDestination(dest)
	}
	// make them comparable
	slices.SortFunc(destinations, func(a, b *destination) int {
		return AddrPrefixOnlyCompare(a.GetNlri(), b.GetNlri())
	})
	ds := ipv4t.GetDestinations()
	slices.SortFunc(ds, func(a, b *destination) int {
		return AddrPrefixOnlyCompare(a.GetNlri(), b.GetNlri())
	})
	assert.Equal(t, len(destinations), len(ds))
	for i := range ds {
		assert.Equal(t, 0, AddrPrefixOnlyCompare(ds[i].GetNlri(), destinations[i].GetNlri()))
	}
}

func TestTableKey(t *testing.T) {
	tb := NewTable(logger, bgp.RF_IPv4_UC)
	n1, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	d1 := newDestination(n1, 0)
	n2, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/1"))
	d2 := newDestination(n2, 0)

	assert.NotEqual(t, tableKey(d1.GetNlri()), tableKey(d2.GetNlri()))
	tb.setDestination(d1)
	tb.setDestination(d2)
	assert.Equal(t, len(tb.GetDestinations()), 2)
}

func TestTableEVPNMacIPAdvertisementRouteKey(t *testing.T) {
	// RFC 7432 7.2: for the purpose of BGP route key processing, only the
	// Ethernet Tag ID, MAC Address Length, MAC Address, IP Address Length
	// and IP Address fields are part of the prefix. The Ethernet Segment
	// Identifier and the MPLS labels are route attributes.
	rd := bgp.NewRouteDistinguisherFourOctetAS(1, 2)
	esi := bgp.EthernetSegmentIdentifier{}
	etag := uint32(3)
	mac := "00:11:22:33:44:55"
	ip := netip.MustParseAddr("11.11.11.11")
	labels := []uint32{100}

	newRoute := func(rd bgp.RouteDistinguisherInterface, esi bgp.EthernetSegmentIdentifier, etag uint32, mac string, ip netip.Addr, labels []uint32) bgp.NLRI {
		nlri, err := bgp.NewEVPNMacIPAdvertisementRoute(rd, esi, etag, mac, ip, labels)
		assert.NoError(t, err)
		return nlri
	}

	base := newRoute(rd, esi, etag, mac, ip, labels)

	otherEsi, err := bgp.ParseEthernetSegmentIdentifier([]string{"lacp", "aa:bb:cc:dd:ee:ff", "100"})
	assert.NoError(t, err)

	// Routes that differ in one field of the prefix. Each one is a route of
	// its own.
	others := []struct {
		name string
		nlri bgp.NLRI
	}{
		{"rd", newRoute(bgp.NewRouteDistinguisherFourOctetAS(3, 4), esi, etag, mac, ip, labels)},
		{"ethernet tag", newRoute(rd, esi, 5, mac, ip, labels)},
		{"mac", newRoute(rd, esi, etag, "00:aa:bb:cc:dd:ee", ip, labels)},
		{"no ip", newRoute(rd, esi, etag, mac, netip.Addr{}, labels)},
		{"other ipv4", newRoute(rd, esi, etag, mac, netip.MustParseAddr("22.22.22.22"), labels)},
		{"ipv6", newRoute(rd, esi, etag, mac, netip.MustParseAddr("bbbb:bbbb:bbbb:bbbb:bbbb:bbbb:bbbb:bbbb"), labels)},
		{"ipv6 trailing zeros", newRoute(rd, esi, etag, mac, netip.MustParseAddr("bbbb:bbbb::"), labels)},
		{"ipv6 leading zeros", newRoute(rd, esi, etag, mac, netip.MustParseAddr("::bbbb:bbbb"), labels)},
	}

	// The same route, sent with a different ESI and different labels.
	alias := newRoute(rd, otherEsi, etag, mac, ip, []uint32{200, 300})

	// AddrPrefixOnlyCompare() decides which destination a path belongs to.
	// Callers outside the table rely on it too, so check it directly.
	for _, tt := range others {
		assert.NotEqual(t, 0, AddrPrefixOnlyCompare(base, tt.nlri), tt.name)
	}
	assert.Equal(t, 0, AddrPrefixOnlyCompare(base, alias))

	// c393f43 ("evpn: fix quadratic evpn mac-mobility handling") keyed the
	// table on RD+MAC only. Routes that differ in the Ethernet Tag ID or in
	// the IP address were then folded into one destination, and gobgp lost
	// type-2 routes.
	tb := NewTable(logger, bgp.RF_EVPN)
	tb.setDestination(newDestination(base, 0))
	for _, tt := range others {
		tb.setDestination(newDestination(tt.nlri, 0))
	}
	assert.Equal(t, 1+len(others), len(tb.GetDestinations()))
	for _, tt := range others {
		assert.NotNil(t, tb.GetDestination(tt.nlri), tt.name)
	}

	// The ESI and the labels must not create a second destination.
	tb = NewTable(logger, bgp.RF_EVPN)
	tb.setDestination(newDestination(base, 0))
	tb.setDestination(newDestination(alias, 0))
	assert.Equal(t, 1, len(tb.GetDestinations()))
}

const macIndexTestAddress = "02:00:00:00:00:01"

func macIndexTestPath(t testing.TB, peer *PeerInfo, rd uint32, pathID uint32, targets ...bgp.ExtendedCommunityInterface) *Path {
	t.Helper()
	nlri, err := bgp.NewEVPNMacIPAdvertisementRoute(
		bgp.NewRouteDistinguisherTwoOctetAS(64512, rd), bgp.EthernetSegmentIdentifier{}, 0,
		macIndexTestAddress, netip.MustParseAddr("192.0.2.1"), []uint32{100},
	)
	require.NoError(t, err)
	return NewPath(bgp.RF_EVPN, peer, bgp.PathNLRI{NLRI: nlri, ID: pathID}, false,
		[]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeExtendedCommunities(targets)},
		time.Time{}, false)
}

func macIndexTestWithdrawal(path *Path) *Path {
	return NewPath(path.GetFamily(), path.GetSource(), bgp.PathNLRI{NLRI: path.GetNlri(), ID: path.remoteID}, true, nil, time.Time{}, false)
}

func TestEVPNMACIndexTracksInstalledRouteTargets(t *testing.T) {
	rt1 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 1, true)
	rt2 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 2, true)
	mac, err := net.ParseMAC(macIndexTestAddress)
	require.NoError(t, err)
	rt2Wire, err := rt2.Serialize()
	require.NoError(t, err)
	rawRT2 := bgp.NewUnknownExtended(bgp.ExtendedCommunityAttrType(rt2Wire[0]), rt2Wire[1:])
	peer := &PeerInfo{Address: netip.MustParseAddr("192.0.2.2")}
	first := macIndexTestPath(t, peer, 1, 1, rt1, rt1)
	second := macIndexTestPath(t, peer, 1, 2, rt1, rawRT2)
	table := NewTable(logger, bgp.RF_EVPN)
	update := func(p *Path) *Update { return table.update(p, oc.RouteSelectionOptionsConfig{}) }

	update(first)
	update(second)
	require.Len(t, table.macIndex.Get(rt1, mac), 1)
	require.Len(t, table.macIndex.Get(rt2, mac), 1)
	require.ElementsMatch(t, []*Path{first, second}, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt2, mac, false))

	// An unrelated ADD-PATH withdrawal must not remove a shared membership.
	unknown := macIndexTestPath(t, peer, 1, 3, rt1)
	require.Nil(t, update(macIndexTestWithdrawal(unknown)))
	require.Len(t, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false), 2)

	update(macIndexTestWithdrawal(first))
	require.Equal(t, []*Path{second}, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false))

	// Replacing an installed path removes targets that no other path has.
	replacement := macIndexTestPath(t, peer, 1, 2, rt1)
	update(replacement)
	require.Empty(t, table.macIndex.Get(rt2, mac))
	require.Equal(t, []*Path{replacement}, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false))

	update(macIndexTestWithdrawal(replacement))
	require.Nil(t, table.GetDestination(replacement.GetNlri()))
	require.Empty(t, table.macIndex.Get(rt1, mac))
	require.Empty(t, table.macIndex.mp)
}

func TestEVPNMACIndexFollowsSnapshotReplacement(t *testing.T) {
	rt1 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 1, true)
	rt2 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 2, true)
	mac, err := net.ParseMAC(macIndexTestAddress)
	require.NoError(t, err)
	first := macIndexTestPath(t, nil, 1, 0, rt1)
	second := macIndexTestPath(t, nil, 1, 0, rt2)
	oldDest := newDestination(first.GetNlri(), 0, first)
	newDest := newDestination(second.GetNlri(), 0, second)
	table := NewTable(logger, bgp.RF_EVPN, oldDest, newDest)
	require.Empty(t, table.macIndex.Get(rt1, mac))
	require.Equal(t, []*destination{newDest}, table.macIndex.Get(rt2, mac))
}

func TestEVPNMACIndexReleasesWithdrawnDestinations(t *testing.T) {
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 1, true)
	manager := NewTableManager(logger, []bgp.Family{bgp.RF_EVPN}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	table, ok := manager.GetTable(bgp.RF_EVPN)
	require.True(t, ok)
	peer := &PeerInfo{Address: netip.MustParseAddr("192.0.2.2")}
	for i := range 12 {
		path := macIndexTestPath(t, peer, uint32(i+1), 0, rt)
		manager.Update(path)
		manager.Update(macIndexTestWithdrawal(path))
	}
	require.Empty(t, table.GetDestinations())
	require.Empty(t, table.macIndex.mp)
}

func BenchmarkTableKey(b *testing.B) {
	rd := bgp.NewRouteDistinguisherTwoOctetAS(1, 2)
	esi, _ := bgp.ParseEthernetSegmentIdentifier([]string{"lacp", "aa:bb:cc:dd:ee:ff", "100"})
	nlri1, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("192.168.1.0/24"))
	nlri2, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64"))
	nlri3, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("192.168.1.0/24"), *bgp.NewMPLSLabelStack(100, 200, 300), rd)
	nlri4, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64"), *bgp.NewMPLSLabelStack(100, 200, 300), rd)
	prefix := []bgp.NLRI{
		nlri1,
		nlri2,
		nlri3,
		nlri4,
	}

	b.Run("TableKey known types", func(b *testing.B) {
		b.ResetTimer()
		for range b.N {
			for _, p := range prefix {
				_ = tableKey(p)
			}
		}
	})

	prefix = append(prefix, bgp.NewEVPNEthernetAutoDiscoveryRoute(rd, esi, 1, 2))
	b.Run("TableKey with unknown type", func(b *testing.B) {
		b.ResetTimer()
		for range b.N {
			for _, p := range prefix {
				_ = tableKey(p)
			}
		}
	})
}

func TestTableSelectMalformedIPv4UCPrefixes(t *testing.T) {
	table := NewTable(logger, bgp.RF_IPv4_UC)
	assert.Equal(t, 0, len(table.GetDestinations()))

	tests := []struct {
		name   string
		prefix string
		option apiutil.LookupOption
		found  int
	}{
		{
			name:   "Malformed IPv4 Address",
			prefix: "2.2.2.2.2",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match with RD and prefix that does not exist",
			prefix: "foo",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "malformed prefix with LOOKUP_LONGER",
			prefix: "foo",
			option: apiutil.LOOKUP_LONGER,
			found:  0,
		},
		{
			name:   "malformed prefix with LOOKUP_SHORTER",
			prefix: "foo",
			option: apiutil.LOOKUP_SHORTER,
			found:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := table.Select(
				TableSelectOption{
					LookupPrefixes: []*apiutil.LookupPrefix{{
						Prefix:       tt.prefix,
						LookupOption: tt.option,
					}},
				},
			)
			assert.Error(t, err)
		})
	}
}

func TestTableSelectFamilyMismatch(t *testing.T) {
	tests := []struct {
		family bgp.Family
		prefix string
		option apiutil.LookupOption
	}{
		{bgp.RF_IPv6_UC, "10.0.0.1", apiutil.LOOKUP_EXACT},
		{bgp.RF_IPv6_UC, "10.0.0.0/24", apiutil.LOOKUP_EXACT},
		{bgp.RF_IPv6_UC, "10.0.0.0/24", apiutil.LOOKUP_SHORTER},
		{bgp.RF_IPv6_UC, "10.0.0.0/8", apiutil.LOOKUP_LONGER},
		{bgp.RF_IPv4_UC, "2001:db8::1", apiutil.LOOKUP_EXACT},
		{bgp.RF_IPv4_UC, "::ffff:10.0.0.1", apiutil.LOOKUP_EXACT},
		{bgp.RF_IPv4_UC, "2001:db8::/64", apiutil.LOOKUP_SHORTER},
	}
	for _, tt := range tests {
		table := NewTable(logger, tt.family)
		_, err := table.Select(TableSelectOption{
			LookupPrefixes: []*apiutil.LookupPrefix{{
				Prefix:       tt.prefix,
				LookupOption: tt.option,
			}},
		})
		assert.Error(t, err, "%s %s %v", tt.family, tt.prefix, tt.option)
	}
}

func TestTableSelectMalformedIPv6UCPrefixes(t *testing.T) {
	table := NewTable(logger, bgp.RF_IPv6_UC)
	assert.Equal(t, 0, len(table.GetDestinations()))

	tests := []struct {
		name   string
		prefix string
		option apiutil.LookupOption
		found  int
	}{
		{
			name:   "Malformed IPv6 Address: 3343:faba:3903:128::::/63",
			prefix: "3343:faba:3903:128::::/63",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "Malformed IPv6 Address: foo",
			prefix: "foo",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := table.Select(
				TableSelectOption{
					LookupPrefixes: []*apiutil.LookupPrefix{{
						Prefix:       tt.prefix,
						LookupOption: tt.option,
					}},
				},
			)
			assert.Error(t, err)
		})
	}
}

func TestTableSelectVPNv4(t *testing.T) {
	prefixes := []string{
		"100:100:2.2.2.0/25",
		"100:100:2.2.2.2/32",
		"200:100:2.2.2.2/32",
		"300:100:2.2.2.2/32",
		"100:100:2.2.2.3/32",
		"100:100:2.2.2.4/32",
		"1.1.1.1:1:2.2.2.5/32",
		"8732:1:2.2.2.5/32",
		"8732:1:3.3.3.3/32",
	}

	table := NewTable(logger, bgp.RF_IPv4_VPN)
	for _, prefix := range prefixes {
		rd, p, _ := bgp.ParseVPNPrefix(prefix)
		nlri, _ := bgp.NewLabeledVPNIPAddrPrefix(p, *bgp.NewMPLSLabelStack(), rd)

		destination := newDestination(nlri, 0, NewPath(bgp.RF_IPv4_VPN, nil, bgp.PathNLRI{NLRI: nlri}, false, nil, time.Now(), false))
		table.setDestination(destination)
	}
	assert.Equal(t, 9, len(table.GetDestinations()))

	tests := []struct {
		name   string
		prefix string
		RD     string
		option apiutil.LookupOption
		found  int
	}{
		{
			name:   "exact match with RD that does not exist",
			prefix: "2.2.2.2/32",
			RD:     "500:500",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match with RD and prefix that does not exist",
			prefix: "4.4.4.4/32",
			RD:     "100:100",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match with RD",
			prefix: "2.2.2.0/25",
			RD:     "100:100",
			option: apiutil.LOOKUP_EXACT,
			found:  1,
		},
		{
			name:   "longer match with RD",
			prefix: "2.2.2.0/25",
			RD:     "100:100",
			option: apiutil.LOOKUP_LONGER,
			found:  4,
		},
		{
			name:   "shorter match with RD",
			prefix: "2.2.2.2/32",
			RD:     "100:100",
			option: apiutil.LOOKUP_SHORTER,
			found:  2,
		},
		{
			name:   "exact match without RD for prefix that does not exist",
			prefix: "4.4.4.4/32",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match without RD",
			prefix: "2.2.2.2/32",
			option: apiutil.LOOKUP_EXACT,
			found:  3,
		},
		{
			name:   "longer match without RD",
			prefix: "2.2.2.0/24",
			option: apiutil.LOOKUP_LONGER,
			found:  8,
		},
		{
			name:   "shorter match without RD",
			prefix: "2.2.2.2/32",
			option: apiutil.LOOKUP_SHORTER,
			found:  4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filteredTable, err := table.Select(
				TableSelectOption{
					LookupPrefixes: []*apiutil.LookupPrefix{{
						Prefix:       tt.prefix,
						RD:           tt.RD,
						LookupOption: tt.option,
					}},
				},
			)
			assert.NoError(t, err)
			assert.Equal(t, tt.found, len(filteredTable.GetDestinations()))
		})
	}
}

func TestDeletePathsByVrfWithdrawsAllLocalPathsInDestination(t *testing.T) {
	rd := bgp.NewRouteDistinguisherTwoOctetAS(100, 100)
	nlri, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"), *bgp.NewMPLSLabelStack(), rd)
	assert.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	path1 := NewPath(bgp.RF_IPv4_VPN, nil, bgp.PathNLRI{NLRI: nlri, ID: 1}, false, attrs, time.Now(), false)
	path2 := NewPath(bgp.RF_IPv4_VPN, nil, bgp.PathNLRI{NLRI: nlri, ID: 2}, false, attrs, time.Now(), false)

	tbl := NewTable(logger, bgp.RF_IPv4_VPN)
	require.NotNil(t, tbl.update(path1, oc.RouteSelectionOptionsConfig{}))
	require.NotNil(t, tbl.update(path2, oc.RouteSelectionOptionsConfig{}))
	require.Len(t, tbl.GetDestination(nlri).GetAllKnownPathList(), 2)

	withdraws := tbl.deletePathsByVrf(&Vrf{Rd: rd})

	require.Len(t, withdraws, 2)
	parents := make([]*Path, 0, len(withdraws))
	for _, withdraw := range withdraws {
		assert.True(t, withdraw.IsWithdraw)
		parents = append(parents, withdraw.parent)
	}
	assert.ElementsMatch(t, []*Path{path1, path2}, parents)
}

func TestTableSelectVPNv6(t *testing.T) {
	prefixes := []string{
		"100:100:100::/32",
		"100:100:100::/64",
		"100:100:100:1::/64",
		"100:100:100:2::/64",
		"200:100:100:2::/64",
		"300:100:100:2::/64",
		"100:100:100:3:1::/48",
		"100:100:100:3:1:2::/64",
		"100:100:100:2:3:4:5:6::/96",
	}

	table := NewTable(logger, bgp.RF_IPv6_VPN)
	for _, prefix := range prefixes {
		rd, p, _ := bgp.ParseVPNPrefix(prefix)
		nlri, _ := bgp.NewLabeledVPNIPAddrPrefix(p, *bgp.NewMPLSLabelStack(), rd)
		destination := newDestination(nlri, 0, NewPath(bgp.RF_IPv6_VPN, nil, bgp.PathNLRI{NLRI: nlri}, false, nil, time.Now(), false))
		table.setDestination(destination)
	}
	assert.Equal(t, 9, len(table.GetDestinations()))

	tests := []struct {
		name   string
		prefix string
		RD     string
		option apiutil.LookupOption
		found  int
	}{
		{
			name:   "exact match with RD that does not exist",
			prefix: "100::/32",
			RD:     "500:500",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match with RD and prefix that does not exist",
			prefix: "200::/32",
			RD:     "100:100",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match with RD",
			prefix: "100:2::/64",
			RD:     "100:100",
			option: apiutil.LOOKUP_EXACT,
			found:  1,
		},
		{
			name:   "longer match with RD",
			prefix: "100::/16",
			RD:     "100:100",
			option: apiutil.LOOKUP_LONGER,
			found:  7,
		},
		{
			name:   "shorter match with RD",
			prefix: "100::/96",
			RD:     "100:100",
			option: apiutil.LOOKUP_SHORTER,
			found:  2,
		},
		{
			name:   "exact match without RD for prefix that does not exist",
			prefix: "100:5::/64",
			option: apiutil.LOOKUP_EXACT,
			found:  0,
		},
		{
			name:   "exact match without RD",
			prefix: "100:2::/64",
			option: apiutil.LOOKUP_EXACT,
			found:  3,
		},
		{
			name:   "longer match without RD",
			prefix: "100:3::/32",
			option: apiutil.LOOKUP_LONGER,
			found:  2,
		},
		{
			name:   "shorter match without RD",
			prefix: "100:2::/96",
			option: apiutil.LOOKUP_SHORTER,
			found:  3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filteredTable, err := table.Select(
				TableSelectOption{
					LookupPrefixes: []*apiutil.LookupPrefix{{
						Prefix:       tt.prefix,
						RD:           tt.RD,
						LookupOption: tt.option,
					}},
				},
			)
			assert.NoError(t, err)
			assert.Equal(t, tt.found, len(filteredTable.GetDestinations()))
		})
	}
}

func TableCreatePeer() []*PeerInfo {
	peerT1 := &PeerInfo{AS: 65000}
	peerT2 := &PeerInfo{AS: 65001}
	peerT3 := &PeerInfo{AS: 65002}
	peerT := []*PeerInfo{peerT1, peerT2, peerT3}
	return peerT
}

func TableCreatePath(peerT []*PeerInfo) []*Path {
	bgpMsgT1 := updateMsgT1()
	bgpMsgT2 := updateMsgT2()
	bgpMsgT3 := updateMsgT3()
	pathT := make([]*Path, 3)
	for i, msg := range []*bgp.BGPMessage{bgpMsgT1, bgpMsgT2, bgpMsgT3} {
		updateMsgT := msg.Body.(*bgp.BGPUpdate)
		nlriList := updateMsgT.NLRI
		pathAttributes := updateMsgT.PathAttributes
		nlri_info := nlriList[0]
		pathT[i] = NewPath(bgp.RF_IPv4_UC, peerT[i], bgp.PathNLRI{NLRI: nlri_info.NLRI}, false, pathAttributes, time.Now(), false)
	}
	return pathT
}

func updateMsgT1() *bgp.BGPMessage {
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65000})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.50.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	pathAttributes := []bgp.PathAttributeInterface{
		origin,
		aspath,
		nexthop,
		med,
	}

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	return bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
}

func updateMsgT2() *bgp.BGPMessage {
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65100})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.100.1"))
	med := bgp.NewPathAttributeMultiExitDisc(100)

	pathAttributes := []bgp.PathAttributeInterface{
		origin,
		aspath,
		nexthop,
		med,
	}

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("20.20.20.0/24"))
	return bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
}

func updateMsgT3() *bgp.BGPMessage {
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65100})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.150.1"))
	med := bgp.NewPathAttributeMultiExitDisc(100)

	pathAttributes := []bgp.PathAttributeInterface{
		origin,
		aspath,
		nexthop,
		med,
	}

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("30.30.30.0/24"))
	w1, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("40.40.40.0/23"))
	withdrawnRoutes := []bgp.PathNLRI{{NLRI: w1}}
	return bgp.NewBGPUpdateMessage(withdrawnRoutes, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
}

//nolint:errcheck
func createRandomAddrPrefix() []bgp.NLRI {
	label := *bgp.NewMPLSLabelStack(1, 2, 3)
	rd := bgp.NewRouteDistinguisherTwoOctetAS(256, 10000)

	b := make([]byte, 4)
	crand.Read(b)
	addrv4, _ := netip.AddrFromSlice(b)
	lengthv4 := uint8(rand.Intn(32)) + 1
	prefixv4 := netip.PrefixFrom(addrv4, int(lengthv4))

	b = make([]byte, 16)
	crand.Read(b)
	addrv6, _ := netip.AddrFromSlice(b)
	prefixv6 := netip.PrefixFrom(addrv6, rand.Intn(128)+1)

	nlri1, _ := bgp.NewIPAddrPrefix(prefixv4)
	nlri2, _ := bgp.NewLabeledVPNIPAddrPrefix(prefixv4, label, rd)
	nlri3, _ := bgp.NewLabeledIPAddrPrefix(prefixv4, label)
	nlri4, _ := bgp.NewIPAddrPrefix(prefixv6)
	nlri5, _ := bgp.NewLabeledVPNIPAddrPrefix(prefixv6, label, rd)
	nlri6, _ := bgp.NewLabeledIPAddrPrefix(prefixv6, label)
	prefixes := []bgp.NLRI{nlri1, nlri2, nlri3, nlri4, nlri5, nlri6}

	return prefixes
}

//nolint:errcheck
func createAddrPrefixBaseIndex(index int) []bgp.NLRI {
	label := *bgp.NewMPLSLabelStack(1, 2, 3)
	rd := bgp.NewRouteDistinguisherTwoOctetAS(256, 10000)

	b := []byte{192, 168, 1, 0}
	v := binary.BigEndian.Uint32(b)
	v += uint32(index) << 8
	binary.BigEndian.PutUint32(b, v)
	addrv4, _ := netip.AddrFromSlice(b)
	prefixv4 := netip.PrefixFrom(addrv4, 28)

	b = make([]byte, 16)
	crand.Read(b)
	v = binary.BigEndian.Uint32(b)
	v += uint32(index) << 8
	binary.BigEndian.PutUint32(b, v)
	addrv6, _ := netip.AddrFromSlice(b)
	prefixv6 := netip.PrefixFrom(addrv6, 96)

	nlri1, _ := bgp.NewIPAddrPrefix(prefixv4)
	nlri2, _ := bgp.NewLabeledVPNIPAddrPrefix(prefixv4, label, rd)
	nlri3, _ := bgp.NewLabeledIPAddrPrefix(prefixv4, label)
	nlri4, _ := bgp.NewIPAddrPrefix(prefixv6)
	nlri5, _ := bgp.NewLabeledVPNIPAddrPrefix(prefixv6, label, rd)
	nlri6, _ := bgp.NewLabeledIPAddrPrefix(prefixv6, label)
	prefixes := []bgp.NLRI{nlri1, nlri2, nlri3, nlri4, nlri5, nlri6}

	return prefixes
}

func TestTableDestinationsCollisionAttack(t *testing.T) {
	t.Skip()
	if !strings.Contains(runtime.GOARCH, "64") {
		t.Skip("This test is only for 64bit architecture")
	}

	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)

	i := 0
	for {
		// filled until 1GB
		mem := SystemMemoryAvailableMiB()
		if mem < 1024 {
			break
		}

		for _, p := range createAddrPrefixBaseIndex(i) {
			dest := newDestination(p, 0)
			ipv4t.setDestination(dest)
		}

		for _, p := range createRandomAddrPrefix() {
			dest := newDestination(p, 0)
			ipv4t.setDestination(dest)
		}

		i++
	}

	assert.Equal(t, 0, ipv4t.Info().NumCollision)

	dests := ipv4t.GetDestinations()
	rand.Shuffle(len(dests), func(i, j int) {
		dests[i], dests[j] = dests[j], dests[i]
	})
	for i := range min(len(dests), 10) {
		t.Log(dests[i].GetNlri().String())
	}
}

func buildPrefixesWithLabels() []bgp.NLRI {
	label1 := *bgp.NewMPLSLabelStack(1, 2, 3)
	label2 := *bgp.NewMPLSLabelStack(4, 5, 6)
	label3 := *bgp.NewMPLSLabelStack(7, 8)
	rd1 := bgp.NewRouteDistinguisherTwoOctetAS(256, 10000)
	rd2 := bgp.NewRouteDistinguisherTwoOctetAS(128, 12300)

	index := 125
	b := []byte{192, 168, 1, 0}
	v := binary.BigEndian.Uint32(b)
	v += uint32(index) << 8
	binary.BigEndian.PutUint32(b, v)
	addrv4, _ := netip.AddrFromSlice(b)
	prefixv4 := netip.PrefixFrom(addrv4, 28)

	b = make([]byte, 16)
	_, _ = crand.Read(b)
	v = binary.BigEndian.Uint32(b)
	v += uint32(index) << 8
	binary.BigEndian.PutUint32(b, v)
	addrv6, _ := netip.AddrFromSlice(b)
	prefixv6 := netip.PrefixFrom(addrv6, 96)

	nlri1, _ := bgp.NewIPAddrPrefix(prefixv4)
	nlri2, _ := bgp.NewIPAddrPrefix(prefixv6)
	prefixes := []bgp.NLRI{nlri1, nlri2}

	for _, l := range []bgp.MPLSLabelStack{label1, label2, label3} {
		for _, rd := range []bgp.RouteDistinguisherInterface{rd1, rd2} {
			vpn, _ := bgp.NewLabeledVPNIPAddrPrefix(prefixv4, l, rd)
			prefixes = append(prefixes, vpn)
			mpls, _ := bgp.NewLabeledIPAddrPrefix(prefixv4, l)
			prefixes = append(prefixes, mpls)
			vpn, _ = bgp.NewLabeledVPNIPAddrPrefix(prefixv6, l, rd)
			prefixes = append(prefixes, vpn)
			mpls, _ = bgp.NewLabeledIPAddrPrefix(prefixv6, l)
			prefixes = append(prefixes, mpls)
		}
	}
	return prefixes
}

func TestTableKeyWithLabels(t *testing.T) {
	ipv4t := NewTable(logger, bgp.RF_IPv4_UC)
	for _, p := range buildPrefixesWithLabels() {
		dest := newDestination(p, 0)
		ipv4t.setDestination(dest)
	}

	assert.Equal(t, 0, ipv4t.Info().NumCollision)
	// 8 here as labels are not counted in the destination key
	// 1 IPv4 prefix
	// 1 IPv6 prefix
	// 1 LabeledVPNIPv4 prefix with 3 labels, 2 RDs  (sum = 2)
	// 1 LabeledIPv4 prefix with 3 labels            (sum = 1) the 2nd replace the 1st one (update)
	// 1 LabeledVPNIPv6 prefix with 3 labels,2 RDs   (sum = 2)
	// 1 LabeledIPv6 prefix with 3 labels            (sum = 1) the 2nd replace the 1st one (update)
	assert.Equal(t, 8, len(ipv4t.GetDestinations()))
}

func BenchmarkTableKeyWithLabels(b *testing.B) {
	prefixes := buildPrefixesWithLabels()
	for range b.N {
		for _, p := range prefixes {
			tableKey(p)
		}
	}
}

func TestContainsCIDR(t *testing.T) {
	tests := []struct {
		name    string
		prefix1 string
		prefix2 string
		result  bool
	}{
		{
			name:    "v4 prefix2 is a subnet of prefix1",
			prefix1: "172.17.0.0/16",
			prefix2: "172.17.192.0/18",
			result:  true,
		},
		{
			name:    "v4 prefix2 is a supernet of prefix1",
			prefix1: "172.17.191.0/18",
			prefix2: "172.17.0.0/16",
			result:  false,
		},
		{
			name:    "v4 prefix2 is not a subnet of prefix1",
			prefix1: "10.10.20.0/30",
			prefix2: "10.10.30.3/32",
			result:  false,
		},
		{
			name:    "v4 prefix2 is equal to prefix1",
			prefix1: "10.10.20.0/30",
			prefix2: "10.10.20.0/30",
			result:  true,
		},
		{
			name:    "v6 prefix2 is not a subnet of prefix1",
			prefix1: "1::/64",
			prefix2: "2::/72",
			result:  false,
		},
		{
			name:    "v6 prefix2 is a supernet of prefix1",
			prefix1: "1::/64",
			prefix2: "1::/32",
			result:  false,
		},
		{
			name:    "v6 prefix2 is a subnet of prefix1",
			prefix1: "1::/64",
			prefix2: "1::/112",
			result:  true,
		},
		{
			name:    "v6 prefix2 is equal to prefix1",
			prefix1: "100:100::/64",
			prefix2: "100:100::/64",
			result:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, prefixNet1, _ := net.ParseCIDR(tt.prefix1)
			_, prefixNet2, _ := net.ParseCIDR(tt.prefix2)

			result := containsCIDR(prefixNet1, prefixNet2)
			assert.Equal(t, tt.result, result)
		})
	}
}

func TestDestinationsShardsAllocatedOnFirstInsert(t *testing.T) {
	tbl := NewTable(logger, bgp.RF_IPv4_UC)
	assert.Nil(t, tbl.destinations.shards.Load(), "a new table must not allocate shards")

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))

	// Every read must work on a table that has no shards yet.
	assert.Nil(t, tbl.GetDestination(nlri))
	assert.Nil(t, tbl.SelectDestination(nlri, DestinationSelectOption{}))
	assert.Empty(t, tbl.GetDestinations())
	assert.Empty(t, tbl.GetKnownPathList(GLOBAL_RIB_NAME, 0))
	assert.Empty(t, tbl.Bests(GLOBAL_RIB_NAME, 0))
	assert.Empty(t, tbl.MultiBests(GLOBAL_RIB_NAME, false))
	assert.Equal(t, 0, tbl.Info().NumDestination)
	sel, err := tbl.Select()
	assert.NoError(t, err)
	assert.Empty(t, sel.GetDestinations())
	assert.Nil(t, tbl.destinations.shards.Load(), "a read must not allocate shards")

	tbl.setDestination(newDestination(nlri, 0))
	assert.NotNil(t, tbl.destinations.shards.Load())
	assert.NotNil(t, tbl.GetDestination(nlri))
	assert.Len(t, tbl.GetDestinations(), 1)
}

func TestDestinationsConcurrentFirstInsert(t *testing.T) {
	const writers = 16
	tbl := NewTable(logger, bgp.RF_IPv4_UC)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix(fmt.Sprintf("10.0.%d.0/24", i)))
			<-start
			tbl.setDestination(newDestination(nlri, 0))
		}(i)
	}
	close(start)
	wg.Wait()

	// The losers of the race must insert into the shards the winner installed.
	assert.Len(t, tbl.GetDestinations(), writers)
}

func TestAdjRibShardsAllocatedOnFirstInsert(t *testing.T) {
	adj := NewAdjRib(logger, []bgp.Family{bgp.RF_IPv4_UC})
	assert.Nil(t, adj.table[bgp.RF_IPv4_UC].destinations.shards.Load())

	assert.Empty(t, adj.PathList([]bgp.Family{bgp.RF_IPv4_UC}, false))
	assert.Equal(t, 0, adj.Count([]bgp.Family{bgp.RF_IPv4_UC}))
	assert.Empty(t, adj.StaleAll([]bgp.Family{bgp.RF_IPv4_UC}))
	assert.Empty(t, adj.Drop([]bgp.Family{bgp.RF_IPv4_UC}))
	assert.Nil(t, adj.table[bgp.RF_IPv4_UC].destinations.shards.Load())

	adj.Update(TableCreatePath(TableCreatePeer()))
	assert.NotNil(t, adj.table[bgp.RF_IPv4_UC].destinations.shards.Load())
	assert.Len(t, adj.PathList([]bgp.Family{bgp.RF_IPv4_UC}, false), 3)
}

func TestSingleShardTables(t *testing.T) {
	// An adj-RIB and the result of Table.Select are written by one
	// goroutine, so they take one shard.
	adj := NewAdjRib(logger, []bgp.Family{bgp.RF_IPv4_UC})
	adj.Update(TableCreatePath(TableCreatePeer()))
	assert.Len(t, *adj.table[bgp.RF_IPv4_UC].destinations.shards.Load(), singleShard)
	assert.Len(t, adj.PathList([]bgp.Family{bgp.RF_IPv4_UC}, false), 3)

	tbl := NewTable(logger, bgp.RF_IPv4_UC)
	for _, path := range TableCreatePath(TableCreatePeer()) {
		tbl.update(path, oc.RouteSelectionOptionsConfig{})
	}
	assert.Len(t, *tbl.destinations.shards.Load(), destinationShardCount)

	sel, err := tbl.Select()
	assert.NoError(t, err)
	assert.Len(t, sel.GetDestinations(), 3)
	assert.Len(t, *sel.destinations.shards.Load(), singleShard)
}

func TestDestinationsShardCountMustBePowerOfTwo(t *testing.T) {
	for _, shardCount := range []uint32{0, 3, 1000, destinationShardCount + 1} {
		assert.Panics(t, func() { newDestinations(shardCount) }, "shard count %d", shardCount)
	}
	for _, shardCount := range []uint32{singleShard, 2, destinationShardCount} {
		assert.NotPanics(t, func() { newDestinations(shardCount) }, "shard count %d", shardCount)
	}
}

// Table.update tells the caller whether the path it was given differs from the
// path it replaced. An inbound soft reset replays the whole Adj-RIB-In, so the
// same path arrives again with the same attributes, and the server must be able
// to tell that apart from a real change.
func TestTableUpdateReportsWhetherThePathChanged(t *testing.T) {
	peer := &PeerInfo{AS: 65000, Address: netip.MustParseAddr("10.0.0.1")}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))

	newTestPath := func(med uint32, isWithdraw bool) *Path {
		origin := bgp.NewPathAttributeOrigin(0)
		aspath := bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(2, []uint32{65000})})
		nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.50.1"))
		attrs := []bgp.PathAttributeInterface{origin, aspath, nexthop, bgp.NewPathAttributeMultiExitDisc(med)}
		return NewPath(bgp.RF_IPv4_UC, peer, bgp.PathNLRI{NLRI: nlri}, isWithdraw, attrs, time.Now(), false)
	}

	tbl := NewTable(logger, bgp.RF_IPv4_UC)
	opts := oc.RouteSelectionOptionsConfig{}

	// A withdrawal for a path the table does not hold is not an update at all.
	assert.Nil(t, tbl.update(newTestPath(0, true), opts))

	u := tbl.update(newTestPath(0, false), opts)
	assert.NotNil(t, u)
	assert.True(t, u.Changed, "a path the table did not hold is a change")

	u = tbl.update(newTestPath(0, false), opts)
	assert.NotNil(t, u)
	assert.False(t, u.Changed, "the same path advertised again is not a change")

	u = tbl.update(newTestPath(100, false), opts)
	assert.NotNil(t, u)
	assert.True(t, u.Changed, "a different MED is a change")

	// Path.Equal ignores IsWithdraw, so a withdrawal carrying the attributes
	// of the path it removes must still be reported as a change.
	u = tbl.update(newTestPath(100, true), opts)
	assert.NotNil(t, u)
	assert.True(t, u.Changed, "a withdrawal that removed a path is a change")
}

// TestDestinationShardCollisions puts three destinations under one key, as
// a collision of the 64-bit keys would, and checks that the shard finds,
// replaces, walks and removes each of them, and keeps their order.
func TestDestinationShardCollisions(t *testing.T) {
	nlris := make([]bgp.NLRI, 3)
	for i, s := range []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"} {
		n, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(s))
		require.NoError(t, err)
		nlris[i] = n
	}
	key := tableKey(nlris[0])
	other := tableKey(nlris[1])
	require.NotEqual(t, key, other)

	var s destinationShard
	walk := func() []bgp.NLRI {
		var l []bgp.NLRI
		for d := range s.all() {
			l = append(l, d.nlri)
		}
		return l
	}
	dests := make([]*destination, len(nlris))
	for i, n := range nlris {
		dests[i] = newDestination(n, 0)
		assert.Equal(t, i != 0, s.add(key, dests[i]), "only the first is no collision")
	}
	assert.Len(t, s.mp, 1)
	assert.Equal(t, 2, s.numCollisions())
	for i, n := range nlris {
		assert.Same(t, dests[i], s.lookup(key, n))
		assert.Nil(t, s.lookup(other, n), "a destination is found under its key only")
	}
	assert.Same(t, dests[0], s.first(key))
	assert.Equal(t, nlris, walk())

	// set replaces the destination of the same NLRI wherever it is.
	for i, n := range nlris {
		d := newDestination(n, 0)
		collision, replaced := s.set(key, d)
		assert.False(t, collision)
		assert.Same(t, dests[i], replaced, "set returns the destination it replaced")
		assert.Same(t, d, s.lookup(key, n))
		dests[i] = d
	}
	assert.Equal(t, 2, s.numCollisions())
	assert.Equal(t, nlris, walk())

	// The walk stops when the loop breaks.
	n := 0
	for range s.all() {
		n++
		break
	}
	assert.Equal(t, 1, n)

	// Removing one in the middle keeps the order of the others.
	s.remove(key, nlris[1])
	assert.Nil(t, s.lookup(key, nlris[1]))
	assert.Equal(t, []bgp.NLRI{nlris[0], nlris[2]}, walk())
	assert.Equal(t, 1, s.numCollisions())

	// Removing the first one moves the next one to its place.
	s.remove(key, nlris[0])
	assert.Same(t, dests[2], s.first(key))
	assert.Same(t, dests[2], s.lookup(key, nlris[2]))
	assert.Zero(t, s.numCollisions())
	assert.Nil(t, s.collisions, "the collision map goes with its last entry")

	// Removing an NLRI the shard does not hold changes nothing.
	s.remove(key, nlris[0])
	s.remove(other, nlris[2])
	assert.Equal(t, []bgp.NLRI{nlris[2]}, walk())

	s.remove(key, nlris[2])
	assert.Empty(t, s.mp)
	assert.Empty(t, walk())

	// set inserts an NLRI the shard does not hold and reports a collision.
	collision, replaced := s.set(key, newDestination(nlris[0], 0))
	assert.False(t, collision)
	assert.Nil(t, replaced)
	collision, replaced = s.set(key, newDestination(nlris[1], 0))
	assert.True(t, collision)
	assert.Nil(t, replaced)
	assert.Equal(t, 1, s.numCollisions())
}

// TestTableUpdateWithCollidingKeys stores the destination of one prefix
// under the key of another, as a collision of the 64-bit keys would, in the
// Loc-RIB and in an Adj-RIB-In. It then installs and withdraws a path for
// the other prefix and checks that each destination keeps its own paths
// and that the withdrawal removes only its own destination.
func TestTableUpdateWithCollidingKeys(t *testing.T) {
	a, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)
	b, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.1.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh}
	src := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("192.0.2.1"), ID: netip.MustParseAddr("192.0.2.1")}
	newPath := func(n bgp.NLRI, withdraw bool) *Path {
		return NewPath(bgp.RF_IPv4_UC, src, bgp.PathNLRI{NLRI: n}, withdraw, attrs, time.Now(), false)
	}

	loc := NewTable(logger, bgp.RF_IPv4_UC)
	adj := NewAdjRib(logger, []bgp.Family{bgp.RF_IPv4_UC})
	tables := []*Table{loc, adj.table[bgp.RF_IPv4_UC]}
	for _, tbl := range tables {
		shard := tbl.destinations.getShardForInsert(a)
		shard.mu.Lock()
		shard.add(tableKey(a), newDestination(b, 0))
		shard.mu.Unlock()
	}
	require.NotNil(t, loc.update(newPath(a, false), oc.RouteSelectionOptionsConfig{}))
	adj.Update([]*Path{newPath(a, false)})

	for _, tbl := range tables {
		assert.Equal(t, 1, tbl.Info().NumCollision)
		da := activeDest(tbl, a)
		require.NotNil(t, da)
		assert.Len(t, da.knownPathList, 1)
		shard := tbl.destinations.getShard(a)
		shard.mu.RLock()
		db := shard.lookup(tableKey(a), b)
		shard.mu.RUnlock()
		require.NotNil(t, db)
		assert.Empty(t, db.knownPathList)
		assert.Len(t, tbl.GetDestinations(), 2)
	}

	require.NotNil(t, loc.update(newPath(a, true), oc.RouteSelectionOptionsConfig{}))
	adj.Update([]*Path{newPath(a, true)})
	for _, tbl := range tables {
		assert.Nil(t, activeDest(tbl, a))
		assert.Zero(t, tbl.Info().NumCollision)
		dests := tbl.GetDestinations()
		require.Len(t, dests, 1)
		assert.Equal(t, b.String(), dests[0].GetNlri().String())
	}
}
