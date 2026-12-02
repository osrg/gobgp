// SPDX-License-Identifier: Apache-2.0

package table

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/require"
)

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

func macIndexTestWithdrawal(path *Path, dropped bool) *Path {
	withdraw := NewPath(path.GetFamily(), path.GetSource(), bgp.PathNLRI{NLRI: path.GetNlri(), ID: path.remoteID}, true, nil, time.Time{}, false)
	withdraw.SetDropped(dropped)
	return withdraw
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
	require.Nil(t, update(macIndexTestWithdrawal(unknown, true)))
	require.Len(t, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false), 2)

	update(macIndexTestWithdrawal(first, true))
	require.Equal(t, []*Path{second}, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false))

	// Replacing an installed path removes targets that no other path has.
	replacement := macIndexTestPath(t, peer, 1, 2, rt1)
	update(replacement)
	require.Empty(t, table.macIndex.Get(rt2, mac))
	require.Equal(t, []*Path{replacement}, table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false))

	// The destination may be kept for its reserved path ID. With no paths,
	// it must still leave the MAC index.
	update(macIndexTestWithdrawal(replacement, false))
	require.NotNil(t, table.GetDestination(replacement.GetNlri()))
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
		manager.Update(macIndexTestWithdrawal(path, true))
	}
	require.Empty(t, table.GetDestinations())
	require.Empty(t, table.macIndex.mp)
}

func TestEVPNMACIndexLookupDuringRouteTargetReplacement(t *testing.T) {
	rt1 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 1, true)
	rt2 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 64512, 2, true)
	mac, err := net.ParseMAC(macIndexTestAddress)
	require.NoError(t, err)
	peer := &PeerInfo{Address: netip.MustParseAddr("192.0.2.2")}
	first := macIndexTestPath(t, peer, 1, 0, rt1)
	second := macIndexTestPath(t, peer, 1, 0, rt2)
	table := NewTable(logger, bgp.RF_EVPN)
	options := oc.RouteSelectionOptionsConfig{}
	table.update(first.Clone(false), options)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 256 {
			table.update(second.Clone(false), options)
			table.update(first.Clone(false), options)
		}
	}()
	defer func() { <-done }()
	for range 512 {
		for _, p := range table.GetKnownPathListWithMac(GLOBAL_RIB_NAME, 0, rt1, mac, false) {
			require.Equal(t, []bgp.ExtendedCommunityInterface{rt1}, p.GetRouteTargets())
		}
	}
}
