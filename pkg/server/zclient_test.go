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

package server

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/zebra"
)

func Test_newPathFromIPRouteMessage(t *testing.T) {
	assert := assert.New(t)
	for v := zebra.MinZapiVer; v <= zebra.MaxZapiVer; v++ {
		// IPv4 Route Add
		m := &zebra.Message{}
		software := zebra.NewSoftware(v, "")
		flag := zebra.FlagSelected.ToEach(v, software)
		message := zebra.MessageNexthop | zebra.MessageDistance.ToEach(v, software) | zebra.MessageMetric.ToEach(v, software) | zebra.MessageMTU.ToEach(v, software)
		h := &zebra.Header{
			Len:     zebra.HeaderSize(v),
			Marker:  zebra.HeaderMarker(v),
			Version: v,
			Command: zebra.RouteAdd.ToEach(v, software),
		}
		b := &zebra.IPRouteBody{
			Type:    zebra.RouteStatic,
			Flags:   flag,
			Message: message,
			Safi:    zebra.SafiUnicast, // 1, FRR_ZAPI5_SAFI_UNICAST is same
			Prefix: zebra.Prefix{
				Prefix:    netip.MustParseAddr("192.168.100.0"),
				PrefixLen: uint8(24),
			},
			Nexthops: []zebra.Nexthop{
				{
					Gate: netip.IPv4Unspecified(),
				},
				{
					Ifindex: uint32(1),
				},
			},
			Distance: uint8(0),
			Metric:   uint32(100),
			Mtu:      uint32(0),
			API:      zebra.RouteAdd.ToEach(v, software),
		}
		m.Header = *h
		m.Body = b
		logger := slog.Default()
		zebra.BackwardIPv6RouteDelete.ToEach(v, software)
		path := newPathFromIPRouteMessage(logger, m, v, software)
		pp := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: path.GetNlri()}, path.IsWithdraw, path.GetFullPathAttrs(), time.Now(), false)
		pp.SetIsFromExternal(path.IsFromExternal())
		assert.Equal("0.0.0.0", pp.GetNexthop().String())
		assert.Equal("192.168.100.0/24", pp.GetNlri().String())
		assert.True(pp.IsFromExternal())
		assert.False(pp.IsWithdraw)

		// IPv4 Route Delete
		h.Command = zebra.RouteDelete.ToEach(v, software)
		b.API = zebra.RouteDelete.ToEach(v, software)
		m.Header = *h
		m.Body = b

		path = newPathFromIPRouteMessage(logger, m, v, software)
		pp = table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: path.GetNlri()}, path.IsWithdraw, path.GetFullPathAttrs(), time.Now(), false)
		pp.SetIsFromExternal(path.IsFromExternal())
		assert.Equal("0.0.0.0", pp.GetNexthop().String())
		assert.Equal("192.168.100.0/24", pp.GetNlri().String())
		med, _ := pp.GetMed()
		assert.Equal(uint32(100), med)
		assert.True(pp.IsFromExternal())
		assert.True(pp.IsWithdraw)

		// IPv6 Route Add
		h.Command = zebra.RouteAdd.ToEach(v, software)
		if v < 5 {
			h.Command = zebra.BackwardIPv6RouteAdd.ToEach(v, software)
		}
		b.API = zebra.RouteAdd.ToEach(v, software)
		if v < 5 {
			b.API = zebra.BackwardIPv6RouteAdd.ToEach(v, software)
		}
		b.Prefix.Prefix = netip.MustParseAddr("2001:db8:0:f101::")
		b.Prefix.PrefixLen = uint8(64)
		b.Nexthops = []zebra.Nexthop{{Gate: netip.IPv6Unspecified()}}
		m.Header = *h
		m.Body = b

		path = newPathFromIPRouteMessage(logger, m, v, software)
		pp = table.NewPath(bgp.RF_IPv6_UC, nil, bgp.PathNLRI{NLRI: path.GetNlri()}, path.IsWithdraw, path.GetFullPathAttrs(), time.Now(), false)
		pp.SetIsFromExternal(path.IsFromExternal())
		assert.Equal("::", pp.GetNexthop().String())
		assert.Equal("2001:db8:0:f101::/64", pp.GetNlri().String())
		med, _ = pp.GetMed()
		assert.Equal(uint32(100), med)
		assert.True(pp.IsFromExternal())
		assert.False(pp.IsWithdraw)

		// IPv6 Route Delete
		h.Command = zebra.RouteDelete.ToEach(v, software)
		if v < 5 {
			h.Command = zebra.BackwardIPv6RouteDelete.ToEach(v, software)
		}
		b.API = zebra.RouteDelete.ToEach(v, software)
		if v < 5 {
			b.API = zebra.BackwardIPv6RouteDelete.ToEach(v, software)
		}
		m.Header = *h
		m.Body = b

		path = newPathFromIPRouteMessage(logger, m, v, software)
		pp = table.NewPath(bgp.RF_IPv6_UC, nil, bgp.PathNLRI{NLRI: path.GetNlri()}, path.IsWithdraw, path.GetFullPathAttrs(), time.Now(), false)
		pp.SetIsFromExternal(path.IsFromExternal())
		assert.Equal("::", pp.GetNexthop().String())
		assert.Equal("2001:db8:0:f101::/64", pp.GetNlri().String())
		assert.True(pp.IsFromExternal())
		assert.True(pp.IsWithdraw)
	}
}

var testNextHop = netip.MustParseAddr("10.3.1.1")

func TestApplyToPathList_UnreachableNoMED(t *testing.T) {
	// Simulates the zebra-nht scenario: a path with no MED and an
	// unreachable nexthop should get IsNexthopInvalid=true.
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.2.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)

	cache := nexthopStateCache{
		testNextHop: math.MaxUint32, // unreachable
	}

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Len(updated, 1)
	assert.True(updated[0].IsNexthopInvalid)
	assert.False(updated[0].IsWithdraw)

	// Applying again should produce no updates (idempotent)
	updated2 := cache.applyToPathList(updated)
	assert.Len(updated2, 0, "applying to already-invalid path should be a no-op")
}

func TestApplyToPathList_ReachableWithoutMED(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)

	cache := nexthopStateCache{
		testNextHop: 20, // reachable, metric=20
	}

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Len(updated, 1)
	assert.False(updated[0].IsNexthopInvalid)
	_, err := updated[0].GetMed()
	assert.Error(err)
	assert.Equal(uint32(20), updated[0].NexthopMetric)

	// Applying again should be a no-op
	updated2 := cache.applyToPathList(updated)
	assert.Len(updated2, 0, "applying same metric should be a no-op")
}

func TestApplyToPathList_TransitionReachableToUnreachable(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		bgp.NewPathAttributeMultiExitDisc(20),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)

	cache := nexthopStateCache{
		testNextHop: math.MaxUint32, // now unreachable
	}

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Len(updated, 1)
	assert.True(updated[0].IsNexthopInvalid)
}

// TestUpdateByNexthopUpdate_Reachable verifies that a NEXTHOP_UPDATE with
// nexthops records the metric in the cache.
func TestUpdateByNexthopUpdate_Reachable(t *testing.T) {
	assert := assert.New(t)

	cache := nexthopStateCache{}
	body := &zebra.NexthopUpdateBody{
		Prefix: zebra.Prefix{
			Prefix:    testNextHop,
			PrefixLen: 32,
		},
		Metric:   20,
		Nexthops: []zebra.Nexthop{{Gate: netip.MustParseAddr("192.168.23.3")}},
	}

	updated := cache.updateByNexthopUpdate(body, false)
	assert.True(updated)
	assert.Equal(uint32(20), cache[testNextHop])
}

// TestUpdateByNexthopUpdate_UnreachableAfterReachable verifies that an empty
// NEXTHOP_UPDATE transitions an existing entry to unreachable (MaxUint32).
func TestUpdateByNexthopUpdate_UnreachableAfterReachable(t *testing.T) {
	assert := assert.New(t)

	cache := nexthopStateCache{
		testNextHop: 20,
	}
	body := &zebra.NexthopUpdateBody{
		Prefix: zebra.Prefix{
			Prefix:    testNextHop,
			PrefixLen: 32,
		},
		// No Nexthops => unreachable
	}

	updated := cache.updateByNexthopUpdate(body, false)
	assert.True(updated)
	assert.Equal(uint32(math.MaxUint32), cache[testNextHop])
}

// TestUpdateByNexthopUpdate_InitialEmptyIgnored verifies that the initial empty
// NEXTHOP_UPDATE (sent by zebra as the first response to NEXTHOP_REGISTER) is
// ignored when there is no existing entry in the cache.
func TestUpdateByNexthopUpdate_InitialEmptyIgnored(t *testing.T) {
	assert := assert.New(t)

	cache := nexthopStateCache{}
	body := &zebra.NexthopUpdateBody{
		Prefix: zebra.Prefix{
			Prefix:    testNextHop,
			PrefixLen: 32,
		},
	}

	updated := cache.updateByNexthopUpdate(body, false)
	assert.False(updated, "initial empty NEXTHOP_UPDATE must be ignored")
	_, ok := cache[testNextHop]
	assert.False(ok, "cache must remain empty")
}

// TestUpdateByNexthopUpdate_MetricChange verifies that a NEXTHOP_UPDATE with
// a different metric updates the cache.
func TestUpdateByNexthopUpdate_MetricChange(t *testing.T) {
	assert := assert.New(t)

	cache := nexthopStateCache{
		testNextHop: 20,
	}
	body := &zebra.NexthopUpdateBody{
		Prefix: zebra.Prefix{
			Prefix:    testNextHop,
			PrefixLen: 32,
		},
		Metric:   30,
		Nexthops: []zebra.Nexthop{{Gate: netip.MustParseAddr("192.168.24.4")}},
	}

	updated := cache.updateByNexthopUpdate(body, false)
	assert.True(updated)
	assert.Equal(uint32(30), cache[testNextHop])
}

// TestApplyToPathList_UnreachableToReachable verifies that an invalid path
// becomes valid without gaining a MED when the nexthop becomes reachable.
func TestApplyToPathList_UnreachableToReachable(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	path.IsNexthopInvalid = true

	cache := nexthopStateCache{
		testNextHop: 30,
	}

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Len(updated, 1)
	assert.False(updated[0].IsNexthopInvalid)
	_, err := updated[0].GetMed()
	assert.Error(err)
	assert.Equal(uint32(30), updated[0].NexthopMetric)
}

// TestApplyToPathList_MetricChange verifies that a path MED is preserved when
// the cached metric for its nexthop changes.
func TestApplyToPathList_MetricChange(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		bgp.NewPathAttributeMultiExitDisc(20),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)

	cache := nexthopStateCache{
		testNextHop: 30, // different from current MED (20)
	}

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Len(updated, 1)
	assert.False(updated[0].IsNexthopInvalid)
	med, err := updated[0].GetMed()
	assert.NoError(err)
	assert.Equal(uint32(20), med)
	assert.Equal(uint32(30), updated[0].NexthopMetric)
	assert.Zero(path.NexthopMetric)

	clone := updated[0].Clone(false)
	assert.Equal(uint32(30), clone.NexthopMetric)
	clone.SetNexthop(netip.MustParseAddr("192.0.2.1"))
	assert.Zero(clone.NexthopMetric)
	assert.Equal(uint32(30), updated[0].NexthopMetric)
}

// TestApplyToPathList_UnknownNexthop verifies that paths whose nexthop is not
// in the cache are skipped.
func TestApplyToPathList_UnknownNexthop(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)

	cache := nexthopStateCache{} // empty

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Empty(updated, "paths with unknown nexthop must not be updated")
}

// TestApplyToPathList_WithdrawIgnored verifies that withdraw paths are skipped.
func TestApplyToPathList_WithdrawIgnored(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, true, attrs, time.Now(), false)

	cache := nexthopStateCache{
		testNextHop: 20,
	}

	updated := cache.applyToPathList([]*table.Path{path})
	assert.Empty(updated, "withdraw paths must be skipped")
}

func TestNewIPRouteBodyWithdrawsInvalidNexthopPath(t *testing.T) {
	assert := assert.New(t)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.1.0/24"))
	nh, _ := bgp.NewPathAttributeNextHop(testNextHop)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE),
		nh,
	}
	path := table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	path.IsNexthopInvalid = true
	path = path.Clone(true)
	z := &zebraClient{
		client: &zebra.Client{
			Version:  zebra.MaxZapiVer,
			Software: zebra.NewSoftware(zebra.MaxZapiVer, "frr8.2"),
		},
		pathVrfMap: make(map[*table.Path]uint32),
	}

	body, isWithdraw := newIPRouteBody([]*table.Path{path}, zebra.DefaultVrf, z)

	assert.NotNil(body)
	assert.True(isWithdraw)
	assert.Equal(netip.MustParseAddr("10.3.1.0"), body.Prefix.Prefix)
	assert.Equal(uint8(24), body.Prefix.PrefixLen)
}

// globalRibOptions reads the live table manager, so a client created before
// StartBgp picks up the options once the RIB exists. It must take the server
// state lock: StartBgp replaces the table manager from the management
// dispatcher while the zebra client runs in its own goroutine.
func TestZebraClientGlobalRibOptions(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	s := &BgpServer{shared: newSharedData(), logger: logger}
	z := &zebraClient{server: s}

	// Before StartBgp there is no table manager.
	selection, multiPaths := z.globalRibOptions()
	assert.Equal(t, oc.RouteSelectionOptionsConfig{}, selection)
	assert.False(t, multiPaths.Enabled)

	want := oc.RouteSelectionOptionsConfig{AlwaysCompareMed: true}
	s.shared.mu.Lock()
	s.globalRib = table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC},
		want, oc.UseMultiplePathsConfig{Enabled: true})
	s.shared.mu.Unlock()

	selection, multiPaths = z.globalRibOptions()
	assert.Equal(t, want, selection)
	assert.True(t, multiPaths.Enabled)
}

func TestNexthopRegisterVrfID(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})
	addVrf(t, s, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 5)
	addVrf(t, s, "vrf2", "222:222", []string{"222:222"}, []string{"222:222"}, 7)

	for _, tc := range []struct {
		name     string
		neighbor *oc.Neighbor
		id       uint32
	}{
		// A path added through the API has no neighbor.
		{"no neighbor", nil, 0},
		{"global neighbor", &oc.Neighbor{}, 0},
		{"vrf neighbor", &oc.Neighbor{Config: oc.NeighborConfig{Vrf: "vrf1"}}, 5},
	} {
		id, err := nexthopRegisterVrfID(s, tc.neighbor)
		assert.NoError(t, err, tc.name)
		assert.Equal(t, tc.id, id, tc.name)
	}
}

func TestAddLabelChunk(t *testing.T) {
	newClient := func(requested bool) *zebraClient {
		return &zebraClient{mplsLabel: mplsLabelParameter{
			rangeSize: 100,
			requested: requested,
			maps:      make(map[uint64]*table.Bitmap),
		}}
	}

	// A chunk that was not requested is not used.
	z := newClient(false)
	assert.Error(t, z.addLabelChunk(&zebra.GetLabelChunkBody{Start: 100, End: 199}))
	assert.Empty(t, z.mplsLabel.maps)

	// Chunks with labels that are not valid are not used.
	for _, c := range []struct{ start, end uint32 }{
		{200, 100},
		{0, 99},
		{15, 99},
		{100, 1 << 20},
		{0, 0xfffffffe},
	} {
		z := newClient(true)
		assert.Error(t, z.addLabelChunk(&zebra.GetLabelChunkBody{Start: c.start, End: c.end}), "%d-%d", c.start, c.end)
		assert.Empty(t, z.mplsLabel.maps)
	}

	// The requested chunk is used, and only once.
	z = newClient(true)
	require.NoError(t, z.addLabelChunk(&zebra.GetLabelChunkBody{Start: 16, End: 115}))
	assert.Len(t, z.mplsLabel.maps, 1)
	assert.Error(t, z.addLabelChunk(&zebra.GetLabelChunkBody{Start: 200, End: 299}))
	assert.Len(t, z.mplsLabel.maps, 1)
	label, err := z.assignMplsLabel()
	require.NoError(t, err)
	assert.Equal(t, uint32(16), label)
}

func TestZebraNHTBestPath(t *testing.T) {
	families := []bgp.Family{bgp.RF_IPv4_UC}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.2.0/24"))
	b := netip.MustParseAddr("198.18.9.1")
	c := netip.MustParseAddr("198.18.20.1")
	makePath := func(addr netip.Addr, med uint32) *table.Path {
		src := &table.PeerInfo{AS: 65004, LocalAS: 65001, Address: addr, ID: addr}
		nh, _ := bgp.NewPathAttributeNextHop(addr)
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
			bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65004})}),
			nh, bgp.NewPathAttributeMultiExitDisc(med),
		}
		return table.NewPath(bgp.RF_IPv4_UC, src, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Unix(1, 0), false)
	}
	for _, tc := range []struct {
		name          string
		med           uint32
		before, after netip.Addr
	}{
		{"lower MED wins despite higher cost", 300, c, c},
		{"cost breaks MED tie", 100, b, c},
		{"lower MED survives cost increase", 50, b, b},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewBgpServer()
			go s.Serve()
			defer s.Stop()
			require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{Global: &api.Global{
				Asn: 65001, RouterId: "192.0.2.1", ListenPort: -1, UseMultiplePaths: true,
			}}))
			rib := s.globalRib
			z := &zebraClient{
				server: s,
				client: &zebra.Client{
					Version:  zebra.MaxZapiVer,
					Software: zebra.NewSoftware(zebra.MaxZapiVer, "frr8.2"),
				},
				nexthopCache: nexthopStateCache{b: 10, c: 100},
			}
			paths := []*table.Path{makePath(b, tc.med), makePath(c, 100)}
			require.NoError(t, s.mgmtOperation(func() error {
				s.zclient = z
				return s.addPathList("", paths)
			}, true))
			check := func(want netip.Addr) {
				t.Helper()
				best := rib.GetBestPathList(table.GLOBAL_RIB_NAME, 0, families)
				require.Len(t, best, 1)
				assert.Equal(t, want, best[0].GetNexthop())
				multi := rib.GetBestMultiPathList(table.GLOBAL_RIB_NAME, families)
				require.Len(t, multi, 1)
				require.Len(t, multi[0], 1)
				body, withdraw := newIPRouteBody(multi[0], zebra.DefaultVrf, z)
				require.NotNil(t, body)
				require.False(t, withdraw)
				require.Len(t, body.Nexthops, 1)
				assert.Equal(t, want, body.Nexthops[0].Gate)
				assert.Equal(t, min(tc.med, uint32(100)), body.Metric)
			}
			check(tc.before)
			update := &zebra.NexthopUpdateBody{
				Prefix: zebra.Prefix{Prefix: b, PrefixLen: 32}, Metric: 200, Nexthops: []zebra.Nexthop{{Gate: b}},
			}
			require.True(t, z.nexthopCache.updateByNexthopUpdate(update, false))
			z.updatePathByNexthopCache(rib.GetPathListWithNexthop(table.GLOBAL_RIB_NAME, families, b))
			check(tc.after)
			// A replay of the received paths must retain the current costs.
			require.NoError(t, s.mgmtOperation(func() error {
				s.propagateUpdate(nil, paths)
				return nil
			}, true))
			check(tc.after)
			if tc.med == 100 {
				update.Metric = 100
				require.True(t, z.nexthopCache.updateByNexthopUpdate(update, false))
				z.updatePathByNexthopCache(rib.GetPathListWithNexthop(table.GLOBAL_RIB_NAME, families, b))
				multi := rib.GetBestMultiPathList(table.GLOBAL_RIB_NAME, families)
				require.Len(t, multi, 1)
				require.Len(t, multi[0], 2)
			}
		})
	}
}

func TestZebraNHTIgnoreMetricTracksReachability(t *testing.T) {
	cache := nexthopStateCache{}
	body := &zebra.NexthopUpdateBody{
		Prefix: zebra.Prefix{Prefix: testNextHop, PrefixLen: 32},
		Metric: 100, Nexthops: []zebra.Nexthop{{Gate: testNextHop}},
	}
	require.True(t, cache.updateByNexthopUpdate(body, true))
	require.Contains(t, cache, testNextHop)
	assert.Zero(t, cache[testNextHop])
	body.Nexthops = nil
	require.True(t, cache.updateByNexthopUpdate(body, true))
	assert.Equal(t, uint32(math.MaxUint32), cache[testNextHop])
}
