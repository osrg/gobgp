// Copyright (C) 2026 The GoBGP Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package table

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rolePeerInfo(role oc.BgpRole, routeServerClient bool) *PeerInfo {
	n := &oc.Neighbor{
		Config: oc.NeighborConfig{LocalRole: role},
		State:  oc.NeighborState{PeerType: oc.PEER_TYPE_EXTERNAL},
	}
	n.RouteServer.Config.RouteServerClient = routeServerClient
	// The local AS of the session is not the global AS, as with local-as.
	return NewPeerInfo(&oc.Global{Config: oc.GlobalConfig{As: 65000}}, n, 65001, 64999,
		netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"),
		netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"))
}

func otcOf(p *Path) uint32 {
	if a := p.getPathAttr(bgp.BGP_ATTR_TYPE_OTC); a != nil {
		return a.(*bgp.PathAttributeOTC).AS
	}
	return 0
}

func roleTestNLRI(t *testing.T, family bgp.Family) bgp.NLRI {
	t.Helper()
	v4, v6 := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")
	var nlri bgp.NLRI
	var err error
	switch family {
	case bgp.RF_IPv4_UC, bgp.RF_IPv4_MC:
		nlri, err = bgp.NewIPAddrPrefix(v4)
	case bgp.RF_IPv6_UC, bgp.RF_IPv6_MC:
		nlri, err = bgp.NewIPAddrPrefix(v6)
	case bgp.RF_IPv4_MPLS:
		nlri, err = bgp.NewLabeledIPAddrPrefix(v4, *bgp.NewMPLSLabelStack(100))
	case bgp.RF_IPv4_VPN:
		rd, rdErr := bgp.ParseRouteDistinguisher("65000:1")
		require.NoError(t, rdErr)
		nlri, err = bgp.NewLabeledVPNIPAddrPrefix(v4, *bgp.NewMPLSLabelStack(100), rd)
	default:
		t.Fatalf("unexpected family %s", family)
	}
	require.NoError(t, err)
	return nlri
}

var roleTestFamilies = map[bgp.Family]bool{
	bgp.RF_IPv4_UC:   true,
	bgp.RF_IPv6_UC:   true,
	bgp.RF_IPv4_MC:   false,
	bgp.RF_IPv6_MC:   false,
	bgp.RF_IPv4_MPLS: false,
	bgp.RF_IPv4_VPN:  false,
}

func TestProcessMessageOnlyToCustomer(t *testing.T) {
	nexthop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	origin := bgp.NewPathAttributeOrigin(0)
	asPath := bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001})})
	large := bgp.NewPathAttributeLargeCommunities([]*bgp.LargeCommunity{bgp.NewLargeCommunity(1, 2, 3)})
	unknown := bgp.NewPathAttributeUnknown(bgp.BGP_ATTR_FLAG_TRANSITIVE|bgp.BGP_ATTR_FLAG_OPTIONAL, 240, []byte{1})

	for role, added := range map[oc.BgpRole]uint32{
		"":                    0,
		oc.BGP_ROLE_PROVIDER:  0,
		oc.BGP_ROLE_RS:        0,
		oc.BGP_ROLE_RS_CLIENT: 65001,
		oc.BGP_ROLE_CUSTOMER:  65001,
		oc.BGP_ROLE_PEER:      65001,
	} {
		for family, unicast := range roleTestFamilies {
			for _, received := range []uint32{0, 65001, 65009} {
				reach, err := bgp.NewPathAttributeMpReachNLRI(family, []bgp.PathNLRI{{NLRI: roleTestNLRI(t, family)}}, netip.MustParseAddr("2001:db8::1"))
				require.NoError(t, err)
				attrs := []bgp.PathAttributeInterface{origin, asPath, nexthop, reach, large}
				if received != 0 {
					attrs = append(attrs, bgp.NewPathAttributeOTC(received))
				}
				attrs = append(attrs, unknown)
				// The NLRI field is always IPv4 unicast. MP_REACH_NLRI in
				// the same message can have a family without OTC.
				v4, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("198.51.100.0/24"))
				require.NoError(t, err)
				msg := bgp.NewBGPUpdateMessage(nil, attrs, []bgp.PathNLRI{{NLRI: v4}})

				want := func(unicast bool) uint32 {
					if received == 0 && unicast {
						return added
					}
					return received
				}
				paths := ProcessMessage(msg, rolePeerInfo(role, false), time.Now(), false)
				require.Len(t, paths, 2)
				for i, unicast := range []bool{true, unicast} {
					p := paths[i]
					assert.Equal(t, want(unicast), otcOf(p), "role %q, %s, received %d", role, p.GetFamily(), received)
					assert.True(t, slices.IsSortedFunc(p.GetPathAttrs(), func(a, b bgp.PathAttributeInterface) int {
						return int(a.GetType()) - int(b.GetType())
					}))
					hash := p.GetHash()
					p.updateHash()
					assert.Equal(t, p.GetHash(), hash)
				}

				paths = ProcessMessage(msg, rolePeerInfo(role, false), time.Now(), true)
				require.Len(t, paths, 2)
				for _, p := range paths {
					assert.True(t, p.IsWithdraw)
					assert.Empty(t, p.GetPathAttrs())
				}
			}
		}
	}
}

func TestOnlyToCustomerFamilies(t *testing.T) {
	source := &PeerInfo{PeerType: oc.PEER_TYPE_EXTERNAL, AS: 65003, Address: netip.MustParseAddr("10.0.0.3")}
	for family, unicast := range roleTestFamilies {
		for _, withdraw := range []bool{false, true} {
			path := NewPath(family, source, bgp.PathNLRI{NLRI: roleTestNLRI(t, family)}, withdraw,
				[]bgp.PathAttributeInterface{bgp.NewPathAttributeOTC(65009)}, time.Now(), false)
			applies := unicast && !withdraw
			assert.Equal(t, applies, rolePeerInfo(oc.BGP_ROLE_PROVIDER, false).IsRouteLeak(path), "%s", family)
			assert.Equal(t, applies, rolePeerInfo(oc.BGP_ROLE_PEER, false).IsRouteLeak(path), "%s", family)
			assert.Equal(t, applies, rolePeerInfo(oc.BGP_ROLE_CUSTOMER, false).IsOnlyToCustomer(path), "%s", family)
		}
	}
	path := NewPath(bgp.RF_IPv4_UC, source, bgp.PathNLRI{NLRI: roleTestNLRI(t, bgp.RF_IPv4_UC)}, false,
		[]bgp.PathAttributeInterface{bgp.NewPathAttributeOTC(65001)}, time.Now(), false)
	assert.False(t, rolePeerInfo(oc.BGP_ROLE_PEER, false).IsRouteLeak(path), "OTC is the AS of the peer")

	var none *PeerInfo
	assert.False(t, none.IsRouteLeak(path))
	assert.False(t, none.IsOnlyToCustomer(path))
}

func TestUpdatePathAttrsOnlyToCustomer(t *testing.T) {
	global := &oc.Global{Config: oc.GlobalConfig{As: 65000}}
	source := &PeerInfo{PeerType: oc.PEER_TYPE_EXTERNAL, AS: 65003, Address: netip.MustParseAddr("10.0.0.3")}
	for role, added := range map[oc.BgpRole]uint32{
		"":                    0,
		oc.BGP_ROLE_PROVIDER:  64999,
		oc.BGP_ROLE_RS:        64999,
		oc.BGP_ROLE_RS_CLIENT: 0,
		oc.BGP_ROLE_CUSTOMER:  0,
		oc.BGP_ROLE_PEER:      64999,
	} {
		for family, unicast := range roleTestFamilies {
			for _, routeServerClient := range []bool{false, true} {
				for _, received := range []uint32{0, 65009} {
					attrs := []bgp.PathAttributeInterface{
						bgp.NewPathAttributeOrigin(0),
						bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65003})}),
					}
					if received != 0 {
						attrs = append(attrs, bgp.NewPathAttributeOTC(received))
					}
					path := NewPath(family, source, bgp.PathNLRI{NLRI: roleTestNLRI(t, family)}, false, attrs, time.Now(), false)
					sent := UpdatePathAttrs(logger, global, rolePeerInfo(role, routeServerClient), path)
					if received == 0 && unicast {
						assert.Equal(t, added, otcOf(sent), "role %q, %s, client %t", role, family, routeServerClient)
					} else {
						assert.Equal(t, received, otcOf(sent), "role %q, %s, client %t", role, family, routeServerClient)
					}
					assert.Equal(t, received, otcOf(path), "the path in the RIB must not change")
				}
			}
		}
	}
}
