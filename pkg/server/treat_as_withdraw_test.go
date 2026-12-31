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

package server

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// treat-as-withdraw is on by default, so false must not get lost between the
// configuration file or the API and the session.
func TestTreatAsWithdrawConfig(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: 65000, RouterId: "192.0.2.254", ListenPort: -1},
	}))
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	on, off := true, false
	values := map[string]*bool{"not set": nil, "true": &on, "false": &off}
	section := func(name string, value *bool) string {
		if value == nil {
			return ""
		}
		return fmt.Sprintf("[%s.error-handling.config]\ntreat-as-withdraw = %t\n", name, *value)
	}
	want := func(neighbor, group *bool) bool {
		if neighbor != nil {
			return *neighbor
		}
		return group == nil || *group
	}
	addr := netip.MustParseAddr("10.0.0.0")
	add := func(t *testing.T, group *api.PeerGroup, peer *api.Peer) *peer {
		t.Helper()
		require.NoError(t, s.AddPeerGroup(context.Background(), &api.AddPeerGroupRequest{PeerGroup: group}))
		require.NoError(t, s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: peer}))
		return s.neighborMap[addr]
	}
	enabled := func(p *peer) bool {
		return oc.BoolOr(p.fsm.pConf.ReadOnly().ErrorHandling.Config.TreatAsWithdraw, true)
	}

	for neighborName, neighbor := range values {
		for groupName, group := range values {
			t.Run(fmt.Sprintf("file, neighbor %s, peer group %s", neighborName, groupName), func(t *testing.T) {
				addr = addr.Next()
				c, err := oc.ReadConfig(strings.NewReader(fmt.Sprintf(`
[global.config]
as = 65000
router-id = "192.0.2.254"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "%[1]s"
%[2]s
[[neighbors]]
[neighbors.config]
neighbor-address = "%[1]s"
peer-as = 65001
peer-group = "%[1]s"
%[3]s`, addr, section("peer-groups", group), section("neighbors", neighbor))), "toml")
				require.NoError(t, err)
				p := add(t, oc.NewPeerGroupFromConfigStruct(&c.PeerGroups[0]), oc.NewPeerFromConfigStruct(&c.Neighbors[0]))
				assert.Equal(t, want(neighbor, group), enabled(p))
			})
			t.Run(fmt.Sprintf("API, neighbor %s, peer group %s", neighborName, groupName), func(t *testing.T) {
				addr = addr.Next()
				peer := &api.Peer{Conf: &api.PeerConf{
					NeighborAddress: addr.String(), PeerAsn: 65001, PeerGroup: addr.String(), TreatAsWithdraw: neighbor,
				}}
				p := add(t, &api.PeerGroup{Conf: &api.PeerGroupConf{PeerGroupName: addr.String(), TreatAsWithdraw: group}}, peer)
				assert.Equal(t, want(neighbor, group), enabled(p))

				for _, value := range []*bool{&off, &on, nil} {
					peer.Conf.TreatAsWithdraw = value
					_, err := s.UpdatePeer(context.Background(), &api.UpdatePeerRequest{Peer: peer})
					require.NoError(t, err)
					assert.Equal(t, want(value, group), enabled(p), "after an update")
				}
			})
		}
	}
}

func TestTreatAsWithdrawSession(t *testing.T) {
	for _, treatAsWithdraw := range []bool{true, false} {
		t.Run(fmt.Sprint(treatAsWithdraw), func(t *testing.T) {
			s := NewBgpServer()
			go s.Serve()
			require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
				Global: &api.Global{Asn: 65000, RouterId: "192.0.2.254", ListenPort: -1},
			}))
			defer s.StopBgp(context.Background(), &api.StopBgpRequest{})
			addr := netip.MustParseAddr("10.0.0.1")
			require.NoError(t, s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
				Conf:      &api.PeerConf{NeighborAddress: addr.String(), PeerAsn: 65001, TreatAsWithdraw: &treatAsWithdraw},
				Transport: &api.Transport{PassiveMode: true},
			}}))
			p, conn := s.neighborMap[addr], NewMockConnection()
			conn.SetRemoteAddr(addr.String())
			waitState := func(state bgp.FSMState) {
				t.Helper()
				require.Eventually(t, func() bool { return p.State() == state }, 10*time.Second, 5*time.Millisecond)
			}
			waitState(bgp.BGP_FSM_ACTIVE)
			p.fsm.connCh <- conn
			open, err := bgp.NewBGPOpenMessage(65001, 90, addr, []bgp.OptionParameterInterface{
				bgp.NewOptionParameterCapability([]bgp.ParameterCapabilityInterface{
					bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC), bgp.NewCapFourOctetASNumber(65001),
				}),
			})
			require.NoError(t, err)
			conn.PushBgpMessage(open)
			conn.PushBgpMessage(bgp.NewBGPKeepAliveMessage())
			waitState(bgp.BGP_FSM_ESTABLISHED)

			send := func(prefix string, extra ...bgp.PathAttributeInterface) {
				t.Helper()
				nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
				require.NoError(t, err)
				nexthop, err := bgp.NewPathAttributeNextHop(addr)
				require.NoError(t, err)
				conn.PushBgpMessage(bgp.NewBGPUpdateMessage(nil, append([]bgp.PathAttributeInterface{
					bgp.NewPathAttributeOrigin(0),
					bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001})}),
					nexthop,
				}, extra...), []bgp.PathNLRI{{NLRI: nlri}}))
			}
			// The length of COMMUNITIES is not a multiple of 4.
			send("198.51.100.0/24", bgp.NewPathAttributeUnknown(bgp.BGP_ATTR_FLAG_OPTIONAL|bgp.BGP_ATTR_FLAG_TRANSITIVE, bgp.BGP_ATTR_TYPE_COMMUNITIES, []byte{1, 2, 3}))
			if !treatAsWithdraw {
				waitState(bgp.BGP_FSM_IDLE)
				return
			}
			send("198.51.101.0/24")
			require.Eventually(t, func() bool {
				count := 0
				require.NoError(t, s.mgmtOperation(func() error {
					count = p.adjRibIn.Accepted([]bgp.Family{bgp.RF_IPv4_UC})
					return nil
				}, true))
				return count == 1
			}, 10*time.Second, 5*time.Millisecond)
			assert.Equal(t, bgp.BGP_FSM_ESTABLISHED, p.State())
		})
	}
}
