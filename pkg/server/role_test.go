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
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateRole(t *testing.T) {
	const (
		localAS  = 65000
		memberAS = 65010
		peerAS   = 65001
	)
	fsm := &fsm{gConf: &oc.Global{
		Config: oc.GlobalConfig{As: localAS},
		Confederation: oc.Confederation{Config: oc.ConfederationConfig{
			Enabled: true, Identifier: 100, MemberAsList: []uint32{memberAS},
		}},
	}}
	validate := func(local oc.BgpRole, strict bool, as uint32, roles ...bgp.BGPRole) error {
		open := &bgp.BGPOpen{}
		// One capability in each optional parameter, as some speakers do.
		for _, r := range roles {
			open.OptParams = append(open.OptParams, bgp.NewOptionParameterCapability(
				[]bgp.ParameterCapabilityInterface{bgp.NewCapRouteRefresh(), bgp.NewCapRole(r)}))
		}
		return fsm.validateRole(open, &oc.Neighbor{Config: oc.NeighborConfig{
			LocalAs: localAS, LocalRole: local, StrictRoles: &strict,
		}}, as)
	}
	requireSubcode := func(t *testing.T, err error, subcode uint8) {
		t.Helper()
		var e *bgp.MessageError
		require.ErrorAs(t, err, &e)
		assert.Equal(t, uint8(bgp.BGP_ERROR_OPEN_MESSAGE_ERROR), e.TypeCode)
		assert.Equal(t, subcode, e.SubTypeCode)
	}

	// Table 2 of RFC 9234, written out so that it does not use the code under test.
	allowed := map[oc.BgpRole]bgp.BGPRole{
		oc.BGP_ROLE_PROVIDER:  3,
		oc.BGP_ROLE_RS:        2,
		oc.BGP_ROLE_RS_CLIENT: 1,
		oc.BGP_ROLE_CUSTOMER:  0,
		oc.BGP_ROLE_PEER:      4,
	}
	require.Len(t, allowed, len(oc.BgpRoleToIntMap))
	for local, want := range allowed {
		for _, remote := range []bgp.BGPRole{0, 1, 2, 3, 4, 5, 255} {
			err := validate(local, false, peerAS, remote)
			if remote == want {
				assert.NoError(t, err, "%s and %s", local, remote)
			} else {
				requireSubcode(t, err, bgp.BGP_ERROR_SUB_ROLE_MISMATCH)
			}
		}
		assert.NoError(t, validate(local, false, peerAS), "%s without a role of the peer", local)
		requireSubcode(t, validate(local, true, peerAS), bgp.BGP_ERROR_SUB_ROLE_MISMATCH)
		assert.NoError(t, validate(local, true, peerAS, want, want), "%s with the same role twice", local)
		requireSubcode(t, validate(local, false, localAS, want), bgp.BGP_ERROR_SUB_BAD_PEER_AS)
		requireSubcode(t, validate(local, false, memberAS, want), bgp.BGP_ERROR_SUB_BAD_PEER_AS)
	}

	requireSubcode(t, validate(oc.BGP_ROLE_CUSTOMER, false, peerAS, bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_PEER), bgp.BGP_ERROR_SUB_ROLE_MISMATCH)

	assert.NoError(t, validate("", true, peerAS))
	assert.NoError(t, validate("", true, peerAS, bgp.BGP_ROLE_PROVIDER))
	requireSubcode(t, validate("", true, peerAS, bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_PEER), bgp.BGP_ERROR_SUB_ROLE_MISMATCH)
	assert.NoError(t, validate("", true, localAS, bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_PEER))
}

const roleTestLocalAS = 65000

type roleTestPeer struct {
	t    *testing.T
	peer *peer
	conn *MockConnection
	as   uint32
}

func newRoleTestServer(t *testing.T) *BgpServer {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: roleTestLocalAS, RouterId: "192.168.1.1", ListenPort: -1},
	}))
	t.Cleanup(func() { require.NoError(t, s.StopBgp(context.Background(), &api.StopBgpRequest{})) })
	return s
}

// connectRoleTestPeer adds conf to s, and opens a session from a peer of the AS
// as that sends roles.
func connectRoleTestPeer(t *testing.T, s *BgpServer, conf *oc.Neighbor, as uint32, roles ...bgp.BGPRole) *roleTestPeer {
	t.Helper()
	conf.Transport.Config.PassiveMode = true
	require.NoError(t, s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(conf)}))
	caps := make([]bgp.ParameterCapabilityInterface, 0, len(roles))
	for _, role := range roles {
		caps = append(caps, bgp.NewCapRole(role))
	}
	return openRoleTestSession(t, s.neighborMap[conf.Config.NeighborAddress], as, caps...)
}

// openRoleTestSession opens a session with peer from the AS as. The OPEN has
// caps and the capabilities that every session needs.
func openRoleTestSession(t *testing.T, peer *peer, as uint32, caps ...bgp.ParameterCapabilityInterface) *roleTestPeer {
	t.Helper()
	addr := peer.fsm.pConf.ReadOnly().State.NeighborAddress
	p := &roleTestPeer{t: t, peer: peer, conn: NewMockConnection(), as: as}
	p.conn.SetRemoteAddr(addr.String())
	// SetRemoteAddr sets an IPv4-mapped local address. As a next hop that is an
	// IPv6 one, which is not sent to a peer without the capability.
	p.conn.localAddr = net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.0.0.254:179"))

	require.Eventually(t, func() bool { return p.peer.State() == bgp.BGP_FSM_ACTIVE }, 10*time.Second, 5*time.Millisecond)
	p.peer.fsm.connCh <- p.conn
	caps = append(caps, bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC), bgp.NewCapFourOctetASNumber(as))
	open, err := bgp.NewBGPOpenMessage(bgp.AS_TRANS, 90, addr, []bgp.OptionParameterInterface{bgp.NewOptionParameterCapability(caps)})
	require.NoError(t, err)
	p.conn.PushBgpMessage(open)
	p.conn.PushBgpMessage(bgp.NewBGPKeepAliveMessage())
	return p
}

func TestLocalRoleSession(t *testing.T) {
	for _, tt := range []struct {
		name    string
		role    oc.BgpRole
		loose   bool
		peerAS  uint32
		unknown bool // peer-as is not configured
		roles   []bgp.BGPRole
		reason  api.PeerState_DisconnectReason
		subcode uint8
	}{
		{name: "matching roles", role: oc.BGP_ROLE_CUSTOMER, peerAS: 65001, roles: []bgp.BGPRole{bgp.BGP_ROLE_PROVIDER}},
		{name: "peer without a role in loose mode", role: oc.BGP_ROLE_CUSTOMER, loose: true, peerAS: 65001},
		{name: "no local role", peerAS: 65001, roles: []bgp.BGPRole{bgp.BGP_ROLE_PROVIDER}},
		{name: "unknown peer AS that is external", role: oc.BGP_ROLE_CUSTOMER, loose: true, peerAS: 65001, unknown: true},
		{
			name: "peer without a role", role: oc.BGP_ROLE_CUSTOMER, peerAS: 65001,
			reason: api.PeerState_DISCONNECT_REASON_ROLE_MISMATCH, subcode: bgp.BGP_ERROR_SUB_ROLE_MISMATCH,
		},
		{
			name: "roles that do not match", role: oc.BGP_ROLE_CUSTOMER, loose: true, peerAS: 65001, roles: []bgp.BGPRole{bgp.BGP_ROLE_CUSTOMER},
			reason: api.PeerState_DISCONNECT_REASON_ROLE_MISMATCH, subcode: bgp.BGP_ERROR_SUB_ROLE_MISMATCH,
		},
		{
			name: "unknown peer AS that is internal", role: oc.BGP_ROLE_CUSTOMER, peerAS: roleTestLocalAS, unknown: true,
			reason: api.PeerState_DISCONNECT_REASON_BAD_PEER_AS, subcode: bgp.BGP_ERROR_SUB_BAD_PEER_AS,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s := newRoleTestServer(t)
			states := make(chan apiutil.PeerState, 64)
			require.NoError(t, s.WatchEvent(ctx, WatchEventMessageCallbacks{
				OnPeerUpdate: func(peer *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
					if peer.Type == apiutil.PEER_EVENT_STATE {
						states <- peer.Peer.State
					}
				},
			}, WatchPeer()))

			conf := &oc.Neighbor{Config: oc.NeighborConfig{
				NeighborAddress: netip.MustParseAddr("10.0.0.1"),
				PeerAs:          tt.peerAS,
				LocalRole:       tt.role,
			}}
			if tt.loose {
				conf.Config.StrictRoles = new(bool)
			}
			if tt.unknown {
				conf.Config.PeerAs = 0
			}
			p := connectRoleTestPeer(t, s, conf, tt.peerAS, tt.roles...)

			last := bgp.BGP_FSM_ESTABLISHED
			if tt.subcode != 0 {
				last = bgp.BGP_FSM_IDLE
			}
			state := apiutil.PeerState{SessionState: bgp.BGP_FSM_ACTIVE}
			for state.SessionState != last || state.DisconnectReason != tt.reason {
				select {
				case state = <-states:
					if tt.subcode != 0 {
						require.NotEqual(t, bgp.BGP_FSM_ESTABLISHED, state.SessionState)
					}
				case <-ctx.Done():
					t.Fatal("timeout")
				}
			}

			if tt.subcode == 0 {
				require.Nil(t, sentNotification(p.conn))
			} else {
				require.Eventually(t, func() bool { return sentNotification(p.conn) != nil }, 5*time.Second, 5*time.Millisecond)
				n := sentNotification(p.conn)
				assert.Equal(t, uint8(bgp.BGP_ERROR_OPEN_MESSAGE_ERROR), n.ErrorCode)
				assert.Equal(t, tt.subcode, n.ErrorSubcode)
			}

			msg, err := bgp.ParseBGPMessage(p.conn.GetSentMessages()[0])
			require.NoError(t, err)
			var sent []bgp.BGPRole
			for _, param := range msg.Body.(*bgp.BGPOpen).OptParams {
				for _, c := range param.(*bgp.OptionParameterCapability).Capability {
					if role, ok := c.(*bgp.CapRole); ok {
						sent = append(sent, role.CapValue)
					}
				}
			}
			if tt.role == "" {
				assert.Empty(t, sent)
			} else {
				assert.Equal(t, []bgp.BGPRole{bgp.BGP_ROLE_CUSTOMER}, sent)
			}
		})
	}
}

func TestLocalRoleAPIRoundTrip(t *testing.T) {
	on, off := true, false
	roles := []oc.BgpRole{""}
	for role := range oc.BgpRoleToIntMap {
		roles = append(roles, role)
	}
	for _, role := range roles {
		for _, strict := range []*bool{nil, &on, &off} {
			n, err := newNeighborFromAPIStruct(oc.NewPeerFromConfigStruct(&oc.Neighbor{
				Config: oc.NeighborConfig{LocalRole: role, StrictRoles: strict},
			}))
			require.NoError(t, err)
			assert.Equal(t, role, n.Config.LocalRole)
			assert.Equal(t, strict, n.Config.StrictRoles)

			pg, err := newPeerGroupFromAPIStruct(oc.NewPeerGroupFromConfigStruct(&oc.PeerGroup{
				Config: oc.PeerGroupConfig{LocalRole: role, StrictRoles: strict},
			}))
			require.NoError(t, err)
			assert.Equal(t, role, pg.Config.LocalRole)
			assert.Equal(t, strict, pg.Config.StrictRoles)
		}
	}

	_, err := newNeighborFromAPIStruct(&api.Peer{Conf: &api.PeerConf{LocalRole: 6}})
	assert.Error(t, err)
	_, err = newPeerGroupFromAPIStruct(&api.PeerGroup{Conf: &api.PeerGroupConf{LocalRole: 6}})
	assert.Error(t, err)

	_, err = newNeighborFromAPIStruct(oc.NewPeerFromConfigStruct(&oc.Neighbor{Config: oc.NeighborConfig{LocalRole: "custmer"}}))
	assert.Error(t, err)
	_, err = newPeerGroupFromAPIStruct(oc.NewPeerGroupFromConfigStruct(&oc.PeerGroup{Config: oc.PeerGroupConfig{LocalRole: "custmer"}}))
	assert.Error(t, err)
}
