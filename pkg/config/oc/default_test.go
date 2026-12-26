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

package oc

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testNeighborAddress = "192.0.2.1"

// registerConfiguredFields records the fields that the config file set for one
// neighbor. configuredFields is package state, so it is restored afterwards.
func registerConfiguredFields(t *testing.T, addr string, fields map[string]any) {
	t.Helper()
	saved := configuredFields
	t.Cleanup(func() { configuredFields = saved })
	configuredFields = map[string]any{addr: fields}
}

func newNeighborForTcpAoInheritanceTest() *Neighbor {
	return &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr(testNeighborAddress),
			PeerGroup:       "g",
		},
	}
}

func newPeerGroupForTcpAoInheritanceTest() *PeerGroup {
	return &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName: "g",
		},
		TcpAo: TcpAo{
			Config: TcpAoConfig{Keychain: "group-chain", SendId: 1},
		},
	}
}

func TestOverwriteNeighborConfigWithPeerGroupTcpAo(t *testing.T) {
	// A neighbor that says nothing about TCP-AO takes the whole
	// configuration from its peer group.
	t.Run("inherited_when_not_configured", func(t *testing.T) {
		registerConfiguredFields(t, testNeighborAddress, map[string]any{
			"config": map[string]any{
				"neighbor-address": testNeighborAddress,
				"peer-group":       "g",
			},
		})

		n := newNeighborForTcpAoInheritanceTest()
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest()))
		assert.Equal(t, KeychainRef("group-chain"), n.TcpAo.Config.Keychain)
		assert.Equal(t, uint8(1), n.TcpAo.Config.SendId)
	})

	t.Run("kept_when_configured", func(t *testing.T) {
		registerConfiguredFields(t, testNeighborAddress, map[string]any{
			"config": map[string]any{
				"neighbor-address": testNeighborAddress,
				"peer-group":       "g",
			},
			"tcp-ao": map[string]any{
				"config": map[string]any{
					"keychain": "peer-chain",
					"send-id":  2,
				},
			},
		})

		n := newNeighborForTcpAoInheritanceTest()
		n.TcpAo.Config = TcpAoConfig{Keychain: "peer-chain", SendId: 2}
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest()))
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.Keychain)
		assert.Equal(t, uint8(2), n.TcpAo.Config.SendId)
	})

	// The peer group is consulted per leaf, so a neighbor that names only a
	// keychain still takes send-id from the group.
	t.Run("send_id_inherited_when_only_keychain_is_configured", func(t *testing.T) {
		registerConfiguredFields(t, testNeighborAddress, map[string]any{
			"config": map[string]any{
				"neighbor-address": testNeighborAddress,
				"peer-group":       "g",
			},
			"tcp-ao": map[string]any{
				"config": map[string]any{
					"keychain": "peer-chain",
				},
			},
		})

		n := newNeighborForTcpAoInheritanceTest()
		n.TcpAo.Config = TcpAoConfig{Keychain: "peer-chain"}
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest()))
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.Keychain)
		assert.Equal(t, uint8(1), n.TcpAo.Config.SendId)
	})
}

// An unnumbered neighbor has no address in its config, so the configuration
// file record is stored under the interface name. The neighbor must still keep
// what the operator wrote, and inherit only the rest from the peer group.
func TestOverwriteNeighborConfigWithPeerGroupUnnumbered(t *testing.T) {
	const iface = "eth0"

	registerConfiguredFields(t, iface, map[string]any{
		"config": map[string]any{
			"neighbor-interface": iface,
			"peer-group":         "g",
		},
		"timers": map[string]any{
			"config": map[string]any{
				"hold-time": 180,
			},
		},
		"transport": map[string]any{
			"config": map[string]any{
				"passive-mode": false,
			},
		},
		"afi-safis": []any{
			map[string]any{
				"config": map[string]any{
					"afi-safi-name": "l3vpn-ipv4-unicast",
				},
			},
		},
	})

	pg := &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName: "g",
			Description:   "group description",
		},
		Timers:    Timers{Config: TimersConfig{HoldTime: 90}},
		Transport: Transport{Config: TransportConfig{PassiveMode: true}},
		AfiSafis:  []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)},
	}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborInterface: iface,
			PeerGroup:         "g",
		},
		Timers:    Timers{Config: TimersConfig{HoldTime: 180}},
		Transport: Transport{Config: TransportConfig{PassiveMode: false}},
		AfiSafis:  []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, true)},
	}

	require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

	assert.Equal(t, float64(180), n.Timers.Config.HoldTime)
	// A field configured to its zero value still wins over the peer group.
	assert.False(t, n.Transport.Config.PassiveMode)
	require.Len(t, n.AfiSafis, 1)
	assert.Equal(t, AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, n.AfiSafis[0].Config.AfiSafiName)
	// Nothing was said about the description, so it comes from the peer group.
	assert.Equal(t, "group description", n.Config.Description)
}

// A neighbor that has both an address and an interface is recorded under the
// address, because RegisterConfiguredFields prefers it.
func TestOverwriteNeighborConfigWithPeerGroupAddressWins(t *testing.T) {
	registerConfiguredFields(t, testNeighborAddress, map[string]any{
		"config": map[string]any{
			"neighbor-address":   testNeighborAddress,
			"neighbor-interface": "eth0",
			"peer-group":         "g",
		},
		"timers": map[string]any{
			"config": map[string]any{
				"hold-time": 180,
			},
		},
	})

	pg := &PeerGroup{
		Config: PeerGroupConfig{PeerGroupName: "g"},
		Timers: Timers{Config: TimersConfig{HoldTime: 90}},
	}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress:   netip.MustParseAddr(testNeighborAddress),
			NeighborInterface: "eth0",
			PeerGroup:         "g",
		},
		Timers: Timers{Config: TimersConfig{HoldTime: 180}},
	}

	require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

	assert.Equal(t, float64(180), n.Timers.Config.HoldTime)
}

// clearConfiguredFields drops the config file record, as if the neighbor had
// been added through the gRPC API. configuredFields is package state, so it is
// restored afterwards.
func clearConfiguredFields(t *testing.T) {
	t.Helper()
	saved := configuredFields
	t.Cleanup(func() { configuredFields = saved })
	configuredFields = nil
}

// A neighbor added through the gRPC API is not recorded in configuredFields, so
// viper reports every field as unset. Only the fields the caller left empty may
// be taken from the peer group.
func TestOverwriteNeighborConfigWithPeerGroupFromAPI(t *testing.T) {
	t.Run("caller_values_kept_and_empty_ones_inherited", func(t *testing.T) {
		clearConfiguredFields(t)

		pg := &PeerGroup{
			Config: PeerGroupConfig{
				PeerGroupName: "g",
				LocalAs:       65000,
				Description:   "group description",
				AuthPassword:  "group password",
			},
			Timers: Timers{Config: TimersConfig{HoldTime: 90, KeepaliveInterval: 30}},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       "g",
				Description:     "neighbor description",
			},
			Timers: Timers{Config: TimersConfig{HoldTime: 180}},
		}

		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

		assert.Equal(t, "neighbor description", n.Config.Description)
		assert.Equal(t, float64(180), n.Timers.Config.HoldTime)
		assert.Equal(t, "group password", n.Config.AuthPassword)
		assert.Equal(t, uint32(65000), n.Config.LocalAs)
		assert.Equal(t, float64(30), n.Timers.Config.KeepaliveInterval)
	})

	// TCP-AO reaches the neighbor config through the API as well.
	t.Run("tcp_ao_kept", func(t *testing.T) {
		clearConfiguredFields(t)

		n := newNeighborForTcpAoInheritanceTest()
		n.TcpAo.Config = TcpAoConfig{Keychain: "peer-chain", SendId: 2}
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest()))
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.Keychain)
		assert.Equal(t, uint8(2), n.TcpAo.Config.SendId)
	})

	t.Run("afi_safis_kept", func(t *testing.T) {
		clearConfiguredFields(t)

		pg := &PeerGroup{
			Config:   PeerGroupConfig{PeerGroupName: "g"},
			AfiSafis: []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       "g",
			},
			AfiSafis: []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV6_UNICAST, true)},
		}

		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

		require.Len(t, n.AfiSafis, 1)
		assert.Equal(t, AFI_SAFI_TYPE_IPV6_UNICAST, n.AfiSafis[0].Config.AfiSafiName)
	})

	t.Run("afi_safis_inherited_when_empty", func(t *testing.T) {
		clearConfiguredFields(t)

		pg := &PeerGroup{
			Config:   PeerGroupConfig{PeerGroupName: "g"},
			AfiSafis: []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       "g",
			},
		}

		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

		require.Len(t, n.AfiSafis, 1)
		assert.Equal(t, AFI_SAFI_TYPE_IPV4_UNICAST, n.AfiSafis[0].Config.AfiSafiName)
	})

	// peer-as and minimum-advertisement-interval used to be copied from the
	// peer group unconditionally. They follow the same rule as every other
	// field now.
	t.Run("peer_as_and_min_adv_interval_kept", func(t *testing.T) {
		clearConfiguredFields(t)

		pg := &PeerGroup{
			Config: PeerGroupConfig{PeerGroupName: "g", PeerAs: 65001},
			Timers: Timers{Config: TimersConfig{MinimumAdvertisementInterval: 10}},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       "g",
				PeerAs:          65002,
			},
			Timers: Timers{Config: TimersConfig{MinimumAdvertisementInterval: 5}},
		}

		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

		assert.Equal(t, uint32(65002), n.Config.PeerAs)
		assert.Equal(t, float64(5), n.Timers.Config.MinimumAdvertisementInterval)
	})

	// A peer group that does not set peer-as must not wipe what the caller
	// asked for. peer-as 0 turns off the AS check in the received OPEN, so
	// wiping it silently accepted any AS number.
	t.Run("peer_as_survives_a_group_that_does_not_set_it", func(t *testing.T) {
		clearConfiguredFields(t)

		pg := &PeerGroup{Config: PeerGroupConfig{PeerGroupName: "g"}}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       "g",
				PeerAs:          65002,
			},
			Timers: Timers{Config: TimersConfig{MinimumAdvertisementInterval: 5}},
		}

		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

		assert.Equal(t, uint32(65002), n.Config.PeerAs)
		assert.Equal(t, float64(5), n.Timers.Config.MinimumAdvertisementInterval)
	})

	t.Run("peer_as_inherited_when_the_caller_left_it_empty", func(t *testing.T) {
		clearConfiguredFields(t)

		pg := &PeerGroup{Config: PeerGroupConfig{PeerGroupName: "g", PeerAs: 65001}}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       "g",
			},
		}

		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

		assert.Equal(t, uint32(65001), n.Config.PeerAs)
	})
}

// A neighbor read from a configuration file keeps the fields the operator
// spelled out, even when they hold the zero value of their type.
func TestOverwriteNeighborConfigWithPeerGroupKeepsConfiguredZeroValues(t *testing.T) {
	registerConfiguredFields(t, testNeighborAddress, map[string]any{
		"config": map[string]any{
			"neighbor-address":   testNeighborAddress,
			"peer-group":         "g",
			"description":        "",
			"route-flap-damping": false,
		},
	})

	pg := &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName:    "g",
			Description:      "group description",
			RouteFlapDamping: true,
			AuthPassword:     "group password",
		},
	}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr(testNeighborAddress),
			PeerGroup:       "g",
		},
	}

	require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

	assert.Equal(t, "", n.Config.Description)
	assert.False(t, n.Config.RouteFlapDamping)
	assert.Equal(t, "group password", n.Config.AuthPassword)
}

// peer-as 0 means "accept any AS number in the received OPEN". A neighbor
// that writes it keeps it, even under a peer group that sets peer-as. Only a
// configuration file can ask for this, because the API cannot tell a zero
// the caller meant from one it left out.
func TestOverwriteNeighborConfigWithPeerGroupKeepsConfiguredZeroPeerAs(t *testing.T) {
	registerConfiguredFields(t, testNeighborAddress, map[string]any{
		"config": map[string]any{
			"neighbor-address": testNeighborAddress,
			"peer-group":       "g",
			"peer-as":          0,
		},
	})

	pg := &PeerGroup{Config: PeerGroupConfig{PeerGroupName: "g", PeerAs: 65001}}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr(testNeighborAddress),
			PeerGroup:       "g",
		},
	}

	require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, pg))

	assert.Equal(t, uint32(0), n.Config.PeerAs)
}

func TestSetDefaultNeighborConfigValuesBfdPort(t *testing.T) {
	g := &Global{Config: GlobalConfig{As: 65000}}
	for _, tt := range []struct {
		name      string
		neighbor  BfdConfig
		peerGroup *BfdConfig
		want      uint16
	}{
		{"single-hop", BfdConfig{Enabled: true}, nil, 3784},
		{"multihop", BfdConfig{Enabled: true, Multihop: true}, nil, 4784},
		{"multihop with a port", BfdConfig{Enabled: true, Multihop: true, Port: 5000}, nil, 5000},
		{"multihop from the peer group", BfdConfig{}, &BfdConfig{Enabled: true, Multihop: true}, 4784},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := &Neighbor{
				Config: NeighborConfig{
					NeighborAddress: netip.MustParseAddr(testNeighborAddress),
					PeerAs:          65001,
				},
				Bfd: Bfd{Config: tt.neighbor},
			}
			var pg *PeerGroup
			if tt.peerGroup != nil {
				pg = &PeerGroup{
					Config: PeerGroupConfig{PeerGroupName: "pg", PeerAs: 65001},
					Bfd:    Bfd{Config: *tt.peerGroup},
				}
				n.Config.PeerGroup = "pg"
			}
			require.NoError(t, SetDefaultNeighborConfigValues(n, pg, g))
			assert.Equal(t, tt.want, n.Bfd.Config.Port)
		})
	}
}

// The graceful restart configuration of a neighbor read from a configuration
// file is kept, and only the leaves that the neighbor does not set come from
// the peer group.
func TestOverwriteNeighborConfigWithPeerGroupGracefulRestart(t *testing.T) {
	newPeerGroup := func() *PeerGroup {
		return &PeerGroup{
			Config: PeerGroupConfig{PeerGroupName: "g"},
			GracefulRestart: GracefulRestart{
				Config: GracefulRestartConfig{Enabled: true, RestartTime: 120, DeferralTime: 300},
			},
		}
	}
	newNeighbor := func() *Neighbor {
		return &Neighbor{
			Config: NeighborConfig{NeighborAddress: netip.MustParseAddr(testNeighborAddress), PeerGroup: "g"},
		}
	}

	t.Run("inherited_when_not_configured", func(t *testing.T) {
		registerConfiguredFields(t, testNeighborAddress, map[string]any{
			"config": map[string]any{
				"neighbor-address": testNeighborAddress,
				"peer-group":       "g",
			},
		})

		n := newNeighbor()
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroup()))
		assert.True(t, n.GracefulRestart.Config.Enabled)
		assert.Equal(t, uint16(120), n.GracefulRestart.Config.RestartTime)
		assert.Equal(t, uint16(300), n.GracefulRestart.Config.DeferralTime)
	})

	t.Run("kept_when_configured", func(t *testing.T) {
		registerConfiguredFields(t, testNeighborAddress, map[string]any{
			"config": map[string]any{
				"neighbor-address": testNeighborAddress,
				"peer-group":       "g",
			},
			"graceful-restart": map[string]any{
				"config": map[string]any{
					"enabled":      false,
					"restart-time": 90,
				},
			},
		})

		n := newNeighbor()
		n.GracefulRestart.Config = GracefulRestartConfig{Enabled: false, RestartTime: 90}
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroup()))
		assert.False(t, n.GracefulRestart.Config.Enabled)
		assert.Equal(t, uint16(90), n.GracefulRestart.Config.RestartTime)
		// Not set by the neighbor, so it comes from the peer group.
		assert.Equal(t, uint16(300), n.GracefulRestart.Config.DeferralTime)
	})
}

// A neighbor address written as IPv4-mapped IPv6 is an IPv4 peer. The state
// keeps the IPv4 form, and the default address family follows it.
func TestSetDefaultNeighborConfigValuesIPv4MappedAddress(t *testing.T) {
	g := &Global{Config: GlobalConfig{As: 65000}}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr("::ffff:192.0.2.2"),
			PeerAs:          65001,
		},
	}
	require.NoError(t, SetDefaultNeighborConfigValues(n, nil, g))
	assert.Equal(t, netip.MustParseAddr("192.0.2.2"), n.State.NeighborAddress)
	assert.Equal(t, netip.MustParseAddr("::ffff:192.0.2.2"), n.Config.NeighborAddress)
	assert.Equal(t, netip.MustParseAddr("0.0.0.0"), n.Transport.Config.LocalAddress)
	require.Len(t, n.AfiSafis, 1)
	assert.Equal(t, AFI_SAFI_TYPE_IPV4_UNICAST, n.AfiSafis[0].Config.AfiSafiName)
}

func TestSetDefaultNeighborConfigValuesLocalRole(t *testing.T) {
	on, off := true, false
	global := &Global{
		Config: GlobalConfig{As: 65000},
		Confederation: Confederation{Config: ConfederationConfig{
			Enabled: true, Identifier: 100, MemberAsList: []uint32{65010},
		}},
	}
	for _, tt := range []struct {
		name   string
		peerAs uint32
		role   BgpRole
		strict *bool
		group  *PeerGroupConfig
		err    string
		want   BgpRole
		loose  bool
	}{
		{name: "external", peerAs: 65001, role: BGP_ROLE_CUSTOMER, want: BGP_ROLE_CUSTOMER},
		{name: "loose", peerAs: 65001, role: BGP_ROLE_CUSTOMER, strict: &off, want: BGP_ROLE_CUSTOMER, loose: true},
		{name: "unknown peer AS", role: BGP_ROLE_CUSTOMER, want: BGP_ROLE_CUSTOMER},
		{name: "from the peer group", peerAs: 65001, group: &PeerGroupConfig{LocalRole: BGP_ROLE_PEER}, want: BGP_ROLE_PEER},
		{name: "neighbor wins over the peer group", peerAs: 65001, role: BGP_ROLE_CUSTOMER, group: &PeerGroupConfig{LocalRole: BGP_ROLE_PEER}, want: BGP_ROLE_CUSTOMER},
		{name: "loose from the peer group", peerAs: 65001, role: BGP_ROLE_CUSTOMER, group: &PeerGroupConfig{StrictRoles: &off}, want: BGP_ROLE_CUSTOMER, loose: true},
		{name: "strict neighbor in a loose peer group", peerAs: 65001, strict: &on, group: &PeerGroupConfig{LocalRole: BGP_ROLE_PEER, StrictRoles: &off}, want: BGP_ROLE_PEER},
		{name: "none", peerAs: 65001},
		{name: "strict-roles without a role", peerAs: 65001, strict: &off, err: "strict-roles requires local-role"},
		{name: "misspelled", peerAs: 65001, role: "custmer", err: `invalid local-role: "custmer"`},
		{name: "misspelled in the peer group", peerAs: 65001, group: &PeerGroupConfig{LocalRole: "custmer"}, err: `invalid local-role: "custmer"`},
		{name: "internal", peerAs: 100, role: BGP_ROLE_CUSTOMER, err: "iBGP peer"},
		{name: "confederation member", peerAs: 65010, role: BGP_ROLE_CUSTOMER, err: "peer in the confederation"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := &Neighbor{Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerAs:          tt.peerAs,
				LocalRole:       tt.role,
				StrictRoles:     tt.strict,
			}}
			if tt.peerAs == 100 {
				n.Config.LocalAs = 100
			}
			var pg *PeerGroup
			if tt.group != nil {
				pg = &PeerGroup{Config: *tt.group}
			}
			err := SetDefaultNeighborConfigValues(n, pg, global)
			if tt.err != "" {
				require.ErrorContains(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, n.Config.LocalRole)
			assert.Equal(t, !tt.loose, BoolOr(n.Config.StrictRoles, true))
		})
	}
}

func TestReadConfigPeerGroupLocalRole(t *testing.T) {
	// No neighbor that would check the role of its peer group.
	const config = `
[global.config]
  as = 65000
  router-id = "192.0.2.254"
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "leaves"
    local-role = "%s"
    strict-roles = false
[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix = "192.0.2.0/24"
    peer-group = "leaves"
`
	c, err := ReadConfig(strings.NewReader(fmt.Sprintf(config, BGP_ROLE_CUSTOMER)), "toml")
	require.NoError(t, err)
	assert.Equal(t, BGP_ROLE_CUSTOMER, c.PeerGroups[0].Config.LocalRole)
	assert.False(t, BoolOr(c.PeerGroups[0].Config.StrictRoles, true))

	_, err = ReadConfig(strings.NewReader(fmt.Sprintf(config, "custmer")), "toml")
	assert.EqualError(t, err, `invalid local-role of peer-group leaves: "custmer"`)
}
