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
		assert.Equal(t, KeychainRef("group-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(1), n.TcpAo.Config.GetSendId())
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
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(2), n.TcpAo.Config.GetSendId())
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
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(1), n.TcpAo.Config.GetSendId())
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

	assert.Equal(t, float64(180), n.Timers.Config.GetHoldTime())
	// A field configured to its zero value still wins over the peer group.
	assert.False(t, n.Transport.Config.GetPassiveMode())
	require.Len(t, n.AfiSafis, 1)
	assert.Equal(t, AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
	// Nothing was said about the description, so it comes from the peer group.
	assert.Equal(t, "group description", n.Config.GetDescription())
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

	assert.Equal(t, float64(180), n.Timers.Config.GetHoldTime())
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

		assert.Equal(t, "neighbor description", n.Config.GetDescription())
		assert.Equal(t, float64(180), n.Timers.Config.GetHoldTime())
		assert.Equal(t, "group password", n.Config.GetAuthPassword())
		assert.Equal(t, uint32(65000), n.Config.GetLocalAs())
		assert.Equal(t, float64(30), n.Timers.Config.GetKeepaliveInterval())
	})

	// TCP-AO reaches the neighbor config through the API as well.
	t.Run("tcp_ao_kept", func(t *testing.T) {
		clearConfiguredFields(t)

		n := newNeighborForTcpAoInheritanceTest()
		n.TcpAo.Config = TcpAoConfig{Keychain: "peer-chain", SendId: 2}
		require.NoError(t, OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest()))
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(2), n.TcpAo.Config.GetSendId())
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
		assert.Equal(t, AFI_SAFI_TYPE_IPV6_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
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
		assert.Equal(t, AFI_SAFI_TYPE_IPV4_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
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

		assert.Equal(t, uint32(65002), n.Config.GetPeerAs())
		assert.Equal(t, float64(5), n.Timers.Config.GetMinimumAdvertisementInterval())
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

		assert.Equal(t, uint32(65002), n.Config.GetPeerAs())
		assert.Equal(t, float64(5), n.Timers.Config.GetMinimumAdvertisementInterval())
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

		assert.Equal(t, uint32(65001), n.Config.GetPeerAs())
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

	assert.Equal(t, "", n.Config.GetDescription())
	assert.False(t, n.Config.GetRouteFlapDamping())
	assert.Equal(t, "group password", n.Config.GetAuthPassword())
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

	assert.Equal(t, uint32(0), n.Config.GetPeerAs())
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
			assert.Equal(t, tt.want, n.Bfd.Config.GetPort())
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
		assert.True(t, n.GracefulRestart.Config.GetEnabled())
		assert.Equal(t, uint16(120), n.GracefulRestart.Config.GetRestartTime())
		assert.Equal(t, uint16(300), n.GracefulRestart.Config.GetDeferralTime())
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
		assert.False(t, n.GracefulRestart.Config.GetEnabled())
		assert.Equal(t, uint16(90), n.GracefulRestart.Config.GetRestartTime())
		// Not set by the neighbor, so it comes from the peer group.
		assert.Equal(t, uint16(300), n.GracefulRestart.Config.GetDeferralTime())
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
	assert.Equal(t, AFI_SAFI_TYPE_IPV4_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
}

// The Long-Lived Stale Time has 24 bits in the capability, but the
// configuration holds it in a uint32.
func TestReadConfigLongLivedStaleTimeRange(t *testing.T) {
	const global = `
[global.config]
  as = 65000
  router-id = "192.0.2.254"
`
	const neighbor = `
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-as = 65001
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [neighbors.afi-safis.long-lived-graceful-restart.config]
      enabled = true
      long-lived-stale-time = %d
`
	// No neighbor uses this peer group, as for dynamic neighbors.
	const peerGroup = `
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "g"
    peer-as = 65001
  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [peer-groups.afi-safis.long-lived-graceful-restart.config]
      enabled = true
      long-lived-stale-time = %d
`
	for name, config := range map[string]string{"neighbor": neighbor, "peer_group": peerGroup} {
		t.Run(name, func(t *testing.T) {
			for _, v := range []uint32{0, 1<<24 - 1} {
				_, err := ReadConfig(strings.NewReader(global+fmt.Sprintf(config, v)), "toml")
				require.NoError(t, err, v)
			}
			_, err := ReadConfig(strings.NewReader(global+fmt.Sprintf(config, 1<<24)), "toml")
			require.ErrorContains(t, err, "long-lived-stale-time of ipv4-unicast is out of range (0-16777215): 16777216")
		})
	}
}

// add-paths is only in the afi-safi list. A file that still has it at the
// neighbor or peer-group level must fail, not lose the setting silently.
func TestReadConfigAddPathsOutsideAfiSafi(t *testing.T) {
	for name, config := range map[string]string{
		"neighbors": `
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-as = 65001
  [neighbors.add-paths.config]
    receive = true
`,
		"peer-groups": `
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "g"
    peer-as = 65001
  [peer-groups.add-paths.config]
    receive = true
`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadConfig(strings.NewReader(config), "toml")
			require.ErrorContains(t, err, "'"+name+"[0]' has invalid keys: add-paths")
		})
	}
}

func TestReadConfigAddPathsPeerGroup(t *testing.T) {
	const config = `
[global.config]
  as = 65000
  router-id = "192.0.2.254"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "g"
    peer-as = 65001
  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [peer-groups.afi-safis.add-paths.config]
      receive = true
      send-max = 8

[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-group = "g"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-group = "g"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
`
	c, err := ReadConfig(strings.NewReader(config), "toml")
	require.NoError(t, err)
	require.Len(t, c.Neighbors, 2)

	// The first neighbor has no afi-safis and takes the list of the group.
	require.Len(t, c.Neighbors[0].AfiSafis, 1)
	assert.Equal(t, AddPathsConfig{Receive: true, SendMax: 8}, c.Neighbors[0].AfiSafis[0].AddPaths.Config)
	assert.Equal(t, AddPathsState{Receive: true, SendMax: 8}, c.Neighbors[0].AfiSafis[0].AddPaths.State)

	// The second neighbor has its own list, so nothing comes from the group.
	require.Len(t, c.Neighbors[1].AfiSafis, 1)
	assert.Equal(t, AddPaths{}, c.Neighbors[1].AfiSafis[0].AddPaths)
}

// A neighbor of a peer group that is not in the file is an error. It must not
// stop the reading of the file without an error.
func TestReadConfigUnknownPeerGroup(t *testing.T) {
	tests := []struct {
		name     string
		neighbor string
		want     string
	}{
		{"address", `neighbor-address = "192.0.2.1"`, "neighbor 192.0.2.1: no such peer-group: g"},
		{"interface", `neighbor-interface = "eth0"`, "neighbor eth0: no such peer-group: g"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := `
[global.config]
  as = 65000
  router-id = "192.0.2.254"

[[neighbors]]
  [neighbors.config]
    ` + tt.neighbor + `
    peer-group = "g"
`
			_, err := ReadConfig(strings.NewReader(config), "toml")
			require.EqualError(t, err, tt.want)
		})
	}
}

func TestValidateNeighborAndPeerGroup(t *testing.T) {
	tests := []struct {
		name      string
		holdTime  float64
		keepalive float64
		restart   uint16
		pct       Percentage
		want      string
	}{
		{"unset", 0, 0, 0, 0, ""},
		{"smallest hold-time", 3, 1, 0, 0, ""},
		{"largest values", 65535, 65535, 4095, 100, ""},
		{"hold-time 1", 1, 0, 0, 0, "hold-time must be"},
		{"hold-time 2", 2, 0, 0, 0, "hold-time must be"},
		{"negative hold-time", -3, 0, 0, 0, "hold-time must be"},
		{"large hold-time", 65536, 0, 0, 0, "hold-time must be"},
		{"negative keepalive-interval", 90, -1, 0, 0, "keepalive-interval is out of range"},
		{"large keepalive-interval", 90, 65536, 0, 0, "keepalive-interval is out of range"},
		{"large restart-time", 90, 0, 4096, 0, "restart-time is out of range"},
		{"large shutdown-threshold-pct", 90, 0, 0, 101, "shutdown-threshold-pct of ipv4-unicast is out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			timers := Timers{Config: TimersConfig{HoldTime: tt.holdTime, KeepaliveInterval: tt.keepalive}}
			gr := GracefulRestart{Config: GracefulRestartConfig{RestartTime: tt.restart}}
			afiSafis := []AfiSafi{{
				Config:      AfiSafiConfig{AfiSafiName: AFI_SAFI_TYPE_IPV4_UNICAST},
				PrefixLimit: PrefixLimit{Config: PrefixLimitConfig{ShutdownThresholdPct: tt.pct}},
			}}
			for _, err := range []error{
				validateNeighbor(&Neighbor{Timers: timers, GracefulRestart: gr, AfiSafis: afiSafis}),
				ValidatePeerGroup(&PeerGroup{Timers: timers, GracefulRestart: gr, AfiSafis: afiSafis}),
			} {
				if tt.want == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tt.want)
				}
			}
		})
	}
}

// The default of restart-time is the hold time. It must fit in the capability
// when the hold time is large.
func TestSetDefaultNeighborConfigValuesRestartTime(t *testing.T) {
	for holdTime, want := range map[float64]uint16{90: 90, 5000: 4095} {
		n := &Neighbor{
			Config:          NeighborConfig{PeerAs: 65001, NeighborAddress: netip.MustParseAddr("192.0.2.1")},
			Timers:          Timers{Config: TimersConfig{HoldTime: holdTime}},
			GracefulRestart: GracefulRestart{Config: GracefulRestartConfig{Enabled: true}},
		}
		require.NoError(t, SetDefaultNeighborConfigValues(n, nil, &Global{Config: GlobalConfig{As: 65000}}))
		assert.Equal(t, want, n.GracefulRestart.Config.GetRestartTime())
	}
}

func TestSetDefaultGlobalConfigValuesRange(t *testing.T) {
	for _, port := range []int32{-1, 0, 1, 65535} {
		require.NoError(t, SetDefaultGlobalConfigValues(&Global{Config: GlobalConfig{Port: port}}))
	}
	for _, port := range []int32{-2, 65536} {
		require.ErrorContains(t, SetDefaultGlobalConfigValues(&Global{Config: GlobalConfig{Port: port}}), "port must be")
	}
}
