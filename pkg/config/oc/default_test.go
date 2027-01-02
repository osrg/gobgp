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
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testNeighborAddress = "192.0.2.1"

func newNeighborForTcpAoInheritanceTest() *Neighbor {
	return &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr(testNeighborAddress),
			PeerGroup:       new("g"),
		},
	}
}

func newPeerGroupForTcpAoInheritanceTest() *PeerGroup {
	return &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName: new("g"),
		},
		TcpAo: TcpAo{
			Config: TcpAoConfig{Keychain: new(KeychainRef("group-chain")), SendId: new(uint8(1))},
		},
	}
}

func TestOverwriteNeighborConfigWithPeerGroupTcpAo(t *testing.T) {
	// A neighbor that says nothing about TCP-AO takes the whole
	// configuration from its peer group.
	t.Run("inherited_when_not_configured", func(t *testing.T) {
		n := newNeighborForTcpAoInheritanceTest()
		OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest())
		assert.Equal(t, KeychainRef("group-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(1), n.TcpAo.Config.GetSendId())
	})

	t.Run("kept_when_configured", func(t *testing.T) {
		n := newNeighborForTcpAoInheritanceTest()
		n.TcpAo.Config = TcpAoConfig{Keychain: new(KeychainRef("peer-chain")), SendId: new(uint8(2))}
		OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest())
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(2), n.TcpAo.Config.GetSendId())
	})

	// The peer group is consulted per leaf, so a neighbor that names only a
	// keychain still takes send-id from the group.
	t.Run("send_id_inherited_when_only_keychain_is_configured", func(t *testing.T) {
		n := newNeighborForTcpAoInheritanceTest()
		n.TcpAo.Config = TcpAoConfig{Keychain: new(KeychainRef("peer-chain"))}
		OverwriteNeighborConfigWithPeerGroup(n, newPeerGroupForTcpAoInheritanceTest())
		assert.Equal(t, KeychainRef("peer-chain"), n.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(1), n.TcpAo.Config.GetSendId())
	})
}

// An unnumbered neighbor has no address in its config. It follows the same rule
// as other neighbors.
func TestOverwriteNeighborConfigWithPeerGroupUnnumbered(t *testing.T) {
	const iface = "eth0"

	pg := &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName: new("g"),
			Description:   new("group description"),
		},
		Timers:    Timers{Config: TimersConfig{HoldTime: new(float64(90))}},
		Transport: Transport{Config: TransportConfig{PassiveMode: new(true)}},
		AfiSafis:  []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)},
	}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborInterface: new(iface),
			PeerGroup:         new("g"),
		},
		Timers:    Timers{Config: TimersConfig{HoldTime: new(float64(180))}},
		Transport: Transport{Config: TransportConfig{PassiveMode: new(false)}},
		AfiSafis:  []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, true)},
	}

	OverwriteNeighborConfigWithPeerGroup(n, pg)

	assert.Equal(t, float64(180), n.Timers.Config.GetHoldTime())
	// A field configured to its zero value still wins over the peer group.
	assert.False(t, n.Transport.Config.GetPassiveMode())
	require.Len(t, n.AfiSafis, 1)
	assert.Equal(t, AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
	// Nothing was said about the description, so it comes from the peer group.
	assert.Equal(t, "group description", n.Config.GetDescription())
}

// Only the unset fields are taken from the peer group.
func TestOverwriteNeighborConfigWithPeerGroupUnsetFields(t *testing.T) {
	t.Run("caller_values_kept_and_empty_ones_inherited", func(t *testing.T) {
		pg := &PeerGroup{
			Config: PeerGroupConfig{
				PeerGroupName: new("g"),
				LocalAs:       new(uint32(65000)),
				Description:   new("group description"),
				AuthPassword:  new("group password"),
			},
			Timers: Timers{Config: TimersConfig{HoldTime: new(float64(90)), KeepaliveInterval: new(float64(30))}},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       new("g"),
				Description:     new("neighbor description"),
			},
			Timers: Timers{Config: TimersConfig{HoldTime: new(float64(180))}},
		}

		OverwriteNeighborConfigWithPeerGroup(n, pg)

		assert.Equal(t, "neighbor description", n.Config.GetDescription())
		assert.Equal(t, float64(180), n.Timers.Config.GetHoldTime())
		assert.Equal(t, "group password", n.Config.GetAuthPassword())
		assert.Equal(t, uint32(65000), n.Config.GetLocalAs())
		assert.Equal(t, float64(30), n.Timers.Config.GetKeepaliveInterval())
	})

	t.Run("afi_safis_kept", func(t *testing.T) {
		pg := &PeerGroup{
			Config:   PeerGroupConfig{PeerGroupName: new("g")},
			AfiSafis: []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       new("g"),
			},
			AfiSafis: []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV6_UNICAST, true)},
		}

		OverwriteNeighborConfigWithPeerGroup(n, pg)

		require.Len(t, n.AfiSafis, 1)
		assert.Equal(t, AFI_SAFI_TYPE_IPV6_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
	})

	t.Run("afi_safis_inherited_when_empty", func(t *testing.T) {
		pg := &PeerGroup{
			Config:   PeerGroupConfig{PeerGroupName: new("g")},
			AfiSafis: []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       new("g"),
			},
		}

		OverwriteNeighborConfigWithPeerGroup(n, pg)

		require.Len(t, n.AfiSafis, 1)
		assert.Equal(t, AFI_SAFI_TYPE_IPV4_UNICAST, n.AfiSafis[0].Config.GetAfiSafiName())
	})

	// peer-as and minimum-advertisement-interval used to be copied from the
	// peer group unconditionally. They follow the same rule as every other
	// field now.
	t.Run("peer_as_and_min_adv_interval_kept", func(t *testing.T) {
		pg := &PeerGroup{
			Config: PeerGroupConfig{PeerGroupName: new("g"), PeerAs: new(uint32(65001))},
			Timers: Timers{Config: TimersConfig{MinimumAdvertisementInterval: new(float64(10))}},
		}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       new("g"),
				PeerAs:          new(uint32(65002)),
			},
			Timers: Timers{Config: TimersConfig{MinimumAdvertisementInterval: new(float64(5))}},
		}

		OverwriteNeighborConfigWithPeerGroup(n, pg)

		assert.Equal(t, uint32(65002), n.Config.GetPeerAs())
		assert.Equal(t, float64(5), n.Timers.Config.GetMinimumAdvertisementInterval())
	})

	// A peer group that does not set peer-as must not wipe what the caller
	// asked for. peer-as 0 turns off the AS check in the received OPEN, so
	// wiping it silently accepted any AS number.
	t.Run("peer_as_survives_a_group_that_does_not_set_it", func(t *testing.T) {
		pg := &PeerGroup{Config: PeerGroupConfig{PeerGroupName: new("g")}}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       new("g"),
				PeerAs:          new(uint32(65002)),
			},
			Timers: Timers{Config: TimersConfig{MinimumAdvertisementInterval: new(float64(5))}},
		}

		OverwriteNeighborConfigWithPeerGroup(n, pg)

		assert.Equal(t, uint32(65002), n.Config.GetPeerAs())
		assert.Equal(t, float64(5), n.Timers.Config.GetMinimumAdvertisementInterval())
	})

	t.Run("peer_as_inherited_when_the_caller_left_it_empty", func(t *testing.T) {
		pg := &PeerGroup{Config: PeerGroupConfig{PeerGroupName: new("g"), PeerAs: new(uint32(65001))}}
		n := &Neighbor{
			Config: NeighborConfig{
				NeighborAddress: netip.MustParseAddr(testNeighborAddress),
				PeerGroup:       new("g"),
			},
		}

		OverwriteNeighborConfigWithPeerGroup(n, pg)

		assert.Equal(t, uint32(65001), n.Config.GetPeerAs())
	})
}

// A field of the neighbor set to the zero value of its type is set, so it does
// not take the value of the peer group.
func TestOverwriteNeighborConfigWithPeerGroupKeepsZeroValues(t *testing.T) {
	// Set every pointer and list of the peer group to a value that is not
	// zero, and every one of the neighbor to zero.
	var fill func(v reflect.Value, zero bool)
	fill = func(v reflect.Value, zero bool) {
		for i := range v.NumField() {
			f := v.Field(i)
			if v.Type().Field(i).Name == "State" {
				continue
			}
			switch f.Kind() {
			case reflect.Struct:
				if f.Type().PkgPath() == v.Type().PkgPath() {
					fill(f, zero)
				}
			case reflect.Pointer:
				f.Set(reflect.New(f.Type().Elem()))
				if zero {
					continue
				}
				switch e := f.Elem(); {
				case e.Kind() == reflect.Bool:
					e.SetBool(true)
				case e.Kind() == reflect.String:
					e.SetString("group")
				case e.CanUint():
					e.SetUint(1)
				case e.CanInt():
					e.SetInt(1)
				case e.CanFloat():
					e.SetFloat(1)
				}
			case reflect.Slice:
				n := 1
				if zero {
					n = 0
				}
				f.Set(reflect.MakeSlice(f.Type(), n, n))
			}
		}
	}
	pg, n, want := &PeerGroup{}, &Neighbor{}, &Neighbor{}
	fill(reflect.ValueOf(pg).Elem(), false)
	fill(reflect.ValueOf(n).Elem(), true)
	fill(reflect.ValueOf(want).Elem(), true)

	OverwriteNeighborConfigWithPeerGroup(n, pg)
	assert.Equal(t, want, n)
}

// A neighbor in the file keeps a field set to zero, and takes only the unset
// fields from the peer group.
func TestReadConfigPeerGroupZeroValues(t *testing.T) {
	const config = `
[global.config]
  as = 65000
  router-id = "192.0.2.254"
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "g"
    peer-as = 65001
    auth-password = "group"
  [peer-groups.timers.config]
    hold-time = 30
    idle-hold-time-after-reset = 10
  [peer-groups.transport.config]
    passive-mode = true
  [peer-groups.graceful-restart.config]
    enabled = true
    restart-time = 100
    deferral-time = 200
  [peer-groups.ebgp-multihop.config]
    enabled = true
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-group = "g"
    peer-as = 0
    auth-password = ""
  [neighbors.timers.config]
    hold-time = 0
    idle-hold-time-after-reset = 0
  [neighbors.transport.config]
    passive-mode = false
  [neighbors.graceful-restart.config]
    restart-time = 0
    deferral-time = 0
  [neighbors.ebgp-multihop.config]
    enabled = false
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-group = "g"
`
	c, err := ReadConfig(strings.NewReader(config), "toml")
	require.NoError(t, err)
	require.Len(t, c.Neighbors, 2)

	n := &c.Neighbors[0]
	assert.Equal(t, new(uint32(0)), n.Config.PeerAs)
	assert.Equal(t, new(""), n.Config.AuthPassword)
	assert.Equal(t, new(float64(0)), n.Timers.Config.HoldTime)
	assert.Equal(t, new(float64(0)), n.Timers.Config.IdleHoldTimeAfterReset)
	assert.Equal(t, new(false), n.Transport.Config.PassiveMode)
	assert.Equal(t, new(true), n.GracefulRestart.Config.Enabled)
	assert.Equal(t, new(uint16(0)), n.GracefulRestart.Config.RestartTime)
	assert.Equal(t, new(uint16(0)), n.GracefulRestart.Config.DeferralTime)
	assert.Equal(t, new(false), n.EbgpMultihop.Config.Enabled)
	assert.Nil(t, n.EbgpMultihop.Config.MultihopTtl)

	n = &c.Neighbors[1]
	assert.Equal(t, new(uint32(65001)), n.Config.PeerAs)
	assert.Equal(t, new("group"), n.Config.AuthPassword)
	assert.Equal(t, new(float64(30)), n.Timers.Config.HoldTime)
	assert.Equal(t, new(float64(10)), n.Timers.Config.IdleHoldTimeAfterReset)
	assert.Equal(t, new(true), n.Transport.Config.PassiveMode)
	assert.Equal(t, new(uint16(100)), n.GracefulRestart.Config.RestartTime)
	assert.Equal(t, new(uint16(200)), n.GracefulRestart.Config.DeferralTime)
	assert.Equal(t, new(uint8(255)), n.EbgpMultihop.Config.MultihopTtl)
}

func TestSetDefaultNeighborConfigValuesDefaults(t *testing.T) {
	n := &Neighbor{Config: NeighborConfig{PeerAs: new(uint32(65001)), NeighborAddress: netip.MustParseAddr(testNeighborAddress)}}
	require.NoError(t, SetDefaultNeighborConfigValues(n, nil, &Global{Config: GlobalConfig{As: new(uint32(65000))}}))
	assert.Equal(t, TimersConfig{
		ConnectRetry:           new(float64(120)),
		HoldTime:               new(float64(90)),
		IdleHoldTimeAfterReset: new(float64(30)),
	}, n.Timers.Config)
	assert.Equal(t, new(uint32(65000)), n.Config.LocalAs)
	// These have a default only if the feature is enabled.
	assert.Nil(t, n.GracefulRestart.Config.RestartTime)
	assert.Nil(t, n.GracefulRestart.Config.DeferralTime)
	assert.Nil(t, n.EbgpMultihop.Config.MultihopTtl)
	assert.Nil(t, n.TtlSecurity.Config.TtlMin)
}

// Zero is not a valid value of these fields.
func TestValidateZero(t *testing.T) {
	type config struct {
		localAs      *uint32
		timers       TimersConfig
		remotePort   *uint16
		ebgpMultihop EbgpMultihopConfig
		ttlSecurity  TtlSecurityConfig
		bfd          BfdConfig
	}
	for name, c := range map[string]config{
		"local-as":                    {localAs: new(uint32(0))},
		"keepalive-interval":          {timers: TimersConfig{KeepaliveInterval: new(float64(0))}},
		"remote-port":                 {remotePort: new(uint16(0))},
		"multihop-ttl":                {ebgpMultihop: EbgpMultihopConfig{MultihopTtl: new(uint8(0))}},
		"ttl-min":                     {ttlSecurity: TtlSecurityConfig{TtlMin: new(uint8(0))}},
		"port of bfd":                 {bfd: BfdConfig{Port: new(uint16(0))}},
		"detection-multiplier":        {bfd: BfdConfig{DetectionMultiplier: new(uint8(0))}},
		"desired-minimum-tx-interval": {bfd: BfdConfig{DesiredMinimumTxInterval: new(uint32(0))}},
		"required-minimum-receive":    {bfd: BfdConfig{RequiredMinimumReceive: new(uint32(0))}},
	} {
		want := name + " is out of range (1-"
		require.ErrorContains(t, validateNeighbor(&Neighbor{
			Config: NeighborConfig{LocalAs: c.localAs}, Timers: Timers{Config: c.timers},
			Transport:    Transport{Config: TransportConfig{RemotePort: c.remotePort}},
			EbgpMultihop: EbgpMultihop{Config: c.ebgpMultihop}, TtlSecurity: TtlSecurity{Config: c.ttlSecurity}, Bfd: Bfd{Config: c.bfd},
		}), want)
		require.ErrorContains(t, ValidatePeerGroup(&PeerGroup{
			Config: PeerGroupConfig{LocalAs: c.localAs}, Timers: Timers{Config: c.timers},
			Transport:    Transport{Config: TransportConfig{RemotePort: c.remotePort}},
			EbgpMultihop: EbgpMultihop{Config: c.ebgpMultihop}, TtlSecurity: TtlSecurity{Config: c.ttlSecurity}, Bfd: Bfd{Config: c.bfd},
		}), want)
	}
}

func TestSetDefaultNeighborConfigValuesBfdPort(t *testing.T) {
	g := &Global{Config: GlobalConfig{As: new(uint32(65000))}}
	for _, tt := range []struct {
		name      string
		neighbor  BfdConfig
		peerGroup *BfdConfig
		want      uint16
	}{
		{"single-hop", BfdConfig{Enabled: new(true)}, nil, 3784},
		{"multihop", BfdConfig{Enabled: new(true), Multihop: new(true)}, nil, 4784},
		{"multihop with a port", BfdConfig{Enabled: new(true), Multihop: new(true), Port: new(uint16(5000))}, nil, 5000},
		{"multihop from the peer group", BfdConfig{}, &BfdConfig{Enabled: new(true), Multihop: new(true)}, 4784},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := &Neighbor{
				Config: NeighborConfig{
					NeighborAddress: netip.MustParseAddr(testNeighborAddress),
					PeerAs:          new(uint32(65001)),
				},
				Bfd: Bfd{Config: tt.neighbor},
			}
			var pg *PeerGroup
			if tt.peerGroup != nil {
				pg = &PeerGroup{
					Config: PeerGroupConfig{PeerGroupName: new("pg"), PeerAs: new(uint32(65001))},
					Bfd:    Bfd{Config: *tt.peerGroup},
				}
				n.Config.PeerGroup = new("pg")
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
			Config: PeerGroupConfig{PeerGroupName: new("g")},
			GracefulRestart: GracefulRestart{
				Config: GracefulRestartConfig{Enabled: new(true), RestartTime: new(uint16(120)), DeferralTime: new(uint16(300))},
			},
		}
	}
	newNeighbor := func() *Neighbor {
		return &Neighbor{
			Config: NeighborConfig{NeighborAddress: netip.MustParseAddr(testNeighborAddress), PeerGroup: new("g")},
		}
	}

	t.Run("inherited_when_not_configured", func(t *testing.T) {
		n := newNeighbor()
		OverwriteNeighborConfigWithPeerGroup(n, newPeerGroup())
		assert.True(t, n.GracefulRestart.Config.GetEnabled())
		assert.Equal(t, uint16(120), n.GracefulRestart.Config.GetRestartTime())
		assert.Equal(t, uint16(300), n.GracefulRestart.Config.GetDeferralTime())
	})

	t.Run("kept_when_configured", func(t *testing.T) {
		n := newNeighbor()
		n.GracefulRestart.Config = GracefulRestartConfig{Enabled: new(false), RestartTime: new(uint16(90))}
		OverwriteNeighborConfigWithPeerGroup(n, newPeerGroup())
		assert.False(t, n.GracefulRestart.Config.GetEnabled())
		assert.Equal(t, uint16(90), n.GracefulRestart.Config.GetRestartTime())
		// Not set by the neighbor, so it comes from the peer group.
		assert.Equal(t, uint16(300), n.GracefulRestart.Config.GetDeferralTime())
	})
}

// A neighbor address written as IPv4-mapped IPv6 is an IPv4 peer. The state
// keeps the IPv4 form, and the default address family follows it.
func TestSetDefaultNeighborConfigValuesIPv4MappedAddress(t *testing.T) {
	g := &Global{Config: GlobalConfig{As: new(uint32(65000))}}
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr("::ffff:192.0.2.2"),
			PeerAs:          new(uint32(65001)),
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
	assert.Equal(t, AddPathsConfig{Receive: new(true), SendMax: new(uint8(8))}, c.Neighbors[0].AfiSafis[0].AddPaths.Config)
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
		{"zero", 0, 1, 0, 0, ""},
		{"smallest hold-time", 3, 1, 0, 0, ""},
		{"largest values", 65535, 65535, 4095, 100, ""},
		{"hold-time 1", 1, 1, 0, 0, "hold-time must be"},
		{"hold-time 2", 2, 1, 0, 0, "hold-time must be"},
		{"negative hold-time", -3, 1, 0, 0, "hold-time must be"},
		{"large hold-time", 65536, 1, 0, 0, "hold-time must be"},
		{"negative keepalive-interval", 90, -1, 0, 0, "keepalive-interval is out of range"},
		{"large keepalive-interval", 90, 65536, 0, 0, "keepalive-interval is out of range"},
		{"large restart-time", 90, 1, 4096, 0, "restart-time is out of range"},
		{"large shutdown-threshold-pct", 90, 1, 0, 101, "shutdown-threshold-pct of ipv4-unicast is out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			timers := Timers{Config: TimersConfig{HoldTime: new(tt.holdTime), KeepaliveInterval: new(tt.keepalive)}}
			gr := GracefulRestart{Config: GracefulRestartConfig{RestartTime: new(tt.restart)}}
			afiSafis := []AfiSafi{{
				Config:      AfiSafiConfig{AfiSafiName: new(AFI_SAFI_TYPE_IPV4_UNICAST)},
				PrefixLimit: PrefixLimit{Config: PrefixLimitConfig{ShutdownThresholdPct: new(tt.pct)}},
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
			Config:          NeighborConfig{PeerAs: new(uint32(65001)), NeighborAddress: netip.MustParseAddr("192.0.2.1")},
			Timers:          Timers{Config: TimersConfig{HoldTime: new(holdTime)}},
			GracefulRestart: GracefulRestart{Config: GracefulRestartConfig{Enabled: new(true)}},
		}
		require.NoError(t, SetDefaultNeighborConfigValues(n, nil, &Global{Config: GlobalConfig{As: new(uint32(65000))}}))
		assert.Equal(t, want, n.GracefulRestart.Config.GetRestartTime())
	}
}

func TestSetDefaultGlobalConfigValuesRange(t *testing.T) {
	for _, port := range []int32{-1, 1, 65535} {
		require.NoError(t, SetDefaultGlobalConfigValues(&Global{Config: GlobalConfig{Port: new(port)}}))
	}
	for _, port := range []int32{-2, 0, 65536} {
		require.ErrorContains(t, SetDefaultGlobalConfigValues(&Global{Config: GlobalConfig{Port: new(port)}}), "port must be")
	}
}

// A field that the file does not set is nil. A field set to zero is not.
func TestReadConfigUnsetAndZero(t *testing.T) {
	config := `
[global.config]
  as = 65000
  router-id = "192.0.2.254"

[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "g"
    auth-password = ""
    peer-as = 0
  [peer-groups.timers.config]
    hold-time = 0
  [peer-groups.transport.config]
    passive-mode = false

[[policy-definitions]]
  name = "p"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions]
      med-eq = 0
`
	c, err := ReadConfig(strings.NewReader(config), "toml")
	require.NoError(t, err)

	pg := &c.PeerGroups[0]
	assert.Equal(t, new(""), pg.Config.AuthPassword)
	assert.Equal(t, new(uint32(0)), pg.Config.PeerAs)
	assert.Equal(t, new(float64(0)), pg.Timers.Config.HoldTime)
	assert.Equal(t, new(false), pg.Transport.Config.PassiveMode)
	assert.Nil(t, pg.Config.LocalAs)
	assert.Nil(t, pg.Config.Description)
	assert.Nil(t, pg.Config.RemovePrivateAs)
	assert.Nil(t, pg.Timers.Config.ConnectRetry)
	assert.Nil(t, pg.Transport.Config.TcpMss)

	conditions := &c.PolicyDefinitions[0].Statements[0].Conditions.BgpConditions
	assert.Equal(t, new(uint32(0)), conditions.MedEq)
	assert.Nil(t, conditions.LocalPrefEq)
}

func TestLogConfigAsJSON(t *testing.T) {
	c := PeerGroup{Config: PeerGroupConfig{PeerGroupName: new("g"), PeerAs: new(uint32(65001))}}
	for _, newHandler := range []func(*bytes.Buffer) slog.Handler{
		func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var b bytes.Buffer
		slog.New(newHandler(&b)).Info("config", slog.Any("Key", jsonConfig{c}))
		out := strings.ReplaceAll(b.String(), `\"`, `"`)
		assert.Contains(t, out, `"peer-group-name":"g"`)
		assert.Contains(t, out, `"peer-as":65001`)
	}
}
