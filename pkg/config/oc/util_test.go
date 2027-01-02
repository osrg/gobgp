// Copyright (C) 2017 Nippon Telegraph and Telephone Corporation.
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

package oc

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetectConfigFileType(t *testing.T) {
	assert := assert.New(t)

	assert.Equal("toml", detectConfigFileType("bgpd.conf", "toml"))
	assert.Equal("toml", detectConfigFileType("bgpd.toml", "xxx"))
	assert.Equal("yaml", detectConfigFileType("bgpd.yaml", "xxx"))
	assert.Equal("yaml", detectConfigFileType("bgpd.yml", "xxx"))
	assert.Equal("json", detectConfigFileType("bgpd.json", "xxx"))
}

func TestReadTcpAoMasterKey(t *testing.T) {
	tests := []struct {
		name    string
		secret  string
		expect  []byte
		wantErr bool
	}{
		{name: "base64", secret: "AAEC", expect: []byte{0, 1, 2}},
		{name: "missing", wantErr: true},
		{name: "invalid base64", secret: "%%%", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := readTcpAoMasterKey(tt.secret)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expect, key)
		})
	}
}

func TestIsAfiSafiChanged(t *testing.T) {
	v4 := AfiSafi{
		Config: AfiSafiConfig{
			AfiSafiName: new(AFI_SAFI_TYPE_IPV4_UNICAST),
		},
	}
	v6 := AfiSafi{
		Config: AfiSafiConfig{
			AfiSafiName: new(AFI_SAFI_TYPE_IPV6_UNICAST),
		},
	}
	old := []AfiSafi{v4}
	changed := []AfiSafi{v4}
	assert.False(t, isAfiSafiChanged(old, changed))

	changed = append(changed, v6)
	assert.True(t, isAfiSafiChanged(old, changed))

	changed = []AfiSafi{v6}
	assert.True(t, isAfiSafiChanged(old, changed))
	v4ap := v4
	v4ap.AddPaths.Config.Receive = new(true)
	changed = []AfiSafi{v4ap}
	assert.True(t, isAfiSafiChanged(old, changed))
}

func TestNeedsResendOpenMessageASPathOptions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Neighbor)
		hard   bool
	}{
		{"unchanged", func(*Neighbor) {}, false},
		{"allow-own-as", func(n *Neighbor) { n.AsPathOptions.Config.AllowOwnAs = new(uint8(1)) }, false},
		{"replace-peer-as", func(n *Neighbor) { n.AsPathOptions.Config.ReplacePeerAs = new(true) }, false},
		{"allow-as-path-loop-local", func(n *Neighbor) { n.AsPathOptions.Config.AllowAsPathLoopLocal = new(true) }, false},
		{"peer-as", func(n *Neighbor) { n.Config.PeerAs = new(uint32(65001)) }, true},
		{"local-as", func(n *Neighbor) { n.Config.LocalAs = new(uint32(65000)) }, true},
		{"admin-down", func(n *Neighbor) { n.Config.AdminDown = new(true) }, true},
		{"transport", func(n *Neighbor) { n.Transport.Config.RemotePort = new(uint16(1179)) }, true},
		{"graceful-restart", func(n *Neighbor) { n.GracefulRestart.Config.Enabled = new(true) }, true},
		{"afi-safi", func(n *Neighbor) {
			n.AfiSafis = []AfiSafi{{Config: AfiSafiConfig{AfiSafiName: new(AFI_SAFI_TYPE_IPV4_UNICAST)}}}
		}, true},
		{"multihop", func(n *Neighbor) { n.EbgpMultihop.Config.Enabled = new(true) }, true},
		{"ttl-security", func(n *Neighbor) { n.TtlSecurity.Config.Enabled = new(true) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := &Neighbor{}, &Neighbor{}
			tc.change(next)
			assert.Equal(t, tc.hard, old.NeedsResendOpenMessage(next))
			assert.Equal(t, tc.hard, next.NeedsResendOpenMessage(old))
		})
	}
}

func newPeerFromConfigForBFDTest(t *testing.T, bfd Bfd) *api.Peer {
	t.Helper()
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr("192.0.2.1"),
			PeerAs:          new(uint32(65001)),
		},
		Bfd: bfd,
	}
	p := NewPeerFromConfigStruct(n)
	require.NotNil(t, p, "capabilities marshal should succeed for empty capability lists")
	return p
}

func newPeerGroupFromConfigForBFDTest(t *testing.T, bfd Bfd) *api.PeerGroup {
	t.Helper()
	pg := &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName: new("pg-bfd-test"),
			PeerAs:        new(uint32(65001)),
		},
		Bfd: bfd,
	}
	return NewPeerGroupFromConfigStruct(pg)
}

func TestNewPeerFromConfigStruct_BfdMultihop(t *testing.T) {
	bfd := Bfd{Config: BfdConfig{Enabled: new(true), Multihop: new(true), Port: new(uint16(4784))}}
	p := newPeerFromConfigForBFDTest(t, bfd)
	assert.True(t, p.Bfd.GetMultihop())
	assert.Equal(t, uint32(4784), p.Bfd.GetPort())
	pg := newPeerGroupFromConfigForBFDTest(t, bfd)
	assert.True(t, pg.Bfd.GetMultihop())
}

func TestNewPeerFromConfigStruct_BfdSessionState(t *testing.T) {
	cases := []struct {
		name     string
		oc       BfdSessionState
		wantAPI  api.BfdSessionState
		wantName string
	}{
		{"up", BFD_SESSION_STATE_UP, api.BfdSessionState_BFD_SESSION_STATE_UP, "BFD_SESSION_STATE_UP"},
		{"down", BFD_SESSION_STATE_DOWN, api.BfdSessionState_BFD_SESSION_STATE_DOWN, "BFD_SESSION_STATE_DOWN"},
		{"admin_down", BFD_SESSION_STATE_ADMIN_DOWN, api.BfdSessionState_BFD_SESSION_STATE_ADMIN_DOWN, "BFD_SESSION_STATE_ADMIN_DOWN"},
		{"init", BFD_SESSION_STATE_INIT, api.BfdSessionState_BFD_SESSION_STATE_INIT, "BFD_SESSION_STATE_INIT"},
		{"invalid_empty", BfdSessionState(""), api.BfdSessionState_BFD_SESSION_STATE_UNSPECIFIED, "BFD_SESSION_STATE_UNSPECIFIED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeerFromConfigForBFDTest(t, Bfd{
				State: BfdState{
					SessionState:       tc.oc,
					RemoteSessionState: tc.oc,
				},
			})
			got := p.GetState().GetBfdState()
			require.NotNil(t, got)
			assert.Equal(t, tc.wantAPI, got.SessionState, "session_state for %s", tc.wantName)
			assert.Equal(t, tc.wantAPI, got.RemoteSessionState, "remote_session_state for %s", tc.wantName)
		})
	}
}

func TestNewPeerFromConfigStruct_BfdDiagnosticCode(t *testing.T) {
	cases := []struct {
		name    string
		oc      BfdDiagnosticCode
		wantAPI api.BfdDiagnosticCode
	}{
		{"no_diagnostic", BFD_DIAGNOSTIC_CODE_NO_DIAGNOSTIC, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_NO_DIAGNOSTIC},
		{"detection_timeout", BFD_DIAGNOSTIC_CODE_DETECTION_TIMEOUT, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_DETECTION_TIMEOUT},
		{"echo_failed", BFD_DIAGNOSTIC_CODE_ECHO_FAILED, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_ECHO_FAILED},
		{"neighbor_signaled_session_down", BFD_DIAGNOSTIC_CODE_NEIGHBOR_SIGNALED_SESSION_DOWN, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_NEIGHBOR_SIGNALED_SESSION_DOWN},
		{"forwarding_plane_reset", BFD_DIAGNOSTIC_CODE_FORWARDING_PLANE_RESET, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_FORWARDING_PLANE_RESET},
		{"path_down", BFD_DIAGNOSTIC_CODE_PATH_DOWN, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_PATH_DOWN},
		{"concatenated_path_down", BFD_DIAGNOSTIC_CODE_CONCATENATED_PATH_DOWN, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_CONCATENATED_PATH_DOWN},
		{"administratively_down", BFD_DIAGNOSTIC_CODE_ADMINISTRATIVELY_DOWN, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_ADMINISTRATIVELY_DOWN},
		{"reverse_concatenated_path_down", BFD_DIAGNOSTIC_CODE_REVERSE_CONCATENATED_PATH_DOWN, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_REVERSE_CONCATENATED_PATH_DOWN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeerFromConfigForBFDTest(t, Bfd{
				State: BfdState{
					LocalDiagnosticCode:  tc.oc,
					RemoteDiagnosticCode: tc.oc,
				},
			})
			got := p.GetState().GetBfdState()
			require.NotNil(t, got)
			assert.Equal(t, tc.wantAPI, got.LocalDiagnosticCode)
			assert.Equal(t, tc.wantAPI, got.RemoteDiagnosticCode)
		})
	}

	t.Run("invalid_empty_maps_to_no_diagnostic", func(t *testing.T) {
		p := newPeerFromConfigForBFDTest(t, Bfd{
			State: BfdState{
				LocalDiagnosticCode:  BfdDiagnosticCode(""),
				RemoteDiagnosticCode: BfdDiagnosticCode(""),
			},
		})
		got := p.GetState().GetBfdState()
		require.NotNil(t, got)
		assert.Equal(t, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_NO_DIAGNOSTIC, got.LocalDiagnosticCode)
		assert.Equal(t, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_NO_DIAGNOSTIC, got.RemoteDiagnosticCode)
	})
}

func TestNewPeerFromConfigStruct_BfdConfigAndStateScalars(t *testing.T) {
	p := newPeerFromConfigForBFDTest(t, Bfd{
		Config: BfdConfig{
			Enabled:                  new(true),
			Port:                     new(uint16(4784)),
			DesiredMinimumTxInterval: new(uint32(111)),
			RequiredMinimumReceive:   new(uint32(222)),
			DetectionMultiplier:      new(uint8(5)),
		},
		State: BfdState{
			SessionState:                 BFD_SESSION_STATE_UP,
			RemoteSessionState:           BFD_SESSION_STATE_INIT,
			LastFailureTime:              9001,
			FailureTransitions:           3,
			LocalDiscriminator:           10,
			RemoteDiscriminator:          20,
			LocalDiagnosticCode:          BFD_DIAGNOSTIC_CODE_PATH_DOWN,
			RemoteDiagnosticCode:         BFD_DIAGNOSTIC_CODE_ECHO_FAILED,
			RemoteMinimumReceiveInterval: 333,
			BfdAsync:                     BfdAsync{TransmittedPackets: 40, ReceivedPackets: 41},
		},
	})

	cfg := p.GetBfd()
	require.NotNil(t, cfg)
	assert.True(t, cfg.GetEnabled())
	assert.Equal(t, uint32(4784), cfg.GetPort())
	assert.Equal(t, uint32(111), cfg.GetDesiredMinimumTxInterval())
	assert.Equal(t, uint32(222), cfg.GetRequiredMinimumReceive())
	assert.Equal(t, uint32(5), cfg.GetDetectionMultiplier())

	st := p.GetState().GetBfdState()
	require.NotNil(t, st)
	assert.Equal(t, api.BfdSessionState_BFD_SESSION_STATE_UP, st.SessionState)
	assert.Equal(t, api.BfdSessionState_BFD_SESSION_STATE_INIT, st.RemoteSessionState)
	assert.Equal(t, uint64(9001), st.LastFailureTime)
	assert.Equal(t, uint64(3), st.FailureTransitions)
	assert.Equal(t, uint32(10), st.LocalDiscriminator)
	assert.Equal(t, uint32(20), st.RemoteDiscriminator)
	assert.Equal(t, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_PATH_DOWN, st.LocalDiagnosticCode)
	assert.Equal(t, api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_ECHO_FAILED, st.RemoteDiagnosticCode)
	assert.Equal(t, uint32(333), st.RemoteMinimumReceiveInterval)
	require.NotNil(t, st.BfdAsync)
	assert.Equal(t, uint64(40), st.BfdAsync.TransmittedPackets)
	assert.Equal(t, uint64(41), st.BfdAsync.ReceivedPackets)
}

// api.PeerGroup carries only BfdPeerConfig (no BfdPeerState); NewPeerGroupFromConfigStruct
// maps pconf.Bfd.Config only. Bfd.State is intentionally not asserted on the API message.
func TestNewPeerGroupFromConfigStruct_BfdConfig(t *testing.T) {
	t.Run("full_config", func(t *testing.T) {
		pg := newPeerGroupFromConfigForBFDTest(t, Bfd{
			Config: BfdConfig{
				Enabled:                  new(true),
				Port:                     new(uint16(4784)),
				DesiredMinimumTxInterval: new(uint32(111)),
				RequiredMinimumReceive:   new(uint32(222)),
				DetectionMultiplier:      new(uint8(7)),
			},
			State: BfdState{
				SessionState:         BFD_SESSION_STATE_UP,
				LocalDiagnosticCode:  BFD_DIAGNOSTIC_CODE_PATH_DOWN,
				RemoteDiagnosticCode: BFD_DIAGNOSTIC_CODE_ECHO_FAILED,
			},
		})
		cfg := pg.GetBfd()
		require.NotNil(t, cfg)
		assert.True(t, cfg.GetEnabled())
		assert.Equal(t, uint32(4784), cfg.GetPort())
		assert.Equal(t, uint32(111), cfg.GetDesiredMinimumTxInterval())
		assert.Equal(t, uint32(222), cfg.GetRequiredMinimumReceive())
		assert.Equal(t, uint32(7), cfg.GetDetectionMultiplier())
	})

	t.Run("disabled_zeroish_defaults", func(t *testing.T) {
		pg := newPeerGroupFromConfigForBFDTest(t, Bfd{})
		cfg := pg.GetBfd()
		require.NotNil(t, cfg)
		assert.False(t, cfg.GetEnabled())
		assert.Equal(t, uint32(0), cfg.GetPort())
		assert.Equal(t, uint32(0), cfg.GetDesiredMinimumTxInterval())
		assert.Equal(t, uint32(0), cfg.GetRequiredMinimumReceive())
		assert.Equal(t, uint32(0), cfg.GetDetectionMultiplier())
	})
}

func newPeerFromConfigForTCPAOTest(t *testing.T, tcpAo TcpAo) *api.Peer {
	t.Helper()
	n := &Neighbor{
		Config: NeighborConfig{
			NeighborAddress: netip.MustParseAddr("192.0.2.1"),
			PeerAs:          new(uint32(65001)),
		},
		TcpAo: tcpAo,
	}
	p := NewPeerFromConfigStruct(n)
	require.NotNil(t, p)
	return p
}

func newPeerGroupFromConfigForTCPAOTest(t *testing.T, tcpAo TcpAo) *api.PeerGroup {
	t.Helper()
	pg := &PeerGroup{
		Config: PeerGroupConfig{
			PeerGroupName: new("pg-tcp-ao-test"),
			PeerAs:        new(uint32(65001)),
		},
		TcpAo: tcpAo,
	}
	return NewPeerGroupFromConfigStruct(pg)
}

func TestNewPeerFromConfigStruct_TcpAoConfig(t *testing.T) {
	t.Run("keychain_and_send_id", func(t *testing.T) {
		p := newPeerFromConfigForTCPAOTest(t, TcpAo{
			Config: TcpAoConfig{Keychain: new(KeychainRef("fabric")), SendId: new(uint8(3))},
		})
		cfg := p.GetTcpAo()
		require.NotNil(t, cfg)
		assert.Equal(t, "fabric", cfg.GetKeychain())
		assert.Equal(t, uint32(3), cfg.GetSendId())
	})

	// RFC 5925 section 3.1 allows any MKT ID from 0 to 255, so send-id 0
	// selects the key with SendID 0. It does not mean "not set".
	t.Run("send_id_zero_is_kept", func(t *testing.T) {
		p := newPeerFromConfigForTCPAOTest(t, TcpAo{
			Config: TcpAoConfig{Keychain: new(KeychainRef("fabric")), SendId: new(uint8(0))},
		})
		cfg := p.GetTcpAo()
		require.NotNil(t, cfg)
		assert.Equal(t, "fabric", cfg.GetKeychain())
		assert.Equal(t, uint32(0), cfg.GetSendId())
	})

	t.Run("unset", func(t *testing.T) {
		p := newPeerFromConfigForTCPAOTest(t, TcpAo{})
		assert.Nil(t, p.GetTcpAo())
	})

	// The peer can use the keychain of the peer group with its own send-id.
	t.Run("send_id_without_keychain", func(t *testing.T) {
		p := newPeerFromConfigForTCPAOTest(t, TcpAo{
			Config: TcpAoConfig{SendId: new(uint8(3))},
		})
		cfg := p.GetTcpAo()
		require.NotNil(t, cfg)
		assert.Nil(t, cfg.Keychain)
		assert.Equal(t, uint32(3), cfg.GetSendId())
	})

	// An empty keychain is a set value. The peer does not use TCP-AO.
	t.Run("empty_keychain", func(t *testing.T) {
		p := newPeerFromConfigForTCPAOTest(t, TcpAo{
			Config: TcpAoConfig{Keychain: new(KeychainRef(""))},
		})
		cfg := p.GetTcpAo()
		require.NotNil(t, cfg)
		assert.Equal(t, new(""), cfg.Keychain)
		assert.Nil(t, cfg.SendId)
	})
}

func TestNewPeerGroupFromConfigStruct_TcpAoConfig(t *testing.T) {
	t.Run("keychain_and_send_id", func(t *testing.T) {
		pg := newPeerGroupFromConfigForTCPAOTest(t, TcpAo{
			Config: TcpAoConfig{Keychain: new(KeychainRef("fabric")), SendId: new(uint8(7))},
		})
		cfg := pg.GetTcpAo()
		require.NotNil(t, cfg)
		assert.Equal(t, "fabric", cfg.GetKeychain())
		assert.Equal(t, uint32(7), cfg.GetSendId())
	})

	t.Run("no_keychain_disables_tcp_ao", func(t *testing.T) {
		pg := newPeerGroupFromConfigForTCPAOTest(t, TcpAo{})
		assert.Nil(t, pg.GetTcpAo())
	})
}

func TestParseMaskLength(t *testing.T) {
	assert := assert.New(t)
	cases := []struct {
		prefix string
		mask   string
		min    int
		max    int
		err    bool
	}{
		// IPv4: default mask = prefix length.
		{"10.0.0.0/24", "", 24, 24, false},
		// IPv4: range within 0..32.
		{"10.0.0.0/24", "24..32", 24, 32, false},
		// IPv4: out-of-scope (>32) rejected.
		{"10.0.0.0/24", "24..40", 0, 0, true},

		// IPv6: default mask = prefix length.
		{"2001:db8::/32", "", 32, 32, false},
		// IPv6: range within 0..128.
		{"2001:db8::/32", "32..128", 32, 128, false},
		// IPv6: out-of-scope (>128) rejected.
		{"2001:db8::/32", "32..200", 0, 0, true},

		// RTC: default mask = prefix length.
		{"65000:65000:100/96", "", 96, 96, false},
		// RTC: explicit range within 0..96.
		{"65000:65000:100/96", "32..96", 32, 96, false},
		{"0:0:0/0", "32..96", 32, 96, false},
		// RTC: out-of-scope (>96) rejected.
		{"65000:65000:100/96", "90..128", 0, 0, true},
		// RTC: malformed prefix.
		{"65000:65000", "96..96", 0, 0, true},

		// inverted range rejected for any family.
		{"10.0.0.0/24", "32..24", 0, 0, true},
		{"65000:65000:100/96", "96..32", 0, 0, true},
		// malformed range.
		{"10.0.0.0/24", "24", 0, 0, true},
	}
	for _, c := range cases {
		min, max, err := ParseMaskLength(c.prefix, c.mask)
		if c.err {
			assert.Error(err, "%s %s", c.prefix, c.mask)
			continue
		}
		assert.NoError(err, c.prefix)
		assert.Equal(c.min, min, c.prefix)
		assert.Equal(c.max, max, c.prefix)
	}
}

func TestPrefixToPrefix(t *testing.T) {
	assert := assert.New(t)
	pfx, rf, err := (&Prefix{IpPrefix: netip.MustParsePrefix("10.0.0.0/24")}).ToPrefix()
	assert.NoError(err)
	assert.Equal("10.0.0.0/24", pfx.String())
	assert.Equal(bgp.RF_IPv4_UC, rf)

	pfx, rf, err = (&Prefix{IpPrefix: netip.MustParsePrefix("2001:db8::/32")}).ToPrefix()
	assert.NoError(err)
	assert.Equal("2001:db8::/32", pfx.String())
	assert.Equal(bgp.RF_IPv6_UC, rf)

	pfx, rf, err = (&Prefix{RtcPrefix: new("123:65000:100/96")}).ToPrefix()
	assert.NoError(err)
	assert.Equal(bgp.RF_RTC_UC, rf)
	assert.Equal(96, pfx.Bits())

	// /0 wildcard and /32 origin-AS-only forms.
	pfx, rf, err = (&Prefix{RtcPrefix: new("0:0:0/0")}).ToPrefix()
	assert.NoError(err)
	assert.Equal(bgp.RF_RTC_UC, rf)
	assert.Equal(0, pfx.Bits())
	pfx, rf, err = (&Prefix{RtcPrefix: new("123:65000:0/32")}).ToPrefix()
	assert.NoError(err)
	assert.Equal(bgp.RF_RTC_UC, rf)
	assert.Equal(32, pfx.Bits())

	_, _, err = (&Prefix{IpPrefix: netip.MustParsePrefix("10.0.0.0/24"), RtcPrefix: new("123:65000:100/96")}).ToPrefix()
	assert.Error(err)
	_, _, err = (&Prefix{}).ToPrefix()
	assert.Error(err)
}

func TestNewAPIPrefixFromConfigStructRtc(t *testing.T) {
	assert := assert.New(t)
	// rtc-prefix config round-trips into the api.Prefix RtcPrefix field
	out, err := newAPIPrefixFromConfigStruct(Prefix{RtcPrefix: new("65000:65000:100/96"), MasklengthRange: new("96..96")})
	assert.NoError(err)
	assert.Equal(&api.Prefix{RtcPrefix: "65000:65000:100/96", MaskLengthMin: new(uint32(96)), MaskLengthMax: new(uint32(96))}, out)
	// ip-prefix config unchanged
	out, err = newAPIPrefixFromConfigStruct(Prefix{IpPrefix: netip.MustParsePrefix("10.0.0.0/24"), MasklengthRange: new("24..24")})
	assert.NoError(err)
	assert.Equal(&api.Prefix{IpPrefix: "10.0.0.0/24", MaskLengthMin: new(uint32(24)), MaskLengthMax: new(uint32(24))}, out)
	// /0 wildcard round-trips with an open mask range.
	out, err = newAPIPrefixFromConfigStruct(Prefix{RtcPrefix: new("0:0:0/0"), MasklengthRange: new("0..96")})
	assert.NoError(err)
	assert.Equal(&api.Prefix{RtcPrefix: "0:0:0/0", MaskLengthMin: new(uint32(0)), MaskLengthMax: new(uint32(96))}, out)
}

// An address that is not configured must reach the API as an empty string. The
// zero netip.Addr prints as "invalid IP", which is not an address any caller
// can parse or feed back in.
func TestNewPeerFromConfigStruct_UnsetAddresses(t *testing.T) {
	// An unnumbered peer that has not come up: no configured neighbor
	// address, no learned router ID and no route reflector cluster ID.
	n := &Neighbor{}
	n.Config.NeighborInterface = new("eth0")

	p := NewPeerFromConfigStruct(n)
	require.NotNil(t, p)
	assert.Equal(t, "", p.GetConf().GetNeighborAddress(), "conf.neighbor_address")
	assert.Equal(t, "", p.GetState().GetNeighborAddress(), "state.neighbor_address")
	assert.Equal(t, "", p.GetState().GetRouterId(), "state.router_id")
	assert.Equal(t, "", p.GetRouteReflector().GetRouteReflectorClusterId(), "route_reflector_cluster_id")
	assert.Equal(t, "", p.GetTransport().GetLocalAddress(), "transport.local_address")
}

func TestNewPeerFromConfigStruct_SetAddresses(t *testing.T) {
	n := &Neighbor{}
	n.Config.NeighborAddress = netip.MustParseAddr("10.0.0.1")
	n.State.NeighborAddress = netip.MustParseAddr("10.0.0.1")
	n.State.RemoteRouterId = netip.MustParseAddr("2.2.2.2")
	n.RouteReflector.State.RouteReflectorClusterId = netip.MustParseAddr("1.1.1.1")
	n.Transport.Config.LocalAddress = netip.MustParseAddr("10.0.0.2")

	p := NewPeerFromConfigStruct(n)
	require.NotNil(t, p)
	assert.Equal(t, "10.0.0.1", p.GetConf().GetNeighborAddress(), "conf.neighbor_address")
	assert.Equal(t, "10.0.0.1", p.GetState().GetNeighborAddress(), "state.neighbor_address")
	assert.Equal(t, "2.2.2.2", p.GetState().GetRouterId(), "state.router_id")
	assert.Equal(t, "1.1.1.1", p.GetRouteReflector().GetRouteReflectorClusterId(), "route_reflector_cluster_id")
	assert.Equal(t, "10.0.0.2", p.GetTransport().GetLocalAddress(), "transport.local_address")
}

func TestNewPeerGroupFromConfigStruct_UnsetAddresses(t *testing.T) {
	pg := NewPeerGroupFromConfigStruct(&PeerGroup{})
	require.NotNil(t, pg)
	assert.Equal(t, "", pg.GetRouteReflector().GetRouteReflectorClusterId(), "route_reflector_cluster_id")
	assert.Equal(t, "", pg.GetTransport().GetLocalAddress(), "transport.local_address")
}

func TestNewGlobalFromConfigStruct_UnsetAddresses(t *testing.T) {
	g := NewGlobalFromConfigStruct(&Global{})
	require.NotNil(t, g)
	assert.Equal(t, "", g.GetRouterId(), "router_id")
	assert.Empty(t, g.GetListenAddresses(), "listen_addresses")
}

func TestNewPeerGroupFromConfigStruct_AddPaths(t *testing.T) {
	v4 := defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)
	v4.AddPaths.Config = AddPathsConfig{Receive: new(true), SendMax: new(uint8(8))}
	v6 := defaultAfiSafi(AFI_SAFI_TYPE_IPV6_UNICAST, true)

	pg := NewPeerGroupFromConfigStruct(&PeerGroup{AfiSafis: []AfiSafi{v4, v6}})
	require.Len(t, pg.AfiSafis, 2)
	assert.True(t, pg.AfiSafis[0].AddPaths.Config.GetReceive())
	assert.Equal(t, uint32(8), pg.AfiSafis[0].AddPaths.Config.GetSendMax())
	assert.False(t, pg.AfiSafis[1].AddPaths.Config.GetReceive())
	assert.Zero(t, pg.AfiSafis[1].AddPaths.Config.GetSendMax())
}

func TestEqualValue(t *testing.T) {
	unset := func() *Neighbor {
		return &Neighbor{
			Config:      NeighborConfig{NeighborAddress: netip.MustParseAddr("192.0.2.1")},
			ApplyPolicy: ApplyPolicy{Config: ApplyPolicyConfig{ImportPolicyList: []string{"p"}}},
			AfiSafis:    []AfiSafi{{Config: AfiSafiConfig{AfiSafiName: new(AFI_SAFI_TYPE_IPV4_UNICAST)}}},
		}
	}
	tests := []struct {
		name   string
		change func(*Neighbor)
		want   bool
	}{
		{"same", func(*Neighbor) {}, true},
		{"zero number", func(n *Neighbor) { n.Timers.Config.HoldTime = new(float64(0)) }, true},
		{"false", func(n *Neighbor) { n.Config.AdminDown = new(false) }, true},
		{"empty string", func(n *Neighbor) { n.Config.AuthPassword = new("") }, true},
		{"zero in a list", func(n *Neighbor) { n.AfiSafis[0].AddPaths.Config.SendMax = new(uint8(0)) }, true},
		{"state", func(n *Neighbor) { n.State.PeerAs = 65000 }, true},
		{"number", func(n *Neighbor) { n.Timers.Config.HoldTime = new(float64(90)) }, false},
		{"true", func(n *Neighbor) { n.Config.AdminDown = new(true) }, false},
		{"string", func(n *Neighbor) { n.Config.AuthPassword = new("a") }, false},
		{"address", func(n *Neighbor) { n.Config.NeighborAddress = netip.MustParseAddr("192.0.2.2") }, false},
		{"list", func(n *Neighbor) { n.ApplyPolicy.Config.ImportPolicyList = []string{"q"} }, false},
		{"longer list", func(n *Neighbor) { n.ApplyPolicy.Config.ImportPolicyList = []string{"p", "q"} }, false},
		{"value in a list", func(n *Neighbor) { n.AfiSafis[0].AddPaths.Config.SendMax = new(uint8(1)) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := unset(), unset()
			tt.change(b)
			assert.Equal(t, tt.want, EqualValue(a, b))
			assert.Equal(t, tt.want, EqualValue(b, a))
		})
	}

	// Equal tells an unset field from zero.
	assert.False(t, unset().Timers.Config.Equal(&TimersConfig{HoldTime: new(float64(0))}))
	assert.True(t, unset().Timers.Config.Equal(&TimersConfig{}))
}

func TestNewApplyPolicyFromConfigStruct(t *testing.T) {
	p := NewApplyPolicyFromConfigStruct(&ApplyPolicy{})
	assert.Nil(t, p.ImportPolicy.DefaultAction)
	assert.Nil(t, p.ImportPolicy.Policies)

	p = NewApplyPolicyFromConfigStruct(&ApplyPolicy{Config: ApplyPolicyConfig{
		DefaultImportPolicy: new(DefaultPolicyType("")),
		ImportPolicyList:    []string{},
		DefaultExportPolicy: new(DEFAULT_POLICY_TYPE_REJECT_ROUTE),
		ExportPolicyList:    []string{"p"},
	}})
	assert.Equal(t, new(api.RouteAction_ROUTE_ACTION_UNSPECIFIED), p.ImportPolicy.DefaultAction)
	require.NotNil(t, p.ImportPolicy.Policies)
	assert.Empty(t, p.ImportPolicy.Policies.Names)
	assert.Equal(t, new(api.RouteAction_ROUTE_ACTION_REJECT), p.ExportPolicy.DefaultAction)
	assert.Equal(t, []string{"p"}, p.ExportPolicy.Policies.Names)
}

// An empty policy list in the file is a set value, so the neighbor does not
// take the list of the peer group.
func TestReadConfigEmptyPolicyList(t *testing.T) {
	c, err := ReadConfig(strings.NewReader(`
[global.config]
  as = 65000
  router-id = "192.0.2.254"
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "g"
    peer-as = 65001
  [peer-groups.apply-policy.config]
    import-policy-list = ["p"]
    export-policy-list = ["p"]
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-group = "g"
  [neighbors.apply-policy.config]
    import-policy-list = []
`), "toml")
	require.NoError(t, err)
	p := NewApplyPolicyFromConfigStruct(&c.Neighbors[0].ApplyPolicy)
	require.NotNil(t, p.ImportPolicy.Policies)
	assert.Empty(t, p.ImportPolicy.Policies.Names)
	assert.Equal(t, []string{"p"}, p.ExportPolicy.Policies.Names)
}
