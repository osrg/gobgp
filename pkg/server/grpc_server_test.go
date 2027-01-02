package server

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	tspb "google.golang.org/protobuf/types/known/timestamppb"
)

func mustApi2apiutilPath(path *api.Path) *apiutil.Path {
	p, err := api2apiutilPath(path)
	if err != nil {
		panic(fmt.Sprintf("failed to convert api.Path to apiutil.Path: %v", err))
	}
	return p
}

func TestParseHost(t *testing.T) {
	tsts := []struct {
		name          string
		host          string
		expectNetwork string
		expectAddr    string
	}{
		{
			name:          "schemeless tcp host defaults to tcp",
			host:          "127.0.0.1:50051",
			expectNetwork: "tcp",
			expectAddr:    "127.0.0.1:50051",
		},
		{
			name:          "schemeless with only port defaults to tcp",
			host:          ":50051",
			expectNetwork: "tcp",
			expectAddr:    ":50051",
		},
		{
			name:          "unix socket",
			host:          "unix:///var/run/gobgp.socket",
			expectNetwork: "unix",
			expectAddr:    "/var/run/gobgp.socket",
		},
	}

	for _, tst := range tsts {
		t.Run(tst.name, func(t *testing.T) {
			gotNetwork, gotAddr := parseHost(tst.host)
			assert.Equal(t, tst.expectNetwork, gotNetwork)
			assert.Equal(t, tst.expectAddr, gotAddr)
		})
	}
}

// A value that does not fit in the type of the configuration is an error. It
// must not be cut to the lower bits.
func TestNewConfigFromAPIStructOutOfRange(t *testing.T) {
	type fields struct {
		allowOwnAsn uint32
		gr          *api.GracefulRestart
		transport   *api.Transport
		multihop    *api.EbgpMultihop
		ttlSecurity *api.TtlSecurity
		afiSafi     *api.AfiSafi
	}
	family := &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}}
	tests := []struct {
		name   string
		fields fields
	}{
		{"allow_own_asn", fields{allowOwnAsn: 1 << 8}},
		{"restart_time", fields{gr: &api.GracefulRestart{RestartTime: new(uint32(1 << 16))}}},
		{"deferral_time of graceful_restart", fields{gr: &api.GracefulRestart{DeferralTime: new(uint32(1 << 16))}}},
		{"remote_port", fields{transport: &api.Transport{RemotePort: new(uint32(1 << 16))}}},
		{"tcp_mss", fields{transport: &api.Transport{TcpMss: new(uint32(1 << 16))}}},
		{"ip_tos", fields{transport: &api.Transport{IpTos: new(uint32(1 << 8))}}},
		{"multihop_ttl", fields{multihop: &api.EbgpMultihop{MultihopTtl: new(uint32(1 << 8))}}},
		{"ttl_min", fields{ttlSecurity: &api.TtlSecurity{TtlMin: new(uint32(1 << 8))}}},
		{"shutdown_threshold_pct", fields{afiSafi: &api.AfiSafi{Config: family, PrefixLimits: &api.PrefixLimit{ShutdownThresholdPct: new(uint32(1 << 8))}}}},
		{"deferral_time of route_target_membership", fields{afiSafi: &api.AfiSafi{Config: family, RouteTargetMembership: &api.RouteTargetMembership{
			Config: &api.RouteTargetMembershipConfig{DeferralTime: new(uint32(1 << 16))},
		}}}},
		{"send_max", fields{afiSafi: &api.AfiSafi{Config: family, AddPaths: &api.AddPaths{Config: &api.AddPathsConfig{SendMax: new(uint32(1 << 8))}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.fields
			var afiSafis []*api.AfiSafi
			if f.afiSafi != nil {
				afiSafis = []*api.AfiSafi{f.afiSafi}
			}
			want := tt.name + " is out of range"

			_, err := newNeighborFromAPIStruct(&api.Peer{
				Conf:            &api.PeerConf{NeighborAddress: new("192.0.2.1"), AllowOwnAsn: new(f.allowOwnAsn)},
				GracefulRestart: f.gr,
				Transport:       f.transport,
				EbgpMultihop:    f.multihop,
				TtlSecurity:     f.ttlSecurity,
				AfiSafis:        afiSafis,
			})
			assert.ErrorContains(t, err, want)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))

			_, err = newPeerGroupFromAPIStruct(&api.PeerGroup{
				Conf:            &api.PeerGroupConf{PeerGroupName: new("pg"), AllowOwnAsn: new(f.allowOwnAsn)},
				GracefulRestart: f.gr,
				Transport:       f.transport,
				EbgpMultihop:    f.multihop,
				TtlSecurity:     f.ttlSecurity,
				AfiSafis:        afiSafis,
			})
			assert.ErrorContains(t, err, want)
		})
	}

	_, err := newNeighborFromAPIStruct(&api.Peer{Transport: &api.Transport{LocalPort: new(uint32(1 << 16))}})
	assert.ErrorContains(t, err, "local_port is out of range")

	_, err = newGlobalFromAPIStruct(&api.Global{
		RouterId:             new("192.0.2.1"),
		DefaultRouteDistance: &api.DefaultRouteDistance{ExternalRouteDistance: new(uint32(1 << 8))},
	})
	assert.ErrorContains(t, err, "external_route_distance is out of range")
}

func TestNewNeighborFromAPIStructIgnoresStateCapabilities(t *testing.T) {
	// A capability with no value used to make UnmarshalCapabilities
	// dereference nil.
	pconf, err := newNeighborFromAPIStruct(&api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("192.0.2.1"),
			PeerAsn:         new(uint32(65001)),
		},
		State: &api.PeerState{
			LocalCap:  []*api.Capability{{Cap: &api.Capability_MultiProtocol{}}},
			RemoteCap: []*api.Capability{{Cap: &api.Capability_GracefulRestart{}}},
			RouterId:  "192.0.2.2",
		},
	})
	require.NoError(t, err)
	assert.Empty(t, pconf.State.LocalCapabilityList)
	assert.Empty(t, pconf.State.RemoteCapabilityList)
	assert.Equal(t, netip.MustParseAddr("192.0.2.2"), pconf.State.RemoteRouterId)
}

func TestNewNeighborFromAPIStructTcpAo(t *testing.T) {
	newNeighbor := func(t *testing.T, tcpAo *api.TcpAoPeerConfig) (*oc.Neighbor, error) {
		t.Helper()
		return newNeighborFromAPIStruct(&api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: new("192.0.2.1"),
				PeerAsn:         new(uint32(65001)),
			},
			TcpAo: tcpAo,
		})
	}

	t.Run("keychain_and_send_id", func(t *testing.T) {
		pconf, err := newNeighbor(t, &api.TcpAoPeerConfig{Keychain: new("fabric"), SendId: new(uint32(3))})
		require.NoError(t, err)
		assert.Equal(t, oc.KeychainRef("fabric"), pconf.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(3), pconf.TcpAo.Config.GetSendId())
	})

	// RFC 5925 section 3.1 requires every MKT ID from 0 to 255 to be
	// supported, so both ends of that range must survive the conversion.
	t.Run("send_id_bounds", func(t *testing.T) {
		for _, sendID := range []uint32{0, 255} {
			pconf, err := newNeighbor(t, &api.TcpAoPeerConfig{Keychain: new("fabric"), SendId: new(sendID)})
			require.NoError(t, err)
			assert.Equal(t, uint8(sendID), pconf.TcpAo.Config.GetSendId())
		}
	})

	t.Run("send_id_out_of_range", func(t *testing.T) {
		_, err := newNeighbor(t, &api.TcpAoPeerConfig{Keychain: new("fabric"), SendId: new(uint32(256))})
		assert.ErrorContains(t, err, "outside 0..255")
	})

	t.Run("no_tcp_ao", func(t *testing.T) {
		pconf, err := newNeighbor(t, nil)
		require.NoError(t, err)
		assert.Equal(t, oc.TcpAoConfig{}, pconf.TcpAo.Config)
	})
}

func TestNewPeerGroupFromAPIStructTcpAo(t *testing.T) {
	newPeerGroup := func(t *testing.T, tcpAo *api.TcpAoPeerConfig) (*oc.PeerGroup, error) {
		t.Helper()
		return newPeerGroupFromAPIStruct(&api.PeerGroup{
			Conf:  &api.PeerGroupConf{PeerGroupName: new("pg")},
			TcpAo: tcpAo,
		})
	}

	t.Run("keychain_and_send_id", func(t *testing.T) {
		pconf, err := newPeerGroup(t, &api.TcpAoPeerConfig{Keychain: new("fabric"), SendId: new(uint32(7))})
		require.NoError(t, err)
		assert.Equal(t, oc.KeychainRef("fabric"), pconf.TcpAo.Config.GetKeychain())
		assert.Equal(t, uint8(7), pconf.TcpAo.Config.GetSendId())
	})

	t.Run("send_id_out_of_range", func(t *testing.T) {
		_, err := newPeerGroup(t, &api.TcpAoPeerConfig{Keychain: new("fabric"), SendId: new(uint32(256))})
		assert.ErrorContains(t, err, "outside 0..255")
	})

	t.Run("no_tcp_ao", func(t *testing.T) {
		pconf, err := newPeerGroup(t, nil)
		require.NoError(t, err)
		assert.Equal(t, oc.TcpAoConfig{}, pconf.TcpAo.Config)
	})
}

func TestToPathApi(t *testing.T) {
	type args struct {
		path            *table.Path
		onlyBinary      bool
		nlriBinary      bool
		attributeBinary bool
	}
	n, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/8"))
	tests := []struct {
		name string
		args args
		want *api.Path
	}{
		{
			name: "ipv4 path",
			args: args{
				path: table.NewPath(bgp.RF_IPv4_UC, &table.PeerInfo{
					ID:           netip.MustParseAddr("10.10.10.10"),
					LocalID:      netip.MustParseAddr("10.11.11.11"),
					Address:      netip.MustParseAddr("10.12.12.12"),
					LocalAddress: netip.MustParseAddr("10.13.13.13"),
				},
					bgp.PathNLRI{NLRI: n},
					false,
					[]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)},
					time.Time{}),
			},
			want: &api.Path{
				Nlri:   nlri(n),
				Pattrs: attrs([]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}),
				Family: &api.Family{
					Afi:  api.Family_AFI_IP,
					Safi: api.Family_SAFI_UNICAST,
				},
				Validation: &api.Validation{},
				NeighborIp: "10.12.12.12",
				SourceId:   "10.10.10.10",
			},
		},
		{
			name: "eor ipv4 path",
			args: args{
				path: eor(bgp.RF_IPv4_UC),
			},
			want: &api.Path{
				Family: &api.Family{
					Afi:  api.Family_AFI_IP,
					Safi: api.Family_SAFI_UNICAST,
				},
				Pattrs:     []*api.Attribute{},
				Validation: &api.Validation{},
				NeighborIp: "10.12.12.12",
				SourceId:   "10.10.10.10",
			},
		},
		{
			name: "eor vpn path",
			args: args{
				path: eor(bgp.RF_IPv4_VPN),
			},
			want: &api.Path{
				Family: &api.Family{
					Afi:  api.Family_AFI_IP,
					Safi: api.Family_SAFI_MPLS_VPN,
				},
				Pattrs:     []*api.Attribute{},
				Validation: &api.Validation{},
				NeighborIp: "10.12.12.12",
				SourceId:   "10.10.10.10",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			apiPath := toPathApi(toPathApiUtil(tt.args.path), tt.args.onlyBinary, tt.args.nlriBinary, tt.args.attributeBinary)
			if tt.want.Nlri != nil {
				assert.Equal(t, tt.want.Nlri, apiPath.Nlri, "not equal nlri")
			}
			assert.Equal(t, tt.want.Pattrs, apiPath.Pattrs, "not equal attrs")
			assert.Equal(t, tt.want.Family, apiPath.Family, "not equal family")
			assert.Equal(t, tt.want.NeighborIp, apiPath.NeighborIp, "not equal neighbor")
		})
	}
}

func eor(f bgp.Family) *table.Path {
	p := table.NewEOR(f)
	p.SetSource(&table.PeerInfo{
		ID:           netip.MustParseAddr("10.10.10.10"),
		LocalID:      netip.MustParseAddr("10.11.11.11"),
		Address:      netip.MustParseAddr("10.12.12.12"),
		LocalAddress: netip.MustParseAddr("10.13.13.13"),
	})
	return p
}

func nlri(nlri bgp.NLRI) *api.NLRI {
	apiNlri, _ := apiutil.MarshalNLRI(nlri)
	return apiNlri
}

func attrs(attrs []bgp.PathAttributeInterface) []*api.Attribute {
	apiAttrs, _ := apiutil.MarshalPathAttributes(attrs)
	return apiAttrs
}

// NewBgpServer starts the gRPC listener in a goroutine, so the unix socket
// may not exist yet when it returns. A client RPC sent before that fails with
// Unavailable.
func waitGRPCSocket(t *testing.T, socketAddr string) {
	t.Helper()
	path := strings.TrimPrefix(socketAddr, "unix://")
	require.Eventually(t, func() bool {
		_, err := os.Stat(path)
		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "gRPC socket %s was not created", path)
}

//nolint:errcheck // WatchEvent won't return an error here
func GRPCwaitState(t *testing.T, s api.GoBgpServiceClient, state api.PeerState_SessionState, expectedFamilies ...bgp.Family) *sync.WaitGroup {
	wg := &sync.WaitGroup{}
	watchCtx, watchCancel := context.WithCancel(context.Background())
	wg.Add(1)

	resp, err := s.WatchEvent(watchCtx, &api.WatchEventRequest{Peer: &api.WatchEventRequest_Peer{}})
	require.NoError(t, err, "failed to start watch event")

	go func() {
		for {
			select {
			case <-watchCtx.Done():
				return
			default:
				r, err := resp.Recv()
				assert.NoError(t, err, "failed to receive watch event response")

				if peer := r.GetPeer(); peer != nil {
					if peer.Type == api.WatchEventResponse_PeerEvent_TYPE_STATE && peer.Peer.State.SessionState == state {
						remoteCaps, err := apiutil.UnmarshalCapabilities(peer.Peer.GetState().GetRemoteCap())
						if err != nil {
							t.Errorf("failed to unmarshal remote capabilities: %v", err)
						}
						for _, rf := range expectedFamilies {
							found := false
							for _, cap := range remoteCaps {
								if cap.Code() == bgp.BGP_CAP_MULTIPROTOCOL && cap.(*bgp.CapMultiProtocol).CapValue == rf {
									found = true
									break
								}
							}
							if !found {
								return
							}
						}
						watchCancel()
						wg.Done()
					}
				}
			}
		}
	}()
	return wg
}

func GRPCwaitActive(t *testing.T, s api.GoBgpServiceClient) *sync.WaitGroup {
	return GRPCwaitState(t, s, api.PeerState_SESSION_STATE_ACTIVE)
}

func GRPCwaitEstablished(t *testing.T, s api.GoBgpServiceClient, rfs ...bgp.Family) *sync.WaitGroup {
	return GRPCwaitState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, rfs...)
}

func TestGRPCWatchEvent(t *testing.T) {
	assert := assert.New(t)

	socketName, err := os.MkdirTemp("", "gobgp-grpc-test-*")
	assert.NoError(err)
	t.Cleanup(func() {
		_ = os.RemoveAll(socketName)
	})
	socketAddr := "unix://" + socketName + "/gobgp.sock"

	s := NewBgpServer(GrpcListenAddress(socketAddr))
	go s.Serve()
	defer s.Stop()

	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	waitGRPCSocket(t, socketAddr)

	conn, err := grpc.NewClient(socketAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	assert.NoError(err)
	client := api.NewGoBgpServiceClient(conn)

	peer1 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: peer1})
	assert.NoError(err)

	d1 := &api.DefinedSet{
		DefinedType: api.DefinedType_DEFINED_TYPE_PREFIX,
		Name:        "d1",
		Prefixes: []*api.Prefix{
			{
				IpPrefix:      "10.1.0.0/24",
				MaskLengthMax: new(uint32(24)),
				MaskLengthMin: new(uint32(24)),
			},
		},
	}
	s1 := &api.Statement{
		Name: "s1",
		Conditions: &api.Conditions{
			PrefixSet: &api.MatchSet{
				Name: "d1",
				Type: api.MatchSet_TYPE_ANY,
			},
		},
		Actions: &api.Actions{
			RouteAction: api.RouteAction_ROUTE_ACTION_REJECT,
		},
	}
	err = s.AddDefinedSet(context.Background(), &api.AddDefinedSetRequest{DefinedSet: d1})
	assert.NoError(err)
	p1 := &api.Policy{
		Name:       "p1",
		Statements: []*api.Statement{s1},
	}
	err = s.AddPolicy(context.Background(), &api.AddPolicyRequest{Policy: p1})
	assert.NoError(err)
	err = s.AddPolicyAssignment(context.Background(), &api.AddPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			Policies:      []*api.Policy{p1},
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
		},
	})
	assert.NoError(err)

	t2 := NewBgpServer()
	go t2.Serve()
	err = t2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer t2.StopBgp(context.Background(), &api.StopBgpRequest{})

	family := &api.Family{
		Afi:  api.Family_AFI_IP,
		Safi: api.Family_SAFI_UNICAST,
	}

	nlri1 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.1.0.0",
		PrefixLen: 24,
	}}}

	attrs := []*api.Attribute{
		{
			Attr: &api.Attribute_Origin{Origin: &api.OriginAttribute{
				Origin: 0,
			}},
		},
		{
			Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{
				NextHop: "10.0.0.1",
			}},
		},
	}

	_, err = t2.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{
			mustApi2apiutilPath(&api.Path{
				Family: family,
				Nlri:   nlri1,
				Pattrs: attrs,
			}),
		},
	})

	assert.NoError(err)

	nlri2 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.2.0.0",
		PrefixLen: 24,
	}}}
	_, err = t2.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{
			mustApi2apiutilPath(&api.Path{
				Family: family,
				Nlri:   nlri2,
				Pattrs: attrs,
			}),
		},
	})

	assert.NoError(err)

	peer2 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(1)),
		},
		Transport: &api.Transport{
			RemotePort: new(uint32(10179)),
		},
		Timers: &api.Timers{
			Config: &api.TimersConfig{
				ConnectRetry:           new(uint64(1)),
				IdleHoldTimeAfterReset: new(uint64(1)),
			},
		},
		AfiSafis: []*api.AfiSafi{
			{
				Config: &api.AfiSafiConfig{
					Family: &api.Family{
						Afi:  api.Family_AFI_IP,
						Safi: api.Family_SAFI_UNICAST,
					},
				},
			},
			{
				Config: &api.AfiSafiConfig{
					Family: &api.Family{
						Afi:  api.Family_AFI_IP6,
						Safi: api.Family_SAFI_UNICAST,
					},
				},
			},
		},
	}

	t.Log("wait for peer1 to be established")
	establishedWg := GRPCwaitEstablished(t, client, bgp.RF_IPv4_UC, bgp.RF_IPv6_UC)
	t.Log("wait for peer1 to be established done")

	err = t2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: peer2})
	assert.NoError(err)
	t.Log("t2 add peer done")

	establishedWg.Wait()
	t.Log("t2 peer established done")

	count := 0
	tableCh := make(chan any)
	watchCtx, watchCancel := context.WithCancel(context.Background())
	resp, err := client.WatchEvent(watchCtx, &api.WatchEventRequest{
		Table: &api.WatchEventRequest_Table{
			Filters: []*api.WatchEventRequest_Table_Filter{
				{
					Type:        api.WatchEventRequest_Table_Filter_TYPE_ADJIN,
					PeerAddress: "127.0.0.1",
					Init:        true,
				},
			},
		},
	})
	assert.NoError(err, "failed to start watch event")

	go func() {
		for {
			select {
			case <-watchCtx.Done():
				return
			default:
				r, err := resp.Recv()
				assert.NoError(err, "failed to receive watch event response")
				t := r.Event.(*api.WatchEventResponse_Table)
				count += len(t.Table.Paths)
				if count == 2 {
					watchCancel()
					close(tableCh)
				}
			}
		}
	}()
	assert.NoError(err)
	<-tableCh

	assert.Equal(2, count)
}

func TestGRPCAddPathUpdatesUUIDMap(t *testing.T) {
	assert := assert.New(t)

	socketName, err := os.MkdirTemp("", "gobgp-grpc-test-*")
	assert.NoError(err)
	t.Cleanup(func() {
		_ = os.RemoveAll(socketName)
	})
	socketAddr := "unix://" + socketName + "/gobgp.sock"

	s := NewBgpServer(GrpcListenAddress(socketAddr))
	go s.Serve()
	defer s.Stop()

	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	if err != nil {
		return
	}
	waitGRPCSocket(t, socketAddr)

	conn, err := grpc.NewClient(socketAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	assert.NoError(err)
	if err != nil {
		return
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	client := api.NewGoBgpServiceClient(conn)

	prefix, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	assert.NoError(err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	assert.NoError(err)
	origin := bgp.NewPathAttributeOrigin(0)

	path := &api.Path{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_UNICAST,
		},
		Nlri:   nlri(prefix),
		Pattrs: attrs([]bgp.PathAttributeInterface{origin, nh}),
	}

	resp, err := client.AddPath(context.Background(), &api.AddPathRequest{
		Path: path,
	})
	assert.NoError(err)
	if err != nil {
		return
	}

	id, err := uuid.FromBytes(resp.Uuid)
	assert.NoError(err)
	assert.Len(s.uuidMap.paths, 1)
	assert.Contains(s.uuidMap.paths, id)
}

// AddPathStream selects the table with vrf_id. An empty vrf_id means the
// global table.
func TestAddPathStreamVrfID(t *testing.T) {
	socketDir, err := os.MkdirTemp("", "gobgp-grpc-test-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(socketDir)
	})
	socketAddr := "unix://" + socketDir + "/gobgp.sock"

	s := NewBgpServer(GrpcListenAddress(socketAddr))
	go s.Serve()
	defer s.Stop()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(65000)), RouterId: new("1.1.1.1"), ListenPort: new(int32(-1))},
	}))
	addVrf(t, s, "vrf1", "65000:100", []string{"65000:200"}, []string{"65000:200"}, 1)
	waitGRPCSocket(t, socketAddr)

	conn, err := grpc.NewClient(socketAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
	})
	client := api.NewGoBgpServiceClient(conn)

	add := func(vrfID, prefix string) error {
		stream, err := client.AddPathStream(context.Background())
		require.NoError(t, err)
		require.NoError(t, stream.Send(&api.AddPathStreamRequest{
			VrfId: vrfID,
			Paths: []*api.Path{contextTestPath(t, prefix)},
		}))
		_, err = stream.CloseAndRecv()
		return err
	}
	list := func(family bgp.Family) []string {
		var prefixes []string
		require.NoError(t, s.ListPath(apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_GLOBAL,
			Family:    family,
		}, func(prefix bgp.NLRI, _ []*apiutil.Path) {
			prefixes = append(prefixes, prefix.String())
		}))
		return prefixes
	}

	require.NoError(t, add("", "10.10.0.0/24"))
	require.NoError(t, add("vrf1", "10.20.0.0/24"))
	require.ErrorContains(t, add("unknown", "10.30.0.0/24"), "vrf unknown not found")

	// A path of a VRF is a VPN path in the global table.
	require.Equal(t, []string{"10.10.0.0/24"}, list(bgp.RF_IPv4_UC))
	require.Equal(t, []string{"65000:100:10.20.0.0/24"}, list(bgp.RF_IPv4_VPN))
}

// A FlowSpec route has no next hop. AddPath (apiutil2Path) and AddPathStream
// (api2Path) must both accept it.
func TestApi2PathFlowSpecWithoutNexthop(t *testing.T) {
	prefix4, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)
	prefix6, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64"))
	require.NoError(t, err)
	rd, err := bgp.ParseRouteDistinguisher("100:100")
	require.NoError(t, err)

	fs4, err := bgp.NewFlowSpecUnicast(bgp.RF_FS_IPv4_UC, []bgp.FlowSpecComponentInterface{bgp.NewFlowSpecDestinationPrefix(prefix4)})
	require.NoError(t, err)
	fs6, err := bgp.NewFlowSpecUnicast(bgp.RF_FS_IPv6_UC, []bgp.FlowSpecComponentInterface{bgp.NewFlowSpecDestinationPrefix6(prefix6, 0)})
	require.NoError(t, err)
	fs4vpn, err := bgp.NewFlowSpecVPN(bgp.RF_FS_IPv4_VPN, rd, []bgp.FlowSpecComponentInterface{bgp.NewFlowSpecDestinationPrefix(prefix4)})
	require.NoError(t, err)

	tests := []struct {
		name   string
		family bgp.Family
		nlri   bgp.NLRI
	}{
		{"ipv4 flowspec", bgp.RF_FS_IPv4_UC, fs4},
		{"ipv6 flowspec", bgp.RF_FS_IPv6_UC, fs6},
		{"ipv4 flowspec vpn", bgp.RF_FS_IPv4_VPN, fs4vpn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mpreach, err := bgp.NewPathAttributeMpReachNLRI(tt.family, []bgp.PathNLRI{{NLRI: tt.nlri}})
			require.NoError(t, err)
			path := &api.Path{
				Family: apiutil.ToApiFamily(tt.family.Afi(), tt.family.Safi()),
				Nlri:   nlri(tt.nlri),
				Pattrs: attrs([]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), mpreach}),
			}

			p, err := api2Path(path, false)
			require.NoError(t, err, "api2Path")
			assert.Equal(t, tt.family, p.GetFamily())
			assert.False(t, p.GetNexthop().IsValid())

			p, err = apiutil2Path(mustApi2apiutilPath(path), false)
			require.NoError(t, err, "apiutil2Path")
			assert.Equal(t, tt.family, p.GetFamily())
			assert.False(t, p.GetNexthop().IsValid())
		})
	}
}

// AddPath (apiutil2Path) and AddPathStream (api2Path) take the source
// address of a path from neighbor_ip, and take its timestamp from age, or
// use the current time when age is not set.
func TestApi2PathSourceAndAge(t *testing.T) {
	prefix, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	newPath := func() *api.Path {
		return &api.Path{
			Family: apiutil.ToApiFamily(bgp.AFI_IP, bgp.SAFI_UNICAST),
			Nlri:   nlri(prefix),
			Pattrs: attrs([]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh}),
		}
	}

	for _, conv := range []struct {
		name string
		fn   func(*api.Path) (*table.Path, error)
	}{
		{"apiutil2Path", func(p *api.Path) (*table.Path, error) { return apiutil2Path(mustApi2apiutilPath(p), false) }},
		{"api2Path", func(p *api.Path) (*table.Path, error) { return api2Path(p, false) }},
	} {
		t.Run(conv.name, func(t *testing.T) {
			age := time.Unix(1700000000, 0)
			path := newPath()
			path.SourceAsn = 65001
			path.SourceId = "10.0.0.2"
			path.NeighborIp = "10.0.0.3"
			path.Age = tspb.New(age)
			p, err := conv.fn(path)
			require.NoError(t, err)
			assert.Equal(t, netip.MustParseAddr("10.0.0.3"), p.GetSource().Address)
			assert.False(t, p.IsLocal())
			assert.Equal(t, age, p.GetTimestamp())

			before := time.Now().Truncate(time.Second)
			p, err = conv.fn(newPath())
			require.NoError(t, err)
			assert.True(t, p.IsLocal())
			assert.False(t, p.GetTimestamp().Before(before), "timestamp %s", p.GetTimestamp())
		})
	}
}

func TestToOcAttributeComparison(t *testing.T) {
	tests := []struct {
		in   api.Comparison
		want oc.AttributeComparison
	}{
		{api.Comparison_COMPARISON_EQ, oc.ATTRIBUTE_COMPARISON_EQ},
		{api.Comparison_COMPARISON_GE, oc.ATTRIBUTE_COMPARISON_GE},
		{api.Comparison_COMPARISON_LE, oc.ATTRIBUTE_COMPARISON_LE},
	}
	for _, tt := range tests {
		if got := toOcAttributeComparison(tt.in); got != tt.want {
			t.Fatalf("toOcAttributeComparison(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestNewAsPathLengthConditionFromApiStruct(t *testing.T) {
	tests := []struct {
		inType api.Comparison
		inVal  uint32
		wantOp string
	}{
		{api.Comparison_COMPARISON_EQ, 1, "="},
		{api.Comparison_COMPARISON_GE, 2, ">="},
		{api.Comparison_COMPARISON_LE, 3, "<="},
	}
	for _, tt := range tests {
		cond, err := newAsPathLengthConditionFromApiStruct(&api.AsPathLength{Type: tt.inType, Length: tt.inVal})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cond == nil {
			t.Fatalf("condition is nil")
		}
		got := cond.String()
		if got[:len(tt.wantOp)] != tt.wantOp {
			t.Fatalf("operator mismatch: got %q want prefix %q", got, tt.wantOp)
		}
	}
}

func TestNewCommunityCountConditionFromApiStruct(t *testing.T) {
	tests := []struct {
		inType api.Comparison
		inVal  uint32
		wantOp string
	}{
		{api.Comparison_COMPARISON_EQ, 10, "="},
		{api.Comparison_COMPARISON_GE, 20, ">="},
		{api.Comparison_COMPARISON_LE, 30, "<="},
	}
	for _, tt := range tests {
		cond, err := newCommunityCountConditionFromApiStruct(&api.CommunityCount{Type: tt.inType, Count: tt.inVal})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cond == nil {
			t.Fatalf("condition is nil")
		}
		got := cond.String()
		if got[:len(tt.wantOp)] != tt.wantOp {
			t.Fatalf("operator mismatch: got %q want prefix %q", got, tt.wantOp)
		}
	}
}

func TestNewConfigPrefixFromAPIStruct(t *testing.T) {
	c, err := newConfigPrefixFromAPIStruct(&api.Prefix{IpPrefix: "10.1.2.3/24", MaskLengthMin: new(uint32(24)), MaskLengthMax: new(uint32(24))})
	assert.NoError(t, err)
	assert.Equal(t, "10.1.2.3/24", c.IpPrefix.String())
	assert.Equal(t, "", c.GetRtcPrefix())
	assert.Equal(t, "24..24", c.GetMasklengthRange())

	// rtc-prefix is canonicalized (dotted AS -> asplain, /0 -> 0:0:0/0).
	c, err = newConfigPrefixFromAPIStruct(&api.Prefix{RtcPrefix: "100.1000:65000:100/80", MaskLengthMin: new(uint32(80)), MaskLengthMax: new(uint32(80))})
	assert.NoError(t, err)
	assert.Equal(t, "6554600:65000:100/80", c.GetRtcPrefix())
	assert.False(t, c.IpPrefix.IsValid())

	// A length-less rtc-prefix is accepted on input and canonicalized to /96.
	c, err = newConfigPrefixFromAPIStruct(&api.Prefix{RtcPrefix: "65000:65000:100", MaskLengthMin: new(uint32(96)), MaskLengthMax: new(uint32(96))})
	assert.NoError(t, err)
	assert.Equal(t, "65000:65000:100/96", c.GetRtcPrefix())

	// /0 wildcard (RTC default-route) keeps the caller's mask range.
	c, err = newConfigPrefixFromAPIStruct(&api.Prefix{RtcPrefix: "0:0:0/0", MaskLengthMin: new(uint32(0)), MaskLengthMax: new(uint32(96))})
	assert.NoError(t, err)
	assert.Equal(t, "0:0:0/0", c.GetRtcPrefix())
	assert.False(t, c.IpPrefix.IsValid())
	assert.Equal(t, "0..96", c.GetMasklengthRange())
	c, err = newConfigPrefixFromAPIStruct(&api.Prefix{RtcPrefix: "0:0/0", MaskLengthMin: new(uint32(0)), MaskLengthMax: new(uint32(0))})
	assert.NoError(t, err)
	assert.Equal(t, "0:0:0/0", c.GetRtcPrefix())

	_, err = newConfigPrefixFromAPIStruct(&api.Prefix{IpPrefix: "10.0.0.0/8", RtcPrefix: "65000:65000:100/96"})
	assert.NotNil(t, err)
	_, err = newConfigPrefixFromAPIStruct(&api.Prefix{})
	assert.NotNil(t, err)
	_, err = newConfigPrefixFromAPIStruct(&api.Prefix{RtcPrefix: "65000:65000"})
	assert.NotNil(t, err)
}

func TestPrefixFromAPIStructMaskLength(t *testing.T) {
	ip := func(prefix string, lower, upper *uint32) *api.Prefix {
		return &api.Prefix{IpPrefix: prefix, MaskLengthMin: lower, MaskLengthMax: upper}
	}
	rtc := func(prefix string, lower, upper *uint32) *api.Prefix {
		return &api.Prefix{RtcPrefix: prefix, MaskLengthMin: lower, MaskLengthMax: upper}
	}
	n := func(v uint32) *uint32 { return &v }
	tests := []struct {
		name string
		in   *api.Prefix
		want string
	}{
		{"unset", ip("10.0.0.0/8", nil, nil), "8..8"},
		{"only max", ip("10.0.0.0/8", nil, n(24)), "8..24"},
		{"only min", ip("10.0.0.0/8", n(0), nil), "0..8"},
		{"both", ip("10.0.0.0/8", n(16), n(24)), "16..24"},
		{"zero", ip("0.0.0.0/0", n(0), n(0)), "0..0"},
		{"ipv6", ip("2001:db8::/32", nil, n(128)), "32..128"},
		{"rtc unset", rtc("65000:65000:100/96", nil, nil), "96..96"},
		{"rtc only max", rtc("0:0:0/0", nil, n(96)), "0..96"},
		{"min larger than the prefix length", ip("10.0.0.0/8", n(16), nil), ""},
		{"min larger than max", ip("10.0.0.0/8", n(24), n(16)), ""},
		{"large ipv4", ip("10.0.0.0/8", nil, n(33)), ""},
		{"large ipv6", ip("2001:db8::/32", nil, n(129)), ""},
		{"large rtc", rtc("65000:65000:100/96", nil, n(97)), ""},
		{"more than 8 bits", ip("10.0.0.0/8", nil, n(256+24)), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := newPrefixFromApiStruct(tt.in)
			c, cerr := newConfigPrefixFromAPIStruct(tt.in)
			if tt.want == "" {
				assert.ErrorContains(t, err, "invalid mask length range")
				assert.ErrorContains(t, cerr, "invalid mask length range")
				return
			}
			require.NoError(t, err)
			require.NoError(t, cerr)
			assert.Equal(t, tt.want, fmt.Sprintf("%d..%d", p.MasklengthRangeMin, p.MasklengthRangeMax))
			assert.Equal(t, tt.want, c.GetMasklengthRange())
		})
	}
}

func TestNewPrefixFromApiStructRTC(t *testing.T) {
	p, err := newPrefixFromApiStruct(&api.Prefix{RtcPrefix: "65000:65000:100/96", MaskLengthMin: new(uint32(96)), MaskLengthMax: new(uint32(96))})
	assert.NoError(t, err)
	assert.Equal(t, bgp.RF_RTC_UC, p.AddressFamily)
	assert.Equal(t, uint8(96), p.MasklengthRangeMin)
	assert.Equal(t, uint8(96), p.MasklengthRangeMax)
	assert.Equal(t, "65000:65000:100/96", p.PrefixString())

	// /0 wildcard maps to ::/0 and matches any RTC NLRI.
	p, err = newPrefixFromApiStruct(&api.Prefix{RtcPrefix: "0:0:0/0", MaskLengthMin: new(uint32(0)), MaskLengthMax: new(uint32(96))})
	assert.NoError(t, err)
	assert.Equal(t, bgp.RF_RTC_UC, p.AddressFamily)
	assert.Equal(t, uint8(0), p.MasklengthRangeMin)
	assert.Equal(t, uint8(96), p.MasklengthRangeMax)
	assert.Equal(t, "::/0", p.Prefix.String())
	assert.Equal(t, "0:0:0/0", p.PrefixString())
	full, err := newPrefixFromApiStruct(&api.Prefix{RtcPrefix: "65000:65000:100/96", MaskLengthMin: new(uint32(96)), MaskLengthMax: new(uint32(96))})
	assert.NoError(t, err)
	assert.True(t, p.Prefix.Contains(full.Prefix.Addr()))
}

func TestNewNexthopActionFromApiStruct(t *testing.T) {
	tests := []struct {
		in   *api.NexthopAction
		want string
	}{
		{&api.NexthopAction{Self: true}, "self"},
		{&api.NexthopAction{Unchanged: true}, "unchanged"},
		{&api.NexthopAction{PeerAddress: true}, "peer-address"},
		{&api.NexthopAction{Address: "192.0.2.1"}, "192.0.2.1"},
		{&api.NexthopAction{Address: "self"}, "self"},
	}
	for _, tt := range tests {
		a, err := newNexthopActionFromApiStruct(tt.in)
		require.NoError(t, err)
		assert.Equal(t, tt.want, a.String())
	}

	// Only one option can be applied, so a combination is rejected
	// instead of silently dropping all but one of them.
	for _, in := range []*api.NexthopAction{
		{Self: true, Unchanged: true},
		{Self: true, PeerAddress: true},
		{Unchanged: true, PeerAddress: true},
		{Self: true, Address: "192.0.2.1"},
		{Unchanged: true, Address: "192.0.2.1"},
		{PeerAddress: true, Address: "192.0.2.1"},
	} {
		_, err := newNexthopActionFromApiStruct(in)
		assert.Error(t, err, "%v", in)
	}
}

func TestNewNeighborSetFromApiStructZone(t *testing.T) {
	ds, err := newDefinedSetFromApiStruct(&api.DefinedSet{
		DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
		Name:        "ns1",
		List:        []string{"10.0.0.1/32", "fe80::1%eth0", "fe80::2%eth1/128"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.1/32", "fe80::1%eth0/128", "fe80::2%eth1/128"}, ds.List())

	_, err = newDefinedSetFromApiStruct(&api.DefinedSet{
		DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
		Name:        "ns1",
		List:        []string{"2001:db8::1%eth0"},
	})
	assert.Error(t, err)
}

// A peer event for a session that has not come up carries no router ID. The
// field must be an empty string, not the zero netip.Addr's "invalid IP" text.
func TestGRPCWatchEventPeerUnsetAddresses(t *testing.T) {
	dir, err := os.MkdirTemp("", "gobgp-grpc-test-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	socketAddr := "unix://" + dir + "/gobgp.sock"

	s := NewBgpServer(GrpcListenAddress(socketAddr))
	go s.Serve()
	defer s.Stop()

	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	waitGRPCSocket(t, socketAddr)

	conn, err := grpc.NewClient(socketAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	client := api.NewGoBgpServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.WatchEvent(ctx, &api.WatchEventRequest{Peer: &api.WatchEventRequest_Peer{}})
	require.NoError(t, err)

	// 192.0.2.1 is TEST-NET-1, so the session never comes up and the peer
	// has no remote router ID.
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
		Conf: &api.PeerConf{NeighborAddress: new("192.0.2.1"), PeerAsn: new(uint32(65001)), Description: new("test peer")},
	}})
	require.NoError(t, err)

	for {
		r, err := stream.Recv()
		require.NoError(t, err)
		p := r.GetPeer()
		if p == nil || p.Peer.GetConf().GetNeighborAddress() != "192.0.2.1" {
			continue
		}
		assert.Equal(t, "", p.Peer.GetState().GetRouterId(), "state.router_id")
		assert.Equal(t, "test peer", p.Peer.GetConf().GetDescription(), "conf.description")
		assert.NotEqual(t, api.PeerState_SESSION_STATE_ESTABLISHED, p.Peer.GetState().GetSessionState())
		return
	}
}

// ListStatement must report the type of every set-community action as it was
// given. The oc option and the API enum use different numbers, so a cast
// between them is off by one.
func TestGRPCListStatementCommunityActionType(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	types := []api.CommunityAction_Type{
		api.CommunityAction_TYPE_ADD,
		api.CommunityAction_TYPE_REMOVE,
		api.CommunityAction_TYPE_REPLACE,
	}
	for _, typ := range types {
		t.Run(typ.String(), func(t *testing.T) {
			name := "st-" + typ.String()
			err := s.AddStatement(context.Background(), &api.AddStatementRequest{
				Statement: &api.Statement{
					Name: name,
					Actions: &api.Actions{
						RouteAction:    api.RouteAction_ROUTE_ACTION_ACCEPT,
						Community:      &api.CommunityAction{Type: typ, Communities: []string{"65100:10"}},
						ExtCommunity:   &api.CommunityAction{Type: typ, Communities: []string{"rt:65100:10"}},
						LargeCommunity: &api.CommunityAction{Type: typ, Communities: []string{"65100:10:20"}},
					},
				},
			})
			require.NoError(t, err)

			var listed []*api.Statement
			err = s.ListStatement(context.Background(), &api.ListStatementRequest{Name: name}, func(st *api.Statement) {
				listed = append(listed, st)
			})
			require.NoError(t, err)
			require.Len(t, listed, 1)
			actions := listed[0].GetActions()
			assert.Equal(t, typ, actions.GetCommunity().GetType(), "community")
			assert.Equal(t, typ, actions.GetExtCommunity().GetType(), "ext-community")
			assert.Equal(t, typ, actions.GetLargeCommunity().GetType(), "large-community")
		})
	}
}

// A set-community action must reject a community that is not
// <0..65535>:<0..65535> instead of storing a different one.
func TestGRPCAddStatementInvalidCommunity(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	for i, c := range []string{"70000:1", "65000:70000", "65000:1:2"} {
		t.Run(c, func(t *testing.T) {
			name := fmt.Sprintf("st%d", i)
			err := s.AddStatement(context.Background(), &api.AddStatementRequest{
				Statement: &api.Statement{
					Name: name,
					Actions: &api.Actions{
						RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT,
						Community:   &api.CommunityAction{Type: api.CommunityAction_TYPE_ADD, Communities: []string{c}},
					},
				},
			})
			if err == nil {
				err = s.ListStatement(context.Background(), &api.ListStatementRequest{Name: name}, func(st *api.Statement) {
					t.Errorf("%q was accepted as %v", c, st.GetActions().GetCommunity().GetCommunities())
				})
				require.NoError(t, err)
			}
		})
	}
}

// ListPolicy and ListStatement must describe the same statement the same way.
// They used to have a converter each, and the two drifted apart.
func TestGRPCListPolicyAndListStatementAgree(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	ctx := context.Background()
	err := s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	defer s.StopBgp(ctx, &api.StopBgpRequest{})

	sets := []*api.DefinedSet{
		{DefinedType: api.DefinedType_DEFINED_TYPE_PREFIX, Name: "ps1", Prefixes: []*api.Prefix{{IpPrefix: "10.0.0.0/8", MaskLengthMin: new(uint32(8)), MaskLengthMax: new(uint32(32))}}},
		{DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR, Name: "ns1", List: []string{"10.0.0.1/32"}},
		{DefinedType: api.DefinedType_DEFINED_TYPE_AS_PATH, Name: "as1", List: []string{"^65100"}},
		{DefinedType: api.DefinedType_DEFINED_TYPE_COMMUNITY, Name: "cs1", List: []string{"65100:10"}},
		{DefinedType: api.DefinedType_DEFINED_TYPE_EXT_COMMUNITY, Name: "es1", List: []string{"rt:65100:10"}},
		{DefinedType: api.DefinedType_DEFINED_TYPE_LARGE_COMMUNITY, Name: "ls1", List: []string{"65100:10:20"}},
	}
	for _, ds := range sets {
		require.NoError(t, s.AddDefinedSet(ctx, &api.AddDefinedSetRequest{DefinedSet: ds}))
	}

	statements := []*api.Statement{
		{
			// Every condition and every action at once.
			Name: "full",
			Conditions: &api.Conditions{
				PrefixSet:         &api.MatchSet{Type: api.MatchSet_TYPE_ANY, Name: "ps1"},
				NeighborSet:       &api.MatchSet{Type: api.MatchSet_TYPE_INVERT, Name: "ns1"},
				AsPathLength:      &api.AsPathLength{Length: 5, Type: api.Comparison_COMPARISON_GE},
				AsPathSet:         &api.MatchSet{Type: api.MatchSet_TYPE_ALL, Name: "as1"},
				CommunitySet:      &api.MatchSet{Type: api.MatchSet_TYPE_ALL, Name: "cs1"},
				ExtCommunitySet:   &api.MatchSet{Type: api.MatchSet_TYPE_ANY, Name: "es1"},
				LargeCommunitySet: &api.MatchSet{Type: api.MatchSet_TYPE_INVERT, Name: "ls1"},
				RpkiResult:        api.ValidationState_VALIDATION_STATE_VALID,
				RouteType:         api.Conditions_ROUTE_TYPE_EXTERNAL,
				NextHopInList:     []string{"10.0.0.1"},
				AfiSafiIn:         []*api.Family{{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}},
				CommunityCount:    &api.CommunityCount{Count: 3, Type: api.Comparison_COMPARISON_LE},
				Origin:            api.OriginType_ORIGIN_TYPE_EGP,
				LocalPrefEq:       &api.LocalPrefEq{Value: 111},
				MedEq:             &api.MedEq{Value: 222},
			},
			Actions: &api.Actions{
				RouteAction:    api.RouteAction_ROUTE_ACTION_ACCEPT,
				Community:      &api.CommunityAction{Type: api.CommunityAction_TYPE_ADD, Communities: []string{"65100:10"}},
				Med:            &api.MedAction{Type: api.MedAction_TYPE_MOD, Value: -50},
				AsPrepend:      &api.AsPrependAction{Asn: 65100, Repeat: 3},
				ExtCommunity:   &api.CommunityAction{Type: api.CommunityAction_TYPE_REMOVE, Communities: []string{"rt:65100:10"}},
				Nexthop:        &api.NexthopAction{Self: true},
				LocalPref:      &api.LocalPrefAction{Value: 444},
				LargeCommunity: &api.CommunityAction{Type: api.CommunityAction_TYPE_REPLACE, Communities: []string{"65100:10:20"}},
				OriginAction:   &api.OriginAction{Origin: api.OriginType_ORIGIN_TYPE_INCOMPLETE},
			},
		},
		{
			// A replace with no communities clears them. It is an action,
			// not the absence of one.
			Name: "empty-replace",
			Actions: &api.Actions{
				RouteAction: api.RouteAction_ROUTE_ACTION_REJECT,
				Community:   &api.CommunityAction{Type: api.CommunityAction_TYPE_REPLACE},
			},
		},
	}
	err = s.AddPolicy(ctx, &api.AddPolicyRequest{
		Policy: &api.Policy{Name: "p1", Statements: statements},
	})
	require.NoError(t, err)

	var policies []*api.Policy
	err = s.ListPolicy(ctx, &api.ListPolicyRequest{Name: "p1"}, func(p *api.Policy) {
		policies = append(policies, p)
	})
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Statements, len(statements))

	for _, want := range policies[0].Statements {
		var got []*api.Statement
		err = s.ListStatement(ctx, &api.ListStatementRequest{Name: want.Name}, func(st *api.Statement) {
			got = append(got, st)
		})
		require.NoError(t, err)
		require.Len(t, got, 1, want.Name)
		if !proto.Equal(want, got[0]) {
			t.Errorf("statement %s differs\nListPolicy:    %v\nListStatement: %v",
				want.Name, want, got[0])
		}
	}

	// The clearing action must survive, not be reported as no action at all.
	for _, st := range policies[0].Statements {
		if st.Name == "empty-replace" {
			assert.Equal(t, api.CommunityAction_TYPE_REPLACE, st.GetActions().GetCommunity().GetType())
		}
	}
}

func TestNewStatementFromApiStructZeroValues(t *testing.T) {
	st, err := newStatementFromApiStruct(&api.Statement{
		Name: "s",
		Conditions: &api.Conditions{
			MedEq:       &api.MedEq{Value: 0},
			LocalPrefEq: &api.LocalPrefEq{Value: 0},
		},
		Actions: &api.Actions{LocalPref: &api.LocalPrefAction{Value: 0}},
	})
	require.NoError(t, err)
	assert.Len(t, st.Conditions, 2)
	assert.Len(t, st.ModActions, 1)

	got := table.ToStatementApi(st.ToConfig())
	assert.NotNil(t, got.Conditions.MedEq)
	assert.NotNil(t, got.Conditions.LocalPrefEq)
	assert.NotNil(t, got.Actions.LocalPref)
}

func TestNewAsPathPrependActionFromApiStructRange(t *testing.T) {
	_, err := newAsPathPrependActionFromApiStruct(&api.AsPrependAction{Asn: 65001, Repeat: 255})
	require.NoError(t, err)
	_, err = newAsPathPrependActionFromApiStruct(&api.AsPrependAction{Asn: 65001, Repeat: 256})
	assert.ErrorContains(t, err, "repeat is out of range")
}

// watchTableEvents starts a WatchEvent whose consumer is held until release is
// closed, so that the events are read well after they are queued. It returns
// what the consumer received.
func watchTableEvents(t *testing.T, s *BgpServer, filters []*api.WatchEventRequest_Table_Filter, release <-chan struct{}) <-chan watchedTableEvent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ch := make(chan watchedTableEvent, 64)
	// watchEvent registers the watcher and returns, with a status that says
	// the watch started.
	err := (&server{bgpServer: s, shared: s.shared}).watchEvent(ctx, &api.WatchEventRequest{
		Table: &api.WatchEventRequest_Table{Filters: filters},
	}, func(resp *api.WatchEventResponse, _ time.Time) {
		select {
		case <-release:
		case <-ctx.Done():
			return
		}
		ch <- watchedTableEvent{table: resp.GetTable(), readAt: time.Now()}
	})
	require.Equal(t, codes.OK, status.Code(err))
	return ch
}

type watchedTableEvent struct {
	table  *api.WatchEventResponse_TableEvent
	readAt time.Time
}

func startWatchTestServer(t *testing.T) *BgpServer {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(1)), RouterId: new("1.1.1.1"), ListenPort: new(int32(-1))},
	}))
	return s
}

func addWatchTestPath(t *testing.T, s *BgpServer, prefix string) {
	t.Helper()
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: bgp.RF_IPv4_UC,
		Nlri:   nlri,
		Attrs:  []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh},
	}}})
	require.NoError(t, err)
}

// A consumer of WatchEvent tells how late it reads from the timestamp of a
// table event, so it has to be the time the event was queued for the watcher,
// whatever the type of the event and whatever time the event itself carries.
func TestGRPCWatchEventTableTimestampIsQueueTime(t *testing.T) {
	s := startWatchTestServer(t)
	release := make(chan struct{})
	ch := watchTableEvents(t, s, []*api.WatchEventRequest_Table_Filter{
		{Type: api.WatchEventRequest_Table_Filter_TYPE_BEST},
		{Type: api.WatchEventRequest_Table_Filter_TYPE_ADJIN},
		{Type: api.WatchEventRequest_Table_Filter_TYPE_POST_POLICY},
		{Type: api.WatchEventRequest_Table_Filter_TYPE_EOR},
	}, release)

	// The events the server queues carry times of their own: the receipt of
	// the UPDATE, the time of the path, or none. Make them all older than the
	// queueing.
	old := time.Now().Add(-time.Hour)
	peer := &table.PeerInfo{
		AS:      65001,
		Address: netip.MustParseAddr("192.0.2.2"),
		ID:      netip.MustParseAddr("192.0.2.2"),
		LocalID: netip.MustParseAddr("1.1.1.1"),
	}
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.2"))
	require.NoError(t, err)
	newPath := func(prefix string) []*table.Path {
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
		require.NoError(t, err)
		return []*table.Path{table.NewPath(bgp.RF_IPv4_UC, peer, bgp.PathNLRI{NLRI: nlri}, false,
			[]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh}, old)}
	}

	queuedAfter := time.Now()
	addWatchTestPath(t, s, "10.1.0.0/24") // best path
	s.notifyWatcher(watchEventTypePreUpdate, &watchEventUpdate{
		Timestamp: old, PeerAS: peer.AS, PeerAddress: peer.Address, PeerID: peer.ID,
		PathList: newPath("10.2.0.0/24"),
	})
	s.notifyWatcher(watchEventTypePostUpdate, &watchEventUpdate{
		Timestamp: old, PeerAS: peer.AS, PeerAddress: peer.Address, PeerID: peer.ID,
		PostPolicy: true, PathList: newPath("10.3.0.0/24"),
	})
	s.notifyWatcher(watchEventTypeEor, &watchEventEor{
		Family: bgp.RF_IPv4_UC, PeerInfo: peer, // no time at all
	})
	queuedBefore := time.Now()

	// Read well after the events were queued.
	time.Sleep(300 * time.Millisecond)
	close(release)

	seen := make(map[string]bool)
	deadline := time.After(5 * time.Second)
	for len(seen) < 4 {
		select {
		case r := <-ch:
			require.NotEmpty(t, r.table.Paths)
			require.NotNil(t, r.table.Timestamp, "a table event carries a timestamp")
			require.NoError(t, r.table.Timestamp.CheckValid())
			ts := r.table.Timestamp.AsTime()
			key := r.table.Paths[0].String()
			require.False(t, ts.Before(queuedAfter), "queued before it was: %s, event %s", ts, key)
			require.False(t, ts.After(queuedBefore), "queued after the last was queued, so not the queue time: %s, event %s", ts, key)
			require.GreaterOrEqual(t, r.readAt.Sub(ts), 250*time.Millisecond, "the timestamp is the read time: event %s", key)
			seen[key] = true
		case <-deadline:
			t.Fatalf("got %d of 4 events", len(seen))
		}
	}
}

// The events that dump the table when a watch starts are queued at that time,
// and carry it like the others.
func TestGRPCWatchEventInitTimestamp(t *testing.T) {
	s := startWatchTestServer(t)
	addWatchTestPath(t, s, "10.1.0.0/24")
	time.Sleep(1100 * time.Millisecond) // the path is older than the watch by more than its resolution

	release := make(chan struct{})
	queuedAfter := time.Now()
	ch := watchTableEvents(t, s, []*api.WatchEventRequest_Table_Filter{
		{Type: api.WatchEventRequest_Table_Filter_TYPE_BEST, Init: true},
		{Type: api.WatchEventRequest_Table_Filter_TYPE_POST_POLICY, Init: true},
	}, release)
	queuedBefore := time.Now()
	time.Sleep(300 * time.Millisecond)
	close(release)

	// The best path dump, the post-policy dump and its end-of-RIB marker.
	for range 3 {
		select {
		case r := <-ch:
			require.NotNil(t, r.table.Timestamp, "an init dump message carries a timestamp")
			require.NoError(t, r.table.Timestamp.CheckValid())
			ts := r.table.Timestamp.AsTime()
			require.False(t, ts.Before(queuedAfter), "queued before the watch started: %s", ts)
			require.False(t, ts.After(queuedBefore), "queued after the watch started: %s", ts)
		case <-time.After(5 * time.Second):
			t.Fatal("no table event")
		}
	}
}

// Peer disconnect details must survive the native-to-gRPC WatchEvent adapter.
func TestGRPCWatchEventPeerDisconnectReason(t *testing.T) {
	s := startWatchTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	nativeEvents := make(chan apiutil.PeerState, 1)
	require.NoError(t, s.WatchEvent(ctx, WatchEventMessageCallbacks{
		OnPeerUpdate: func(peer *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
			if peer.Type == apiutil.PEER_EVENT_INIT || peer.Type == apiutil.PEER_EVENT_STATE {
				nativeEvents <- peer.Peer.State
			}
		},
	}, WatchPeer()))
	grpcEvents := make(chan *api.PeerState, 1)
	err := (&server{bgpServer: s, shared: s.shared}).watchEvent(ctx,
		&api.WatchEventRequest{Peer: &api.WatchEventRequest_Peer{}},
		func(resp *api.WatchEventResponse, _ time.Time) {
			peer := resp.GetPeer()
			if peer.GetType() == api.WatchEventResponse_PeerEvent_TYPE_INIT || peer.GetType() == api.WatchEventResponse_PeerEvent_TYPE_STATE {
				grpcEvents <- peer.GetPeer().GetState()
			}
		})
	require.Equal(t, codes.OK, status.Code(err))

	for _, tc := range []struct {
		name    string
		event   watchEventPeer
		reason  api.PeerState_DisconnectReason
		message string
	}{
		{
			name: "hold timer expired",
			event: watchEventPeer{
				Type: apiutil.PEER_EVENT_STATE, State: bgp.BGP_FSM_IDLE,
				StateReason: newfsmStateReason(fsmHoldTimerExpired, nil, nil),
			},
			reason: api.PeerState_DISCONNECT_REASON_HOLD_TIMER_EXPIRED, message: "hold-timer-expired",
		},
		{
			name: "graceful restart",
			event: watchEventPeer{
				Type: apiutil.PEER_EVENT_STATE, State: bgp.BGP_FSM_IDLE, Graceful: true,
				StateReason: newfsmStateReason(fsmReadFailed, nil, nil),
			},
			reason: api.PeerState_DISCONNECT_REASON_GRACEFUL_RESTART, message: "graceful-restart",
		},
		{
			name:   "init without reason",
			event:  watchEventPeer{Type: apiutil.PEER_EVENT_INIT, State: bgp.BGP_FSM_IDLE},
			reason: api.PeerState_DISCONNECT_REASON_UNSPECIFIED,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.notifyWatcher(watchEventTypePeerState, &tc.event)
			var native apiutil.PeerState
			select {
			case native = <-nativeEvents:
			case <-ctx.Done():
				t.Fatal("timeout waiting for native peer event")
			}
			assert.Equal(t, tc.reason, native.DisconnectReason)
			assert.Equal(t, tc.message, native.DisconnectMessage)
			select {
			case state := <-grpcEvents:
				assert.Equal(t, native.DisconnectReason, state.GetDisconnectReason())
				assert.Equal(t, native.DisconnectMessage, state.GetDisconnectMessage())
			case <-ctx.Done():
				t.Fatal("timeout waiting for gRPC peer event")
			}
		})
	}
}

// A labeled-unicast or VPN path added through the API with host bits set in
// its prefix is stored under the masked prefix, as the same NLRI received
// from a peer is. A path added later with the masked prefix replaces it,
// and a lookup by the masked prefix finds it.
func TestAddPathMasksLabeledPrefix(t *testing.T) {
	s := startContextServer(t)
	g := &server{bgpServer: s, shared: s.shared}
	ctx := context.Background()
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh}
	rd := bgp.NewRouteDistinguisherTwoOctetAS(65000, 1)

	lu, err := bgp.NewLabeledIPAddrPrefix(netip.MustParsePrefix("10.20.1.0/24"), *bgp.NewMPLSLabelStack(100))
	require.NoError(t, err)
	vpn, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.20.1.0/24"), *bgp.NewMPLSLabelStack(100), rd)
	require.NoError(t, err)

	for _, tc := range []struct {
		family    bgp.Family
		nlri      bgp.NLRI
		setPrefix func(*api.NLRI, string)
		lookups   []*api.TableLookupPrefix
	}{
		{bgp.RF_IPv4_MPLS, lu, func(n *api.NLRI, a string) { n.GetLabeledPrefix().Prefix = a }, []*api.TableLookupPrefix{
			{Prefix: "10.20.1.0/24"},
			{Prefix: "10.20.1.5"},
			{Prefix: "10.20.0.0/16", Type: api.TableLookupPrefix_TYPE_LONGER},
		}},
		{bgp.RF_IPv4_VPN, vpn, func(n *api.NLRI, a string) { n.GetLabeledVpnIpPrefix().Prefix = a }, []*api.TableLookupPrefix{
			{Prefix: "10.20.1.0/24", Rd: "65000:1"},
			{Prefix: "10.20.1.0/24"},
		}},
	} {
		f := &api.Family{Afi: api.Family_Afi(tc.family.Afi()), Safi: api.Family_Safi(tc.family.Safi())}
		// The same prefix, first with host bits set, then masked.
		for _, addr := range []string{"10.20.1.5", "10.20.1.0"} {
			p, err := apiutil.NewPath(tc.family, tc.nlri, false, attrs, time.Now())
			require.NoError(t, err)
			tc.setPrefix(p.Nlri, addr)
			_, err = g.AddPath(ctx, &api.AddPathRequest{Path: p})
			require.NoError(t, err)
		}

		list := func(prefixes ...*api.TableLookupPrefix) []*api.Destination {
			var out []*api.Destination
			require.NoError(t, g.listPath(ctx, &api.ListPathRequest{
				TableType: api.TableType_TABLE_TYPE_GLOBAL,
				Family:    f,
				Prefixes:  prefixes,
			}, func(d *api.Destination) { out = append(out, d) }))
			return out
		}
		dsts := list()
		require.Len(t, dsts, 1, tc.family)
		require.Contains(t, dsts[0].Prefix, "10.20.1.0/24", tc.family)
		require.Len(t, dsts[0].Paths, 1, tc.family)

		for _, l := range tc.lookups {
			require.Len(t, list(l), 1, "%s rd %q", tc.family, l.Rd)
		}
	}
}

func TestGRPCWatchEventInvalidPeerAddress(t *testing.T) {
	socketName, err := os.MkdirTemp("", "gobgp-grpc-test-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(socketName)
	})
	socketAddr := "unix://" + socketName + "/gobgp.sock"

	s := NewBgpServer(GrpcListenAddress(socketAddr))
	go s.Serve()
	defer s.Stop()

	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)

	conn, err := grpc.NewClient(socketAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	client := api.NewGoBgpServiceClient(conn)

	for _, typ := range []api.WatchEventRequest_Table_Filter_Type{
		api.WatchEventRequest_Table_Filter_TYPE_ADJIN,
		api.WatchEventRequest_Table_Filter_TYPE_POST_POLICY,
	} {
		t.Run(typ.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := client.WatchEvent(ctx, &api.WatchEventRequest{
				Table: &api.WatchEventRequest_Table{
					Filters: []*api.WatchEventRequest_Table_Filter{
						{Type: typ, PeerAddress: "peer.example"},
					},
				},
			})
			require.NoError(t, err)
			_, err = stream.Recv()
			require.Equal(t, codes.InvalidArgument, status.Code(err), "err = %v", err)
		})
	}

	// The server must still work.
	_, err = client.GetBgp(context.Background(), &api.GetBgpRequest{})
	require.NoError(t, err)
}

// setOptionalFields sets every optional field of the message and its
// submessages. An IP address gets a valid address, and other fields get zero.
func setOptionalFields(m protoreflect.Message) {
	fds := m.Descriptor().Fields()
	for i := range fds.Len() {
		fd := fds.Get(i)
		switch {
		case fd.IsList():
			for j := range m.Get(fd).List().Len() {
				if fd.Message() != nil {
					setOptionalFields(m.Get(fd).List().Get(j).Message())
				}
			}
		case fd.Message() != nil:
			if m.Has(fd) {
				setOptionalFields(m.Get(fd).Message())
			}
		case fd.HasOptionalKeyword():
			v := fd.Default()
			switch fd.Name() {
			case "neighbor_address", "local_address", "route_reflector_cluster_id", "router_id":
				v = protoreflect.ValueOfString("192.0.2.1")
			}
			m.Set(fd, v)
		}
	}
}

// optionalFields returns the optional fields of the message and its
// submessages. The value tells if the field is set.
func optionalFields(m protoreflect.Message) map[string]bool {
	fields := map[string]bool{}
	var walk func(protoreflect.Message)
	walk = func(m protoreflect.Message) {
		fds := m.Descriptor().Fields()
		for i := range fds.Len() {
			fd := fds.Get(i)
			switch {
			case fd.IsList():
				for j := range m.Get(fd).List().Len() {
					if fd.Message() != nil {
						walk(m.Get(fd).List().Get(j).Message())
					}
				}
			case fd.Message() != nil:
				if m.Has(fd) {
					walk(m.Get(fd).Message())
				}
			case fd.HasOptionalKeyword():
				fields[string(fd.Parent().Name())+"."+string(fd.Name())] = m.Has(fd)
			}
		}
	}
	walk(m)
	return fields
}

// An unset field stays unset, and a field set to zero stays set, when an API
// message is converted to the configuration and back.
func TestOptionalFieldsRoundTrip(t *testing.T) {
	afiSafis := func() []*api.AfiSafi {
		return []*api.AfiSafi{{
			Config:                   &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}},
			MpGracefulRestart:        &api.MpGracefulRestart{Config: &api.MpGracefulRestartConfig{}},
			ApplyPolicy:              &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{}, ExportPolicy: &api.PeerPolicy{}},
			PrefixLimits:             &api.PrefixLimit{},
			RouteTargetMembership:    &api.RouteTargetMembership{Config: &api.RouteTargetMembershipConfig{}},
			LongLivedGracefulRestart: &api.LongLivedGracefulRestart{Config: &api.LongLivedGracefulRestartConfig{}},
			AddPaths:                 &api.AddPaths{Config: &api.AddPathsConfig{}},
		}}
	}
	tests := []struct {
		name string
		msg  func() proto.Message
		conv func(proto.Message) (proto.Message, error)
		// The server does not return these fields.
		notReturned []string
	}{
		{
			name: "peer",
			msg: func() proto.Message {
				return &api.Peer{
					ApplyPolicy:     &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{}, ExportPolicy: &api.PeerPolicy{}},
					Conf:            &api.PeerConf{},
					EbgpMultihop:    &api.EbgpMultihop{},
					Timers:          &api.Timers{Config: &api.TimersConfig{}},
					Transport:       &api.Transport{},
					RouteServer:     &api.RouteServer{},
					RouteReflector:  &api.RouteReflector{},
					GracefulRestart: &api.GracefulRestart{},
					AfiSafis:        afiSafis(),
					TtlSecurity:     &api.TtlSecurity{},
					Bfd:             &api.BfdPeerConfig{},
					TcpAo:           &api.TcpAoPeerConfig{},
				}
			},
			conv: func(m proto.Message) (proto.Message, error) {
				c, err := newNeighborFromAPIStruct(m.(*api.Peer))
				if err != nil {
					return nil, err
				}
				return oc.NewPeerFromConfigStruct(c), nil
			},
			notReturned: []string{
				"PeerConf.send_community",
				"Transport.mtu_discovery", "Transport.remote_address",
				"GracefulRestart.stale_routes_time", "GracefulRestart.mode",
				// This is the cluster ID in use. It is in the state.
				"RouteReflector.route_reflector_cluster_id",
			},
		},
		{
			name: "peer group",
			msg: func() proto.Message {
				return &api.PeerGroup{
					ApplyPolicy:     &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{}, ExportPolicy: &api.PeerPolicy{}},
					Conf:            &api.PeerGroupConf{},
					EbgpMultihop:    &api.EbgpMultihop{},
					Timers:          &api.Timers{Config: &api.TimersConfig{}},
					Transport:       &api.Transport{},
					RouteServer:     &api.RouteServer{},
					RouteReflector:  &api.RouteReflector{},
					GracefulRestart: &api.GracefulRestart{},
					AfiSafis:        afiSafis(),
					TtlSecurity:     &api.TtlSecurity{},
					Bfd:             &api.BfdPeerConfig{},
					TcpAo:           &api.TcpAoPeerConfig{},
				}
			},
			conv: func(m proto.Message) (proto.Message, error) {
				c, err := newPeerGroupFromAPIStruct(m.(*api.PeerGroup))
				if err != nil {
					return nil, err
				}
				return oc.NewPeerGroupFromConfigStruct(c), nil
			},
			notReturned: []string{
				"PeerGroupConf.send_community",
				"Transport.mtu_discovery", "Transport.remote_address",
				"GracefulRestart.stale_routes_time", "GracefulRestart.mode",
				"PeerGroupConf.type",
			},
		},
		{
			name: "global",
			msg: func() proto.Message {
				return &api.Global{
					RouteSelectionOptions: &api.RouteSelectionOptionsConfig{},
					DefaultRouteDistance:  &api.DefaultRouteDistance{},
					Confederation:         &api.Confederation{},
					GracefulRestart:       &api.GracefulRestart{},
				}
			},
			conv: func(m proto.Message) (proto.Message, error) {
				c, err := newGlobalFromAPIStruct(m.(*api.Global))
				if err != nil {
					return nil, err
				}
				return oc.NewGlobalFromConfigStruct(c), nil
			},
			notReturned: []string{"GracefulRestart.mode"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.conv(tt.msg())
			require.NoError(t, err)
			for name, set := range optionalFields(got.ProtoReflect()) {
				assert.False(t, set, name)
			}

			in := tt.msg()
			setOptionalFields(in.ProtoReflect())
			got, err = tt.conv(in)
			require.NoError(t, err)
			fields := optionalFields(got.ProtoReflect())
			for name := range optionalFields(in.ProtoReflect()) {
				assert.Equal(t, !slices.Contains(tt.notReturned, name), fields[name], name)
			}
		})
	}
}

func TestInvalidAddressFromAPIStruct(t *testing.T) {
	for _, addr := range []string{"", "host"} {
		for name, peer := range map[string]*api.Peer{
			"neighbor_address":           {Conf: &api.PeerConf{NeighborAddress: &addr}},
			"local_address":              {Transport: &api.Transport{LocalAddress: &addr}},
			"route_reflector_cluster_id": {RouteReflector: &api.RouteReflector{RouteReflectorClusterId: &addr}},
		} {
			_, err := newNeighborFromAPIStruct(peer)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.ErrorContains(t, err, name)
		}
		_, err := newPeerGroupFromAPIStruct(&api.PeerGroup{Transport: &api.Transport{LocalAddress: &addr}})
		assert.ErrorContains(t, err, "local_address")
	}
}

// The configuration does not change if the caller changes the message later.
func TestConfigDoesNotShareAPIFields(t *testing.T) {
	asn, hold := uint32(65001), uint64(30)
	c, err := newNeighborFromAPIStruct(&api.Peer{
		Conf:   &api.PeerConf{PeerAsn: &asn},
		Timers: &api.Timers{Config: &api.TimersConfig{HoldTime: &hold}},
	})
	require.NoError(t, err)
	asn, hold = 65002, 60
	assert.Equal(t, uint32(65001), c.Config.GetPeerAs())
	assert.Equal(t, float64(30), c.Timers.Config.GetHoldTime())

	p := oc.NewPeerFromConfigStruct(c)
	*p.Conf.PeerAsn = 65003
	assert.Equal(t, uint32(65001), c.Config.GetPeerAs())
}

// A dynamic neighbor gets its configuration only from the peer group that the
// server received through the API.
func TestDynamicPeerGroupFields(t *testing.T) {
	pg, err := newPeerGroupFromAPIStruct(oc.NewPeerGroupFromConfigStruct(&oc.PeerGroup{
		Config: oc.PeerGroupConfig{
			PeerGroupName:   new("g"),
			PeerAs:          new(uint32(65001)),
			RemovePrivateAs: new(oc.REMOVE_PRIVATE_AS_OPTION_ALL),
		},
		Timers:    oc.Timers{Config: oc.TimersConfig{MinimumAdvertisementInterval: new(float64(5))}},
		Transport: oc.Transport{Config: oc.TransportConfig{LocalPort: new(uint16(1179))}},
	}))
	require.NoError(t, err)

	g := &oc.Global{Config: oc.GlobalConfig{As: new(uint32(65000)), RouterId: netip.MustParseAddr("192.0.2.254")}}
	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p := newDynamicPeer(g, "192.0.2.1", pg, rib, table.NewRoutingPolicy(logger), logger)
	require.NotNil(t, p)
	conf := p.fsm.pConf.ReadCopy()
	assert.Equal(t, oc.REMOVE_PRIVATE_AS_OPTION_ALL, conf.State.RemovePrivateAs)
	assert.Equal(t, float64(5), conf.Timers.Config.GetMinimumAdvertisementInterval())
	assert.Equal(t, uint16(1179), conf.Transport.Config.GetLocalPort())
}
