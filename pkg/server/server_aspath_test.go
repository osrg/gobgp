package server

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
)

func newASPathTestPeer(t *testing.T, localAS, remoteAS uint32) (*BgpServer, *peer) {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{Global: &api.Global{
		Asn: new(localAS), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1)),
	}}))
	p := newPeerandInfo(t, localAS, remoteAS, "192.0.2.1", s.globalRib)
	p.policy = s.policy
	p.fsm.gConf.Config.RouterId = netip.MustParseAddr("192.0.2.254")
	require.NoError(t, s.mgmtOperation(func() error {
		s.neighborMap[netip.MustParseAddr(p.ID())] = p
		return nil
	}, true))
	t.Cleanup(func() {
		require.NoError(t, s.mgmtOperation(func() error {
			delete(s.neighborMap, netip.MustParseAddr(p.ID()))
			return nil
		}, false))
		cleanInfiniteChannel(p.fsm.outgoingCh)
		s.Stop()
	})
	return s, p
}

func asPathTestPath(t *testing.T, p *peer, prefix string, id uint32, asns ...uint32) *table.Path {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)
	family := bgp.RF_IPv4_UC
	nextHop := netip.MustParseAddr("192.0.2.1")
	if nlri.Prefix.Addr().Is6() {
		family = bgp.RF_IPv6_UC
		nextHop = netip.MustParseAddr("2001:db8::1")
	}
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, asns)}),
	}
	if family == bgp.RF_IPv4_UC {
		nh, err := bgp.NewPathAttributeNextHop(nextHop)
		require.NoError(t, err)
		attrs = append(attrs, nh)
	} else {
		mp, err := bgp.NewPathAttributeMpReachNLRI(family, []bgp.PathNLRI{{NLRI: nlri, ID: id}}, nextHop)
		require.NoError(t, err)
		attrs = append(attrs, mp)
	}
	return table.NewPath(family, p.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri, ID: id}, false, attrs, time.Now())
}

func asPathTestUpdate(t *testing.T, path *table.Path) *bgp.BGPMessage {
	t.Helper()
	nlri := []bgp.PathNLRI{{NLRI: path.GetNlri(), ID: path.RemoteID()}}
	if path.GetFamily() == bgp.RF_IPv4_UC {
		if path.IsWithdraw {
			return bgp.NewBGPUpdateMessage(nlri, nil, nil)
		}
		return bgp.NewBGPUpdateMessage(nil, path.GetFullPathAttrs(), nlri)
	}
	if path.IsWithdraw {
		mp, err := bgp.NewPathAttributeMpUnreachNLRI(path.GetFamily(), nlri)
		require.NoError(t, err)
		return bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{mp}, nil)
	}
	return bgp.NewBGPUpdateMessage(nil, path.GetFullPathAttrs(), nil)
}

func TestSoftResetInReevaluatesASPathOptions(t *testing.T) {
	for _, prefix := range []string{"10.0.0.0/24", "2001:db8:1::/48"} {
		t.Run(prefix, func(t *testing.T) {
			s, p := newASPathTestPeer(t, 65000, 65001)
			loop := asPathTestPath(t, p, prefix, 11, 65001, 65000)
			valid := asPathTestPath(t, p, prefix, 22, 65001)
			family := loop.GetFamily()
			p.adjRibIn = table.NewAdjRib(logger, []bgp.Family{family})
			p.fsm.lock.Lock()
			conf := p.fsm.pConf.ReadCopy()
			conf.AfiSafis = []oc.AfiSafi{{State: oc.AfiSafiState{Family: family}}}
			p.fsm.pConf.Update(&conf)
			p.fsm.lock.Unlock()
			require.NoError(t, s.mgmtOperation(func() error {
				for _, path := range []*table.Path{loop, valid} {
					accepted, withdrawals, _, limit := p.handleUpdate(&fsmMsg{MsgData: asPathTestUpdate(t, path), timestamp: time.Now()}, nil)
					assert.False(t, limit)
					s.propagateUpdate(p, append(accepted, withdrawals...))
				}
				return nil
			}, true))
			check := func(want int) {
				t.Helper()
				require.NoError(t, s.mgmtOperation(func() error {
					assert.Equal(t, 2, p.adjRibIn.Count([]bgp.Family{family}))
					assert.Equal(t, want, p.adjRibIn.Accepted([]bgp.Family{family}))
					assert.Len(t, s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{family}), want)
					return nil
				}, true))
			}
			check(1)
			for _, allow := range []uint8{1, 1, 0, 0, 255, 0} {
				p.fsm.lock.Lock()
				conf := p.fsm.pConf.ReadCopy()
				conf.AsPathOptions.Config.AllowOwnAs = new(allow)
				p.fsm.pConf.Update(&conf)
				p.fsm.lock.Unlock()
				require.NoError(t, s.SoftResetPeer(context.Background(), &api.SoftResetPeerRequest{
					Address: p.ID(), Direction: api.SoftResetPeerRequest_DIRECTION_IN,
				}))
				want := 1
				if allow > 0 {
					want = 2
				}
				check(want)
			}
			// Removing one Add-Path route must leave the other path intact.
			require.NoError(t, s.mgmtOperation(func() error {
				paths, _, _, _ := p.handleUpdate(&fsmMsg{MsgData: asPathTestUpdate(t, valid.Clone(true)), timestamp: time.Now()}, nil)
				if !assert.Len(t, paths, 1) {
					return nil
				}
				assert.True(t, paths[0].IsWithdraw)
				s.propagateUpdate(p, paths)
				remaining := p.adjRibIn.PathList([]bgp.Family{family}, false)
				if !assert.Len(t, remaining, 1) {
					return nil
				}
				assert.Equal(t, uint32(11), remaining[0].RemoteID())
				assert.True(t, remaining[0].IsRejected())
				assert.Empty(t, s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{family}))
				return nil
			}, true))
		})
	}
}

func TestSoftResetInPreservesLoopChecksAndImportPolicy(t *testing.T) {
	s, p := newASPathTestPeer(t, 65000, 65000)
	p.fsm.gConf.Confederation.Config.Enabled = new(true)
	p.fsm.gConf.Confederation.Config.Identifier = new(uint32(65100))
	originator, err := bgp.NewPathAttributeOriginatorId(p.fsm.gConf.Config.RouterId)
	require.NoError(t, err)
	paths := []*table.Path{
		asPathTestPath(t, p, "10.0.0.0/24", 0, 65000),
		asPathTestPath(t, p, "10.0.1.0/24", 0, 65100, 65100),
		asPathTestPath(t, p, "10.0.2.0/24", 0, 65000),
		asPathTestPath(t, p, "10.0.3.0/24", 0, 65001),
	}
	for _, i := range []int{2, 3} {
		paths[i] = table.NewPath(paths[i].GetFamily(), p.peerInfo.Load(), bgp.PathNLRI{NLRI: paths[i].GetNlri()}, false, append(paths[i].GetFullPathAttrs(), originator), time.Now())
	}
	require.NoError(t, s.mgmtOperation(func() error {
		for _, path := range paths {
			accepted, _, _, _ := p.handleUpdate(&fsmMsg{MsgData: asPathTestUpdate(t, path), timestamp: time.Now()}, nil)
			assert.Empty(t, accepted)
		}
		return nil
	}, true))
	setImport := func(action api.RouteAction) {
		t.Helper()
		require.NoError(t, s.SetPolicyAssignment(context.Background(), &api.SetPolicyAssignmentRequest{
			Assignment: &api.PolicyAssignment{Name: table.GLOBAL_RIB_NAME, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT, DefaultAction: new(action)},
		}))
	}
	setImport(api.RouteAction_ROUTE_ACTION_REJECT)
	p.fsm.lock.Lock()
	conf := p.fsm.pConf.ReadCopy()
	conf.AsPathOptions.Config.AllowOwnAs = new(uint8(1))
	p.fsm.pConf.Update(&conf)
	p.fsm.lock.Unlock()
	reset := func() {
		t.Helper()
		require.NoError(t, s.SoftResetPeer(context.Background(), &api.SoftResetPeerRequest{Address: p.ID(), Direction: api.SoftResetPeerRequest_DIRECTION_IN}))
	}
	reset()
	require.NoError(t, s.mgmtOperation(func() error {
		assert.Equal(t, 1, p.adjRibIn.Accepted([]bgp.Family{bgp.RF_IPv4_UC}))
		assert.Empty(t, s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_IPv4_UC}))
		return nil
	}, true))
	setImport(api.RouteAction_ROUTE_ACTION_ACCEPT)
	reset()
	require.NoError(t, s.mgmtOperation(func() error {
		installed := s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_IPv4_UC})
		if !assert.Len(t, installed, 1) {
			return nil
		}
		assert.Equal(t, "10.0.0.0/24", installed[0].GetPrefix())
		// Treat-as-withdraw retains attributes; loop checks must not consume it.
		withdrawals, _, _, _ := p.handleUpdate(&fsmMsg{MsgData: asPathTestUpdate(t, paths[2]), timestamp: time.Now(), handling: bgp.ERROR_HANDLING_TREAT_AS_WITHDRAW}, nil)
		if !assert.Len(t, withdrawals, 1) {
			return nil
		}
		assert.True(t, withdrawals[0].IsWithdraw)
		return nil
	}, true))
}

func TestSoftResetInWithdrawsASLoopFromDownstream(t *testing.T) {
	s, p := newASPathTestPeer(t, 65000, 65001)
	downstream := newPeerandInfo(t, 65000, 65002, "192.0.2.2", s.globalRib)
	downstream.policy = s.policy
	downstream.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
	downstream.fsm.familyMap.Store(map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_NONE})
	path := asPathTestPath(t, p, "10.0.0.0/24", 0, 65001, 65000)
	path.SetRejected(true)
	require.NoError(t, s.mgmtOperation(func() error {
		s.neighborMap[netip.MustParseAddr(downstream.ID())] = downstream
		p.adjRibIn.Update([]*table.Path{path})
		return nil
	}, true))
	t.Cleanup(func() {
		require.NoError(t, s.mgmtOperation(func() error {
			delete(s.neighborMap, netip.MustParseAddr(downstream.ID()))
			return nil
		}, false))
		cleanInfiniteChannel(downstream.fsm.outgoingCh)
	})
	for _, allow := range []uint8{1, 0} {
		p.fsm.lock.Lock()
		conf := p.fsm.pConf.ReadCopy()
		conf.AsPathOptions.Config.AllowOwnAs = new(allow)
		p.fsm.pConf.Update(&conf)
		p.fsm.lock.Unlock()
		require.NoError(t, s.SoftResetPeer(context.Background(), &api.SoftResetPeerRequest{
			Address: p.ID(), Direction: api.SoftResetPeerRequest_DIRECTION_IN,
		}))
		select {
		case outgoing := <-downstream.fsm.outgoingCh.Out():
			msg := outgoing.(*fsmOutgoingMsg)
			require.Len(t, msg.Paths, 1)
			assert.Equal(t, path.GetPrefix(), msg.Paths[0].GetPrefix())
			assert.Equal(t, allow == 0, msg.Paths[0].IsWithdraw)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for downstream AS path update")
		}
	}
}

func TestUpdatePeerASPathOptions(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: new(uint32(65000)), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1))}}))
	t.Cleanup(s.Stop)
	p := &api.Peer{Conf: &api.PeerConf{NeighborAddress: new("192.0.2.1"), PeerAsn: new(uint32(65001)), AdminDown: new(true)}}
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: p}))
	var original *peer
	require.NoError(t, s.mgmtOperation(func() error {
		original = s.neighborMap[netip.MustParseAddr(p.Conf.GetNeighborAddress())]
		return nil
	}, true))
	for _, options := range []oc.AsPathOptionsConfig{
		{AllowOwnAs: new(uint8(1))},
		{AllowOwnAs: new(uint8(1)), ReplacePeerAs: new(true)},
		{AllowOwnAs: new(uint8(1)), ReplacePeerAs: new(true), AllowAsPathLoopLocal: new(true)},
		{},
		{},
	} {
		p.Conf.AllowOwnAsn = new(uint32(options.GetAllowOwnAs()))
		p.Conf.ReplacePeerAsn = new(options.GetReplacePeerAs())
		p.Conf.AllowAspathLoopLocal = new(options.GetAllowAsPathLoopLocal())
		err := s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: p})
		require.NoError(t, err)
		require.NoError(t, s.ListPeer(ctx, &api.ListPeerRequest{Address: p.Conf.GetNeighborAddress()}, func(got *api.Peer) {
			assert.Equal(t, p.Conf.GetAllowOwnAsn(), got.Conf.GetAllowOwnAsn())
			assert.Equal(t, p.Conf.GetReplacePeerAsn(), got.Conf.GetReplacePeerAsn())
			assert.Equal(t, p.Conf.GetAllowAspathLoopLocal(), got.Conf.GetAllowAspathLoopLocal())
		}))
		require.NoError(t, s.mgmtOperation(func() error {
			current := s.neighborMap[netip.MustParseAddr(p.Conf.GetNeighborAddress())]
			assert.Same(t, original, current, "AS path options must not recreate the peer")
			c := current.fsm.pConf.ReadOnly()
			assert.True(t, oc.EqualValue(&options, &c.AsPathOptions.Config))
			assert.Equal(t, oc.AsPathOptionsState{
				AllowOwnAs:           options.GetAllowOwnAs(),
				ReplacePeerAs:        options.GetReplacePeerAs(),
				AllowAsPathLoopLocal: options.GetAllowAsPathLoopLocal(),
			}, c.AsPathOptions.State)
			return nil
		}, true))
	}
}

func TestSoftResetInAfterRepeatedASLoopUpdate(t *testing.T) {
	for _, addPath := range []bool{false, true} {
		name := "single-path"
		if addPath {
			name = "add-path"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s := NewBgpServer()
			go s.Serve()
			require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: new(uint32(65000)), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1))}}))
			t.Cleanup(s.Stop)
			input := &api.Peer{Conf: &api.PeerConf{NeighborAddress: new("192.0.2.81"), PeerAsn: new(uint32(65001)), AdminDown: new(true), AllowOwnAsn: new(uint32(1))}}
			require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: input}))
			var p *peer
			require.NoError(t, s.mgmtOperation(func() error {
				p = s.neighborMap[netip.MustParseAddr(input.Conf.GetNeighborAddress())]
				return nil
			}, true))
			loop := asPathTestPath(t, p, "10.81.0.0/24", 11, 65001, 65000)
			deliver := func(path *table.Path) {
				t.Helper()
				require.NoError(t, s.mgmtOperation(func() error {
					accepted, withdrawals, _, limit := p.handleUpdate(&fsmMsg{MsgData: asPathTestUpdate(t, path), timestamp: time.Now()}, nil)
					assert.False(t, limit)
					s.propagateUpdate(p, append(accepted, withdrawals...))
					return nil
				}, true))
			}
			globalIDs := func() []uint32 {
				t.Helper()
				var ids []uint32
				require.NoError(t, s.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_GLOBAL, Family: bgp.RF_IPv4_UC}, func(_ bgp.NLRI, paths []*apiutil.Path) {
					for _, path := range paths {
						ids = append(ids, path.RemoteID)
					}
				}))
				return ids
			}
			deliver(loop)
			want := []uint32{}
			if addPath {
				deliver(asPathTestPath(t, p, "10.81.0.0/24", 22, 65001))
				want = append(want, 22)
			}
			require.Len(t, globalIDs(), 1+len(want))
			input.Conf.AllowOwnAsn = new(uint32(0))
			err := s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: input})
			require.NoError(t, err)
			// A repeated UPDATE can mark the cache rejected before the caller resets IN.
			deliver(loop)
			for range 2 {
				require.NoError(t, s.SoftResetPeer(ctx, &api.SoftResetPeerRequest{Address: input.Conf.GetNeighborAddress(), Direction: api.SoftResetPeerRequest_DIRECTION_IN}))
				assert.ElementsMatch(t, want, globalIDs())
				require.NoError(t, s.mgmtOperation(func() error {
					assert.Same(t, p, s.neighborMap[netip.MustParseAddr(input.Conf.GetNeighborAddress())])
					families := []bgp.Family{bgp.RF_IPv4_UC}
					assert.Equal(t, 1+len(want), p.adjRibIn.Count(families))
					assert.Equal(t, len(want), p.adjRibIn.Accepted(families))
					return nil
				}, true))
			}
		})
	}
}

func TestSoftResetInASPathCacheHistoryIsBounded(t *testing.T) {
	s, p := newASPathTestPeer(t, 65000, 65001)
	path := asPathTestPath(t, p, "10.83.0.0/24", 0, 65001, 65000)
	path.SetRejected(true)
	require.NoError(t, s.mgmtOperation(func() error {
		p.adjRibIn.Update([]*table.Path{path})
		return nil
	}, true))
	depths := []int{0}
	for step := range 8 {
		allow := uint8((step + 1) % 2)
		p.fsm.lock.Lock()
		conf := p.fsm.pConf.ReadCopy()
		conf.AsPathOptions.Config.AllowOwnAs = new(allow)
		p.fsm.pConf.Update(&conf)
		p.fsm.lock.Unlock()
		require.NoError(t, s.SoftResetPeer(context.Background(), &api.SoftResetPeerRequest{Address: p.ID(), Direction: api.SoftResetPeerRequest_DIRECTION_IN}))
		require.NoError(t, s.mgmtOperation(func() error {
			cached := p.adjRibIn.PathList([]bgp.Family{bgp.RF_IPv4_UC}, false)
			if !assert.Len(t, cached, 1) {
				return nil
			}
			assert.Equal(t, int(allow), p.adjRibIn.Accepted([]bgp.Family{bgp.RF_IPv4_UC}))
			// Inspect private ancestry without adding a public API for this test.
			depth := 0
			for v := reflect.ValueOf(cached[0]).Elem().FieldByName("parent"); !v.IsNil() && depth < 16; v = v.Elem().FieldByName("parent") {
				depth++
			}
			depths = append(depths, depth)
			assert.Zero(t, depth, "admission changes must not retain old cached paths")
			return nil
		}, true))
	}
	t.Logf("parent depth after 0..8 admission changes: %v", depths)
}

func TestDetectsLoopChecksLocalASAndGlobalAS(t *testing.T) {
	const (
		globalAS = 65000
		localAS  = 65100
		confedID = 65200
		remoteAS = 65001
		otherAS  = 65002
	)
	tests := []struct {
		name       string
		localAS    uint32
		confed     bool
		allowOwnAS uint8
		asPath     []uint32
		want       bool
	}{
		{"no override, no own AS", globalAS, false, 0, []uint32{remoteAS, otherAS}, false},
		{"no override, global AS", globalAS, false, 0, []uint32{remoteAS, globalAS}, true},
		{"no override, global AS allowed", globalAS, false, 1, []uint32{remoteAS, globalAS}, false},
		{"override, no own AS", localAS, false, 0, []uint32{remoteAS, otherAS}, false},
		{"override, local AS", localAS, false, 0, []uint32{remoteAS, localAS}, true},
		{"override, global AS", localAS, false, 0, []uint32{remoteAS, globalAS}, true},
		{"override, global AS allowed", localAS, false, 1, []uint32{remoteAS, globalAS}, false},
		{"override, each AS within the limit", localAS, false, 1, []uint32{remoteAS, localAS, globalAS}, false},
		{"override, global AS over the limit", localAS, false, 1, []uint32{remoteAS, globalAS, globalAS}, true},
		{"confederation, no own AS", confedID, true, 0, []uint32{remoteAS, otherAS}, false},
		{"confederation, identifier", confedID, true, 0, []uint32{remoteAS, confedID}, true},
		{"confederation, member AS", confedID, true, 0, []uint32{remoteAS, globalAS}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, p := newASPathTestPeer(t, globalAS, remoteAS)
			p.fsm.lock.Lock()
			p.fsm.gConf.Confederation.Config.Enabled = new(tt.confed)
			p.fsm.gConf.Confederation.Config.Identifier = new(uint32(confedID))
			conf := p.fsm.pConf.ReadCopy()
			conf.Config.LocalAs = new(tt.localAS)
			conf.AsPathOptions.Config.AllowOwnAs = new(tt.allowOwnAS)
			p.fsm.pConf.Update(&conf)
			p.fsm.lock.Unlock()

			path := asPathTestPath(t, p, "10.0.0.0/24", 0, tt.asPath...)
			assert.Equal(t, tt.want, p.detectsLoop(path, p.loopCheckGlobals(nil)))
		})
	}
}
