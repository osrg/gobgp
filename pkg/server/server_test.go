// Copyright (C) 2016-2021 Nippon Telegraph and Telephone Corporation.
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
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
)

var logger = slog.Default()

func TestWatchPostUpdateWithLocalRoute(t *testing.T) {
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

	// Add local path (no PeerInfo)
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
	path, _ := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, attrs, time.Now())

	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
	require.NoError(t, err)

	// Calling watch with initPostUpdate=true and a peerAddress filter.
	// This will traverse the global RIB, encounter the local path with no PeerInfo,
	// and apply the postUpdateFilter. It should not panic.
	_, err = s.watch(WatchPostUpdate(true, "10.2.2.2", ""))
	require.NoError(t, err)
}

// A post-policy watcher is told about a path only when it is not the one the
// Adj-RIB-In already held. An inbound soft reset replays the whole Adj-RIB-In
// through propagateUpdate, and a subscriber that got the path once needs no
// second copy of it.
func TestPostPolicyWatchSkipsUnchangedPath(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1111)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	}))
	t.Cleanup(func() {
		require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
	})

	peer := newPeerandInfo(t, 1111, 1112, "10.1.142.66", s.globalRib)
	peer.policy = s.policy
	peer.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
	// toConfig serializes the OPEN the peer sent once the session is up.
	open, err := bgp.NewBGPOpenMessage(1112, 90, netip.MustParseAddr("10.1.142.66"), nil)
	require.NoError(t, err)
	peer.fsm.recvOpen = open

	w, err := s.watch(WatchPostUpdate(false, "", ""))
	require.NoError(t, err)
	t.Cleanup(w.Stop)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	nextHop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.1.142.66"))
	require.NoError(t, err)
	newPath := func(med uint32, isWithdraw bool) *table.Path {
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			nextHop,
			bgp.NewPathAttributeMultiExitDisc(med),
		}
		return table.NewPath(bgp.RF_IPv4_UC, peer.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, isWithdraw, attrs, time.Now())
	}

	expectEvent := func(what string) {
		t.Helper()
		select {
		case <-w.Event():
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for the post-policy event of %s", what)
		}
	}
	expectNoEvent := func(what string) {
		t.Helper()
		select {
		case ev := <-w.Event():
			t.Fatalf("unexpected post-policy event for %s: %#v", what, ev)
		case <-time.After(200 * time.Millisecond):
		}
	}

	s.propagateUpdate(peer, []*table.Path{newPath(0, false)})
	expectEvent("the first advertisement")

	s.propagateUpdate(peer, []*table.Path{newPath(0, false)})
	expectNoEvent("the same path advertised again")

	s.propagateUpdate(peer, []*table.Path{newPath(100, false)})
	expectEvent("a different MED")

	s.propagateUpdate(peer, []*table.Path{newPath(100, true)})
	expectEvent("the withdrawal")

	s.propagateUpdate(peer, []*table.Path{newPath(100, true)})
	expectNoEvent("a withdrawal that removed nothing")
}

// TestWatchBestPathNexthopOnlyChange verifies that re-adding a local path
// with only its nexthop changed produces a new best path event. For MP
// families the nexthop lives in MP_REACH_NLRI, which is excluded from the
// path attributes hash, so this used to be suppressed as a no-op change.
func TestWatchBestPathNexthopOnlyChange(t *testing.T) {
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

	w, err := s.watch(WatchBestPath(false))
	require.NoError(t, err)
	defer w.Stop()

	waitEvent := func() *watchEventBestPath {
		t.Helper()
		select {
		case ev := <-w.Event():
			return ev.(*watchEventBestPath)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for best path event")
			return nil
		}
	}

	addPath := func(nexthop string) {
		t.Helper()
		panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr(nexthop))
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			panh,
		}
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8:10::/64"))
		path, _ := apiutil.NewPath(bgp.RF_IPv6_UC, nlri, false, attrs, time.Now())
		_, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
		require.NoError(t, err)
	}

	addPath("2001:db8::1")
	ev := waitEvent()
	require.Len(t, ev.PathList, 1)
	assert.Equal(t, "2001:db8::1", ev.PathList[0].GetNexthop().String())

	// re-add the same prefix with only the nexthop changed
	addPath("2001:db8::2")
	ev = waitEvent()
	require.Len(t, ev.PathList, 1)
	assert.Equal(t, "2001:db8::2", ev.PathList[0].GetNexthop().String())
}

func TestStopBgpWithdrawals(t *testing.T) {
	hardReset := &bgp.BGPNotification{
		ErrorCode:    bgp.BGP_ERROR_CEASE,
		ErrorSubcode: bgp.BGP_ERROR_SUB_HARD_RESET,
		Data:         []byte{bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_PEER_DECONFIGURED},
	}
	for _, tt := range []struct {
		name             string
		allowGR          bool
		wantNotification *bgp.BGPNotification
		wantPaths        int
	}{
		{"hard reset", false, hardReset, 1},
		{"graceful restart", true, nil, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			middle := runNewServer(t, 65001, "192.0.2.1", -1)
			t.Cleanup(func() {
				select {
				case <-middle.closeCh:
				default:
					middle.Stop()
				}
			})
			servers := []*BgpServer{middle}
			for i, addr := range []string{"127.0.0.1", "127.0.0.2"} {
				l, err := net.Listen("tcp4", net.JoinHostPort(addr, "0"))
				require.NoError(t, err)
				port := l.Addr().(*net.TCPAddr).Port
				require.NoError(t, l.Close())
				neighbor := runNewServer(t, 65002+uint32(i), fmt.Sprintf("192.0.2.%d", i+2), int32(port))
				t.Cleanup(neighbor.Stop)
				servers = append(servers, neighbor)
				configure := func(_ *BgpServer, _ *oc.Global, n *oc.Neighbor) {
					n.Config.NeighborAddress = netip.MustParseAddr(addr)
					n.Transport.Config.LocalAddress = n.Config.NeighborAddress
					n.GracefulRestart.Config = oc.GracefulRestartConfig{Enabled: new(true), NotificationEnabled: new(true), RestartTime: new(uint16(120))}
					n.AfiSafis = []oc.AfiSafi{grAfiSafi(oc.AFI_SAFI_TYPE_IPV4_UNICAST, bgp.RF_IPv4_UC)}
				}
				require.NoError(t, peerTwoServers(t, ctx, neighbor, middle, nil, true, configure))
				require.NoError(t, peerTwoServers(t, ctx, middle, neighbor, nil, false, configure))
			}

			// Both eBGP peers learn routes from each other through the middle AS.
			// Either shutdown order can expose an unwanted withdrawal.
			for i, s := range servers {
				addWatchTestPath(t, s, fmt.Sprintf("10.%d.0.0/24", i))
			}

			checkPaths := func(c *assert.CollectT, s *BgpServer, want int) {
				info, err := s.getRibInfo("", bgp.RF_IPv4_UC)
				require.NoError(c, err)
				assert.Equal(c, want, info.NumPath, "%s", s.bgpConfig.Global.Config.RouterId)
			}
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				for _, s := range servers {
					require.NoError(c, s.ListPeer(ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
						assert.Equal(c, api.PeerState_SESSION_STATE_ESTABLISHED, p.State.SessionState)
						assert.True(c, p.GracefulRestart.GetNotificationEnabled())
						require.Len(c, p.AfiSafis, 1)
						gr := p.AfiSafis[0].MpGracefulRestart.State
						assert.True(c, gr.Enabled)
						assert.True(c, gr.EndOfRibReceived)
					}))
					checkPaths(c, s, 3)
				}
			}, 10*time.Second, time.Millisecond)

			// The first event after the initial dump must be the session
			// going down. Any preceding UPDATE is a spurious withdrawal.
			var watchers []*watcher
			for _, neighbor := range servers[1:] {
				w, err := neighbor.watch(WatchPeer(), watchRecvMessage())
				require.NoError(t, err)
				defer w.Stop()
				watchers = append(watchers, w)
			}
			require.NoError(t, middle.StopBgp(ctx, &api.StopBgpRequest{AllowGracefulRestart: tt.allowGR}))
			for _, w := range watchers {
				timeout := time.After(5 * time.Second)
				var event *watchEventPeer
				for event == nil {
					select {
					case ev := <-w.Event():
						e, ok := ev.(*watchEventPeer)
						require.True(t, ok, "unexpected message before shutdown: %T", ev)
						if e.Type == apiutil.PEER_EVENT_STATE {
							event = e
						}
					case <-timeout:
						t.Fatal("no session shutdown event")
					}
				}
				require.Equal(t, bgp.BGP_FSM_ESTABLISHED, event.OldState)
				require.NotNil(t, event.StateReason)
				assert.Equal(t, tt.wantNotification, event.StateReason.BGPNotification)
				assert.Equal(t, tt.allowGR, event.Graceful)
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					checkPaths(c, w.s, tt.wantPaths)
				}, 5*time.Second, time.Millisecond)
			}
			rib, ok := middle.globalRib.GetTable(bgp.RF_IPv4_UC)
			require.True(t, ok)
			assert.Equal(t, 1, rib.Info().NumPath, "only the local route should remain")
		})
	}
}

func TestStop(t *testing.T) {
	assert := assert.New(t)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	err = s.StopBgp(context.Background(), &api.StopBgpRequest{})
	assert.NoError(err)
	// stop again to verify we not getting stuck and report an error
	err = s.StopBgp(context.Background(), &api.StopBgpRequest{})
	assert.Error(err)

	s = NewBgpServer()
	err = s.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(err)

	go s.Serve()
	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	assert.NoError(err)
	p := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("2.2.2.2"),
			PeerAsn:         new(uint32(1)),
		},
		RouteServer: &api.RouteServer{
			RouteServerClient: new(true),
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p})
	assert.NoError(err)

	err = s.AddPeer(context.Background(), &api.AddPeerRequest{})
	assert.Error(err)
}

func TestMgmtOperationReturnsAfterServerStops(t *testing.T) {
	s := NewBgpServer()

	result := make(chan error, 1)
	started := make(chan struct{})

	go func() {
		close(started)
		result <- s.mgmtOperation(func() error { return nil }, false)
	}()

	<-started
	close(s.closeCh)

	select {
	case err := <-result:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("management operation did not return after server stopped")
	}
}

func TestWatcherStopAfterServerStops(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	w, err := s.watch(WatchPeer())
	require.NoError(t, err)

	require.NoError(t, s.StopBgp(context.Background(), &api.StopBgpRequest{}))

	done := make(chan struct{})

	go func() {
		defer close(done)

		w.Stop()
		w.Stop()
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watcher cleanup did not finish after server stopped")
	}

	s.watcherMu.RLock()
	defer s.watcherMu.RUnlock()

	for _, watchers := range s.watcherMap {
		assert.NotContains(t, watchers, w)
	}

	select {
	case _, ok := <-w.Event():
		assert.False(t, ok)
	default:
		t.Fatal("watcher event channel is not closed")
	}
}

// TestWatcherStopDoesNotWaitForTheServerLock checks that stopping a watcher
// does not need the server lock. handleFSMMessage takes that lock for every
// message a peer sends, so a Stop that drains the watcher's queue under it
// stalls every session's receive loop.
func TestWatcherStopDoesNotWaitForTheServerLock(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	w, err := s.watch(WatchPeer())
	require.NoError(t, err)

	s.shared.mu.RLock()
	done := make(chan struct{})
	go func() {
		w.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("Stop waits for the server lock")
	}
	s.shared.mu.RUnlock()
	<-done
}

// TestWatchAfterServerStopsReturnsError verifies that watch cannot register a
// watcher once the server loop has exited. Callers must get an error instead of
// a nil watcher, which they would otherwise dereference.
func TestWatchAfterServerStopsReturnsError(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	require.NoError(t, s.StopBgp(context.Background(), &api.StopBgpRequest{}))

	w, err := s.watch(WatchPeer())
	require.Error(t, err)
	assert.Nil(t, w)

	// WatchEvent must propagate the error to its caller rather than spawning a
	// goroutine that dereferences the nil watcher.
	err = s.WatchEvent(context.Background(), WatchEventMessageCallbacks{
		OnPeerUpdate: func(*apiutil.WatchEventMessage_PeerEvent, time.Time) {},
	}, WatchPeer())
	require.Error(t, err)
}

// TestAddPeerUnnumberedInterface verifies that an unnumbered (interface-only)
// neighbor added via the AddPeer API is not rejected before its interface is
// resolved. Such a neighbor carries NeighborInterface with an empty
// NeighborAddress; the address is derived from the interface's IPv6 link-local
// by SetDefaultNeighborConfigValues. Previously addNeighbor validated the
// address via ExtractNeighborAddress *before* defaulting ran, rejecting the
// peer with "NeighborAddress is not configured" and making unnumbered peering
// unreachable over the API (only the config-file path worked). See #3023.
//
// Driving the peer to establishment would require a real interface with a
// discovered IPv6 link-local neighbor in the netlink table, which is not
// available in a unit test. Instead we assert that the peer gets past the
// premature address gate: with a non-existent interface, AddPeer must fail at
// interface resolution, not at address validation.
func TestAddPeerUnnumberedInterface(t *testing.T) {
	assert := assert.New(t)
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

	p := &api.Peer{
		Conf: &api.PeerConf{
			NeighborInterface: new("gobgp-nonexistent0"),
			PeerAsn:           new(uint32(2)),
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p})
	// Resolution of a non-existent interface cannot succeed in a unit test, so
	// an error is expected - but it must come from interface resolution, not
	// from the address-validation gate that used to run first.
	require.Error(t, err)
	assert.NotContains(err.Error(), "NeighborAddress is not configured",
		"interface-only neighbor must reach interface resolution, not be rejected by the address gate")
}

func TestWatchUpdateCurrentDeliversInitBeforeLiveEvents(t *testing.T) {
	ctx := context.Background()
	s1 := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	s2 := runNewServer(t, 1, "2.2.2.2", 20179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	established := newPeerStateWaiter(s1, api.PeerState_SESSION_STATE_ESTABLISHED)
	err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_IPV4_UNICAST})
	require.NoError(t, err)
	established.Wait(t, 10*time.Second)

	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
	path, _ := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, attrs, time.Now())
	_, err = s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		found := false
		_ = s1.mgmtOperation(func() error {
			for _, peer := range s1.neighborMap {
				if peer.adjRibIn.Count([]bgp.Family{bgp.RF_IPv4_UC}) > 0 {
					found = true
					break
				}
			}
			return nil
		}, true)
		return found
	}, 10*time.Second, 100*time.Millisecond)

	enterFilter := make(chan struct{})
	releaseFilter := make(chan struct{})
	var filterBlocked atomic.Bool
	var watcher *watcher
	var watchErr error
	done := make(chan struct{})

	go func() {
		defer close(done)
		watcher, watchErr = s1.watch(func(o *watchOptions) {
			o.preUpdate = true
			o.initUpdate = true
			o.preUpdateFilter = func(w watchEvent) bool {
				if filterBlocked.CompareAndSwap(false, true) {
					close(enterFilter)
					<-releaseFilter
				}
				return true
			}
		})
	}()

	select {
	case <-enterFilter:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for watch() to enter initial update filter")
	}

	liveUpdate := &watchEventUpdate{
		PeerAS:      1,
		PeerAddress: netip.MustParseAddr("127.0.0.1"),
		PeerID:      netip.MustParseAddr("2.2.2.2"),
		PostPolicy:  false,
		Init:        false,
		PathList: []*table.Path{
			table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, true, nil, time.Now()),
		},
	}
	liveDone := make(chan struct{})
	go func() {
		defer close(liveDone)
		s1.notifyWatcher(watchEventTypePreUpdate, liveUpdate)
	}()

	close(releaseFilter)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for watch() to finish")
	}

	require.NoError(t, watchErr)
	require.NotNil(t, watcher)
	defer watcher.Stop()

	select {
	case <-liveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for live update notification")
	}

	ev := <-watcher.Event()
	initUpdate, ok := ev.(*watchEventUpdate)
	require.True(t, ok)
	assert.True(t, initUpdate.Init)
	assert.Len(t, initUpdate.PathList, 1)
	assert.Equal(t, "10.10.0.0/24", initUpdate.PathList[0].GetNlri().String())

	ev = <-watcher.Event()
	initEOR, ok := ev.(*watchEventUpdate)
	require.True(t, ok)
	assert.True(t, initEOR.Init)
	assert.Empty(t, initEOR.PathList)

	ev = <-watcher.Event()
	live, ok := ev.(*watchEventUpdate)
	require.True(t, ok)
	assert.False(t, live.Init)
	assert.Len(t, live.PathList, 1)
	assert.True(t, live.PathList[0].IsWithdraw)
}

func TestModPolicyAssign(t *testing.T) {
	assert := assert.New(t)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	err = s.AddPolicy(context.Background(), &api.AddPolicyRequest{Policy: table.NewAPIPolicyFromTableStruct(&table.Policy{Name: "p1"})})
	assert.NoError(err)

	err = s.AddPolicy(context.Background(), &api.AddPolicyRequest{Policy: table.NewAPIPolicyFromTableStruct(&table.Policy{Name: "p2"})})
	assert.NoError(err)

	err = s.AddPolicy(context.Background(), &api.AddPolicyRequest{Policy: table.NewAPIPolicyFromTableStruct(&table.Policy{Name: "p3"})})
	assert.NoError(err)

	f := func(l []*oc.PolicyDefinition) *api.PolicyAssignment {
		pl := make([]*api.Policy, 0, len(l))
		for _, d := range l {
			pl = append(pl, table.ToPolicyApi(d))
		}
		return &api.PolicyAssignment{
			Policies: pl,
		}
	}

	r := f([]*oc.PolicyDefinition{{Name: new("p1")}, {Name: new("p2")}, {Name: new("p3")}})
	r.Direction = api.PolicyDirection_POLICY_DIRECTION_IMPORT
	r.DefaultAction = new(api.RouteAction_ROUTE_ACTION_ACCEPT)
	r.Name = table.GLOBAL_RIB_NAME
	err = s.AddPolicyAssignment(context.Background(), &api.AddPolicyAssignmentRequest{Assignment: r})
	assert.NoError(err)

	r.Direction = api.PolicyDirection_POLICY_DIRECTION_EXPORT
	err = s.AddPolicyAssignment(context.Background(), &api.AddPolicyAssignmentRequest{Assignment: r})
	assert.NoError(err)

	var ps []*api.PolicyAssignment
	err = s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{
		Name:      table.GLOBAL_RIB_NAME,
		Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
	}, func(p *api.PolicyAssignment) { ps = append(ps, p) })
	assert.NoError(err)
	assert.Equal(len(ps[0].Policies), 3)

	r = f([]*oc.PolicyDefinition{{Name: new("p1")}})
	r.Direction = api.PolicyDirection_POLICY_DIRECTION_IMPORT
	r.DefaultAction = new(api.RouteAction_ROUTE_ACTION_ACCEPT)
	r.Name = table.GLOBAL_RIB_NAME
	err = s.DeletePolicyAssignment(context.Background(), &api.DeletePolicyAssignmentRequest{Assignment: r})
	assert.NoError(err)

	ps = []*api.PolicyAssignment{}
	err = s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{
		Name:      table.GLOBAL_RIB_NAME,
		Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
	}, func(p *api.PolicyAssignment) { ps = append(ps, p) })
	assert.NoError(err)
	assert.Equal(len(ps[0].Policies), 2)

	ps = []*api.PolicyAssignment{}
	err = s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{
		Name: table.GLOBAL_RIB_NAME,
	}, func(p *api.PolicyAssignment) { ps = append(ps, p) })
	assert.NoError(err)
	assert.Equal(len(ps), 2)
}

func TestBMPMonitoringPolicyFromAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		input  api.AddBmpRequest_MonitoringPolicy
		expect oc.BmpRouteMonitoringPolicyType
	}{
		{
			name:   "unspecified defaults to pre-policy",
			input:  api.AddBmpRequest_MONITORING_POLICY_UNSPECIFIED,
			expect: oc.BMP_ROUTE_MONITORING_POLICY_TYPE_PRE_POLICY,
		},
		{
			name:   "pre",
			input:  api.AddBmpRequest_MONITORING_POLICY_PRE,
			expect: oc.BMP_ROUTE_MONITORING_POLICY_TYPE_PRE_POLICY,
		},
		{
			name:   "post",
			input:  api.AddBmpRequest_MONITORING_POLICY_POST,
			expect: oc.BMP_ROUTE_MONITORING_POLICY_TYPE_POST_POLICY,
		},
		{
			name:   "both",
			input:  api.AddBmpRequest_MONITORING_POLICY_BOTH,
			expect: oc.BMP_ROUTE_MONITORING_POLICY_TYPE_BOTH,
		},
		{
			name:   "local",
			input:  api.AddBmpRequest_MONITORING_POLICY_LOCAL,
			expect: oc.BMP_ROUTE_MONITORING_POLICY_TYPE_LOCAL_RIB,
		},
		{
			name:   "all",
			input:  api.AddBmpRequest_MONITORING_POLICY_ALL,
			expect: oc.BMP_ROUTE_MONITORING_POLICY_TYPE_ALL,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := bmpMonitoringPolicyFromAPI(tt.input)
			assert.Equal(t, tt.expect, got)
		})
	}
}

func TestListPolicyAssignment(t *testing.T) {
	assert := assert.New(t)

	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	for i := 1; i < 4; i++ {
		addr := "127.0.0." + strconv.Itoa(i)
		p := &api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: new(addr),
				PeerAsn:         new(uint32(i + 1)),
			},
			RouteServer: &api.RouteServer{
				RouteServerClient: new(true),
			},
		}
		err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p})
		assert.NoError(err)

		err = s.AddPolicy(context.Background(),
			&api.AddPolicyRequest{Policy: table.NewAPIPolicyFromTableStruct(&table.Policy{Name: fmt.Sprintf("p%d", i)})})
		assert.NoError(err)

		pa := &api.PolicyAssignment{
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
			Name:          addr,
			Policies:      []*api.Policy{{Name: fmt.Sprintf("p%d", i)}},
		}
		err = s.AddPolicyAssignment(context.Background(), &api.AddPolicyAssignmentRequest{Assignment: pa})
		assert.NoError(err)
	}

	ps := []*api.PolicyAssignment{}
	err = s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{
		Name: table.GLOBAL_RIB_NAME,
	}, func(p *api.PolicyAssignment) { ps = append(ps, p) })
	assert.NoError(err)
	assert.Equal(2, len(ps))

	ps = []*api.PolicyAssignment{}
	err = s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{}, func(p *api.PolicyAssignment) { ps = append(ps, p) })
	assert.NoError(err)
	assert.Equal(8, len(ps))

	ps = []*api.PolicyAssignment{}
	err = s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{
		Direction: api.PolicyDirection_POLICY_DIRECTION_EXPORT,
	}, func(p *api.PolicyAssignment) { ps = append(ps, p) })
	assert.NoError(err)
	assert.Equal(4, len(ps))
}

type peerStateWaiter struct {
	doneCh chan struct{}
	cancel context.CancelFunc
	once   sync.Once

	state api.PeerState_SessionState
}

//nolint:errcheck // WatchEvent won't return an error here
func newPeerStateWaiter(s *BgpServer, state api.PeerState_SessionState, expectedFamilies ...bgp.Family) *peerStateWaiter {
	w := &peerStateWaiter{doneCh: make(chan struct{}), state: state}
	watchCtx, watchCancel := context.WithCancel(context.Background())
	w.cancel = watchCancel
	finish := func() {
		w.once.Do(func() {
			watchCancel()
			close(w.doneCh)
		})
	}

	apiPeerSessionState := func(peer apiutil.Peer) api.PeerState_SessionState {
		return api.PeerState_SessionState(int(peer.State.SessionState) + 1)
	}

	s.WatchEvent(watchCtx,
		WatchEventMessageCallbacks{
			OnPeerUpdate: func(peer *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
				if peer == nil {
					return
				}
				if peer.Type != apiutil.PEER_EVENT_STATE {
					return
				}
				if apiPeerSessionState(peer.Peer) != state {
					return
				}
				for _, rf := range expectedFamilies {
					found := false
					for _, cap := range peer.Peer.State.RemoteCap {
						if cap == nil {
							continue
						}
						if cap.Code() == bgp.BGP_CAP_MULTIPROTOCOL && cap.(*bgp.CapMultiProtocol).CapValue == rf {
							found = true
							break
						}
					}
					if !found {
						return
					}
				}
				finish()
			},
		}, WatchPeer())

	// WatchEvent is started before this check to avoid missing the state-change event.
	_ = s.ListPeer(context.Background(), &api.ListPeerRequest{}, func(p *api.Peer) {
		if p == nil || p.State == nil {
			return
		}
		if p.State.SessionState != state {
			return
		}
		for _, rf := range expectedFamilies {
			found := false
			for _, cap := range p.State.RemoteCap {
				if cap == nil {
					continue
				}
				if mp := cap.GetMultiProtocol(); mp != nil && mp.Family != nil {
					if apiutil.ToFamily(mp.Family) == rf {
						found = true
						break
					}
				}
			}
			if !found {
				return
			}
		}
		finish()
	})

	return w
}

func (w *peerStateWaiter) Wait(t *testing.T, timeout time.Duration) {
	t.Helper()
	select {
	case <-w.doneCh:
		return
	case <-time.After(timeout):
		w.cancel()
		t.Fatalf("failed to reach state %v within %s", w.state, timeout)
	}
}

func waitPeerState(t *testing.T, s *BgpServer, state api.PeerState_SessionState, timeout time.Duration, expectedFamilies ...bgp.Family) {
	t.Helper()
	newPeerStateWaiter(s, state, expectedFamilies...).Wait(t, timeout)
}

func TestListPathEnableFiltered(test *testing.T) {
	assert := assert.New(test)

	// Create servers and add peers
	server1 := NewBgpServer()
	go server1.Serve()
	err := server1.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer server1.StopBgp(context.Background(), &api.StopBgpRequest{})

	server2 := NewBgpServer()
	go server2.Serve()
	err = server2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer server2.StopBgp(context.Background(), &api.StopBgpRequest{})

	peer1 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
	}
	err = server1.AddPeer(context.Background(), &api.AddPeerRequest{Peer: peer1})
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
	}

	establishedWaiter := newPeerStateWaiter(server1, api.PeerState_SESSION_STATE_ESTABLISHED)

	err = server2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: peer2})
	assert.NoError(err)

	establishedWaiter.Wait(test, 10*time.Second)

	// Add IMPORT policy at server1 for rejecting 10.1.0.0/24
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
	err = server1.AddDefinedSet(context.Background(), &api.AddDefinedSetRequest{DefinedSet: d1})
	assert.NoError(err)
	p1 := &api.Policy{
		Name:       "p1",
		Statements: []*api.Statement{s1},
	}
	err = server1.AddPolicy(context.Background(), &api.AddPolicyRequest{Policy: p1})
	assert.NoError(err)
	err = server1.AddPolicyAssignment(context.Background(), &api.AddPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			Policies:      []*api.Policy{p1},
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
		},
	})
	assert.NoError(err)

	// Add EXPORT policy at server2 for accepting all routes and adding communities.
	commSet, _ := table.NewCommunitySet(oc.CommunitySet{
		CommunitySetName: new("comset1"),
		CommunityList:    []string{"100:100"},
	})
	err = server2.policy.AddDefinedSet(commSet, false)
	assert.NoError(err)

	statement := oc.Statement{
		Name: new("stmt1"),
		Actions: oc.Actions{
			BgpActions: oc.BgpActions{
				SetCommunity: oc.SetCommunity{
					SetCommunityMethod: oc.SetCommunityMethod{
						CommunitiesList: []string{"100:100"},
					},
					Options: new(string(oc.BGP_SET_COMMUNITY_OPTION_TYPE_ADD)),
				},
			},
			RouteDisposition: new(oc.ROUTE_DISPOSITION_ACCEPT_ROUTE),
		},
	}
	policy := oc.PolicyDefinition{
		Name:       new("policy1"),
		Statements: []oc.Statement{statement},
	}
	p, err := table.NewPolicy(policy)
	if err != nil {
		test.Fatalf("cannot create new policy: %v", err)
	}
	err = server2.policy.AddPolicy(p, false)
	assert.NoError(err)
	policies := []*oc.PolicyDefinition{
		{
			Name: new("policy1"),
		},
	}
	err = server2.policy.AddPolicyAssignment(table.GLOBAL_RIB_NAME, table.POLICY_DIRECTION_EXPORT, policies, new(table.ROUTE_TYPE_REJECT))
	assert.NoError(err)

	// Add IMPORT policy at server1 for accepting all routes and replacing communities.
	statement = oc.Statement{
		Name: new("stmt1"),
		Actions: oc.Actions{
			BgpActions: oc.BgpActions{
				SetCommunity: oc.SetCommunity{
					SetCommunityMethod: oc.SetCommunityMethod{
						CommunitiesList: []string{"200:200"},
					},
					Options: new(string(oc.BGP_SET_COMMUNITY_OPTION_TYPE_REPLACE)),
				},
			},
			RouteDisposition: new(oc.ROUTE_DISPOSITION_ACCEPT_ROUTE),
		},
	}
	policy = oc.PolicyDefinition{
		Name:       new("policy1"),
		Statements: []oc.Statement{statement},
	}
	p, err = table.NewPolicy(policy)
	if err != nil {
		test.Fatalf("cannot create new policy: %v", err)
	}
	err = server1.policy.AddPolicy(p, false)
	assert.NoError(err)
	policies = []*oc.PolicyDefinition{
		{
			Name: new("policy1"),
		},
	}
	err = server1.policy.AddPolicyAssignment(table.GLOBAL_RIB_NAME, table.POLICY_DIRECTION_IMPORT, policies, new(table.ROUTE_TYPE_REJECT))
	assert.NoError(err)

	// Add paths
	family := &api.Family{
		Afi:  api.Family_AFI_IP,
		Safi: api.Family_SAFI_UNICAST,
	}
	bgpFamily := bgp.NewFamily(uint16(family.Afi), uint8(family.Safi))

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

	_, err = server2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{
		mustApi2apiutilPath(&api.Path{
			Family: family,
			Nlri:   nlri1,
			Pattrs: attrs,
		}),
	}})

	assert.NoError(err)

	nlri2 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.2.0.0",
		PrefixLen: 24,
	}}}
	_, err = server2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{
		mustApi2apiutilPath(&api.Path{
			Family: family,
			Nlri:   nlri2,
			Pattrs: attrs,
		}),
	}})

	assert.NoError(err)

	var wantEmptyCommunities []uint32
	wantCommunitiesAfterExportPolicies := []uint32{100<<16 | 100}
	wantCommunitiesAfterImportPolicies := []uint32{200<<16 | 200}

	getCommunities := func(path *apiutil.Path) []uint32 {
		for _, attr := range path.Attrs {
			switch attr.GetType() {
			case bgp.BGP_ATTR_TYPE_COMMUNITIES:
				m := attr.(*bgp.PathAttributeCommunities)
				return m.Value
			}
		}
		return nil
	}

	// Check ADJ_OUT routes before applying export policies.
	for count := 0; count < 2; {
		count = 0
		err = server2.ListPath(apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_ADJ_OUT,
			Family:    bgpFamily, Name: "127.0.0.1",
			// TODO(wenovus): This is confusing and we may want to change this.
			EnableFiltered: true,
		}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			count++
			for _, path := range paths {
				comms := getCommunities(path)
				if diff := cmp.Diff(wantEmptyCommunities, comms); diff != "" {
					test.Errorf("AdjRibOutPre communities for %v (-want, +got):\n%s", prefix, diff)
				} else {
					test.Logf("Got expected communities for %v: %v", prefix, comms)
				}
			}
		})
		assert.NoError(err)
	}

	// Check ADJ_OUT routes after applying export policies.
	for count := 0; count < 2; {
		count = 0
		err = server2.ListPath(apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_ADJ_OUT,
			Family:    bgpFamily, Name: "127.0.0.1",
			// TODO(wenovus): This is confusing and we may want to change this.
			EnableFiltered: false,
		}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			count++
			for _, path := range paths {
				if path.Filtered {
					continue
				}
				comms := getCommunities(path)
				if diff := cmp.Diff(wantCommunitiesAfterExportPolicies, comms); diff != "" {
					test.Errorf("AdjRibOutPost communities for %v (-want, +got):\n%s", prefix, diff)
				} else {
					test.Logf("Got expected communities for %v: %v", prefix, comms)
				}
			}
		})
		assert.NoError(err)
	}

	// Check ADJ_IN routes before applying import policies.
	for count := 0; count < 2; {
		count = 0
		err = server1.ListPath(apiutil.ListPathRequest{
			TableType:      api.TableType_TABLE_TYPE_ADJ_IN,
			Family:         bgpFamily,
			Name:           "127.0.0.1",
			EnableFiltered: false,
		}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			count++
			for _, path := range paths {
				comms := getCommunities(path)
				if diff := cmp.Diff(wantCommunitiesAfterExportPolicies, comms); diff != "" {
					test.Errorf("AdjRibInPre communities for %v (-want, +got):\n%s", prefix, diff)
				} else {
					test.Logf("Got expected communities for %v: %v", prefix, comms)
				}
			}
		})
		assert.NoError(err)
	}

	// Check ADJ_IN routes after applying import policies.
	for count := 0; count < 2; {
		count = 0
		err = server1.ListPath(apiutil.ListPathRequest{
			TableType:      api.TableType_TABLE_TYPE_ADJ_IN,
			Family:         bgpFamily,
			Name:           "127.0.0.1",
			EnableFiltered: true,
		}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			count++
			for _, path := range paths {
				if path.Filtered {
					continue
				}
				comms := getCommunities(path)
				if diff := cmp.Diff(wantCommunitiesAfterImportPolicies, comms); diff != "" {
					test.Errorf("AdjRibInPost communities for %v (-want, +got):\n%s", prefix, diff)
				} else {
					test.Logf("Got expected communities for %v: %v", prefix, comms)
				}
			}
		})
		assert.NoError(err)
	}

	// Listing accepted/rejected ADJ_IN paths must not rewrite the stored Adj-RIB-In.
	for count := 0; count < 2; {
		count = 0
		err = server1.ListPath(apiutil.ListPathRequest{
			TableType:      api.TableType_TABLE_TYPE_ADJ_IN,
			Family:         bgpFamily,
			Name:           "127.0.0.1",
			EnableFiltered: false,
		}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			count++
			for _, path := range paths {
				comms := getCommunities(path)
				if diff := cmp.Diff(wantCommunitiesAfterExportPolicies, comms); diff != "" {
					test.Errorf("AdjRibInPreAfterFilteredList communities for %v (-want, +got):\n%s", prefix, diff)
				}
			}
		})
		assert.NoError(err)
	}

	// Check that 10.1.0.0/24 is filtered at the import side.
	count := 0
	err = server1.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_GLOBAL, Family: bgpFamily}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
		count++
	})
	assert.NoError(err)
	assert.Equal(1, count)

	filtered := 0
	err = server1.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_ADJ_IN, Family: bgpFamily, Name: "127.0.0.1", EnableFiltered: true}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
		if paths[0].Filtered {
			filtered++
		}
	})
	assert.NoError(err)
	assert.Equal(1, filtered)

	// Validate filtering at the export side.
	d2 := &api.DefinedSet{
		DefinedType: api.DefinedType_DEFINED_TYPE_PREFIX,
		Name:        "d2",
		Prefixes: []*api.Prefix{
			{
				IpPrefix:      "10.3.0.0/24",
				MaskLengthMax: new(uint32(24)),
				MaskLengthMin: new(uint32(24)),
			},
		},
	}
	s2 := &api.Statement{
		Name: "s2",
		Conditions: &api.Conditions{
			PrefixSet: &api.MatchSet{
				Name: "d2",
				Type: api.MatchSet_TYPE_ANY,
			},
		},
		Actions: &api.Actions{
			RouteAction: api.RouteAction_ROUTE_ACTION_REJECT,
		},
	}
	err = server1.AddDefinedSet(context.Background(), &api.AddDefinedSetRequest{DefinedSet: d2})
	assert.NoError(err)
	p2 := &api.Policy{
		Name:       "p2",
		Statements: []*api.Statement{s2},
	}
	err = server1.AddPolicy(context.Background(), &api.AddPolicyRequest{Policy: p2})
	assert.NoError(err)
	err = server1.AddPolicyAssignment(context.Background(), &api.AddPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_EXPORT,
			Policies:      []*api.Policy{p2},
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
		},
	})
	assert.NoError(err)

	nlri3 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.3.0.0",
		PrefixLen: 24,
	}}}
	_, err = server1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{
		mustApi2apiutilPath(&api.Path{
			Family: family,
			Nlri:   nlri3,
			Pattrs: attrs,
		}),
	}})

	assert.NoError(err)

	nlri4 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.4.0.0",
		PrefixLen: 24,
	}}}
	_, err = server1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{
		mustApi2apiutilPath(&api.Path{
			Family: family,
			Nlri:   nlri4,
			Pattrs: attrs,
		}),
	}})

	assert.NoError(err)

	count = 0
	err = server1.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_GLOBAL, Family: bgpFamily}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
		count++
	})
	assert.NoError(err)
	assert.Equal(3, count)

	count = 0
	filtered = 0
	err = server1.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_ADJ_OUT, Family: bgpFamily, Name: "127.0.0.1", EnableFiltered: true}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
		count++
		if paths[0].Filtered {
			filtered++
		}
	})
	assert.NoError(err)
	assert.Equal(2, count)
	assert.Equal(1, filtered)
}

func TestListPathEnableMultipath(t *testing.T) {
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)

	nh0, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.0.1"))
	require.NoError(t, err)

	nh1, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.0.2"))
	require.NoError(t, err)

	path0 := &apiutil.Path{
		Family:  bgp.RF_IPv4_UC,
		Nlri:    nlri,
		PeerASN: 65001,
		Attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
				bgp.NewAsPathParam(2, []uint32{65001}),
			}),
			nh0,
		},
	}
	require.NoError(t, err)

	path1 := &apiutil.Path{
		Family:  bgp.RF_IPv4_UC,
		Nlri:    nlri,
		PeerASN: 65002,
		Attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
				bgp.NewAsPathParam(2, []uint32{65002}),
			}),
			nh1,
		},
	}
	require.NoError(t, err)

	tests := []struct {
		name         string
		useMultiPath bool
		expectedBest int
	}{
		{
			name:         "without multipath",
			useMultiPath: false,
			expectedBest: 1,
		},
		{
			name:         "with multipath",
			useMultiPath: true,
			expectedBest: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewBgpServer()
			go server.Serve()
			err = server.StartBgp(context.Background(), &api.StartBgpRequest{
				Global: &api.Global{
					Asn:              new(uint32(1)),
					RouterId:         new("1.1.1.1"),
					UseMultiplePaths: new(tt.useMultiPath),
					ListenPort:       new(int32(-1)),
				},
			})
			require.NoError(t, err)
			defer server.StopBgp(context.Background(), &api.StopBgpRequest{})

			_, err = server.AddPath(apiutil.AddPathRequest{
				Paths: []*apiutil.Path{path0, path1},
			})
			require.NoError(t, err)

			err = server.ListPath(
				apiutil.ListPathRequest{
					TableType: api.TableType_TABLE_TYPE_LOCAL,
					Family:    bgp.RF_IPv4_UC,
				},
				func(prefix bgp.NLRI, paths []*apiutil.Path) {
					// We should only see 10.0.0.0/24
					p, ok := prefix.(*bgp.IPAddrPrefix)
					require.True(t, ok)
					require.Equal(t, netip.MustParsePrefix("10.0.0.0/24"), p.Prefix)

					// We should have two paths
					require.Len(t, paths, 2)

					// Only one path should be marked as best
					bestCount := 0
					for _, path := range paths {
						if path.Best {
							bestCount++
						}
					}
					require.Equal(t, tt.expectedBest, bestCount, "%d best path(s) expected", tt.expectedBest)
				},
			)
			require.NoError(t, err)
		})
	}
}

func TestListPathEnableMultipath_DifferentLocalPref(t *testing.T) {
	// Regression test: with UseMultiplePaths enabled, only paths that
	// Compare() equal to the best path (index 0) should be marked Best.
	// A prior bug compared each path against its predecessor [i-1] instead
	// of [0], causing a path with lower LOCAL_PREF to be marked Best when
	// it was equal to another non-best path.
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)

	nh0, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.0.1"))
	require.NoError(t, err)
	nh1, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.0.2"))
	require.NoError(t, err)
	nh2, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.168.0.3"))
	require.NoError(t, err)

	// Path A: LOCAL_PREF=200 -- should be the sole best path.
	pathA := &apiutil.Path{
		Family:  bgp.RF_IPv4_UC,
		Nlri:    nlri,
		PeerASN: 65001,
		Attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
				bgp.NewAsPathParam(2, []uint32{65001}),
			}),
			nh0,
			bgp.NewPathAttributeLocalPref(200),
		},
	}

	// Path B: LOCAL_PREF=100 -- not best.
	pathB := &apiutil.Path{
		Family:  bgp.RF_IPv4_UC,
		Nlri:    nlri,
		PeerASN: 65002,
		Attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
				bgp.NewAsPathParam(2, []uint32{65002}),
			}),
			nh1,
			bgp.NewPathAttributeLocalPref(100),
		},
	}

	// Path C: LOCAL_PREF=100 -- not best (equal to B, but not equal to A).
	pathC := &apiutil.Path{
		Family:  bgp.RF_IPv4_UC,
		Nlri:    nlri,
		PeerASN: 65003,
		Attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
				bgp.NewAsPathParam(2, []uint32{65003}),
			}),
			nh2,
			bgp.NewPathAttributeLocalPref(100),
		},
	}

	server := NewBgpServer()
	go server.Serve()
	err = server.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:              new(uint32(1)),
			RouterId:         new("1.1.1.1"),
			UseMultiplePaths: new(true),
			ListenPort:       new(int32(-1)),
		},
	})
	require.NoError(t, err)
	defer server.StopBgp(context.Background(), &api.StopBgpRequest{})

	_, err = server.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{pathA, pathB, pathC},
	})
	require.NoError(t, err)

	err = server.ListPath(
		apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_LOCAL,
			Family:    bgp.RF_IPv4_UC,
		},
		func(prefix bgp.NLRI, paths []*apiutil.Path) {
			p, ok := prefix.(*bgp.IPAddrPrefix)
			require.True(t, ok)
			require.Equal(t, netip.MustParsePrefix("10.0.0.0/24"), p.Prefix)

			require.Len(t, paths, 3)

			// Only the best path (highest LOCAL_PREF) should be marked Best.
			bestCount := 0
			for _, path := range paths {
				if path.Best {
					bestCount++
				}
			}
			require.Equal(t, 1, bestCount, "only the best path should be marked Best")
		},
	)
	require.NoError(t, err)
}

func TestMonitor(test *testing.T) {
	assert := assert.New(test)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	// Vrf1 111:111 and vrf2 import 111:111 and 222:222
	addVrf(test, s, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)
	addVrf(test, s, "vrf2", "222:222", []string{"111:111", "222:222"}, []string{"222:222"}, 2)

	p1 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p1})
	assert.NoError(err)

	t := NewBgpServer()
	go t.Serve()
	err = t.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer t.StopBgp(context.Background(), &api.StopBgpRequest{})

	p2 := &api.Peer{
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
	}
	// go t.MonitorPeer(context.Background(), &api.MonitorPeerRequest{}, func(peer *api.Peer) {
	// 	if peer.State.SessionState == api.PeerState_ESTABLISHED {
	// 		close(ch)
	// 	}
	// })

	establishedWaiter := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)

	err = t.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p2})
	assert.NoError(err)

	establishedWaiter.Wait(test, 10*time.Second)

	// Test WatchBestPath.
	w, err := s.watch(WatchBestPath(false))
	assert.NoError(err)

	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	// Advertises a route.
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}
	prefix, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	path, _ := apiutil.NewPath(bgp.RF_IPv4_UC, prefix, false, attrs, time.Now())
	_, err = t.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{
		mustApi2apiutilPath(path),
	}})
	if err != nil {
		test.Fatal(err)
	}

	ev := <-w.Event()
	b := ev.(*watchEventBestPath)
	assert.Equal(1, len(b.PathList))
	assert.Equal("10.0.0.0/24", b.PathList[0].GetNlri().String())
	assert.False(b.PathList[0].IsWithdraw)
	assert.Equal(1, len(b.Vrf))
	assert.True(b.Vrf[0])

	// Withdraws the previous route.
	// NOTE: Withdraw should not require any path attribute.
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	if err := t.addPathList("", []*table.Path{table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, true, nil, time.Now())}); err != nil {
		test.Error(err)
	}
	ev = <-w.Event()
	b = ev.(*watchEventBestPath)
	assert.Equal(1, len(b.PathList))
	assert.Equal("10.0.0.0/24", b.PathList[0].GetNlri().String())
	assert.True(b.PathList[0].IsWithdraw)
	assert.Equal(1, len(b.Vrf))
	assert.True(b.Vrf[0])

	// Stops the watcher still having an item.
	w.Stop()

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.1.0.0/24"))
	// Prepares an initial route to test WatchUpdate with "current" flag.
	if err := t.addPathList("", []*table.Path{table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now())}); err != nil {
		test.Error(err)
	}
	for {
		// Waits for the initial route will be advertised.
		rib, _, err := s.getRib("", bgp.RF_IPv4_UC, nil)
		if err != nil {
			test.Error(err)
		}
		if len(rib.GetKnownPathList("", 0)) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Test WatchUpdate with "current" flag.
	w, err = s.watch(WatchUpdate(true, "", ""))
	assert.NoError(err)

	// Test the initial route.
	ev = <-w.Event()
	u := ev.(*watchEventUpdate)
	assert.Equal(1, len(u.PathList))
	assert.Equal("10.1.0.0/24", u.PathList[0].GetNlri().String())
	assert.False(u.PathList[0].IsWithdraw)
	ev = <-w.Event()
	u = ev.(*watchEventUpdate)
	assert.Equal(len(u.PathList), 0) // End of RIB

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.2.0.0/24"))
	// Advertises an additional route.
	if err := t.addPathList("", []*table.Path{table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now())}); err != nil {
		test.Error(err)
	}
	ev = <-w.Event()
	u = ev.(*watchEventUpdate)
	assert.Equal(1, len(u.PathList))
	assert.Equal("10.2.0.0/24", u.PathList[0].GetNlri().String())
	assert.False(u.PathList[0].IsWithdraw)

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.2.0.0/24"))
	// Withdraws the previous route.
	// NOTE: Withdraw should not require any path attribute.
	if err := t.addPathList("", []*table.Path{table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, true, nil, time.Now())}); err != nil {
		test.Error(err)
	}
	ev = <-w.Event()
	u = ev.(*watchEventUpdate)
	assert.Equal(1, len(u.PathList))
	assert.Equal("10.2.0.0/24", u.PathList[0].GetNlri().String())
	assert.True(u.PathList[0].IsWithdraw)

	// Test bestpath events with vrf and rt import
	w.Stop()
	w, err = s.watch(WatchBestPath(false))
	assert.NoError(err)
	panh, _ = bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	attrs = []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	if err := s.addPathList("vrf1", []*table.Path{table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now())}); err != nil {
		test.Error(err)
	}
	ev = <-w.Event()
	b = ev.(*watchEventBestPath)
	assert.Equal(1, len(b.PathList))
	assert.Equal("111:111:10.0.0.0/24", b.PathList[0].GetNlri().String())
	assert.False(b.PathList[0].IsWithdraw)
	assert.Equal(2, len(b.Vrf))
	assert.True(b.Vrf[1])
	assert.True(b.Vrf[2])

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	// Withdraw the route
	if err := s.addPathList("vrf1", []*table.Path{table.NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, true, attrs, time.Now())}); err != nil {
		test.Error(err)
	}
	ev = <-w.Event()
	b = ev.(*watchEventBestPath)
	assert.Equal(1, len(b.PathList))
	assert.Equal("111:111:10.0.0.0/24", b.PathList[0].GetNlri().String())
	assert.True(b.PathList[0].IsWithdraw)
	assert.Equal(2, len(b.Vrf))
	assert.True(b.Vrf[1])
	assert.True(b.Vrf[2])

	w.Stop()
}

func TestNumGoroutineWithAddDeleteNeighbor(t *testing.T) {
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

	// Ignore existing goroutines, even if they exit while this test runs.
	baseline := goleak.IgnoreCurrent()

	p := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
	}

	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p})
	require.NoError(t, err)

	err = s.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: "127.0.0.1"})
	require.NoError(t, err)
	goleak.VerifyNone(t, baseline)
}

func newPeerandInfo(t testing.TB, myAs, as uint32, address string, rib *table.TableManager) *peer {
	addr := netip.MustParseAddr(address)
	nConf := &oc.Neighbor{Config: oc.NeighborConfig{PeerAs: new(as), NeighborAddress: addr}, State: oc.NeighborState{PeerAs: as, NeighborAddress: netip.MustParseAddr(address), RemoteRouterId: addr}}
	gConf := &oc.Global{Config: oc.GlobalConfig{As: new(myAs)}}
	err := oc.SetDefaultNeighborConfigValues(nConf, nil, gConf)
	assert.NoError(t, err)
	policy := table.NewRoutingPolicy(logger)
	err = policy.Reset(&oc.RoutingPolicy{}, nil)
	assert.NoError(t, err)
	p := newPeer(
		&oc.Global{Config: oc.GlobalConfig{As: new(myAs)}},
		nConf,
		bgp.BGP_FSM_IDLE,
		rib,
		policy,
		nil,
		logger)
	rfmap := make(map[bgp.Family]bgp.BGPAddPathMode)
	for _, f := range rib.GetRFlist() {
		rfmap[f] = bgp.BGP_ADD_PATH_NONE
	}
	p.fsm.familyMap.Store(rfmap)
	remoteAddr := netip.MustParseAddr(address)
	localAddr := netip.MustParseAddr("1.1.1.1")
	info := table.NewPeerInfo(gConf, nConf, as, myAs, remoteAddr, localAddr, remoteAddr, localAddr)
	p.peerInfo.Store(info)
	return p
}

func process(rib *table.TableManager, l []*table.Path) (*table.Path, *table.Path) {
	dsts := make([]*table.Update, 0)
	for _, path := range l {
		dsts = append(dsts, rib.Update(path)...)
	}
	news, olds, _, _, _ := dstsToPaths(table.GLOBAL_RIB_NAME, 0, dsts, rib.UseMultiplePathsEnabled())
	if len(news) != 1 {
		panic("can't handle multiple paths")
	}

	return news[0], olds[0]
}

// sendForTest returns what s sends to p for path, the best path of a
// destination after a change, and records it as sent.
func sendForTest(s *BgpServer, p *peer, path *table.Path) *table.Path {
	out := s.outgoingPath(p, path)
	if out != nil {
		p.updateRoutes(out)
	}
	return out
}

func TestFilterpathWitheBGP(t *testing.T) {
	as := uint32(65000)
	p1As := uint32(65001)
	p2As := uint32(65002)
	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p1 := newPeerandInfo(t, as, p1As, "192.168.0.1", rib)
	p2 := newPeerandInfo(t, as, p2As, "192.168.0.2", rib)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	pa1 := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{p1As})}), bgp.NewPathAttributeLocalPref(200)}
	pa2 := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{p2As})})}

	path1 := table.NewPath(bgp.RF_IPv4_UC, p1.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, pa1, time.Now())
	path2 := table.NewPath(bgp.RF_IPv4_UC, p2.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, pa2, time.Now())
	rib.Update(path2)
	d := rib.Update(path1)
	new, _, _ := d[0].GetChanges(table.GLOBAL_RIB_NAME, 0, false, rib.UseMultiplePathsEnabled())
	assert.Equal(t, new, path1)
	s := NewBgpServer()
	assert.Nil(t, sendForTest(s, p1, new))
	assert.NotNil(t, sendForTest(s, p2, new))

	new, _ = process(rib, []*table.Path{path1.Clone(true)})
	assert.Equal(t, new, path2)
	// p1 and p2 advertized the same prefix and p1's was best. Then p1 withdraw it, so p2 must get withdawal.
	path := sendForTest(s, p2, new)
	assert.NotNil(t, path)
	assert.True(t, path.IsWithdraw)

	// p1 should get the new best (from p2)
	path = sendForTest(s, p1, new)
	require.NotNil(t, path)
	assert.False(t, path.IsWithdraw)
	assert.Equal(t, p2.peerInfo.Load(), path.GetSource())

	new, _ = process(rib, []*table.Path{path2.Clone(true)})
	assert.True(t, new.IsWithdraw)
	// p2 withdraw so p1 should get withdrawal.
	path = sendForTest(s, p1, new)
	assert.True(t, path.IsWithdraw)

	// p2 withdraw so p2 should get nothing.
	path = sendForTest(s, p2, new)
	assert.Nil(t, path)
}

// Two eBGP peers in different ASes share one router ID. RFC 6286 Section
// 2.1 says "The BGP Identifier is a 4-octet, unsigned, non-zero integer
// that should be unique within an AS.", so they are different routers and
// a path from one of them is sent to the other.
func TestFilterpathWitheBGPSameRouterID(t *testing.T) {
	as := uint32(65000)
	p1As := uint32(65001)
	p2As := uint32(65002)
	routerID := netip.MustParseAddr("10.0.0.1")
	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p1 := newPeerandInfo(t, as, p1As, "192.168.0.1", rib)
	p2 := newPeerandInfo(t, as, p2As, "192.168.0.2", rib)
	for _, p := range []*peer{p1, p2} {
		conf := p.fsm.pConf.ReadCopy()
		conf.State.RemoteRouterId = routerID
		p.fsm.pConf.Update(&conf)
		info := *p.peerInfo.Load()
		info.ID = routerID
		p.peerInfo.Store(&info)
	}

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	pa1 := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{p1As})})}
	path1 := table.NewPath(bgp.RF_IPv4_UC, p1.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, pa1, time.Now())

	new, _ := process(rib, []*table.Path{path1})
	assert.Equal(t, new, path1)
	s := NewBgpServer()
	// p1 sent the path, so p1 does not get it back.
	assert.Nil(t, sendForTest(s, p1, new))
	// p2 is another router with the same router ID and gets the path.
	assert.Equal(t, path1, filterpath(p2, new))
	assert.NotNil(t, sendForTest(s, p2, new))

	new, _ = process(rib, []*table.Path{path1.Clone(true)})
	assert.True(t, new.IsWithdraw)
	assert.Nil(t, sendForTest(s, p1, new))
	path := sendForTest(s, p2, new)
	assert.NotNil(t, path)
	assert.True(t, path.IsWithdraw)
}

func TestFilterpathWithiBGP(t *testing.T) {
	as := uint32(65000)

	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p1 := newPeerandInfo(t, as, as, "192.168.0.1", rib)
	// p2, pi2 := newPeerandInfo(as, as, "192.168.0.2", rib)
	p2 := newPeerandInfo(t, as, as, "192.168.0.2", rib)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	pa1 := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{as})}), bgp.NewPathAttributeLocalPref(200)}
	// pa2 := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{as})})}

	path1 := table.NewPath(bgp.RF_IPv4_UC, p1.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, pa1, time.Now())
	// path2 := table.NewPath(bgp.RF_IPv4_UC, pi2, bgp.PathNLRI{NLRI: nlri}, false, pa2, time.Now(), false)

	new, _ := process(rib, []*table.Path{path1})
	assert.Equal(t, new, path1)
	s := NewBgpServer()
	path := sendForTest(s, p1, new)
	assert.Nil(t, path)
	path = sendForTest(s, p2, new)
	assert.Nil(t, path)

	new, _ = process(rib, []*table.Path{path1.Clone(true)})
	path = sendForTest(s, p1, new)
	assert.Nil(t, path)
	path = sendForTest(s, p2, new)
	assert.Nil(t, path)
}

func TestFilterpathWithWellKnownCommunities(t *testing.T) {
	const (
		as    = uint32(65000)
		eAs   = uint32(65001)
		srcAs = uint32(65002)
	)

	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	ebgp := newPeerandInfo(t, as, eAs, "192.168.0.1", rib)
	ibgp := newPeerandInfo(t, as, as, "192.168.0.2", rib)
	confed := newPeerandInfo(t, as, eAs, "192.168.0.3", rib)
	confedInfo := *confed.peerInfo.Load()
	confedInfo.Confederation = true
	confed.peerInfo.Store(&confedInfo)
	rs := newPeerandInfo(t, as, eAs, "192.168.0.4", rib)
	rs.fsm.lock.Lock()
	rsConf := rs.fsm.pConf.ReadCopy()
	rsConf.RouteServer.Config.RouteServerClient = new(true)
	rs.fsm.pConf.Update(&rsConf)
	rs.fsm.lock.Unlock()
	source := newPeerandInfo(t, as, srcAs, "192.168.0.5", rib)

	newPathFrom := func(info *table.PeerInfo, comms ...uint32) *table.Path {
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
		require.NoError(t, err)
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{srcAs})}),
		}
		if len(comms) > 0 {
			attrs = append(attrs, bgp.NewPathAttributeCommunities(comms))
		}
		return table.NewPath(bgp.RF_IPv4_UC, info, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now())
	}
	newPath := func(comms ...uint32) *table.Path {
		return newPathFrom(source.peerInfo.Load(), comms...)
	}

	noExport := newPath(uint32(bgp.COMMUNITY_NO_EXPORT))
	noAdvertise := newPath(uint32(bgp.COMMUNITY_NO_ADVERTISE))
	noExportSubconfed := newPath(uint32(bgp.COMMUNITY_NO_EXPORT_SUBCONFED))
	plain := newPath(srcAs<<16 | 100)

	// A community that is not one of the three does not filter anything.
	assert.NotNil(t, filterpath(ebgp, plain))
	assert.NotNil(t, filterpath(ibgp, plain))

	// NO_ADVERTISE keeps the route from every peer.
	assert.Nil(t, filterpath(ebgp, noAdvertise))
	assert.Nil(t, filterpath(ibgp, noAdvertise))
	assert.Nil(t, filterpath(confed, noAdvertise))

	// NO_EXPORT keeps the route inside the confederation: an eBGP peer does
	// not get it, an iBGP peer and a confederation member do.
	assert.Nil(t, filterpath(ebgp, noExport))
	assert.NotNil(t, filterpath(ibgp, noExport))
	assert.NotNil(t, filterpath(confed, noExport))

	// NO_EXPORT_SUBCONFED keeps the route inside the member AS: no external
	// peer gets it, a confederation member included.
	assert.Nil(t, filterpath(ebgp, noExportSubconfed))
	assert.NotNil(t, filterpath(ibgp, noExportSubconfed))
	assert.Nil(t, filterpath(confed, noExportSubconfed))

	// A route server is transparent and leaves the communities to its clients.
	assert.NotNil(t, filterpath(rs, noAdvertise))

	// RFC 1997 defines the communities for received routes: a locally
	// originated path tagged NO_EXPORT is still sent to an eBGP peer.
	localNoExport := newPathFrom(&table.PeerInfo{}, uint32(bgp.COMMUNITY_NO_EXPORT))
	assert.NotNil(t, filterpath(ebgp, localNoExport))

	// The server may advertise to a peer that reached ESTABLISHED before its
	// peerInfo was stored; such a peer is not a confederation member.
	fresh := newPeerandInfo(t, as, eAs, "192.168.0.6", rib)
	fresh.peerInfo.Store(nil)
	assert.Nil(t, filterpath(fresh, noExport))
	assert.NotNil(t, filterpath(fresh, plain))

	// When the new best path cannot be advertised, the path advertised before
	// is withdrawn explicitly.
	s := NewBgpServer()
	require.NotNil(t, sendForTest(s, ebgp, plain))
	p := sendForTest(s, ebgp, noExport)
	require.NotNil(t, p)
	assert.True(t, p.IsWithdraw)
}

func TestInboundClusterLoopCheck(t *testing.T) {
	const (
		as     = uint32(65000)
		family = bgp.RF_IPv4_UC
	)
	var (
		clusterID1 = netip.MustParseAddr("255.0.0.1")
		clusterID2 = netip.MustParseAddr("255.0.0.2")
	)
	localClusterIDs := map[netip.Addr]struct{}{
		clusterID1: {},
		clusterID2: {},
	}
	newIBGPPeer := func(t *testing.T, address string, rib *table.TableManager) *peer {
		t.Helper()
		peer := newPeerandInfo(t, as, as, address, rib)
		peer.fsm.lock.Lock()
		peer.fsm.gConf.Config.RouterId = netip.MustParseAddr("192.0.2.254")
		peer.fsm.lock.Unlock()
		return peer
	}

	newUpdate := func(t *testing.T) *fsmMsg {
		t.Helper()
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.62.2.0/24"))
		require.NoError(t, err)
		clusterList, err := bgp.NewPathAttributeClusterList([]netip.Addr{clusterID2})
		require.NoError(t, err)
		return &fsmMsg{
			MsgData: bgp.NewBGPUpdateMessage(
				nil,
				[]bgp.PathAttributeInterface{
					bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
					clusterList,
				},
				[]bgp.PathNLRI{{NLRI: nlri}},
			),
			timestamp: time.Now(),
		}
	}

	t.Run("rejected before Adj-RIB-In accounting", func(t *testing.T) {
		rib := table.NewTableManager(logger, []bgp.Family{family}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
		peer := newIBGPPeer(t, "192.0.2.1", rib)

		paths, _, _, isLimit := peer.handleUpdate(newUpdate(t), localClusterIDs)

		require.False(t, isLimit)
		require.Empty(t, paths)
		require.Equal(t, 1, peer.adjRibIn.Count([]bgp.Family{family}))
		require.Zero(t, peer.adjRibIn.Accepted([]bgp.Family{family}))
		stored := peer.adjRibIn.PathList([]bgp.Family{family}, false)
		require.Len(t, stored, 1)
		require.True(t, stored[0].IsRejected())
	})

	t.Run("route server client bypasses cluster check", func(t *testing.T) {
		rib := table.NewTableManager(logger, []bgp.Family{family}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
		peer := newIBGPPeer(t, "192.0.2.2", rib)
		peer.fsm.lock.Lock()
		conf := peer.fsm.pConf.ReadCopy()
		conf.RouteServer.Config.RouteServerClient = new(true)
		peer.fsm.pConf.Update(&conf)
		peer.fsm.lock.Unlock()

		paths, _, _, isLimit := peer.handleUpdate(newUpdate(t), localClusterIDs)

		require.False(t, isLimit)
		require.Len(t, paths, 1)
		require.False(t, paths[0].IsRejected())
		require.Equal(t, 1, peer.adjRibIn.Accepted([]bgp.Family{family}))
	})
}

func TestFilterpathWithRejectPolicy(t *testing.T) {
	rib1 := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p1 := newPeerandInfo(t, 1, 2, "192.168.0.1", rib1)
	rib2 := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p2 := newPeerandInfo(t, 1, 3, "192.168.0.2", rib2)

	comSet1 := oc.CommunitySet{
		CommunitySetName: new("comset1"),
		CommunityList:    []string{"100:100"},
	}
	s, _ := table.NewCommunitySet(comSet1)
	err := p2.policy.AddDefinedSet(s, false)
	assert.NoError(t, err)

	statement := oc.Statement{
		Name: new("stmt1"),
		Conditions: oc.Conditions{
			BgpConditions: oc.BgpConditions{
				MatchCommunitySet: oc.MatchCommunitySet{
					CommunitySet: new("comset1"),
				},
			},
		},
		Actions: oc.Actions{
			RouteDisposition: new(oc.ROUTE_DISPOSITION_REJECT_ROUTE),
		},
	}
	policy := oc.PolicyDefinition{
		Name:       new("policy1"),
		Statements: []oc.Statement{statement},
	}
	p, _ := table.NewPolicy(policy)
	err = p2.policy.AddPolicy(p, false)
	assert.NoError(t, err)

	policies := []*oc.PolicyDefinition{
		{
			Name: new("policy1"),
		},
	}
	err = p2.policy.AddPolicyAssignment(p2.TableID(), table.POLICY_DIRECTION_EXPORT, policies, new(table.ROUTE_TYPE_ACCEPT))
	assert.NoError(t, err)

	srv := NewBgpServer()
	for _, addCommunity := range []bool{false, true, false, true} {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
		pa1 := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{1})}), bgp.NewPathAttributeLocalPref(200)}
		if addCommunity {
			pa1 = append(pa1, bgp.NewPathAttributeCommunities([]uint32{100<<16 | 100}))
		}
		path1 := table.NewPath(bgp.RF_IPv4_UC, p1.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, pa1, time.Now())
		new, _ := process(rib2, []*table.Path{path1})
		assert.Equal(t, new, path1)
		path2 := sendForTest(srv, p2, new)
		if addCommunity {
			assert.True(t, path2.IsWithdraw)
		} else {
			assert.False(t, path2.IsWithdraw)
		}
	}
}

func TestPeerGroup(test *testing.T) {
	assert := assert.New(test)
	s := NewBgpServer()
	err := s.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(err)

	go s.Serve()
	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	g := &oc.PeerGroup{
		Config: oc.PeerGroupConfig{
			PeerAs:        new(uint32(2)),
			PeerGroupName: new("g"),
		},
	}
	err = s.addPeerGroup(g)
	assert.NoError(err)

	n := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
			PeerGroup:       new("g"),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				PassiveMode: new(true),
			},
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(n)})
	assert.NoError(err)

	t := NewBgpServer()
	go t.Serve()
	err = t.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer t.StopBgp(context.Background(), &api.StopBgpRequest{})

	m := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
			PeerAs:          new(uint32(1)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort: new(uint16(10179)),
			},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{
				ConnectRetry:           new(float64(1)),
				IdleHoldTimeAfterReset: new(float64(1)),
			},
		},
	}

	establishedWaiter := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)

	err = t.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(m)})
	assert.NoError(err)

	establishedWaiter.Wait(test, 10*time.Second)
}

// The admin down handling used to zero the whole NeighborState container.
// The config mirrors in it were never put back, so a disabled neighbor
// reported an empty description, peer group, local AS and peer type for good.
func TestAdminDownKeepsConfigMirrors(t *testing.T) {
	assert := assert.New(t)

	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	err = s.AddPeerGroup(context.Background(), &api.AddPeerGroupRequest{
		PeerGroup: &api.PeerGroup{
			Conf: &api.PeerGroupConf{
				PeerGroupName: new("g"),
				PeerAsn:       new(uint32(2)),
			},
		},
	})
	assert.NoError(err)

	const addr = "127.0.0.2"

	err = s.AddPeer(context.Background(), &api.AddPeerRequest{
		Peer: &api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: new(addr),
				PeerAsn:         new(uint32(2)),
				PeerGroup:       new("g"),
				Description:     new("peer one"),
			},
			Transport: &api.Transport{
				PassiveMode: new(true),
			},
			Timers: &api.Timers{
				Config: &api.TimersConfig{
					ConnectRetry:           new(uint64(1)),
					IdleHoldTimeAfterReset: new(uint64(1)),
				},
			},
		},
	})
	assert.NoError(err)

	checkMirrors := func(when string) {
		var st *api.PeerState
		err := s.ListPeer(context.Background(), &api.ListPeerRequest{}, func(p *api.Peer) {
			st = p.GetState()
		})
		assert.NoError(err, when)
		if !assert.NotNil(st, when) {
			return
		}
		assert.Equal("g", st.GetPeerGroup(), when)
		assert.Equal("peer one", st.GetDescription(), when)
		assert.Equal(uint32(1), st.GetLocalAsn(), when)
		assert.Equal(api.PeerType_PEER_TYPE_EXTERNAL, st.GetType(), when)
		assert.Equal(addr, st.GetNeighborAddress(), when)
	}

	checkMirrors("after add")

	// Reach a state the peer leaves when it is disabled, so that the disable
	// below is sure to drive one state change.
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)

	// The wipe ran while the peer was admin down, on the way to idle. The
	// idle event is broadcast after it, so waiting for idle means the wipe
	// has already happened.
	idleWaiter := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
	err = s.DisablePeer(context.Background(), &api.DisablePeerRequest{Address: addr})
	assert.NoError(err)
	idleWaiter.Wait(t, 10*time.Second)

	checkMirrors("after disable")

	err = s.EnablePeer(context.Background(), &api.EnablePeerRequest{Address: addr})
	assert.NoError(err)
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)

	checkMirrors("after enable")
}

// PeerInfo is rebuilt every time the session reaches established, and it
// takes remove-private-as from State.RemovePrivateAs. Admin down used to
// clear that field, so a peer that was disabled and enabled again stopped
// removing private AS numbers and leaked them to its eBGP peer.
func TestRemovePrivateAsSurvivesAdminDown(t *testing.T) {
	assert := assert.New(t)

	const privateAs = 64512

	s1 := NewBgpServer()
	go s1.Serve()
	err := s1.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(100)), RouterId: new("1.1.1.1"), ListenPort: new(int32(10179))},
	})
	assert.NoError(err)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})

	s2 := NewBgpServer()
	go s2.Serve()
	err = s2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(200)), RouterId: new("2.2.2.2"), ListenPort: new(int32(-1))},
	})
	assert.NoError(err)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	err = s1.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(200)),
			RemovePrivate:   new(api.RemovePrivate_REMOVE_PRIVATE_ALL),
		},
		Transport: &api.Transport{PassiveMode: new(true)},
		Timers: &api.Timers{
			Config: &api.TimersConfig{ConnectRetry: new(uint64(1)), IdleHoldTimeAfterReset: new(uint64(1))},
		},
	}})
	assert.NoError(err)

	err = s2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: new("127.0.0.1"), PeerAsn: new(uint32(100))},
		Transport: &api.Transport{RemotePort: new(uint32(10179))},
		Timers: &api.Timers{
			Config: &api.TimersConfig{ConnectRetry: new(uint64(1)), IdleHoldTimeAfterReset: new(uint64(1))},
		},
	}})
	assert.NoError(err)

	waitPeerState(t, s1, api.PeerState_SESSION_STATE_ESTABLISHED, 20*time.Second)

	// announce a path whose AS path holds a private AS number.
	announce := func(prefix string) {
		_, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{
			mustApi2apiutilPath(&api.Path{
				Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
				Nlri: &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
					Prefix: prefix, PrefixLen: 24,
				}}},
				Pattrs: []*api.Attribute{
					{Attr: &api.Attribute_Origin{Origin: &api.OriginAttribute{Origin: 0}}},
					{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{NextHop: "10.0.0.1"}}},
					{Attr: &api.Attribute_AsPath{AsPath: &api.AsPathAttribute{
						Segments: []*api.AsSegment{{Type: 2, Numbers: []uint32{privateAs}}},
					}}},
				},
			}),
		}})
		assert.NoError(err)
	}

	// asPath waits for s2 to hold prefix and returns the AS path it got.
	asPath := func(prefix string) []uint32 {
		var got []uint32
		assert.Eventually(func() bool {
			got = nil
			//nolint:errcheck // the callback records what it finds
			s2.ListPath(apiutil.ListPathRequest{
				TableType: api.TableType_TABLE_TYPE_GLOBAL,
				Family:    bgp.RF_IPv4_UC,
			}, func(nlri bgp.NLRI, paths []*apiutil.Path) {
				if nlri.String() != prefix {
					return
				}
				for _, p := range paths {
					for _, a := range p.Attrs {
						if ap, ok := a.(*bgp.PathAttributeAsPath); ok {
							for _, v := range ap.Value {
								got = append(got, v.GetAS()...)
							}
						}
					}
				}
			})
			return got != nil
		}, 10*time.Second, 100*time.Millisecond, "s2 never received %s", prefix)
		return got
	}

	announce("10.1.0.0")
	assert.Equal([]uint32{100}, asPath("10.1.0.0/24"), "before disable")

	idleWaiter := newPeerStateWaiter(s1, api.PeerState_SESSION_STATE_IDLE)
	err = s1.DisablePeer(context.Background(), &api.DisablePeerRequest{Address: "127.0.0.1"})
	assert.NoError(err)
	idleWaiter.Wait(t, 20*time.Second)

	err = s1.EnablePeer(context.Background(), &api.EnablePeerRequest{Address: "127.0.0.1"})
	assert.NoError(err)
	waitPeerState(t, s1, api.PeerState_SESSION_STATE_ESTABLISHED, 30*time.Second)

	// a second prefix, so that the check cannot pass on what the first
	// session advertised.
	announce("10.2.0.0")
	assert.Equal([]uint32{100}, asPath("10.2.0.0/24"), "after enable")
}

func TestDynamicNeighbor(t *testing.T) {
	assert := assert.New(t)
	s1 := NewBgpServer()
	err := s1.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(err)
	go s1.Serve()
	err = s1.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})

	g := &oc.PeerGroup{
		Config: oc.PeerGroupConfig{
			PeerAs:        new(uint32(2)),
			PeerGroupName: new("g"),
		},
	}
	err = s1.addPeerGroup(g)
	assert.NoError(err)

	d := &api.AddDynamicNeighborRequest{
		DynamicNeighbor: &api.DynamicNeighbor{
			Prefix:    "127.0.0.0/24",
			PeerGroup: "g",
		},
	}
	err = s1.AddDynamicNeighbor(context.Background(), d)
	assert.NoError(err)

	s2 := NewBgpServer()
	go s2.Serve()
	err = s2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	m := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
			PeerAs:          new(uint32(1)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort: new(uint16(10179)),
			},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{
				ConnectRetry:           new(float64(1)),
				IdleHoldTimeAfterReset: new(float64(1)),
			},
		},
	}
	establisedWaiter := newPeerStateWaiter(s2, api.PeerState_SESSION_STATE_ESTABLISHED)

	err = s2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(m)})
	assert.NoError(err)

	establisedWaiter.Wait(t, 10*time.Second)
}

// TestDynamicNeighborUnknownPeerGroup verifies that the dynamic neighbor API rejects a peer group
// that does not exist instead of dereferencing a nil peerGroup and killing the daemon. The config
// file path validates this in oc.DynamicNeighbor.validate; the API path must do the same.
func TestDynamicNeighborUnknownPeerGroup(t *testing.T) {
	assert := assert.New(t)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	err = s.addPeerGroup(&oc.PeerGroup{
		Config: oc.PeerGroupConfig{
			PeerAs:        new(uint32(2)),
			PeerGroupName: new("g"),
		},
	})
	assert.NoError(err)

	for _, name := range []string{"missing-pg", ""} {
		err = s.AddDynamicNeighbor(context.Background(), &api.AddDynamicNeighborRequest{
			DynamicNeighbor: &api.DynamicNeighbor{
				Prefix:    "127.0.0.0/24",
				PeerGroup: name,
			},
		})
		assert.Error(err, "peer group %q", name)

		err = s.DeleteDynamicNeighbor(context.Background(), &api.DeleteDynamicNeighborRequest{
			Prefix:    "127.0.0.0/24",
			PeerGroup: name,
		})
		assert.Error(err, "peer group %q", name)
	}

	// The existing peer group is still usable for both operations.
	err = s.AddDynamicNeighbor(context.Background(), &api.AddDynamicNeighborRequest{
		DynamicNeighbor: &api.DynamicNeighbor{
			Prefix:    "127.0.0.0/24",
			PeerGroup: "g",
		},
	})
	assert.NoError(err)

	err = s.DeleteDynamicNeighbor(context.Background(), &api.DeleteDynamicNeighborRequest{
		Prefix:    "127.0.0.0/24",
		PeerGroup: "g",
	})
	assert.NoError(err)
}

// TestDynamicNeighborIsAlwaysPassive verifies that a dynamic neighbor never dials out, whatever the peer
// group says. The peer is built only after a connection was accepted, and it is deleted when that session
// goes down, so an outgoing connection would be to an address gobgp only knows because the remote used it.
func TestDynamicNeighborIsAlwaysPassive(t *testing.T) {
	for _, groupPassive := range []bool{false, true} {
		t.Run(fmt.Sprintf("peer_group_passive_mode_%t", groupPassive), func(t *testing.T) {
			pg := &oc.PeerGroup{
				Config: oc.PeerGroupConfig{
					PeerGroupName: new("g"),
					PeerAs:        new(uint32(2)),
				},
				Transport: oc.Transport{
					Config: oc.TransportConfig{PassiveMode: new(groupPassive)},
				},
			}
			p := newDynamicPeer(&oc.Global{Config: oc.GlobalConfig{As: new(uint32(1))}}, "127.0.0.1", pg, nil, nil, logger)
			require.NotNil(t, p)
			assert.True(t, p.fsm.pConf.ReadOnly().Transport.Config.GetPassiveMode())
		})
	}
}

// TestDynamicNeighborBfd verifies that BFD is registered for a dynamic neighbor when the peer group has
// BFD enabled (the accept path), and deregistered when the neighbor goes away (the stop path). Without
// the fix, BFD never runs for dynamic peers.
func TestDynamicNeighborBfd(t *testing.T) {
	assert := assert.New(t)
	s1 := NewBgpServer()
	go s1.Serve()
	err := s1.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s1.Stop()

	// peer group with BFD enabled; dynamic neighbors inherit this config.
	g := &oc.PeerGroup{
		Config: oc.PeerGroupConfig{
			PeerAs:        new(uint32(2)),
			PeerGroupName: new("g"),
		},
		Bfd: oc.Bfd{
			Config: oc.BfdConfig{
				Enabled:                  new(true),
				DetectionMultiplier:      new(uint8(3)),
				RequiredMinimumReceive:   new(uint32(300000)),
				DesiredMinimumTxInterval: new(uint32(300000)),
			},
		},
	}
	err = s1.addPeerGroup(g)
	assert.NoError(err)

	err = s1.AddDynamicNeighbor(context.Background(), &api.AddDynamicNeighborRequest{
		DynamicNeighbor: &api.DynamicNeighbor{
			Prefix:    "127.0.0.0/24",
			PeerGroup: "g",
		},
	})
	assert.NoError(err)

	s2 := NewBgpServer()
	go s2.Serve()
	err = s2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s2.Stop()

	m := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
			PeerAs:          new(uint32(1)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{RemotePort: new(uint16(10179))},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{ConnectRetry: new(float64(1)), IdleHoldTimeAfterReset: new(float64(1))},
		},
	}
	waiter := newPeerStateWaiter(s2, api.PeerState_SESSION_STATE_ESTABLISHED)
	err = s2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(m)})
	assert.NoError(err)
	waiter.Wait(t, 10*time.Second)

	countBfd := func() int {
		count := 0
		s1.ListBfdPeer(context.Background(), func(string, *api.BfdPeerState) { count++ })

		return count
	}

	// the accept path registers a BFD peer for the dynamic neighbor (inherited peer-group BFD).
	assert.Eventually(func() bool { return countBfd() == 1 }, 5*time.Second, 100*time.Millisecond,
		"expected a BFD peer registered for the dynamic neighbor")

	// tearing the session down removes the dynamic neighbor and deregisters its BFD peer.
	err = s2.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: "127.0.0.1"})
	assert.NoError(err)
	assert.Eventually(func() bool { return countBfd() == 0 }, 10*time.Second, 100*time.Millisecond,
		"expected the BFD peer removed when the dynamic neighbor goes away")
}

func TestListPeerEndOfRibSent(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	sender := runNewServer(t, 65001, "192.0.2.1", int32(port))
	t.Cleanup(sender.Stop)
	receiver := runNewServer(t, 65002, "192.0.2.2", -1)
	t.Cleanup(receiver.Stop)
	families := []oc.AfiSafiType{oc.AFI_SAFI_TYPE_IPV4_UNICAST, oc.AFI_SAFI_TYPE_IPV6_UNICAST}
	enableGR := func(_ *BgpServer, _ *oc.Global, n *oc.Neighbor) { n.GracefulRestart.Config.Enabled = new(true) }
	ctx := t.Context()
	require.NoError(t, peerTwoServers(t, ctx, sender, receiver, families, true, enableGR))

	check := func(established bool) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var p *api.Peer
			require.NoError(c, sender.ListPeer(ctx, &api.ListPeerRequest{}, func(peer *api.Peer) { p = peer }))
			require.NotNil(c, p)
			assert.Equal(c, established, p.State.SessionState == api.PeerState_SESSION_STATE_ESTABLISHED)
			require.Len(c, p.AfiSafis, len(families))
			for _, af := range p.AfiSafis {
				assert.Equal(c, established, af.MpGracefulRestart.State.EndOfRibSent, af.State.Family)
			}
		}, 10*time.Second, 10*time.Millisecond)
	}
	require.NoError(t, peerTwoServers(t, ctx, receiver, sender, families, false, enableGR))
	check(true)
	require.NoError(t, receiver.DisablePeer(ctx, &api.DisablePeerRequest{Address: "127.0.0.1"}))
	check(false)
}

func TestListPeerQueuedEOR(t *testing.T) {
	s := newRTCTestServer(t)
	p := newOutgoingTestPeer(t, s, "192.0.2.1", 65002, nil)
	p.fsm.recvOpen = grOpen(t)
	p.fsm.outgoingCh.In() <- &fsmOutgoingMsg{Paths: []*table.Path{table.NewEOR(bgp.RF_IPv4_UC)}}

	var got *api.Peer
	require.NoError(t, s.ListPeer(t.Context(), &api.ListPeerRequest{Address: p.ID()}, func(peer *api.Peer) { got = peer }))
	require.NotNil(t, got)
	assert.Equal(t, uint32(1), got.State.Queues.Output)
	assert.Zero(t, got.State.Queues.Input)
	require.Len(t, got.AfiSafis, 1)
	assert.False(t, got.AfiSafis[0].MpGracefulRestart.State.EndOfRibSent)
}

func TestGracefulRestartTimerExpired(t *testing.T) {
	afiSafis := []*api.AfiSafi{
		{
			Config: &api.AfiSafiConfig{
				Family:  apiutil.ToApiFamily(bgp.AFI_IP, bgp.SAFI_UNICAST),
				Enabled: new(true),
			},
			MpGracefulRestart: &api.MpGracefulRestart{
				Config: &api.MpGracefulRestartConfig{
					Enabled: new(true),
				},
			},
			LongLivedGracefulRestart: &api.LongLivedGracefulRestart{
				Config: &api.LongLivedGracefulRestartConfig{
					Enabled:            new(true),
					LongLivedStaleTime: new(uint32(10)),
				},
			},
		},
	}

	s1 := NewBgpServer()
	go s1.Serve()
	err := s1.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(t, err)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})

	p1 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
		GracefulRestart: &api.GracefulRestart{
			Enabled:          new(true),
			RestartTime:      new(uint32(minConnectRetryInterval)),
			LonglivedEnabled: new(true),
		},
		AfiSafis: afiSafis,
	}
	err = s1.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p1})
	assert.NoError(t, err)

	s2 := NewBgpServer()
	go s2.Serve()
	err = s2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)

	p2 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(1)),
		},
		Transport: &api.Transport{
			RemotePort: new(uint32(10179)),
		},
		GracefulRestart: &api.GracefulRestart{
			Enabled:          new(true),
			RestartTime:      new(uint32(1)),
			LonglivedEnabled: new(true),
		},
		AfiSafis: afiSafis,
		Timers: &api.Timers{
			Config: &api.TimersConfig{
				ConnectRetry:           new(uint64(1)),
				IdleHoldTimeAfterReset: new(uint64(1)),
			},
		},
	}

	establishedWaiter := newPeerStateWaiter(s2, api.PeerState_SESSION_STATE_ESTABLISHED)

	err = s2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p2})
	assert.NoError(t, err)

	establishedWaiter.Wait(t, 10*time.Second)

	// Force TCP session disconnected in order to cause Graceful Restart at s1
	// side.
	for _, n := range s2.neighborMap {
		n.fsm.conn.Close()
	}
	err = s2.StopBgp(context.Background(), &api.StopBgpRequest{})
	assert.NoError(t, err)

	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		_ = s1.ListPeer(context.Background(), &api.ListPeerRequest{}, func(peer *api.Peer) {
			assert.True(collect, peer.GracefulRestart.PeerRestarting)
			for _, af := range peer.AfiSafis {
				assert.True(collect, af.MpGracefulRestart.State.Running)
			}
		})
	}, time.Second, 10*time.Millisecond)

	// s2 does not come back, so the restart timer (2 seconds) expires. Then
	// LLGR takes over from GR.
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		_ = s1.ListPeer(context.Background(), &api.ListPeerRequest{}, func(peer *api.Peer) {
			for _, af := range peer.AfiSafis {
				assert.False(collect, af.MpGracefulRestart.State.Running)
				assert.True(collect, af.LongLivedGracefulRestart.State.Running)
			}
		})
	}, 10*time.Second, 10*time.Millisecond)
}

func TestTcpConnectionClosedAfterPeerDel(t *testing.T) {
	// With the current design, we can't intercept the transition.
	t.Skip("This test is temporarily disabled")

	assert := assert.New(t)
	s1 := NewBgpServer()
	go s1.Serve()
	err := s1.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})

	p1 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
	}

	activeWaiter := newPeerStateWaiter(s1, api.PeerState_SESSION_STATE_ACTIVE)

	err = s1.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p1})
	assert.NoError(err)

	activeWaiter.Wait(t, 10*time.Second)

	// We delete the peer incoming channel from the server list so that we can
	// intercept the transition from ACTIVE state to OPENSENT state.
	neighbor1 := s1.neighborMap[netip.MustParseAddr(p1.Conf.GetNeighborAddress())]
	// incoming := neighbor1.fsm.h.msgCh
	// err = s1.mgmtOperation(func() error {
	// 	s1.delIncoming(incoming)
	// 	return nil
	// }, true)
	// assert.NoError(err)

	s2 := NewBgpServer()
	go s2.Serve()
	err = s2.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	p2 := &api.Peer{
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
	}

	err = s2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p2})
	assert.NoError(err)

	// Wait for the s1 to receive the tcp connection from s2.
	// ev := <-incoming.Out()
	// msg := ev.(*fsmMsg)
	// nextState := msg.MsgData.(bgp.FSMState)
	// assert.Equal(nextState, bgp.BGP_FSM_OPENSENT)
	// assert.NotEmpty(msg.fsm.conn)
	//
	// // Add the peer incoming channel back to the server
	// err = s1.mgmtOperation(func() error {
	// 	s1.addIncoming(incoming)
	// 	return nil
	// }, true)
	// assert.NoError(err)
	//
	// // Delete the peer from s1.
	// err = s1.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: p1.Conf.NeighborAddress})
	// assert.NoError(err)
	//
	// // Send the message OPENSENT transition message again to the server.
	// incoming.In() <- msg

	// Wait for peer connection channel to be closed and check that the open
	// tcp connection has also been closed.
	<-neighbor1.fsm.connCh
	assert.Empty(neighbor1.fsm.conn)

	establishedWaiter := newPeerStateWaiter(s2, api.PeerState_SESSION_STATE_ESTABLISHED)

	// Check that we can establish the peering when re-adding the peer.
	err = s1.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p1})
	assert.NoError(err)

	establishedWaiter.Wait(t, 10*time.Second)
}

func TestFamiliesForSoftreset(t *testing.T) {
	f := func(f bgp.Family) oc.AfiSafi {
		return oc.AfiSafi{
			State: oc.AfiSafiState{
				Family: f,
			},
		}
	}
	peer := &peer{
		fsm: &fsm{},
	}
	peer.fsm.pConf.Update(&oc.Neighbor{
		AfiSafis: []oc.AfiSafi{f(bgp.RF_RTC_UC), f(bgp.RF_IPv4_UC), f(bgp.RF_IPv6_UC)},
	})

	families := familiesForSoftreset(peer, bgp.RF_IPv4_UC)
	assert.Equal(t, len(families), 1)
	assert.Equal(t, families[0], bgp.RF_IPv4_UC)

	families = familiesForSoftreset(peer, bgp.RF_RTC_UC)
	assert.Equal(t, len(families), 1)
	assert.Equal(t, families[0], bgp.RF_RTC_UC)

	families = familiesForSoftreset(peer, bgp.Family(0))
	assert.Equal(t, len(families), 2)
	assert.NotContains(t, families, bgp.RF_RTC_UC)
}

func runNewServer(t *testing.T, as uint32, routerID string, listenPort int32) *BgpServer {
	s := NewBgpServer()
	go s.Serve()
	if err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(as),
			RouterId:   new(routerID),
			ListenPort: new(listenPort),
		},
	}); err != nil {
		t.Errorf("Failed to start server %s: %s", s.bgpConfig.Global.Config.RouterId, err)
	}
	return s
}

type peerOption func(peer *BgpServer, g *oc.Global, p *oc.Neighbor)

func setPeerAddressOpt(peer *BgpServer, g *oc.Global, p *oc.Neighbor) {
	p.Transport.Config.LocalAddress = g.Config.LocalAddressList[0]
	p.Config.NeighborAddress = peer.bgpConfig.Global.Config.LocalAddressList[0]
}

func peerTwoServers(t *testing.T, ctx context.Context, server, peer *BgpServer, families []oc.AfiSafiType, isPassive bool, opts ...peerOption) error {
	neighborConfig := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
			PeerAs:          peer.bgpConfig.Global.Config.As,
		},
		AfiSafis: oc.AfiSafis{},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort: new(uint16(peer.bgpConfig.Global.Config.GetPort())),
			},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{
				ConnectRetry:           new(float64(1)),
				IdleHoldTimeAfterReset: new(float64(1)),
			},
		},
	}

	for _, opt := range opts {
		opt(peer, &server.bgpConfig.Global, neighborConfig)
	}

	if isPassive {
		neighborConfig.Transport.Config.PassiveMode = new(true)
	}

	for _, family := range families {
		neighborConfig.AfiSafis = append(neighborConfig.AfiSafis, oc.AfiSafi{
			Config: oc.AfiSafiConfig{
				AfiSafiName: new(family),
				Enabled:     new(true),
			},
		})
	}

	if err := server.AddPeer(ctx, &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(neighborConfig)}); err != nil {
		t.Fatal(err)
	}
	return nil
}

func peerServers(t *testing.T, ctx context.Context, servers []*BgpServer, families []oc.AfiSafiType, opts ...peerOption) error {
	for i, server := range servers {
		for j, peer := range servers {
			if i == j {
				continue
			}
			// first server to get neighbor config is passive to hopefully make handshake faster
			if err := peerTwoServers(t, ctx, server, peer, families, i < j, opts...); err != nil {
				return err
			}
		}
	}

	return nil
}

func parseRDRT(rdStr string) (bgp.RouteDistinguisherInterface, bgp.ExtendedCommunityInterface, error) {
	rd, err := bgp.ParseRouteDistinguisher(rdStr)
	if err != nil {
		return nil, nil, err
	}

	rt, err := bgp.ParseExtendedCommunity(bgp.EC_SUBTYPE_ROUTE_TARGET, rdStr)
	if err != nil {
		return nil, nil, err
	}
	return rd, rt, nil
}

func addVrf(t *testing.T, s *BgpServer, vrfName, rdStr string, importRtsStr []string, exportRtsStr []string, id uint32) {
	rd, _, err := parseRDRT(rdStr)
	if err != nil {
		t.Fatal(err)
	}

	importRts := make([]bgp.ExtendedCommunityInterface, 0, len(importRtsStr))
	for _, importRtStr := range importRtsStr {
		_, rt, err := parseRDRT(importRtStr)
		if err != nil {
			t.Fatal(err)
		}
		importRts = append(importRts, rt)
	}

	exportRts := make([]bgp.ExtendedCommunityInterface, 0, len(exportRtsStr))
	for _, exportRtStr := range exportRtsStr {
		_, rt, err := parseRDRT(exportRtStr)
		if err != nil {
			t.Fatal(err)
		}
		exportRts = append(exportRts, rt)
	}
	irt, _ := apiutil.MarshalRTs(importRts)
	ert, _ := apiutil.MarshalRTs(exportRts)
	v, _ := apiutil.MarshalRD(rd)

	req := &api.AddVrfRequest{
		Vrf: &api.Vrf{
			Name:     vrfName,
			ImportRt: irt,
			ExportRt: ert,
			Rd:       v,
			Id:       id,
		},
	}
	if err = s.AddVrf(context.Background(), req); err != nil {
		t.Fatal(err)
	}
}

// A peer is interested in a VPN path only through the Route Targets of the
// path. An RTC NLRI that carries a Route Origin must not match a VPN path
// that carries the same Route Origin.
func TestInterestedInMatchesOnlyRouteTargets(t *testing.T) {
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true)
	origin := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 65000, 1, true)

	rd, _ := bgp.ParseRouteDistinguisher("65000:1")
	prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"), *bgp.NewMPLSLabelStack(100), rd)
	vpnPath := func(ec bgp.ExtendedCommunityInterface) *table.Path {
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{ec}),
		}
		return table.NewPath(bgp.RF_IPv4_VPN, &table.PeerInfo{}, bgp.PathNLRI{NLRI: prefix}, false, attrs, time.Now())
	}
	rtcPath := func(ec bgp.ExtendedCommunityInterface) *table.Path {
		attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
		nlri := bgp.NewRouteTargetMembershipNLRI(65001, ec)
		return table.NewPath(bgp.RF_RTC_UC, &table.PeerInfo{}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now())
	}

	p := &peer{rtmHandler: table.NewRouteTargetMembershipHandler()}
	p.rtmHandler.SyncAfterImport(rtcPath(origin))
	assert.False(t, p.interestedIn(vpnPath(origin)))

	p.rtmHandler.SyncAfterImport(rtcPath(rt))
	assert.True(t, p.interestedIn(vpnPath(rt)))
}

func TestDoNotReactToDuplicateRTCMemberships(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 10179)
	err := s1.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)
	s2 := runNewServer(t, 1, "2.2.2.2", 20179)
	err = s2.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)

	addVrf(t, s1, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)
	addVrf(t, s2, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)

	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	watcher, err := s1.watch(WatchUpdate(true, "", ""))
	require.NoError(t, err)

	panh1, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("2.2.2.2"))
	// Add route to vrf1 on s2
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh1,
	}
	prefix, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"))
	path, _ := apiutil.NewPath(bgp.RF_IPv4_UC, prefix, false, attrs, time.Now())

	if _, err := s2.AddPath(
		apiutil.AddPathRequest{
			VRFID: "vrf1",
			Paths: []*apiutil.Path{mustApi2apiutilPath(path)},
		}); err != nil {
		t.Fatal(err)
	}

	// s1 should receive this route from s2
	t1 := time.NewTimer(30 * time.Second)
	for found := false; !found; {
		select {
		case ev := <-watcher.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix {
							t.Logf("tester found expected prefix: %s", vpnPath.Prefix)
							found = true
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix.Addr())
						}
					}
				}
			}
		case <-t1.C:
			t.Fatalf("timeout while waiting for update path event")
		}
	}
	t1.Stop()

	// fabricate duplicated rtc message from s1
	// s2 should not send vpn route again
	_, rt, err := parseRDRT("111:111")
	if err != nil {
		t.Fatal(err)
	}
	panh2, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("1.1.1.1"))
	rtcNLRI := bgp.NewRouteTargetMembershipNLRI(1, rt)
	rtcPath := table.NewPath(bgp.RF_RTC_UC, &table.PeerInfo{
		AS:      1,
		Address: netip.MustParseAddr("127.0.0.1"),
		LocalID: netip.MustParseAddr("2.2.2.2"),
		ID:      netip.MustParseAddr("1.1.1.1"),
	}, bgp.PathNLRI{NLRI: rtcNLRI}, false, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh2,
	}, time.Now())

	s1Peer := s2.neighborMap[netip.MustParseAddr("127.0.0.1")]
	s2.propagateUpdate(s1Peer, []*table.Path{rtcPath})

	t2 := time.NewTimer(2 * time.Second)
	for done := false; !done; {
		select {
		case ev := <-watcher.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						t.Fatalf("vpn prefix %s was unexpectedly received", vpnPath.Prefix)
					}
				}
			}
		case <-t2.C:
			t.Logf("await update done")
			done = true
		}
	}

	err = s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	assert.NoError(t, err)
	err = s2.StopBgp(context.Background(), &api.StopBgpRequest{})
	assert.NoError(t, err)
}

func TestUnmatchedRTCWithdrawalDoesNotPropagate(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1111)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	}))

	peerSource := newPeerandInfo(t, 1111, 1112, "10.1.142.66", s.globalRib)
	target := newPeerandInfo(t, 1111, 1113, "10.1.142.65", s.globalRib)
	peerSource.policy = s.policy
	target.policy = s.policy
	peerSource.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
	target.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
	target.fsm.familyMap.Store(map[bgp.Family]bgp.BGPAddPathMode{
		bgp.RF_RTC_UC: bgp.BGP_ADD_PATH_NONE,
	})

	targetAddress := netip.MustParseAddr("10.1.142.65")
	require.NoError(t, s.mgmtOperation(func() error {
		s.neighborMap[targetAddress] = target
		return nil
	}, true))
	t.Cleanup(func() {
		require.NoError(t, s.mgmtOperation(func() error {
			delete(s.neighborMap, targetAddress)
			return nil
		}, false))
		cleanInfiniteChannel(target.fsm.outgoingCh)
		require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
	})

	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65534, 4, true)
	rtcNLRI := bgp.NewRouteTargetMembershipNLRI(1111, rt)
	nextHop, err := bgp.NewPathAttributeNextHop(netip.IPv4Unspecified())
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		nextHop,
	}

	// Keep a path for this NLRI in the Loc-RIB, but from a different source.
	// The withdrawal below must therefore be unmatched by source.
	installedSource := &table.PeerInfo{
		AS:      1114,
		ID:      netip.MustParseAddr("10.1.142.67"),
		Address: netip.MustParseAddr("10.1.142.67"),
	}
	installed := table.NewPath(
		bgp.RF_RTC_UC,
		installedSource,
		bgp.PathNLRI{NLRI: rtcNLRI},
		false,
		attrs,
		time.Now(),
	)
	s.globalRib.Update(installed)

	phantomWithdraw := table.NewPath(
		bgp.RF_RTC_UC,
		peerSource.peerInfo.Load(),
		bgp.PathNLRI{NLRI: rtcNLRI},
		true,
		attrs,
		time.Now(),
	)

	s.propagateUpdate(peerSource, []*table.Path{phantomWithdraw})

	select {
	case outgoing := <-target.fsm.outgoingCh.Out():
		t.Fatalf("unexpected outbound RTC update: %#v", outgoing)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestDelVrfWithRTC(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	err := s1.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)
	s2 := runNewServer(t, 1, "2.2.2.2", 20179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})
	err = s2.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)

	addVrf(t, s1, "vrf1", "111:111", []string{"111:111"}, []string{}, 1)
	addVrf(t, s2, "vrf1", "111:111", []string{}, []string{"111:111"}, 1)

	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	watcher1, err := s1.watch(WatchUpdate(true, "", ""))
	require.NoError(t, err)
	watcher2, err := s2.watch(WatchUpdate(true, "", ""))
	require.NoError(t, err)

	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("2.2.2.2"))
	// Add route to vrf1 on s2
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{
			bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true),
		}),
	}
	prefix, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"))
	path, _ := apiutil.NewPath(bgp.RF_IPv4_UC, prefix, false, attrs, time.Now())

	if _, err := s2.AddPath(apiutil.AddPathRequest{VRFID: "vrf1", Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
		t.Fatal(err)
	}

	// s1 should receive this route from s2
	t1 := time.NewTimer(30 * time.Second)
	for found := false; !found; {
		select {
		case ev := <-watcher1.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix {
							t.Logf("tester found expected prefix: %s", vpnPath.Prefix)
							found = true
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix.Addr())
						}
					}
				}
			}
		case <-t1.C:
			t.Fatalf("timeout while waiting for update path event")
		}
	}
	t1.Stop()

	req := &api.DeleteVrfRequest{
		Name: "vrf1",
	}
	if err := s1.DeleteVrf(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	t2 := time.NewTimer(10 * time.Second)
	withdrawRTC := false
	withdrawVPN := false
	for !withdrawRTC || !withdrawVPN {
		select {
		case ev := <-watcher1.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix && path.IsWithdraw {
							t.Logf("tester found expected withdrawn prefix: %s", vpnPath.Prefix)
							withdrawVPN = true
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix.Addr())
						}
					}
				}
			}
		case ev := <-watcher2.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if rtm, ok := path.GetNlri().(*bgp.RouteTargetMembershipNLRI); ok {
						if path.IsWithdraw {
							t.Logf("rtm is withdrawn: %s", rtm.String())
							withdrawRTC = true
						}
					}
				}
			}
		case <-t2.C:
			t.Fatalf("timeout while waiting for withdrawn paths")
		}
	}
}

func TestSameRTCMessagesWithOneDifferrence(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	err := s1.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)
	s2 := runNewServer(t, 1, "2.2.2.2", 20179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})
	err = s2.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)

	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	watcher1, err := s1.watch(WatchUpdate(true, "", ""))
	require.NoError(t, err)
	watcher2, err := s2.watch(WatchUpdate(true, "", ""))
	require.NoError(t, err)

	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true)

	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("3.3.3.3"))
	// VPN Path:
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt}),
	}
	rd, _ := bgp.ParseRouteDistinguisher("100:100")
	labels := bgp.NewMPLSLabelStack(100, 200)
	prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"), *labels, rd)
	path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs, time.Now())

	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
		t.Fatal(err)
	}

	panh, _ = bgp.NewPathAttributeNextHop(netip.IPv4Unspecified())
	attrsNH0 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}
	pathRtc0, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt), false, attrsNH0, time.Now())
	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc0)}}); err != nil {
		t.Fatal(err)
	}

	// s1 should receive this route from s2
	t1 := time.NewTimer(30 * time.Second)
	for found := false; !found; {
		select {
		case ev := <-watcher1.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix {
							t.Logf("tester found expected prefix: %s", vpnPath.Prefix)
							found = true
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix)
						}
					}
				}
			}
		case <-t1.C:
			t.Fatalf("timeout while waiting for update path event")
		}
	}
	t1.Stop()

	// Extra ExtComm for small difference between RTC messages:
	rt200 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 200, 200, true)
	attrsNH1 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt200}),
		panh,
	}
	pathRtc1, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt), false, attrsNH1, time.Now())
	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc1)}}); err != nil {
		t.Fatal(err)
	}

	// s1 should not receive withdrawn route from s2
	t1 = time.NewTimer(5 * time.Second)
	rtcNumber := 0
	for graceful := false; !graceful; {
		select {
		case ev := <-watcher1.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix {
							if path.IsWithdraw {
								t.Fatalf("active path is withdrawn")
							} else {
								t.Logf("tester found expected prefix: %s", vpnPath.Prefix)
								graceful = true
							}
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix)
						}
					}
				}
			}
		case ev := <-watcher2.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if rtm, ok := path.GetNlri().(*bgp.RouteTargetMembershipNLRI); ok {
						if path.IsWithdraw {
							t.Logf("rtm is withdrawn: %s", rtm.String())
						} else {
							rtcNumber++
							if rtcNumber > 1 {
								t.Logf("rtm added twice: %s", rtm.String())
							}
						}
					}
				}
			}
		case <-t1.C:
			t.Logf("no paths have been withdrawn")
			graceful = true
		}
	}
	t1.Stop()
}

func TestRTCWithdrawUpdatedPath(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	err := s1.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)
	s2 := runNewServer(t, 1, "2.2.2.2", 20179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})
	err = s2.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)

	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	watcher1, err := s1.watch(WatchUpdate(true, "", ""))
	require.NoError(t, err)

	rt1 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true)
	rt2 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 200, 200, true)

	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("3.3.3.3"))
	// VPN Path:
	attrs12 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt1, rt2}),
	}
	attrs1 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt1}),
	}
	rd, _ := bgp.ParseRouteDistinguisher("100:100")
	labels := bgp.NewMPLSLabelStack(100, 200)
	prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"), *labels, rd)
	path12, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs12, time.Now())
	path1, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs1, time.Now())

	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path12)}}); err != nil {
		t.Fatal(err)
	}

	panh, _ = bgp.NewPathAttributeNextHop(netip.IPv4Unspecified())
	attrsNH0 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}
	pathRtc0, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt2), false, attrsNH0, time.Now())
	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc0)}}); err != nil {
		t.Fatal(err)
	}

	// s1 should receive this route from s2
	t1 := time.NewTimer(30 * time.Second)
	for found := false; !found; {
		select {
		case ev := <-watcher1.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix {
							t.Logf("tester found expected prefix: %s", vpnPath.Prefix)
							found = true
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix)
						}
					}
				}
			}
		case <-t1.C:
			t.Fatalf("timeout while waiting for update path event")
		}
	}
	t1.Stop()

	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}}); err != nil {
		t.Fatal(err)
	}

	t1 = time.NewTimer(30 * time.Second)
	for found := false; !found; {
		select {
		case ev := <-watcher1.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					t.Logf("tester received path: %s", path.String())
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if vpnPath.Prefix == prefix.Prefix && path.IsWithdraw {
							t.Logf("tester found expected withdrawn prefix: %s", vpnPath.Prefix)
							found = true
						} else {
							t.Logf("unknown prefix %s != %s", vpnPath.Prefix, prefix.Prefix)
						}
					}
				}
			}
		case <-t1.C:
			t.Fatalf("timeout while waiting for update path event")
		}
	}
	t1.Stop()
}

func TestAddDeletePath(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	nlri := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.0.0.0",
		PrefixLen: 24,
	}}}

	nlri6 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "2001:DB8::",
		PrefixLen: 32,
	}}}

	nh1 := &api.Attribute{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{
		NextHop: "fd00::1",
	}}}

	nh2 := &api.Attribute{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{
		NextHop: "fd00::2",
	}}}

	nh3 := &api.Attribute{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{
		NextHop: "10.0.0.1",
	}}}

	nh4 := &api.Attribute{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{
		NextHop: "10.0.0.2",
	}}}

	a1 := &api.Attribute{Attr: &api.Attribute_Origin{Origin: &api.OriginAttribute{
		Origin: 0,
	}}}

	attrs := []*api.Attribute{a1, nh3}

	family := bgp.NewFamily(bgp.AFI_IP, bgp.SAFI_UNICAST)
	family6 := bgp.NewFamily(bgp.AFI_IP6, bgp.SAFI_UNICAST)

	listRib := func(f bgp.Family) []*api.Destination {
		l := make([]*api.Destination, 0)
		err := s.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_GLOBAL, Family: f}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			d := api.Destination{
				Prefix: prefix.String(),
				Paths:  make([]*api.Path, len(paths)),
			}
			for i, path := range paths {
				d.Paths[i] = toPathApi(path, false, false, false)
			}
			l = append(l, &d)
		})
		assert.NoError(t, err)
		return l
	}

	numPaths := func(f bgp.Family) int {
		c := 0
		for _, d := range listRib(f) {
			c += len(d.Paths)
		}
		return c
	}

	var err error
	// DeletePath(AddPath()) without PeerInfo
	getPath := func() *api.Path {
		return &api.Path{
			Family: &api.Family{Afi: api.Family_Afi(family.Afi()), Safi: api.Family_Safi(family.Safi())},
			Nlri:   nlri,
			Pattrs: attrs,
		}
	}

	p1 := getPath()
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p1)}})
	assert.NoError(t, err)
	assert.Equal(t, 1, len(listRib(family)))
	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p1)}})
	assert.NoError(t, err)
	assert.Equal(t, 0, len(listRib(family)))

	// DeletePath(ListPath()) without PeerInfo
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p1)}})
	assert.NoError(t, err)
	l := listRib(family)
	assert.Equal(t, 1, len(l))
	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(l[0].Paths[0])}})
	assert.NoError(t, err)
	assert.Equal(t, 0, len(listRib(family)))

	p2 := getPath()
	p2.SourceAsn = 1
	p2.SourceId = "1.1.1.1"

	// DeletePath(AddPath()) with PeerInfo
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	assert.Equal(t, 1, len(listRib(family)))
	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	assert.Equal(t, 0, len(listRib(family)))

	// DeletePath(ListPath()) with PeerInfo
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	l = listRib(family)
	assert.Equal(t, 1, len(l))
	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(l[0].Paths[0])}})
	assert.NoError(t, err)
	assert.Equal(t, 0, len(listRib(family)))

	// DeletePath(AddPath()) with different identifiers (ipv6)
	path1 := &api.Path{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_UNICAST,
		},
		Nlri:       nlri6,
		Pattrs:     []*api.Attribute{a1, nh1},
		Identifier: 1,
	}

	path2 := &api.Path{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP6,
			Safi: api.Family_SAFI_UNICAST,
		},
		Nlri:       nlri6,
		Pattrs:     []*api.Attribute{a1, nh2},
		Identifier: 2,
	}

	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}})
	assert.NoError(t, err)
	assert.Equal(t, 1, numPaths(family6))

	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path2)}})
	assert.NoError(t, err)
	assert.Equal(t, 2, numPaths(family6))

	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}})
	assert.NoError(t, err)
	assert.Equal(t, numPaths(family6), 1)

	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path2)}})
	assert.NoError(t, err)
	assert.Equal(t, numPaths(family6), 0)

	// DeletePath(AddPath()) with different identifiers (ipv4)
	path1 = &api.Path{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_UNICAST,
		},
		Nlri:       nlri,
		Pattrs:     []*api.Attribute{a1, nh3},
		Identifier: 1,
	}

	path2 = &api.Path{
		Family: &api.Family{
			Afi:  api.Family_AFI_IP,
			Safi: api.Family_SAFI_UNICAST,
		},
		Nlri:       nlri,
		Pattrs:     []*api.Attribute{a1, nh4},
		Identifier: 2,
	}

	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}})
	assert.NoError(t, err)
	assert.Equal(t, numPaths(family), 1)

	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path2)}})
	assert.NoError(t, err)
	assert.Equal(t, numPaths(family), 2)

	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}})
	assert.NoError(t, err)
	assert.Equal(t, numPaths(family), 1)

	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path2)}})
	assert.NoError(t, err)
	assert.Equal(t, numPaths(family), 0)

	// DeletePath(AddPath()) with different PeerInfo
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	assert.Equal(t, len(listRib(family)), 1)
	p3 := getPath()
	p3.SourceAsn = 2
	p3.SourceId = "1.1.1.2"
	err = s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p3)}})
	assert.NoError(t, err)
	assert.Equal(t, len(listRib(family)), 1)

	// DeletePath(AddPath()) with uuid
	r, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	assert.Equal(t, len(listRib(family)), 1)
	err = s.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{r[0].UUID}})
	assert.NoError(t, err)
	assert.Equal(t, len(listRib(family)), 0)
	assert.Equal(t, len(s.uuidMap.paths), 0)

	r, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	assert.Equal(t, len(listRib(family)), 1)
	assert.Equal(t, len(s.uuidMap.paths), 1)
	u := r[0].UUID

	asPath := &api.Attribute{Attr: &api.Attribute_AsPath{AsPath: &api.AsPathAttribute{
		Segments: []*api.AsSegment{
			{
				Type:    1, // SET
				Numbers: []uint32{100, 200, 300},
			},
		},
	}}}

	p2.Pattrs = append(p2.Pattrs, asPath)
	r, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(p2)}})
	assert.NoError(t, err)
	assert.Equal(t, len(listRib(family)), 1)
	assert.Equal(t, len(s.uuidMap.paths), 1)
	assert.NotEqual(t, u, r[0].UUID)
}

// Deleting an API path must remove its destination from the global RIB.
// The withdrawal does not go through an Adj-RIB-In, and the local path ID of
// the path used to stay allocated, which kept the empty destination.
func TestDeletePathRemovesDestination(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	family := bgp.RF_IPv4_UC
	path := mustApi2apiutilPath(&api.Path{
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
		Nlri: &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
			Prefix:    "10.0.0.0",
			PrefixLen: 24,
		}}},
		Pattrs: []*api.Attribute{
			{Attr: &api.Attribute_Origin{Origin: &api.OriginAttribute{Origin: 0}}},
			{Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{NextHop: "10.0.0.1"}}},
		},
	})
	numDestinations := func() int {
		tbl, ok := s.globalRib.GetTable(family)
		require.True(t, ok)
		return len(tbl.GetDestinations())
	}

	for _, tc := range []struct {
		name string
		req  func(id uuid.UUID) apiutil.DeletePathRequest
	}{
		{"paths", func(uuid.UUID) apiutil.DeletePathRequest {
			return apiutil.DeletePathRequest{Paths: []*apiutil.Path{path}}
		}},
		{"uuid", func(id uuid.UUID) apiutil.DeletePathRequest {
			return apiutil.DeletePathRequest{UUIDs: []uuid.UUID{id}}
		}},
		{"all", func(uuid.UUID) apiutil.DeletePathRequest {
			return apiutil.DeletePathRequest{DeleteAll: true}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{path}})
			require.NoError(t, err)
			require.Equal(t, 1, numDestinations())
			require.NoError(t, s.DeletePath(tc.req(r[0].UUID)))
			assert.Equal(t, 0, numDestinations())
		})
	}
}

// A path that import policy rejects stays in the Adj-RIB-In with the local
// path ID it had in the global RIB, and that ID is given to the next path.
// When a later soft reset accepts the rejected path again, it must get a new
// ID: two paths for one prefix must not share an ID.
func TestSoftResetInReturningPathGetsNewLocalID(t *testing.T) {
	const localAS = uint32(65000)
	family := bgp.RF_IPv4_UC
	families := []bgp.Family{family}
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: new(localAS), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1)),
	}}))
	t.Cleanup(s.Stop)

	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)
	addPeer := func(as uint32, addr string) *peer {
		p := newPeerandInfo(t, localAS, as, addr, s.globalRib)
		p.policy = s.policy
		p.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
		require.NoError(t, s.mgmtOperation(func() error {
			s.neighborMap[netip.MustParseAddr(addr)] = p
			return nil
		}, true))
		t.Cleanup(func() {
			require.NoError(t, s.mgmtOperation(func() error {
				delete(s.neighborMap, netip.MustParseAddr(addr))
				return nil
			}, false))
			cleanInfiniteChannel(p.fsm.outgoingCh)
		})
		return p
	}
	advertise := func(p *peer, as uint32, addr string) {
		nexthop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr(addr))
		require.NoError(t, err)
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
				bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{as}),
			}),
			nexthop,
		}
		s.handleFSMMessage(p, &fsmMsg{
			MsgType:   fsmMsgBGPMessage,
			MsgData:   bgp.NewBGPUpdateMessage(nil, attrs, []bgp.PathNLRI{{NLRI: nlri}}),
			timestamp: time.Now(),
		})
	}
	// localIDs returns the local path ID of each path in the global RIB,
	// keyed by the neighbor address.
	localIDs := func() map[string]uint32 {
		ids := map[string]uint32{}
		require.NoError(t, s.mgmtOperation(func() error {
			for _, p := range s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, families) {
				ids[p.GetSource().Address.String()] = p.LocalID()
			}
			return nil
		}, true))
		return ids
	}
	softResetIn := func() {
		require.NoError(t, s.SoftResetPeer(ctx, &api.SoftResetPeerRequest{
			Direction: api.SoftResetPeerRequest_DIRECTION_IN,
		}))
	}

	const addrA, addrB, addrC = "192.0.2.1", "192.0.2.2", "192.0.2.3"
	a, b := addPeer(65001, addrA), addPeer(65002, addrB)
	advertise(a, 65001, addrA)
	advertise(b, 65002, addrB)
	ids := localIDs()
	require.Len(t, ids, 2)
	idA := ids[addrA]
	require.NotZero(t, idA)

	// Reject the path from A with a global import policy.
	ns, err := table.NewNeighborSet(oc.NeighborSet{
		NeighborSetName: new("a"), NeighborInfoList: []string{addrA},
	})
	require.NoError(t, err)
	policy, err := table.NewPolicy(oc.PolicyDefinition{
		Name: new("reject-a"),
		Statements: []oc.Statement{{
			Name: new("reject-a"),
			Conditions: oc.Conditions{MatchNeighborSet: oc.MatchNeighborSet{
				NeighborSet: new("a"),
			}},
			Actions: oc.Actions{RouteDisposition: new(oc.ROUTE_DISPOSITION_REJECT_ROUTE)},
		}},
	})
	require.NoError(t, err)
	require.NoError(t, s.mgmtOperation(func() error {
		if err := s.policy.AddDefinedSet(ns, false); err != nil {
			return err
		}
		if err := s.policy.AddPolicy(policy, false); err != nil {
			return err
		}
		return s.policy.AddPolicyAssignment(table.GLOBAL_RIB_NAME, table.POLICY_DIRECTION_IMPORT,
			[]*oc.PolicyDefinition{{Name: new("reject-a")}}, new(table.ROUTE_TYPE_ACCEPT))
	}, true))
	softResetIn()
	ids = localIDs()
	require.Len(t, ids, 1)
	require.Contains(t, ids, addrB)

	// C takes the ID that A held.
	c := addPeer(65003, addrC)
	advertise(c, 65003, addrC)
	ids = localIDs()
	require.Len(t, ids, 2)
	require.Equal(t, idA, ids[addrC], "the released ID is used again")

	// Accept A again. Its Adj-RIB-In entry still carries idA.
	require.NoError(t, s.mgmtOperation(func() error {
		return s.policy.DeletePolicyAssignment(table.GLOBAL_RIB_NAME, table.POLICY_DIRECTION_IMPORT,
			[]*oc.PolicyDefinition{{Name: new("reject-a")}}, false)
	}, true))
	softResetIn()
	ids = localIDs()
	require.Len(t, ids, 3)
	seen := map[uint32]string{}
	for addr, id := range ids {
		require.NotZero(t, id)
		other, dup := seen[id]
		require.False(t, dup, "%s and %s share local path ID %d", addr, other, id)
		seen[id] = addr
	}
}

func TestDeleteNonExistingVrf(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})
	err := s.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)

	addVrf(t, s, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)
	req := &api.DeleteVrfRequest{Name: "Invalidvrf"}
	if err := s.DeleteVrf(context.Background(), req); err == nil {
		t.Fatal("Did not raise error for invalid vrf deletion.", err)
	}
}

func TestDeleteVrf(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})
	err := s.SetLogLevel(context.Background(), &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	assert.NoError(t, err)

	addVrf(t, s, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)
	req := &api.DeleteVrfRequest{Name: "vrf1"}
	if err := s.DeleteVrf(context.Background(), req); err != nil {
		t.Fatal("Vrf delete failed", err)
	}
}

func TestAddBogusPath(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	nlri := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{}}}

	a := &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: &api.MpReachNLRIAttribute{}}}

	p := &api.Path{
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
		Nlri:   nlri,
		Pattrs: []*api.Attribute{a},
	}
	ap, err := api2apiutilPath(p)
	assert.Error(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{ap}})
	assert.Error(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{VRFID: "", Paths: []*apiutil.Path{ap}})
	assert.Error(t, err)

	nlri = &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{}}}
	a = &api.Attribute{Attr: &api.Attribute_MpReach{MpReach: &api.MpReachNLRIAttribute{
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_FLOW_SPEC_UNICAST},
	}}}
	p = &api.Path{
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
		Nlri:   nlri,
		Pattrs: []*api.Attribute{a},
	}
	ap, err = api2apiutilPath(p)
	assert.Error(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{ap}})
	assert.Error(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{VRFID: "45", Paths: []*apiutil.Path{ap}})
	assert.Error(t, err)
}

// TestListPathWithIdentifiers confirms whether ListPath properly returns the
// identifier information for paths for the Global RIB and for VRF RIBs.
func TestListPathWithIdentifiers(t *testing.T) {
	assert := assert.New(t)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	family := bgp.NewFamily(bgp.AFI_IP, bgp.SAFI_UNICAST)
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
	paths := []*api.Path{
		{
			Family:     &api.Family{Afi: api.Family_Afi(family.Afi()), Safi: api.Family_Safi(family.Safi())},
			Nlri:       nlri1,
			Pattrs:     attrs,
			Identifier: 1,
		},
		{
			Family:     &api.Family{Afi: api.Family_Afi(family.Afi()), Safi: api.Family_Safi(family.Safi())},
			Nlri:       nlri1,
			Pattrs:     attrs,
			Identifier: 2,
		},
	}
	wantIDs := []uint32{1, 2}
	applyPathsTo := func(vrf string) {
		for _, path := range paths {
			_, err = s.AddPath(apiutil.AddPathRequest{VRFID: vrf, Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
			assert.NoError(err)
		}
	}
	destinationsFrom := func(name string, tableType api.TableType) []*api.Destination {
		var destinations []*api.Destination
		err = s.ListPath(apiutil.ListPathRequest{
			Name:      name,
			TableType: tableType,
			Family:    family,
		}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
			d := api.Destination{
				Prefix: prefix.String(),
				Paths:  make([]*api.Path, len(paths)),
			}
			for i, path := range paths {
				d.Paths[i] = toPathApi(path, false, false, false)
			}
			destinations = append(destinations, &d)
		})
		assert.NoError(err)
		return destinations
	}
	identifiersFrom := func(destinations []*api.Destination) []uint32 {
		var ids []uint32
		for _, d := range destinations {
			for _, p := range d.Paths {
				ids = append(ids, p.Identifier)
			}
		}
		slices.Sort(ids)
		return ids
	}

	t.Logf("For Global RIB")
	applyPathsTo("")
	gotDestinations := destinationsFrom("", api.TableType_TABLE_TYPE_GLOBAL)
	gotIDs := identifiersFrom(gotDestinations)
	if diff := cmp.Diff(gotIDs, wantIDs); diff != "" {
		t.Errorf("IDs differed for global RIB (-got, +want):\n%s", diff)
	}

	t.Logf("For VRF RIB")
	vrfName := "vrf"
	addVrf(t, s, vrfName, "0:0", []string{"0:0"}, []string{"0:0"}, 0)
	applyPathsTo(vrfName)
	gotDestinations = destinationsFrom(vrfName, api.TableType_TABLE_TYPE_VRF)
	gotIDs = identifiersFrom(gotDestinations)
	if diff := cmp.Diff(gotIDs, wantIDs); diff != "" {
		t.Errorf("IDs differed for VRF RIB (-got, +want):\n%s", diff)
	}
}

func makeNeighborConfig(port int32) *oc.Neighbor {
	return &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort: new(uint16(port)),
			},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{
				ConnectRetry:           new(float64(1)),
				IdleHoldTimeAfterReset: new(float64(1)),
			},
		},
	}
}

func TestRTCDefferalTime(test *testing.T) {
	ctx := context.Background()
	as := uint32(1)
	senderPort := int32(10179)
	sender := runNewServer(test, as, "1.1.1.1", senderPort)
	defer sender.StopBgp(context.Background(), &api.StopBgpRequest{})

	receiverPort := int32(20179)
	receiver := runNewServer(test, as, "2.2.2.2", receiverPort)
	defer receiver.StopBgp(context.Background(), &api.StopBgpRequest{})

	rt100 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true)
	rt200 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 200, 200, true)

	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("3.3.3.3"))
	attrs100 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt100}),
	}
	attrs200 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt200}),
	}
	attrs100200 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt200, rt100}),
	}
	labels := bgp.NewMPLSLabelStack(100)

	foundNlris := make(map[string]bool)

	// Add 60 paths with one RT that should be received.
	for i := range 60 {
		rd, _ := bgp.ParseRouteDistinguisher(fmt.Sprintf("100:%d", i+100))
		prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"), *labels, rd)
		path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs100, time.Now())

		if _, err := sender.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
			test.Fatal(err)
		}
		foundNlris[fmt.Sprintf("100:%d:10.30.2.0/24", i+100)] = false
	}

	// Add 60 paths with two RT that should be received (for one of RT).
	for i := range 40 {
		rd, _ := bgp.ParseRouteDistinguisher(fmt.Sprintf("100:%d", i+100))
		prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("20.30.2.0/24"), *labels, rd)
		path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs100200, time.Now())

		if _, err := sender.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
			test.Fatal(err)
		}
		foundNlris[fmt.Sprintf("100:%d:20.30.2.0/24", i+100)] = false
	}

	// Add 5 paths with one RT that should not be received.
	for i := range 5 {
		rd, _ := bgp.ParseRouteDistinguisher(fmt.Sprintf("100:%d", i+100))
		prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("5.30.2.0/24"), *labels, rd)
		path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs200, time.Now())

		if _, err := sender.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
			test.Fatal(err)
		}
	}

	panhrtc, _ := bgp.NewPathAttributeNextHop(netip.IPv4Unspecified())
	attrsRtc := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panhrtc,
	}

	// Add 40 paths with different RTs that should be received.
	for i := range 40 {
		rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, uint16(10+i), 100, true)

		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			panh,
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt}),
		}

		rd, _ := bgp.ParseRouteDistinguisher(fmt.Sprintf("%d:%d", uint16(10+i), 100))
		prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("20.30.3.0/24"), *labels, rd)
		path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs, time.Now())

		if _, err := sender.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
			test.Fatal(err)
		}

		pathRtc1, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(as, rt), false, attrsRtc, time.Now())
		if _, err := receiver.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc1)}}); err != nil {
			test.Fatal(err)
		}
		foundNlris[fmt.Sprintf("%d:%d:20.30.3.0/24", uint16(10+i), 100)] = false
	}

	// Add 40 paths with different RTs that should not be received.
	for i := range 40 {
		rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, uint16(50+i), 100, true)

		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			panh,
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt}),
		}

		rd, _ := bgp.ParseRouteDistinguisher(fmt.Sprintf("%d:%d", uint16(50+i), 100))
		prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("5.30.2.0/24"), *labels, rd)
		path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs, time.Now())

		if _, err := sender.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
			test.Fatal(err)
		}
	}

	pathRtc1, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(as, rt100), false, attrsRtc, time.Now())
	if _, err := receiver.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc1)}}); err != nil {
		test.Fatal(err)
	}

	// Neighbor test params:
	neighborIsSender := makeNeighborConfig(senderPort)
	neighborIsSender.Config.PeerAs = new(as)
	neighborIsSender.AfiSafis = oc.AfiSafis{}

	neighborIsSender.GracefulRestart.Config.Enabled = new(true)

	neighborIsReceiver := makeNeighborConfig(receiverPort)
	neighborIsReceiver.Config.PeerAs = new(as)
	neighborIsReceiver.AfiSafis = oc.AfiSafis{}
	neighborIsReceiver.Transport.Config.PassiveMode = new(true)

	neighborIsReceiver.GracefulRestart.Config.Enabled = new(true)

	for _, family := range []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC} {
		afiSafi := oc.AfiSafi{
			Config: oc.AfiSafiConfig{
				AfiSafiName: new(family),
				Enabled:     new(true),
			},
		}
		if family == oc.AFI_SAFI_TYPE_RTC {
			afiSafi.RouteTargetMembership.Config.DeferralTime = new(uint16(30))
		}
		neighborIsSender.AfiSafis = append(neighborIsSender.AfiSafis, afiSafi)
		neighborIsReceiver.AfiSafis = append(neighborIsReceiver.AfiSafis, afiSafi)
	}

	establishedSender := newPeerStateWaiter(sender, api.PeerState_SESSION_STATE_ESTABLISHED)

	if err := sender.AddPeer(ctx, &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(neighborIsReceiver)}); err != nil {
		test.Fatal(err)
	}
	defer sender.DeletePeer(ctx, &api.DeletePeerRequest{
		Address: "127.0.0.1",
	})

	if err := receiver.AddPeer(ctx, &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(neighborIsSender)}); err != nil {
		test.Fatal(err)
	}
	defer receiver.DeletePeer(ctx, &api.DeletePeerRequest{
		Address: "127.0.0.1",
	})
	establishedSender.Wait(test, 10*time.Second)

	watcher, err := receiver.watch(WatchUpdate(true, "", ""), WatchEor(true))
	require.NoError(test, err)
	t1 := time.NewTimer(50 * time.Second)
	var receivedEOR bool
	var pathsCounter int
	for found := false; !found; {
		select {
		case ev := <-watcher.Event():
			switch msg := ev.(type) {
			case *watchEventUpdate:
				for _, path := range msg.PathList {
					if vpnPath, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
						if receivedEOR {
							test.Fatalf("some path received after eor: %s", vpnPath.String())
						}
						if _, ok := foundNlris[vpnPath.String()]; !ok {
							test.Fatalf("receiver caught unexpected path: %s", vpnPath.String())
						}
						foundNlris[vpnPath.String()] = true
						pathsCounter++
					}
				}
			case *watchEventEor:
				if msg.Family == bgp.RF_IPv4_VPN {
					for nlri, exist := range foundNlris {
						if !exist {
							test.Fatalf("path %s wasn't received before eor", nlri)
						}
					}
					if len(foundNlris) != pathsCounter {
						test.Fatalf("number of received paths is not correct. received: %d, right number: %d",
							pathsCounter, len(foundNlris))
					}
					found = true
				}
			}

		case <-t1.C:
			test.Fatalf("timeout while waiting for update path event")
		}
	}
	t1.Stop()
}

func TestWatchEvent(test *testing.T) {
	assert := assert.New(test)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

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

	t := NewBgpServer()
	go t.Serve()
	err = t.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer t.StopBgp(context.Background(), &api.StopBgpRequest{})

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

	_, err = t.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(&api.Path{
		Family: family,
		Nlri:   nlri1,
		Pattrs: attrs,
	})}})

	assert.NoError(err)

	nlri2 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.2.0.0",
		PrefixLen: 24,
	}}}
	_, err = t.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(&api.Path{
		Family: family,
		Nlri:   nlri2,
		Pattrs: attrs,
	})}})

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
	watchers := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED, bgp.RF_IPv4_UC, bgp.RF_IPv6_UC)

	err = t.AddPeer(context.Background(), &api.AddPeerRequest{Peer: peer2})
	assert.NoError(err)
	watchers.Wait(test, 10*time.Second)

	var count atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	tableCh := make(chan struct{})
	f := func(paths []*apiutil.Path, _ time.Time) {
		count.Add(int32(len(paths)))
		if len(paths) > 0 && count.Load() == 2 {
			cancel()
			close(tableCh)
		}
	}
	opts := make([]WatchOption, 0)
	opts = append(opts, WatchUpdate(true, "127.0.0.1", ""))
	err = s.WatchEvent(ctx, WatchEventMessageCallbacks{
		OnPathUpdate: f,
	}, opts...)
	assert.NoError(err)
	<-tableCh
	assert.Equal(int32(2), count.Load())
}

func TestAddDefinedSetReplace(t *testing.T) {
	assert := assert.New(t)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	// set an initial policy
	n1 := &api.DefinedSet{
		DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
		Name:        "replaceme",
		List:        []string{"203.0.113.1/32"},
	}
	err = s.AddDefinedSet(context.Background(), &api.AddDefinedSetRequest{DefinedSet: n1})
	assert.NoError(err)

	// confirm the policy is what we set
	ns := make([]*api.DefinedSet, 0)
	fn := func(ds *api.DefinedSet) {
		ns = append(ns, ds)
	}
	err = s.ListDefinedSet(context.Background(), &api.ListDefinedSetRequest{
		DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
		Name:        "replaceme",
	}, fn)
	assert.NoError(err)
	assert.Equal(1, len(ns))
	assert.Equal("replaceme", ns[0].Name)
	assert.Equal([]string{"203.0.113.1/32"}, ns[0].List)

	// now replace the policy
	n2 := &api.DefinedSet{
		DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
		Name:        "replaceme",
		List:        []string{"203.0.113.2/32"},
	}
	err = s.AddDefinedSet(context.Background(), &api.AddDefinedSetRequest{DefinedSet: n2, Replace: true})
	assert.NoError(err)

	// confirm the policy was replaced
	ns = make([]*api.DefinedSet, 0)
	err = s.ListDefinedSet(context.Background(), &api.ListDefinedSetRequest{
		DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
		Name:        "replaceme",
	}, fn)
	assert.NoError(err)
	assert.Equal(1, len(ns))
	assert.Equal("replaceme", ns[0].Name)
	assert.Equal([]string{"203.0.113.2/32"}, ns[0].List)
}

func TestEBGPRouteStuck(test *testing.T) {
	var peers []*BgpServer
	for i, s := range []struct {
		routerId string
		asn      uint32
	}{
		{routerId: "1.1.1.1", asn: 1},
		{routerId: "2.2.2.1", asn: 2},
		{routerId: "2.2.2.2", asn: 2},
	} {
		peer := NewBgpServer()
		go peer.Serve()

		peers = append(peers, peer)

		err := peer.StartBgp(context.Background(), &api.StartBgpRequest{
			Global: &api.Global{
				Asn:             new(s.asn),
				RouterId:        new(s.routerId),
				ListenAddresses: []string{fmt.Sprintf("127.0.0.%d", 100+i)},
				ListenPort:      new(int32(10179)),
			},
		})
		require.NoError(test, err)
		defer peer.StopBgp(context.Background(), &api.StopBgpRequest{})
	}

	wg := newPeerStateWaiter(peers[0], api.PeerState_SESSION_STATE_ESTABLISHED)
	wg1 := newPeerStateWaiter(peers[1], api.PeerState_SESSION_STATE_ESTABLISHED)
	wg2 := newPeerStateWaiter(peers[2], api.PeerState_SESSION_STATE_ESTABLISHED)
	// Use only eBGP
	for i, server := range peers {
		for j, peer := range peers {
			if i == j || server.bgpConfig.Global.Config.GetAs() == peer.bgpConfig.Global.Config.GetAs() {
				continue
			}
			ctx := context.Background()
			if err := peerTwoServers(test, ctx, server, peer, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_IPV4_UNICAST}, i < j, setPeerAddressOpt); err != nil {
				assert.NoError(test, err)
			}
		}
	}

	wg.Wait(test, 10*time.Second)
	wg1.Wait(test, 10*time.Second)
	wg2.Wait(test, 10*time.Second)

	family4 := &api.Family{
		Afi:  api.Family_AFI_IP,
		Safi: api.Family_SAFI_UNICAST,
	}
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

	nlri := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.1.0.0",
		PrefixLen: 24,
	}}}

	assertPathCount := func(t assert.TestingT, peer *BgpServer, expected int) {
		var info *table.TableInfo
		if peer.active() == nil {
			info, _ = peer.getRibInfo("", bgp.RF_IPv4_UC)
		} else {
			tbl, _ := peer.globalRib.GetTable(bgp.RF_IPv4_UC)
			info = tbl.Info()
		}
		if assert.NotNil(t, info) {
			assert.Equal(t, expected, info.NumPath)
		}
	}

	path := &api.Path{
		Family: family4,
		Nlri:   nlri,
		Pattrs: attrs,
	}
	addPaths := func(peers []*BgpServer, path *api.Path) {
		for _, peer := range peers {
			_, err := peer.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
			assert.NoError(test, err)
		}
	}

	addPaths(peers, path)

	assert.EventuallyWithT(test, func(collect *assert.CollectT) {
		assertPathCount(collect, peers[0], 3)
		assertPathCount(collect, peers[1], 2)
		assertPathCount(collect, peers[2], 2)
	}, 5*time.Second, 1*time.Millisecond)

	err := peers[0].DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
	assert.NoError(test, err)

	assert.EventuallyWithT(test, func(collect *assert.CollectT) {
		assertPathCount(collect, peers[0], 2)
		assertPathCount(collect, peers[1], 1)
		assertPathCount(collect, peers[2], 1)
	}, 20*time.Second, 1*time.Millisecond)
}

func TestUpdatePeer(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(65000)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(t, err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	// add peer
	p := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("2.2.2.2"),
			LocalAsn:        new(uint32(65000)),
			PeerAsn:         new(uint32(65001)),
			Type:            new(api.PeerType_PEER_TYPE_EXTERNAL),
			ReplacePeerAsn:  new(false),
		},
		Timers: &api.Timers{
			Config: &api.TimersConfig{
				HoldTime:               new(uint64(30)),
				KeepaliveInterval:      new(uint64(10)),
				ConnectRetry:           new(uint64(20)),
				IdleHoldTimeAfterReset: new(uint64(30)),
			},
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p})
	assert.NoError(t, err)

	// update timer config
	p.Timers.Config.HoldTime = new(uint64(33))
	err = s.UpdatePeer(context.Background(), &api.UpdatePeerRequest{Peer: p})
	assert.NoError(t, err)

	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		_ = s.ListPeer(context.Background(), &api.ListPeerRequest{}, func(peer *api.Peer) {
			assert.Equal(collect, peer.Timers.Config, p.Timers.Config)
		})
	}, time.Second, 10*time.Millisecond)

	// update AS_PATH option
	p.Conf.ReplacePeerAsn = new(true)
	err = s.UpdatePeer(context.Background(), &api.UpdatePeerRequest{Peer: p})
	assert.NoError(t, err)

	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		_ = s.ListPeer(context.Background(), &api.ListPeerRequest{}, func(peer *api.Peer) {
			assert.Equal(collect, peer.Conf, p.Conf)
		})
	}, time.Second, 10*time.Millisecond)

	// set admin down
	p.Conf.AdminDown = new(true)
	err = s.UpdatePeer(context.Background(), &api.UpdatePeerRequest{Peer: p})
	assert.NoError(t, err)

	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		_ = s.ListPeer(context.Background(), &api.ListPeerRequest{}, func(peer *api.Peer) {
			assert.Equal(collect, peer.Conf, p.Conf)
		})
	}, time.Second, 10*time.Millisecond)
}

// TestRTCDeferralTimerRaceCondition tests that RTC deferral timer works correctly
// and doesn't cause race conditions when multiple families are involved
func TestRTCDeferralTimerRaceCondition(t *testing.T) {
	const (
		asn      = 65000
		holdTime = 180
	)

	ctx := context.Background()

	s := NewBgpServer()
	go s.Serve()

	err := s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:             new(uint32(asn)),
			RouterId:        new("1.1.1.1"),
			ListenAddresses: []string{"127.0.0.201"},
			ListenPort:      new(int32(10179)),
			GracefulRestart: &api.GracefulRestart{
				Enabled: new(true),
			},
		},
	})
	require.NoError(t, err)
	defer s.StopBgp(ctx, &api.StopBgpRequest{})

	err = s.SetLogLevel(ctx, &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	require.NoError(t, err)

	peerAddr := "127.0.0.1"

	neighbor := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr(peerAddr),
			PeerAs:          new(uint32(asn)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort:  new(uint16(10179)),
				PassiveMode: new(true),
			},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{
				HoldTime: new(float64(180)),
			},
		},
		GracefulRestart: oc.GracefulRestart{
			Config: oc.GracefulRestartConfig{
				Enabled: new(true),
			},
		},
		AfiSafis: []oc.AfiSafi{
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_RTC),
					Enabled:     new(true),
				},
				MpGracefulRestart: oc.MpGracefulRestart{
					Config: oc.MpGracefulRestartConfig{
						Enabled: new(true),
					},
				},
				RouteTargetMembership: oc.RouteTargetMembership{
					Config: oc.RouteTargetMembershipConfig{
						DeferralTime: new(uint16(200)), // 200 second deferral time is needed to reproduce fsmhandler behavior manually
					},
				},
			},
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST),
					Enabled:     new(true),
				},
				MpGracefulRestart: oc.MpGracefulRestart{
					Config: oc.MpGracefulRestartConfig{
						Enabled: new(true),
					},
				},
			},
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_L3VPN_IPV6_UNICAST),
					Enabled:     new(true),
				},
				MpGracefulRestart: oc.MpGracefulRestart{
					Config: oc.MpGracefulRestartConfig{
						Enabled: new(true),
					},
				},
			},
		},
	}

	wg := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ACTIVE)
	err = s.AddPeer(ctx, &api.AddPeerRequest{
		Peer: oc.NewPeerFromConfigStruct(neighbor),
	})
	require.NoError(t, err)
	wg.Wait(t, 10*time.Second)

	m := NewMockConnection()
	m.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { m.Close() })

	afiSafis := []bgp.Family{bgp.RF_RTC_UC, bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN}
	mpCaps := make([]bgp.ParameterCapabilityInterface, 0, len(afiSafis))
	grTuples := make([]*bgp.CapGracefulRestartTuple, 0, len(afiSafis))

	for _, rf := range afiSafis {
		mpCaps = append(mpCaps, bgp.NewCapMultiProtocol(rf))
		grTuples = append(grTuples, &bgp.CapGracefulRestartTuple{
			AFI:   uint16(rf >> 16),
			SAFI:  uint8(rf),
			Flags: 0,
		})
	}

	openMsg, err := bgp.NewBGPOpenMessage(asn, holdTime, netip.MustParseAddr(peerAddr),
		[]bgp.OptionParameterInterface{
			bgp.NewOptionParameterCapability(mpCaps),
			bgp.NewOptionParameterCapability(
				[]bgp.ParameterCapabilityInterface{
					bgp.NewCapGracefulRestart(false, true, 100, grTuples),
				},
			),
		},
	)
	require.NoError(t, err)

	wgEstablished := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)

	peerAddrParsed := netip.MustParseAddr(peerAddr)
	s.neighborMap[peerAddrParsed].fsm.connCh <- m
	m.PushBgpMessage(openMsg)
	m.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	wgEstablished.Wait(t, 10*time.Second)

	peer := s.neighborMap[peerAddrParsed]

	// Wait for initial RTC EOR to be sent
	time.Sleep(200 * time.Millisecond)

	if !peer.getRtcEORWait() {
		t.Fatal("rtcEORWait should be true after ESTABLISHED")
	}

	// This test verifies that RTC deferral timer works correctly
	// and doesn't cause race conditions when multiple families are involved.
	// The bug was: When 1 family timer expired -> RTC EOR -> second family timer expired
	// NOOP in soft RESET because we have already received RTC EOR
	// We will not send routes because rtcEORWait is false after first family
	// We will not send routes on updates Rts because we received all Rts already
	// Now we use only 1 timer for all families, so this should work correctly.

	// Trigger soft reset for all families (simulates deferral timer expiration)
	_ = s.mgmtOperation(func() error {
		return s.softResetOut(peerAddr, bgp.Family(0), true)
	}, false)

	// Wait for rtcEORWait to be false that means softResetOut has executed
	require.Eventually(t, func() bool {
		return !peer.getRtcEORWait()
	}, 10*time.Second, 1*time.Millisecond)

	// Send RTC EOR from peer
	m.PushBgpMessage(bgp.NewEndOfRib(bgp.RF_RTC_UC))

	// Wait for all EOR messages to be sent
	time.Sleep(500 * time.Millisecond)

	// Verify that all expected EORs were sent
	sentMessages := m.GetSentMessages()

	eorFamilies := make(map[bgp.Family]bool)
	for _, msgData := range sentMessages {
		if len(msgData) < bgp.BGP_HEADER_LENGTH {
			continue
		}
		msg, err := bgp.ParseBGPMessage(msgData)
		if err != nil {
			continue
		}
		if msg.Header.Type == bgp.BGP_MSG_UPDATE {
			update := msg.Body.(*bgp.BGPUpdate)
			// Check if this is an EOR
			if len(update.NLRI) == 0 && len(update.WithdrawnRoutes) == 0 {
				for _, attr := range update.PathAttributes {
					if mpUnreach, ok := attr.(*bgp.PathAttributeMpUnreachNLRI); ok {
						family := bgp.NewFamily(mpUnreach.AFI, mpUnreach.SAFI)
						if len(mpUnreach.Value) == 0 {
							eorFamilies[family] = true
							t.Logf("Received EOR for family: %s", family)
						}
					}
				}
			}
		}
	}

	// We expect EORs for: RTC, L3VPN IPv4, L3VPN IPv6
	expectedFamilies := []bgp.Family{bgp.RF_RTC_UC, bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN}
	for _, family := range expectedFamilies {
		assert.True(t, eorFamilies[family], "Expected EOR for family %s", family)
	}
}

// Test to verify that stale RTC deferral timers are properly ignored
// when peer reconnects before timer expiration
func TestRTCDeferralTimerStaleProtection(t *testing.T) {
	const (
		asn          = 65001
		holdTime     = 90
		peerAddr     = "10.0.0.1"
		deferralTime = 2
	)

	ctx := context.Background()

	s := NewBgpServer()
	go s.Serve()

	err := s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(asn)),
			RouterId:   new("192.168.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	defer s.StopBgp(ctx, &api.StopBgpRequest{})

	err = s.SetLogLevel(ctx, &api.SetLogLevelRequest{Level: api.SetLogLevelRequest_LEVEL_DEBUG})
	require.NoError(t, err)

	neighbor := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr(peerAddr),
			PeerAs:          new(uint32(asn)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				PassiveMode: new(true),
			},
		},
		AfiSafis: []oc.AfiSafi{
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_RTC),
					Enabled:     new(true),
				},
				RouteTargetMembership: oc.RouteTargetMembership{
					Config: oc.RouteTargetMembershipConfig{
						DeferralTime: new(uint16(deferralTime)),
					},
				},
			},
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST),
					Enabled:     new(true),
				},
			},
		},
	}

	wg := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ACTIVE)

	err = s.AddPeer(ctx, &api.AddPeerRequest{
		Peer: oc.NewPeerFromConfigStruct(neighbor),
	})
	require.NoError(t, err)
	wg.Wait(t, 10*time.Second)

	peerAddrParsed := netip.MustParseAddr(peerAddr)
	peer := s.neighborMap[peerAddrParsed]
	require.NotNil(t, peer)

	createOpenMsg := func() (*bgp.BGPMessage, error) {
		afiSafis := []bgp.Family{bgp.RF_RTC_UC, bgp.RF_IPv4_VPN}
		mpCaps := make([]bgp.ParameterCapabilityInterface, 0, len(afiSafis))
		for _, rf := range afiSafis {
			mpCaps = append(mpCaps, bgp.NewCapMultiProtocol(rf))
		}

		return bgp.NewBGPOpenMessage(asn, holdTime, netip.MustParseAddr(peerAddr),
			[]bgp.OptionParameterInterface{
				bgp.NewOptionParameterCapability(mpCaps),
			})
	}

	m1 := NewMockConnection()
	m1.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { m1.Close() })

	peer.fsm.connCh <- m1
	openMsg1, err := createOpenMsg()
	require.NoError(t, err)
	m1.PushBgpMessage(openMsg1)
	m1.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	waitPeerState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, 10*time.Second, bgp.RF_RTC_UC, bgp.RF_IPv4_VPN)

	conf := peer.fsm.pConf.ReadOnly()
	downtimeAfterFirstEstablished := conf.Timers.State.Downtime

	// Wait a bit before closing connection (less than deferral time to test stale timer protection)
	time.Sleep(100 * time.Millisecond)

	m1.Close()

	require.Eventually(t, func() bool {
		conf := peer.fsm.pConf.ReadOnly()
		downtime := conf.Timers.State.Downtime
		return downtime > downtimeAfterFirstEstablished
	}, 10*time.Second, 10*time.Millisecond, "Downtime should be updated after PeerDown")

	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)

	conf = peer.fsm.pConf.ReadOnly()
	downtimeAfterDown := conf.Timers.State.Downtime
	assert.Greater(t, downtimeAfterDown, downtimeAfterFirstEstablished,
		"Downtime should be updated after PeerDown")

	m2 := NewMockConnection()
	m2.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { m2.Close() })

	peer.fsm.connCh <- m2
	openMsg2, err := createOpenMsg()
	require.NoError(t, err)
	m2.PushBgpMessage(openMsg2)
	m2.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	waitPeerState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, 10*time.Second, bgp.RF_RTC_UC, bgp.RF_IPv4_VPN)

	conf = peer.fsm.pConf.ReadOnly()
	downtimeAfterSecondEstablished := conf.Timers.State.Downtime

	assert.Equal(t, downtimeAfterDown, downtimeAfterSecondEstablished,
		"Downtime should not change on ESTABLISHED (only updated on PeerDown)")

	// Wait for half deferral time and verify rtcEORWait is still true (stale timer protection)
	time.Sleep(time.Duration(deferralTime/2) * time.Second)
	assert.True(t, peer.getRtcEORWait(), "rtcEORWait should be true because of stale timer protection")

	// Wait for deferral timer to expire and rtcEORWait to become false
	require.Eventually(t, func() bool {
		return !peer.getRtcEORWait()
	}, time.Duration(deferralTime+1)*time.Second, 100*time.Millisecond,
		"rtcEORWait should be false after deferral timer expires")

	state := peer.fsm.state.Load()

	assert.Equal(t, bgp.BGP_FSM_ESTABLISHED, state,
		"Peer should still be ESTABLISHED after timers")
}

// startServerForRTCPeer starts a server with no peer. The peer state waiters
// look at every peer, so the RTC tests below keep the server to one peer.
func startServerForRTCPeer(t *testing.T, asn uint32) *BgpServer {
	t.Helper()

	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(asn),
			RouterId:   new("192.168.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
	})
	return s
}

func hasDeferralTimer(peer *peer) bool {
	peer.fsm.lock.Lock()
	defer peer.fsm.lock.Unlock()
	return peer.deferralCancel != nil
}

// addRTCPeer adds a passive peer with RTC and IPv4 VPN, and the given RTC
// deferral time.
func addRTCPeer(t *testing.T, s *BgpServer, asn uint32, peerAddr string, deferralTime uint16) *peer {
	t.Helper()

	neighbor := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr(peerAddr),
			PeerAs:          new(asn),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				PassiveMode: new(true),
			},
		},
		AfiSafis: []oc.AfiSafi{
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_RTC),
					Enabled:     new(true),
				},
				RouteTargetMembership: oc.RouteTargetMembership{
					Config: oc.RouteTargetMembershipConfig{
						DeferralTime: new(deferralTime),
					},
				},
			},
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST),
					Enabled:     new(true),
				},
			},
		},
	}

	w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ACTIVE)
	err := s.AddPeer(context.Background(), &api.AddPeerRequest{
		Peer: oc.NewPeerFromConfigStruct(neighbor),
	})
	require.NoError(t, err)
	w.Wait(t, 10*time.Second)

	peer := s.neighborMap[netip.MustParseAddr(peerAddr)]
	require.NotNil(t, peer)
	return peer
}

// establishRTCSession drives the passive RTC peer to ESTABLISHED over a new
// MockConnection and returns it.
func establishRTCSession(t *testing.T, s *BgpServer, peer *peer, asn uint32, peerAddr string) *MockConnection {
	t.Helper()

	m := NewMockConnection()
	m.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { m.Close() })

	peer.fsm.connCh <- m
	openMsg, err := bgp.NewBGPOpenMessage(uint16(asn), 90, netip.MustParseAddr(peerAddr),
		[]bgp.OptionParameterInterface{
			bgp.NewOptionParameterCapability([]bgp.ParameterCapabilityInterface{
				bgp.NewCapMultiProtocol(bgp.RF_RTC_UC),
				bgp.NewCapMultiProtocol(bgp.RF_IPv4_VPN),
			}),
		})
	require.NoError(t, err)
	m.PushBgpMessage(openMsg)
	m.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	waitPeerState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, 10*time.Second, bgp.RF_RTC_UC, bgp.RF_IPv4_VPN)
	return m
}

// The deferral timer of a session is stopped when the session ends, and it
// does not touch the next session.
func TestDeferralTimerStoppedOnSessionDown(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s := startServerForRTCPeer(t, asn)
	peer := addRTCPeer(t, s, asn, peerAddr, 30)
	m := establishRTCSession(t, s, peer, asn, peerAddr)

	require.True(t, peer.getRtcEORWait())
	require.True(t, hasDeferralTimer(peer))

	m.Close()
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)
	require.False(t, hasDeferralTimer(peer))

	// A timer that expired but was stopped before its function ran does
	// nothing. handleFSMMessage stops the timer under the read lock, so the
	// queued function cannot run before that. Hold the read lock in the same
	// way, let the timer expire and queue its function, then stop it.
	establishRTCSession(t, s, peer, asn, peerAddr)
	require.True(t, peer.getRtcEORWait())
	s.shared.mu.RLock()
	s.startDeferralTimer(peer, 0)
	time.Sleep(100 * time.Millisecond)
	peer.stopDeferralTimer()
	s.shared.mu.RUnlock()
	require.Never(t, func() bool {
		return !peer.getRtcEORWait()
	}, 500*time.Millisecond, 10*time.Millisecond)

	// A timer that is not stopped sends the held routes.
	s.startDeferralTimer(peer, 0)
	require.Eventually(t, func() bool {
		return !peer.getRtcEORWait()
	}, 5*time.Second, 10*time.Millisecond)
}

// The outgoing connection manager sent its OPEN, but the session is
// established on the incoming connection first. The manager used to keep
// running: it connected again and again while the session was established.
// Now its connection is closed with Cease/Connection Collision Resolution.
func TestOutgoingConnClosedOnEstablished(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "127.0.0.1"
	)

	s := startServerForRTCPeer(t, asn)

	l, err := net.Listen("tcp", net.JoinHostPort(peerAddr, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })

	neighbor := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr(peerAddr),
			PeerAs:          new(uint32(asn)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort: new(uint16(l.Addr().(*net.TCPAddr).Port)),
			},
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{
		Peer: oc.NewPeerFromConfigStruct(neighbor),
	})
	require.NoError(t, err)
	peer := s.neighborMap[netip.MustParseAddr(peerAddr)]
	require.NotNil(t, peer)

	// The manager connects and sends its OPEN. Do not answer it.
	out, err := l.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { out.Close() })
	require.Equal(t, uint8(bgp.BGP_MSG_OPEN), readMessage(t, out).Header.Type)

	establishSession(t, s, peer, asn, peerAddr)

	requireCollisionCease(t, readMessage(t, out))

	// The manager does not connect again.
	require.NoError(t, l.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second)))
	_, err = l.Accept()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

// The peer closes the incoming connection with Cease/Connection Collision
// Resolution before it sends its OPEN there, and sends its OPEN on our
// connection instead. The session used to wait in Idle for the idle hold
// time before it took our connection. Now it leaves Idle at once.
// https://github.com/osrg/gobgp/issues/3751
func TestIdleLeftAtOnceWithOutgoingConn(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "127.0.0.1"
	)

	s := startServerForRTCPeer(t, asn)

	l, err := net.Listen("tcp", net.JoinHostPort(peerAddr, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })

	neighbor := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr(peerAddr),
			PeerAs:          new(uint32(asn)),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort: new(uint16(l.Addr().(*net.TCPAddr).Port)),
			},
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{
		Peer: oc.NewPeerFromConfigStruct(neighbor),
	})
	require.NoError(t, err)
	peer := s.neighborMap[netip.MustParseAddr(peerAddr)]
	require.NotNil(t, peer)

	// The manager connects and sends its OPEN. Do not answer it yet.
	out, err := l.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { out.Close() })
	require.Equal(t, uint8(bgp.BGP_MSG_OPEN), readMessage(t, out).Header.Type)

	// The peer's own connection gets Cease/7 as the first message.
	in := NewMockConnection()
	in.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { in.Close() })
	w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
	peer.fsm.connCh <- in
	go in.PushBgpMessage(bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_CONNECTION_COLLISION_RESOLUTION, nil))
	w.Wait(t, 10*time.Second)

	// The peer's OPEN on our connection is answered at once, not after
	// the idle hold time (2 seconds here).
	open, err := bgp.NewBGPOpenMessage(asn, 90, netip.MustParseAddr("10.0.0.1"), nil)
	require.NoError(t, err)
	b, err := open.Serialize()
	require.NoError(t, err)
	start := time.Now()
	_, err = out.Write(b)
	require.NoError(t, err)
	require.Equal(t, uint8(bgp.BGP_MSG_KEEPALIVE), readMessage(t, out).Header.Type)
	require.Less(t, time.Since(start), time.Second)

	w = newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)
	b, err = bgp.NewBGPKeepAliveMessage().Serialize()
	require.NoError(t, err)
	_, err = out.Write(b)
	require.NoError(t, err)
	w.Wait(t, 10*time.Second)
}

// The deferral timer of a deleted peer does not touch a new peer with the same
// address. It used to look the peer up by address when it expired, so it
// ended the RTC EOR wait of the new peer.
func TestDeferralTimerOfDeletedPeer(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s := startServerForRTCPeer(t, asn)
	old := addRTCPeer(t, s, asn, peerAddr, 1)
	establishRTCSession(t, s, old, asn, peerAddr)

	require.NoError(t, s.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: peerAddr}))

	peer := addRTCPeer(t, s, asn, peerAddr, 30)
	require.NotSame(t, old, peer)
	establishRTCSession(t, s, peer, asn, peerAddr)
	require.True(t, peer.getRtcEORWait())

	// The timer of the old peer expires 1 second after its session was
	// established. It must not run on the new peer, nor on the old peer:
	// the FSM of the old peer has stopped.
	require.True(t, old.getRtcEORWait())
	require.Never(t, func() bool {
		return !peer.getRtcEORWait() || !old.getRtcEORWait()
	}, 2*time.Second, 10*time.Millisecond)
}

func TestStartBgp_RouterIdValidation(t *testing.T) {
	tests := []struct {
		name      string
		routerID  string
		wantErr   bool
		errString string
	}{
		{
			name:     "valid IPv4 address",
			routerID: "1.1.1.1",
			wantErr:  false,
		},
		{
			name:     "valid IPv4 address 192.0.2.1",
			routerID: "192.0.2.1",
			wantErr:  false,
		},
		{
			name:      "IPv6 address should be rejected",
			routerID:  "::1",
			wantErr:   true,
			errString: "router-id must be an IPv4 address",
		},
		{
			name:      "IPv6 address 2001:db8::1 should be rejected",
			routerID:  "2001:db8::1",
			wantErr:   true,
			errString: "router-id must be an IPv4 address",
		},
		{
			name:      "invalid format should be rejected",
			routerID:  "invalid",
			wantErr:   true,
			errString: "invalid router-id format",
		},
		{
			name:      "empty string should be rejected",
			routerID:  "",
			wantErr:   true,
			errString: "invalid router-id format",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewBgpServer()
			go s.Serve()
			defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

			err := s.StartBgp(context.Background(), &api.StartBgpRequest{
				Global: &api.Global{
					Asn:        new(uint32(65000)),
					RouterId:   new(tt.routerID),
					ListenPort: new(int32(-1)), // Disable listener to avoid port binding issues
				},
			})

			if tt.wantErr {
				assert.Error(t, err, "expected error for router-id: %s", tt.routerID)
				if err != nil {
					assert.Contains(t, err.Error(), tt.errString,
						"error message should contain: %s", tt.errString)
				}
			} else {
				assert.NoError(t, err, "should accept router-id: %s", tt.routerID)
			}
		})
	}
}

func TestRTCImplicitWithdrawForAcceptedPathWillWithdrawVPNPaths(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 22179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	s2 := runNewServer(t, 1, "2.2.2.2", 23179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	wgEstablished := newPeerStateWaiter(s1, api.PeerState_SESSION_STATE_ESTABLISHED)
	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	wgEstablished.Wait(t, 10*time.Second)
	// Add import policy on s1: reject RTC routes with AS_PATH length >= 1.
	stmt := &api.Statement{
		Name: "reject_as_path",
		Conditions: &api.Conditions{
			AfiSafiIn: []*api.Family{
				{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_ROUTE_TARGET_CONSTRAINTS},
			},
			AsPathLength: &api.AsPathLength{
				Type:   api.Comparison_COMPARISON_GE,
				Length: 1,
			},
		},
		Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_REJECT},
	}
	policy := &api.Policy{Name: "import_policy", Statements: []*api.Statement{stmt}}
	require.NoError(t, s1.AddPolicy(ctx, &api.AddPolicyRequest{Policy: policy}))
	require.NoError(t, s1.AddPolicyAssignment(ctx, &api.AddPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			Policies:      []*api.Policy{policy},
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
		},
	}))

	expectVpnRouteCountS2AdjIn := func(expected int) bool {
		count := 0
		_ = s2.ListPath(apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_ADJ_IN,
			Family:    bgp.RF_IPv4_VPN,
			Name:      "127.0.0.1",
		}, func(_ bgp.NLRI, _ []*apiutil.Path) { count++ })
		return count == expected
	}

	rt100 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true)
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("3.3.3.3"))
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt100}),
	}
	rd, _ := bgp.ParseRouteDistinguisher("100:100")
	labels := bgp.NewMPLSLabelStack(100, 200)
	prefix, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"), *labels, rd)
	path, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix, false, attrs, time.Now())
	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}}); err != nil {
		t.Fatal(err)
	}

	// pathRtc1 -- no AS_PATH, passes import policy on s1.
	panh1, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("1.1.1.1"))
	attrsRtc1 := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh1,
	}
	pathRtc1, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt100), false, attrsRtc1, time.Now())
	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc1)}}); err != nil {
		t.Fatal(err)
	}

	require.Eventually(t, func() bool {
		return expectVpnRouteCountS2AdjIn(1)
	}, 10*time.Second, 100*time.Millisecond, "timeout waiting for VPN path at s2 adj-in from s1")

	// pathRtc2 -- has AS_PATH length 1, rejected by import policy on s1.
	// This implicitly withdraws pathRtc1 for the same (AS=1, RT=100:100) NLRI.
	attrsRtc2 := append(attrsRtc1, bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
		bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{2}),
	}))
	pathRtc2, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt100), false, attrsRtc2, time.Now())
	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc2)}}); err != nil {
		t.Fatal(err)
	}

	require.Eventually(t, func() bool {
		return expectVpnRouteCountS2AdjIn(0)
	}, 10*time.Second, 100*time.Millisecond, "timeout waiting for VPN path to withdraw at s2 adj-in from s1")
}

func TestRTCShouldNotAdvertiseVPNRouteWhenRTCIsNotPassImportPolicies(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 24179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	s2 := runNewServer(t, 1, "2.2.2.2", 25179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	wgEstablished := newPeerStateWaiter(s1, api.PeerState_SESSION_STATE_ESTABLISHED)
	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	wgEstablished.Wait(t, 10*time.Second)
	// Add import policy on s1: reject RTC routes with AS_PATH length >= 1.
	stmt := &api.Statement{
		Name: "reject_as_path",
		Conditions: &api.Conditions{
			AfiSafiIn: []*api.Family{
				{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_ROUTE_TARGET_CONSTRAINTS},
			},
			AsPathLength: &api.AsPathLength{
				Type:   api.Comparison_COMPARISON_GE,
				Length: 1,
			},
		},
		Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_REJECT},
	}
	policy := &api.Policy{Name: "import_policy", Statements: []*api.Statement{stmt}}
	require.NoError(t, s1.AddPolicy(ctx, &api.AddPolicyRequest{Policy: policy}))
	require.NoError(t, s1.AddPolicyAssignment(ctx, &api.AddPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			Policies:      []*api.Policy{policy},
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
		},
	}))

	vpnPresentAtS2AdjIn := func() bool {
		count := 0
		_ = s2.ListPath(apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_ADJ_IN,
			Family:    bgp.RF_IPv4_VPN,
			Name:      "127.0.0.1",
		}, func(_ bgp.NLRI, _ []*apiutil.Path) { count++ })
		return count > 0
	}

	rt100 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true)
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("3.3.3.3"))
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt100}),
	}
	rd, _ := bgp.ParseRouteDistinguisher("100:100")
	labels := bgp.NewMPLSLabelStack(100, 200)
	prefix1, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"), *labels, rd)
	prefix2, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.3.0/24"), *labels, rd)
	path1, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix1, false, attrs, time.Now())
	path2, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix2, false, attrs, time.Now())

	panh2, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("1.1.1.1"))
	attrsRtc := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh2,
		bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{
			bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{2}),
		}),
	}

	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}}); err != nil {
		t.Fatal(err)
	}

	pathRtc, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt100), false, attrsRtc, time.Now())
	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc)}}); err != nil {
		t.Fatal(err)
	}

	require.Never(t, vpnPresentAtS2AdjIn, 10*time.Second, 100*time.Millisecond,
		"VPN route should not appear at s2 adj-in from s1 while RTC fails import policy")

	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path2)}}); err != nil {
		t.Fatal(err)
	}

	require.Never(t, vpnPresentAtS2AdjIn, 10*time.Second, 100*time.Millisecond,
		"VPN route should not appear at s2 adj-in from s1 after second VPN prefix is added")
}

func TestRTCShouldNotWithdrawVPNRouteAfterOneRTCWithdraw(t *testing.T) {
	ctx := context.Background()

	s1 := runNewServer(t, 1, "1.1.1.1", 24179)
	defer s1.StopBgp(context.Background(), &api.StopBgpRequest{})
	s2 := runNewServer(t, 1, "2.2.2.2", 25179)
	defer s2.StopBgp(context.Background(), &api.StopBgpRequest{})

	wgEstablished := newPeerStateWaiter(s1, api.PeerState_SESSION_STATE_ESTABLISHED)
	if err := peerServers(t, ctx, []*BgpServer{s1, s2}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_RTC}); err != nil {
		t.Fatal(err)
	}
	wgEstablished.Wait(t, 10*time.Second)

	assertVpnRouteCountS2AdjIn := func(expected int) bool {
		count := 0
		_ = s2.ListPath(apiutil.ListPathRequest{
			TableType: api.TableType_TABLE_TYPE_ADJ_IN,
			Family:    bgp.RF_IPv4_VPN,
			Name:      "127.0.0.1",
		}, func(_ bgp.NLRI, _ []*apiutil.Path) { count++ })
		return count == expected
	}

	rt100 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 100, 100, true)
	rt200 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 200, 200, true)
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("3.3.3.3"))
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
		bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt100, rt200}),
	}
	rd, _ := bgp.ParseRouteDistinguisher("1:1")
	labels := bgp.NewMPLSLabelStack(100, 200)
	prefix1, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.30.2.0/24"), *labels, rd)
	path1, _ := apiutil.NewPath(bgp.RF_IPv4_VPN, prefix1, false, attrs, time.Now())
	if _, err := s1.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path1)}}); err != nil {
		t.Fatal(err)
	}

	pathRtc1, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt100), false, attrs, time.Now())
	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc1)}}); err != nil {
		t.Fatal(err)
	}

	pathRtc2, _ := apiutil.NewPath(bgp.RF_RTC_UC, bgp.NewRouteTargetMembershipNLRI(1, rt200), false, attrs, time.Now())
	if _, err := s2.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc2)}}); err != nil {
		t.Fatal(err)
	}

	require.Eventually(t, func() bool {
		return assertVpnRouteCountS2AdjIn(1)
	}, 10*time.Second, 100*time.Millisecond, "timeout waiting for VPN path at s2 adj-in from s1")

	_ = s2.DeletePath(apiutil.DeletePathRequest{
		Paths: []*apiutil.Path{mustApi2apiutilPath(pathRtc2)},
	})

	time.Sleep(1 * time.Second)

	assert.True(t, assertVpnRouteCountS2AdjIn(1), "VPN path should still be present at s2 adj-in from s1 after one RTC withdraw")
}

func newPolicyTestServer(t *testing.T) *BgpServer {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{Global: &api.Global{
		Asn: new(uint32(65000)), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1)),
	}}))
	t.Cleanup(func() { require.NoError(t, s.StopBgp(context.Background(), &api.StopBgpRequest{})) })
	return s
}

func newPolicyTestPath(t *testing.T, source *table.PeerInfo) *table.Path {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("203.0.113.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	return table.NewPath(bgp.RF_IPv4_UC, source, bgp.PathNLRI{NLRI: nlri}, false,
		[]bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), nh,
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(2, []uint32{65100})}),
		}, time.Now())
}

func TestPeerPolicyAssignmentIDs(t *testing.T) {
	s := newPolicyTestServer(t)
	const addr = "192.0.2.39"
	ctx := context.Background()
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{
		NeighborAddress: new(addr), PeerAsn: new(uint32(65100)), AdminDown: new(true),
	}}}))
	path := newPolicyTestPath(t, &table.PeerInfo{})
	check := func(t *testing.T, dir api.PolicyDirection, id string, accepted bool) {
		t.Helper()
		require.NoError(t, s.mgmtOperation(func() error {
			p := s.neighborMap[netip.MustParseAddr(addr)]
			policyID, direction := p.importPolicyID, table.POLICY_DIRECTION_IMPORT
			if dir == api.PolicyDirection_POLICY_DIRECTION_EXPORT {
				policyID, direction = p.exportPolicyID, table.POLICY_DIRECTION_EXPORT
			}
			assert.Equal(t, id, policyID)
			out := p.policy.ApplyPolicy(policyID, direction, path, nil)
			if accepted {
				assert.NotNil(t, out)
			} else {
				assert.Nil(t, out)
			}
			withdraw := path.Clone(true)
			assert.Same(t, withdraw, p.policy.ApplyPolicy(policyID, direction, withdraw, nil))
			return nil
		}, true))
	}
	for _, tc := range []struct {
		name string
		dir  api.PolicyDirection
	}{
		{"import", api.PolicyDirection_POLICY_DIRECTION_IMPORT},
		{"export", api.PolicyDirection_POLICY_DIRECTION_EXPORT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.dir
			global := &api.PolicyAssignment{Name: "global", Direction: dir, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT)}
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: global}))
			check(t, dir, table.GLOBAL_RIB_NAME, false)
			require.Error(t, s.AddPolicyAssignment(ctx, &api.AddPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
				Name: addr, Direction: dir, Policies: []*api.Policy{{Name: "missing"}}, DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
			}}))
			check(t, dir, table.GLOBAL_RIB_NAME, false)
			a := &api.PolicyAssignment{Name: addr, Direction: dir, DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT)}
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a}))
			check(t, dir, addr, true)
			require.NoError(t, s.SetPolicies(ctx, &api.SetPoliciesRequest{}))
			check(t, dir, addr, true)
			global.DefaultAction = new(api.RouteAction_ROUTE_ACTION_ACCEPT)
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: global}))
			a.DefaultAction = new(api.RouteAction_ROUTE_ACTION_REJECT)
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a}))
			check(t, dir, addr, false)
			// A failed assignment update must not change the cached IDs.
			a.DefaultAction = new(api.RouteAction_ROUTE_ACTION_ACCEPT)
			a.Policies = []*api.Policy{{Name: "missing"}}
			require.Error(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a}))
			check(t, dir, addr, false)
			a.Policies = nil
			require.NoError(t, s.DeletePolicyAssignment(ctx, &api.DeletePolicyAssignmentRequest{Assignment: a, All: true}))
			check(t, dir, table.GLOBAL_RIB_NAME, true)
			require.NoError(t, s.SetPolicies(ctx, &api.SetPoliciesRequest{}))
			check(t, dir, table.GLOBAL_RIB_NAME, true)
		})
	}
}

// Exercise both server pipelines while all ordinary peers still share one RIB.
func TestRegularPeerImportAndExportPolicy(t *testing.T) {
	s := newPolicyTestServer(t)
	ctx := context.Background()
	for _, dir := range []api.PolicyDirection{api.PolicyDirection_POLICY_DIRECTION_IMPORT, api.PolicyDirection_POLICY_DIRECTION_EXPORT} {
		require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
			Name: "global", Direction: dir, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
		}}))
	}
	const sourceAddr, targetAddr = "192.0.2.40", "192.0.2.41"
	for _, policy := range []*api.Policy{
		{Name: "regular-import", Statements: []*api.Statement{{Name: "regular-import-stmt", Actions: &api.Actions{
			RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT, LocalPref: &api.LocalPrefAction{Value: 150},
		}}}},
		{Name: "regular-export", Statements: []*api.Statement{{Name: "regular-export-stmt", Actions: &api.Actions{
			RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT, Med: &api.MedAction{Type: api.MedAction_TYPE_REPLACE, Value: 200},
		}}}},
	} {
		require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: policy}))
	}
	for _, addr := range []string{sourceAddr, targetAddr} {
		p := &api.Peer{Conf: &api.PeerConf{NeighborAddress: new(addr), PeerAsn: new(uint32(65100)), AdminDown: new(true)}}
		if addr == targetAddr {
			p.Conf.PeerAsn = new(uint32(65200))
		}
		require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: p}))
	}
	for _, assignment := range []*api.PolicyAssignment{
		{
			Name: sourceAddr, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			Policies: []*api.Policy{{Name: "regular-import"}}, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
		},
		{
			Name: targetAddr, Direction: api.PolicyDirection_POLICY_DIRECTION_EXPORT,
			Policies: []*api.Policy{{Name: "regular-export"}}, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
		},
	} {
		require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: assignment}))
	}
	require.NoError(t, s.mgmtOperation(func() error {
		source, target := s.neighborMap[netip.MustParseAddr(sourceAddr)], s.neighborMap[netip.MustParseAddr(targetAddr)]
		for _, p := range []*peer{source, target} {
			conf := p.fsm.pConf.ReadOnly()
			p.peerInfo.Store(table.NewPeerInfo(&s.bgpConfig.Global, conf, conf.State.PeerAs, 65000,
				conf.State.NeighborAddress, s.bgpConfig.Global.Config.RouterId,
				conf.State.NeighborAddress, s.bgpConfig.Global.Config.RouterId))
			p.fsm.familyMap.Store(map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_NONE})
			assert.Equal(t, table.GLOBAL_RIB_NAME, p.TableID())
		}
		path := newPolicyTestPath(t, source.peerInfo.Load())
		s.propagateUpdate(source, []*table.Path{path})
		best := s.globalRib.GetBestPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_IPv4_UC})
		if !assert.Len(t, best, 1, "source import overrides rejecting global policy") {
			return nil
		}
		lp, err := best[0].GetLocalPref()
		assert.NoError(t, err)
		assert.Equal(t, uint32(150), lp, "import policy transforms the route before RIB insertion")
		out := s.filterpath(target, best[0])
		if !assert.NotNil(t, out, "destination export overrides global") {
			return nil
		}
		med, err := out.GetMed()
		assert.NoError(t, err)
		assert.Equal(t, uint32(200), med, "export policy transforms the advertised route")
		assert.NoError(t, s.policy.DeletePolicyAssignment(targetAddr, table.POLICY_DIRECTION_EXPORT, nil, true))
		target.updatePolicyIDs()
		out = s.filterpath(target, best[0])
		assert.Nil(t, out, "destination now uses rejecting global export")
		assert.NoError(t, s.policy.DeletePolicyAssignment(sourceAddr, table.POLICY_DIRECTION_IMPORT, nil, true))
		source.updatePolicyIDs()
		s.propagateUpdate(source, []*table.Path{path.Clone(false)})
		assert.Empty(t, s.globalRib.GetBestPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_IPv4_UC}), "global import rejects the replacement")
		return nil
	}, true))
}

// A peer keeps the fields it sets to zero and takes the unset fields from its
// peer group. UpdatePeer follows the same rule as AddPeer.
func TestPeerKeepsZeroUnderPeerGroup(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: new(uint32(65000)), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1))}}))
	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: &api.PeerGroup{
		Conf:            &api.PeerGroupConf{PeerGroupName: new("g"), PeerAsn: new(uint32(65001)), AuthPassword: new("group"), RemovePrivate: new(api.RemovePrivate_REMOVE_PRIVATE_ALL)},
		Timers:          &api.Timers{Config: &api.TimersConfig{HoldTime: new(uint64(30)), IdleHoldTimeAfterReset: new(uint64(10))}},
		GracefulRestart: &api.GracefulRestart{Enabled: new(true), RestartTime: new(uint32(100)), DeferralTime: new(uint32(200))},
		TtlSecurity:     &api.TtlSecurity{Enabled: new(true)},
	}}))

	const addr = "192.0.2.1"
	get := func() *api.Peer {
		t.Helper()
		var got *api.Peer
		require.NoError(t, s.ListPeer(ctx, &api.ListPeerRequest{Address: addr}, func(p *api.Peer) { got = p }))
		require.NotNil(t, got)
		return got
	}
	unset := &api.Peer{Conf: &api.PeerConf{NeighborAddress: new(addr), PeerGroup: new("g"), AdminDown: new(true)}}
	zero := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new(addr), PeerGroup: new("g"), AdminDown: new(true),
			PeerAsn: new(uint32(0)), AuthPassword: new(""), RemovePrivate: new(api.RemovePrivate_REMOVE_PRIVATE_UNSPECIFIED),
		},
		Timers:          &api.Timers{Config: &api.TimersConfig{HoldTime: new(uint64(0)), IdleHoldTimeAfterReset: new(uint64(0))}},
		GracefulRestart: &api.GracefulRestart{RestartTime: new(uint32(0)), DeferralTime: new(uint32(0))},
		TtlSecurity:     &api.TtlSecurity{Enabled: new(false)},
	}
	checkUnset := func(p *api.Peer) {
		t.Helper()
		assert.Equal(t, new(uint32(65001)), p.Conf.PeerAsn)
		assert.Equal(t, new("group"), p.Conf.AuthPassword)
		assert.Equal(t, new(api.RemovePrivate_REMOVE_PRIVATE_ALL), p.Conf.RemovePrivate)
		assert.Equal(t, new(uint64(30)), p.Timers.Config.HoldTime)
		assert.Equal(t, new(uint64(10)), p.Timers.Config.IdleHoldTimeAfterReset)
		assert.Equal(t, new(uint32(100)), p.GracefulRestart.RestartTime)
		assert.Equal(t, new(uint32(200)), p.GracefulRestart.DeferralTime)
		assert.Equal(t, new(true), p.TtlSecurity.Enabled)
	}
	checkZero := func(p *api.Peer) {
		t.Helper()
		assert.Equal(t, new(uint32(0)), p.Conf.PeerAsn)
		assert.Equal(t, new(""), p.Conf.AuthPassword)
		assert.Equal(t, new(api.RemovePrivate_REMOVE_PRIVATE_UNSPECIFIED), p.Conf.RemovePrivate)
		assert.Equal(t, new(uint64(0)), p.Timers.Config.HoldTime)
		assert.Equal(t, new(uint64(0)), p.Timers.Config.IdleHoldTimeAfterReset)
		assert.Equal(t, new(true), p.GracefulRestart.Enabled)
		assert.Equal(t, new(uint32(0)), p.GracefulRestart.RestartTime)
		assert.Equal(t, new(uint32(0)), p.GracefulRestart.DeferralTime)
		assert.Equal(t, new(false), p.TtlSecurity.Enabled)
	}

	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: unset}))
	checkUnset(get())
	require.NoError(t, s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: zero}))
	checkZero(get())

	// The result of ListPeer can be sent back.
	require.NoError(t, s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: get()}))
	checkZero(get())

	require.NoError(t, s.DeletePeer(ctx, &api.DeletePeerRequest{Address: addr}))
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: zero}))
	checkZero(get())
	require.NoError(t, s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: unset}))
	checkUnset(get())
}

// A peer can set the policy list to an empty list, or set only the default
// action and use the policy list of the group.
func TestAddPeerPolicyInheritance(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: new(uint32(65000)), RouterId: new("192.0.2.254"), ListenPort: new(int32(-1))}}))
	for _, name := range []string{"group", "own"} {
		require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: &api.Policy{Name: name}}))
	}
	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: &api.PeerGroup{
		Conf: &api.PeerGroupConf{PeerGroupName: new("g"), PeerAsn: new(uint32(65001))},
		ApplyPolicy: &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
			Policies:      &api.PolicyNames{Names: []string{"group"}},
		}},
	}}))

	reject, accept := api.RouteAction_ROUTE_ACTION_REJECT, api.RouteAction_ROUTE_ACTION_ACCEPT
	tests := []struct {
		name       string
		policy     *api.PeerPolicy
		wantAction api.RouteAction
		wantNames  []string
	}{
		{"no policy", nil, reject, []string{"group"}},
		{"unset", &api.PeerPolicy{}, reject, []string{"group"}},
		{"only default action", &api.PeerPolicy{DefaultAction: &accept}, accept, []string{"group"}},
		{"only policies", &api.PeerPolicy{Policies: &api.PolicyNames{Names: []string{"own"}}}, reject, []string{"own"}},
		{"empty policies", &api.PeerPolicy{Policies: &api.PolicyNames{}}, reject, nil},
		{"no default action", &api.PeerPolicy{DefaultAction: new(api.RouteAction_ROUTE_ACTION_UNSPECIFIED)}, api.RouteAction_ROUTE_ACTION_UNSPECIFIED, []string{"group"}},
		{"both", &api.PeerPolicy{DefaultAction: &accept, Policies: &api.PolicyNames{Names: []string{"own"}}}, accept, []string{"own"}},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := fmt.Sprintf("192.0.2.%d", i+1)
			require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{
				Peer:        &api.Peer{Conf: &api.PeerConf{NeighborAddress: new(addr), PeerGroup: new("g"), AdminDown: new(true)}},
				ApplyPolicy: &api.ApplyPolicy{ImportPolicy: tt.policy},
			}))
			check := func(dir api.PolicyDirection, wantAction api.RouteAction, wantNames []string) {
				t.Helper()
				var got *api.PolicyAssignment
				require.NoError(t, s.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{Name: addr, Direction: dir}, func(a *api.PolicyAssignment) { got = a }))
				require.NotNil(t, got)
				var names []string
				for _, p := range got.Policies {
					names = append(names, p.Name)
				}
				assert.Equal(t, wantAction, got.GetDefaultAction())
				assert.Equal(t, wantNames, names)
			}
			check(api.PolicyDirection_POLICY_DIRECTION_IMPORT, tt.wantAction, tt.wantNames)
			check(api.PolicyDirection_POLICY_DIRECTION_EXPORT, api.RouteAction_ROUTE_ACTION_UNSPECIFIED, nil)
		})
	}
}

// UpdatePeer does not change the policy. The policy stays when the peer is
// deleted and added again, and the policy of the peer group is not used.
func TestUpdatePeerKeepsPolicy(t *testing.T) {
	s := newPolicyTestServer(t)
	ctx := context.Background()
	for _, name := range []string{"group", "own", "assigned"} {
		require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: &api.Policy{Name: name}}))
	}
	policy := func(name string) *api.ApplyPolicy {
		return &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{Policies: &api.PolicyNames{Names: []string{name}}}}
	}
	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: &api.PeerGroup{
		Conf:        &api.PeerGroupConf{PeerGroupName: new("g"), PeerAsn: new(uint32(65001))},
		ApplyPolicy: policy("group"),
	}}))
	const addr = "192.0.2.1"
	peer := &api.Peer{
		Conf:   &api.PeerConf{NeighborAddress: new(addr), PeerGroup: new("g"), AdminDown: new(true)},
		Timers: &api.Timers{Config: &api.TimersConfig{}},
	}
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: peer, ApplyPolicy: policy("own")}))
	getPeer := func() *peerPolicyState {
		t.Helper()
		st := &peerPolicyState{}
		require.NoError(t, s.mgmtOperation(func() error {
			st.peer = s.neighborMap[netip.MustParseAddr(addr)]
			st.importID, st.exportID = st.peer.importPolicyID, st.peer.exportPolicyID
			return nil
		}, true))
		st.policy = s.policy.GetPeerPolicy(addr).Config
		return st
	}
	assert.Equal(t, []string{"own"}, getPeer().policy.ImportPolicyList)

	require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
		Name: addr, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
		Policies: []*api.Policy{{Name: "assigned"}}, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
	}}))
	before := getPeer()
	check := func(recreated bool) {
		t.Helper()
		got := getPeer()
		assert.Equal(t, recreated, got.peer != before.peer)
		assert.Equal(t, []string{"assigned"}, got.policy.ImportPolicyList)
		assert.Equal(t, oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE, got.policy.GetDefaultImportPolicy())
		assert.Empty(t, got.policy.ExportPolicyList)
		assert.Empty(t, got.policy.GetDefaultExportPolicy())
		assert.Equal(t, addr, got.importID)
		assert.Equal(t, table.GLOBAL_RIB_NAME, got.exportID)
	}
	peer.Timers.Config.ConnectRetry = new(uint64(7))
	require.NoError(t, s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: peer}))
	check(false)
	peer.Conf.LocalAsn = new(uint32(65100))
	require.NoError(t, s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: peer}))
	check(true)
}

type peerPolicyState struct {
	peer               *peer
	importID, exportID string
	policy             oc.ApplyPolicyConfig
}

func TestRegularPeerGroupPolicyInheritance(t *testing.T) {
	s := newPolicyTestServer(t)
	ctx := context.Background()
	policy := &api.Policy{Name: "group-import", Statements: []*api.Statement{{
		Name:    "group-import-stmt",
		Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT},
	}}}
	require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: policy}))
	group := &api.PeerGroup{
		Conf:        &api.PeerGroupConf{PeerGroupName: new("customers"), PeerAsn: new(uint32(65100))},
		ApplyPolicy: &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{Policies: &api.PolicyNames{Names: []string{policy.Name}}}},
	}
	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: group}))
	const inherits, overrides = "192.0.2.50", "192.0.2.51"
	for _, addr := range []string{inherits, overrides} {
		r := &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{NeighborAddress: new(addr), PeerGroup: new("customers"), AdminDown: new(true)}}}
		if addr == overrides {
			r.ApplyPolicy = &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{
				Policies: &api.PolicyNames{Names: []string{policy.Name}}, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
			}}
		}
		require.NoError(t, s.AddPeer(ctx, r))
	}
	assignment := func(addr string, dir api.PolicyDirection) *api.PolicyAssignment {
		t.Helper()
		var a *api.PolicyAssignment
		require.NoError(t, s.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{Name: addr, Direction: dir}, func(p *api.PolicyAssignment) { a = p }))
		require.NotNil(t, a)
		require.NoError(t, s.mgmtOperation(func() error {
			p := s.neighborMap[netip.MustParseAddr(addr)]
			id := p.importPolicyID
			if dir == api.PolicyDirection_POLICY_DIRECTION_EXPORT {
				id = p.exportPolicyID
			}
			expected := table.GLOBAL_RIB_NAME
			if len(a.Policies) != 0 || a.GetDefaultAction() != api.RouteAction_ROUTE_ACTION_UNSPECIFIED {
				expected = addr
			}
			assert.Equal(t, expected, id, "cached ID follows the group's effective assignment")
			return nil
		}, true))
		return a
	}
	require.Equal(t, policy.Name, assignment(inherits, api.PolicyDirection_POLICY_DIRECTION_IMPORT).Policies[0].Name)
	require.Equal(t, api.RouteAction_ROUTE_ACTION_UNSPECIFIED, assignment(inherits, api.PolicyDirection_POLICY_DIRECTION_EXPORT).GetDefaultAction())
	// SetPolicies rebuilds definitions while preserving assignments made via
	// either peer configuration or the assignment API, including unset directions.
	require.NoError(t, s.SetPolicies(ctx, &api.SetPoliciesRequest{Policies: []*api.Policy{policy}}))
	require.Equal(t, policy.Name, assignment(inherits, api.PolicyDirection_POLICY_DIRECTION_IMPORT).Policies[0].Name)
	require.Equal(t, api.RouteAction_ROUTE_ACTION_UNSPECIFIED, assignment(inherits, api.PolicyDirection_POLICY_DIRECTION_EXPORT).GetDefaultAction())
	require.Equal(t, policy.Name, assignment(overrides, api.PolicyDirection_POLICY_DIRECTION_IMPORT).Policies[0].Name)
	require.Equal(t, api.RouteAction_ROUTE_ACTION_REJECT, assignment(overrides, api.PolicyDirection_POLICY_DIRECTION_IMPORT).GetDefaultAction())
	// A group update does not change the assignment of an existing peer.
	group.ApplyPolicy = nil
	require.NoError(t, s.UpdatePeerGroup(ctx, &api.UpdatePeerGroupRequest{PeerGroup: group}))
	require.Equal(t, policy.Name, assignment(inherits, api.PolicyDirection_POLICY_DIRECTION_IMPORT).Policies[0].Name)
	// List all assignments also includes ordinary peers.
	var count int
	require.NoError(t, s.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{}, func(*api.PolicyAssignment) { count++ }))
	require.Equal(t, 6, count)
	require.NoError(t, s.DeletePeer(ctx, &api.DeletePeerRequest{Address: inherits}))
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{NeighborAddress: new(inherits), PeerAsn: new(uint32(65100)), AdminDown: new(true)}}}))
	require.Empty(t, assignment(inherits, api.PolicyDirection_POLICY_DIRECTION_IMPORT).Policies)
}

func TestRegularPeerPolicyReloadMissingPolicy(t *testing.T) {
	for _, dir := range []table.PolicyDirection{table.POLICY_DIRECTION_IMPORT, table.POLICY_DIRECTION_EXPORT} {
		t.Run(dir.String(), func(t *testing.T) {
			s := newPolicyTestServer(t)
			ctx := context.Background()
			old := &api.Policy{Name: "old", Statements: []*api.Statement{{
				Name: "old-stmt", Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_REJECT},
			}}}
			valid := &api.Policy{Name: "valid", Statements: []*api.Statement{{
				Name: "valid-stmt", Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT},
			}}}
			require.NoError(t, s.SetPolicies(ctx, &api.SetPoliciesRequest{Policies: []*api.Policy{old, valid}}))
			const addr = "192.0.2.56"
			r := &api.AddPeerRequest{
				Peer: &api.Peer{Conf: &api.PeerConf{NeighborAddress: new(addr), PeerAsn: new(uint32(65100)), AdminDown: new(true)}},
				ApplyPolicy: &api.ApplyPolicy{
					ImportPolicy: &api.PeerPolicy{Policies: &api.PolicyNames{Names: []string{old.Name}}},
					ExportPolicy: &api.PeerPolicy{Policies: &api.PolicyNames{Names: []string{valid.Name}}},
				},
			}
			other := table.POLICY_DIRECTION_EXPORT
			apiDir := api.PolicyDirection_POLICY_DIRECTION_IMPORT
			if dir == table.POLICY_DIRECTION_EXPORT {
				r.ApplyPolicy.ImportPolicy, r.ApplyPolicy.ExportPolicy = r.ApplyPolicy.ExportPolicy, r.ApplyPolicy.ImportPolicy
				other = table.POLICY_DIRECTION_IMPORT
				apiDir = api.PolicyDirection_POLICY_DIRECTION_EXPORT
			}
			require.NoError(t, s.AddPeer(ctx, r))
			path := newPolicyTestPath(t, &table.PeerInfo{})
			check := func(missing bool, name string) {
				t.Helper()
				require.NoError(t, s.mgmtOperation(func() error {
					peer := s.neighborMap[netip.MustParseAddr(addr)]
					assert.Equal(t, addr, peer.importPolicyID)
					assert.Equal(t, addr, peer.exportPolicyID)
					def, policies, err := s.policy.GetPolicyAssignment(addr, dir)
					assert.NoError(t, err)
					if missing {
						assert.Equal(t, table.ROUTE_TYPE_REJECT, def)
						assert.Empty(t, policies)
					} else if assert.Len(t, policies, 1) {
						assert.Equal(t, name, policies[0].Name)
					}
					assert.NotNil(t, s.policy.ApplyPolicy(table.GLOBAL_RIB_NAME, dir, path, nil), "global would accept this route")
					assert.Nil(t, s.policy.ApplyPolicy(addr, dir, path, nil), "the failed direction must not use global")
					assert.NotNil(t, s.policy.ApplyPolicy(addr, other, path, nil), "the valid direction remains usable")
					return nil
				}, true))
			}
			check(false, old.Name)
			renamed := &api.Policy{Name: "renamed", Statements: old.Statements}
			definitions := &api.SetPoliciesRequest{Policies: []*api.Policy{renamed, valid}}
			require.NoError(t, s.SetPolicies(ctx, definitions))
			check(true, "")
			// Without a new assignment, a subsequent reload must retain rejection.
			require.NoError(t, s.SetPolicies(ctx, definitions))
			check(true, "")
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
				Name: addr, Direction: apiDir, Policies: []*api.Policy{{Name: renamed.Name}},
				DefaultAction: new(api.RouteAction_ROUTE_ACTION_UNSPECIFIED),
			}}))
			check(false, renamed.Name)
		})
	}
}

func TestRegularPeerPolicyAPIDefaultAndReload(t *testing.T) {
	s := newPolicyTestServer(t)
	ctx := context.Background()
	policy := &api.Policy{Name: "transform", Statements: []*api.Statement{{
		Name: "transform-stmt", Actions: &api.Actions{Med: &api.MedAction{Type: api.MedAction_TYPE_REPLACE, Value: 200}},
	}}}
	require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: policy}))
	require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
		Name: "global", Direction: api.PolicyDirection_POLICY_DIRECTION_EXPORT, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
	}}))
	const addr = "192.0.2.55"
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{
		NeighborAddress: new(addr), PeerAsn: new(uint32(65100)), AdminDown: new(true),
	}}}))
	check := func(t *testing.T) {
		t.Helper()
		path := newPolicyTestPath(t, &table.PeerInfo{})
		var out *table.Path
		require.NoError(t, s.mgmtOperation(func() error {
			p := s.neighborMap[netip.MustParseAddr(addr)]
			out = p.policy.ApplyPolicy(p.exportPolicyID, table.POLICY_DIRECTION_EXPORT, path, nil)
			return nil
		}, true))
		require.NotNil(t, out)
		med, err := out.GetMed()
		require.NoError(t, err)
		require.Equal(t, uint32(200), med)
	}
	for _, tc := range []struct {
		name   string
		assign func(*api.PolicyAssignment) error
	}{
		{"set", func(a *api.PolicyAssignment) error {
			return s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a})
		}},
		{"add", func(a *api.PolicyAssignment) error {
			return s.AddPolicyAssignment(ctx, &api.AddPolicyAssignmentRequest{Assignment: a})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &api.PolicyAssignment{Name: addr, Direction: api.PolicyDirection_POLICY_DIRECTION_EXPORT}
			require.NoError(t, s.DeletePolicyAssignment(ctx, &api.DeletePolicyAssignmentRequest{Assignment: a, All: true}))
			a.Policies = []*api.Policy{{Name: policy.Name}}
			require.NoError(t, tc.assign(a))
			check(t)
			checkDefault := func() {
				t.Helper()
				var assignment *api.PolicyAssignment
				require.NoError(t, s.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{
					Name: addr, Direction: a.Direction,
				}, func(p *api.PolicyAssignment) { assignment = p }))
				require.NotNil(t, assignment)
				require.Equal(t, api.RouteAction_ROUTE_ACTION_UNSPECIFIED, assignment.GetDefaultAction())
			}
			checkDefault()
			require.NoError(t, s.SetPolicies(ctx, &api.SetPoliciesRequest{Policies: []*api.Policy{policy}}))
			check(t)
			checkDefault()
			// Removing the list restores global policy when no default was explicit.
			require.NoError(t, s.DeletePolicyAssignment(ctx, &api.DeletePolicyAssignmentRequest{Assignment: a}))
			require.NoError(t, s.mgmtOperation(func() error {
				p := s.neighborMap[netip.MustParseAddr(addr)]
				assert.Equal(t, table.GLOBAL_RIB_NAME, p.exportPolicyID)
				assert.Nil(t, p.policy.ApplyPolicy(p.exportPolicyID, table.POLICY_DIRECTION_EXPORT, newPolicyTestPath(t, &table.PeerInfo{}), nil))
				return nil
			}, true))
			// An explicit accept remains after the last policy is removed.
			a.DefaultAction = new(api.RouteAction_ROUTE_ACTION_ACCEPT)
			require.NoError(t, tc.assign(a))
			require.NoError(t, s.DeletePolicyAssignment(ctx, &api.DeletePolicyAssignmentRequest{Assignment: a}))
			require.NoError(t, s.mgmtOperation(func() error {
				p := s.neighborMap[netip.MustParseAddr(addr)]
				assert.Equal(t, addr, p.exportPolicyID)
				assert.NotNil(t, p.policy.ApplyPolicy(p.exportPolicyID, table.POLICY_DIRECTION_EXPORT, newPolicyTestPath(t, &table.PeerInfo{}), nil))
				return nil
			}, true))
			a.DefaultAction = nil
			// An unset API default must not replace an existing explicit one.
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
				Name: addr, Direction: a.Direction, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
			}}))
			require.NoError(t, tc.assign(a))
			require.NoError(t, s.mgmtOperation(func() error {
				p := s.neighborMap[netip.MustParseAddr(addr)]
				assert.Equal(t, addr, p.exportPolicyID)
				assert.Nil(t, p.policy.ApplyPolicy(p.exportPolicyID, table.POLICY_DIRECTION_EXPORT, newPolicyTestPath(t, &table.PeerInfo{}), nil))
				return nil
			}, true))
		})
	}
}

// An unset default action keeps the current one, and ROUTE_ACTION_UNSPECIFIED
// removes it.
func TestPolicyAssignmentDefaultAction(t *testing.T) {
	ctx := context.Background()
	s := newPolicyTestServer(t)
	require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: &api.Policy{Name: "p1"}}))
	const addr = "192.0.2.1"
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf: &api.PeerConf{NeighborAddress: new(addr), PeerAsn: new(uint32(65001)), AdminDown: new(true)},
	}}))
	policies := []*api.Policy{{Name: "p1"}}
	set := func(a *api.PolicyAssignment) error {
		return s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a})
	}
	// AddPolicyAssignment needs an assignment without p1.
	add := func(a *api.PolicyAssignment) error {
		if err := s.DeletePolicyAssignment(ctx, &api.DeletePolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
			Name: a.Name, Direction: a.Direction, Policies: policies,
		}}); err != nil {
			return err
		}
		return s.AddPolicyAssignment(ctx, &api.AddPolicyAssignmentRequest{Assignment: a})
	}
	unspecified, accept, reject := api.RouteAction_ROUTE_ACTION_UNSPECIFIED, api.RouteAction_ROUTE_ACTION_ACCEPT, api.RouteAction_ROUTE_ACTION_REJECT
	for _, name := range []string{table.GLOBAL_RIB_NAME, addr} {
		for _, dir := range []api.PolicyDirection{api.PolicyDirection_POLICY_DIRECTION_IMPORT, api.PolicyDirection_POLICY_DIRECTION_EXPORT} {
			for op, assign := range map[string]func(*api.PolicyAssignment) error{"set": set, "add": add} {
				t.Run(fmt.Sprintf("%s/%s/%s", name, dir, op), func(t *testing.T) {
					check := func(action *api.RouteAction, want api.RouteAction) {
						t.Helper()
						require.NoError(t, assign(&api.PolicyAssignment{Name: name, Direction: dir, Policies: policies, DefaultAction: action}))
						var got *api.PolicyAssignment
						require.NoError(t, s.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{Name: name, Direction: dir}, func(a *api.PolicyAssignment) { got = a }))
						require.NotNil(t, got)
						assert.Equal(t, &want, got.DefaultAction)
						assert.Len(t, got.Policies, 1)
					}
					check(&reject, reject)
					check(nil, reject)
					check(&accept, accept)
					check(nil, accept)
					check(&unspecified, unspecified)
					check(nil, unspecified)
				})
			}
		}
	}
}

func TestRouteServerPolicyDoesNotInheritGlobal(t *testing.T) {
	s := newPolicyTestServer(t)
	ctx := context.Background()
	require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: &api.PolicyAssignment{
		Name: "global", Direction: api.PolicyDirection_POLICY_DIRECTION_EXPORT, DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
	}}))
	const addr = "192.0.2.60"
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{
		NeighborAddress: new(addr), PeerAsn: new(uint32(65100)), AdminDown: new(true),
	}, RouteServer: &api.RouteServer{RouteServerClient: new(true)}}}))
	check := func(accepted bool) {
		t.Helper()
		require.NoError(t, s.mgmtOperation(func() error {
			p := s.neighborMap[netip.MustParseAddr(addr)]
			assert.Equal(t, addr, p.TableID())
			assert.Equal(t, addr, p.importPolicyID)
			assert.Equal(t, addr, p.exportPolicyID, "RS keeps its own ID even without an assignment")
			out := p.policy.ApplyPolicy(p.exportPolicyID, table.POLICY_DIRECTION_EXPORT, newPolicyTestPath(t, &table.PeerInfo{}), nil)
			if accepted {
				assert.NotNil(t, out)
			} else {
				assert.Nil(t, out)
			}
			return nil
		}, true))
	}
	check(true)
	require.NoError(t, s.DeletePolicyAssignment(ctx, &api.DeletePolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{Name: addr, Direction: api.PolicyDirection_POLICY_DIRECTION_EXPORT}, All: true,
	}))
	check(false)
	require.NoError(t, s.SetPolicies(ctx, &api.SetPoliciesRequest{}))
	check(true)
}

// TestNewPeerTakesConnectionInIdle checks that a peer that was just added
// takes a connection that arrives while it is still in Idle with an idle
// hold time of 0. idle() selects between the connection and the expired
// timer at random, so repeat it.
func TestNewPeerTakesConnectionInIdle(t *testing.T) {
	s := newPolicyTestServer(t)
	addr := netip.MustParseAddr("192.0.2.80")
	for i := range 200 {
		m := NewMockConnection()
		m.SetRemoteAddr(addr.String())
		var p *peer
		require.NoError(t, s.mgmtOperation(func() error {
			// iBGP avoids applying OS-specific eBGP TTL options to the mock socket.
			if err := s.addNeighbor(&oc.Neighbor{
				Config:    oc.NeighborConfig{NeighborAddress: addr, PeerAs: new(uint32(65000))},
				Transport: oc.Transport{Config: oc.TransportConfig{PassiveMode: new(true)}},
			}); err != nil {
				return err
			}
			p = s.neighborMap[addr]
			s.passConnToPeer(m)
			return nil
		}, true))
		require.Eventually(t, func() bool { return p.State() >= bgp.BGP_FSM_OPENSENT },
			5*time.Second, time.Millisecond, "iteration %d: the peer did not reach OpenSent", i)
		require.NoError(t, s.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: addr.String()}))
		m.Close()
	}
}

func TestDynamicRegularPeerInheritsGroupPolicy(t *testing.T) {
	s := newPolicyTestServer(t)
	ctx := context.Background()
	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: &api.PeerGroup{
		// iBGP avoids applying OS-specific eBGP TTL options to the mock socket.
		Conf:        &api.PeerGroupConf{PeerGroupName: new("dynamic"), PeerAsn: new(uint32(65000))},
		ApplyPolicy: &api.ApplyPolicy{ImportPolicy: &api.PeerPolicy{DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT)}},
	}}))
	require.NoError(t, s.AddDynamicNeighbor(ctx, &api.AddDynamicNeighborRequest{DynamicNeighbor: &api.DynamicNeighbor{
		Prefix: "192.0.2.0/24", PeerGroup: "dynamic",
	}}))
	m := NewMockConnection()
	m.SetRemoteAddr("192.0.2.70")
	t.Cleanup(func() { m.Close() })
	openSent := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_OPENSENT)
	require.NoError(t, s.mgmtOperation(func() error {
		s.passConnToPeer(m)
		p := s.neighborMap[netip.MustParseAddr("192.0.2.70")]
		if !assert.NotNil(t, p) {
			return nil
		}
		assert.True(t, p.isDynamicNeighbor())
		assert.Equal(t, p.ID(), p.importPolicyID)
		assert.Equal(t, table.GLOBAL_RIB_NAME, p.exportPolicyID)
		assert.Nil(t, p.policy.ApplyPolicy(p.importPolicyID, table.POLICY_DIRECTION_IMPORT, newPolicyTestPath(t, &table.PeerInfo{}), nil))
		assert.NotNil(t, p.policy.ApplyPolicy(p.exportPolicyID, table.POLICY_DIRECTION_EXPORT, newPolicyTestPath(t, &table.PeerInfo{}), nil))
		return nil
	}, true))
	// Do not tear down the server while the mock session is still building OPEN.
	openSent.Wait(t, 5*time.Second)
}

func TestPerPeerPolicyInUse(t *testing.T) {
	for _, rs := range []bool{false, true} {
		name := "non-rs-client"
		if rs {
			name = "rs-client"
		}
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)

			s := NewBgpServer()
			go s.Serve()
			err := s.StartBgp(context.Background(), &api.StartBgpRequest{
				Global: &api.Global{
					Asn:        new(uint32(1)),
					RouterId:   new("1.1.1.1"),
					ListenPort: new(int32(-1)),
				},
			})
			assert.NoError(err)
			defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

			err = s.AddPolicy(context.Background(),
				&api.AddPolicyRequest{Policy: table.NewAPIPolicyFromTableStruct(&table.Policy{Name: "p1"})})
			assert.NoError(err)

			err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
				Conf: &api.PeerConf{
					NeighborAddress: new("127.0.0.1"),
					PeerAsn:         new(uint32(2)),
				},
				RouteServer: &api.RouteServer{
					RouteServerClient: new(rs),
				},
			}, ApplyPolicy: &api.ApplyPolicy{
				ImportPolicy: &api.PeerPolicy{
					DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
					Policies:      &api.PolicyNames{Names: []string{"p1"}},
				},
			}})
			assert.NoError(err)

			// Both regular and route server peers keep their policies in use.
			err = s.DeletePolicy(context.Background(), &api.DeletePolicyRequest{
				Policy:             &api.Policy{Name: "p1"},
				All:                true,
				PreserveStatements: true,
			})
			assert.Error(err)
			assert.Contains(err.Error(), "in use")
		})
	}
}

func TestDeletePeerDropsPolicyAssignment(t *testing.T) {
	assert := assert.New(t)

	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	err = s.AddPolicy(context.Background(),
		&api.AddPolicyRequest{Policy: table.NewAPIPolicyFromTableStruct(&table.Policy{Name: "p1"})})
	assert.NoError(err)

	addPeer := func(policyName string) error {
		return s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: new("127.0.0.1"),
				PeerAsn:         new(uint32(2)),
			},
			RouteServer: &api.RouteServer{
				RouteServerClient: new(true),
			},
		}, ApplyPolicy: &api.ApplyPolicy{
			ImportPolicy: &api.PeerPolicy{
				DefaultAction: new(api.RouteAction_ROUTE_ACTION_ACCEPT),
				Policies:      &api.PolicyNames{Names: []string{policyName}},
			},
		}})
	}

	assignedPolicies := func() []string {
		names := []string{}
		err := s.ListPolicyAssignment(context.Background(), &api.ListPolicyAssignmentRequest{
			Name:      "127.0.0.1",
			Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
		}, func(a *api.PolicyAssignment) {
			for _, p := range a.Policies {
				names = append(names, p.Name)
			}
		})
		assert.NoError(err)
		return names
	}

	assert.NoError(addPeer("p1"))
	assert.Equal([]string{"p1"}, assignedPolicies())

	err = s.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: "127.0.0.1"})
	assert.NoError(err)

	// Deleting the peer must remove both its policies and default actions.
	for _, dir := range []table.PolicyDirection{table.POLICY_DIRECTION_IMPORT, table.POLICY_DIRECTION_EXPORT} {
		def, policies, err := s.policy.GetPolicyAssignment("127.0.0.1", dir)
		require.NoError(t, err)
		assert.Equal(table.ROUTE_TYPE_NONE, def)
		assert.Empty(policies)
	}

	// An unresolved policy now rejects the peer instead of silently leaving
	// it without an assignment.
	require.ErrorContains(t, addPeer("not-defined"), "not found policy not-defined")
}

// startServerWithPassivePeer starts a BgpServer without a TCP listener and
// adds one passive ipv4-unicast neighbor, so tests can drive sessions by
// injecting MockConnections into the peer's FSM.
func startServerWithPassivePeer(t *testing.T, asn uint32, peerAddr string) (*BgpServer, *peer) {
	t.Helper()

	ctx := context.Background()

	s := NewBgpServer()
	go s.Serve()

	err := s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(asn),
			RouterId:   new("192.168.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
	})

	neighbor := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr(peerAddr),
			PeerAs:          new(asn),
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				PassiveMode: new(true),
			},
		},
		AfiSafis: []oc.AfiSafi{
			{
				Config: oc.AfiSafiConfig{
					AfiSafiName: new(oc.AFI_SAFI_TYPE_IPV4_UNICAST),
					Enabled:     new(true),
				},
			},
		},
	}

	w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ACTIVE)
	err = s.AddPeer(ctx, &api.AddPeerRequest{
		Peer: oc.NewPeerFromConfigStruct(neighbor),
	})
	require.NoError(t, err)
	w.Wait(t, 10*time.Second)

	peer := s.neighborMap[netip.MustParseAddr(peerAddr)]
	require.NotNil(t, peer)

	return s, peer
}

// establishSession drives the passive peer to ESTABLISHED over a new
// MockConnection and returns it.
func establishSession(t *testing.T, s *BgpServer, peer *peer, asn uint32, peerAddr string) *MockConnection {
	t.Helper()

	m := NewMockConnection()
	m.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { m.Close() })

	peer.fsm.connCh <- m
	openMsg, err := bgp.NewBGPOpenMessage(uint16(asn), 90, netip.MustParseAddr(peerAddr),
		[]bgp.OptionParameterInterface{
			bgp.NewOptionParameterCapability([]bgp.ParameterCapabilityInterface{
				bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC),
			}),
		})
	require.NoError(t, err)
	m.PushBgpMessage(openMsg)
	m.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	waitPeerState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, 10*time.Second)

	return m
}

func sentNotification(m *MockConnection) *bgp.BGPNotification {
	for _, buf := range m.GetSentMessages() {
		msg, err := bgp.ParseBGPMessage(buf)
		if err != nil || msg.Header.Type != bgp.BGP_MSG_NOTIFICATION {
			continue
		}
		return msg.Body.(*bgp.BGPNotification)
	}
	return nil
}

// HardResetPeer against a peer whose session is down must not affect the
// session the peer establishes later. Before the fix, the queued NOTIFICATION
// survived in fsm.notification until the next session reached ESTABLISHED and
// tore it down moments later, which looped forever against peers that destroy
// their BFD session when BGP goes down.
// https://github.com/osrg/gobgp/issues/3561
//
// The FSM now handles the reset in Active: the peer goes to Idle for
// idle-hold-time-after-reset, and nothing of the reset is left for the next
// session.
// https://github.com/osrg/gobgp/issues/3740
func TestHardResetPeerWhileDownDoesNotResetNextSession(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	conf := peer.fsm.pConf.ReadCopy()
	conf.Timers.Config.IdleHoldTimeAfterReset = new(float64(1))
	peer.fsm.pConf.Update(&conf)
	m1 := establishSession(t, s, peer, asn, peerAddr)

	// Bring the session down and wait until the peer settles in ACTIVE.
	// Passive mode and no listener: it cannot progress on its own.
	m1.Close()
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)

	// Reset the peer while it is down. It goes to Idle and back to Active
	// after idle-hold-time-after-reset.
	idle := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
	err := s.HardResetPeer(context.Background(), &api.HardResetPeerRequest{
		Address: peerAddr,
		Reason:  &api.HardResetPeerRequest_AdministrativeReset_{},
	})
	require.NoError(t, err)
	idle.Wait(t, 10*time.Second)
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)

	m2 := establishSession(t, s, peer, asn, peerAddr)

	// The reset must not reach the new session: it must stay
	// established, with no NOTIFICATION on its connection.
	require.Never(t, func() bool {
		return peer.State() != bgp.BGP_FSM_ESTABLISHED || sentNotification(m2) != nil
	}, time.Second, 10*time.Millisecond)
	require.Empty(t, peer.fsm.resetCh)
	require.Empty(t, peer.fsm.notification)
}

// HardResetPeer against an established peer must still tear the session
// down promptly. The drain that fixes the stale-notification bug must not
// suppress it.
func TestHardResetPeerEstablishedSendsNotification(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m1 := establishSession(t, s, peer, asn, peerAddr)

	w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
	err := s.HardResetPeer(context.Background(), &api.HardResetPeerRequest{
		Address: peerAddr,
		Reason: &api.HardResetPeerRequest_AdministrativeReset_{
			AdministrativeReset: &api.HardResetPeerRequest_AdministrativeReset{Communication: "maintenance"},
		},
	})
	require.NoError(t, err)
	w.Wait(t, 10*time.Second)

	require.Eventually(t, func() bool {
		n := sentNotification(m1)
		return n != nil &&
			n.ErrorCode == bgp.BGP_ERROR_CEASE &&
			n.ErrorSubcode == bgp.BGP_ERROR_SUB_ADMINISTRATIVE_RESET &&
			bytes.Equal(n.Data, newAdministrativeCommunication("maintenance"))
	}, 10*time.Second, 10*time.Millisecond)
}

// HardResetPeer with the BFD Down reason sends Cease/BFD Down, like the native
// BFD.
func TestHardResetPeerBfdDownSendsNotification(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m1 := establishSession(t, s, peer, asn, peerAddr)

	w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
	err := s.HardResetPeer(context.Background(), &api.HardResetPeerRequest{
		Address: peerAddr,
		Reason:  &api.HardResetPeerRequest_BfdDown_{},
	})
	require.NoError(t, err)
	w.Wait(t, 10*time.Second)

	require.Eventually(t, func() bool {
		n := sentNotification(m1)
		return n != nil &&
			n.ErrorCode == bgp.BGP_ERROR_CEASE &&
			n.ErrorSubcode == bgp.BGP_ERROR_SUB_BFD_DOWN &&
			len(n.Data) == 0
	}, 10*time.Second, 10*time.Millisecond)
}

// HardResetPeer without a reason is an error and does not reset the peer.
func TestHardResetPeerWithoutReason(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	err := s.HardResetPeer(context.Background(), &api.HardResetPeerRequest{Address: peerAddr})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Empty(t, peer.fsm.resetCh)
	require.Empty(t, peer.fsm.notification)
}

// When BFD goes down on a live session, the server sends Cease/BFD Down
// (RFC 9384), not Cease/Administrative Reset.
func TestBfdDownEstablishedSendsNotification(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m1 := establishSession(t, s, peer, asn, peerAddr)

	w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
	require.NoError(t, s.bfdDown(context.Background(), netip.MustParseAddr(peerAddr)))
	w.Wait(t, 10*time.Second)

	require.Eventually(t, func() bool {
		n := sentNotification(m1)
		return n != nil &&
			n.ErrorCode == bgp.BGP_ERROR_CEASE &&
			n.ErrorSubcode == bgp.BGP_ERROR_SUB_BFD_DOWN &&
			len(n.Data) == 0
	}, 10*time.Second, 10*time.Millisecond)
}

// BFD can go down after the BGP session already ended. The NOTIFICATION it
// queues must not tear down the next session.
// https://github.com/osrg/gobgp/issues/3561
func TestBfdDownWhileDownDoesNotResetNextSession(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m1 := establishSession(t, s, peer, asn, peerAddr)

	m1.Close()
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ACTIVE, 10*time.Second)

	require.NoError(t, s.bfdDown(context.Background(), netip.MustParseAddr(peerAddr)))
	require.Len(t, peer.fsm.notification, 1)

	m2 := establishSession(t, s, peer, asn, peerAddr)

	require.Never(t, func() bool {
		return peer.State() != bgp.BGP_FSM_ESTABLISHED || sentNotification(m2) != nil
	}, time.Second, 10*time.Millisecond)
	require.Empty(t, peer.fsm.notification)
}

// The idle hold time backs off like the start timer of FRR. A NOTIFICATION
// doubles it, and a session that reaches Established sets it back to 1
// second.
func TestIdleHoldTimeBackoff(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)

	// idleTime ends the session with end and returns how long the peer
	// stays in Idle. The peer is passive, so it waits in Active after Idle.
	idleTime := func(m *MockConnection, end func(*MockConnection)) time.Duration {
		t.Helper()
		idle := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_IDLE)
		active := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ACTIVE)
		end(m)
		idle.Wait(t, 10*time.Second)
		start := time.Now()
		active.Wait(t, 10*time.Second)
		return time.Since(start)
	}
	notify := func(m *MockConnection) {
		m.PushBgpMessage(bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_OTHER_CONFIGURATION_CHANGE, nil))
	}
	closeConn := func(m *MockConnection) {
		m.Close()
	}

	// The NOTIFICATION from the peer doubles the initial 1 second.
	m1 := establishSession(t, s, peer, asn, peerAddr)
	d := idleTime(m1, notify)
	require.GreaterOrEqual(t, d, 1500*time.Millisecond)
	require.Less(t, d, 4*time.Second)

	// Established sets it back to 1 second, and a closed TCP connection
	// does not double it.
	m2 := establishSession(t, s, peer, asn, peerAddr)
	d = idleTime(m2, closeConn)
	require.GreaterOrEqual(t, d, 500*time.Millisecond)
	require.Less(t, d, 1500*time.Millisecond)
}

func TestListPolicyOriginCondition(t *testing.T) {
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

	statements := []*api.Statement{
		{
			// The condition and the action carry different origins.
			Name:       "egp-to-igp",
			Conditions: &api.Conditions{Origin: api.OriginType_ORIGIN_TYPE_EGP},
			Actions: &api.Actions{
				RouteAction:  api.RouteAction_ROUTE_ACTION_ACCEPT,
				OriginAction: &api.OriginAction{Origin: api.OriginType_ORIGIN_TYPE_IGP},
			},
		},
		{
			// The condition alone, with no origin action.
			Name:       "incomplete",
			Conditions: &api.Conditions{Origin: api.OriginType_ORIGIN_TYPE_INCOMPLETE},
			Actions:    &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_REJECT},
		},
	}
	err = s.AddPolicy(context.Background(), &api.AddPolicyRequest{
		Policy: &api.Policy{Name: "p1", Statements: statements},
	})
	require.NoError(t, err)

	want := map[string]api.OriginType{
		"egp-to-igp": api.OriginType_ORIGIN_TYPE_EGP,
		"incomplete": api.OriginType_ORIGIN_TYPE_INCOMPLETE,
	}

	var policies []*api.Policy
	err = s.ListPolicy(context.Background(), &api.ListPolicyRequest{Name: "p1"}, func(p *api.Policy) {
		policies = append(policies, p)
	})
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Statements, len(want))
	for _, st := range policies[0].Statements {
		assert.Equal(t, want[st.Name], st.Conditions.Origin, "ListPolicy, statement %s", st.Name)
	}

	for name, origin := range want {
		var listed []*api.Statement
		err = s.ListStatement(context.Background(), &api.ListStatementRequest{Name: name}, func(st *api.Statement) {
			listed = append(listed, st)
		})
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, origin, listed[0].Conditions.Origin, "ListStatement, statement %s", name)
	}
}

// The Loc-RIB has a table for every family. TableManager.Update drops a path
// whose family has no table, so the route would go nowhere without an error.
func TestLocRibHasAllFamilies(t *testing.T) {
	assert := assert.New(t)
	s := NewBgpServer()
	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	for _, family := range locRibFamilies() {
		_, ok := s.globalRib.GetTable(family)
		assert.True(ok, "no global Loc-RIB table for %s", family)
		_, ok = s.rsRib.GetTable(family)
		assert.True(ok, "no route server Loc-RIB table for %s", family)
	}

	// An IPv6 path reaches the Loc-RIB.
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64"))
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("2001:db8::1"))
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nexthop}
	path, _ := apiutil.NewPath(bgp.RF_IPv6_UC, nlri, false, attrs, time.Now())
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
	assert.NoError(err)

	count := 0
	err = s.ListPath(apiutil.ListPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Family:    bgp.RF_IPv6_UC,
	}, func(prefix bgp.NLRI, paths []*apiutil.Path) {
		count += len(paths)
	})
	assert.NoError(err)
	assert.Equal(1, count)

	// DeleteVrf walks the RTC table without a nil check.
	addVrf(t, s, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)
	assert.NoError(s.DeleteVrf(context.Background(), &api.DeleteVrfRequest{Name: "vrf1"}))
}

// UpdatePeerGroup changes only the peer group. A peer that is already in the
// group keeps its configuration, and a peer added later gets the new values.
func TestUpdatePeerGroupKeepsExistingPeers(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(1)), RouterId: new("1.1.1.1"), ListenPort: new(int32(-1))},
	}))
	t.Cleanup(s.Stop)

	group := func(holdTime uint64) *api.PeerGroup {
		return &api.PeerGroup{
			Conf:   &api.PeerGroupConf{PeerGroupName: new("g"), PeerAsn: new(uint32(2))},
			Timers: &api.Timers{Config: &api.TimersConfig{HoldTime: new(holdTime)}},
		}
	}
	const before, after = "127.0.0.2", "127.0.0.3"
	addPeer := func(addr string) {
		t.Helper()
		require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
			Conf:      &api.PeerConf{NeighborAddress: new(addr), PeerGroup: new("g")},
			Transport: &api.Transport{PassiveMode: new(true)},
		}}))
	}
	holdTimes := func() map[string]uint64 {
		t.Helper()
		got := map[string]uint64{}
		require.NoError(t, s.ListPeer(ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
			got[p.Conf.GetNeighborAddress()] = p.Timers.Config.GetHoldTime()
		}))
		return got
	}

	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: group(90)}))
	addPeer(before)
	require.NoError(t, s.UpdatePeerGroup(ctx, &api.UpdatePeerGroupRequest{PeerGroup: group(30)}))
	assert.Equal(t, map[string]uint64{before: 90}, holdTimes())

	addPeer(after)
	assert.Equal(t, map[string]uint64{before: 90, after: 30}, holdTimes())
}

// A dynamic neighbor takes the ADD-PATH settings of the afi-safi list of its
// peer group.
func TestDynamicPeerAddPaths(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(1)), RouterId: new("1.1.1.1"), ListenPort: new(int32(-1))},
	}))
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	require.NoError(t, s.AddPeerGroup(context.Background(), &api.AddPeerGroupRequest{
		PeerGroup: oc.NewPeerGroupFromConfigStruct(&oc.PeerGroup{
			Config: oc.PeerGroupConfig{PeerGroupName: new("g"), PeerAs: new(uint32(2))},
			AfiSafis: []oc.AfiSafi{{
				Config:   oc.AfiSafiConfig{AfiSafiName: new(oc.AFI_SAFI_TYPE_IPV4_UNICAST), Enabled: new(true)},
				AddPaths: oc.AddPaths{Config: oc.AddPathsConfig{Receive: new(true), SendMax: new(uint8(8))}},
			}},
		}),
	}))

	var afiSafis []oc.AfiSafi
	require.NoError(t, s.mgmtOperation(func() error {
		p := newDynamicPeer(&s.bgpConfig.Global, "127.0.0.9", s.peerGroupMap["g"].Conf, s.globalRib, s.policy, s.logger)
		if p == nil {
			return fmt.Errorf("failed to create the dynamic peer")
		}
		afiSafis = p.fsm.pConf.ReadCopy().AfiSafis
		return nil
	}, true))
	require.Len(t, afiSafis, 1)
	require.Equal(t, oc.AddPathsState{Receive: true, SendMax: 8}, afiSafis[0].AddPaths.State)
}

// Serve runs once per server. A second run would close closeCh twice and
// would leave the server unusable, because mgmtOperation returns an error as
// soon as closeCh is closed.
func TestServeRunsOnce(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.mgmtOperation(func() error { return nil }, false))
	s.Stop()

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		s.Serve()
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the second Serve did not return")
	}
	// The second call must not resurrect the dispatcher.
	assert.Error(t, s.mgmtOperation(func() error { return nil }, false))
}

// Two concurrent calls must not both run the dispatcher loop.
func TestServeConcurrentCallsRunOnce(t *testing.T) {
	s := NewBgpServer()
	defer s.Stop()

	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Serve()
		}()
	}
	require.NoError(t, s.mgmtOperation(func() error { return nil }, false))

	s.Stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a Serve call did not return")
	}
}

// RFC 8950 Section 4: an IPv4 or VPN-IPv4 path with an IPv6 next hop is sent
// only to a peer that advertised the Extended Next Hop Encoding capability
// for the family of the path.
func TestPostFilterpathExtendedNexthop(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.17/32")
	rd := bgp.NewRouteDistinguisherTwoOctetAS(65000, 100)
	ipNLRI, err := bgp.NewIPAddrPrefix(prefix)
	require.NoError(t, err)
	labeledNLRI, err := bgp.NewLabeledIPAddrPrefix(prefix, *bgp.NewMPLSLabelStack(100))
	require.NoError(t, err)
	vpnNLRI, err := bgp.NewLabeledVPNIPAddrPrefix(prefix, *bgp.NewMPLSLabelStack(100), rd)
	require.NoError(t, err)

	enhe := func(tuples ...*bgp.CapExtendedNexthopTuple) map[bgp.BGPCapabilityCode][]bgp.ParameterCapabilityInterface {
		return map[bgp.BGPCapabilityCode][]bgp.ParameterCapabilityInterface{
			bgp.BGP_CAP_EXTENDED_NEXTHOP: {bgp.NewCapExtendedNexthop(tuples)},
		}
	}

	for _, tc := range []struct {
		family bgp.Family
		nlri   bgp.NLRI
		other  bgp.Family
	}{
		{bgp.RF_IPv4_UC, ipNLRI, bgp.RF_IPv6_UC},
		{bgp.RF_IPv4_MC, ipNLRI, bgp.RF_IPv4_UC},
		{bgp.RF_IPv4_MPLS, labeledNLRI, bgp.RF_IPv4_UC},
		{bgp.RF_IPv4_VPN, vpnNLRI, bgp.RF_IPv4_UC},
		{bgp.RF_IPv4_VPN_MC, vpnNLRI, bgp.RF_IPv4_VPN},
	} {
		t.Run(tc.family.String(), func(t *testing.T) {
			rib := table.NewTableManager(logger, []bgp.Family{tc.family}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
			peer := newPeerandInfo(t, 65000, 65001, "2001:db8::2", rib)
			info := peer.peerInfo.Load()
			newPath := func(nexthop string) *table.Path {
				reach, err := bgp.NewPathAttributeMpReachNLRI(tc.family, []bgp.PathNLRI{{NLRI: tc.nlri}}, netip.MustParseAddr(nexthop))
				require.NoError(t, err)
				return table.NewPath(tc.family, info, bgp.PathNLRI{NLRI: tc.nlri}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), reach}, time.Now())
			}
			v4 := newPath("192.0.2.1")
			// An IPv4-mapped IPv6 address is sent as a 16 octet next hop,
			// so it needs the capability too.
			v6 := []string{"2001:db8::1", "::ffff:192.0.2.1"}

			for _, c := range []struct {
				name   string
				capMap map[bgp.BGPCapabilityCode][]bgp.ParameterCapabilityInterface
				v6Sent bool
			}{
				{"no capability", nil, false},
				{
					"tuple for another family and next hop AFI IPv4 only",
					enhe(bgp.NewCapExtendedNexthopTuple(tc.other, bgp.AFI_IP6), bgp.NewCapExtendedNexthopTuple(tc.family, bgp.AFI_IP)),
					false,
				},
				{"tuple for the family", enhe(bgp.NewCapExtendedNexthopTuple(tc.other, bgp.AFI_IP6), bgp.NewCapExtendedNexthopTuple(tc.family, bgp.AFI_IP6)), true},
			} {
				peer.fsm.capMap = c.capMap
				for _, nh := range v6 {
					require.Equal(t, !c.v6Sent, rejectedByCapabilities(peer, newPath(nh)), "%s: next hop %s", c.name, nh)
				}
				require.False(t, rejectedByCapabilities(peer, v4), "%s: IPv4 next hop", c.name)
			}
		})
	}
}

// DisablePeer, EnablePeer and DisablePeer sent back to back must all reach
// the FSM, and the last one wins. The FSM does not read adminStateCh while
// it changes state, and the channel had room for one request, so the second
// DisablePeer was dropped and the peer was left enabled.
// https://github.com/osrg/gobgp/issues/3789
func TestAdminStateRequestsBackToBack(t *testing.T) {
	const (
		asn      = 65000
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	establishSession(t, s, peer, asn, peerAddr)
	ctx := context.Background()

	require.NoError(t, s.DisablePeer(ctx, &api.DisablePeerRequest{Address: peerAddr}))
	require.NoError(t, s.EnablePeer(ctx, &api.EnablePeerRequest{Address: peerAddr}))
	require.NoError(t, s.DisablePeer(ctx, &api.DisablePeerRequest{Address: peerAddr}))

	require.Eventually(t, func() bool {
		return len(peer.fsm.adminStateCh) == 0 && peer.AdminState() == adminStateDown
	}, 10*time.Second, 10*time.Millisecond)
}

// When adminStateCh is full, setAdminState returns an error instead of
// dropping the request silently.
func TestAdminStateRequestQueueFull(t *testing.T) {
	const (
		asn      = 65000
		peerAddr = "10.0.0.1"
	)

	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	establishSession(t, s, peer, asn, peerAddr)

	// The FSM takes the first request, goes to Idle and then waits for
	// the server lock, which the management operation holds. So it reads
	// at most one request while the operation runs.
	var errs []error
	err := s.mgmtOperation(func() error {
		errs = append(errs, s.setAdminState(peerAddr, "", adminStateDown))
		for range adminStateChLen + 1 {
			errs = append(errs, s.setAdminState(peerAddr, "", adminStateUp))
		}
		return nil
	}, true)
	require.NoError(t, err)

	require.NoError(t, errs[0])
	require.ErrorContains(t, errs[len(errs)-1], "too many admin state requests")

	// The queued requests are applied in order and the last one wins.
	require.Eventually(t, func() bool {
		return len(peer.fsm.adminStateCh) == 0 && peer.AdminState() == adminStateUp
	}, 10*time.Second, 10*time.Millisecond)
}

func TestWatchPeerEventLocalAddress(t *testing.T) {
	ctx := context.Background()
	s1 := runNewServer(t, 1, "1.1.1.1", 10179)
	defer s1.StopBgp(ctx, &api.StopBgpRequest{})
	s2 := runNewServer(t, 2, "2.2.2.2", -1)
	defer s2.StopBgp(ctx, &api.StopBgpRequest{})

	got := make(chan netip.Addr, 1)
	_ = s1.WatchEvent(ctx, WatchEventMessageCallbacks{
		OnPeerUpdate: func(e *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
			if e == nil || e.Type != apiutil.PEER_EVENT_STATE || e.Peer.State.SessionState != bgp.BGP_FSM_ESTABLISHED {
				return
			}
			select {
			case got <- e.Peer.Transport.LocalAddress:
			default:
			}
		},
	}, WatchPeer())

	// No update-source on either side.
	require.NoError(t, s1.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: new("127.0.0.1"), PeerAsn: new(uint32(2))},
		Transport: &api.Transport{PassiveMode: new(true)},
	}}))
	require.NoError(t, s2.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: new("127.0.0.1"), PeerAsn: new(uint32(1))},
		Transport: &api.Transport{RemotePort: new(uint32(10179))},
		Timers: &api.Timers{Config: &api.TimersConfig{
			ConnectRetry:           new(uint64(1)),
			IdleHoldTimeAfterReset: new(uint64(1)),
		}},
	}}))

	var eventAddr netip.Addr
	select {
	case eventAddr = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no Established peer event")
	}

	var listAddr string
	require.NoError(t, s1.ListPeer(ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
		listAddr = p.Transport.GetLocalAddress()
	}))
	require.NotEmpty(t, listAddr)
	assert.False(t, eventAddr.IsUnspecified(), "event LocalAddress is unspecified")
	assert.Equal(t, listAddr, eventAddr.String())
}

// A peer in a Member-AS of the local confederation has PeerType external,
// but RFC 4271 Section 5.1.5 exempts a confederation from the rule that
// LOCAL_PREF is not sent to an external peer.
func TestFilterpathConfederationLocalPref(t *testing.T) {
	const (
		as    = uint32(65000)
		eAs   = uint32(65001)
		srcAs = uint32(65002)
		lp    = uint32(50)
	)

	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	ebgp := newPeerandInfo(t, as, eAs, "192.168.0.1", rib)
	confed := newPeerandInfo(t, as, eAs, "192.168.0.2", rib)
	confedInfo := *confed.peerInfo.Load()
	confedInfo.Confederation = true
	confed.peerInfo.Store(&confedInfo)
	source := newPeerandInfo(t, as, srcAs, "192.168.0.3", rib)

	newPath := func() *table.Path {
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
		require.NoError(t, err)
		return table.NewPath(bgp.RF_IPv4_UC, source.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{srcAs})}),
			bgp.NewPathAttributeLocalPref(lp),
		}, time.Now())
	}

	s := NewBgpServer()
	for _, tc := range []struct {
		name string
		peer *peer
		want uint32
	}{
		{name: "external", peer: ebgp, want: table.DEFAULT_LOCAL_PREF},
		{name: "confederation", peer: confed, want: lp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := s.filterpath(tc.peer, newPath())
			require.NotNil(t, sent)
			got, err := sent.GetLocalPref()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// RFC 4360 Section 2: a community with the T bit set is non-transitive
// across ASes. It is removed from a route sent to an eBGP peer, but kept
// for an iBGP peer, a peer in a Member-AS of the local confederation and a
// route server client.
func TestFilterpathNonTransitiveExtCommunities(t *testing.T) {
	const (
		as    = uint32(65000)
		eAs   = uint32(65001)
		srcAs = uint32(65002)
	)

	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	ebgp := newPeerandInfo(t, as, eAs, "192.168.0.1", rib)
	ibgp := newPeerandInfo(t, as, as, "192.168.0.2", rib)
	confed := newPeerandInfo(t, as, eAs, "192.168.0.3", rib)
	confedInfo := *confed.peerInfo.Load()
	confedInfo.Confederation = true
	confed.peerInfo.Store(&confedInfo)
	rs := newPeerandInfo(t, as, eAs, "192.168.0.4", rib)
	rs.fsm.lock.Lock()
	rsConf := rs.fsm.pConf.ReadCopy()
	rsConf.RouteServer.Config.RouteServerClient = new(true)
	rs.fsm.pConf.Update(&rsConf)
	rs.fsm.lock.Unlock()
	source := newPeerandInfo(t, as, srcAs, "192.168.0.5", rib)

	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65002, 100, true)
	// Type 0x80 has the I bit set but not the T bit, so it is transitive.
	rate := bgp.NewTrafficRateExtended(65002, 1000)
	lb := &bgp.LinkBandwidthExtended{AS: 65002, Bandwidth: 125000}
	ov := bgp.NewValidationExtended(bgp.VALIDATION_STATE_VALID)
	// Type 0x44 (QoS Marking) has no type of its own in gobgp.
	unknown := bgp.NewUnknownExtended(0x44, []byte{1, 2, 3, 4, 5, 6, 7})
	rt6, err := bgp.NewIPv6AddressSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, netip.MustParseAddr("2001:db8::1"), 100, true)
	require.NoError(t, err)
	nt6, err := bgp.NewIPv6AddressSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, netip.MustParseAddr("2001:db8::2"), 100, false)
	require.NoError(t, err)

	newPath := func(exts, exts6 []bgp.ExtendedCommunityInterface) *table.Path {
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
		require.NoError(t, err)
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
			bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{srcAs})}),
		}
		if exts != nil {
			attrs = append(attrs, bgp.NewPathAttributeExtendedCommunities(exts))
		}
		if exts6 != nil {
			attrs = append(attrs, bgp.NewPathAttributeIP6ExtendedCommunities(exts6))
		}
		return table.NewPath(bgp.RF_IPv4_UC, source.peerInfo.Load(), bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now())
	}

	exts := []bgp.ExtendedCommunityInterface{rt, lb, rate, ov, unknown}
	exts6 := []bgp.ExtendedCommunityInterface{nt6, rt6}

	s := NewBgpServer()
	for _, tc := range []struct {
		name  string
		peer  *peer
		want  []bgp.ExtendedCommunityInterface
		want6 []bgp.ExtendedCommunityInterface
	}{
		{name: "external", peer: ebgp, want: []bgp.ExtendedCommunityInterface{rt, rate}, want6: []bgp.ExtendedCommunityInterface{rt6}},
		{name: "internal", peer: ibgp, want: exts, want6: exts6},
		{name: "confederation", peer: confed, want: exts, want6: exts6},
		{name: "route server client", peer: rs, want: exts, want6: exts6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := newPath(exts, exts6)
			sent := s.filterpath(tc.peer, path)
			require.NotNil(t, sent)
			assert.Equal(t, tc.want, sent.GetExtCommunities())
			assert.Equal(t, tc.want6, sent.GetIP6ExtCommunities())
			// The path given to filterpath is not changed.
			assert.Equal(t, exts, path.GetExtCommunities())
			assert.Equal(t, exts6, path.GetIP6ExtCommunities())
		})
	}

	t.Run("all removed", func(t *testing.T) {
		sent := s.filterpath(ebgp, newPath([]bgp.ExtendedCommunityInterface{lb, ov}, []bgp.ExtendedCommunityInterface{nt6}))
		require.NotNil(t, sent)
		assert.Nil(t, sent.GetExtCommunities())
		assert.Nil(t, sent.GetIP6ExtCommunities())
	})
}

func TestInvalidAddressInAPIRequest(t *testing.T) {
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

	ctx := context.Background()
	tests := []struct {
		name string
		call func() error
	}{
		{"AddBmp", func() error {
			return s.AddBmp(ctx, &api.AddBmpRequest{Address: "bmp.example", Port: 11019})
		}},
		{"DeleteBmp", func() error {
			return s.DeleteBmp(ctx, &api.DeleteBmpRequest{Address: "bmp.example", Port: 11019})
		}},
		{"DeletePeer with a host name", func() error {
			return s.DeletePeer(ctx, &api.DeletePeerRequest{Address: "peer.example"})
		}},
		{"DeletePeer with an unknown interface", func() error {
			return s.DeletePeer(ctx, &api.DeletePeerRequest{Interface: "no-such-if0"})
		}},
		{"DeletePeer with neither an address nor an interface", func() error {
			return s.DeletePeer(ctx, &api.DeletePeerRequest{})
		}},
		{"AddRpki", func() error {
			return s.AddRpki(ctx, &api.AddRpkiRequest{Address: "rpki.example", Port: 323})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() { done <- tt.call() }()
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("the request did not return")
			}
		})
	}

	// The server must still work, and ListRpki must not see a host name.
	_, err = s.GetBgp(ctx, &api.GetBgpRequest{})
	require.NoError(t, err)
	err = s.ListRpki(ctx, &api.ListRpkiRequest{}, func(*api.Rpki) {})
	require.NoError(t, err)
}

func TestStartBgpInvalidListenAddress(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	defer s.Stop()

	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:             new(uint32(1)),
			RouterId:        new("1.1.1.1"),
			ListenPort:      new(int32(-1)),
			ListenAddresses: []string{"listen.example"},
		},
	})
	require.ErrorContains(t, err, "invalid listen address")
}

func TestWatchUpdateInvalidPeerAddress(t *testing.T) {
	ev := &watchEventUpdate{Neighbor: &oc.Neighbor{
		State: oc.NeighborState{NeighborAddress: netip.MustParseAddr("10.0.0.1")},
	}}

	o := &watchOptions{}
	WatchUpdate(false, "peer.example", "")(o)
	WatchPostUpdate(false, "peer.example", "")(o)
	require.False(t, o.preUpdateFilter(ev))
	require.False(t, o.postUpdateFilter(ev))

	o = &watchOptions{}
	WatchUpdate(false, "10.0.0.1", "")(o)
	WatchPostUpdate(false, "10.0.0.1", "")(o)
	require.True(t, o.preUpdateFilter(ev))
	require.True(t, o.postUpdateFilter(ev))
}

// DeletePeer with only an interface finds the unnumbered peer by its
// configuration. It does not resolve the interface through netlink, so the
// peer can be deleted when the interface is gone. The interface used here
// does not exist.
func TestDeletePeerByInterface(t *testing.T) {
	const intf = "gobgp-test0"
	s, p := startServerWithPassivePeer(t, 65001, "10.0.0.1")
	require.NoError(t, s.mgmtOperation(func() error {
		conf := p.fsm.pConf.ReadCopy()
		conf.Config.NeighborInterface = new(intf)
		p.fsm.pConf.Update(&conf)
		return nil
	}, true))

	ctx := context.Background()
	countPeers := func() int {
		n := 0
		require.NoError(t, s.ListPeer(ctx, &api.ListPeerRequest{}, func(*api.Peer) { n++ }))
		return n
	}

	require.Error(t, s.DeletePeer(ctx, &api.DeletePeerRequest{Interface: "gobgp-test1"}))
	require.Error(t, s.DeletePeer(ctx, &api.DeletePeerRequest{Address: "10.0.0.1", Interface: "gobgp-test1"}))
	require.Equal(t, 1, countPeers())

	require.NoError(t, s.DeletePeer(ctx, &api.DeletePeerRequest{Interface: intf}))
	require.Equal(t, 0, countPeers())
}

// The gRPC API rejects a Long-Lived Stale Time that does not fit in the 24
// bits of the capability, for peers and for peer groups.
func TestLongLivedStaleTimeRange(t *testing.T) {
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{Asn: new(uint32(1)), RouterId: new("1.1.1.1"), ListenPort: new(int32(-1))},
	}))
	defer s.StopBgp(ctx, &api.StopBgpRequest{})

	const maxLLST = 1<<24 - 1
	const outOfRange = "long-lived-stale-time of ipv4-unicast is out of range"
	afiSafis := func(llst uint32) []*api.AfiSafi {
		return []*api.AfiSafi{{
			Config: &api.AfiSafiConfig{
				Family:  &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
				Enabled: new(true),
			},
			LongLivedGracefulRestart: &api.LongLivedGracefulRestart{
				Config: &api.LongLivedGracefulRestartConfig{Enabled: new(true), LongLivedStaleTime: new(llst)},
			},
		}}
	}
	peer := func(llst uint32) *api.Peer {
		return &api.Peer{
			Conf:      &api.PeerConf{NeighborAddress: new("127.0.0.2"), PeerAsn: new(uint32(2))},
			Transport: &api.Transport{PassiveMode: new(true)},
			AfiSafis:  afiSafis(llst),
		}
	}
	group := func(llst uint32) *api.PeerGroup {
		return &api.PeerGroup{
			Conf:     &api.PeerGroupConf{PeerGroupName: new("g"), PeerAsn: new(uint32(2))},
			AfiSafis: afiSafis(llst),
		}
	}

	require.ErrorContains(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: peer(maxLLST + 1)}), outOfRange)
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: peer(maxLLST)}))
	err := s.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: peer(maxLLST + 1)})
	require.ErrorContains(t, err, outOfRange)

	require.ErrorContains(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: group(maxLLST + 1)}), outOfRange)
	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: group(maxLLST)}))
	err = s.UpdatePeerGroup(ctx, &api.UpdatePeerGroupRequest{PeerGroup: group(maxLLST + 1)})
	require.ErrorContains(t, err, outOfRange)
}

// establishEnhancedRefreshSession is establishSession with the route
// refresh and enhanced route refresh capabilities, and extra, in the peer's
// OPEN.
func establishEnhancedRefreshSession(t *testing.T, s *BgpServer, peer *peer, asn uint32, peerAddr string, extra ...bgp.ParameterCapabilityInterface) *MockConnection {
	t.Helper()
	m := NewMockConnection()
	m.SetRemoteAddr(peerAddr)
	t.Cleanup(func() { m.Close() })
	peer.fsm.connCh <- m
	caps := append([]bgp.ParameterCapabilityInterface{
		bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC),
		bgp.NewCapRouteRefresh(),
		bgp.NewCapEnhancedRouteRefresh(),
	}, extra...)
	openMsg, err := bgp.NewBGPOpenMessage(uint16(asn), 90, netip.MustParseAddr(peerAddr),
		[]bgp.OptionParameterInterface{bgp.NewOptionParameterCapability(caps)})
	require.NoError(t, err)
	go func() {
		m.PushBgpMessage(openMsg)
		m.PushBgpMessage(bgp.NewBGPKeepAliveMessage())
	}()
	waitPeerState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, 10*time.Second)
	return m
}

func ipv4Update(t *testing.T, nexthop string, prefixes ...string) *bgp.BGPMessage {
	t.Helper()
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr(nexthop))
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath(nil),
		nh,
		bgp.NewPathAttributeLocalPref(100),
	}
	var nlri []bgp.PathNLRI
	for _, p := range prefixes {
		n, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(p))
		require.NoError(t, err)
		nlri = append(nlri, bgp.PathNLRI{NLRI: n})
	}
	return bgp.NewBGPUpdateMessage(nil, attrs, nlri)
}

// With Enhanced Route Refresh (RFC 7313) a route refresh request gets the
// routes between BoRR and EoRR, and the peer's routes that it does not
// send again between its BoRR and EoRR are withdrawn.
func TestEnhancedRouteRefresh(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)
	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	local := ipv4Update(t, "10.0.0.2", "192.0.2.0/24").Body.(*bgp.BGPUpdate)
	_, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: bgp.RF_IPv4_UC, Nlri: local.NLRI[0].NLRI, Attrs: local.PathAttributes,
	}}})
	require.NoError(t, err)
	m := establishEnhancedRefreshSession(t, s, peer, asn, peerAddr)
	require.Eventually(t, func() bool { return countNLRIs(parseBGPUpdates(t, m.GetSentMessages())) == 1 },
		5*time.Second, 10*time.Millisecond, "initial UPDATE")
	w, err := s.watch(WatchAdjInWithdraw())
	require.NoError(t, err)
	t.Cleanup(w.Stop)

	// The peer asks for a refresh: BoRR, the route, EoRR.
	sentAfter := len(m.GetSentMessages())
	go m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_NORMAL, bgp.SAFI_UNICAST))
	var order []string
	require.Eventually(t, func() bool {
		order = order[:0]
		for _, msg := range parseBGPUpdates(t, m.GetSentMessages()[sentAfter:]) {
			switch b := msg.Body.(type) {
			case *bgp.BGPRouteRefresh:
				order = append(order, fmt.Sprintf("rr%d", b.Demarcation))
			case *bgp.BGPUpdate:
				for _, n := range b.NLRI {
					order = append(order, n.NLRI.String())
				}
			}
		}
		return slices.Contains(order, "rr2")
	}, 5*time.Second, 10*time.Millisecond, "sent %v", order)
	require.Equal(t, []string{"rr1", "192.0.2.0/24", "rr2"}, order)

	// The peer refreshes its routes and leaves 198.51.100.0/24 out.
	peerRoutes := func() []string {
		var out []string
		_ = s.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_ADJ_IN, Name: peerAddr, Family: bgp.RF_IPv4_UC},
			func(prefix bgp.NLRI, _ []*apiutil.Path) { out = append(out, prefix.String()) })
		slices.Sort(out)
		return out
	}
	m.PushBgpMessage(ipv4Update(t, peerAddr, "198.51.100.0/24", "203.0.113.0/24"))
	require.Eventually(t, func() bool { return len(peerRoutes()) == 2 }, 5*time.Second, 10*time.Millisecond)
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_BORR, bgp.SAFI_UNICAST))
	m.PushBgpMessage(ipv4Update(t, peerAddr, "203.0.113.0/24"))
	require.Never(t, func() bool { return len(peerRoutes()) != 2 }, 300*time.Millisecond, 10*time.Millisecond,
		"routes must stay until EoRR")
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_EORR, bgp.SAFI_UNICAST))
	require.Eventually(t, func() bool { return slices.Equal(peerRoutes(), []string{"203.0.113.0/24"}) },
		5*time.Second, 10*time.Millisecond, "routes %v", peerRoutes())

	// The pre-policy Adj-RIB-In watchers (BMP) see the removed route as
	// withdrawn.
	select {
	case ev := <-w.Event():
		u, ok := ev.(*watchEventUpdate)
		require.True(t, ok, "event %T", ev)
		require.Len(t, u.PathList, 1)
		require.True(t, u.PathList[0].IsWithdraw)
		require.Equal(t, "198.51.100.0/24", u.PathList[0].GetNlri().String())
	case <-time.After(5 * time.Second):
		t.Fatal("no Adj-RIB-In withdrawal")
	}
}

// RFC 7313 Section 4: no BoRR before the End-of-RIB of the family. A route
// refresh request that comes while the initial advertisement is deferred
// is answered by that advertisement.
func TestEnhancedRouteRefreshDeferred(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)
	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m := establishEnhancedRefreshSession(t, s, peer, asn, peerAddr)
	// as the route target membership deferral does
	peer.setRtcEORWait(true)
	sentAfter := len(m.GetSentMessages())
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_NORMAL, bgp.SAFI_UNICAST))
	require.Never(t, func() bool { return len(m.GetSentMessages()) > sentAfter }, 500*time.Millisecond, 10*time.Millisecond,
		"sent %v", parseBGPUpdates(t, m.GetSentMessages()[sentAfter:]))
}

// RFC 7313 Section 4: the routes that a BoRR marked stale are removed when
// no EoRR comes within the stale routes time.
func TestEnhancedRouteRefreshNoEoRR(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)
	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m := establishEnhancedRefreshSession(t, s, peer, asn, peerAddr)
	// under fsm.lock, like the server's own updates, so that none of them
	// overwrites this one
	peer.fsm.lock.Lock()
	conf := peer.fsm.pConf.ReadCopy()
	conf.GracefulRestart.Config.StaleRoutesTime = 1
	peer.fsm.pConf.Update(&conf)
	peer.fsm.lock.Unlock()

	peerRoutes := func() []string {
		var out []string
		_ = s.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_ADJ_IN, Name: peerAddr, Family: bgp.RF_IPv4_UC},
			func(prefix bgp.NLRI, _ []*apiutil.Path) { out = append(out, prefix.String()) })
		slices.Sort(out)
		return out
	}
	m.PushBgpMessage(ipv4Update(t, peerAddr, "198.51.100.0/24", "203.0.113.0/24"))
	require.Eventually(t, func() bool { return len(peerRoutes()) == 2 }, 5*time.Second, 10*time.Millisecond)
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_BORR, bgp.SAFI_UNICAST))
	m.PushBgpMessage(ipv4Update(t, peerAddr, "203.0.113.0/24"))
	require.Never(t, func() bool { return len(peerRoutes()) != 2 }, 500*time.Millisecond, 10*time.Millisecond,
		"routes must stay until the stale routes time")
	require.Eventually(t, func() bool { return slices.Equal(peerRoutes(), []string{"203.0.113.0/24"}) },
		5*time.Second, 10*time.Millisecond, "routes %v", peerRoutes())
}

// RFC 7313 Section 4: a BoRR from a peer that sent the graceful restart
// capability is ignored before its End-of-RIB, so its routes are not marked
// stale. This holds with graceful restart not configured on our side.
func TestEnhancedRouteRefreshBoRRBeforeEoR(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)
	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	require.False(t, peer.fsm.pConf.ReadOnly().GracefulRestart.Config.Enabled)
	m := establishEnhancedRefreshSession(t, s, peer, asn, peerAddr,
		bgp.NewCapGracefulRestart(false, false, 120, []*bgp.CapGracefulRestartTuple{bgp.NewCapGracefulRestartTuple(bgp.RF_IPv4_UC, true)}))

	peerRoutes := func() int {
		n := 0
		_ = s.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_ADJ_IN, Name: peerAddr, Family: bgp.RF_IPv4_UC},
			func(bgp.NLRI, []*apiutil.Path) { n++ })
		return n
	}
	m.PushBgpMessage(ipv4Update(t, peerAddr, "198.51.100.0/24", "203.0.113.0/24"))
	require.Eventually(t, func() bool { return peerRoutes() == 2 }, 5*time.Second, 10*time.Millisecond)
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_BORR, bgp.SAFI_UNICAST))
	m.PushBgpMessage(ipv4Update(t, peerAddr, "203.0.113.0/24"))
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_EORR, bgp.SAFI_UNICAST))
	require.Never(t, func() bool { return peerRoutes() != 2 }, 500*time.Millisecond, 10*time.Millisecond,
		"a BoRR before End-of-RIB must not mark routes stale")
	peer.fsm.lock.Lock()
	n := len(peer.borrTimers)
	peer.fsm.lock.Unlock()
	require.Zero(t, n)

	// After the End-of-RIB, the BoRR is not ignored.
	m.PushBgpMessage(bgp.NewEndOfRib(bgp.RF_IPv4_UC))
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_BORR, bgp.SAFI_UNICAST))
	m.PushBgpMessage(ipv4Update(t, peerAddr, "203.0.113.0/24"))
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_EORR, bgp.SAFI_UNICAST))
	require.Eventually(t, func() bool { return peerRoutes() == 1 }, 5*time.Second, 10*time.Millisecond)
}

// RFC 7313 Section 4: an EoRR without a BoRR is ignored. Graceful restart
// marks routes stale in the same Adj-RIB-In, so such an EoRR must not
// remove them.
func TestEnhancedRouteRefreshEoRRWithoutBoRR(t *testing.T) {
	const (
		asn      = 65001
		peerAddr = "10.0.0.1"
	)
	s, peer := startServerWithPassivePeer(t, asn, peerAddr)
	m := establishEnhancedRefreshSession(t, s, peer, asn, peerAddr)

	peerRoutes := func() []string {
		var out []string
		_ = s.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_ADJ_IN, Name: peerAddr, Family: bgp.RF_IPv4_UC},
			func(prefix bgp.NLRI, _ []*apiutil.Path) { out = append(out, prefix.String()) })
		return out
	}
	m.PushBgpMessage(ipv4Update(t, peerAddr, "198.51.100.0/24", "203.0.113.0/24"))
	require.Eventually(t, func() bool { return len(peerRoutes()) == 2 }, 5*time.Second, 10*time.Millisecond)

	// Stale like the routes that graceful restart keeps.
	require.NoError(t, s.mgmtOperation(func() error {
		peer.adjRibIn.StaleAll([]bgp.Family{bgp.RF_IPv4_UC})
		return nil
	}, true))
	m.PushBgpMessage(bgp.NewBGPRouteRefreshMessage(bgp.AFI_IP, bgp.BGP_ROUTE_REFRESH_EORR, bgp.SAFI_UNICAST))
	require.Never(t, func() bool { return len(peerRoutes()) != 2 }, 500*time.Millisecond, 10*time.Millisecond,
		"an EoRR without a BoRR must not remove stale routes")
}
