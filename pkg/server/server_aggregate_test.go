package server

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func newAggregateTestServer(t *testing.T, aggregate *api.AggregateAddress) (*BgpServer, *peer) {
	t.Helper()
	ctx := context.Background()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{Asn: 65000, RouterId: "1.1.1.1", ListenPort: -1},
	}))
	require.NoError(t, s.AddAggregate(ctx, &api.AddAggregateRequest{Aggregate: aggregate}))

	target := newPeerandInfo(t, 65000, 65002, "192.168.0.2", s.globalRib)
	target.policy = s.policy
	target.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
	target.fsm.familyMap.Store(map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_NONE})
	key := target.neighborAddress()
	require.NoError(t, s.mgmtOperation(func() error {
		s.neighborMap[key] = target
		return nil
	}, true))
	t.Cleanup(func() {
		require.NoError(t, s.mgmtOperation(func() error {
			delete(s.neighborMap, key)
			return nil
		}, false))
		cleanInfiniteChannel(target.fsm.outgoingCh)
		require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
	})
	return s, target
}

func sentPrefixes(paths []*table.Path) []string {
	var prefixes []string
	for _, path := range paths {
		prefix := path.GetNlri().String()
		if path.IsWithdraw {
			prefix = "-" + prefix
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

func TestPropagateUpdateAnnouncesAggregate(t *testing.T) {
	for _, tt := range []struct {
		prefix      string
		summaryOnly bool
		announced   []string
		withdrawn   []string
	}{
		{"10.0.0.0/8", false, []string{"10.1.1.0/24", "10.0.0.0/8"}, []string{"-10.1.1.0/24", "-10.0.0.0/8"}},
		{"10.0.0.0/8", true, []string{"10.0.0.0/8"}, []string{"-10.0.0.0/8"}},
		{"10.0.0.1/8", true, []string{"10.0.0.0/8"}, []string{"-10.0.0.0/8"}},
	} {
		t.Run(fmt.Sprintf("%s summaryOnly=%t", tt.prefix, tt.summaryOnly), func(t *testing.T) {
			s, target := newAggregateTestServer(t, &api.AggregateAddress{Prefix: tt.prefix, SummaryOnly: tt.summaryOnly})
			contributor := makePath(t, "10.1.1.0/24", "192.0.2.254", 0)

			s.propagateUpdate(nil, []*table.Path{contributor})
			require.ElementsMatch(t, tt.announced, sentPrefixes(drainOutgoing(target)))

			s.propagateUpdate(nil, []*table.Path{contributor.Clone(true)})
			require.ElementsMatch(t, tt.withdrawn, sentPrefixes(drainOutgoing(target)))
		})
	}
}

func TestPropagateUpdateAggregateSkipsImportPolicy(t *testing.T) {
	s, target := newAggregateTestServer(t, &api.AggregateAddress{Prefix: "10.0.0.0/8"})
	require.NoError(t, s.SetPolicyAssignment(context.Background(), &api.SetPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			DefaultAction: api.RouteAction_ROUTE_ACTION_REJECT,
		},
	}))
	contributor := makePath(t, "10.1.1.0/24", "192.0.2.254", 0)
	update := &table.Update{KnownPathList: []*table.Path{contributor}}

	s.propagateUpdate(nil, s.globalRib.EvaluateAggregateContribution(contributor, update))
	require.Equal(t, []string{"10.0.0.0/8"}, sentPrefixes(drainOutgoing(target)))
}

func TestAggregateDoesNotSuppressRouteServerRoutes(t *testing.T) {
	s, target := newAggregateTestServer(t, &api.AggregateAddress{Prefix: "10.0.0.0/8", SummaryOnly: true})
	contributor := makePath(t, "10.1.1.0/24", "192.0.2.254", 0)
	s.propagateUpdate(nil, []*table.Path{contributor})
	require.Nil(t, s.outgoingPath(target, contributor))

	client := newPeerandInfo(t, 65000, 65003, "192.168.0.3", s.rsRib)
	client.policy = s.policy
	client.fsm.familyMap.Store(target.fsm.familyMap.Load())
	require.NotNil(t, s.outgoingPath(client, contributor))
}

func TestPropagateUpdateConcurrentContributors(t *testing.T) {
	s, target := newAggregateTestServer(t, &api.AggregateAddress{Prefix: "10.0.0.0/8"})
	aggregate := makePath(t, "10.0.0.0/8", "192.0.2.254", 0)
	stable := makePath(t, "10.200.0.0/24", "192.0.2.254", 0)
	for range 100 {
		var wg sync.WaitGroup
		for i := range 8 {
			path := makePath(t, fmt.Sprintf("10.1.%d.0/24", i), "192.0.2.254", 0)
			wg.Go(func() {
				s.propagateUpdate(nil, []*table.Path{path})
				s.propagateUpdate(nil, []*table.Path{path.Clone(true)})
			})
		}
		wg.Go(func() { s.propagateUpdate(nil, []*table.Path{stable}) })
		wg.Wait()

		require.True(t, target.hasPathAlreadyBeenSent(aggregate), "aggregate must stay announced while a contributor exists")

		s.propagateUpdate(nil, []*table.Path{stable.Clone(true)})
		require.False(t, target.hasPathAlreadyBeenSent(aggregate), "aggregate must be withdrawn with its last contributor")
	}
}
