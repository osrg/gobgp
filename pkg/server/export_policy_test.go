package server

import (
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newExportPolicyTestPeer(t *testing.T, myAs, peerAs uint32, address string, rib *table.TableManager, policy *table.RoutingPolicy, mutateConf func(*oc.Neighbor)) *peer {
	t.Helper()
	addr := netip.MustParseAddr(address)
	nConf := &oc.Neighbor{
		Config: oc.NeighborConfig{PeerAs: peerAs, NeighborAddress: addr},
		State:  oc.NeighborState{PeerAs: peerAs, NeighborAddress: addr, RemoteRouterId: addr},
	}
	gConf := &oc.Global{Config: oc.GlobalConfig{As: myAs, RouterId: netip.MustParseAddr("1.1.1.1")}}
	require.NoError(t, oc.SetDefaultNeighborConfigValues(nConf, nil, gConf))
	if mutateConf != nil {
		mutateConf(nConf)
	}
	p := newPeer(gConf, nConf, bgp.BGP_FSM_IDLE, rib, policy, nil, logger)
	rfmap := make(map[bgp.Family]bgp.BGPAddPathMode)
	for _, f := range rib.GetRFlist() {
		rfmap[f] = bgp.BGP_ADD_PATH_NONE
	}
	p.fsm.familyMap.Store(rfmap)
	localAddr := netip.MustParseAddr("1.1.1.1")
	info := table.NewPeerInfo(gConf, nConf, peerAs, myAs, addr, localAddr, addr, localAddr)
	p.peerInfo.Store(info)
	p.updatePolicyIDs()
	return p
}

func newExportPolicyTestPath(t *testing.T, source *table.PeerInfo, asns []uint32, nexthop string, med *uint32) *table.Path {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("203.0.113.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr(nexthop))
	require.NoError(t, err)
	var asParams []bgp.AsPathParamInterface
	if len(asns) > 0 {
		asParams = []bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, asns)}
	}
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(bgp.BGP_ORIGIN_ATTR_TYPE_IGP),
		bgp.NewPathAttributeAsPath(asParams),
		nh,
	}
	if med != nil {
		attrs = append(attrs, bgp.NewPathAttributeMultiExitDisc(*med))
	}
	return table.NewPath(bgp.RF_IPv4_UC, source, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
}

func newExportPolicy(t *testing.T, peerAddr string, rp *oc.RoutingPolicy) *table.RoutingPolicy {
	t.Helper()
	policy := table.NewRoutingPolicy(logger)
	assignments := map[string]oc.ApplyPolicy{
		peerAddr: {
			Config: oc.ApplyPolicyConfig{
				ExportPolicyList:    []string{"export-policy"},
				DefaultExportPolicy: oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE,
			},
		},
	}
	require.NoError(t, policy.Reset(rp, assignments))
	return policy
}

func TestExportPolicyAppliedBeforeAttrRewrites(t *testing.T) {
	const (
		localAs  = uint32(65001)
		sourceAs = uint32(65002)
		targetAs = uint32(65003)
		peerAddr = "192.0.2.2"
	)
	rib := table.NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_UC}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	source := newPeerandInfo(t, localAs, sourceAs, "192.0.2.1", rib).peerInfo.Load()
	s := NewBgpServer()

	t.Run("as-path length and regex see Loc-RIB AS_PATH", func(t *testing.T) {
		rp := &oc.RoutingPolicy{
			DefinedSets: oc.DefinedSets{
				BgpDefinedSets: oc.BgpDefinedSets{
					AsPathSets: []oc.AsPathSet{{
						AsPathSetName: "orig-as",
						AsPathList:    []string{"^65002$"},
					}},
				},
			},
			PolicyDefinitions: []oc.PolicyDefinition{{
				Name: "export-policy",
				Statements: []oc.Statement{{
					Name: "match-orig-as",
					Conditions: oc.Conditions{
						BgpConditions: oc.BgpConditions{
							AsPathLength:   oc.AsPathLength{Operator: oc.ATTRIBUTE_COMPARISON_EQ, Value: 1},
							MatchAsPathSet: oc.MatchAsPathSet{AsPathSet: "orig-as", MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY},
						},
					},
					Actions: oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE},
				}},
			}},
		}
		peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), nil)
		path := newExportPolicyTestPath(t, source, []uint32{sourceAs}, "192.0.2.10", nil)

		sent := s.filterpath(peer, path)
		require.NotNil(t, sent)
		assert.Equal(t, []uint32{localAs, sourceAs}, sent.GetAsList())
		assert.Equal(t, []uint32{sourceAs}, path.GetAsList())
	})

	t.Run("as-path length does not count local AS before rewrite", func(t *testing.T) {
		rp := &oc.RoutingPolicy{
			PolicyDefinitions: []oc.PolicyDefinition{{
				Name: "export-policy",
				Statements: []oc.Statement{{
					Name: "match-len-2",
					Conditions: oc.Conditions{
						BgpConditions: oc.BgpConditions{
							AsPathLength: oc.AsPathLength{Operator: oc.ATTRIBUTE_COMPARISON_EQ, Value: 2},
						},
					},
					Actions: oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE},
				}},
			}},
		}
		peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), nil)
		path := newExportPolicyTestPath(t, source, []uint32{sourceAs}, "192.0.2.10", nil)

		assert.Nil(t, s.filterpath(peer, path))
	})

	t.Run("received MED matches export policy and is stripped when not set by policy", func(t *testing.T) {
		rp := &oc.RoutingPolicy{
			PolicyDefinitions: []oc.PolicyDefinition{{
				Name: "export-policy",
				Statements: []oc.Statement{{
					Name: "match-med",
					Conditions: oc.Conditions{
						BgpConditions: oc.BgpConditions{MedEq: 100},
					},
					Actions: oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE},
				}},
			}},
		}
		peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), nil)
		med := uint32(100)
		path := newExportPolicyTestPath(t, source, []uint32{sourceAs}, "192.0.2.10", &med)

		sent := s.filterpath(peer, path)
		require.NotNil(t, sent)
		_, err := sent.GetMed()
		assert.Error(t, err, "received MED should be removed for eBGP when not set by export policy")
	})

	t.Run("MED set by export policy is kept for eBGP", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			setMed oc.BgpSetMedType
			want   uint32
		}{
			{name: "replace", setMed: "250", want: 250},
			{name: "modify", setMed: "+50", want: 150},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rp := &oc.RoutingPolicy{
					PolicyDefinitions: []oc.PolicyDefinition{{
						Name: "export-policy",
						Statements: []oc.Statement{{
							Name: "match-and-set-med",
							Conditions: oc.Conditions{
								BgpConditions: oc.BgpConditions{MedEq: 100},
							},
							Actions: oc.Actions{
								RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE,
								BgpActions:       oc.BgpActions{SetMed: tc.setMed},
							},
						}},
					}},
				}
				peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), nil)
				med := uint32(100)
				path := newExportPolicyTestPath(t, source, []uint32{sourceAs}, "192.0.2.10", &med)

				sent := s.filterpath(peer, path)
				require.NotNil(t, sent)
				got, err := sent.GetMed()
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			})
		}
	})

	t.Run("next-hop condition matches Loc-RIB and policy next-hop is preserved for eBGP", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			localPath  bool
			inNexthop  string
			setNextHop oc.BgpNextHopType
			want       string
		}{
			{name: "default eBGP rewrite", inNexthop: "192.0.2.10", setNextHop: "", want: "1.1.1.1"},
			{name: "explicit IP preserved", inNexthop: "192.0.2.10", setNextHop: "198.51.100.5", want: "198.51.100.5"},
			{name: "unchanged preserved", inNexthop: "192.0.2.10", setNextHop: "unchanged", want: "192.0.2.10"},
			{name: "peer-address preserved", inNexthop: "192.0.2.10", setNextHop: "peer-address", want: peerAddr},
			{name: "local unspecified with unchanged uses local address", localPath: true, inNexthop: "0.0.0.0", setNextHop: "unchanged", want: "1.1.1.1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stmt := oc.Statement{
					Name: "nh-stmt",
					Actions: oc.Actions{
						RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE,
						BgpActions:       oc.BgpActions{SetNextHop: tc.setNextHop},
					},
				}
				if !tc.localPath {
					stmt.Conditions = oc.Conditions{
						BgpConditions: oc.BgpConditions{
							NextHopInList: []netip.Addr{netip.MustParseAddr(tc.inNexthop)},
						},
					}
				}
				rp := &oc.RoutingPolicy{
					PolicyDefinitions: []oc.PolicyDefinition{{
						Name:       "export-policy",
						Statements: []oc.Statement{stmt},
					}},
				}
				peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), nil)
				var src *table.PeerInfo
				if !tc.localPath {
					src = source
				}
				path := newExportPolicyTestPath(t, src, []uint32{sourceAs}, tc.inNexthop, nil)

				sent := s.filterpath(peer, path)
				require.NotNil(t, sent)
				assert.Equal(t, netip.MustParseAddr(tc.want), sent.GetNexthop())
			})
		}
	})

	t.Run("as-path prepend runs before local AS prepend", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			as      string
			repeatN uint8
			want    []uint32
		}{
			{name: "explicit AS", as: "65099", repeatN: 1, want: []uint32{localAs, 65099, sourceAs}},
			{name: "last-as uses Loc-RIB leftmost AS", as: "last-as", repeatN: 2, want: []uint32{localAs, sourceAs, sourceAs, sourceAs}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rp := &oc.RoutingPolicy{
					PolicyDefinitions: []oc.PolicyDefinition{{
						Name: "export-policy",
						Statements: []oc.Statement{{
							Name: "prepend",
							Actions: oc.Actions{
								RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE,
								BgpActions: oc.BgpActions{
									SetAsPathPrepend: oc.SetAsPathPrepend{As: tc.as, RepeatN: tc.repeatN},
								},
							},
						}},
					}},
				}
				peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), nil)
				path := newExportPolicyTestPath(t, source, []uint32{sourceAs}, "192.0.2.10", nil)

				sent := s.filterpath(peer, path)
				require.NotNil(t, sent)
				assert.Equal(t, tc.want, sent.GetAsList())
			})
		}
	})

	t.Run("remove-private-as runs after export policy", func(t *testing.T) {
		rp := &oc.RoutingPolicy{
			DefinedSets: oc.DefinedSets{
				BgpDefinedSets: oc.BgpDefinedSets{
					AsPathSets: []oc.AsPathSet{{
						AsPathSetName: "has-private",
						AsPathList:    []string{"65100"},
					}},
				},
			},
			PolicyDefinitions: []oc.PolicyDefinition{{
				Name: "export-policy",
				Statements: []oc.Statement{{
					Name: "match-private",
					Conditions: oc.Conditions{
						BgpConditions: oc.BgpConditions{
							MatchAsPathSet: oc.MatchAsPathSet{AsPathSet: "has-private", MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY},
						},
					},
					Actions: oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE},
				}},
			}},
		}
		peer := newExportPolicyTestPeer(t, 100, 300, peerAddr, rib, newExportPolicy(t, peerAddr, rp), func(n *oc.Neighbor) {
			n.Config.RemovePrivateAs = oc.REMOVE_PRIVATE_AS_OPTION_ALL
			n.State.RemovePrivateAs = oc.REMOVE_PRIVATE_AS_OPTION_ALL
		})
		pubSource := newPeerandInfo(t, 100, 200, "192.0.2.1", rib).peerInfo.Load()
		path := newExportPolicyTestPath(t, pubSource, []uint32{200, 65100}, "192.0.2.10", nil)

		sent := s.filterpath(peer, path)
		require.NotNil(t, sent)
		assert.Equal(t, []uint32{100, 200}, sent.GetAsList())
	})

	t.Run("replace-peer-as runs after export policy", func(t *testing.T) {
		rp := &oc.RoutingPolicy{
			DefinedSets: oc.DefinedSets{
				BgpDefinedSets: oc.BgpDefinedSets{
					AsPathSets: []oc.AsPathSet{{
						AsPathSetName: "has-peer-as",
						AsPathList:    []string{"^65003 65010$"},
					}},
				},
			},
			PolicyDefinitions: []oc.PolicyDefinition{{
				Name: "export-policy",
				Statements: []oc.Statement{{
					Name: "match-peer-as",
					Conditions: oc.Conditions{
						BgpConditions: oc.BgpConditions{
							MatchAsPathSet: oc.MatchAsPathSet{AsPathSet: "has-peer-as", MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY},
						},
					},
					Actions: oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE},
				}},
			}},
		}
		peer := newExportPolicyTestPeer(t, localAs, targetAs, peerAddr, rib, newExportPolicy(t, peerAddr, rp), func(n *oc.Neighbor) {
			n.AsPathOptions.Config.ReplacePeerAs = true
			n.AsPathOptions.State.ReplacePeerAs = true
		})
		path := newExportPolicyTestPath(t, source, []uint32{targetAs, 65010}, "192.0.2.10", nil)

		sent := s.filterpath(peer, path)
		require.NotNil(t, sent)
		assert.Equal(t, []uint32{localAs, localAs, 65010}, sent.GetAsList())
	})
}
