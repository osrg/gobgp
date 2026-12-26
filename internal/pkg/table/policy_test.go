// Copyright (C) 2014,2015 Nippon Telegraph and Telephone Corporation.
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

package table

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetPeerPolicyAtomic(t *testing.T) {
	for _, names := range [][]string{{"missing"}, {"new", "new"}} {
		t.Run(strings.Join(names, ","), func(t *testing.T) {
			r := NewRoutingPolicy(logger)
			r.policyMap["old"] = &Policy{Name: "old"}
			r.policyMap["new"] = &Policy{Name: "new"}
			initial := oc.ApplyPolicy{Config: oc.ApplyPolicyConfig{
				ImportPolicyList: []string{"old"}, ExportPolicyList: []string{"old"},
				DefaultImportPolicy: oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE,
				DefaultExportPolicy: oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE,
			}}
			require.NoError(t, r.SetPeerPolicy("peer", initial))
			before := *r.assignmentMap["peer"]
			invalid := oc.ApplyPolicy{Config: oc.ApplyPolicyConfig{
				ImportPolicyList: []string{"new"}, ExportPolicyList: names,
			}}
			require.Error(t, r.SetPeerPolicy("peer", invalid))
			require.Equal(t, before, *r.assignmentMap["peer"])
			require.Error(t, r.SetPeerPolicy("new-peer", invalid))
			require.NotContains(t, r.assignmentMap, "new-peer")

			invalid.Config.ExportPolicyList = []string{"new"}
			require.NoError(t, r.SetPeerPolicy("peer", invalid))
			for _, dir := range []PolicyDirection{POLICY_DIRECTION_IMPORT, POLICY_DIRECTION_EXPORT} {
				def, ps, err := r.GetPolicyAssignment("peer", dir)
				require.NoError(t, err)
				require.Equal(t, ROUTE_TYPE_NONE, def, "implicit accept is not stored as an explicit assignment default")
				require.Equal(t, []*Policy{r.policyMap["new"]}, ps)
			}
		})
	}
}

func TestGetStatement(t *testing.T) {
	r := NewRoutingPolicy(logger)
	r.statementMap["statement1"] = &Statement{Name: "statement1"}
	r.statementMap["statement2"] = &Statement{Name: "statement2"}
	assert.Equal(t, len(r.GetStatement("")), 2)
	assert.Equal(t, len(r.GetStatement("statement1")), 1)
	assert.Equal(t, len(r.GetStatement("unknown")), 0)
}

func TestGetPolicy(t *testing.T) {
	r := NewRoutingPolicy(logger)
	r.policyMap["p1"] = &Policy{Name: "p1"}
	r.policyMap["p2"] = &Policy{Name: "p2"}
	assert.Equal(t, len(r.GetPolicy("")), 2)
	assert.Equal(t, len(r.GetPolicy("p1")), 1)
	assert.Equal(t, len(r.GetPolicy("unknown")), 0)
}

func TestDeletePolicyPreserve(t *testing.T) {
	r := NewRoutingPolicy(logger)

	statements := []*Statement{
		{Name: "st1"},
		{Name: "st2"},
		{Name: "st3"},
		{Name: "st4"},
		{Name: "st5"},
	}

	for _, st := range statements {
		err := r.AddStatement(st)
		require.NoError(t, err)
	}

	policies := []*Policy{
		{
			Name: "p1",
			Statements: []*Statement{
				{Name: "st1"},
				{Name: "st2"},
				{Name: "st3"},
			},
		},
		{
			Name: "p2",
			Statements: []*Statement{
				{Name: "st2"},
				{Name: "st3"},
			},
		},
		{
			Name: "p3",
			Statements: []*Statement{
				{Name: "st4"},
			},
		},
		{
			Name: "p4",
			Statements: []*Statement{
				{Name: "st5"},
			},
		},
	}

	for _, p := range policies {
		err := r.AddPolicy(p, true)
		require.NoError(t, err)
	}

	policy := &Policy{
		Name: "p1",
		Statements: []*Statement{
			{Name: "st1"},
			{Name: "st2"},
		},
	}
	err := r.DeletePolicy(policy, false, false)
	require.NoError(t, err)

	assert.Len(t, r.GetStatement("st1"), 0, "preserve=false")
	assert.Len(t, r.GetStatement("st2"), 1, "p2 still uses st2")

	policy = &Policy{
		Name: "p2",
	}
	err = r.DeletePolicy(policy, true, false)
	require.NoError(t, err)

	assert.Len(t, r.GetStatement("st2"), 0, "preserve=false")
	assert.Len(t, r.GetStatement("st3"), 1, "p1 still uses st3")

	policy = &Policy{
		Name:       "p3",
		Statements: []*Statement{{Name: "st4"}},
	}
	err = r.DeletePolicy(policy, false, true)
	require.NoError(t, err)

	assert.Len(t, r.GetStatement("st4"), 1, "preserve=true")

	policy = &Policy{
		Name: "p4",
	}
	err = r.DeletePolicy(policy, true, true)
	require.NoError(t, err)

	assert.Len(t, r.GetStatement("st5"), 1, "preserve=true")
}

func TestStatementRemoveSeveral(t *testing.T) {
	newStatement := func(conds oc.Conditions, actions oc.Actions) *Statement {
		s, err := NewStatement(oc.Statement{Name: "st", Conditions: conds, Actions: actions})
		require.NoError(t, err)
		return s
	}
	length := oc.AsPathLength{Operator: oc.ATTRIBUTE_COMPARISON_EQ, Value: 1}
	count := oc.CommunityCount{Operator: oc.ATTRIBUTE_COMPARISON_EQ, Value: 1}
	conds := oc.Conditions{BgpConditions: oc.BgpConditions{
		AsPathLength:         length,
		CommunityCount:       count,
		RpkiValidationResult: oc.RPKI_VALIDATION_RESULT_TYPE_INVALID,
	}}
	actions := oc.Actions{BgpActions: oc.BgpActions{
		SetMed:       "100",
		SetLocalPref: 200,
		SetNextHop:   "self",
	}}

	// The first two of three go, and the last one stays.
	s := newStatement(conds, actions)
	require.Len(t, s.Conditions, 3)
	require.Len(t, s.ModActions, 3)
	require.NoError(t, s.Remove(newStatement(
		oc.Conditions{BgpConditions: oc.BgpConditions{AsPathLength: length, CommunityCount: count}},
		oc.Actions{BgpActions: oc.BgpActions{SetMed: "100", SetLocalPref: 200}},
	)))
	assert.Equal(t, newStatement(
		oc.Conditions{BgpConditions: oc.BgpConditions{RpkiValidationResult: oc.RPKI_VALIDATION_RESULT_TYPE_INVALID}},
		oc.Actions{BgpActions: oc.BgpActions{SetNextHop: "self"}},
	).ToConfig(), s.ToConfig())

	// All of them go.
	s = newStatement(conds, actions)
	require.NotPanics(t, func() {
		require.NoError(t, s.Remove(newStatement(conds, actions)))
	})
	assert.Empty(t, s.Conditions)
	assert.Empty(t, s.ModActions)
}

func TestDeletePolicyUnknownStatement(t *testing.T) {
	r := NewRoutingPolicy(logger)

	for _, name := range []string{"st1", "st2", "lone"} {
		err := r.AddStatement(&Statement{Name: name})
		require.NoError(t, err)
	}

	err := r.AddPolicy(&Policy{
		Name:       "p1",
		Statements: []*Statement{{Name: "st1"}, {Name: "st2"}},
	}, true)
	require.NoError(t, err)

	// "lone" is in the statement pool but p1 does not use it.
	err = r.DeletePolicy(&Policy{
		Name:       "p1",
		Statements: []*Statement{{Name: "lone"}},
	}, false, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "lone")

	assert.Len(t, r.GetPolicy("p1")[0].Statements, 2, "p1 must not change")
	assert.Len(t, r.GetStatement("lone"), 1, "lone must not be deleted")

	// A statement that p1 does use is still removed.
	err = r.DeletePolicy(&Policy{
		Name:       "p1",
		Statements: []*Statement{{Name: "st1"}},
	}, false, false)
	require.NoError(t, err)

	assert.Len(t, r.GetPolicy("p1")[0].Statements, 1)
	assert.Len(t, r.GetStatement("st1"), 0)
}

func TestRegularPeerPolicyDirections(t *testing.T) {
	r := NewRoutingPolicy(logger)
	require.NoError(t, r.Initialize())
	c := oc.ApplyPolicy{Config: oc.ApplyPolicyConfig{DefaultImportPolicy: oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE}}
	require.NoError(t, r.SetPeerPolicy("192.0.2.1", c))
	rt, _, err := r.GetPolicyAssignment("192.0.2.1", POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	require.Equal(t, ROUTE_TYPE_REJECT, rt)
	rt, policies, err := r.GetPolicyAssignment("192.0.2.1", POLICY_DIRECTION_EXPORT)
	require.NoError(t, err)
	require.Equal(t, ROUTE_TYPE_NONE, rt)
	require.Empty(t, policies)
	c.Config.DefaultImportPolicy = oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE
	c.Config.ExportPolicyList = []string{"missing"}
	require.ErrorContains(t, r.SetPeerPolicy("192.0.2.1", c), "not found policy missing")
	rt, _, err = r.GetPolicyAssignment("192.0.2.1", POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	require.Equal(t, ROUTE_TYPE_REJECT, rt, "invalid export leaves the import assignment unchanged")
	require.NoError(t, r.SetPeerPolicy("192.0.2.1", oc.ApplyPolicy{}))
	rt, policies, err = r.GetPolicyAssignment("192.0.2.1", POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	require.Equal(t, ROUTE_TYPE_NONE, rt)
	require.Empty(t, policies)
}

func TestPolicyAssignmentConfigDefaults(t *testing.T) {
	r := NewRoutingPolicy(logger)
	require.NoError(t, r.Initialize())
	check := func() {
		t.Helper()
		for _, dir := range []PolicyDirection{POLICY_DIRECTION_IMPORT, POLICY_DIRECTION_EXPORT} {
			rt, _, err := r.GetPolicyAssignment(GLOBAL_RIB_NAME, dir)
			require.NoError(t, err)
			require.Equal(t, ROUTE_TYPE_ACCEPT, rt, "global resolves an absent assignment to accept")
			rt, _, err = r.GetPolicyAssignment("192.0.2.1", dir)
			require.NoError(t, err)
			require.Equal(t, ROUTE_TYPE_NONE, rt, "regular-peer directions remain unset")
		}
	}
	require.NoError(t, r.SetPeerPolicy(GLOBAL_RIB_NAME, oc.ApplyPolicy{}))
	require.NoError(t, r.SetPeerPolicy("192.0.2.1", oc.ApplyPolicy{}))
	check()
	require.NoError(t, r.Reset(&oc.RoutingPolicy{}, map[string]oc.ApplyPolicy{
		GLOBAL_RIB_NAME: {}, "192.0.2.1": {},
	}))
	check()
	require.NoError(t, r.AddPolicy(&Policy{Name: "continue"}, false))
	require.NoError(t, r.SetPeerPolicy("192.0.2.1", oc.ApplyPolicy{Config: oc.ApplyPolicyConfig{
		ImportPolicyList: []string{"continue"}, DefaultExportPolicy: oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE,
	}}))
	rt, policies, err := r.GetPolicyAssignment("192.0.2.1", POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	require.Equal(t, ROUTE_TYPE_NONE, rt, "an implicit accept default is not stored")
	require.Len(t, policies, 1)
	rt, _, err = r.GetPolicyAssignment("192.0.2.1", POLICY_DIRECTION_EXPORT)
	require.NoError(t, err)
	require.Equal(t, ROUTE_TYPE_REJECT, rt)
}

func TestResetUnresolvedPeerPolicy(t *testing.T) {
	for _, dir := range []PolicyDirection{POLICY_DIRECTION_IMPORT, POLICY_DIRECTION_EXPORT} {
		t.Run(dir.String(), func(t *testing.T) {
			r := NewRoutingPolicy(logger)
			c := oc.ApplyPolicy{Config: oc.ApplyPolicyConfig{
				ImportPolicyList: []string{"missing"}, ExportPolicyList: []string{"valid"},
				DefaultImportPolicy: oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE,
				DefaultExportPolicy: oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE,
			}}
			other := POLICY_DIRECTION_EXPORT
			if dir == POLICY_DIRECTION_EXPORT {
				c.Config.ImportPolicyList, c.Config.ExportPolicyList = c.Config.ExportPolicyList, c.Config.ImportPolicyList
				other = POLICY_DIRECTION_IMPORT
			}
			require.NoError(t, r.Reset(&oc.RoutingPolicy{PolicyDefinitions: []oc.PolicyDefinition{{Name: "valid"}}}, map[string]oc.ApplyPolicy{
				"peer": c, GLOBAL_RIB_NAME: c,
			}))
			def, policies, err := r.GetPolicyAssignment("peer", dir)
			require.NoError(t, err)
			require.Equal(t, ROUTE_TYPE_REJECT, def)
			require.Empty(t, policies)
			for _, id := range []string{"peer", GLOBAL_RIB_NAME} {
				def, policies, err := r.GetPolicyAssignment(id, other)
				require.NoError(t, err)
				require.Equal(t, ROUTE_TYPE_ACCEPT, def, "the valid direction is unchanged")
				require.Len(t, policies, 1)
				require.Equal(t, "valid", policies[0].Name)
			}
			def, policies, err = r.GetPolicyAssignment(GLOBAL_RIB_NAME, dir)
			require.NoError(t, err)
			require.Equal(t, ROUTE_TYPE_ACCEPT, def, "retain the existing global error behavior")
			require.Empty(t, policies)
		})
	}
}

func TestDeletePeerPolicy(t *testing.T) {
	r := NewRoutingPolicy(logger)

	err := r.AddPolicy(&Policy{Name: "p1"}, true)
	require.NoError(t, err)

	id := "10.0.0.1"
	err = r.AddPolicyAssignment(id, POLICY_DIRECTION_IMPORT, []*oc.PolicyDefinition{{Name: "p1"}}, ROUTE_TYPE_ACCEPT)
	require.NoError(t, err)

	_, ps, err := r.GetPolicyAssignment(id, POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	assert.Len(t, ps, 1)

	r.DeletePeerPolicy(id)

	_, ps, err = r.GetPolicyAssignment(id, POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	assert.Len(t, ps, 0, "the assignment must be gone")

	// The global assignment is not touched.
	err = r.AddPolicyAssignment(GLOBAL_RIB_NAME, POLICY_DIRECTION_IMPORT, []*oc.PolicyDefinition{{Name: "p1"}}, ROUTE_TYPE_ACCEPT)
	require.NoError(t, err)
	r.DeletePeerPolicy(id)
	_, ps, err = r.GetPolicyAssignment(GLOBAL_RIB_NAME, POLICY_DIRECTION_IMPORT)
	require.NoError(t, err)
	assert.Len(t, ps, 1)
}

func TestDeletePolicyInUse(t *testing.T) {
	newPolicy := func(t *testing.T) *RoutingPolicy {
		r := NewRoutingPolicy(logger)

		err := r.AddStatement(&Statement{Name: "st1"})
		require.NoError(t, err)

		err = r.AddPolicy(&Policy{
			Name:       "p1",
			Statements: []*Statement{{Name: "st1"}},
		}, true)
		require.NoError(t, err)

		return r
	}

	for _, id := range []string{GLOBAL_RIB_NAME, "10.0.0.1"} {
		for _, dir := range []PolicyDirection{POLICY_DIRECTION_IMPORT, POLICY_DIRECTION_EXPORT} {
			t.Run(id+"/"+dir.String(), func(t *testing.T) {
				r := newPolicy(t)

				err := r.AddPolicyAssignment(id, dir, []*oc.PolicyDefinition{{Name: "p1"}}, ROUTE_TYPE_ACCEPT)
				require.NoError(t, err)

				err = r.DeletePolicy(&Policy{Name: "p1"}, true, true)
				require.Error(t, err, "an assigned policy must not be deleted")
				assert.Contains(t, err.Error(), "in use")

				assert.Len(t, r.GetPolicy("p1"), 1, "the policy must still exist")
			})
		}
	}

	t.Run("not assigned", func(t *testing.T) {
		r := newPolicy(t)

		err := r.DeletePolicy(&Policy{Name: "p1"}, true, true)
		require.NoError(t, err)

		assert.Len(t, r.GetPolicy("p1"), 0)
	})
}

func TestPrefixCalcurateNoRange(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/24"), MasklengthRange: ""})
	match1 := pl1.Match(path)
	assert.Equal(t, true, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/23"), MasklengthRange: ""})
	match2 := pl2.Match(path)
	assert.Equal(t, false, match2)
	pl3, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/16"), MasklengthRange: "21..24"})
	match3 := pl3.Match(path)
	assert.Equal(t, true, match3)
}

func TestPrefixCalcurateAddress(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.11.0.0/16"), MasklengthRange: "21..24"})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/16"), MasklengthRange: "21..24"})
	match2 := pl2.Match(path)
	assert.Equal(t, true, match2)
}

func TestPrefixCalcurateLength(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.64.0/24"), MasklengthRange: "21..24"})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.64.0/16"), MasklengthRange: "21..24"})
	match2 := pl2.Match(path)
	assert.Equal(t, true, match2)
}

func TestPrefixCalcurateLengthRange(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/16"), MasklengthRange: "21..23"})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/16"), MasklengthRange: "25..26"})
	match2 := pl2.Match(path)
	assert.Equal(t, false, match2)
	pl3, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/16"), MasklengthRange: "21..24"})
	match3 := pl3.Match(path)
	assert.Equal(t, true, match3)
}

func TestPrefixCalcurateNoRangeIPv6(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("2001::192:168:50:1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	mpnlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:123:123:1::/64"))
	mpreach, _ := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: mpnlri}}, netip.MustParseAddr("2001::192:168:50:1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{mpreach, origin, aspath, med}
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, nil)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123::/48"), MasklengthRange: ""})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123:1::/64"), MasklengthRange: ""})
	match2 := pl2.Match(path)
	assert.Equal(t, true, match2)
	pl3, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123::/48"), MasklengthRange: "64..80"})
	match3 := pl3.Match(path)
	assert.Equal(t, true, match3)
}

func TestPrefixCalcurateAddressIPv6(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("2001::192:168:50:1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	mpnlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:123:123:1::/64"))
	mpreach, _ := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: mpnlri}}, netip.MustParseAddr("2001::192:168:50:1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{mpreach, origin, aspath, med}
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, nil)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:128::/48"), MasklengthRange: "64..80"})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123::/48"), MasklengthRange: "64..80"})
	match2 := pl2.Match(path)
	assert.Equal(t, true, match2)
}

func TestPrefixCalcurateLengthIPv6(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("2001::192:168:50:1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	mpnlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:123:123:1::/64"))
	mpreach, _ := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: mpnlri}}, netip.MustParseAddr("2001::192:168:50:1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{mpreach, origin, aspath, med}
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, nil)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123:64::/64"), MasklengthRange: "64..80"})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123:64::/48"), MasklengthRange: "64..80"})
	match2 := pl2.Match(path)
	assert.Equal(t, true, match2)
}

func TestPrefixCalcurateLengthRangeIPv6(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("2001::192:168:50:1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	mpnlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:123:123:1::/64"))
	mpreach, _ := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: mpnlri}}, netip.MustParseAddr("2001::192:168:50:1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{mpreach, origin, aspath, med}
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, nil)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// test
	pl1, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123::/48"), MasklengthRange: "62..63"})
	match1 := pl1.Match(path)
	assert.Equal(t, false, match1)
	pl2, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123::/48"), MasklengthRange: "65..66"})
	match2 := pl2.Match(path)
	assert.Equal(t, false, match2)
	pl3, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("2001:123:123::/48"), MasklengthRange: "63..65"})
	match3 := pl3.Match(path)
	assert.Equal(t, true, match3)
}

func TestPolicyNotMatch(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.3.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	s := createStatement("statement1", "ps1", "ns1", false)
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	pType, newPath := r.policyMap["pd1"].Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndReject(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", false)
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	pType, newPath := r.policyMap["pd1"].Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndAccept(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	pType, newPath := r.policyMap["pd1"].Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.Equal(t, path, newPath)
}

func TestPolicyRejectOnlyPrefixSet(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.1.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.1.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.1.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path1 := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	peer = &PeerInfo{AS: 65002, Address: netip.MustParseAddr("10.0.2.2")}
	origin = bgp.NewPathAttributeOrigin(0)
	aspathParam = []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65002})}
	aspath = bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ = bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.2.2"))
	med = bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes = []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.9.2.102/24"))
	updateMsg = bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path2 := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}

	s := createStatement("statement1", "ps1", "", false)
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path1, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path1)

	pType2, newPath2 := p.Apply(logger, path2, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType2)
	assert.Equal(t, newPath2, path2)

	// rtc-prefix-set: reject the matching RTC NLRI, pass the non-matching one.
	rtcPs := oc.PrefixSet{
		PrefixSetName: "ps2",
		PrefixList: []oc.Prefix{{
			RtcPrefix:       "65001:65000:100/96",
			MasklengthRange: "96..96",
		}},
	}
	ds2 := oc.DefinedSets{PrefixSets: []oc.PrefixSet{rtcPs}}
	s2 := createStatement("statement2", "ps2", "", false)
	pd2 := createPolicyDefinition("pd2", s2)
	pl2 := createRoutingPolicy(ds2, pd2)
	r2 := NewRoutingPolicy(logger)
	err = r2.reload(pl2)
	assert.NoError(t, err)
	p2 := r2.policyMap["pd2"]

	rt, _ := bgp.ParseRouteTarget("65000:100")
	rtcMatch := NewPath(bgp.RF_RTC_UC, peer, bgp.PathNLRI{NLRI: bgp.NewRouteTargetMembershipNLRI(65001, rt)}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	pType3, newPath3 := p2.Apply(logger, rtcMatch, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType3)
	assert.Equal(t, newPath3, rtcMatch)

	rt2, _ := bgp.ParseRouteTarget("65000:200")
	rtcNoMatch := NewPath(bgp.RF_RTC_UC, peer, bgp.PathNLRI{NLRI: bgp.NewRouteTargetMembershipNLRI(65001, rt2)}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	pType4, newPath4 := p2.Apply(logger, rtcNoMatch, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType4)
	assert.Equal(t, newPath4, rtcNoMatch)

	// ip-prefix set against EVPN type-5: reject the matching route, pass the non-matching one.
	ds3 := oc.DefinedSets{PrefixSets: []oc.PrefixSet{createPrefixSet("ps3", "10.10.1.0/24", "24..32")}}
	pd3 := createPolicyDefinition("pd3", createStatement("statement3", "ps3", "", false))
	r3 := NewRoutingPolicy(logger)
	err = r3.reload(createRoutingPolicy(ds3, pd3))
	assert.NoError(t, err)
	p3 := r3.policyMap["pd3"]

	evpnMatch := newEVPNIPPrefixPath(t, "10.10.1.101/32")
	pType5, newPath5 := p3.Apply(logger, evpnMatch, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType5)
	assert.Equal(t, newPath5, evpnMatch)

	evpnNoMatch := newEVPNIPPrefixPath(t, "10.20.1.101/32")
	pType6, newPath6 := p3.Apply(logger, evpnNoMatch, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType6)
	assert.Equal(t, newPath6, evpnNoMatch)
}

func TestPolicyRejectOnlyNeighborSet(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.1.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.1.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.1.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path1 := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	peer = &PeerInfo{AS: 65002, Address: netip.MustParseAddr("10.0.2.2")}
	origin = bgp.NewPathAttributeOrigin(0)
	aspathParam = []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65002})}
	aspath = bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ = bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.2.2"))
	med = bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes = []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.2.102/24"))
	updateMsg = bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path2 := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ns := createNeighborSet("ns1", "10.0.1.1")
	ds := oc.DefinedSets{}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "", "ns1", false)
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	pType, newPath := r.policyMap["pd1"].Apply(logger, path1, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path1)

	pType2, newPath2 := r.policyMap["pd1"].Apply(logger, path2, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType2)
	assert.Equal(t, newPath2, path2)
}

func TestPolicyDifferentRoutefamilyOfPathAndPolicy(t *testing.T) {
	// create path ipv4
	peerIPv4 := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	originIPv4 := bgp.NewPathAttributeOrigin(0)
	aspathParamIPv4 := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspathIPv4 := bgp.NewPathAttributeAsPath(aspathParamIPv4)
	nexthopIPv4, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	medIPv4 := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributesIPv4 := []bgp.PathAttributeInterface{originIPv4, aspathIPv4, nexthopIPv4, medIPv4}
	nlriIPv4, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsgIPv4 := bgp.NewBGPUpdateMessage(nil, pathAttributesIPv4, []bgp.PathNLRI{{NLRI: nlriIPv4}})
	pathIPv4 := ProcessMessage(updateMsgIPv4, peerIPv4, time.Now(), false)[0]
	// create path ipv6
	peerIPv6 := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("2001::192:168:50:1")}
	originIPv6 := bgp.NewPathAttributeOrigin(0)
	aspathParamIPv6 := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspathIPv6 := bgp.NewPathAttributeAsPath(aspathParamIPv6)
	mpnlriIPv6, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:123:123:1::/64"))
	mpreachIPv6, _ := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: mpnlriIPv6}}, netip.MustParseAddr("2001::192:168:50:1"))
	medIPv6 := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributesIPv6 := []bgp.PathAttributeInterface{mpreachIPv6, originIPv6, aspathIPv6, medIPv6}
	updateMsgIPv6 := bgp.NewBGPUpdateMessage(nil, pathAttributesIPv6, nil)
	pathIPv6 := ProcessMessage(updateMsgIPv6, peerIPv6, time.Now(), false)[0]
	// create policy
	psIPv4 := createPrefixSet("psIPv4", "10.10.0.0/16", "21..24")
	nsIPv4 := createNeighborSet("nsIPv4", "10.0.0.1")

	psIPv6 := createPrefixSet("psIPv6", "2001:123:123::/48", "64..80")
	nsIPv6 := createNeighborSet("nsIPv6", "2001::192:168:50:1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{psIPv4, psIPv6}
	ds.NeighborSets = []oc.NeighborSet{nsIPv4, nsIPv6}

	stIPv4 := createStatement("statement1", "psIPv4", "nsIPv4", false)
	stIPv6 := createStatement("statement2", "psIPv6", "nsIPv6", false)

	pd := createPolicyDefinition("pd1", stIPv4, stIPv6)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType1, newPath1 := p.Apply(logger, pathIPv4, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType1)
	assert.Equal(t, newPath1, pathIPv4)

	pType2, newPath2 := p.Apply(logger, pathIPv6, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType2)
	assert.Equal(t, newPath2, pathIPv6)
}

func TestAsPathLengthConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(1, []uint16{65001, 65000, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create match condition
	asPathLength := oc.AsPathLength{
		Operator: "eq",
		Value:    5,
	}
	c, _ := NewAsPathLengthCondition(asPathLength)

	// test
	assert.Equal(t, true, c.Evaluate(path, nil))

	// create match condition
	asPathLength = oc.AsPathLength{
		Operator: "ge",
		Value:    3,
	}
	c, _ = NewAsPathLengthCondition(asPathLength)

	// test
	assert.Equal(t, true, c.Evaluate(path, nil))

	// create match condition
	asPathLength = oc.AsPathLength{
		Operator: "le",
		Value:    3,
	}
	c, _ = NewAsPathLengthCondition(asPathLength)

	// test
	assert.Equal(t, false, c.Evaluate(path, nil))
}

func TestLocalPrefEqConditionEvaluate(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	localPref := bgp.NewPathAttributeLocalPref(uint32(100))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, nexthop, med, localPref}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	t.Run("True", func(t *testing.T) {
		// create match condition
		expectedLocalPref := uint32(100)
		c, _ := NewLocalPrefEqCondition(expectedLocalPref)

		// test
		assert.Equal(t, true, c.Evaluate(path, nil))
	})

	t.Run("False", func(t *testing.T) {
		// create match condition
		expectedLocalPref := uint32(200)
		c, _ := NewLocalPrefEqCondition(expectedLocalPref)

		// test
		assert.Equal(t, false, c.Evaluate(path, nil))
	})
}

func TestPolicyMatchAndAcceptLocalPrefEqCondition(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	localPref := bgp.NewPathAttributeLocalPref(100)
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, nexthop, med, localPref}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	// create match condition
	localPrefEq := uint32(100)

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Conditions.BgpConditions.LocalPrefEq = localPrefEq
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndRejectLocalPrefEqCondition(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	localPref := bgp.NewPathAttributeLocalPref(uint32(200))
	med := bgp.NewPathAttributeMultiExitDisc(uint32(0))
	pathAttributes := []bgp.PathAttributeInterface{origin, nexthop, med, localPref}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	// create match condition
	localPrefEq := uint32(200)

	s := createStatement("statement1", "ps1", "ns1", false)
	s.Conditions.BgpConditions.LocalPrefEq = localPrefEq
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestMedEqConditionEvaluate(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001, 65002})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	localPref := bgp.NewPathAttributeLocalPref(uint32(100))
	med := bgp.NewPathAttributeMultiExitDisc(uint32(100))
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, localPref}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	t.Run("True", func(t *testing.T) {
		// create match condition
		expectedMed := uint32(100)
		c, _ := NewMedEqCondition(expectedMed)

		// test
		assert.Equal(t, true, c.Evaluate(path, nil))
	})

	t.Run("False", func(t *testing.T) {
		// create match condition
		expectedMed := uint32(200)
		c, _ := NewMedEqCondition(expectedMed)

		// test
		assert.Equal(t, false, c.Evaluate(path, nil))
	})
}

func TestPolicyMatchAndAcceptMedEqCondition(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001, 65002})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	localPref := bgp.NewPathAttributeLocalPref(uint32(100))
	med := bgp.NewPathAttributeMultiExitDisc(uint32(100))
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, localPref}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	// create match condition
	medEq := uint32(100)

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Conditions.BgpConditions.MedEq = medEq
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndRejectMedEqCondition(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001, 65002})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	localPref := bgp.NewPathAttributeLocalPref(uint32(100))
	med := bgp.NewPathAttributeMultiExitDisc(uint32(200))
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, localPref}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	// create match condition
	medEq := uint32(200)

	s := createStatement("statement1", "ps1", "ns1", false)
	s.Conditions.BgpConditions.MedEq = medEq
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestOriginConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(uint8(oc.BGP_ORIGIN_ATTR_TYPE_IGP.ToInt()))
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(1, []uint16{65001, 65000, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create match condition
	c, err := NewOriginCondition(oc.BGP_ORIGIN_ATTR_TYPE_IGP)
	if err != nil {
		t.Fatal(err)
	}

	// test
	assert.Equal(t, true, c.Evaluate(path, nil))

	// create match condition
	c, err = NewOriginCondition(oc.BGP_ORIGIN_ATTR_TYPE_EGP)
	if err != nil {
		t.Fatal(err)
	}

	// test
	assert.Equal(t, false, c.Evaluate(path, nil))

	// Change the route origin.
	action, err := NewOriginAction(oc.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE)
	assert.NoError(t, err)

	path, _ = action.Apply(path, nil)
	assert.NotNil(t, path)

	// create match condition
	c, err = NewOriginCondition(oc.BGP_ORIGIN_ATTR_TYPE_IGP)
	if err != nil {
		t.Fatal(err)
	}

	// test
	assert.Equal(t, false, c.Evaluate(path, nil))

	// create match condition
	c, err = NewOriginCondition(oc.BGP_ORIGIN_ATTR_TYPE_EGP)
	if err != nil {
		t.Fatal(err)
	}

	// test
	assert.Equal(t, false, c.Evaluate(path, nil))

	// create match condition
	c, err = NewOriginCondition(oc.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE)
	if err != nil {
		t.Fatal(err)
	}

	// test
	assert.Equal(t, true, c.Evaluate(path, nil))
}

func TestPolicyMatchAndAcceptNextHop(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	s := createStatement("statement1", "ps1", "ns1", true)
	s.Conditions.BgpConditions.NextHopInList = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	pType, newPath := r.policyMap["pd1"].Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndRejectNextHop(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	s := createStatement("statement1", "ps1", "ns1", true)
	s.Conditions.BgpConditions.NextHopInList = []netip.Addr{netip.MustParseAddr("10.0.0.12")}
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	pType, newPath := r.policyMap["pd1"].Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType)
	assert.Equal(t, newPath, path)
}

func TestSetNextHop(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.2"), LocalAddress: netip.MustParseAddr("20.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.5"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns", "10.0.0.2")
	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	t.Run("custom", func(t *testing.T) {
		s1 := createStatement("statement1", "ps", "ns", true)
		s1.Actions.BgpActions.SetNextHop = oc.BgpNextHopType("10.2.2.2")
		s1.Actions.RouteDisposition = oc.ROUTE_DISPOSITION_NONE
		s2 := createStatement("statement2", "ps", "ns", true)
		s2.Conditions.BgpConditions.NextHopInList = []netip.Addr{netip.MustParseAddr("10.2.2.2")}
		pd := createPolicyDefinition("pd1", s1, s2)
		pl := createRoutingPolicy(ds, pd)

		r := NewRoutingPolicy(logger)
		err := r.reload(pl)
		assert.NoError(t, err)
		pType, newPath := r.policyMap["pd1"].Apply(logger, path, &PolicyOptions{Info: peer})
		assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
		path.SetNexthop(netip.MustParseAddr("10.2.2.2"))
		if diff := cmp.Diff(newPath, path); diff != "" {
			t.Errorf("(-want, +got):\n%s", diff)
		}
	})

	t.Run("self", func(t *testing.T) {
		s1 := createStatement("statement1", "ps", "ns", true)
		s1.Actions.BgpActions.SetNextHop = oc.BgpNextHopType("self")
		s1.Actions.RouteDisposition = oc.ROUTE_DISPOSITION_NONE
		s2 := createStatement("statement2", "ps", "ns", true)
		s2.Conditions.BgpConditions.NextHopInList = []netip.Addr{netip.MustParseAddr("20.0.0.1")}
		pd := createPolicyDefinition("pd1", s1, s2)
		pl := createRoutingPolicy(ds, pd)

		r := NewRoutingPolicy(logger)
		err := r.reload(pl)
		assert.NoError(t, err)
		pType, newPath := r.policyMap["pd1"].Apply(logger, path, &PolicyOptions{Info: peer})
		assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
		path.SetNexthop(netip.MustParseAddr("20.0.0.1"))
		if diff := cmp.Diff(newPath, path); diff != "" {
			t.Errorf("(-want, +got):\n%s", diff)
		}
	})

	t.Run("peer-address", func(t *testing.T) {
		s1 := createStatement("statement1", "ps", "ns", true)
		s1.Actions.BgpActions.SetNextHop = oc.BgpNextHopType("peer-address")
		s1.Actions.RouteDisposition = oc.ROUTE_DISPOSITION_NONE
		s2 := createStatement("statement2", "ps", "ns", true)
		s2.Conditions.BgpConditions.NextHopInList = []netip.Addr{netip.MustParseAddr("10.0.0.2")}
		pd := createPolicyDefinition("pd1", s1, s2)
		pl := createRoutingPolicy(ds, pd)

		r := NewRoutingPolicy(logger)
		err := r.reload(pl)
		assert.NoError(t, err)
		pType, newPath := r.policyMap["pd1"].Apply(logger, path, &PolicyOptions{Info: peer})
		assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
		path.SetNexthop(netip.MustParseAddr("10.0.0.2"))
		if diff := cmp.Diff(newPath, path); diff != "" {
			t.Errorf("(-want, +got):\n%s", diff)
		}
	})
}

func TestAsPathLengthConditionWithOtherCondition(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65004, 65005}),
		bgp.NewAsPathParam(1, []uint16{65001, 65000, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	// create match condition
	asPathLength := oc.AsPathLength{
		Operator: "le",
		Value:    10,
	}

	s := createStatement("statement1", "ps1", "ns1", false)
	s.Conditions.BgpConditions.AsPathLength = asPathLength
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestAs4PathLengthConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
		bgp.NewAs4PathParam(1, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create match condition
	asPathLength := oc.AsPathLength{
		Operator: "eq",
		Value:    5,
	}
	c, _ := NewAsPathLengthCondition(asPathLength)

	// test
	assert.Equal(t, true, c.Evaluate(path, nil))

	// create match condition
	asPathLength = oc.AsPathLength{
		Operator: "ge",
		Value:    3,
	}
	c, _ = NewAsPathLengthCondition(asPathLength)

	// test
	assert.Equal(t, true, c.Evaluate(path, nil))

	// create match condition
	asPathLength = oc.AsPathLength{
		Operator: "le",
		Value:    3,
	}
	c, _ = NewAsPathLengthCondition(asPathLength)

	// test
	assert.Equal(t, false, c.Evaluate(path, nil))
}

func addPolicy(t *testing.T, r *RoutingPolicy, x *Policy) {
	for _, s := range x.Statements {
		for _, c := range s.Conditions {
			err := r.validateCondition(c)
			require.NoError(t, err, "Condition validation failed for statement %s", s.Name)
		}
	}
}

func TestAs4PathLengthConditionWithOtherCondition(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
		bgp.NewAs4PathParam(1, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	// create match condition
	asPathLength := oc.AsPathLength{
		Operator: "le",
		Value:    10,
	}

	s := createStatement("statement1", "ps1", "ns1", false)
	s.Conditions.BgpConditions.AsPathLength = asPathLength
	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p, _ := NewPolicy(pl.PolicyDefinitions[0])
	addPolicy(t, r, p)
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestAsPathConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65010, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	aspathParam2 := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65010}),
	}
	aspath2 := bgp.NewPathAttributeAsPath(aspathParam2)
	pathAttributes = []bgp.PathAttributeInterface{origin, aspath2, nexthop, med}
	updateMsg2 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg2.Body.(*bgp.BGPUpdate))
	path2 := ProcessMessage(updateMsg2, peer, time.Now(), false)[0]

	// create match condition
	asPathSet1 := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{"^65001"},
	}

	asPathSet2 := oc.AsPathSet{
		AsPathSetName: "asset2",
		AsPathList:    []string{"65005$"},
	}

	asPathSet3 := oc.AsPathSet{
		AsPathSetName: "asset3",
		AsPathList:    []string{"65004", "65005$"},
	}

	asPathSet4 := oc.AsPathSet{
		AsPathSetName: "asset4",
		AsPathList:    []string{"65000$"},
	}

	asPathSet5 := oc.AsPathSet{
		AsPathSetName: "asset5",
		AsPathList:    []string{"65010"},
	}

	asPathSet6 := oc.AsPathSet{
		AsPathSetName: "asset6",
		AsPathList:    []string{"^65010$"},
	}

	m := make(map[string]DefinedSet)
	for _, s := range []oc.AsPathSet{
		asPathSet1, asPathSet2, asPathSet3,
		asPathSet4, asPathSet5, asPathSet6,
	} {
		a, _ := NewAsPathSet(s)
		m[s.AsPathSetName] = a
	}

	createAspathC := func(name string, option oc.MatchSetOptionsType) *AsPathCondition {
		matchSet := oc.MatchAsPathSet{}
		matchSet.AsPathSet = name
		matchSet.MatchSetOptions = option
		p, _ := NewAsPathCondition(matchSet)
		if v, ok := m[name]; ok {
			p.set = v.(*AsPathSet)
		}
		return p
	}

	p1 := createAspathC("asset1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createAspathC("asset2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p4 := createAspathC("asset4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createAspathC("asset5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createAspathC("asset6", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p7 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ALL)
	p8 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_INVERT)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	assert.Equal(t, false, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, false, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p6.Evaluate(path2, nil))
	assert.Equal(t, true, p7.Evaluate(path1, nil))
	assert.Equal(t, true, p8.Evaluate(path2, nil))
}

func TestMultipleAsPathConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 54000, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	// create match condition
	asPathSet1 := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{"^65001_65000"},
	}

	asPathSet2 := oc.AsPathSet{
		AsPathSetName: "asset2",
		AsPathList:    []string{"65004_65005$"},
	}

	asPathSet3 := oc.AsPathSet{
		AsPathSetName: "asset3",
		AsPathList:    []string{"65001_65000_54000"},
	}

	asPathSet4 := oc.AsPathSet{
		AsPathSetName: "asset4",
		AsPathList:    []string{"54000_65004_65005"},
	}

	asPathSet5 := oc.AsPathSet{
		AsPathSetName: "asset5",
		AsPathList:    []string{"^65001 65000 54000 65004 65005$"},
	}

	asPathSet6 := oc.AsPathSet{
		AsPathSetName: "asset6",
		AsPathList:    []string{".*_[0-9]+_65005"},
	}

	asPathSet7 := oc.AsPathSet{
		AsPathSetName: "asset7",
		AsPathList:    []string{".*_5[0-9]+_[0-9]+"},
	}

	asPathSet8 := oc.AsPathSet{
		AsPathSetName: "asset8",
		AsPathList:    []string{"6[0-9]+_6[0-9]+_5[0-9]+"},
	}

	asPathSet9 := oc.AsPathSet{
		AsPathSetName: "asset9",
		AsPathList:    []string{"6[0-9]+__6[0-9]+"},
	}

	m := make(map[string]DefinedSet)
	for _, s := range []oc.AsPathSet{
		asPathSet1, asPathSet2, asPathSet3,
		asPathSet4, asPathSet5, asPathSet6, asPathSet7, asPathSet8, asPathSet9,
	} {
		a, _ := NewAsPathSet(s)
		m[s.AsPathSetName] = a
	}

	createAspathC := func(name string, option oc.MatchSetOptionsType) *AsPathCondition {
		matchSet := oc.MatchAsPathSet{}
		matchSet.AsPathSet = name
		matchSet.MatchSetOptions = option
		p, _ := NewAsPathCondition(matchSet)
		if v, ok := m[name]; ok {
			p.set = v.(*AsPathSet)
		}
		return p
	}

	p1 := createAspathC("asset1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createAspathC("asset2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p4 := createAspathC("asset4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createAspathC("asset5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createAspathC("asset6", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p7 := createAspathC("asset7", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p8 := createAspathC("asset8", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p9 := createAspathC("asset9", oc.MATCH_SET_OPTIONS_TYPE_ANY)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	assert.Equal(t, true, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, true, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p7.Evaluate(path1, nil))
	assert.Equal(t, true, p8.Evaluate(path1, nil))
	assert.Equal(t, false, p9.Evaluate(path1, nil))
}

func TestAsPathCondition(t *testing.T) {
	type astest struct {
		path   *Path
		result bool
	}

	makeTest := func(asPathAttrType uint8, ases []uint32, result bool) astest {
		aspathParam := []bgp.AsPathParamInterface{
			bgp.NewAs4PathParam(asPathAttrType, ases),
		}
		pathAttributes := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath(aspathParam)}
		p := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false, pathAttributes, time.Time{}, false)
		return astest{
			path:   p,
			result: result,
		}
	}

	tests := make(map[string][]astest)

	tests["^(100_)+(200_)+$"] = []astest{
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{100, 200}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{100, 100, 200}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{100, 100, 200, 200}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{100, 100, 200, 200, 300}, false),
	}

	aslen255 := func() []uint32 {
		r := make([]uint32, 255)
		for i := range 255 {
			r[i] = 1
		}
		return r
	}()
	tests["^([0-9]+_){0,255}$"] = []astest{
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, aslen255, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, append(aslen255, 1), false),
	}

	tests["(_7521)$"] = []astest{
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{7521}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{1000, 7521}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{7521, 1000}, false),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{1000, 7521, 100}, false),
	}

	tests["^65001( |_.*_)65535$"] = []astest{
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 65535}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 65001, 65535}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 65002, 65003, 65535}, true),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 65534}, false),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65002, 65535}, false),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65002, 65001, 65535}, false),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 65535, 65002}, false),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{650019, 65535}, false),
		makeTest(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 165535}, false),
	}

	for k, v := range tests {
		s, _ := NewAsPathSet(oc.AsPathSet{
			AsPathSetName: k,
			AsPathList:    []string{k},
		})
		c, _ := NewAsPathCondition(oc.MatchAsPathSet{
			AsPathSet:       k,
			MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY,
		})
		c.set = s
		for _, a := range v {
			result := c.Evaluate(a.path, nil)
			if a.result != result {
				t.Logf("failed: EXP: %v, ASSTR: %v, Expected: %v, Result: %v",
					k,
					a.path.GetAsString(),
					a.result,
					result)
			}
		}
	}
}

func TestAsPathConditionWithOtherCondition(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(1, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	asPathSet := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{"65005$"},
	}

	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	ds.BgpDefinedSets.AsPathSets = []oc.AsPathSet{asPathSet}

	s := createStatement("statement1", "ps1", "ns1", false)
	s.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestAs4PathConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65010.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
	}

	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	aspathParam2 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65010.1"),
		}),
	}
	aspath2 := bgp.NewPathAttributeAsPath(aspathParam2)
	pathAttributes = []bgp.PathAttributeInterface{origin, aspath2, nexthop, med}
	updateMsg2 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg2.Body.(*bgp.BGPUpdate))
	path2 := ProcessMessage(updateMsg2, peer, time.Now(), false)[0]

	// create match condition
	asPathSet1 := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{fmt.Sprintf("^%d", createAs4Value("65001.1"))},
	}

	asPathSet2 := oc.AsPathSet{
		AsPathSetName: "asset2",
		AsPathList:    []string{fmt.Sprintf("%d$", createAs4Value("65005.1"))},
	}

	asPathSet3 := oc.AsPathSet{
		AsPathSetName: "asset3",
		AsPathList: []string{
			fmt.Sprintf("%d", createAs4Value("65004.1")),
			fmt.Sprintf("%d$", createAs4Value("65005.1")),
		},
	}

	asPathSet4 := oc.AsPathSet{
		AsPathSetName: "asset4",
		AsPathList: []string{
			fmt.Sprintf("%d$", createAs4Value("65000.1")),
		},
	}

	asPathSet5 := oc.AsPathSet{
		AsPathSetName: "asset5",
		AsPathList: []string{
			fmt.Sprintf("%d", createAs4Value("65010.1")),
		},
	}

	asPathSet6 := oc.AsPathSet{
		AsPathSetName: "asset6",
		AsPathList: []string{
			fmt.Sprintf("%d$", createAs4Value("65010.1")),
		},
	}

	m := make(map[string]DefinedSet)
	for _, s := range []oc.AsPathSet{
		asPathSet1, asPathSet2, asPathSet3,
		asPathSet4, asPathSet5, asPathSet6,
	} {
		a, _ := NewAsPathSet(s)
		m[s.AsPathSetName] = a
	}

	createAspathC := func(name string, option oc.MatchSetOptionsType) *AsPathCondition {
		matchSet := oc.MatchAsPathSet{}
		matchSet.AsPathSet = name
		matchSet.MatchSetOptions = option
		p, _ := NewAsPathCondition(matchSet)
		if v, ok := m[name]; ok {
			p.set = v.(*AsPathSet)
		}
		return p
	}

	p1 := createAspathC("asset1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createAspathC("asset2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p4 := createAspathC("asset4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createAspathC("asset5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createAspathC("asset6", oc.MATCH_SET_OPTIONS_TYPE_ANY)

	p7 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ALL)
	p8 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_INVERT)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	assert.Equal(t, false, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, false, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p6.Evaluate(path2, nil))

	assert.Equal(t, true, p7.Evaluate(path1, nil))
	assert.Equal(t, true, p8.Evaluate(path2, nil))
}

func TestMultipleAs4PathConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("54000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
	}

	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	// create match condition
	asPathSet1 := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList: []string{
			fmt.Sprintf("^%d_%d", createAs4Value("65001.1"), createAs4Value("65000.1")),
		},
	}

	asPathSet2 := oc.AsPathSet{
		AsPathSetName: "asset2",
		AsPathList: []string{
			fmt.Sprintf("%d_%d$", createAs4Value("65004.1"), createAs4Value("65005.1")),
		},
	}

	asPathSet3 := oc.AsPathSet{
		AsPathSetName: "asset3",
		AsPathList: []string{
			fmt.Sprintf("%d_%d_%d", createAs4Value("65001.1"), createAs4Value("65000.1"), createAs4Value("54000.1")),
		},
	}

	asPathSet4 := oc.AsPathSet{
		AsPathSetName: "asset4",
		AsPathList: []string{
			fmt.Sprintf("%d_%d_%d", createAs4Value("54000.1"), createAs4Value("65004.1"), createAs4Value("65005.1")),
		},
	}

	asPathSet5 := oc.AsPathSet{
		AsPathSetName: "asset5",
		AsPathList: []string{
			fmt.Sprintf("^%d %d %d %d %d$", createAs4Value("65001.1"), createAs4Value("65000.1"), createAs4Value("54000.1"), createAs4Value("65004.1"), createAs4Value("65005.1")),
		},
	}

	asPathSet6 := oc.AsPathSet{
		AsPathSetName: "asset6",
		AsPathList: []string{
			fmt.Sprintf(".*_[0-9]+_%d", createAs4Value("65005.1")),
		},
	}

	asPathSet7 := oc.AsPathSet{
		AsPathSetName: "asset7",
		AsPathList:    []string{".*_3[0-9]+_[0-9]+"},
	}

	asPathSet8 := oc.AsPathSet{
		AsPathSetName: "asset8",
		AsPathList:    []string{"4[0-9]+_4[0-9]+_3[0-9]+"},
	}

	asPathSet9 := oc.AsPathSet{
		AsPathSetName: "asset9",
		AsPathList:    []string{"4[0-9]+__4[0-9]+"},
	}

	m := make(map[string]DefinedSet)
	for _, s := range []oc.AsPathSet{
		asPathSet1, asPathSet2, asPathSet3,
		asPathSet4, asPathSet5, asPathSet6, asPathSet7, asPathSet8, asPathSet9,
	} {
		a, _ := NewAsPathSet(s)
		m[s.AsPathSetName] = a
	}

	createAspathC := func(name string, option oc.MatchSetOptionsType) *AsPathCondition {
		matchSet := oc.MatchAsPathSet{}
		matchSet.AsPathSet = name
		matchSet.MatchSetOptions = option
		p, _ := NewAsPathCondition(matchSet)
		if v, ok := m[name]; ok {
			p.set = v.(*AsPathSet)
		}
		return p
	}

	p1 := createAspathC("asset1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createAspathC("asset2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p4 := createAspathC("asset4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createAspathC("asset5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createAspathC("asset6", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p7 := createAspathC("asset7", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p8 := createAspathC("asset8", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p9 := createAspathC("asset9", oc.MATCH_SET_OPTIONS_TYPE_ANY)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	assert.Equal(t, true, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, true, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p7.Evaluate(path1, nil))
	assert.Equal(t, true, p8.Evaluate(path1, nil))
	assert.Equal(t, false, p9.Evaluate(path1, nil))
}

func TestAs4PathConditionWithOtherCondition(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(1, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("65004.1"),
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	asPathSet := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{fmt.Sprintf("%d$", createAs4Value("65005.1"))},
	}

	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	ds.BgpDefinedSets.AsPathSets = []oc.AsPathSet{asPathSet}

	s := createStatement("statement1", "ps1", "ns1", false)
	s.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p, _ := NewPolicy(pl.PolicyDefinitions[0])
	addPolicy(t, r, p)
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestAs4PathConditionEvaluateMixedWith2byteAS(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
			createAs4Value("54000.1"),
			100,
			5000,
			createAs4Value("65004.1"),
			createAs4Value("65005.1"),
			4000,
		}),
	}

	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	// create match condition
	asPathSet1 := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{fmt.Sprintf("^%d", createAs4Value("65001.1"))},
	}

	asPathSet2 := oc.AsPathSet{
		AsPathSetName: "asset2",
		AsPathList:    []string{"4000$"},
	}

	asPathSet3 := oc.AsPathSet{
		AsPathSetName: "asset3",
		AsPathList:    []string{fmt.Sprintf("%d", createAs4Value("65004.1")), "4000$"},
	}

	asPathSet4 := oc.AsPathSet{
		AsPathSetName: "asset4",
		AsPathList:    []string{fmt.Sprintf("%d_%d_%d", createAs4Value("54000.1"), 100, 5000)},
	}

	asPathSet5 := oc.AsPathSet{
		AsPathSetName: "asset5",
		AsPathList:    []string{".*_[0-9]+_100"},
	}

	asPathSet6 := oc.AsPathSet{
		AsPathSetName: "asset6",
		AsPathList:    []string{".*_3[0-9]+_[0]+"},
	}

	asPathSet7 := oc.AsPathSet{
		AsPathSetName: "asset7",
		AsPathList:    []string{".*_3[0-9]+_[1]+"},
	}

	m := make(map[string]DefinedSet)
	for _, s := range []oc.AsPathSet{
		asPathSet1, asPathSet2, asPathSet3,
		asPathSet4, asPathSet5, asPathSet6, asPathSet7,
	} {
		a, _ := NewAsPathSet(s)
		m[s.AsPathSetName] = a
	}

	createAspathC := func(name string, option oc.MatchSetOptionsType) *AsPathCondition {
		matchSet := oc.MatchAsPathSet{}
		matchSet.AsPathSet = name
		matchSet.MatchSetOptions = option
		p, _ := NewAsPathCondition(matchSet)
		if v, ok := m[name]; ok {
			p.set = v.(*AsPathSet)
		}
		return p
	}

	p1 := createAspathC("asset1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createAspathC("asset2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createAspathC("asset3", oc.MATCH_SET_OPTIONS_TYPE_ALL)
	p4 := createAspathC("asset4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createAspathC("asset5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createAspathC("asset6", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p7 := createAspathC("asset7", oc.MATCH_SET_OPTIONS_TYPE_ANY)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	assert.Equal(t, true, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, false, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p7.Evaluate(path1, nil))
}

func TestCommunityConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(1, []uint16{65001, 65010, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue("65001:100"),
		stringToCommunityValue("65001:200"),
		stringToCommunityValue("65001:300"),
		stringToCommunityValue("65001:400"),
		0x00000000,
		0xFFFFFF01,
		0xFFFFFF02,
		0xFFFFFF03,
	})

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	communities2 := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue("65001:100"),
		stringToCommunityValue("65001:200"),
		stringToCommunityValue("65001:300"),
		stringToCommunityValue("65001:400"),
	})

	pathAttributes2 := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities2}
	updateMsg2 := bgp.NewBGPUpdateMessage(nil, pathAttributes2, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg2.Body.(*bgp.BGPUpdate))
	path2 := ProcessMessage(updateMsg2, peer, time.Now(), false)[0]

	// create match condition
	comSet1 := oc.CommunitySet{
		CommunitySetName: "comset1",
		CommunityList:    []string{"65001:10", "65001:50", "65001:100"},
	}

	comSet2 := oc.CommunitySet{
		CommunitySetName: "comset2",
		CommunityList:    []string{"65001:200"},
	}

	comSet3 := oc.CommunitySet{
		CommunitySetName: "comset3",
		CommunityList:    []string{"4259905936"},
	}

	comSet4 := oc.CommunitySet{
		CommunitySetName: "comset4",
		CommunityList:    []string{"^[0-9]*:300$"},
	}

	comSet5 := oc.CommunitySet{
		CommunitySetName: "comset5",
		CommunityList:    []string{"INTERNET"},
	}

	comSet6 := oc.CommunitySet{
		CommunitySetName: "comset6",
		CommunityList:    []string{"NO_EXPORT"},
	}

	comSet7 := oc.CommunitySet{
		CommunitySetName: "comset7",
		CommunityList:    []string{"NO_ADVERTISE"},
	}

	comSet8 := oc.CommunitySet{
		CommunitySetName: "comset8",
		CommunityList:    []string{"NO_EXPORT_SUBCONFED"},
	}

	comSet9 := oc.CommunitySet{
		CommunitySetName: "comset9",
		CommunityList: []string{
			"65001:\\d+",
			"\\d+:\\d00",
		},
	}

	comSet10 := oc.CommunitySet{
		CommunitySetName: "comset10",
		CommunityList: []string{
			"65001:1",
			"65001:2",
			"65001:3",
		},
	}

	m := make(map[string]DefinedSet)

	for _, c := range []oc.CommunitySet{
		comSet1, comSet2, comSet3,
		comSet4, comSet5, comSet6, comSet7, comSet8, comSet9, comSet10,
	} {
		s, _ := NewCommunitySet(c)
		m[c.CommunitySetName] = s
	}

	createCommunityC := func(name string, option oc.MatchSetOptionsType) *CommunityCondition {
		matchSet := oc.MatchCommunitySet{}
		matchSet.CommunitySet = name
		matchSet.MatchSetOptions = option
		c, _ := NewCommunityCondition(matchSet)
		if v, ok := m[name]; ok {
			c.set = v.(*CommunitySet)
		}
		return c
	}

	// ANY case
	p1 := createCommunityC("comset1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createCommunityC("comset2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createCommunityC("comset3", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p4 := createCommunityC("comset4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createCommunityC("comset5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createCommunityC("comset6", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p7 := createCommunityC("comset7", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p8 := createCommunityC("comset8", oc.MATCH_SET_OPTIONS_TYPE_ANY)

	// ALL case
	p9 := createCommunityC("comset9", oc.MATCH_SET_OPTIONS_TYPE_ALL)

	// INVERT case
	p10 := createCommunityC("comset10", oc.MATCH_SET_OPTIONS_TYPE_INVERT)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	assert.Equal(t, true, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, true, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p7.Evaluate(path1, nil))
	assert.Equal(t, true, p8.Evaluate(path1, nil))
	assert.Equal(t, true, p9.Evaluate(path2, nil))
	assert.Equal(t, true, p10.Evaluate(path1, nil))
}

func TestCommunityCountConditionEvaluate(t *testing.T) {
	// common setup
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(1, []uint16{65001, 65010, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	tests := []struct {
		desc             string
		inPath           *Path
		inCommunityCount uint32
	}{{
		desc: "no-communities",
		inPath: func() *Path {
			pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
			updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
			UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
			return ProcessMessage(updateMsg, peer, time.Now(), false)[0]
		}(),
		inCommunityCount: 0,
	}, {
		desc: "no-communities-one-ext-community",
		inPath: func() *Path {
			eComAsSpecific := &bgp.TwoOctetAsSpecificExtended{
				SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
				AS:           65001,
				LocalAdmin:   200,
				IsTransitive: true,
			}
			ec := []bgp.ExtendedCommunityInterface{eComAsSpecific}
			extCommunities := bgp.NewPathAttributeExtendedCommunities(ec)
			pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, extCommunities}
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
			updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
			UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
			return ProcessMessage(updateMsg, peer, time.Now(), false)[0]
		}(),
		inCommunityCount: 0,
	}, {
		desc: "one-community",
		inPath: func() *Path {
			communities := bgp.NewPathAttributeCommunities([]uint32{stringToCommunityValue("65001:111")})
			pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
			updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
			UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
			return ProcessMessage(updateMsg, peer, time.Now(), false)[0]
		}(),
		inCommunityCount: 1,
	}, {
		desc: "one-community-one-ext-community-one-large-community",
		inPath: func() *Path {
			communities := bgp.NewPathAttributeCommunities([]uint32{stringToCommunityValue("65001:111")})
			eComAsSpecific := &bgp.TwoOctetAsSpecificExtended{
				SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
				AS:           65001,
				LocalAdmin:   200,
				IsTransitive: true,
			}
			ec := []bgp.ExtendedCommunityInterface{eComAsSpecific}
			extCommunities := bgp.NewPathAttributeExtendedCommunities(ec)
			largeCommunities := bgp.NewPathAttributeLargeCommunities([]*bgp.LargeCommunity{
				{ASN: 100, LocalData1: 100, LocalData2: 100},
				{ASN: 100, LocalData1: 200, LocalData2: 200},
			})
			pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities, extCommunities, largeCommunities}
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
			updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
			UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
			return ProcessMessage(updateMsg, peer, time.Now(), false)[0]
		}(),
		inCommunityCount: 1,
	}, {
		desc: "two-communities-one-ext-community",
		inPath: func() *Path {
			communities := bgp.NewPathAttributeCommunities([]uint32{
				stringToCommunityValue("65001:111"),
				stringToCommunityValue("65001:222"),
			})
			eComAsSpecific := &bgp.TwoOctetAsSpecificExtended{
				SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
				AS:           65001,
				LocalAdmin:   200,
				IsTransitive: true,
			}
			ec := []bgp.ExtendedCommunityInterface{eComAsSpecific}
			extCommunities := bgp.NewPathAttributeExtendedCommunities(ec)
			pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities, extCommunities}
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
			updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
			UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
			return ProcessMessage(updateMsg, peer, time.Now(), false)[0]
		}(),
		inCommunityCount: 2,
	}, {
		desc: "ten-communities",
		inPath: func() *Path {
			communities := bgp.NewPathAttributeCommunities([]uint32{
				stringToCommunityValue("65001:111"),
				stringToCommunityValue("65001:222"),
				stringToCommunityValue("65001:333"),
				stringToCommunityValue("65001:444"),
				stringToCommunityValue("65001:555"),
				0x00000000,
				0xFFFFFF01,
				0xFFFFFF02,
				0xFFFFFF03,
				0xFFFFFF04,
			})
			eComAsSpecific := &bgp.TwoOctetAsSpecificExtended{
				SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
				AS:           65001,
				LocalAdmin:   200,
				IsTransitive: true,
			}
			ec := []bgp.ExtendedCommunityInterface{eComAsSpecific}
			extCommunities := bgp.NewPathAttributeExtendedCommunities(ec)
			largeCommunities := bgp.NewPathAttributeLargeCommunities([]*bgp.LargeCommunity{
				{ASN: 100, LocalData1: 100, LocalData2: 100},
				{ASN: 100, LocalData1: 200, LocalData2: 200},
			})
			pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities, extCommunities, largeCommunities}
			nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
			updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
			UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
			return ProcessMessage(updateMsg, peer, time.Now(), false)[0]
		}(),
		inCommunityCount: 10,
	}}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			tests := []struct {
				desc              string
				inComparisonCount uint32
			}{{
				desc:              "zero",
				inComparisonCount: 0,
			}, {
				desc:              "two",
				inComparisonCount: 2,
			}}
			for _, ttt := range tests {
				t.Run(ttt.desc, func(t *testing.T) {
					tests := []struct {
						desc        string
						inCondition oc.CommunityCount
						inWant      bool
					}{{
						desc: "equal",
						inCondition: oc.CommunityCount{
							Operator: oc.ATTRIBUTE_COMPARISON_ATTRIBUTE_EQ,
							Value:    tt.inCommunityCount,
						},
						inWant: tt.inCommunityCount == ttt.inComparisonCount,
					}, {
						desc: "greater-or-equal",
						inCondition: oc.CommunityCount{
							Operator: oc.ATTRIBUTE_COMPARISON_ATTRIBUTE_GE,
							Value:    tt.inCommunityCount,
						},
						inWant: tt.inCommunityCount >= ttt.inComparisonCount,
					}, {
						desc: "less-or-equal",
						inCondition: oc.CommunityCount{
							Operator: oc.ATTRIBUTE_COMPARISON_ATTRIBUTE_LE,
							Value:    tt.inCommunityCount,
						},
						inWant: tt.inCommunityCount <= ttt.inComparisonCount,
					}}
					for _, tttt := range tests {
						t.Run(fmt.Sprintf("%s-%v", tttt.desc, tttt.inWant), func(t *testing.T) {
							p, err := NewCommunityCountCondition(tttt.inCondition)
							if err != nil {
								t.Fatalf("error while creating CommunityCountCondition: %v", err)
							}
							want := true
							if got := p.Evaluate(tt.inPath, nil); got != want {
								t.Errorf("Evaluate CommunityCount (%v %v %v): got: %v, want: %v", tt.inCommunityCount, tttt.inCondition.Operator, tttt.inCondition.Value, want, got)
							}
						})
					}
				})
			}
		})
	}
}

func TestCommunityConditionEvaluateWithOtherCondition(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(1, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue("65001:100"),
		stringToCommunityValue("65001:200"),
		stringToCommunityValue("65001:300"),
		stringToCommunityValue("65001:400"),
		0x00000000,
		0xFFFFFF01,
		0xFFFFFF02,
		0xFFFFFF03,
	})
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	asPathSet := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{"65005$"},
	}

	comSet1 := oc.CommunitySet{
		CommunitySetName: "comset1",
		CommunityList:    []string{"65001:100", "65001:200", "65001:300"},
	}

	comSet2 := oc.CommunitySet{
		CommunitySetName: "comset2",
		CommunityList:    []string{"65050:\\d+"},
	}

	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	ds.BgpDefinedSets.AsPathSets = []oc.AsPathSet{asPathSet}
	ds.BgpDefinedSets.CommunitySets = []oc.CommunitySet{comSet1, comSet2}

	s1 := createStatement("statement1", "ps1", "ns1", false)
	s1.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"
	s1.Conditions.BgpConditions.MatchCommunitySet.CommunitySet = "comset1"
	s1.Conditions.BgpConditions.CommunityCount.Operator = oc.ATTRIBUTE_COMPARISON_EQ
	s1.Conditions.BgpConditions.CommunityCount.Value = 8

	s2 := createStatement("statement2", "ps1", "ns1", false)
	s2.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"
	s2.Conditions.BgpConditions.MatchCommunitySet.CommunitySet = "comset1"
	s2.Conditions.BgpConditions.CommunityCount.Operator = oc.ATTRIBUTE_COMPARISON_ATTRIBUTE_GE
	s2.Conditions.BgpConditions.CommunityCount.Value = 9

	s3 := createStatement("statement3", "ps1", "ns1", false)
	s3.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"
	s3.Conditions.BgpConditions.MatchCommunitySet.CommunitySet = "comset2"

	pd1 := createPolicyDefinition("pd1", s1)
	pd2 := createPolicyDefinition("pd2", s2)
	pd3 := createPolicyDefinition("pd3", s3)
	pl := createRoutingPolicy(ds, pd1, pd2, pd3)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)

	p = r.policyMap["pd2"]
	pType, newPath = p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType)
	assert.Equal(t, newPath, path)

	p = r.policyMap["pd3"]
	pType, newPath = p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndAddCommunities(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	community := "65000:100"

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetCommunity = createSetCommunity("ADD", community)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	assert.Equal(t, []uint32{stringToCommunityValue(community)}, newPath.GetCommunities())
}

func TestPolicyMatchAndReplaceCommunities(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue("65001:200"),
	})
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	community := "65000:100"

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetCommunity = createSetCommunity("REPLACE", community)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	assert.Equal(t, []uint32{stringToCommunityValue(community)}, newPath.GetCommunities())
}

func TestPolicyMatchAndRemoveCommunities(t *testing.T) {
	// create path
	community1 := "65000:100"
	community2 := "65000:200"
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue(community1),
		stringToCommunityValue(community2),
	})
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetCommunity = createSetCommunity("REMOVE", community1)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	assert.Equal(t, []uint32{stringToCommunityValue(community2)}, newPath.GetCommunities())
}

func TestPolicyMatchAndRemoveCommunitiesRegexp(t *testing.T) {
	// create path
	community1 := "65000:100"
	community2 := "65000:200"
	community3 := "65100:100"
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue(community1),
		stringToCommunityValue(community2),
		stringToCommunityValue(community3),
	})
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetCommunity = createSetCommunity("REMOVE", ".*:100")

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	assert.Equal(t, []uint32{stringToCommunityValue(community2)}, newPath.GetCommunities())
}

func TestPolicyMatchAndRemoveCommunitiesRegexp2(t *testing.T) {
	// create path
	community1 := "0:1"
	community2 := "10:1"
	community3 := "45686:2"
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue(community1),
		stringToCommunityValue(community2),
		stringToCommunityValue(community3),
	})
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetCommunity = createSetCommunity("REMOVE", "^(0|45686):[0-9]+")

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	assert.Equal(t, []uint32{stringToCommunityValue(community2)}, newPath.GetCommunities())
}

func TestPolicyMatchAndClearCommunities(t *testing.T) {
	// create path
	community1 := "65000:100"
	community2 := "65000:200"
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	communities := bgp.NewPathAttributeCommunities([]uint32{
		stringToCommunityValue(community1),
		stringToCommunityValue(community2),
	})
	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, communities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	// action NULL is obsolate
	s.Actions.BgpActions.SetCommunity.Options = "REPLACE"
	s.Actions.BgpActions.SetCommunity.SetCommunityMethod.CommunitiesList = nil

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	// assert.Equal(t, []uint32{}, newPath.GetCommunities())
}

func TestExtCommunityActionSplitsByAttribute(t *testing.T) {
	// RFC4360 Section 2 fixes every community of the Extended Communities
	// attribute at 8 octets, so an IPv6 address specific route target, which
	// RFC5701 Section 2 encodes as 20 octets, has to go to the attribute
	// RFC5701 Section 3 defines for it. Mixing them into one attribute made
	// its length stop being a multiple of 8.
	newAction := func(option string, comms ...string) (*ExtCommunityAction, error) {
		return NewExtCommunityAction(oc.SetExtCommunity{
			Options: option,
			SetExtCommunityMethod: oc.SetExtCommunityMethod{
				CommunitiesList: comms,
			},
		})
	}
	newPath := func() *Path {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
		return NewPath(bgp.RF_IPv4_UC, &PeerInfo{AS: 65001}, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}, time.Now(), false)
	}

	for _, comm := range []string{"rt:65001:200", "rt:10.0.0.1:300", "soo:65001:200", "encap:vxlan", "valid"} {
		a, err := newAction("add", comm)
		require.NoError(t, err, comm)
		assert.Len(t, a.list8, 1, comm)
		assert.Empty(t, a.list6, comm)
	}

	a, err := newAction("add", "rt:65001:200", "rt:2001:db8::1:100", "rt:10.0.0.1:300")
	require.NoError(t, err)
	require.Len(t, a.list8, 2)
	require.Len(t, a.list6, 1)

	path, err := a.Apply(newPath(), nil)
	require.NoError(t, err)

	ext := path.getPathAttr(bgp.BGP_ATTR_TYPE_EXTENDED_COMMUNITIES)
	require.NotNil(t, ext)
	buf, err := ext.Serialize()
	require.NoError(t, err)
	assert.Zero(t, (len(buf)-3)%bgp.ExtendedCommunityLen)

	ip6 := path.getPathAttr(bgp.BGP_ATTR_TYPE_IP6_EXTENDED_COMMUNITIES)
	require.NotNil(t, ip6)
	buf, err = ip6.Serialize()
	require.NoError(t, err)
	assert.Zero(t, (len(buf)-3)%bgp.IP6ExtendedCommunityLen)
	assert.Equal(t, "2001:db8::1:100", path.GetIP6ExtCommunities()[0].String())
}

func TestExtCommunityActionRemoveIgnoresTransitivity(t *testing.T) {
	// Only the configured patterns decide what is removed. A
	// non-transitive community is kept when no pattern matches it, and
	// removed when one does.
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, true)
	ntRT := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, false)
	soo := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 65001, 200, false)
	other := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 300, true)
	lb := &bgp.LinkBandwidthExtended{AS: 65001, Bandwidth: 100}

	for _, tt := range []struct {
		name   string
		remove string
		in     []bgp.ExtendedCommunityInterface
		want   []bgp.ExtendedCommunityInterface
	}{
		{
			name:   "absent route target",
			remove: "rt:65001:400",
			in:     []bgp.ExtendedCommunityInterface{rt, soo, other},
			want:   []bgp.ExtendedCommunityInterface{rt, soo, other},
		},
		{
			name:   "present route target",
			remove: "rt:65001:100",
			in:     []bgp.ExtendedCommunityInterface{rt, soo, other},
			want:   []bgp.ExtendedCommunityInterface{soo, other},
		},
		{
			name:   "non-transitive route target",
			remove: "rt:65001:100",
			in:     []bgp.ExtendedCommunityInterface{ntRT, soo, other},
			want:   []bgp.ExtendedCommunityInterface{soo, other},
		},
		{
			name:   "non-transitive link bandwidth",
			remove: "lb:65001:100",
			in:     []bgp.ExtendedCommunityInterface{rt, lb},
			want:   []bgp.ExtendedCommunityInterface{rt},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := NewExtCommunityAction(oc.SetExtCommunity{
				Options: "remove",
				SetExtCommunityMethod: oc.SetExtCommunityMethod{
					CommunitiesList: []string{tt.remove},
				},
			})
			require.NoError(t, err)
			attr := bgp.NewPathAttributeExtendedCommunities(tt.in)
			path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false, []bgp.PathAttributeInterface{attr}, time.Time{}, false)
			got, err := a.Apply(path, nil)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.GetExtCommunities())
		})
	}
}

func TestParseExtCommunityRegexpIPv6(t *testing.T) {
	comm := func(addr string, localAdmin uint16) string {
		ec, err := bgp.NewIPv6AddressSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, netip.MustParseAddr(addr), localAdmin, true)
		require.NoError(t, err)
		return ec.String()
	}

	for _, tt := range []struct {
		pattern string
		comm    string
		want    bool
	}{
		{"rt:2001:db8::1:100", comm("2001:db8::1", 100), true},
		{"rt:2001:db8::1:100", comm("2001:db8::1", 1000), false},
		{"rt:2001:db8::1:100", comm("2001:db8::1:1", 100), false},
		{"soo:2001:db8::1:100", comm("2001:db8::1", 1000), false},
		// The other notations of the same address.
		{"rt:2001:DB8:0::1:100", comm("2001:db8::1", 100), true},
		{"rt:2001:db8:0:0:0:0:0:1:100", comm("2001:db8::1", 100), true},
		{"rt:2001:db8:::100", comm("2001:db8::", 100), true},
		{"rt:::1:100", comm("::1", 100), true},
		{"rt:::1:100", comm("2001:db8::1", 100), false},
		{"rt:::ffff:10.0.0.1:100", comm("::ffff:10.0.0.1", 100), true},
		// The value is a regexp.
		{"rt:2001:.*", comm("2001:db8::1", 100), true},
		{"rt:^2001:db8::1:100$", comm("2001:db8::1", 100), true},
		{"rt:^2001:db8::1:100$", comm("2001:db8::1", 1000), false},
		{"rt:2001:db8::1:10[0-9]", comm("2001:db8::1", 105), true},
	} {
		_, exp, err := ParseExtCommunityRegexp(tt.pattern)
		require.NoError(t, err, tt.pattern)
		assert.Equal(t, tt.want, exp.MatchString(tt.comm), "%s %s", tt.pattern, tt.comm)
	}

	_, _, err := ParseExtCommunityRegexp("rt:2001:db8::1:65536")
	require.Error(t, err)

	// The string form of a parsed pattern is parsed to the same pattern.
	_, exp, err := ParseExtCommunityRegexp("rt:2001:DB8::1:100")
	require.NoError(t, err)
	_, again, err := ParseExtCommunityRegexp("rt:" + exp.String())
	require.NoError(t, err)
	assert.Equal(t, exp.String(), again.String())
}

func TestExtCommunityMatchersIPv6(t *testing.T) {
	// A pattern compiled for a two-octet AS must still match an IPv6 address
	// specific community as the plain regexp does.
	newComm := func(subtype bgp.ExtendedCommunityAttrSubType, addr string) bgp.ExtendedCommunityInterface {
		ec, err := bgp.NewIPv6AddressSpecificExtended(subtype, netip.MustParseAddr(addr), 100, true)
		require.NoError(t, err)
		return ec
	}
	rt := newComm(bgp.EC_SUBTYPE_ROUTE_TARGET, "2001:db8::1")

	for _, tt := range []struct {
		pattern string
		comm    bgp.ExtendedCommunityInterface
		mode    extCommunityMatchMode
		want    bool
	}{
		{"rt:^2001:.*$", rt, extCommMatchASOnly, true},
		{"rt:^2001:.*$", newComm(bgp.EC_SUBTYPE_ROUTE_TARGET, "2002:db8::1"), extCommMatchASOnly, false},
		{"rt:^2001:.*$", newComm(bgp.EC_SUBTYPE_ROUTE_ORIGIN, "2001:db8::1"), extCommMatchASOnly, false},
		{`rt:^2001:\d+$`, rt, extCommMatchASOnly, false},
		{"rt:2001:100", rt, extCommMatchExact, false},
		{"rt:^2001:(100|200)$", rt, extCommMatchASBitmap, false},
		{`rt:^\d+:100$`, rt, extCommMatchLocalBitmap, false},
		{"rt:2001:db8::1:100", rt, extCommMatchRegexp, true},
	} {
		subtype, re, err := ParseExtCommunityRegexp(tt.pattern)
		require.NoError(t, err, tt.pattern)
		ms := newExtCommunityMatchers([]*regexp.Regexp{re}, []bgp.ExtendedCommunityAttrSubType{subtype})
		require.Equal(t, tt.mode, ms.matchers[0].mode, tt.pattern)

		var s string
		assert.Equal(t, tt.want, ms.matchers[0].matchesExtCommunity(tt.comm, &s), "matcher: %s %s", tt.pattern, tt.comm)
		assert.Equal(t, tt.want, ms.matchAny(tt.comm), "matchAny: %s %s", tt.pattern, tt.comm)
	}
}

func TestExtCommunityConditionAndRemoveMatchSame(t *testing.T) {
	// The condition and the remove action must match the same communities as
	// the plain regexp does, whichever matcher the pattern is compiled to.
	comms := []bgp.ExtendedCommunityInterface{
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, true),
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 1000, true),
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 70000, true),
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65002, 100, false),
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 65001, 100, true),
		bgp.NewFourOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, true),
		bgp.NewFourOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65536, 100, true),
		&bgp.IPv4AddressSpecificExtended{SubType: bgp.EC_SUBTYPE_ROUTE_TARGET, IPv4: netip.MustParseAddr("10.0.0.1"), LocalAdmin: 100, IsTransitive: true},
		&bgp.LinkBandwidthExtended{AS: 65001, Bandwidth: 100},
		bgp.NewEncapExtended(bgp.TUNNEL_TYPE_VXLAN),
	}

	for _, patterns := range [][]string{
		{"rt:65001:100"},
		{"rt:65001:70000"},
		{"rt:65536:100"},
		{"rt:10.0.0.1:100"},
		{`rt:^65001:\d+$`},
		{"rt:^65001:.*$"},
		{"rt:^65001:(100|200)$"},
		{`rt:^\d+:100$`},
		{"rt:^.*:100$"},
		{"rt:.*"},
		{"soo:65001:100"},
		{"lb:^65001:.*$"},
		{"encap:VXLAN"},
		{"rt:65003:100"},
		// All the patterns are in the index.
		{"rt:65001:100", "soo:^65001:.*$"},
		// One of the patterns needs the regexp.
		{"rt:65001:100", "rt:^10\\..*$"},
	} {
		t.Run(strings.Join(patterns, ","), func(t *testing.T) {
			set, err := NewExtCommunitySet(oc.ExtCommunitySet{
				ExtCommunitySetName: "ec",
				ExtCommunityList:    patterns,
			})
			require.NoError(t, err)
			cond := &ExtCommunityCondition{set: set, option: MATCH_OPTION_ANY}
			invert := &ExtCommunityCondition{set: set, option: MATCH_OPTION_INVERT}
			action, err := NewExtCommunityAction(oc.SetExtCommunity{
				Options: "remove",
				SetExtCommunityMethod: oc.SetExtCommunityMethod{
					CommunitiesList: patterns,
				},
			})
			require.NoError(t, err)

			for _, comm := range comms {
				want := false
				for i, re := range set.list {
					if subTypeEqual(comm, set.subtypeList[i]) && re.MatchString(comm.String()) {
						want = true
					}
				}
				path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false, []bgp.PathAttributeInterface{
					bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{comm}),
				}, time.Time{}, false)
				assert.Equal(t, want, cond.Evaluate(path, nil), "any: %T %s", comm, comm)
				assert.Equal(t, !want, invert.Evaluate(path, nil), "invert: %T %s", comm, comm)

				path, err = action.Apply(path, nil)
				require.NoError(t, err)
				assert.Equal(t, want, len(path.GetExtCommunities()) == 0, "remove: %T %s", comm, comm)
			}
		})
	}
}

func TestExtCommunityActionReplaceKeepsAttributesSeparate(t *testing.T) {
	// Each list replaces only its own attribute. Replacing with 8-octet
	// communities alone must not leave a stale IPv6 attribute behind, and
	// vice versa.
	newPath := func() *Path {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
		path := NewPath(bgp.RF_IPv4_UC, &PeerInfo{AS: 65001}, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}, time.Now(), false)
		a, err := NewExtCommunityAction(oc.SetExtCommunity{
			Options: "add",
			SetExtCommunityMethod: oc.SetExtCommunityMethod{
				CommunitiesList: []string{"rt:65001:200", "rt:2001:db8::1:100"},
			},
		})
		require.NoError(t, err)
		path, err = a.Apply(path, nil)
		require.NoError(t, err)
		return path
	}

	replace := func(path *Path, comms ...string) *Path {
		a, err := NewExtCommunityAction(oc.SetExtCommunity{
			Options: "replace",
			SetExtCommunityMethod: oc.SetExtCommunityMethod{
				CommunitiesList: comms,
			},
		})
		require.NoError(t, err)
		path, err = a.Apply(path, nil)
		require.NoError(t, err)
		return path
	}

	// Replacing with only an 8-octet community clears the IPv6 attribute.
	path := replace(newPath(), "rt:65002:300")
	assert.Equal(t, "65002:300", path.GetExtCommunities()[0].String())
	assert.Empty(t, path.GetIP6ExtCommunities())

	// Replacing with only a 20-octet community clears the 8-octet attribute.
	path = replace(newPath(), "rt:2001:db8::2:200")
	assert.Empty(t, path.GetExtCommunities())
	assert.Equal(t, "2001:db8::2:200", path.GetIP6ExtCommunities()[0].String())
}

func TestExtCommunityActionConfigRoundTrip(t *testing.T) {
	// Splitting the communities by attribute must not disturb the
	// configuration view: ToConfig indexes subtypeList by the position in
	// list, so list has to stay whole and in configuration order. Were it
	// partitioned, the subtype prefixes would be taken from the wrong
	// entries and "soo:" would come back as "rt:".
	in := []string{"rt:65001:200", "rt:2001:db8::1:100", "soo:10.0.0.1:300", "valid"}
	newAction := func(comms []string) (*ExtCommunityAction, error) {
		return NewExtCommunityAction(oc.SetExtCommunity{
			Options: "add",
			SetExtCommunityMethod: oc.SetExtCommunityMethod{
				CommunitiesList: comms,
			},
		})
	}

	a, err := newAction(in)
	require.NoError(t, err)
	require.Len(t, a.list, len(in))
	require.Len(t, a.list8, 3)
	require.Len(t, a.list6, 1)

	out := a.ToConfig().SetExtCommunityMethod.CommunitiesList
	assert.Equal(t, in, out)
	assert.Equal(t, "add["+strings.Join(in, ", ")+"]", a.String())

	b, err := newAction(out)
	require.NoError(t, err)
	assert.Equal(t, a.list8, b.list8)
	assert.Equal(t, a.list6, b.list6)
}

func TestExtCommunitySetRemoveKeepsOtherSubtypes(t *testing.T) {
	newSet := func(comms ...string) *ExtCommunitySet {
		s, err := NewExtCommunitySet(oc.ExtCommunitySet{
			ExtCommunitySetName: "ec",
			ExtCommunityList:    comms,
		})
		require.NoError(t, err)
		return s
	}
	path := func(subtype bgp.ExtendedCommunityAttrSubType, admin uint32) *Path {
		return NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{
				bgp.NewTwoOctetAsSpecificExtended(subtype, 65001, admin, true),
			}),
		}, time.Now(), false)
	}

	s := newSet("rt:65001:100", "soo:65001:100", "rt:65001:200")
	c := &ExtCommunityCondition{set: s, option: MATCH_OPTION_ANY}

	// The value is the same as in the rt entry. Only the soo entry goes.
	require.NoError(t, s.Remove(newSet("soo:65001:100")))
	assert.Equal(t, []string{"rt:^65001:100$", "rt:^65001:200$"}, s.List())
	assert.True(t, c.Evaluate(path(bgp.EC_SUBTYPE_ROUTE_TARGET, 100), nil))
	assert.True(t, c.Evaluate(path(bgp.EC_SUBTYPE_ROUTE_TARGET, 200), nil))
	assert.False(t, c.Evaluate(path(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 100), nil))

	// An entry that is not in the set removes nothing.
	require.NoError(t, s.Remove(newSet("soo:65001:200")))
	assert.Equal(t, []string{"rt:^65001:100$", "rt:^65001:200$"}, s.List())

	require.NoError(t, s.Remove(newSet("rt:65001:100", "soo:65001:200")))
	assert.Equal(t, []string{"rt:^65001:200$"}, s.List())
	assert.False(t, c.Evaluate(path(bgp.EC_SUBTYPE_ROUTE_TARGET, 100), nil))
}

func TestExtCommunityConditionEvaluate(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam1 := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(1, []uint16{65001, 65010, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam1)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	eComAsSpecific1 := &bgp.TwoOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65001,
		LocalAdmin:   200,
		IsTransitive: true,
	}
	eComIpPrefix1 := &bgp.IPv4AddressSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		IPv4:         netip.MustParseAddr("10.0.0.1"),
		LocalAdmin:   300,
		IsTransitive: true,
	}
	eComAs4Specific1 := &bgp.FourOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65030000,
		LocalAdmin:   200,
		IsTransitive: true,
	}
	eComAsSpecific2 := &bgp.TwoOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65002,
		LocalAdmin:   200,
		IsTransitive: false,
	}
	eComIpPrefix2 := &bgp.IPv4AddressSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		IPv4:         netip.MustParseAddr("10.0.0.2"),
		LocalAdmin:   300,
		IsTransitive: false,
	}
	eComAs4Specific2 := &bgp.FourOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65030001,
		LocalAdmin:   200,
		IsTransitive: false,
	}
	eComAsSpecific3 := &bgp.TwoOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_ORIGIN,
		AS:           65010,
		LocalAdmin:   300,
		IsTransitive: true,
	}
	eComIpPrefix3 := &bgp.IPv4AddressSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_ORIGIN,
		IPv4:         netip.MustParseAddr("10.0.10.10"),
		LocalAdmin:   400,
		IsTransitive: true,
	}
	eComAs4Specific3 := &bgp.FourOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65030002,
		LocalAdmin:   500,
		IsTransitive: true,
	}
	ec := []bgp.ExtendedCommunityInterface{
		eComAsSpecific1, eComIpPrefix1, eComAs4Specific1, eComAsSpecific2,
		eComIpPrefix2, eComAs4Specific2, eComAsSpecific3, eComIpPrefix3, eComAs4Specific3,
	}
	extCommunities := bgp.NewPathAttributeExtendedCommunities(ec)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, extCommunities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg1 := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg1.Body.(*bgp.BGPUpdate))
	path1 := ProcessMessage(updateMsg1, peer, time.Now(), false)[0]

	convUintStr := func(as uint32) string {
		upper := strconv.FormatUint(uint64(as&0xFFFF0000>>16), 10)
		lower := strconv.FormatUint(uint64(as&0x0000FFFF), 10)
		str := fmt.Sprintf("%s.%s", upper, lower)
		return str
	}

	// create match condition
	ecomSet1 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet1",
		ExtCommunityList:    []string{"RT:65001:200"},
	}
	ecomSet2 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet2",
		ExtCommunityList:    []string{"RT:10.0.0.1:300"},
	}
	ecomSet3 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet3",
		ExtCommunityList:    []string{fmt.Sprintf("RT:%s:200", convUintStr(65030000))},
	}
	ecomSet4 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet4",
		ExtCommunityList:    []string{"RT:65002:200"},
	}
	ecomSet5 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet5",
		ExtCommunityList:    []string{"RT:10.0.0.2:300"},
	}
	ecomSet6 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet6",
		ExtCommunityList:    []string{fmt.Sprintf("RT:%s:200", convUintStr(65030001))},
	}
	ecomSet7 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet7",
		ExtCommunityList:    []string{"SoO:65010:300"},
	}
	ecomSet8 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet8",
		ExtCommunityList:    []string{"SoO:10.0.10.10:[0-9]+"},
	}
	ecomSet9 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet9",
		ExtCommunityList:    []string{"RT:[0-9]+:[0-9]+"},
	}
	ecomSet10 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet10",
		ExtCommunityList:    []string{"RT:.+:\\d00", "SoO:.+:\\d00"},
	}
	ecomSet11 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet11",
		ExtCommunityList:    []string{"RT:65001:2", "SoO:11.0.10.10:[0-9]+"},
	}
	ecomSet12 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet12",
		ExtCommunityList:    []string{"LB:65001:125000"},
	}
	ecomSet13 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet13",
		ExtCommunityList:    []string{"RT:65001:200", "SoO:65010:300"},
	}
	ecomSet14 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet14",
		ExtCommunityList:    []string{"RT:65001:200", "RT:99999:999"},
	}
	ecomSet15 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet15",
		ExtCommunityList:    []string{"RT:65001:200"},
	}

	m := make(map[string]DefinedSet)
	for _, c := range []oc.ExtCommunitySet{
		ecomSet1, ecomSet2, ecomSet3, ecomSet4, ecomSet5, ecomSet6, ecomSet7,
		ecomSet8, ecomSet9, ecomSet10, ecomSet11, ecomSet12,
		ecomSet13, ecomSet14, ecomSet15,
	} {
		s, _ := NewExtCommunitySet(c)
		m[s.Name()] = s
	}

	createExtCommunityC := func(name string, option oc.MatchSetOptionsType) *ExtCommunityCondition {
		matchSet := oc.MatchExtCommunitySet{}
		matchSet.ExtCommunitySet = name
		matchSet.MatchSetOptions = option
		c, _ := NewExtCommunityCondition(matchSet)
		if v, ok := m[name]; ok {
			c.set = v.(*ExtCommunitySet)
		}

		return c
	}

	p1 := createExtCommunityC("ecomSet1", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p2 := createExtCommunityC("ecomSet2", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p3 := createExtCommunityC("ecomSet3", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p4 := createExtCommunityC("ecomSet4", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p5 := createExtCommunityC("ecomSet5", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p6 := createExtCommunityC("ecomSet6", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p7 := createExtCommunityC("ecomSet7", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p8 := createExtCommunityC("ecomSet8", oc.MATCH_SET_OPTIONS_TYPE_ANY)
	p9 := createExtCommunityC("ecomSet9", oc.MATCH_SET_OPTIONS_TYPE_ANY)

	// ALL case
	p10 := createExtCommunityC("ecomSet10", oc.MATCH_SET_OPTIONS_TYPE_ALL)
	p13 := createExtCommunityC("ecomSet13", oc.MATCH_SET_OPTIONS_TYPE_ALL)
	p14 := createExtCommunityC("ecomSet14", oc.MATCH_SET_OPTIONS_TYPE_ALL)

	// INVERT case
	p11 := createExtCommunityC("ecomSet11", oc.MATCH_SET_OPTIONS_TYPE_INVERT)
	p15 := createExtCommunityC("ecomSet15", oc.MATCH_SET_OPTIONS_TYPE_INVERT)

	// test
	assert.Equal(t, true, p1.Evaluate(path1, nil))
	assert.Equal(t, true, p2.Evaluate(path1, nil))
	assert.Equal(t, true, p3.Evaluate(path1, nil))
	// The communities that p4, p5 and p6 match have the T bit set. The
	// condition does not look at the T bit.
	assert.Equal(t, true, p4.Evaluate(path1, nil))
	assert.Equal(t, true, p5.Evaluate(path1, nil))
	assert.Equal(t, true, p6.Evaluate(path1, nil))
	assert.Equal(t, true, p7.Evaluate(path1, nil))
	assert.Equal(t, true, p8.Evaluate(path1, nil))
	assert.Equal(t, true, p9.Evaluate(path1, nil))
	assert.Equal(t, true, p10.Evaluate(path1, nil))
	assert.Equal(t, true, p11.Evaluate(path1, nil))
	assert.Equal(t, true, p13.Evaluate(path1, nil))
	assert.Equal(t, false, p14.Evaluate(path1, nil))
	assert.Equal(t, false, p15.Evaluate(path1, nil))
}

func TestExtCommunityDottedValueIsLiteral(t *testing.T) {
	// A four-octet AS specific community is shown as asdot, so RT:1.0:100
	// is the route target of AS 65536. The dot must not match RT:100:100.
	as2 := &bgp.TwoOctetAsSpecificExtended{SubType: bgp.EC_SUBTYPE_ROUTE_TARGET, AS: 100, LocalAdmin: 100, IsTransitive: true}
	as4 := &bgp.FourOctetAsSpecificExtended{SubType: bgp.EC_SUBTYPE_ROUTE_TARGET, AS: 65536, LocalAdmin: 100, IsTransitive: true}
	newPath := func(ec bgp.ExtendedCommunityInterface) *Path {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{ec}),
		}
		return NewPath(bgp.RF_IPv4_UC, &PeerInfo{AS: 65001}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	}

	s, err := NewExtCommunitySet(oc.ExtCommunitySet{
		ExtCommunitySetName: "asdot",
		ExtCommunityList:    []string{"RT:1.0:100"},
	})
	require.NoError(t, err)
	c, err := NewExtCommunityCondition(oc.MatchExtCommunitySet{
		ExtCommunitySet: "asdot",
		MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY,
	})
	require.NoError(t, err)
	c.set = s
	assert.True(t, c.Evaluate(newPath(as4), nil))
	assert.False(t, c.Evaluate(newPath(as2), nil))

	a, err := NewExtCommunityAction(oc.SetExtCommunity{
		Options:               "remove",
		SetExtCommunityMethod: oc.SetExtCommunityMethod{CommunitiesList: []string{"RT:1.0:100"}},
	})
	require.NoError(t, err)
	p, err := a.Apply(newPath(as2), nil)
	require.NoError(t, err)
	assert.Equal(t, []bgp.ExtendedCommunityInterface{as2}, p.GetExtCommunities())
}

func TestExtCommunityAsplainLiteral(t *testing.T) {
	// RT:65536:100 creates a four-octet AS specific community, which is
	// shown as 1.0:100. A set entry and a remove action written in asplain
	// must match it.
	as4 := &bgp.FourOctetAsSpecificExtended{SubType: bgp.EC_SUBTYPE_ROUTE_TARGET, AS: 65536, LocalAdmin: 100, IsTransitive: true}
	created, err := ParseExtCommunity("RT:65536:100")
	require.NoError(t, err)
	require.Equal(t, as4, created)

	newPath := func(ec bgp.ExtendedCommunityInterface) *Path {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{ec}),
		}
		return NewPath(bgp.RF_IPv4_UC, &PeerInfo{AS: 65001}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	}

	s, err := NewExtCommunitySet(oc.ExtCommunitySet{
		ExtCommunitySetName: "asplain",
		ExtCommunityList:    []string{"RT:65536:100"},
	})
	require.NoError(t, err)
	c, err := NewExtCommunityCondition(oc.MatchExtCommunitySet{
		ExtCommunitySet: "asplain",
		MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY,
	})
	require.NoError(t, err)
	c.set = s
	assert.True(t, c.Evaluate(newPath(as4), nil))

	a, err := NewExtCommunityAction(oc.SetExtCommunity{
		Options:               "remove",
		SetExtCommunityMethod: oc.SetExtCommunityMethod{CommunitiesList: []string{"RT:65536:100"}},
	})
	require.NoError(t, err)
	p, err := a.Apply(newPath(as4), nil)
	require.NoError(t, err)
	assert.Empty(t, p.GetExtCommunities())
}

func TestParseExtCommunityRegexpLiteral(t *testing.T) {
	for _, tt := range []struct {
		arg  string
		want string
	}{
		{"rt:65001:100", "^65001:100$"},
		{"rt:100:70000", "^100:70000$"},
		{"rt:065001:100", "^65001:100$"},
		{"rt:65536:100", `^1\.0:100$`},
		{"rt:1.0:100", `^1\.0:100$`},
		{"rt:0.100:100", `^0\.100:100$`},
		{"soo:10.0.0.1:300", `^10\.0\.0\.1:300$`},
		// Not literal values: compiled as before.
		{"rt:^65001:100$", "^65001:100$"},
		{"rt:6[0-9]+:[0-9]+", "6[0-9]+:[0-9]+"},
		{"rt:1+0:100", "1+0:100"},
		{"lb:65001:125000", "^65001:125000$"},
	} {
		_, exp, err := ParseExtCommunityRegexp(tt.arg)
		require.NoError(t, err, tt.arg)
		assert.Equal(t, tt.want, exp.String(), tt.arg)
	}

	for _, arg := range []string{
		"rt:65536:70000",
		"rt:4294967296:100",
		"rt:70000.0:100",
		"rt:1.2.3:100",
		"rt:256.0.0.1:100",
		"soo:10.0.0.1:70000",
	} {
		_, _, err := ParseExtCommunityRegexp(arg)
		assert.Error(t, err, arg)
	}
}

func TestExtCommunityLinkBandwidthCondition(t *testing.T) {
	// A received Link Bandwidth community is a LinkBandwidthExtended, not
	// a TwoOctetAsSpecificExtended. Every lb: pattern must match it.
	newPath := func(ec bgp.ExtendedCommunityInterface) *Path {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{ec}),
		}
		return NewPath(bgp.RF_IPv4_UC, &PeerInfo{AS: 65001}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	}
	transitive := newPath(&bgp.LinkBandwidthExtended{AS: 65001, Bandwidth: 125000, IsTransitive: true})
	nonTransitive := newPath(&bgp.LinkBandwidthExtended{AS: 65001, Bandwidth: 125000})

	for _, tt := range []struct {
		pattern string
		want    bool
	}{
		{"lb:65001:125000", true},
		{"lb:^65001:125000$", true},
		{`lb:^65001:\d+$`, true},
		{"lb:^65001:.*$", true},
		{"lb:65001:125.*", true},
		{"lb:65001:1", false},
		{"lb:^65002:.*$", false},
	} {
		s, err := NewExtCommunitySet(oc.ExtCommunitySet{
			ExtCommunitySetName: "lb",
			ExtCommunityList:    []string{tt.pattern},
		})
		require.NoError(t, err)
		for _, opt := range []oc.MatchSetOptionsType{oc.MATCH_SET_OPTIONS_TYPE_ANY, oc.MATCH_SET_OPTIONS_TYPE_ALL} {
			c, err := NewExtCommunityCondition(oc.MatchExtCommunitySet{
				ExtCommunitySet: "lb",
				MatchSetOptions: opt,
			})
			require.NoError(t, err)
			c.set = s
			assert.Equal(t, tt.want, c.Evaluate(transitive, nil), "%s %s", tt.pattern, opt)
			// The condition does not look at the T bit.
			assert.Equal(t, tt.want, c.Evaluate(nonTransitive, nil), "%s %s", tt.pattern, opt)
		}
	}
}

func TestExtCommunityConditionIgnoresTransitivity(t *testing.T) {
	// A pattern matches a community with the T bit set in the same way as
	// one without it. The ANY and INVERT options use the index for a
	// two-octet AS specific community, and ALL uses the matcher loop, so
	// all three are checked.
	newPath := func(ec bgp.ExtendedCommunityInterface) *Path {
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{ec}),
		}
		return NewPath(bgp.RF_IPv4_UC, &PeerInfo{AS: 65001}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	}

	for _, tt := range []struct {
		name    string
		pattern string
		ec      bgp.ExtendedCommunityInterface
		want    bool
	}{
		{
			name:    "two-octet AS exact",
			pattern: "rt:65001:100",
			ec:      bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, false),
			want:    true,
		},
		{
			name:    "two-octet AS regexp",
			pattern: "rt:^65001:.*$",
			ec:      bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, false),
			want:    true,
		},
		{
			name:    "two-octet AS no match",
			pattern: "rt:65001:200",
			ec:      bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 100, false),
			want:    false,
		},
		{
			name:    "four-octet AS",
			pattern: "rt:4200000001:100",
			ec:      bgp.NewFourOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 4200000001, 100, false),
			want:    true,
		},
		{
			name:    "ipv4 address",
			pattern: "rt:10.0.0.1:100",
			ec:      mustIPv4AddressSpecificExtended(t, "10.0.0.1", 100, false),
			want:    true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ecType, _ := tt.ec.GetTypes()
			require.NotZero(t, ecType&0x40, "the community must have the T bit set")
			path := newPath(tt.ec)
			s, err := NewExtCommunitySet(oc.ExtCommunitySet{
				ExtCommunitySetName: "ecs",
				ExtCommunityList:    []string{tt.pattern},
			})
			require.NoError(t, err)
			for _, opt := range []oc.MatchSetOptionsType{oc.MATCH_SET_OPTIONS_TYPE_ANY, oc.MATCH_SET_OPTIONS_TYPE_ALL, oc.MATCH_SET_OPTIONS_TYPE_INVERT} {
				c, err := NewExtCommunityCondition(oc.MatchExtCommunitySet{
					ExtCommunitySet: "ecs",
					MatchSetOptions: opt,
				})
				require.NoError(t, err)
				c.set = s
				want := tt.want
				if opt == oc.MATCH_SET_OPTIONS_TYPE_INVERT {
					want = !want
				}
				assert.Equal(t, want, c.Evaluate(path, nil), "%s", opt)
			}
		})
	}
}

func mustIPv4AddressSpecificExtended(t *testing.T, addr string, localAdmin uint16, isTransitive bool) bgp.ExtendedCommunityInterface {
	t.Helper()
	ec, err := bgp.NewIPv4AddressSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, netip.MustParseAddr(addr), localAdmin, isTransitive)
	require.NoError(t, err)
	return ec
}

func TestExtCommunityConditionEvaluateWithOtherCondition(t *testing.T) {
	// setup
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.2.1.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAsPathParam(1, []uint16{65001, 65000, 65004, 65005}),
		bgp.NewAsPathParam(2, []uint16{65001, 65000, 65004, 65004, 65005}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.2.1.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)
	eComAsSpecific1 := &bgp.TwoOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65001,
		LocalAdmin:   200,
		IsTransitive: true,
	}
	eComIpPrefix1 := &bgp.IPv4AddressSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		IPv4:         netip.MustParseAddr("10.0.0.1"),
		LocalAdmin:   300,
		IsTransitive: true,
	}
	eComAs4Specific1 := &bgp.FourOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65030000,
		LocalAdmin:   200,
		IsTransitive: true,
	}
	eComAsSpecific2 := &bgp.TwoOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65002,
		LocalAdmin:   200,
		IsTransitive: false,
	}
	eComIpPrefix2 := &bgp.IPv4AddressSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		IPv4:         netip.MustParseAddr("10.0.0.2"),
		LocalAdmin:   300,
		IsTransitive: false,
	}
	eComAs4Specific2 := &bgp.FourOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65030001,
		LocalAdmin:   200,
		IsTransitive: false,
	}
	eComAsSpecific3 := &bgp.TwoOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_ORIGIN,
		AS:           65010,
		LocalAdmin:   300,
		IsTransitive: true,
	}
	eComIpPrefix3 := &bgp.IPv4AddressSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_ORIGIN,
		IPv4:         netip.MustParseAddr("10.0.10.10"),
		LocalAdmin:   400,
		IsTransitive: true,
	}
	eComAs4Specific3 := &bgp.FourOctetAsSpecificExtended{
		SubType:      bgp.EC_SUBTYPE_ROUTE_TARGET,
		AS:           65030002,
		LocalAdmin:   500,
		IsTransitive: true,
	}
	ec := []bgp.ExtendedCommunityInterface{
		eComAsSpecific1, eComIpPrefix1, eComAs4Specific1, eComAsSpecific2,
		eComIpPrefix2, eComAs4Specific2, eComAsSpecific3, eComIpPrefix3, eComAs4Specific3,
	}
	extCommunities := bgp.NewPathAttributeExtendedCommunities(ec)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med, extCommunities}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	UpdatePathAttrs4ByteAs(logger, updateMsg.Body.(*bgp.BGPUpdate))
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	asPathSet := oc.AsPathSet{
		AsPathSetName: "asset1",
		AsPathList:    []string{"65005$"},
	}

	ecomSet1 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet1",
		ExtCommunityList:    []string{"RT:65001:201"},
	}
	ecomSet2 := oc.ExtCommunitySet{
		ExtCommunitySetName: "ecomSet2",
		ExtCommunityList:    []string{"RT:[0-9]+:[0-9]+"},
	}

	ps := createPrefixSet("ps1", "10.10.1.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.2.1.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}
	ds.BgpDefinedSets.AsPathSets = []oc.AsPathSet{asPathSet}
	ds.BgpDefinedSets.ExtCommunitySets = []oc.ExtCommunitySet{ecomSet1, ecomSet2}

	s1 := createStatement("statement1", "ps1", "ns1", false)
	s1.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"
	s1.Conditions.BgpConditions.MatchExtCommunitySet.ExtCommunitySet = "ecomSet1"

	s2 := createStatement("statement2", "ps1", "ns1", false)
	s2.Conditions.BgpConditions.MatchAsPathSet.AsPathSet = "asset1"
	s2.Conditions.BgpConditions.MatchExtCommunitySet.ExtCommunitySet = "ecomSet2"

	pd1 := createPolicyDefinition("pd1", s1)
	pd2 := createPolicyDefinition("pd2", s2)
	pl := createRoutingPolicy(ds, pd1, pd2)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType)
	assert.Equal(t, newPath, path)

	p = r.policyMap["pd2"]
	pType, newPath = p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_REJECT, pType)
	assert.Equal(t, newPath, path)
}

func TestPolicyMatchAndReplaceMed(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(100)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	m := "200"
	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetMed = oc.BgpSetMedType(m)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)

	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)
	v, err := newPath.GetMed()
	assert.NoError(t, err)
	newMed := fmt.Sprintf("%d", v)
	assert.Equal(t, m, newMed)
}

func TestPolicyMatchAndAddingMed(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(100)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	m := "+200"
	ma := "300"
	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetMed = oc.BgpSetMedType(m)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]
	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)

	v, err := newPath.GetMed()
	assert.NoError(t, err)
	newMed := fmt.Sprintf("%d", v)
	assert.Equal(t, ma, newMed)
}

func TestPolicyMatchAndAddingMedOverFlow(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(1)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	m := fmt.Sprintf("+%d", uint32(math.MaxUint32))
	ma := "1"

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetMed = oc.BgpSetMedType(m)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)

	v, err := newPath.GetMed()
	assert.NoError(t, err)
	newMed := fmt.Sprintf("%d", v)
	assert.Equal(t, ma, newMed)
}

func TestPolicyMatchAndSubtractMed(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(100)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	m := "-50"
	ma := "50"

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetMed = oc.BgpSetMedType(m)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)

	v, err := newPath.GetMed()
	assert.NoError(t, err)
	newMed := fmt.Sprintf("%d", v)
	assert.Equal(t, ma, newMed)
}

func TestPolicyMatchAndSubtractMedUnderFlow(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(100)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	m := "-101"
	ma := "100"

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetMed = oc.BgpSetMedType(m)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)

	v, err := newPath.GetMed()
	assert.NoError(t, err)
	newMed := fmt.Sprintf("%d", v)
	assert.Equal(t, ma, newMed)
}

func TestPolicyMatchWhenPathHaveNotMed(t *testing.T) {
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]
	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	m := "-50"
	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetMed = oc.BgpSetMedType(m)

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(t, err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(t, newPath)

	_, err = newPath.GetMed()
	assert.NotNil(t, err)
}

func TestPolicyAsPathPrepend(t *testing.T) {
	assert := assert.New(t)

	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001, 65000})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})

	body := updateMsg.Body.(*bgp.BGPUpdate)
	UpdatePathAttrs4ByteAs(logger, body)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetAsPathPrepend.As = "65002"
	s.Actions.BgpActions.SetAsPathPrepend.RepeatN = 10

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(newPath)
	assert.Equal([]uint32{65002, 65002, 65002, 65002, 65002, 65002, 65002, 65002, 65002, 65002, 65001, 65000}, newPath.GetAsSeqList())
}

func TestPolicyAsPathPrependLastAs(t *testing.T) {
	assert := assert.New(t)
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65002, 65001, 65000})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})

	body := updateMsg.Body.(*bgp.BGPUpdate)
	UpdatePathAttrs4ByteAs(logger, body)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetAsPathPrepend.As = "last-as"
	s.Actions.BgpActions.SetAsPathPrepend.RepeatN = 5

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(err)
	p := r.policyMap["pd1"]

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(newPath)
	assert.Equal([]uint32{65002, 65002, 65002, 65002, 65002, 65002, 65001, 65000}, newPath.GetAsSeqList())
}

func TestPolicyAs4PathPrepend(t *testing.T) {
	assert := assert.New(t)

	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})

	body := updateMsg.Body.(*bgp.BGPUpdate)
	UpdatePathAttrs4ByteAs(logger, body)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetAsPathPrepend.As = fmt.Sprintf("%d", createAs4Value("65002.1"))
	s.Actions.BgpActions.SetAsPathPrepend.RepeatN = 10

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(err)
	p, err := NewPolicy(pl.PolicyDefinitions[0])
	assert.NoError(err)
	addPolicy(t, r, p)

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(newPath)
	asn := createAs4Value("65002.1")
	assert.Equal([]uint32{
		asn, asn, asn, asn, asn, asn, asn, asn, asn, asn,
		createAs4Value("65001.1"),
		createAs4Value("65000.1"),
	}, newPath.GetAsSeqList())
}

func TestPolicyAs4PathPrependLastAs(t *testing.T) {
	assert := assert.New(t)
	// create path
	peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr("10.0.0.1")}
	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65002.1"),
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	pathAttributes := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.101/24"))
	updateMsg := bgp.NewBGPUpdateMessage(nil, pathAttributes, []bgp.PathNLRI{{NLRI: nlri}})

	body := updateMsg.Body.(*bgp.BGPUpdate)
	UpdatePathAttrs4ByteAs(logger, body)
	path := ProcessMessage(updateMsg, peer, time.Now(), false)[0]

	// create policy
	ps := createPrefixSet("ps1", "10.10.0.0/16", "21..24")
	ns := createNeighborSet("ns1", "10.0.0.1")

	ds := oc.DefinedSets{}
	ds.PrefixSets = []oc.PrefixSet{ps}
	ds.NeighborSets = []oc.NeighborSet{ns}

	s := createStatement("statement1", "ps1", "ns1", true)
	s.Actions.BgpActions.SetAsPathPrepend.As = "last-as"
	s.Actions.BgpActions.SetAsPathPrepend.RepeatN = 5

	pd := createPolicyDefinition("pd1", s)
	pl := createRoutingPolicy(ds, pd)
	// test
	r := NewRoutingPolicy(logger)
	err := r.reload(pl)
	assert.NoError(err)
	p, _ := NewPolicy(pl.PolicyDefinitions[0])
	addPolicy(t, r, p)

	pType, newPath := p.Apply(logger, path, nil)
	assert.Equal(ROUTE_TYPE_ACCEPT, pType)
	assert.NotNil(newPath)
	asn := createAs4Value("65002.1")
	assert.Equal([]uint32{
		asn, asn, asn, asn, asn,
		createAs4Value("65002.1"),
		createAs4Value("65001.1"),
		createAs4Value("65000.1"),
	}, newPath.GetAsSeqList())
}

func TestParseCommunityRegexp(t *testing.T) {
	exp, err := ParseCommunityRegexp("65000:1")
	assert.NoError(t, err)
	assert.Equal(t, true, exp.MatchString("65000:1"))
	assert.Equal(t, false, exp.MatchString("65000:100"))

	// test if the parseCommunityRegexp function behaves as expected

	l1 := "6830:24370$"
	r1, _ := ParseCommunityRegexp("6830:24370$")

	l2 := "^6830:24370$"
	r2, _ := ParseCommunityRegexp("^6830:24370$")

	l3 := "^65001:100$"
	r3, _ := ParseCommunityRegexp("65001:100")

	l4 := "^65001:400$"
	r4, _ := ParseCommunityRegexp("4259905936")

	l5 := "^[0-9]*:300$"
	r5, _ := ParseCommunityRegexp("^[0-9]*:300$")

	l6 := "^" + strconv.Itoa(int(bgp.COMMUNITY_INTERNET)) + ":" + strconv.Itoa(int(bgp.COMMUNITY_INTERNET)) + "$"
	r6, _ := ParseCommunityRegexp("INTERNET")

	fmt.Printf("%v %v", l2, r2)

	assert.Equal(t, l1, r1.String())
	assert.Equal(t, l2, r2.String())
	assert.Equal(t, l3, r3.String())
	assert.Equal(t, l4, r4.String())
	assert.Equal(t, l5, r5.String())
	assert.Equal(t, l6, r6.String())
}

func TestLocalPrefAction(t *testing.T) {
	action, err := NewLocalPrefAction(10)
	assert.NoError(t, err)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))

	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65002.1"),
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	attrs := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}

	path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	p, _ := action.Apply(path, nil)
	assert.NotNil(t, p)

	attr := path.getPathAttr(bgp.BGP_ATTR_TYPE_LOCAL_PREF)
	assert.NotNil(t, attr)
	lp := attr.(*bgp.PathAttributeLocalPref)
	assert.Equal(t, int(lp.Value), int(10))
}

func TestOriginAction(t *testing.T) {
	action, err := NewOriginAction(oc.BGP_ORIGIN_ATTR_TYPE_EGP)
	assert.NoError(t, err)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))

	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{
			createAs4Value("65002.1"),
			createAs4Value("65001.1"),
			createAs4Value("65000.1"),
		}),
	}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	med := bgp.NewPathAttributeMultiExitDisc(0)

	attrs := []bgp.PathAttributeInterface{origin, aspath, nexthop, med}

	path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	p, _ := action.Apply(path, nil)
	assert.NotNil(t, p)

	attr := path.getPathAttr(bgp.BGP_ATTR_TYPE_ORIGIN)
	assert.NotNil(t, attr)
	lp := attr.(*bgp.PathAttributeOrigin)
	assert.Equal(t, int(lp.Value), oc.BGP_ORIGIN_ATTR_TYPE_EGP.ToInt())

	action, err = NewOriginAction(oc.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE)
	assert.NoError(t, err)

	p, _ = action.Apply(p, nil)
	assert.NotNil(t, p)

	attr = path.getPathAttr(bgp.BGP_ATTR_TYPE_ORIGIN)
	assert.NotNil(t, attr)
	lp = attr.(*bgp.PathAttributeOrigin)
	assert.Equal(t, int(lp.Value), oc.BGP_ORIGIN_ATTR_TYPE_INCOMPLETE.ToInt())

	action, err = NewOriginAction(oc.BGP_ORIGIN_ATTR_TYPE_IGP)
	assert.NoError(t, err)

	p, _ = action.Apply(p, nil)
	assert.NotNil(t, p)

	attr = path.getPathAttr(bgp.BGP_ATTR_TYPE_ORIGIN)
	assert.NotNil(t, attr)
	lp = attr.(*bgp.PathAttributeOrigin)
	assert.Equal(t, int(lp.Value), oc.BGP_ORIGIN_ATTR_TYPE_IGP.ToInt())
}

func createStatement(name, psname, nsname string, accept bool) oc.Statement {
	c := oc.Conditions{
		MatchPrefixSet: oc.MatchPrefixSet{
			PrefixSet: psname,
		},
		MatchNeighborSet: oc.MatchNeighborSet{
			NeighborSet: nsname,
		},
	}
	rd := oc.ROUTE_DISPOSITION_REJECT_ROUTE
	if accept {
		rd = oc.ROUTE_DISPOSITION_ACCEPT_ROUTE
	}
	a := oc.Actions{
		RouteDisposition: rd,
	}
	s := oc.Statement{
		Name:       name,
		Conditions: c,
		Actions:    a,
	}
	return s
}

func createSetCommunity(operation string, community ...string) oc.SetCommunity {
	s := oc.SetCommunity{
		SetCommunityMethod: oc.SetCommunityMethod{
			CommunitiesList: community,
		},
		Options: operation,
	}
	return s
}

func stringToCommunityValue(comStr string) uint32 {
	elem := strings.Split(comStr, ":")
	asn, _ := strconv.ParseUint(elem[0], 10, 16)
	val, _ := strconv.ParseUint(elem[1], 10, 16)
	return uint32(asn<<16 | val)
}

func createPolicyDefinition(defName string, stmt ...oc.Statement) oc.PolicyDefinition {
	pd := oc.PolicyDefinition{
		Name:       defName,
		Statements: stmt,
	}
	return pd
}

func createRoutingPolicy(ds oc.DefinedSets, pd ...oc.PolicyDefinition) oc.RoutingPolicy {
	pl := oc.RoutingPolicy{
		DefinedSets:       ds,
		PolicyDefinitions: pd,
	}
	return pl
}

func createPrefixSet(name string, prefix string, maskLength string) oc.PrefixSet {
	ps := oc.PrefixSet{
		PrefixSetName: name,
		PrefixList: []oc.Prefix{
			{
				IpPrefix:        netip.MustParsePrefix(prefix),
				MasklengthRange: maskLength,
			},
		},
	}
	return ps
}

func createNeighborSet(name string, addr string) oc.NeighborSet {
	ns := oc.NeighborSet{
		NeighborSetName:  name,
		NeighborInfoList: []string{addr},
	}
	return ns
}

func createAs4Value(s string) uint32 {
	v := strings.Split(s, ".")
	upper, _ := strconv.ParseUint(v[0], 10, 16)
	lower, _ := strconv.ParseUint(v[1], 10, 16)
	return uint32(upper<<16 | lower)
}

func TestNeighborSetZone(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want string
	}{
		{"10.0.0.1", "10.0.0.1/32"},
		{"10.0.0.1/24", "10.0.0.0/24"},
		{"fe80::1", "fe80::1/128"},
		{"fe80::1%eth0", "fe80::1%eth0/128"},
		{"fe80::1%eth0/128", "fe80::1%eth0/128"},
		{"fe80::%eth0/10", "fe80::%eth0/10"},
		{"fe80::1%eth0/64", "fe80::%eth0/64"},
	} {
		ns, err := NewNeighborSet(oc.NeighborSet{NeighborSetName: "ns", NeighborInfoList: []string{tt.in}})
		require.NoError(t, err, tt.in)
		assert.Equal(t, []string{tt.want}, ns.List(), tt.in)

		// The output is accepted again and gives the same entry.
		ns2, err := NewNeighborSetFromApiStruct("ns", ns.List())
		require.NoError(t, err, tt.in)
		assert.Equal(t, ns.List(), ns2.List(), tt.in)
	}

	for _, in := range []string{
		"fe80::1%",
		"fe80::1%/128",
		"fe80::1/128%eth0",
		"10.0.0.1%eth0",
		"2001:db8::1%eth0",
		"fe80::%eth0/8",
		"::ffff:169.254.0.1%eth0",
	} {
		_, err := NewNeighborSet(oc.NeighborSet{NeighborSetName: "ns", NeighborInfoList: []string{in}})
		assert.Error(t, err, in)
		_, err = NewNeighborSetFromApiStruct("ns", []string{in})
		assert.Error(t, err, in)
	}

	// Removing an entry without a zone keeps the entry with a zone.
	ns, err := NewNeighborSet(oc.NeighborSet{NeighborSetName: "ns", NeighborInfoList: []string{"fe80::1", "fe80::1%eth0"}})
	require.NoError(t, err)
	del, err := NewNeighborSet(oc.NeighborSet{NeighborSetName: "ns", NeighborInfoList: []string{"fe80::1"}})
	require.NoError(t, err)
	require.NoError(t, ns.Remove(del))
	assert.Equal(t, []string{"fe80::1%eth0/128"}, ns.List())
}

func TestNeighborConditionZone(t *testing.T) {
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	match := func(entries []string, option MatchOption, neighbor string) bool {
		ns, err := NewNeighborSet(oc.NeighborSet{NeighborSetName: "ns", NeighborInfoList: entries})
		require.NoError(t, err)
		cond := &NeighborCondition{set: ns, option: option}
		src := &PeerInfo{Address: netip.MustParseAddr(neighbor)}
		path := NewPath(bgp.RF_IPv4_UC, src, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
		return cond.Evaluate(path, &PolicyOptions{Info: src})
	}

	// An entry with a zone matches only the neighbor on that interface.
	assert.True(t, match([]string{"fe80::1%eth0"}, MATCH_OPTION_ANY, "fe80::1%eth0"))
	assert.False(t, match([]string{"fe80::1%eth0"}, MATCH_OPTION_ANY, "fe80::1%eth1"))
	assert.False(t, match([]string{"fe80::1%eth0"}, MATCH_OPTION_ANY, "fe80::1"))
	assert.True(t, match([]string{"fe80::%eth0/10"}, MATCH_OPTION_ANY, "fe80::2%eth0"))
	assert.False(t, match([]string{"fe80::1%eth0"}, MATCH_OPTION_INVERT, "fe80::1%eth0"))
	assert.True(t, match([]string{"fe80::1%eth0"}, MATCH_OPTION_INVERT, "fe80::1%eth1"))

	// An entry without a zone matches the neighbor on any interface.
	assert.True(t, match([]string{"fe80::1"}, MATCH_OPTION_ANY, "fe80::1%eth0"))
	assert.True(t, match([]string{"fe80::1"}, MATCH_OPTION_ANY, "fe80::1%eth1"))
	assert.True(t, match([]string{"fe80::1"}, MATCH_OPTION_ANY, "fe80::1"))
}

func TestPrefixSetOperation(t *testing.T) {
	// tryp to create prefixset with multiple families
	p1 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("0.0.0.0/0"),
		MasklengthRange: "0..7",
	}
	p2 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("0::/25"),
		MasklengthRange: "25..128",
	}
	_, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1, p2},
	})
	assert.NotNil(t, err)
	m1, _ := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1},
	})
	m2, err := NewPrefixSet(oc.PrefixSet{PrefixSetName: "ps2"})
	assert.NoError(t, err)
	err = m1.Append(m2)
	assert.NoError(t, err)
	err = m2.Append(m1)
	assert.NoError(t, err)
	assert.Equal(t, bgp.RF_IPv4_UC, m2.family)
	p3, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.0.0/24"), MasklengthRange: ""})
	p4, _ := NewPrefix(oc.Prefix{IpPrefix: netip.MustParsePrefix("0::/25"), MasklengthRange: ""})
	_, err = NewPrefixSetFromApiStruct("ps3", []*Prefix{p3, p4})
	assert.NotNil(t, err)
}

func TestPrefixSetMatch(t *testing.T) {
	p1 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("0.0.0.0/0"),
		MasklengthRange: "0..7",
	}
	p2 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("0.0.0.0/0"),
		MasklengthRange: "25..32",
	}
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1, p2},
	})
	assert.NoError(t, err)
	m := &PrefixCondition{
		set: ps,
	}

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/6"))
	path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/10"))

	path = NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/25"))
	path = NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/30"))
	path = NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	p3 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("0.0.0.0/0"),
		MasklengthRange: "9..10",
	}
	ps2, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps2",
		PrefixList:    []oc.Prefix{p3},
	})
	assert.NoError(t, err)
	err = ps.Append(ps2)
	assert.NoError(t, err)

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/10"))
	path = NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	ps3, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps3",
		PrefixList:    []oc.Prefix{p1},
	})
	assert.NoError(t, err)
	err = ps.Remove(ps3)
	assert.NoError(t, err)

	nlri, _ = bgp.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/6"))
	path = NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))
}

func TestPrefixSetMatchV4withV6Prefix(t *testing.T) {
	p1 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("c000::/3"),
		MasklengthRange: "3..128",
	}
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1},
	})
	assert.NoError(t, err)
	m := &PrefixCondition{
		set: ps,
	}

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("192.0.0.0/6"))
	path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))
}

func TestPrefixSetMatchV6LabeledwithV6Prefix(t *testing.T) {
	p1 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("2806:106e:19::/48"),
		MasklengthRange: "48..48",
	}
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1},
	})
	assert.NoError(t, err)
	m := &PrefixCondition{
		set: ps,
	}

	labels := bgp.NewMPLSLabelStack(100, 200)
	n1, _ := bgp.NewLabeledIPAddrPrefix(netip.MustParsePrefix("2806:106e:19::/48"), *labels)
	path := NewPath(bgp.RF_IPv6_MPLS, nil, bgp.PathNLRI{NLRI: n1}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	labels = bgp.NewMPLSLabelStack(100, 200)
	n2, _ := bgp.NewLabeledIPAddrPrefix(netip.MustParsePrefix("1806:106e:19::/48"), *labels)
	path = NewPath(bgp.RF_IPv6_MPLS, nil, bgp.PathNLRI{NLRI: n2}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))
}

func TestPrefixSetMatchVPNV4Prefix(t *testing.T) {
	p1 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("10.10.10.0/24"),
		MasklengthRange: "24..32",
	}
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1},
	})
	assert.NoError(t, err)
	m := &PrefixCondition{
		set: ps,
	}

	labels := bgp.NewMPLSLabelStack(100, 200)
	rd, _ := bgp.ParseRouteDistinguisher("100:100")

	n1, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.10.10.10/32"), *labels, rd)
	path := NewPath(bgp.RF_IPv4_MPLS, nil, bgp.PathNLRI{NLRI: n1}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	n2, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.20.20.20/32"), *labels, rd)
	path = NewPath(bgp.RF_IPv4_MPLS, nil, bgp.PathNLRI{NLRI: n2}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))

	n3, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/16"), *labels, rd)
	path = NewPath(bgp.RF_IPv4_MPLS, nil, bgp.PathNLRI{NLRI: n3}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))
}

func TestPrefixSetMatchVPNV6Prefix(t *testing.T) {
	p1 := oc.Prefix{
		IpPrefix:        netip.MustParsePrefix("2001:123:123:1::/64"),
		MasklengthRange: "64..128",
	}
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{p1},
	})
	assert.NoError(t, err)
	m := &PrefixCondition{
		set: ps,
	}

	labels := bgp.NewMPLSLabelStack(100, 200)
	rd, _ := bgp.ParseRouteDistinguisher("100:100")

	n1, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:123:123:1::/128"), *labels, rd)
	path := NewPath(bgp.RF_IPv6_VPN, nil, bgp.PathNLRI{NLRI: n1}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.True(t, m.Evaluate(path, nil))

	n2, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:124:123:1::/128"), *labels, rd)
	path = NewPath(bgp.RF_IPv6_VPN, nil, bgp.PathNLRI{NLRI: n2}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))

	n3, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:124:123::/48"), *labels, rd)
	path = NewPath(bgp.RF_IPv6_VPN, nil, bgp.PathNLRI{NLRI: n3}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, m.Evaluate(path, nil))
}

// TestPrefixSetMatchRtcPrefix exercises rtc-prefix matching across the
// origin-as x route-target matrix at depths /0, /32, /64, /80, /96.
func TestPrefixSetMatchRtcPrefix(t *testing.T) {
	rtm := func(as uint32, rt string) *bgp.RouteTargetMembershipNLRI {
		r, err := bgp.ParseRouteTarget(rt)
		assert.NoError(t, err)
		return bgp.NewRouteTargetMembershipNLRI(as, r)
	}
	cases := []struct {
		rtcPrefix string
		maskRange string
		nlri      bgp.NLRI
		want      bool
	}{
		// /0 matches any RTC NLRI.
		{"0:0:0/0", "0..96", bgp.NewRouteTargetMembershipNLRI(0, nil), true},
		{"0:0:0/0", "0..96", rtm(123, "65000:100"), true},
		// /32: origin-as only.
		{"123:65000:0/32", "96..96", rtm(123, "65000:100"), true},
		{"123:65000:0/32", "96..96", rtm(123, "65001:200"), true},
		{"123:65000:0/32", "96..96", rtm(999, "65000:100"), false},
		{"123:65000:0/32", "32..32", bgp.NewRouteTargetMembershipNLRI(123, nil), true},
		// 4-octet origin-as: 6500000 == 100.1000 == 6554600.
		{"6500000:65000:0/32", "96..96", rtm(6500000, "65000:100"), true},
		{"100.1000:65000:0/32", "96..96", rtm(100*65536+1000, "65000:100"), true},
		// /64: origin-as + 2-octet RT AS (local-admin ignored).
		{"123:65000:0/64", "96..96", rtm(123, "65000:200"), true},
		{"123:65000:0/64", "96..96", rtm(123, "65001:200"), false},
		// /80: 4-octet/IPv4 RT keep full AS, local-admin ignored.
		{"123:100.1000:0/80", "96..96", rtm(123, "100.1000:200"), true},
		{"123:1.2.3.4:0/80", "96..96", rtm(123, "1.2.3.4:200"), true},
		// /96 exact.
		{"123:65000:100/96", "96..96", rtm(123, "65000:100"), true},
		{"123:65000:100/96", "96..96", rtm(123, "65000:200"), false},
		{"123:1.2.3.4:100/96", "96..96", rtm(123, "1.2.3.4:100"), true},
		{"123:1.2.3.4:100/96", "96..96", rtm(123, "1.2.3.5:100"), false},
		{"123:100.1000:100/96", "96..96", rtm(123, "100.1000:100"), true},
		// no /n defaults to /96.
		{"123:65000:100", "96..96", rtm(123, "65000:100"), true},
		{"123:65000:100", "96..96", rtm(123, "65000:200"), false},
		{"123:65000:100", "32..32", rtm(123, "65000:100"), false},
	}
	for _, c := range cases {
		t.Run(c.rtcPrefix+" "+c.maskRange, func(t *testing.T) {
			ps, err := NewPrefixSet(oc.PrefixSet{
				PrefixSetName: "ps1",
				PrefixList:    []oc.Prefix{{RtcPrefix: c.rtcPrefix, MasklengthRange: c.maskRange}},
			})
			assert.NoError(t, err)
			m := &PrefixCondition{set: ps}
			path := NewPath(bgp.RF_RTC_UC, nil, bgp.PathNLRI{NLRI: c.nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
			assert.Equal(t, c.want, m.Evaluate(path, nil))
		})
	}

	// IPv4 path must not match an RTC set despite shared AFI_IP.
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList:    []oc.Prefix{{RtcPrefix: "0:0:0/0", MasklengthRange: "0..96"}},
	})
	assert.NoError(t, err)
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24"))
	path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
	assert.False(t, (&PrefixCondition{set: ps}).Evaluate(path, nil))
}

func TestPrefixSetRtcRejectMixedFamily(t *testing.T) {
	_, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList: []oc.Prefix{
			{IpPrefix: netip.MustParsePrefix("10.10.10.0/24")},
			{RtcPrefix: "123:65000:100/96"},
		},
	})
	assert.NotNil(t, err)

	_, _, err = (&oc.Prefix{IpPrefix: netip.MustParsePrefix("10.10.10.0/24"), RtcPrefix: "123:65000:100/96"}).ToPrefix()
	assert.NotNil(t, err)
}

func TestPrefixSetRtcRoundTrip(t *testing.T) {
	ps, err := NewPrefixSet(oc.PrefixSet{
		PrefixSetName: "ps1",
		PrefixList: []oc.Prefix{
			{RtcPrefix: "65000:65000:100/96", MasklengthRange: "96..96"},
			{RtcPrefix: "123:65000:100/64", MasklengthRange: "64..96"},
		},
	})
	assert.NoError(t, err)
	cfg := ps.ToConfig()
	assert.Len(t, cfg.PrefixList, 2)
	// Host bits beyond /64 are kept (as for ip-prefix), so the value (100) round-trips.
	assert.Equal(t, "123:65000:100/64", cfg.PrefixList[0].RtcPrefix)
	assert.Equal(t, "64..96", cfg.PrefixList[0].MasklengthRange)
	assert.Equal(t, "65000:65000:100/96", cfg.PrefixList[1].RtcPrefix)
	assert.False(t, cfg.PrefixList[1].IpPrefix.IsValid())
	assert.Equal(t, "96..96", cfg.PrefixList[1].MasklengthRange)
}

func TestLargeCommunityMatchAction(t *testing.T) {
	coms := []*bgp.LargeCommunity{
		{ASN: 100, LocalData1: 100, LocalData2: 100},
		{ASN: 100, LocalData1: 200, LocalData2: 200},
	}
	p := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeLargeCommunities(coms)}, time.Time{}, false)

	c := oc.LargeCommunitySet{
		LargeCommunitySetName: "l0",
		LargeCommunityList: []string{
			"100:100:100",
			"100:300:100",
		},
	}

	set, err := NewLargeCommunitySet(c)
	assert.Equal(t, err, nil)

	m, err := NewLargeCommunityCondition(oc.MatchLargeCommunitySet{
		LargeCommunitySet: "l0",
	})
	assert.Equal(t, err, nil)
	m.set = set

	assert.Equal(t, m.Evaluate(p, nil), true)

	a, err := NewLargeCommunityAction(oc.SetLargeCommunity{
		SetLargeCommunityMethod: oc.SetLargeCommunityMethod{
			CommunitiesList: []string{"100:100:100"},
		},
		Options: oc.BGP_SET_COMMUNITY_OPTION_TYPE_REMOVE,
	})
	assert.Equal(t, err, nil)
	p, _ = a.Apply(p, nil)

	assert.Equal(t, m.Evaluate(p, nil), false)

	a, err = NewLargeCommunityAction(oc.SetLargeCommunity{
		SetLargeCommunityMethod: oc.SetLargeCommunityMethod{
			CommunitiesList: []string{
				"100:300:100",
				"200:100:100",
			},
		},
		Options: oc.BGP_SET_COMMUNITY_OPTION_TYPE_ADD,
	})
	assert.Equal(t, err, nil)
	p, _ = a.Apply(p, nil)

	assert.Equal(t, m.Evaluate(p, nil), true)

	a, err = NewLargeCommunityAction(oc.SetLargeCommunity{
		SetLargeCommunityMethod: oc.SetLargeCommunityMethod{
			CommunitiesList: []string{"^100:"},
		},
		Options: oc.BGP_SET_COMMUNITY_OPTION_TYPE_REMOVE,
	})
	assert.Equal(t, err, nil)
	p, _ = a.Apply(p, nil)

	assert.Equal(t, m.Evaluate(p, nil), false)

	c = oc.LargeCommunitySet{
		LargeCommunitySetName: "l1",
		LargeCommunityList: []string{
			"200:",
		},
	}

	set, err = NewLargeCommunitySet(c)
	assert.Equal(t, err, nil)

	m, err = NewLargeCommunityCondition(oc.MatchLargeCommunitySet{
		LargeCommunitySet: "l1",
	})
	assert.Equal(t, err, nil)
	m.set = set

	assert.Equal(t, m.Evaluate(p, nil), true)
}

func TestLargeCommunitiesMatchClearAction(t *testing.T) {
	coms := []*bgp.LargeCommunity{
		{ASN: 100, LocalData1: 100, LocalData2: 100},
		{ASN: 100, LocalData1: 200, LocalData2: 200},
	}
	p := NewPath(bgp.RF_FS_IPv4_UC, nil, bgp.PathNLRI{}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeLargeCommunities(coms)}, time.Time{}, false)

	a, err := NewLargeCommunityAction(oc.SetLargeCommunity{
		SetLargeCommunityMethod: oc.SetLargeCommunityMethod{
			CommunitiesList: []string{
				"100:100:100",
				"100:200:200",
			},
		},
		Options: oc.BGP_SET_COMMUNITY_OPTION_TYPE_REMOVE,
	})

	assert.Equal(t, err, nil)
	p, _ = a.Apply(p, nil)

	var lc []*bgp.LargeCommunity
	assert.Equal(t, lc, p.GetLargeCommunities())
}

func TestAfiSafiInMatchPath(t *testing.T) {
	condition, err := NewAfiSafiInCondition([]oc.AfiSafiType{oc.AFI_SAFI_TYPE_L3VPN_IPV4_UNICAST, oc.AFI_SAFI_TYPE_L3VPN_IPV6_UNICAST})
	require.NoError(t, err)

	rtExtCom, err := bgp.ParseExtendedCommunity(bgp.EC_SUBTYPE_ROUTE_TARGET, "100:100")
	assert.NoError(t, err)

	prefixVPNv4, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("1.1.1.0/24"), *bgp.NewMPLSLabelStack(), bgp.NewRouteDistinguisherTwoOctetAS(100, 100))
	prefixVPNv6, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:0db8:85a3:0000:0000:8a2e:0370:7334/0"), *bgp.NewMPLSLabelStack(), bgp.NewRouteDistinguisherTwoOctetAS(200, 200))
	prefixRTC := bgp.NewRouteTargetMembershipNLRI(100, nil)
	prefixv4, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("1.1.1.0/24"))
	prefixv6, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:0db8:85a3:0000:0000:8a2e:0370:7334/0"))

	pathVPNv4 := NewPath(bgp.RF_IPv4_VPN, nil, bgp.PathNLRI{NLRI: prefixVPNv4}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rtExtCom})}, time.Time{}, false)
	pathVPNv6 := NewPath(bgp.RF_IPv6_VPN, nil, bgp.PathNLRI{NLRI: prefixVPNv6}, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rtExtCom})}, time.Time{}, false)
	pathv4 := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: prefixv4}, false, []bgp.PathAttributeInterface{}, time.Time{}, false)
	pathv6 := NewPath(bgp.RF_IPv6_UC, nil, bgp.PathNLRI{NLRI: prefixv6}, false, []bgp.PathAttributeInterface{}, time.Time{}, false)
	pathRTC := NewPath(bgp.RF_RTC_UC, nil, bgp.PathNLRI{NLRI: prefixRTC}, false, []bgp.PathAttributeInterface{}, time.Time{}, false)

	type Entry struct {
		path        *Path
		shouldMatch bool
	}

	for _, entry := range []Entry{
		{pathVPNv4, true},
		{pathVPNv6, true},
		{pathv4, false},
		{pathv6, false},
		{pathRTC, false},
	} {
		assert.Equal(t, condition.Evaluate(entry.path, nil), entry.shouldMatch)
	}
}

func TestMultipleStatementPolicy(t *testing.T) {
	r := NewRoutingPolicy(logger)
	rp := oc.RoutingPolicy{
		PolicyDefinitions: []oc.PolicyDefinition{
			{
				Name: "p1",
				Statements: []oc.Statement{
					{
						Actions: oc.Actions{
							BgpActions: oc.BgpActions{
								SetMed: "+100",
							},
						},
					},
					{
						Actions: oc.Actions{
							BgpActions: oc.BgpActions{
								SetLocalPref: 100,
							},
						},
					},
				},
			},
		},
	}
	err := r.reload(rp)
	assert.NoError(t, err)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.10.0.0/24"))

	origin := bgp.NewPathAttributeOrigin(0)
	aspathParam := []bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{65001})}
	aspath := bgp.NewPathAttributeAsPath(aspathParam)
	nexthop, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("10.0.0.1"))
	pattrs := []bgp.PathAttributeInterface{origin, aspath, nexthop}

	path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{NLRI: nlri}, false, pattrs, time.Now(), false)

	pType, newPath := r.policyMap["p1"].Apply(logger, path, nil)
	assert.Equal(t, ROUTE_TYPE_NONE, pType)
	med, _ := newPath.GetMed()
	assert.Equal(t, med, uint32(100))
	localPref, _ := newPath.GetLocalPref()
	assert.Equal(t, localPref, uint32(100))
}

func TestNewSingleAsPathMatch(t *testing.T) {
	r := NewSingleAsPathMatch("^65100_")
	assert.Equal(t, r.mode, LEFT_MOST)
	r = NewSingleAsPathMatch("_65100$")
	assert.Equal(t, r.mode, ORIGIN)
	r = NewSingleAsPathMatch("_65100_")
	assert.Equal(t, r.mode, INCLUDE)
	r = NewSingleAsPathMatch("^65100$")
	assert.Equal(t, r.mode, ONLY)
}

func TestSingleAsPathMatchIncludeSegments(t *testing.T) {
	makePath := func(params ...bgp.AsPathParamInterface) *Path {
		pattrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath(params)}
		return NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false, pattrs, time.Time{}, false)
	}
	tests := []struct {
		name   string
		path   *Path
		result bool
	}{
		{
			name:   "as-sequence",
			path:   makePath(bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{64512, 65100, 64999})),
			result: true,
		},
		{
			name: "as-set",
			path: makePath(
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{64512}),
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SET, []uint32{65100, 64999})),
			result: true,
		},
		{
			name: "as-confed-sequence",
			path: makePath(
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ, []uint32{65100}),
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{64512})),
			result: true,
		},
		{
			name: "not-included",
			path: makePath(
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{64512}),
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SET, []uint32{65101, 64999})),
			result: false,
		},
	}

	// "_65100_" takes the singleAsPathMatch fast path and "(_65100_)" the
	// regular expression. Both must give the same result.
	for _, exp := range []string{"_65100_", "(_65100_)"} {
		s, err := NewAsPathSet(oc.AsPathSet{AsPathSetName: "s", AsPathList: []string{exp}})
		require.NoError(t, err)
		c, err := NewAsPathCondition(oc.MatchAsPathSet{AsPathSet: "s", MatchSetOptions: oc.MATCH_SET_OPTIONS_TYPE_ANY})
		require.NoError(t, err)
		c.set = s
		for _, tt := range tests {
			assert.Equal(t, tt.result, c.Evaluate(tt.path, nil), "%s %s", exp, tt.name)
		}
	}
}

func BenchmarkPrefixConditionEvaluate(b *testing.B) {
	rt, _ := bgp.ParseRouteTarget("65000:100")
	cases := []struct {
		name   string
		set    oc.PrefixSet
		family bgp.Family
		nlri   bgp.NLRI
	}{
		{
			name:   "IPv4",
			family: bgp.RF_IPv4_UC,
			set: oc.PrefixSet{PrefixSetName: "v4", PrefixList: []oc.Prefix{
				{IpPrefix: netip.MustParsePrefix("10.0.0.0/8"), MasklengthRange: "8..32"},
				{IpPrefix: netip.MustParsePrefix("0.0.0.0/0"), MasklengthRange: "0..32"},
			}},
			nlri: mustIPAddrPrefix(netip.MustParsePrefix("10.10.10.0/24")),
		},
		{
			name:   "IPv6",
			family: bgp.RF_IPv6_UC,
			set: oc.PrefixSet{PrefixSetName: "v6", PrefixList: []oc.Prefix{
				{IpPrefix: netip.MustParsePrefix("2001:db8::/32"), MasklengthRange: "32..128"},
				{IpPrefix: netip.MustParsePrefix("::/0"), MasklengthRange: "0..128"},
			}},
			nlri: mustIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64")),
		},
		{
			name:   "RTC",
			family: bgp.RF_RTC_UC,
			set: oc.PrefixSet{PrefixSetName: "rtc", PrefixList: []oc.Prefix{
				{RtcPrefix: "65000:65000:100/96", MasklengthRange: "96..96"},
				{RtcPrefix: "65000:65000:0/32", MasklengthRange: "32..96"},
				{RtcPrefix: "0:0:0/0", MasklengthRange: "0..96"},
			}},
			nlri: bgp.NewRouteTargetMembershipNLRI(65000, rt),
		},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			ps, err := NewPrefixSet(c.set)
			if err != nil {
				b.Fatal(err)
			}
			m := &PrefixCondition{set: ps}
			path := NewPath(c.family, nil, bgp.PathNLRI{NLRI: c.nlri}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
			b.ResetTimer()
			for range b.N {
				_ = m.Evaluate(path, nil)
			}
		})
	}
}

func TestRpkiValidationConditionEvaluate(t *testing.T) {
	v4Path := func(t *testing.T) *Path {
		t.Helper()
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("192.168.0.0/24"))
		require.NoError(t, err)
		return NewPath(bgp.RF_IPv4_UC, &PeerInfo{LocalAS: 65500}, bgp.PathNLRI{NLRI: nlri},
			false, []bgp.PathAttributeInterface{strToASParam("100")}, time.Now(), false)
	}
	// The ROA table only holds IPv4 and IPv6 unicast, so Validate returns nil
	// for a path in any other family.
	vpnv4Path := func(t *testing.T) *Path {
		t.Helper()
		rd, err := bgp.ParseRouteDistinguisher("100:100")
		require.NoError(t, err)
		nlri, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("192.168.0.0/24"),
			*bgp.NewMPLSLabelStack(100), rd)
		require.NoError(t, err)
		return NewPath(bgp.RF_IPv4_VPN, &PeerInfo{LocalAS: 65500}, bgp.PathNLRI{NLRI: nlri},
			false, []bgp.PathAttributeInterface{strToASParam("100")}, time.Now(), false)
	}

	rt := NewROATable(logger)
	rt.Add(NewROA(bgp.AFI_IP, net.ParseIP("192.168.0.0").To4(), 24, 24, 100, ""))

	tests := []struct {
		name    string
		result  oc.RpkiValidationResultType
		path    func(*testing.T) *Path
		options func() *PolicyOptions
		want    bool
	}{
		{
			name:    "no options",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_VALID,
			path:    v4Path,
			options: func() *PolicyOptions { return nil },
		},
		{
			name:    "no validate function",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_VALID,
			path:    v4Path,
			options: func() *PolicyOptions { return &PolicyOptions{} },
		},
		{
			name:    "ipv4 unicast valid",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_VALID,
			path:    v4Path,
			options: func() *PolicyOptions { return &PolicyOptions{Validate: rt.Validate} },
			want:    true,
		},
		{
			name:    "ipv4 unicast invalid does not match a valid path",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_INVALID,
			path:    v4Path,
			options: func() *PolicyOptions { return &PolicyOptions{Validate: rt.Validate} },
		},
		{
			name:    "unvalidated family with valid",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_VALID,
			path:    vpnv4Path,
			options: func() *PolicyOptions { return &PolicyOptions{Validate: rt.Validate} },
		},
		{
			name:    "unvalidated family with invalid",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_INVALID,
			path:    vpnv4Path,
			options: func() *PolicyOptions { return &PolicyOptions{Validate: rt.Validate} },
		},
		{
			name:    "unvalidated family with not-found",
			result:  oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND,
			path:    vpnv4Path,
			options: func() *PolicyOptions { return &PolicyOptions{Validate: rt.Validate} },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewRpkiValidationCondition(tt.result)
			require.NoError(t, err)
			require.NotNil(t, c)
			assert.Equal(t, tt.want, c.Evaluate(tt.path(t), tt.options()))
		})
	}
}

// A statement that only has an rpki condition used to panic on a path in a
// family the ROA table does not hold.
func TestApplyPolicyRpkiConditionUnvalidatedFamily(t *testing.T) {
	statement := oc.Statement{
		Name: "stmt1",
		Conditions: oc.Conditions{
			BgpConditions: oc.BgpConditions{
				RpkiValidationResult: oc.RPKI_VALIDATION_RESULT_TYPE_INVALID,
			},
		},
		Actions: oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_REJECT_ROUTE},
	}
	r := NewRoutingPolicy(logger)
	require.NoError(t, r.reload(createRoutingPolicy(oc.DefinedSets{},
		createPolicyDefinition("policy1", statement))))
	require.NoError(t, r.AddPolicyAssignment(GLOBAL_RIB_NAME, POLICY_DIRECTION_IMPORT,
		[]*oc.PolicyDefinition{{Name: "policy1"}}, ROUTE_TYPE_ACCEPT))

	rd, err := bgp.ParseRouteDistinguisher("100:100")
	require.NoError(t, err)
	nlri, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("192.168.0.0/24"),
		*bgp.NewMPLSLabelStack(100), rd)
	require.NoError(t, err)
	path := NewPath(bgp.RF_IPv4_VPN, &PeerInfo{LocalAS: 65500}, bgp.PathNLRI{NLRI: nlri},
		false, []bgp.PathAttributeInterface{strToASParam("100")}, time.Now(), false)

	options := &PolicyOptions{Validate: NewROATable(logger).Validate}
	assert.Equal(t, path, r.ApplyPolicy(GLOBAL_RIB_NAME, POLICY_DIRECTION_IMPORT, path, options))
}

func newEVPNIPPrefixPath(t *testing.T, prefix string) *Path {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	rd, _ := bgp.ParseRouteDistinguisher("100:100")
	n, err := bgp.NewEVPNIPPrefixRoute(rd, bgp.EthernetSegmentIdentifier{}, 0, uint8(p.Bits()), p.Addr(), netip.IPv4Unspecified(), 100)
	assert.NoError(t, err)
	return NewPath(bgp.RF_EVPN, nil, bgp.PathNLRI{NLRI: n}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
}

func newEVPNMacIPPath(t *testing.T, ip string) *Path {
	t.Helper()
	var addr netip.Addr
	if ip != "" {
		addr = netip.MustParseAddr(ip)
	}
	rd, _ := bgp.ParseRouteDistinguisher("100:100")
	n, err := bgp.NewEVPNMacIPAdvertisementRoute(rd, bgp.EthernetSegmentIdentifier{}, 0, "00:11:22:33:44:55", addr, nil)
	assert.NoError(t, err)
	return NewPath(bgp.RF_EVPN, nil, bgp.PathNLRI{NLRI: n}, false, []bgp.PathAttributeInterface{}, time.Now(), false)
}

func TestPrefixSetMatchEVPN(t *testing.T) {
	ps4, err := NewPrefixSet(createPrefixSet("ps4", "10.10.10.0/24", "24..32"))
	assert.NoError(t, err)
	ps6, err := NewPrefixSet(createPrefixSet("ps6", "2001:123:123:1::/64", "64..128"))
	assert.NoError(t, err)
	v4, v6 := &PrefixCondition{set: ps4}, &PrefixCondition{set: ps6}

	tests := []struct {
		name string
		cond *PrefixCondition
		path *Path
		want bool
	}{
		{"type 5 v4 match", v4, newEVPNIPPrefixPath(t, "10.10.10.10/32"), true},
		{"type 5 v6 match", v6, newEVPNIPPrefixPath(t, "2001:123:123:1::10/128"), true},
		{"type 5 v4 set, v6 route", v4, newEVPNIPPrefixPath(t, "2001:123:123:1::10/128"), false},
		{"type 5 v6 set, v4 route", v6, newEVPNIPPrefixPath(t, "10.10.10.10/32"), false},
		{"type 2 v4 match", v4, newEVPNMacIPPath(t, "10.10.10.10"), true},
		{"type 2 v6 match", v6, newEVPNMacIPPath(t, "2001:123:123:1::10"), true},
		{"type 2 v4 set, v6 route", v4, newEVPNMacIPPath(t, "2001:123:123:1::10"), false},
		{"type 2 mac only", v4, newEVPNMacIPPath(t, ""), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cond.Evaluate(tt.path, nil))
		})
	}
}

// A statement binds to the defined-set object, so replacing a set must
// update that object rather than swap it for a new one.
func TestReplaceDefinedSetUpdatesPolicy(t *testing.T) {
	mkPath := func(addr string, asn uint16, prefix string, extra ...bgp.PathAttributeInterface) *Path {
		peer := &PeerInfo{AS: 65001, Address: netip.MustParseAddr(addr)}
		nh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr(addr))
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAsPathParam(2, []uint16{asn})}),
			nh,
		}
		attrs = append(attrs, extra...)
		nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
		msg := bgp.NewBGPUpdateMessage(nil, attrs, []bgp.PathNLRI{{NLRI: nlri}})
		UpdatePathAttrs4ByteAs(logger, msg.Body.(*bgp.BGPUpdate))
		return ProcessMessage(msg, peer, time.Now(), false)[0]
	}
	rt := func(admin uint32) bgp.PathAttributeInterface {
		return bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{
			&bgp.TwoOctetAsSpecificExtended{SubType: bgp.EC_SUBTYPE_ROUTE_TARGET, AS: 65001, LocalAdmin: admin, IsTransitive: true},
		})
	}
	const name = "s1"

	// v selects the set contents (0 = original, 1 = replacement) and the
	// path that matches them.
	tests := []struct {
		name string
		set  func(t *testing.T, v int) DefinedSet
		cond oc.Conditions
		path func(v int) *Path
	}{
		{
			name: "prefix",
			set: func(t *testing.T, v int) DefinedSet {
				s, err := NewPrefixSet(oc.PrefixSet{
					PrefixSetName: name,
					PrefixList:    []oc.Prefix{{IpPrefix: netip.MustParsePrefix([]string{"10.1.0.0/24", "10.2.0.0/24"}[v])}},
				})
				require.NoError(t, err)
				return s
			},
			cond: oc.Conditions{MatchPrefixSet: oc.MatchPrefixSet{PrefixSet: name}},
			path: func(v int) *Path {
				return mkPath("10.0.0.1", 65001, []string{"10.1.0.0/24", "10.2.0.0/24"}[v])
			},
		},
		{
			name: "neighbor",
			set: func(t *testing.T, v int) DefinedSet {
				s, err := NewNeighborSet(oc.NeighborSet{
					NeighborSetName:  name,
					NeighborInfoList: []string{[]string{"10.0.0.1/32", "10.0.0.2/32"}[v]},
				})
				require.NoError(t, err)
				return s
			},
			cond: oc.Conditions{MatchNeighborSet: oc.MatchNeighborSet{NeighborSet: name}},
			path: func(v int) *Path {
				return mkPath([]string{"10.0.0.1", "10.0.0.2"}[v], 65001, "10.10.0.0/24")
			},
		},
		{
			name: "as-path",
			set: func(t *testing.T, v int) DefinedSet {
				s, err := NewAsPathSet(oc.AsPathSet{
					AsPathSetName: name,
					AsPathList:    []string{[]string{"^65001$", "^65002$"}[v]},
				})
				require.NoError(t, err)
				return s
			},
			cond: oc.Conditions{BgpConditions: oc.BgpConditions{MatchAsPathSet: oc.MatchAsPathSet{AsPathSet: name}}},
			path: func(v int) *Path {
				return mkPath("10.0.0.1", []uint16{65001, 65002}[v], "10.10.0.0/24")
			},
		},
		{
			name: "community",
			set: func(t *testing.T, v int) DefinedSet {
				s, err := NewCommunitySet(oc.CommunitySet{
					CommunitySetName: name,
					CommunityList:    []string{[]string{"65001:100", "65001:200"}[v]},
				})
				require.NoError(t, err)
				return s
			},
			cond: oc.Conditions{BgpConditions: oc.BgpConditions{MatchCommunitySet: oc.MatchCommunitySet{CommunitySet: name}}},
			path: func(v int) *Path {
				return mkPath("10.0.0.1", 65001, "10.10.0.0/24", bgp.NewPathAttributeCommunities([]uint32{
					stringToCommunityValue([]string{"65001:100", "65001:200"}[v]),
				}))
			},
		},
		{
			name: "ext-community",
			set: func(t *testing.T, v int) DefinedSet {
				s, err := NewExtCommunitySet(oc.ExtCommunitySet{
					ExtCommunitySetName: name,
					ExtCommunityList:    []string{[]string{"RT:65001:100", "RT:65001:200"}[v]},
				})
				require.NoError(t, err)
				return s
			},
			cond: oc.Conditions{BgpConditions: oc.BgpConditions{MatchExtCommunitySet: oc.MatchExtCommunitySet{ExtCommunitySet: name}}},
			path: func(v int) *Path {
				return mkPath("10.0.0.1", 65001, "10.10.0.0/24", rt([]uint32{100, 200}[v]))
			},
		},
		{
			name: "large-community",
			set: func(t *testing.T, v int) DefinedSet {
				s, err := NewLargeCommunitySet(oc.LargeCommunitySet{
					LargeCommunitySetName: name,
					LargeCommunityList:    []string{[]string{"100:1:1", "100:2:2"}[v]},
				})
				require.NoError(t, err)
				return s
			},
			cond: oc.Conditions{BgpConditions: oc.BgpConditions{MatchLargeCommunitySet: oc.MatchLargeCommunitySet{LargeCommunitySet: name}}},
			path: func(v int) *Path {
				return mkPath("10.0.0.1", 65001, "10.10.0.0/24", bgp.NewPathAttributeLargeCommunities([]*bgp.LargeCommunity{
					{ASN: 100, LocalData1: uint32(v + 1), LocalData2: uint32(v + 1)},
				}))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewRoutingPolicy(logger)
			require.NoError(t, r.Reset(&oc.RoutingPolicy{}, nil))
			require.NoError(t, r.AddDefinedSet(tt.set(t, 0), false))

			st, err := NewStatement(oc.Statement{
				Name:       "st1",
				Conditions: tt.cond,
				Actions:    oc.Actions{RouteDisposition: oc.ROUTE_DISPOSITION_ACCEPT_ROUTE},
			})
			require.NoError(t, err)
			require.NoError(t, r.AddStatement(st))
			require.NoError(t, r.AddPolicy(&Policy{Name: "p1", Statements: []*Statement{{Name: "st1"}}}, true))
			require.NoError(t, r.AddPolicyAssignment(GLOBAL_RIB_NAME, POLICY_DIRECTION_IMPORT,
				[]*oc.PolicyDefinition{{Name: "p1"}}, ROUTE_TYPE_REJECT))

			accepted := func(v int) bool {
				return r.ApplyPolicy(GLOBAL_RIB_NAME, POLICY_DIRECTION_IMPORT, tt.path(v), nil) != nil
			}
			require.True(t, accepted(0), "original set must match its path")
			require.False(t, accepted(1), "original set must not match the replacement's path")

			require.NoError(t, r.AddDefinedSet(tt.set(t, 1), true))

			assert.False(t, accepted(0), "replaced contents must stop matching")
			assert.True(t, accepted(1), "replacement contents must match")
		})
	}
}

func TestNewAsPathPrependActionRejectsAs0(t *testing.T) {
	_, err := NewAsPathPrependAction(oc.SetAsPathPrepend{As: "0", RepeatN: 1})
	assert.Error(t, err)

	a, err := NewAsPathPrependAction(oc.SetAsPathPrepend{As: "65002", RepeatN: 1})
	assert.NoError(t, err)
	assert.NotNil(t, a)
}

type (
	unknownExportCondition struct{ Condition }
	unknownExportAction    struct{ Action }
)

func TestExportStatementShareable(t *testing.T) {
	for _, tc := range []struct {
		name      string
		statement *Statement
		want      bool
	}{
		{"empty", &Statement{}, true},
		{"route attributes", &Statement{Conditions: []Condition{&PrefixCondition{}, &CommunityCondition{}}, ModActions: []Action{&MedAction{}, &AsPathPrependAction{}}}, true},
		{"neighbor", &Statement{Conditions: []Condition{&NeighborCondition{}}}, false},
		{"next-hop condition", &Statement{Conditions: []Condition{&NextHopCondition{}}}, true},
		{"next-hop literal", &Statement{ModActions: []Action{&NexthopAction{}}}, true},
		{"next-hop self", &Statement{ModActions: []Action{&NexthopAction{self: true}}}, true},
		{"next-hop peer", &Statement{ModActions: []Action{&NexthopAction{peerAddress: true}}}, false},
		{"next-hop unchanged", &Statement{ModActions: []Action{&NexthopAction{unchanged: true}}}, true},
		{"unknown condition", &Statement{Conditions: []Condition{&unknownExportCondition{}}}, true},
		{"unknown modifier", &Statement{ModActions: []Action{&unknownExportAction{}}}, true},
		{"unknown disposition", &Statement{RouteAction: &unknownExportAction{}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, isStatementShareable(tc.statement)) })
	}
}

func TestRoutingPolicyChangeTracking(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*RoutingPolicy) error
		wantErr bool
	}{
		{"append incompatible prefix family", func(r *RoutingPolicy) error {
			s, err := NewPrefixSet(createPrefixSet("prefix", "2001:db8::/32", "32..128"))
			require.NoError(t, err)
			return r.AddDefinedSet(s, false)
		}, true},
		{"delete defined set", func(r *RoutingPolicy) error {
			return r.DeleteDefinedSet(r.definedSetMap[DEFINED_TYPE_PREFIX]["prefix"], true)
		}, false},
		{"add duplicate statement action", func(r *RoutingPolicy) error {
			return r.AddStatement(&Statement{Name: "statement", RouteAction: &RoutingAction{AcceptRoute: false}})
		}, true},
		{"remove missing statement action", func(r *RoutingPolicy) error {
			return r.DeleteStatement(&Statement{Name: "statement", ModActions: []Action{&MedAction{}}}, false)
		}, true},
		{"remove statement action", func(r *RoutingPolicy) error {
			return r.DeleteStatement(&Statement{Name: "statement", RouteAction: &RoutingAction{}}, false)
		}, false},
		{"add policy with duplicate statement", func(r *RoutingPolicy) error {
			return r.AddPolicy(&Policy{Name: "new", Statements: []*Statement{{Name: "statement"}}}, false)
		}, true},
		{"add policy with late duplicate statement", func(r *RoutingPolicy) error {
			return r.AddPolicy(&Policy{Name: "new", Statements: []*Statement{{Name: "new"}, {Name: "statement"}}}, false)
		}, true},
		{"add policy with duplicate statement names", func(r *RoutingPolicy) error {
			return r.AddPolicy(&Policy{Name: "new", Statements: []*Statement{{Name: "new"}, {Name: "new"}}}, false)
		}, true},
		{"add policy with missing statement reference", func(r *RoutingPolicy) error {
			return r.AddPolicy(&Policy{Name: "new", Statements: []*Statement{{Name: "statement"}, {Name: "missing"}}}, true)
		}, true},
		{"extend policy with missing statement reference", func(r *RoutingPolicy) error {
			return r.AddPolicy(&Policy{Name: "policy", Statements: []*Statement{{Name: "statement"}, {Name: "missing"}}}, true)
		}, true},
		{"remove missing policy statement", func(r *RoutingPolicy) error {
			return r.DeletePolicy(&Policy{Name: "policy", Statements: []*Statement{{Name: "statement"}, {Name: "missing"}}}, false, false)
		}, true},
		{"remove policy statement", func(r *RoutingPolicy) error {
			return r.DeletePolicy(&Policy{Name: "policy", Statements: []*Statement{{Name: "statement"}}}, false, false)
		}, false},
		{"delete assigned policy", func(r *RoutingPolicy) error {
			return r.DeletePolicy(&Policy{Name: "policy"}, true, false)
		}, true},
		{"add duplicate assignment", func(r *RoutingPolicy) error {
			return r.AddPolicyAssignment("peer", POLICY_DIRECTION_EXPORT, []*oc.PolicyDefinition{{Name: "policy"}}, ROUTE_TYPE_ACCEPT)
		}, true},
		{"delete missing assignment policy", func(r *RoutingPolicy) error {
			return r.DeletePolicyAssignment("peer", POLICY_DIRECTION_EXPORT, []*oc.PolicyDefinition{{Name: "missing"}}, false)
		}, true},
		{"set missing assignment policy", func(r *RoutingPolicy) error {
			return r.SetPolicyAssignment("peer", POLICY_DIRECTION_EXPORT, []*oc.PolicyDefinition{{Name: "missing"}}, ROUTE_TYPE_ACCEPT)
		}, true},
		{"set invalid peer export policy", func(r *RoutingPolicy) error {
			return r.SetPeerPolicy("peer", oc.ApplyPolicy{Config: oc.ApplyPolicyConfig{
				ImportPolicyList: []string{"policy"}, ExportPolicyList: []string{"missing"},
			}})
		}, true},
		{"reset invalid policy", func(r *RoutingPolicy) error {
			return r.Reset(&oc.RoutingPolicy{DefinedSets: oc.DefinedSets{
				PrefixSets: []oc.PrefixSet{createPrefixSet("invalid", "192.0.2.0/24", "invalid")},
			}}, nil)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRoutingPolicy(logger)
			require.NoError(t, r.Initialize())
			set, err := NewPrefixSet(createPrefixSet("prefix", "192.0.2.0/24", "24..32"))
			require.NoError(t, err)
			require.NoError(t, r.AddDefinedSet(set, false))
			require.NoError(t, r.AddPolicy(&Policy{Name: "policy", Statements: []*Statement{
				{Name: "statement", RouteAction: &RoutingAction{AcceptRoute: true}},
			}}, false))
			require.NoError(t, r.SetPolicyAssignment("peer", POLICY_DIRECTION_EXPORT,
				[]*oc.PolicyDefinition{{Name: "policy"}}, ROUTE_TYPE_ACCEPT))
			version := r.Version()
			policies := r.GetPolicy("")
			statements := r.GetStatement("")
			err = tc.edit(r)
			if tc.wantErr {
				require.Error(t, err)
				require.Equal(t, version, r.Version())
				require.ElementsMatch(t, policies, r.GetPolicy(""), "failed edits must not change policies")
				require.ElementsMatch(t, statements, r.GetStatement(""), "failed edits must not change statements")
			} else {
				require.NoError(t, err)
				require.Equal(t, version+1, r.Version())
			}
		})
	}
}

func TestExportPolicyGroupInfo(t *testing.T) {
	r := NewRoutingPolicy(nil)
	require.NoError(t, r.Initialize())
	for _, name := range []string{"a", "bc", "ab", "c"} {
		require.NoError(t, r.AddPolicy(&Policy{Name: name}, false))
	}
	groupInfo := func(names ...string) ExportPolicyGroupInfo {
		policies := make([]*oc.PolicyDefinition, len(names))
		for i, name := range names {
			policies[i] = &oc.PolicyDefinition{Name: name}
		}
		version := r.Version()
		require.NoError(t, r.SetPolicyAssignment("peer", POLICY_DIRECTION_EXPORT, policies, ROUTE_TYPE_ACCEPT))
		require.Equal(t, version+1, r.Version())
		return r.GetExportPolicyGroupInfo("peer")
	}
	ab := groupInfo("a", "bc")
	require.NotEqual(t, ab.Key, groupInfo("ab", "c").Key, "preserve name boundaries")
	require.NotEqual(t, ab.Key, groupInfo("bc", "a").Key, "preserve policy order")
	require.True(t, ab.Shareable)
	require.NoError(t, r.SetPolicyAssignment("peer", POLICY_DIRECTION_EXPORT,
		[]*oc.PolicyDefinition{{Name: "a"}, {Name: "bc"}}, ROUTE_TYPE_REJECT))
	require.NotEqual(t, ab.Key, r.GetExportPolicyGroupInfo("peer").Key,
		"default action is part of the key even with the same policies")
	empty := groupInfo()
	require.NoError(t, r.SetPolicyAssignment("peer", POLICY_DIRECTION_EXPORT, nil, ROUTE_TYPE_REJECT))
	require.NotEqual(t, empty.Key, r.GetExportPolicyGroupInfo("peer").Key,
		"default action is part of the key without policies too")
	require.True(t, r.GetExportPolicyGroupInfo("peer").Shareable)
	// A set edit changes evaluations even when assignment names stay the same.
	set, err := NewCommunitySet(oc.CommunitySet{CommunitySetName: "set", CommunityList: []string{"65000:1"}})
	require.NoError(t, err)
	version := r.Version()
	require.NoError(t, r.AddDefinedSet(set, false))
	require.Equal(t, version+1, r.Version())
	r.GetExportPolicyGroupInfo("peer")
	require.Equal(t, version+1, r.Version(), "reads do not invalidate groups")
}

func TestAddPolicyAtomic(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policyName string
		statements []string
		refer      bool
	}{
		{"existing statement", "new", []string{"statement"}, false},
		{"late existing statement", "new", []string{"new", "statement"}, false},
		{"duplicate names", "new", []string{"new", "new"}, false},
		{"missing reference in new policy", "new", []string{"statement", "missing"}, true},
		{"missing reference in existing policy", "policy", []string{"statement", "missing"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRoutingPolicy(logger)
			require.NoError(t, r.AddPolicy(&Policy{Name: "policy", Statements: []*Statement{{Name: "statement"}}}, false))
			policies := r.GetPolicy("")
			statements := r.GetStatement("")
			x := &Policy{Name: tc.policyName}
			for _, name := range tc.statements {
				x.Statements = append(x.Statements, &Statement{Name: name})
			}
			require.Error(t, r.AddPolicy(x, tc.refer))
			require.ElementsMatch(t, policies, r.GetPolicy(""))
			require.ElementsMatch(t, statements, r.GetStatement(""))
		})
	}
}
