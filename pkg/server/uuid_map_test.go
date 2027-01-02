// Copyright (C) 2026 Nippon Telegraph and Telephone Corporation.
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
	"context"
	"net/netip"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	api "github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
)

const uuidTestPrefix = "10.0.0.0/24"

// uuidTestPath returns a path for uuidTestPrefix. The family is IPv4 unicast
// or IPv4 multicast, which have the same prefix string.
func uuidTestPath(t *testing.T, family bgp.Family, med uint32) *apiutil.Path {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(uuidTestPrefix))
	require.NoError(t, err)
	mp, err := bgp.NewPathAttributeMpReachNLRI(family, []bgp.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	return &apiutil.Path{
		Family: family,
		Nlri:   nlri,
		Attrs: []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), mp, bgp.NewPathAttributeMultiExitDisc(med),
		},
	}
}

func addForUUID(t *testing.T, s *BgpServer, vrf string, p *apiutil.Path) uuid.UUID {
	t.Helper()
	r, err := s.AddPath(apiutil.AddPathRequest{VRFID: vrf, Paths: []*apiutil.Path{p}})
	require.NoError(t, err)
	require.Len(t, r, 1)
	return r[0].UUID
}

func deleteByUUID(s *BgpServer, ids ...uuid.UUID) error {
	return s.DeletePath(apiutil.DeletePathRequest{UUIDs: ids})
}

// medsOf returns the MED of each path in the global table.
func medsOf(t *testing.T, s *BgpServer, family bgp.Family) []uint32 {
	t.Helper()
	meds := []uint32{}
	for _, p := range s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{family}) {
		med, err := p.GetMed()
		require.NoError(t, err)
		meds = append(meds, med)
	}
	return meds
}

func TestDeletePathByUUIDIsPerFamily(t *testing.T) {
	s := startContextServer(t)
	uc := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	mc := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_MC, 2))

	require.NoError(t, deleteByUUID(s, uc))
	require.Empty(t, medsOf(t, s, bgp.RF_IPv4_UC))
	require.Equal(t, []uint32{2}, medsOf(t, s, bgp.RF_IPv4_MC))
	require.Error(t, deleteByUUID(s, uc))

	require.NoError(t, deleteByUUID(s, mc))
	require.Empty(t, medsOf(t, s, bgp.RF_IPv4_MC))
	require.Empty(t, s.uuidMap.paths)
}

func TestDeleteAllKeepsUUIDsOfOtherFamilies(t *testing.T) {
	s := startContextServer(t)
	uc := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	mc := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_MC, 2))

	family := bgp.RF_IPv4_UC
	require.NoError(t, s.DeletePath(apiutil.DeletePathRequest{DeleteAll: true, DeleteFamily: &family}))
	require.Error(t, deleteByUUID(s, uc))
	require.NoError(t, deleteByUUID(s, mc))
	require.Empty(t, s.uuidMap.paths)
}

// The UUID of a path that was replaced must not delete the new path.
func TestUUIDOfReplacedPath(t *testing.T) {
	s := startContextServer(t)
	old := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	p, err := apiutil2Path(uuidTestPath(t, bgp.RF_IPv4_UC, 2), false)
	require.NoError(t, err)
	require.NoError(t, s.addPathStream(context.Background(), "", []*table.Path{p}))

	require.Empty(t, s.uuidMap.paths)
	require.Error(t, deleteByUUID(s, old))
	require.Equal(t, []uint32{2}, medsOf(t, s, bgp.RF_IPv4_UC))
}

// A copy of the path, such as the one zebra makes when the metric of the next
// hop changes, keeps the UUID.
func TestUUIDOfCopiedPath(t *testing.T) {
	s := startContextServer(t)
	id := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	c := s.uuidMap.get(id).Clone(false)
	require.NoError(t, c.SetMed(5, true))
	s.propagateUpdate(nil, []*table.Path{c})
	require.Equal(t, []uint32{5}, medsOf(t, s, bgp.RF_IPv4_UC))

	require.NoError(t, deleteByUUID(s, id))
	require.Empty(t, medsOf(t, s, bgp.RF_IPv4_UC))
	require.Empty(t, s.uuidMap.paths)
}

// A path that the import policy rejects is not in the table. It also removes
// the earlier path, so neither UUID is valid.
func TestUUIDOfPathRejectedByImportPolicy(t *testing.T) {
	s := startContextServer(t)
	old := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	require.NoError(t, s.SetPolicyAssignment(context.Background(), &api.SetPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{
			Name:          table.GLOBAL_RIB_NAME,
			Direction:     api.PolicyDirection_POLICY_DIRECTION_IMPORT,
			DefaultAction: new(api.RouteAction_ROUTE_ACTION_REJECT),
		},
	}))
	rejected := addForUUID(t, s, "", uuidTestPath(t, bgp.RF_IPv4_UC, 2))

	require.Empty(t, medsOf(t, s, bgp.RF_IPv4_UC))
	require.Empty(t, s.uuidMap.paths)
	require.Error(t, deleteByUUID(s, old, rejected))
}

// Paths with different identifiers are in the table side by side, and each UUID
// deletes only its own path.
func TestDeletePathByUUIDWithIdentifiers(t *testing.T) {
	s := startContextServer(t)
	var ids []uuid.UUID
	for med := range uint32(3) {
		p := uuidTestPath(t, bgp.RF_IPv4_UC, med)
		p.RemoteID = med + 1
		ids = append(ids, addForUUID(t, s, "", p))
	}

	// The same UUID given twice deletes one path.
	require.NoError(t, deleteByUUID(s, ids[0], ids[0]))
	require.ElementsMatch(t, []uint32{1, 2}, medsOf(t, s, bgp.RF_IPv4_UC))
	require.NoError(t, deleteByUUID(s, ids[2]))
	require.Equal(t, []uint32{1}, medsOf(t, s, bgp.RF_IPv4_UC))
	require.NoError(t, deleteByUUID(s, ids[1]))
	require.Empty(t, s.uuidMap.paths)
}

func TestUUIDOfVrfPath(t *testing.T) {
	s := startContextServer(t)
	addVrf(t, s, "vrf1", "111:111", []string{"111:111"}, []string{"111:111"}, 1)

	id := addForUUID(t, s, "vrf1", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	require.Equal(t, []uint32{1}, medsOf(t, s, bgp.RF_IPv4_VPN))
	require.NoError(t, deleteByUUID(s, id))
	require.Empty(t, medsOf(t, s, bgp.RF_IPv4_VPN))

	id = addForUUID(t, s, "vrf1", uuidTestPath(t, bgp.RF_IPv4_UC, 1))
	require.NoError(t, s.DeleteVrf(context.Background(), &api.DeleteVrfRequest{Name: "vrf1"}))
	require.Empty(t, s.uuidMap.paths)
	require.Error(t, deleteByUUID(s, id))
}

// A route from a peer removes the local path when the MAC moves. The local
// path is in another destination here, because the RDs are different.
func TestUUIDAfterEVPNMacMove(t *testing.T) {
	s, source, _ := newEVPNMobilityServer(t, false)
	local := addPathEVPNMacPath(t, nil, 1, 1, 0)
	id := uuid.New()
	local.SetUUID(id)
	s.propagateUpdate(nil, []*table.Path{local})
	require.NotNil(t, s.uuidMap.get(id))

	s.propagateUpdate(source, []*table.Path{addPathEVPNMacPath(t, source.peerInfo.Load(), 2, 2, 1)})
	require.Empty(t, s.uuidMap.paths)
	require.Error(t, deleteByUUID(s, id))
}
