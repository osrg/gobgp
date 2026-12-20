// Copyright (C) 2026 Pau Nadeu.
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
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// Labeled unicast takes the prefix strings of unicast, with the same
// lookup types. The label is not part of the key.
func TestSelectLabeledUnicastPrefixStrings(t *testing.T) {
	labeled := func(s string, label uint32) bgp.NLRI {
		nlri, err := bgp.NewLabeledIPAddrPrefix(netip.MustParsePrefix(s), *bgp.NewMPLSLabelStack(label))
		require.NoError(t, err)
		return nlri
	}
	newTable := func(family bgp.Family, nlris ...bgp.NLRI) *Table {
		tbl := NewTable(logger, family)
		attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
		for _, nlri := range nlris {
			p := NewPath(family, &PeerInfo{}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
			tbl.setDestination(newDestination(nlri, 0, p))
		}
		return tbl
	}
	selected := func(tbl *Table, key *apiutil.LookupPrefix) []string {
		r, err := tbl.Select(TableSelectOption{LookupPrefixes: []*apiutil.LookupPrefix{key}})
		require.NoError(t, err)
		var out []string
		for _, d := range r.GetDestinations() {
			out = append(out, d.GetNlri().String())
		}
		return out
	}

	tbl := newTable(bgp.RF_IPv4_MPLS, labeled("10.0.0.0/8", 1), labeled("10.1.0.0/16", 2), labeled("10.1.1.0/24", 3))
	require.Equal(t, []string{"10.1.0.0/16"}, selected(tbl, &apiutil.LookupPrefix{Prefix: "10.1.0.0/16"}))
	require.Equal(t, []string{"10.1.0.0/16"}, selected(tbl, &apiutil.LookupPrefix{Prefix: "10.1.0.0/16", LookupOption: apiutil.LOOKUP_EXACT}))
	require.Empty(t, selected(tbl, &apiutil.LookupPrefix{Prefix: "10.1.0.0/17"}))
	require.Equal(t, []string{"10.1.1.0/24"}, selected(tbl, &apiutil.LookupPrefix{Prefix: "10.1.1.7"}), "an address is a longest-prefix match, as for unicast")
	require.ElementsMatch(t, []string{"10.1.0.0/16", "10.1.1.0/24"}, selected(tbl, &apiutil.LookupPrefix{Prefix: "10.1.0.0/16", LookupOption: apiutil.LOOKUP_LONGER}))
	require.ElementsMatch(t, []string{"10.0.0.0/8", "10.1.0.0/16"}, selected(tbl, &apiutil.LookupPrefix{Prefix: "10.1.0.0/16", LookupOption: apiutil.LOOKUP_SHORTER}))
	_, err := tbl.Select(TableSelectOption{LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "2001:db8::/32"}}})
	require.Error(t, err, "an IPv6 key on an IPv4 table")

	tbl6 := newTable(bgp.RF_IPv6_MPLS, labeled("2001:db8::/32", 1))
	require.Equal(t, []string{"2001:db8::/32"}, selected(tbl6, &apiutil.LookupPrefix{Prefix: "2001:db8::1"}))
	require.Equal(t, []string{"2001:db8::/32"}, selected(tbl6, &apiutil.LookupPrefix{Prefix: "2001:db8::/32"}))
	_, err = tbl6.Select(TableSelectOption{LookupPrefixes: []*apiutil.LookupPrefix{{Prefix: "10.0.0.0/8"}}})
	require.Error(t, err, "an IPv4 key on an IPv6 table")
}
