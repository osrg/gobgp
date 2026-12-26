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

package table

import (
	"slices"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// RFC 9234 Section 5: the procedures "MUST NOT be applied to other address families by default".
func isOnlyToCustomerFamily(family bgp.Family) bool {
	return family == bgp.RF_IPv4_UC || family == bgp.RF_IPv6_UC
}

func (info *PeerInfo) setRole(role bgp.BGPRole) {
	info.role = &role
	switch role {
	case bgp.BGP_ROLE_CUSTOMER, bgp.BGP_ROLE_RS_CLIENT, bgp.BGP_ROLE_PEER:
		info.ingressOTC = bgp.NewPathAttributeOTC(info.AS)
	}
	switch role {
	case bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_RS, bgp.BGP_ROLE_PEER:
		info.egressOTC = bgp.NewPathAttributeOTC(info.LocalAS)
	}
}

// IsRouteLeak reports whether path is a leak when it is received from the peer
// (RFC 9234 Section 5, ingress rules 1 and 2).
func (info *PeerInfo) IsRouteLeak(path *Path) bool {
	if info == nil || info.role == nil || path.IsWithdraw || !isOnlyToCustomerFamily(path.GetFamily()) {
		return false
	}
	otc := path.getPathAttr(bgp.BGP_ATTR_TYPE_OTC)
	if otc == nil {
		return false
	}
	switch *info.role {
	case bgp.BGP_ROLE_PROVIDER, bgp.BGP_ROLE_RS:
		return true
	case bgp.BGP_ROLE_PEER:
		return otc.(*bgp.PathAttributeOTC).AS != info.AS
	}
	return false
}

// IsOnlyToCustomer reports whether path must not be sent to the peer, because
// it may go only to customers (RFC 9234 Section 5, egress rule 2).
func (info *PeerInfo) IsOnlyToCustomer(path *Path) bool {
	if info == nil || info.role == nil || path.IsWithdraw || !isOnlyToCustomerFamily(path.GetFamily()) {
		return false
	}
	switch *info.role {
	case bgp.BGP_ROLE_CUSTOMER, bgp.BGP_ROLE_RS_CLIENT, bgp.BGP_ROLE_PEER:
		return path.getPathAttr(bgp.BGP_ATTR_TYPE_OTC) != nil
	}
	return false
}

// WithoutIngressOTC returns path without the OTC attribute that was added when
// the path was received. An attribute that the peer sent is kept.
func (path *Path) WithoutIngressOTC() *Path {
	info := path.GetSource()
	if path.IsWithdraw || info == nil || info.ingressOTC == nil {
		return path
	}
	if otc, _ := path.getPathAttr(bgp.BGP_ATTR_TYPE_OTC).(*bgp.PathAttributeOTC); otc != info.ingressOTC {
		return path
	}
	path = path.Clone(false)
	path.delPathAttr(bgp.BGP_ATTR_TYPE_OTC)
	return path
}

func (info *PeerInfo) needsEgressOTC(path *Path) bool {
	return info.egressOTC != nil && !path.IsWithdraw && isOnlyToCustomerFamily(path.GetFamily()) &&
		path.getPathAttr(bgp.BGP_ATTR_TYPE_OTC) == nil
}

// withIngressOTC returns attrs with the OTC attribute that a route received
// from the peer gets when it has none. attrs is not changed.
func (info *PeerInfo) withIngressOTC(attrs []bgp.PathAttributeInterface) []bgp.PathAttributeInterface {
	i := len(attrs)
	for n, a := range attrs {
		t := a.GetType()
		if t == bgp.BGP_ATTR_TYPE_OTC {
			return attrs
		}
		if t > bgp.BGP_ATTR_TYPE_OTC && i == len(attrs) {
			i = n
		}
	}
	return slices.Insert(slices.Clip(attrs), i, bgp.PathAttributeInterface(info.ingressOTC))
}
