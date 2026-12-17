// Copyright (C) 2016-2019 Nippon Telegraph and Telephone Corporation.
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
	"cmp"
	"log/slog"
	"net"
	"slices"
	"strings"

	"github.com/k-sone/critbitgo"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

type ROA struct {
	Family  int
	Network *net.IPNet
	MaxLen  uint8
	AS      uint32
	Src     string
	// stale is set by MarkStale while the cache sends its records again.
	// It is the only field that changes after the ROA is added to the
	// table. Like the table, it is read and written under the lock that
	// protects the table.
	stale bool
}

func NewROA(family int, prefixByte []byte, prefixLen uint8, maxLen uint8, as uint32, src string) *ROA {
	p := make([]byte, len(prefixByte))
	bits := net.IPv4len * 8
	if family == bgp.AFI_IP6 {
		bits = net.IPv6len * 8
	}
	copy(p, prefixByte)
	return &ROA{
		Family: family,
		Network: &net.IPNet{
			IP:   p,
			Mask: net.CIDRMask(int(prefixLen), bits),
		},
		MaxLen: maxLen,
		AS:     as,
		Src:    src,
	}
}

func (r *ROA) Equal(roa *ROA) bool {
	if r.MaxLen == roa.MaxLen && r.Src == roa.Src && r.AS == roa.AS {
		return true
	}
	return false
}

type roaBucket struct {
	network *net.IPNet
	entries []*ROA
}

func (r *roaBucket) GetEntries() []*ROA {
	return r.entries
}

type ROATable struct {
	trees  map[bgp.Family]*critbitgo.Net
	logger *slog.Logger
}

func NewROATable(logger *slog.Logger) *ROATable {
	m := make(map[bgp.Family]*critbitgo.Net)
	m[bgp.RF_IPv4_UC] = critbitgo.NewNet()
	m[bgp.RF_IPv6_UC] = critbitgo.NewNet()
	return &ROATable{
		trees:  m,
		logger: logger,
	}
}

func (rt *ROATable) roa2tree(roa *ROA) *critbitgo.Net {
	tree := rt.trees[bgp.RF_IPv4_UC]
	if roa.Family == bgp.AFI_IP6 {
		tree = rt.trees[bgp.RF_IPv6_UC]
	}
	return tree
}

func (rt *ROATable) getBucket(roa *ROA) *roaBucket {
	tree := rt.roa2tree(roa)
	b, ok, _ := tree.Get(roa.Network)
	if !ok {
		b := &roaBucket{
			network: roa.Network,
			entries: make([]*ROA, 0),
		}
		if err := tree.Add(roa.Network, b); err != nil {
			rt.logger.Error("Failed to add ROA",
				slog.String("Topic", "rpki"),
				slog.String("Network", roa.Network.String()),
				slog.Int("MaxLen", int(roa.MaxLen)),
				slog.Uint64("AS", uint64(roa.AS)),
				slog.String("Src", roa.Src),
				slog.String("Error", err.Error()))
		}
		return b
	}
	return b.(*roaBucket)
}

func (rt *ROATable) Add(roa *ROA) {
	b := rt.getBucket(roa)
	for _, r := range b.entries {
		if r.Equal(roa) {
			// we already have the same one. The cache sent it
			// again, so it is not stale.
			r.stale = false
			return
		}
	}
	// Do not sort the bucket here. Sorting all the entries on every insert
	// is slow when a cache sends many VRPs for one prefix. SortROAs sorts
	// a list for display instead.
	b.entries = append(b.entries, roa)
}

func (rt *ROATable) Delete(roa *ROA) {
	tree := rt.roa2tree(roa)
	if b, ok, _ := tree.Get(roa.Network); ok {
		bucket := b.(*roaBucket)
		for i, r := range bucket.entries {
			if r.Equal(roa) {
				bucket.entries = append(bucket.entries[:i], bucket.entries[i+1:]...)
				return
			}
		}
	}
	rt.logger.Info("Can't withdraw a ROA",
		slog.String("Topic", "rpki"),
		slog.String("Network", roa.Network.String()),
		slog.Uint64("AS", uint64(roa.AS)),
		slog.Int("MaxLen", int(roa.MaxLen)),
	)
}

// DeleteAll deletes the ROAs of a cache.
func (rt *ROATable) DeleteAll(network string) {
	rt.deleteFunc(func(r *ROA) bool {
		return r.Src == network
	})
}

// MarkStale marks the ROAs of a cache as stale. Add clears the mark of a ROA
// that the cache sends again, and DeleteStale deletes the ones left.
func (rt *ROATable) MarkStale(network string) {
	for _, tree := range rt.trees {
		tree.Walk(nil, func(_ *net.IPNet, v any) bool {
			for _, r := range v.(*roaBucket).entries {
				if r.Src == network {
					r.stale = true
				}
			}
			return true
		})
	}
}

// DeleteStale deletes the ROAs of a cache that MarkStale marked and the cache
// did not send again.
func (rt *ROATable) DeleteStale(network string) {
	rt.deleteFunc(func(r *ROA) bool {
		return r.Src == network && r.stale
	})
}

// deleteFunc deletes the ROAs for which del returns true, and the prefixes
// that have no ROA left.
func (rt *ROATable) deleteFunc(del func(*ROA) bool) {
	for _, tree := range rt.trees {
		deleteNetworks := make([]*net.IPNet, 0, tree.Size())
		tree.Walk(nil, func(n *net.IPNet, v any) bool {
			b, _ := v.(*roaBucket)
			newEntries := make([]*ROA, 0, len(b.entries))
			for _, r := range b.entries {
				if !del(r) {
					newEntries = append(newEntries, r)
				}
			}
			if len(newEntries) > 0 {
				b.entries = newEntries
			} else {
				deleteNetworks = append(deleteNetworks, n)
			}
			return true
		})
		for _, key := range deleteNetworks {
			if _, _, err := tree.Delete(key); err != nil {
				rt.logger.Error("Failed to delete ROA",
					slog.String("Topic", "rpki"),
					slog.String("Network", key.String()),
					slog.String("Error", err.Error()))
			}
		}
	}
}

func (rt *ROATable) Validate(path *Path) *Validation {
	if path.IsWithdraw || path.IsEOR() {
		// RPKI isn't enabled or invalid path
		return nil
	}
	tree, ok := rt.trees[path.GetFamily()]
	if !ok {
		return nil
	}

	ownAs := path.OriginInfo().source.LocalAS
	asPath := path.GetAsPath()
	var as uint32

	validation := &Validation{
		Status:          oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND,
		Reason:          RPKI_VALIDATION_REASON_TYPE_NONE,
		Matched:         make([]*ROA, 0),
		UnmatchedLength: make([]*ROA, 0),
		UnmatchedAs:     make([]*ROA, 0),
	}

	if asPath == nil || len(asPath.Value) == 0 {
		as = ownAs
	} else {
		param := asPath.Value[len(asPath.Value)-1]
		switch param.GetType() {
		case bgp.BGP_ASPATH_ATTR_TYPE_SEQ:
			asList := param.GetAS()
			if len(asList) == 0 {
				as = ownAs
			} else {
				as = asList[len(asList)-1]
			}
		case bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SET, bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ:
			as = ownAs
		default:
			// RFC 6811 Section 2: the origin ASN of a route whose final
			// segment is an AS_SET is "NONE", which no VRP matches. The
			// zero value of as never matches in the lookup below, so a
			// covering VRP makes the route invalid instead of not-found.
		}
	}

	r := nlriToIPNet(path.GetNlri())
	prefixLen, _ := r.Mask.Size()
	var bucket *roaBucket
	tree.WalkMatch(r, func(r *net.IPNet, v any) bool {
		bucket, _ = v.(*roaBucket)
		for _, r := range bucket.entries {
			if prefixLen <= int(r.MaxLen) {
				if r.AS != 0 && r.AS == as {
					validation.Matched = append(validation.Matched, r)
				} else {
					validation.UnmatchedAs = append(validation.UnmatchedAs, r)
				}
			} else {
				validation.UnmatchedLength = append(validation.UnmatchedLength, r)
			}
		}
		return true
	})

	if len(validation.Matched) != 0 {
		validation.Status = oc.RPKI_VALIDATION_RESULT_TYPE_VALID
		validation.Reason = RPKI_VALIDATION_REASON_TYPE_NONE
	} else if len(validation.UnmatchedAs) != 0 {
		validation.Status = oc.RPKI_VALIDATION_RESULT_TYPE_INVALID
		validation.Reason = RPKI_VALIDATION_REASON_TYPE_AS
	} else if len(validation.UnmatchedLength) != 0 {
		validation.Status = oc.RPKI_VALIDATION_RESULT_TYPE_INVALID
		validation.Reason = RPKI_VALIDATION_REASON_TYPE_LENGTH
	} else {
		validation.Status = oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND
		validation.Reason = RPKI_VALIDATION_REASON_TYPE_NONE
	}

	return validation
}

func (rt *ROATable) Info(family bgp.Family) (map[string]uint32, map[string]uint32) {
	records := make(map[string]uint32)
	prefixes := make(map[string]uint32)

	if tree, ok := rt.trees[family]; ok {
		tree.Walk(nil, func(_ *net.IPNet, v any) bool {
			b, _ := v.(*roaBucket)
			tmpRecords := make(map[string]uint32)
			for _, roa := range b.entries {
				tmpRecords[roa.Src]++
			}

			for src, r := range tmpRecords {
				if r > 0 {
					records[src] += r
					prefixes[src]++
				}
			}
			return true
		})
	}
	return records, prefixes
}

func samePrefix(r1, r2 *ROA) bool {
	l1, _ := r1.Network.Mask.Size()
	l2, _ := r2.Network.Mask.Size()
	return r1.Family == r2.Family && l1 == l2 && r1.Network.IP.Equal(r2.Network.IP)
}

// SortROAs sorts each run of ROAs for the same prefix in a list returned by
// List by MaxLen, AS and Src. The order of the prefixes is kept. List returns
// the ROAs of one prefix next to each other, so this gives a stable order for
// display. The fields used here are not changed after a ROA is added to the
// table, so the caller can sort the list without holding the lock that
// protects the table.
func SortROAs(l []*ROA) {
	for start := 0; start < len(l); {
		end := start + 1
		for end < len(l) && samePrefix(l[start], l[end]) {
			end++
		}
		slices.SortFunc(l[start:end], func(r1, r2 *ROA) int {
			if c := cmp.Compare(r1.MaxLen, r2.MaxLen); c != 0 {
				return c
			}
			if c := cmp.Compare(r1.AS, r2.AS); c != 0 {
				return c
			}
			return strings.Compare(r1.Src, r2.Src)
		})
		start = end
	}
}

func (rt *ROATable) List(family bgp.Family) ([]*ROA, error) {
	var rfList []bgp.Family
	switch family {
	case bgp.RF_IPv4_UC:
		rfList = []bgp.Family{bgp.RF_IPv4_UC}
	case bgp.RF_IPv6_UC:
		rfList = []bgp.Family{bgp.RF_IPv6_UC}
	default:
		rfList = []bgp.Family{bgp.RF_IPv4_UC, bgp.RF_IPv6_UC}
	}
	l := make([]*ROA, 0)
	for _, rf := range rfList {
		if tree, ok := rt.trees[rf]; ok {
			tree.Walk(nil, func(_ *net.IPNet, v any) bool {
				b, _ := v.(*roaBucket)
				l = append(l, b.entries...)
				return true
			})
		}
	}
	return l, nil
}
