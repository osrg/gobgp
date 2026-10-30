// Copyright (C) 2014 Nippon Telegraph and Telephone Corporation.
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
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"iter"
	"log/slog"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gaissmai/bart"
	"github.com/segmentio/fasthash/fnv1a"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func addrPrefixOnlySerialize(nlri bgp.NLRI) []byte {
	switch T := nlri.(type) {
	case *bgp.IPAddrPrefix:
		byteLen := T.Prefix.Addr().BitLen() / 8
		b := make([]byte, byteLen+1)
		copy(b, T.Prefix.Addr().AsSlice())
		b[byteLen] = uint8(T.Prefix.Bits())
		return b
	case *bgp.LabeledVPNIPAddrPrefix:
		byteLen := T.Prefix.Addr().BitLen() / 8
		// RD and length
		b := make([]byte, byteLen+9)
		serializedRD, _ := T.RD.Serialize()
		copy(b, serializedRD)
		copy(b[8:], T.Prefix.Addr().AsSlice())
		b[8+byteLen] = uint8(T.Prefix.Bits())
		return b
	case *bgp.LsAddrPrefix:
		// As in tableKey, a BGP-LS NLRI is told apart by its full
		// serialized form: String omits fields (the OSPF area of a node)
		// that make two NLRIs different destinations.
		if serialized, err := T.Serialize(); err == nil {
			return serialized
		}
	}
	return []byte(nlri.String())
}

// destinationString names the destination of nlri as a string that tells
// apart the destinations the table tells apart, see addrPrefixOnlySerialize.
// It is the NLRI string, except for BGP-LS: the string omits fields (the
// OSPF area of a node) that make two NLRIs different destinations, so the
// serialized NLRI follows it in hex. It stays printable for logs.
func destinationString(nlri bgp.NLRI) string {
	s := nlri.String()
	if ls, ok := nlri.(*bgp.LsAddrPrefix); ok {
		if serialized, err := ls.Serialize(); err == nil {
			return s + " " + hex.EncodeToString(serialized)
		}
	}
	return s
}

func AddrPrefixOnlyCompare(a, b bgp.NLRI) int {
	return bytes.Compare(addrPrefixOnlySerialize(a), addrPrefixOnlySerialize(b))
}

// used internally, should not be aliassed
type (
	addrPrefixKey uint64
	macKey        uint64
)

type TableSelectOption struct {
	ID             string
	AS             uint32
	LookupPrefixes []*apiutil.LookupPrefix
	VRF            *Vrf
	adj            bool
	Best           bool
	MultiPath      bool
}

func tableKey(nlri bgp.NLRI) addrPrefixKey {
	h := fnv1a.Init64
	switch T := nlri.(type) {
	case *bgp.IPAddrPrefix:
		h = fnv1a.AddBytes64(h, T.Prefix.Addr().AsSlice())
		h = fnv1a.AddBytes64(h, []byte{uint8(T.Prefix.Bits())})
	case *bgp.LabeledVPNIPAddrPrefix:
		serializedRD, _ := T.RD.Serialize()
		h = fnv1a.AddBytes64(h, serializedRD)
		h = fnv1a.AddBytes64(h, T.Prefix.Addr().AsSlice())
		h = fnv1a.AddBytes64(h, []byte{uint8(T.Prefix.Bits())})
	case *bgp.LsAddrPrefix:
		// BGP-LS NLRIs must be keyed on their full serialized form so that
		// otherwise-identical NLRIs differing only by Protocol-ID (e.g. IS-IS
		// L1 vs L2) or Identifier are stored as distinct destinations rather
		// than colliding on a String()-derived key.
		if serialized, err := T.Serialize(); err == nil {
			h = fnv1a.AddBytes64(h, serialized)
		} else {
			h = fnv1a.AddString64(h, nlri.String())
		}
	default:
		h = fnv1a.AddString64(h, nlri.String())
	}
	return addrPrefixKey(h)
}

// destinationShard is a sharded bucket that owns both the map subset and the lock
// that protects both map operations and destination data within this shard.
//
// mp holds the first destination of every key. The destinations whose
// NLRI differs from it but has the same key, a collision of the 64-bit
// hash, follow it in collisions[key] in the order they were inserted. A
// key almost never collides, so a destination costs one map entry and no
// slice, and collisions stays nil.
//
// Both maps are created by the first insert into them. Reading a nil map
// is valid, so only the write paths have to create them. Use the methods
// below rather than the maps, so that the collisions are never missed.
type destinationShard struct {
	mu         sync.RWMutex
	mp         map[addrPrefixKey]*destination
	collisions map[addrPrefixKey][]*destination
}

// destinationShardCount is the number of shards of a table that several
// goroutines write at the same time. Only the Loc-RIB is such a table: a
// path is installed by the goroutine of the peer it came from. An adj-RIB
// and the table Table.Select returns are written by one goroutine, so they
// take singleShard.
//
// Both counts must be a power of two, because the shard is picked with a
// mask.
const (
	destinationShardCount = 2048
	singleShard           = 1
)

// lookup returns the destination of nlri, whose key is key, or nil. The
// caller must hold the lock.
func (s *destinationShard) lookup(key addrPrefixKey, nlri bgp.NLRI) *destination {
	d, ok := s.mp[key]
	if !ok {
		return nil
	}
	if AddrPrefixOnlyCompare(d.nlri, nlri) == 0 {
		return d
	}
	for _, d := range s.collisions[key] {
		if AddrPrefixOnlyCompare(d.nlri, nlri) == 0 {
			return d
		}
	}
	return nil
}

// first returns the destination that was inserted first under key, or
// nil. The caller must hold the lock.
func (s *destinationShard) first(key addrPrefixKey) *destination {
	return s.mp[key]
}

// add inserts dest, whose NLRI is not in the shard yet, under key. It
// reports whether another destination already has that key. The caller
// must hold the write lock.
func (s *destinationShard) add(key addrPrefixKey, dest *destination) (collision bool) {
	if _, ok := s.mp[key]; !ok {
		if s.mp == nil {
			s.mp = make(map[addrPrefixKey]*destination)
		}
		s.mp[key] = dest
		return false
	}
	if s.collisions == nil {
		s.collisions = make(map[addrPrefixKey][]*destination)
	}
	s.collisions[key] = append(s.collisions[key], dest)
	return true
}

// set replaces the destination of the NLRI of dest with dest, or inserts
// dest if the NLRI is not in the shard. It returns the destination it
// replaced, or nil, and reports whether dest was inserted under a key that
// another destination already has. The caller must hold the write lock.
func (s *destinationShard) set(key addrPrefixKey, dest *destination) (collision bool, replaced *destination) {
	// When mp has no destination under key, collisions[key] is empty too,
	// so dest goes into mp directly. d is nil then.
	d, ok := s.mp[key]
	if !ok || AddrPrefixOnlyCompare(d.nlri, dest.nlri) == 0 {
		if s.mp == nil {
			s.mp = make(map[addrPrefixKey]*destination)
		}
		s.mp[key] = dest
		return false, d
	}
	for i, d := range s.collisions[key] {
		if AddrPrefixOnlyCompare(d.nlri, dest.nlri) == 0 {
			s.collisions[key][i] = dest
			return false, d
		}
	}
	return s.add(key, dest), nil
}

// remove removes the destination of nlri, whose key is key, if the shard
// holds it. When the first destination of a key goes, the next one of
// collisions[key] takes its place, so the order of the others is kept.
// The caller must hold the write lock.
func (s *destinationShard) remove(key addrPrefixKey, nlri bgp.NLRI) {
	d, ok := s.mp[key]
	if !ok {
		return
	}
	if AddrPrefixOnlyCompare(d.nlri, nlri) == 0 {
		if s.collisions == nil {
			delete(s.mp, key)
			return
		}
		others := s.collisions[key]
		if len(others) == 0 {
			delete(s.mp, key)
			return
		}
		s.mp[key] = others[0]
		s.setCollisions(key, slices.Delete(others, 0, 1))
		return
	}
	others := s.collisions[key]
	for i, d := range others {
		if AddrPrefixOnlyCompare(d.nlri, nlri) == 0 {
			s.setCollisions(key, slices.Delete(others, i, i+1))
			return
		}
	}
}

func (s *destinationShard) setCollisions(key addrPrefixKey, others []*destination) {
	if len(others) != 0 {
		s.collisions[key] = others
		return
	}
	delete(s.collisions, key)
	if len(s.collisions) == 0 {
		s.collisions = nil
	}
}

// numCollisions returns the number of destinations that share their key
// with a destination inserted before them. The caller must hold the lock.
func (s *destinationShard) numCollisions() int {
	n := 0
	for _, others := range s.collisions {
		n += len(others)
	}
	return n
}

// all yields every destination of the shard: first the destinations in
// mp, then the ones in collisions. The caller must hold the lock for the
// whole iteration and must not insert or remove destinations during it.
func (s *destinationShard) all() iter.Seq[*destination] {
	return func(yield func(*destination) bool) {
		for _, d := range s.mp {
			if !yield(d) {
				return
			}
		}
		for _, others := range s.collisions {
			for _, d := range others {
				if !yield(d) {
					return
				}
			}
		}
	}
}

type destinationShards []destinationShard

// Destinations holds the destinations of one table, split over mask+1
// shards to keep the lock per destination short.
//
// The shards are allocated by the first insert. gobgp creates a table for
// every address family of the Loc-RIB and of every peer's adj-RIB, and most
// of them never hold a route, so an empty Destinations must stay small.
type Destinations struct {
	shards atomic.Pointer[destinationShards]
	// mask is the shard count minus one. It is set at construction and
	// never changes.
	mask uint32
}

// newDestinations panics if shardCount is not a power of two. The shard is
// picked with a mask, so any other count would leave part of the shards
// unreachable. It is a programming error in the caller.
func newDestinations(shardCount uint32) *Destinations {
	if shardCount == 0 || shardCount&(shardCount-1) != 0 {
		panic(fmt.Sprintf("shard count %d is not a power of two", shardCount))
	}
	return &Destinations{mask: shardCount - 1}
}

// loadShards returns the shards, or nil if nothing has been inserted yet.
// Ranging over the result is the way to walk every shard.
func (d *Destinations) loadShards() []destinationShard {
	s := d.shards.Load()
	if s == nil {
		return nil
	}
	return *s
}

// getShard returns the shard for a given NLRI, or nil if nothing has been
// inserted into this Destinations yet.
func (d *Destinations) getShard(nlri bgp.NLRI) *destinationShard {
	s := d.shards.Load()
	if s == nil {
		return nil
	}
	key := tableKey(nlri)
	return &(*s)[uint32(key)&d.mask]
}

// getShardForInsert returns the shard for a given NLRI and allocates the
// shards if this is the first insert. The loser of a race drops the shards it
// allocated and uses the winner's, so every insert goes to the same shards.
func (d *Destinations) getShardForInsert(nlri bgp.NLRI) *destinationShard {
	s := d.shards.Load()
	if s == nil {
		ns := make(destinationShards, d.mask+1)
		s = &ns
		if !d.shards.CompareAndSwap(nil, s) {
			s = d.shards.Load()
		}
	}
	key := tableKey(nlri)
	return &(*s)[uint32(key)&d.mask]
}

// iterateAllDestinations calls fn for each destination across all shards.
// Rlock will be hold per shard during the call of fn callback.
func (d *Destinations) iterateAllDestinations(fn func(*destination)) {
	shards := d.loadShards()
	for i := range shards {
		shard := &shards[i]
		shard.mu.RLock()
		for dest := range shard.all() {
			fn(dest)
		}
		shard.mu.RUnlock()
	}
}

func (d *Destinations) Get(nlri bgp.NLRI) *destination {
	shard := d.getShard(nlri)
	if shard == nil {
		return nil
	}
	shard.mu.RLock()
	defer shard.mu.RUnlock()

	if dest := shard.lookup(tableKey(nlri), nlri); dest != nil {
		return dest.snapshot()
	}
	return nil
}

func (d *Destinations) InsertUpdate(dest *destination) (collision bool, replaced *destination) {
	shard := d.getShardForInsert(dest.nlri)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	return shard.set(tableKey(dest.nlri), dest)
}

func macRouteTargetKey(rt bgp.ExtendedCommunityInterface) (uint64, error) {
	key, err := bgp.ExtCommRouteTargetKey(rt)
	if err == nil || rt == nil {
		return key, err
	}
	// Raw extended communities supplied by the API can encode the same
	// Route Target as a typed community.
	wire, err := rt.Serialize()
	if err != nil {
		return 0, err
	}
	if len(wire) != 8 {
		return 0, bgp.ErrInvalidRouteTarget
	}
	return binary.BigEndian.Uint64(wire), nil
}

func macKeyHash(rt uint64, mac net.HardwareAddr) macKey {
	return macKey(fnv1a.AddBytes64(fnv1a.HashUint64(rt), mac))
}

func evpnMACAddress(nlri bgp.NLRI) net.HardwareAddr {
	if evpn, ok := nlri.(*bgp.EVPNNLRI); ok {
		if mac, ok := evpn.RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute); ok {
			return mac.MacAddress
		}
	}
	return nil
}

type EVPNMacNLRIs struct {
	mp map[macKey]map[*destination]struct{}
	mu *sync.RWMutex
}

func NewEVPNMacNLRIs() *EVPNMacNLRIs {
	return &EVPNMacNLRIs{mp: make(map[macKey]map[*destination]struct{}), mu: &sync.RWMutex{}}
}

func (e *EVPNMacNLRIs) Get(rt bgp.ExtendedCommunityInterface, mac net.HardwareAddr) []*destination {
	key, err := macRouteTargetKey(rt)
	if err != nil {
		return nil
	}
	return e.destinations(macKeyHash(key, mac))
}

func (e *EVPNMacNLRIs) destinations(key macKey) (d []*destination) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if dests, ok := e.mp[key]; ok {
		d = make([]*destination, len(dests))
		i := 0
		for dest := range dests {
			d[i] = dest
			i++
		}
	}
	return d
}

func (e *EVPNMacNLRIs) contains(key macKey, dest *destination) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.mp[key][dest]
	return ok
}

func (e *EVPNMacNLRIs) update(dest *destination, mac net.HardwareAddr, add, remove []uint64) {
	if len(add) == 0 && len(remove) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, rt := range remove {
		key := macKeyHash(rt, mac)
		if dests, ok := e.mp[key]; ok {
			delete(dests, dest)
			if len(dests) == 0 {
				delete(e.mp, key)
			}
		}
	}
	for _, rt := range add {
		key := macKeyHash(rt, mac)
		if e.mp[key] == nil {
			e.mp[key] = make(map[*destination]struct{})
		}
		e.mp[key][dest] = struct{}{}
	}
}

type Table struct {
	Family       bgp.Family
	destinations *Destinations
	logger       *slog.Logger
	// index of evpn prefixes with paths to a specific MAC in a MAC-VRF
	// this is a map[rt, MAC address]map[addrPrefixKey][]nlri
	// this holds a map for a set of prefixes.
	macIndex *EVPNMacNLRIs
	// vpnIdx maps a Route Target to the destinations that have a path with
	// it. Non-nil only for families that carry RT extended communities
	// (VPNV4-6, EVPN, ...).
	vpnIdx *vpnRTIndex
}

// vpnFamilies lists the route families whose paths carry RT extended communities
// and should therefore be indexed in vpnRTIndex.
func isVPNFamily(rf bgp.Family) bool {
	switch rf {
	case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN,
		bgp.RF_IPv4_VPN_MC, bgp.RF_IPv6_VPN_MC,
		bgp.RF_EVPN,
		bgp.RF_FS_IPv4_VPN, bgp.RF_FS_IPv6_VPN,
		bgp.RF_MUP_IPv4, bgp.RF_MUP_IPv6:
		return true
	}
	return false
}

func NewTable(logger *slog.Logger, rf bgp.Family, dsts ...*destination) *Table {
	return newTable(logger, rf, destinationShardCount, dsts...)
}

// newSingleShardTable creates a table that only one goroutine writes.
func newSingleShardTable(logger *slog.Logger, rf bgp.Family) *Table {
	return newTable(logger, rf, singleShard)
}

func newTable(logger *slog.Logger, rf bgp.Family, shardCount uint32, dsts ...*destination) *Table {
	var vpnIdx *vpnRTIndex
	if isVPNFamily(rf) {
		vpnIdx = newVPNRTIndex()
	}
	t := &Table{
		Family:       rf,
		destinations: newDestinations(shardCount),
		logger:       logger,
		macIndex:     NewEVPNMacNLRIs(),
		vpnIdx:       vpnIdx,
	}
	for _, dst := range dsts {
		t.setDestination(dst)
	}
	return t
}

func (t *Table) GetFamily() bgp.Family {
	return t.Family
}

func (t *Table) deletePathsByVrf(vrf *Vrf) []*Path {
	// Early return for families that don't support VRF (no RD in NLRI)
	switch t.Family {
	case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN, bgp.RF_IPv4_VPN_MC, bgp.RF_IPv6_VPN_MC,
		bgp.RF_EVPN, bgp.RF_MUP_IPv4, bgp.RF_MUP_IPv6:
		// These families have RD in their NLRI, continue
	default:
		// Non-VPN family, no paths belong to any VRF
		return nil
	}

	pathList := make([]*Path, 0)
	t.destinations.iterateAllDestinations(func(dest *destination) {
		for _, p := range dest.knownPathList {
			var rd bgp.RouteDistinguisherInterface
			nlri := p.GetNlri()
			switch v := nlri.(type) {
			case *bgp.LabeledVPNIPAddrPrefix:
				rd = v.RD
			case *bgp.EVPNNLRI:
				rd = v.RD()
			case *bgp.MUPNLRI:
				rd = v.RD()
			default:
				return
			}
			if p.IsLocal() && vrf.Rd.String() == rd.String() {
				pathList = append(pathList, p.Clone(true))
				continue
			}
		}
	})
	return pathList
}

func (t *Table) deleteRTCPathsByVrf(vrf *Vrf, vrfs map[string]*Vrf) []*Path {
	pathList := make([]*Path, 0)
	if t.Family != bgp.RF_RTC_UC {
		return pathList
	}
	for lhs := range vrf.ImportRt {
		t.destinations.iterateAllDestinations(func(dest *destination) {
			nlri := dest.GetNlri().(*bgp.RouteTargetMembershipNLRI)
			rhs, _ := nlri.RouteTargetKey()
			if lhs == rhs && isLastTargetUser(vrfs, lhs) {
				for _, p := range dest.knownPathList {
					if p.IsLocal() {
						pathList = append(pathList, p.Clone(true))
						return
					}
				}
			}
		})
	}
	return pathList
}

func (t *Table) validatePath(path *Path) {
	if path == nil {
		t.logger.Error("path is nil",
			slog.String("Topic", "Table"),
			slog.String("Key", t.Family.String()),
		)
	}
	if path.GetFamily() != t.Family {
		t.logger.Error("Invalid path. Family mismatch",
			slog.String("Topic", "Table"),
			slog.String("Key", t.Family.String()),
			slog.Any("Prefix", path.GetPrefix()),
			slog.String("ReceivedRf", path.GetFamily().String()),
		)
	}
	if attr := path.getPathAttr(bgp.BGP_ATTR_TYPE_AS_PATH); attr != nil {
		pathParam := attr.(*bgp.PathAttributeAsPath).Value
		for _, as := range pathParam {
			_, y := as.(*bgp.As4PathParam)
			if !y {
				t.logger.Error("AsPathParam must be converted to As4PathParam",
					slog.String("Topic", "Table"),
					slog.String("Key", t.Family.String()),
					slog.Any("As", as),
				)
			}
		}
	}
	if attr := path.getPathAttr(bgp.BGP_ATTR_TYPE_AS4_PATH); attr != nil {
		t.logger.Error("AS4_PATH must be converted to AS_PATH",
			slog.String("Topic", "Table"),
			slog.String("Key", t.Family.String()),
		)
	}
	if path.GetNlri() == nil {
		t.logger.Error("path's nlri is nil",
			slog.String("Topic", "Table"),
			slog.String("Key", t.Family.String()),
		)
	}
}

// getOrCreateDest gets or creates a destination while holding the shard lock.
// Caller must hold the shard lock before calling this.
func (t *Table) getOrCreateDest(shard *destinationShard, nlri bgp.NLRI, size int) *destination {
	key := tableKey(nlri)
	if dest := shard.lookup(key, nlri); dest != nil {
		return dest
	}
	dest := newDestination(nlri, size)
	shard.add(key, dest)
	return dest
}

// deleteDest removes a destination from the shard.
// Caller must hold the shard lock before calling this.
func (t *Table) deleteDest(shard *destinationShard, dest *destination) {
	// A destination that allocates path IDs stays while an ID other than
	// the reserved zero is in use. One without a Bitmap allocates none.
	if ids := dest.localIdMap; ids != nil {
		count := 0
		for _, v := range ids.bitmap {
			count += bits.OnesCount64(v)
		}
		if len(ids.bitmap) != 0 && count != 1 {
			return
		}
	}

	nlri := dest.GetNlri()
	shard.remove(tableKey(nlri), nlri)
}

func (t *Table) update(newPath *Path, selectionOptions oc.RouteSelectionOptionsConfig) *Update {
	t.validatePath(newPath)

	nlri := newPath.GetNlri()
	shard := t.destinations.getShardForInsert(nlri)

	// Hold shard lock for entire operation - no TOCTOU gap
	shard.mu.Lock()
	defer shard.mu.Unlock()

	dst := t.getOrCreateDest(shard, nlri, 64)
	u, oldPath := dst.Calculate(t.logger, newPath, selectionOptions)

	if len(dst.knownPathList) == 0 {
		t.deleteDest(shard, dst)
	}

	// A withdrawal for a path that is not installed in the table is a no-op.
	// Do not turn it into an Update with identical old and new path lists.
	if newPath.IsWithdraw && oldPath == nil {
		return nil
	}

	// Path.Equal ignores IsWithdraw, and a withdrawal carries the attributes of
	// the path it removes, so the two compare equal. A withdrawal that got this
	// far did remove a path, so it is always a change.
	u.Changed = newPath.IsWithdraw || oldPath == nil || !newPath.Equal(oldPath)
	if oldPath != nil && (newPath.IsWithdraw || newPath.OriginInfo() != oldPath.OriginInfo()) {
		u.Removed = oldPath
	}

	if mac := evpnMACAddress(nlri); mac != nil {
		add, remove := routeTargetChanges(dst, newPath, oldPath, macRouteTargetKey)
		t.macIndex.update(dst, mac, add, remove)
	}

	t.vpnIdx.update(dst, newPath, oldPath)
	return u
}

// GetDestinations returns snapshots of all destinations in the table.
// The snapshots are created while holding shard lock, then the locks are released.
// The returned snapshots can be safely used without holding locks.
// This is safe for iteration but may be expensive for large tables.
func (t *Table) GetDestinations() []*destination {
	destinations := make([]*destination, 0)
	t.destinations.iterateAllDestinations(func(dest *destination) {
		destinations = append(destinations, dest.snapshot())
	})
	return destinations
}

// GetDestination returns a snapshot of the destination for the given NLRI.
// The snapshot can be safely used without holding locks.
// Returns nil if the destination doesn't exist.
func (t *Table) GetDestination(nlri bgp.NLRI) *destination {
	return t.destinations.Get(nlri)
}

// SelectDestination returns a selected/filtered destination for the given NLRI,
// This is a Table-level locked helper that ensures destination methods are called
// with the shard read lock held, preventing races on active destinations.
// Returns nil if the destination doesn't exist or selection produces no paths.
//
// Use this instead of GetDestination() + Select() when you need to select a single
// destination and want the locking to be encapsulated in a single call.
// The shard read lock is held while calling destination.Select().
func (t *Table) SelectDestination(nlri bgp.NLRI, option DestinationSelectOption) *destination {
	shard := t.destinations.getShard(nlri)
	if shard == nil {
		return nil
	}
	shard.mu.RLock()
	defer shard.mu.RUnlock()

	if dest := shard.lookup(tableKey(nlri), nlri); dest != nil {
		// Call Select while holding lock, which returns a new destination
		return dest.Select(option)
	}
	return nil
}

func (t *Table) GetLongerPrefixDestinations(key string) ([]*destination, error) {
	destinations := t.GetDestinations()
	results := make([]*destination, 0, len(destinations))
	switch t.Family {
	case bgp.RF_IPv4_UC, bgp.RF_IPv6_UC, bgp.RF_IPv4_MPLS, bgp.RF_IPv6_MPLS:
		prefix, err := netip.ParsePrefix(key)
		if err != nil {
			return nil, fmt.Errorf("error parsing cidr %s: %v", key, err)
		}

		r := new(bart.Table[*destination])
		for _, dst := range t.GetDestinations() {
			r.Insert(nlriToPrefix(dst.nlri), dst)
		}
		for _, d := range r.Subnets(prefix) {
			results = append(results, d)
		}
	case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN:
		prefixRd, prefix, err := bgp.ParseVPNPrefix(key)
		if err != nil {
			return nil, err
		}

		r := new(bart.Table[*destination])
		for _, dst := range t.GetDestinations() {
			dstRD := dst.nlri.(*bgp.LabeledVPNIPAddrPrefix).RD
			if prefixRd.String() != dstRD.String() {
				continue
			}

			r.Insert(nlriToPrefix(dst.nlri), dst)
		}
		for _, d := range r.Subnets(prefix) {
			results = append(results, d)
		}
	default:
		results = append(results, t.GetDestinations()...)
	}
	return results, nil
}

func (t *Table) GetEvpnDestinationsWithRouteType(typ string) ([]*destination, error) {
	var routeType uint8
	switch strings.ToLower(typ) {
	case "a-d":
		routeType = bgp.EVPN_ROUTE_TYPE_ETHERNET_AUTO_DISCOVERY
	case "macadv":
		routeType = bgp.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT
	case "multicast":
		routeType = bgp.EVPN_INCLUSIVE_MULTICAST_ETHERNET_TAG
	case "esi":
		routeType = bgp.EVPN_ETHERNET_SEGMENT_ROUTE
	case "prefix":
		routeType = bgp.EVPN_IP_PREFIX
	default:
		return nil, fmt.Errorf("unsupported evpn route type: %s", typ)
	}
	destinations := t.GetDestinations()
	results := make([]*destination, 0, len(destinations))
	switch t.Family {
	case bgp.RF_EVPN:
		for _, dst := range destinations {
			if nlri, ok := dst.nlri.(*bgp.EVPNNLRI); !ok {
				return nil, fmt.Errorf("invalid evpn nlri type detected: %T", dst.nlri)
			} else if nlri.RouteType == routeType {
				results = append(results, dst)
			}
		}
	default:
		results = append(results, destinations...)
	}
	return results, nil
}

func (t *Table) GetMUPDestinationsWithRouteType(p string) ([]*destination, error) {
	var routeType uint16
	switch strings.ToLower(p) {
	case "isd":
		routeType = bgp.MUP_ROUTE_TYPE_INTERWORK_SEGMENT_DISCOVERY
	case "dsd":
		routeType = bgp.MUP_ROUTE_TYPE_DIRECT_SEGMENT_DISCOVERY
	case "t1st":
		routeType = bgp.MUP_ROUTE_TYPE_TYPE_1_SESSION_TRANSFORMED
	case "t2st":
		routeType = bgp.MUP_ROUTE_TYPE_TYPE_2_SESSION_TRANSFORMED
	default:
		// use prefix as route key
	}
	destinations := t.GetDestinations()
	results := make([]*destination, 0, len(destinations))
	switch t.Family {
	case bgp.RF_MUP_IPv4, bgp.RF_MUP_IPv6:
		for _, dst := range destinations {
			if nlri, ok := dst.nlri.(*bgp.MUPNLRI); !ok {
				return nil, fmt.Errorf("invalid mup nlri type detected: %T", dst.nlri)
			} else if nlri.RouteType == routeType {
				results = append(results, dst)
			} else if nlri.String() == p {
				results = append(results, dst)
			}
		}
	default:
		results = append(results, destinations...)
	}
	return results, nil
}

func (t *Table) setDestination(dst *destination) {
	collision, replaced := t.destinations.InsertUpdate(dst)
	if collision {
		// Get the first prefix in this collision bucket
		firstPrefix := ""
		if shard := t.destinations.getShard(dst.GetNlri()); shard != nil {
			shard.mu.RLock()
			if first := shard.first(tableKey(dst.GetNlri())); first != nil {
				firstPrefix = first.GetNlri().String()
			}
			shard.mu.RUnlock()
		}

		t.logger.Warn("insert collision detected",
			slog.String("Topic", "Table"),
			slog.String("Key", t.Family.String()),
			slog.String("1stPrefix", firstPrefix),
			slog.String("Prefix", dst.GetNlri().String()),
		)
	}

	if mac := evpnMACAddress(dst.nlri); mac != nil {
		if replaced != nil {
			t.macIndex.update(replaced, mac, nil, routeTargetKeys(macRouteTargetKey, replaced.knownPathList...))
		}
		t.macIndex.update(dst, mac, routeTargetKeys(macRouteTargetKey, dst.knownPathList...), nil)
	}
}

func (t *Table) Bests(id string, as uint32) []*Path {
	paths := make([]*Path, 0)

	shards := t.destinations.loadShards()
	for i := range shards {
		shard := &shards[i]
		shard.mu.RLock()
		for dest := range shard.all() {
			path := dest.GetBestPath(id, as)
			if path != nil {
				paths = append(paths, path)
			}
		}
		shard.mu.RUnlock()
	}
	return paths
}

func (t *Table) MultiBests(id string, sameNeighborAS bool) [][]*Path {
	paths := make([][]*Path, 0)

	shards := t.destinations.loadShards()
	for i := range shards {
		shard := &shards[i]
		shard.mu.RLock()
		for dest := range shard.all() {
			path := dest.GetMultiBestPath(id, sameNeighborAS)
			if path != nil {
				paths = append(paths, path)
			}
		}
		shard.mu.RUnlock()
	}
	return paths
}

func (t *Table) GetKnownPathList(id string, as uint32) []*Path {
	paths := make([]*Path, 0)

	shards := t.destinations.loadShards()
	for i := range shards {
		shard := &shards[i]
		shard.mu.RLock()
		for dest := range shard.all() {
			paths = append(paths, dest.GetKnownPathList(id, as)...)
		}
		shard.mu.RUnlock()
	}
	return paths
}

// GetKnownPathListByDestination returns the known paths of each destination
// as the peer with the given id and AS sees them, best path first.
// Destinations with no such path are skipped.
func (t *Table) GetKnownPathListByDestination(id string, as uint32) [][]*Path {
	var lists [][]*Path

	shards := t.destinations.loadShards()
	for i := range shards {
		shard := &shards[i]
		shard.mu.RLock()
		for dest := range shard.all() {
			if l := dest.GetKnownPathList(id, as); len(l) > 0 {
				lists = append(lists, l)
			}
		}
		shard.mu.RUnlock()
	}
	return lists
}

// GetKnownPathListByRT returns the known paths of each destination that has
// a path with the Route Target rt, as the peer with the given id and AS sees
// them, best path first. Each list holds all paths of the destination, not
// only the paths with rt. Destinations with no such path are skipped.
func (t *Table) GetKnownPathListByRT(id string, as uint32, rt bgp.ExtendedCommunityInterface) [][]*Path {
	var lists [][]*Path
	for _, dst := range t.vpnIdx.destinations(rt) {
		shard := t.destinations.getShard(dst.nlri)
		if shard == nil {
			continue
		}
		shard.mu.RLock()
		l := dst.GetKnownPathList(id, as)
		shard.mu.RUnlock()
		if len(l) > 0 {
			lists = append(lists, l)
		}
	}
	return lists
}

func (t *Table) GetKnownPathListWithMac(id string, as uint32, rt bgp.ExtendedCommunityInterface, mac net.HardwareAddr, onlyBest bool) []*Path {
	rtKey, err := macRouteTargetKey(rt)
	if err != nil {
		return nil
	}
	key := macKeyHash(rtKey, mac)
	var paths []*Path
	dests := t.macIndex.destinations(key)

	// For each destination, lock its shard before accessing
	for _, dst := range dests {
		shard := t.destinations.getShard(dst.nlri)
		if shard == nil {
			continue
		}
		shard.mu.RLock()
		// A path may have lost the requested RT while the lookup waited for
		// the shard lock. Recheck the membership before reading its paths.
		if !t.macIndex.contains(key, dst) {
			shard.mu.RUnlock()
			continue
		}
		if onlyBest {
			path := dst.GetBestPath(id, as)
			if path != nil {
				paths = append(paths, path)
			}
		} else {
			paths = append(paths, dst.GetKnownPathList(id, as)...)
		}
		shard.mu.RUnlock()
	}
	return paths
}

// mustIPAddrPrefix constructs an IPAddrPrefix from a netip.Prefix that is
// guaranteed to be valid by the caller. It panics if prefix is not valid,
// which indicates a programming error in the caller.
func mustIPAddrPrefix(prefix netip.Prefix) *bgp.IPAddrPrefix {
	nlri, err := bgp.NewIPAddrPrefix(prefix)
	if err != nil {
		panic("mustIPAddrPrefix called with invalid prefix: " + err.Error())
	}
	return nlri
}

// checkLookupFamily returns an error when key, an address or a prefix, is
// not of the IPv4 or IPv6 family f, unicast or labeled unicast. An IPv4
// address on an IPv6 table would give a prefix longer than the address. A
// key that does not parse is left to the lookup, which reports it.
func checkLookupFamily(f bgp.Family, key string) error {
	addr, err := netip.ParseAddr(key)
	if err != nil {
		prefix, err := netip.ParsePrefix(key)
		if err != nil {
			return nil
		}
		addr = prefix.Addr()
	}
	if addr.Is4() != isIPv4LookupFamily(f) {
		return fmt.Errorf("%s does not match the %s family", key, f)
	}
	return nil
}

func isIPv4LookupFamily(f bgp.Family) bool {
	return f == bgp.RF_IPv4_UC || f == bgp.RF_IPv4_MPLS
}

// lookupNLRI is the NLRI a prefix-string lookup reads in a unicast or
// labeled-unicast table. A labeled destination is keyed by its prefix, so
// the label stack is left empty.
func lookupNLRI(f bgp.Family, prefix netip.Prefix) bgp.NLRI {
	switch f {
	case bgp.RF_IPv4_MPLS, bgp.RF_IPv6_MPLS:
		nlri, err := bgp.NewLabeledIPAddrPrefix(prefix, *bgp.NewMPLSLabelStack())
		if err != nil {
			panic("lookupNLRI called with invalid prefix: " + err.Error())
		}
		return nlri
	}
	return mustIPAddrPrefix(prefix)
}

// ContainsCIDR checks if one IPNet is a subnet of another.
func containsCIDR(n1, n2 *net.IPNet) bool {
	ones1, _ := n1.Mask.Size()
	ones2, _ := n2.Mask.Size()
	return ones1 <= ones2 && n1.Contains(n2.IP)
}

func (t *Table) Select(option ...TableSelectOption) (*Table, error) {
	id := GLOBAL_RIB_NAME
	var vrf *Vrf
	adj := false
	prefixes := make([]*apiutil.LookupPrefix, 0, len(option))
	best := false
	mp := false
	as := uint32(0)
	for _, o := range option {
		if o.ID != "" {
			id = o.ID
		}
		if o.VRF != nil {
			vrf = o.VRF
		}
		adj = o.adj
		prefixes = append(prefixes, o.LookupPrefixes...)
		best = o.Best
		mp = o.MultiPath
		as = o.AS
	}
	dOption := DestinationSelectOption{ID: id, AS: as, VRF: vrf, adj: adj, Best: best, MultiPath: mp}
	r := newSingleShardTable(nil, t.Family)

	if len(prefixes) != 0 {
		switch t.Family {
		case bgp.RF_IPv4_UC, bgp.RF_IPv6_UC, bgp.RF_IPv4_MPLS, bgp.RF_IPv6_MPLS:
			for _, p := range prefixes {
				key := p.Prefix
				if err := checkLookupFamily(t.Family, key); err != nil {
					return nil, err
				}
				switch p.LookupOption {
				case apiutil.LOOKUP_LONGER:
					ds, err := t.GetLongerPrefixDestinations(key)
					if err != nil {
						return nil, err
					}
					for _, dst := range ds {
						if d := dst.Select(dOption); d != nil {
							r.setDestination(d)
						}
					}
				case apiutil.LOOKUP_SHORTER:
					prefix, err := netip.ParsePrefix(key)
					if err != nil {
						return nil, err
					}
					for i := prefix.Bits(); i >= 0; i-- {
						nlri := lookupNLRI(t.Family, netip.PrefixFrom(prefix.Addr(), i))
						if d := t.SelectDestination(nlri, dOption); d != nil {
							r.setDestination(d)
						}
					}
				default:
					if addr, err := netip.ParseAddr(key); err == nil {
						masklen := 32
						if !isIPv4LookupFamily(t.Family) {
							masklen = 128
						}
						for i := masklen; i >= 0; i-- {
							nlri := lookupNLRI(t.Family, netip.PrefixFrom(addr, i))
							if d := t.SelectDestination(nlri, dOption); d != nil {
								r.setDestination(d)
								break
							}
						}
					} else {
						prefix, err := netip.ParsePrefix(key)
						if err != nil {
							return nil, err
						}
						nlri := lookupNLRI(t.Family, prefix)
						if d := t.SelectDestination(nlri, dOption); d != nil {
							r.setDestination(d)
						}
					}
				}
			}
		case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN:
			f := func(prefixStr string) error {
				rd, p, err := bgp.ParseVPNPrefix(prefixStr)
				if err != nil {
					return err
				}

				nlri, _ := bgp.NewLabeledVPNIPAddrPrefix(p, *bgp.NewMPLSLabelStack(), rd)
				if d := t.SelectDestination(nlri, dOption); d != nil {
					r.setDestination(d)
				}
				return nil
			}

			for _, p := range prefixes {
				switch p.LookupOption {
				case apiutil.LOOKUP_LONGER:
					_, prefix, err := net.ParseCIDR(p.Prefix)
					if err != nil {
						return nil, err
					}

					if p.RD == "" {
						for _, dst := range t.GetDestinations() {
							tablePrefix := nlriToIPNet(dst.nlri)

							if containsCIDR(prefix, tablePrefix) {
								r.setDestination(dst)
							}
						}

						return r, nil
					}

					ds, err := t.GetLongerPrefixDestinations(p.RD + ":" + p.Prefix)
					if err != nil {
						return nil, err
					}

					for _, dst := range ds {
						if d := dst.Select(dOption); d != nil {
							r.setDestination(d)
						}
					}
				case apiutil.LOOKUP_SHORTER:
					addr, prefix, err := net.ParseCIDR(p.Prefix)
					if err != nil {
						return nil, err
					}

					if p.RD == "" {
						for _, dst := range t.GetDestinations() {
							tablePrefix := nlriToIPNet(dst.nlri)

							if containsCIDR(tablePrefix, prefix) {
								r.setDestination(dst)
							}
						}

						return r, nil
					}

					rd, err := bgp.ParseRouteDistinguisher(p.RD)
					if err != nil {
						return nil, err
					}

					ones, _ := prefix.Mask.Size()
					for i := ones; i >= 0; i-- {
						_, prefix, _ := net.ParseCIDR(addr.String() + "/" + strconv.Itoa(i))

						err := f(rd.String() + ":" + prefix.String())
						if err != nil {
							return nil, err
						}
					}
				default:
					if p.RD == "" {
						for _, dst := range t.GetDestinations() {
							net := nlriToIPNet(dst.nlri)
							if net.String() == p.Prefix {
								r.setDestination(dst)
							}
						}

						return r, nil
					}

					err := f(p.RD + ":" + p.Prefix)
					if err != nil {
						return nil, err
					}
				}
			}
		case bgp.RF_EVPN:
			for _, p := range prefixes {
				// Uses LookupPrefix.Prefix as EVPN Route Type string
				ds, err := t.GetEvpnDestinationsWithRouteType(p.Prefix)
				if err != nil {
					return nil, err
				}
				for _, dst := range ds {
					if d := dst.Select(dOption); d != nil {
						r.setDestination(d)
					}
				}
			}
		case bgp.RF_MUP_IPv4, bgp.RF_MUP_IPv6:
			for _, p := range prefixes {
				ds, err := t.GetMUPDestinationsWithRouteType(p.Prefix)
				if err != nil {
					return nil, err
				}
				for _, dst := range ds {
					if d := dst.Select(dOption); d != nil {
						r.setDestination(d)
					}
				}
			}
		default:
			return nil, fmt.Errorf("route filtering is not supported for this family")
		}
	} else {
		// Iterate with shard-level locking to ensure destination methods
		// are called while holding the appropriate lock
		shards := t.destinations.loadShards()
		for i := range shards {
			shard := &shards[i]
			shard.mu.RLock()
			for dest := range shard.all() {
				if d := dest.Select(dOption); d != nil {
					// setDestination expects to receive destinations that can be
					// safely stored (snapshots or newly created). Since Select()
					// returns a new destination, this is safe.
					r.setDestination(d)
				}
			}
			shard.mu.RUnlock()
		}
	}
	return r, nil
}

type TableInfo struct {
	NumDestination int
	NumPath        int
	NumAccepted    int
	NumCollision   int
}

type TableInfoOptions struct {
	ID  string
	AS  uint32
	VRF *Vrf
}

func (t *Table) Info(option ...TableInfoOptions) *TableInfo {
	var numD, numP, numC int

	id := GLOBAL_RIB_NAME
	var vrf *Vrf
	as := uint32(0)

	for _, o := range option {
		if o.ID != "" {
			id = o.ID
		}
		if o.VRF != nil {
			vrf = o.VRF
		}
		as = o.AS
	}

	shards := t.destinations.loadShards()
	for i := range shards {
		shard := &shards[i]
		shard.mu.RLock()
		numC += shard.numCollisions()
		for d := range shard.all() {
			paths := d.GetKnownPathList(id, as)
			n := len(paths)

			if vrf != nil {
				ps := make([]*Path, 0, len(paths))
				for _, p := range paths {
					if CanImportToVrf(vrf, p) {
						ps = append(ps, p.ToLocal())
					}
				}
				n = len(ps)
			}
			if n != 0 {
				numD++
				numP += n
			}
		}
		shard.mu.RUnlock()
	}
	return &TableInfo{
		NumDestination: numD,
		NumPath:        numP,
		NumCollision:   numC,
	}
}

type routeTargetMap map[uint64]bgp.ExtendedCommunityInterface

func (rtm routeTargetMap) ToSlice() []bgp.ExtendedCommunityInterface {
	s := make([]bgp.ExtendedCommunityInterface, 0, len(rtm))
	for _, rt := range rtm {
		s = append(s, rt)
	}
	return s
}

func (rtm routeTargetMap) Clone() routeTargetMap {
	rts := make(routeTargetMap, len(rtm))
	for key, rt := range rtm {
		rts[key] = rt
	}
	return rts
}

func newRouteTargetMap(s []bgp.ExtendedCommunityInterface) (routeTargetMap, error) {
	m := make(routeTargetMap, len(s))
	for _, rt := range s {
		key, err := bgp.ExtCommRouteTargetKey(rt)
		if err != nil {
			return nil, err
		}
		m[key] = rt
	}
	return m, nil
}
