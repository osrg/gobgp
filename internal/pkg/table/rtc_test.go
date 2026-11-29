package table

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// rtcInterestPath builds a path with the given communities. With none, only a
// default membership can make InterestedIn return true.
func rtcInterestPath(exts ...bgp.ExtendedCommunityInterface) *Path {
	return NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false,
		[]bgp.PathAttributeInterface{bgp.NewPathAttributeExtendedCommunities(exts)}, time.Time{}, false)
}

// referenceRTCInterestedIn scans membership buckets directly, independently of
// the active-length index and any cached masks used by InterestedIn.
func referenceRTCInterestedIn(rtc *RouteTargetMembershipHandler, path *Path) bool {
	if rtc == nil || rtc.s == nil {
		return false
	}
	rtc.s.mu.RLock()
	defer rtc.s.mu.RUnlock()
	for prefix, members := range rtc.s.m {
		if len(members) == 0 {
			continue
		}
		if prefix.len <= 32 {
			return true
		}
		for _, rt := range path.GetRouteTargets() {
			key, err := bgp.ExtCommRouteTargetKey(rt)
			if err != nil {
				continue
			}
			shift := 96 - prefix.len
			if key>>shift == prefix.bits>>shift {
				return true
			}
		}
	}
	return false
}

func TestInterestedInMembershipPrefixes(t *testing.T) {
	var exts []bgp.ExtendedCommunityInterface
	for _, value := range []string{"65000:100", "65000:101", "65001:200", "10.0.0.1:1", "64000.1000:1"} {
		rt, err := bgp.ParseRouteTarget(value)
		assert.NoError(t, err)
		exts = append(exts, rt)
	}
	exts = append(exts,
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 65000, 100, true),
		bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, false))
	check := func(rtc *RouteTargetMembershipHandler) {
		t.Helper()
		if rtc != nil && rtc.s != nil {
			seen := make(map[uint8]bool)
			for _, entry := range rtc.s.masks {
				assert.False(t, seen[entry.length], "duplicate mask length")
				seen[entry.length] = true
				assert.Positive(t, rtc.s.count[entry.length])
				assert.Equal(t, rtMask(entry.length), entry.mask)
			}
			assert.Len(t, seen, len(rtc.s.count))
		}
		groups := [][]bgp.ExtendedCommunityInterface{nil, exts}
		for _, ext := range exts {
			groups = append(groups, []bgp.ExtendedCommunityInterface{ext})
		}
		for _, group := range groups {
			path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false,
				[]bgp.PathAttributeInterface{bgp.NewPathAttributeExtendedCommunities(group)}, time.Time{}, false)
			want := referenceRTCInterestedIn(rtc, path)
			assert.Equal(t, want, rtc.InterestedIn(path), "communities: %v", group)
		}
	}
	check(nil)
	check(&RouteTargetMembershipHandler{})
	rtc := NewRouteTargetMembershipHandler()
	check(rtc)
	var paths []*Path
	for _, ext := range exts[:5] {
		wire, err := ext.Serialize()
		assert.NoError(t, err)
		for length := uint8(33); length <= 96; length++ {
			path := rtcPathFromWire(t, length, 65001, wire, 0)
			rtc.SyncAfterImport(path)
			check(rtc)
			rtc.SyncAfterImport(path.Clone(true))
			check(rtc)
			paths = append(paths, path)
		}
	}
	// Exercise every supported mask together, then remove them incrementally.
	for _, path := range paths {
		rtc.SyncAfterImport(path)
	}
	check(rtc)
	for _, path := range paths {
		rtc.SyncAfterImport(path.Clone(true))
		check(rtc)
	}
	for _, length := range []uint8{0, 32} {
		path := rtcPathFromWire(t, length, 65001, nil, 0)
		rtc.SyncAfterImport(path)
		check(rtc)
		rtc.SyncAfterImport(path.Clone(true))
		check(rtc)
	}
}

func TestRTMSetAddSubHas(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	rt, err := bgp.ParseRouteTarget("65520:1000000")
	assert.NoError(t, err)
	nlri := bgp.NewRouteTargetMembershipNLRI(65000, rt)
	rtHash, ok := rtPrefixOf(nlri)
	assert.True(t, ok)
	defRT := rtPrefix{}

	var nilSet *rtmSet
	nilSet.add(nil)
	nilSet.sub(nil)
	assert.False(t, nilSet.has(rtHash))
	assert.False(t, nilSet.has(defRT))

	s := newRtmSet()
	assert.False(t, s.has(rtHash))
	assert.False(t, s.has(defRT))

	// Non-RTC paths are ignored.
	v4 := NewPath(bgp.RF_IPv4_UC, pi, bgp.PathNLRI{NLRI: &bgp.IPAddrPrefix{}}, false, attrs, time.Now(), false)
	s.add(v4)
	s.sub(v4)
	assert.False(t, s.has(rtHash))

	// Single path: add then withdraw clears the bucket.
	p := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri, ID: 7}, false, attrs, time.Now(), false)
	s.add(p)
	assert.True(t, s.has(rtHash))
	s.sub(p.Clone(true))
	assert.False(t, s.has(rtHash))

	// ADD-PATH: two path IDs for the same (AS, RT); withdrawing one leaves the other.
	p1 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri, ID: 1}, false, attrs, time.Now(), false)
	p2 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri, ID: 2}, false, attrs, time.Now(), false)
	s.add(p1)
	s.add(p2)
	assert.True(t, s.has(rtHash))
	s.sub(p1.Clone(true))
	assert.True(t, s.has(rtHash), "second path-ID must still advertise the RT")
	s.sub(p2.Clone(true))
	assert.False(t, s.has(rtHash))

	// Same RT, different originating AS: independent keys.
	nlriOtherAS := bgp.NewRouteTargetMembershipNLRI(65001, rt)
	pA := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri, ID: 1}, false, attrs, time.Now(), false)
	pB := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlriOtherAS, ID: 1}, false, attrs, time.Now(), false)
	s.add(pA)
	s.add(pB)
	assert.True(t, s.has(rtHash))
	s.sub(pA.Clone(true))
	assert.True(t, s.has(rtHash), "other AS must still hold this RT")
	s.sub(pB.Clone(true))
	assert.False(t, s.has(rtHash))

	// Default (wildcard) RT uses the zero-length prefix.
	nlriDef := bgp.NewRouteTargetMembershipNLRI(0, nil)
	pDef := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlriDef, ID: 1}, false, attrs, time.Now(), false)
	s.add(pDef)
	assert.True(t, s.has(defRT))
	assert.Equal(t, map[uint8]int{0: 1}, s.count)
	s.sub(pDef.Clone(true))
	assert.False(t, s.has(defRT))
	assert.Empty(t, s.count)

	// Spurious withdraw is a no-op on an empty set.
	s.sub(p.Clone(true))
	assert.False(t, s.has(rtHash))
}

func TestRTMSetConcurrent(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	rt, _ := bgp.ParseRouteTarget("65520:1000000")
	nlri := bgp.NewRouteTargetMembershipNLRI(65000, rt)

	s := newRtmSet()

	const goroutines = 20
	const iters = 500
	handler := &RouteTargetMembershipHandler{s: s}
	vpnPath := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false,
		[]bgp.PathAttributeInterface{bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt})}, time.Time{}, false)

	var wg sync.WaitGroup

	// Writers: concurrent add and sub.
	for i := range goroutines {
		wg.Add(1)
		go func(id uint32) {
			defer wg.Done()
			path := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri, ID: id}, false, attrs, time.Now(), false)
			withdraw := path.Clone(true)
			for range iters {
				s.add(path)
				s.sub(withdraw)
			}
		}(uint32(i))
	}

	// Readers: concurrent interest checks, running throughout the writes.
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				_ = handler.InterestedIn(vpnPath)
			}
		}()
	}

	wg.Wait()
}

func TestRouteTargetMembershipHandlerDefaultAndRTs(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	rt1, _ := bgp.ParseRouteTarget("65520:1000000")
	_, err := bgp.ExtCommRouteTargetKey(rt1)
	assert.NoError(t, err)
	nlri1 := bgp.NewRouteTargetMembershipNLRI(65000, rt1)
	p1 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri1}, false, attrs, time.Now(), false)
	p1.remoteID = 1

	rt2, _ := bgp.ParseRouteTarget("65520:1000001")
	nlri2 := bgp.NewRouteTargetMembershipNLRI(65000, rt2)
	p2 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri2}, false, attrs, time.Now(), false)
	p2.remoteID = 2

	nlri3 := bgp.NewRouteTargetMembershipNLRI(0, nil)
	p3 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri3}, false, attrs, time.Now(), false)
	p3.remoteID = 3

	rtc := NewRouteTargetMembershipHandler()
	rtc.SyncAfterImport(p1)
	rtc.SyncAfterImport(p2)
	rtc.SyncAfterImport(p3)

	assert.True(t, rtc.InterestedIn(rtcInterestPath()))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt1)))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt2)))

	// The default RT contains every Route Target, including a withdrawn one.
	rtc.SyncAfterImport(p1.Clone(true))
	assert.True(t, rtc.InterestedIn(rtcInterestPath()))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt1)))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt2)))

	rtc.SyncAfterImport(p3.Clone(true))
	assert.False(t, rtc.InterestedIn(rtcInterestPath()))
	assert.False(t, rtc.InterestedIn(rtcInterestPath(rt1)))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt2)))

	rtc.SyncAfterImport(p2.Clone(true))
	assert.False(t, rtc.InterestedIn(rtcInterestPath(rt2)))
}

// rtcPathFromWire decodes an RTC NLRI of length l with the given origin AS
// and the first octets of rt, the way a received NLRI is decoded.
func rtcPathFromWire(t *testing.T, l uint8, as uint32, rt []byte, id uint32) *Path {
	t.Helper()
	wire := []byte{l, byte(as >> 24), byte(as >> 16), byte(as >> 8), byte(as)}
	if l > 32 {
		wire = append(wire, rt[:(int(l)-32+7)/8]...)
	}
	if l == 0 {
		wire = []byte{0}
	}
	nlri, err := bgp.NLRIFromSlice(bgp.RF_RTC_UC, wire)
	if err != nil {
		t.Fatalf("NLRIFromSlice: %v", err)
	}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}
	return NewPath(bgp.RF_RTC_UC, &PeerInfo{}, bgp.PathNLRI{NLRI: nlri, ID: id}, false, attrs, time.Now(), false)
}

// An RT membership is a prefix of the Route Target. It contains every Route
// Target whose first len-32 bits are the same as its own, whatever the
// boundary cuts through.
func TestRouteTargetMembershipHandlerPrefixMatch(t *testing.T) {
	// 65000:100
	advertised := []byte{0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64}

	rts := []string{
		"65000:100",
		"65000:101",
		"65000:200",
		"65000:0",
		"65000:100000",
		"65001:100",
		"0:0",
		"10.0.0.1:1",
		"64000.1000:1",
	}
	for _, tt := range []struct {
		len   uint8
		all   bool
		match []string
	}{
		{32, true, rts},
		// The type high octet: every two-octet AS Route Target.
		{40, false, []string{"65000:100", "65000:101", "65000:200", "65000:0", "65000:100000", "65001:100", "0:0"}},
		{47, false, []string{"65000:100", "65000:101", "65000:200", "65000:0", "65000:100000", "65001:100", "0:0"}},
		{48, false, []string{"65000:100", "65000:101", "65000:200", "65000:0", "65000:100000", "65001:100", "0:0"}},
		// The high octet of the AS: AS 64768 to 65023.
		{56, false, []string{"65000:100", "65000:101", "65000:200", "65000:0", "65000:100000", "65001:100"}},
		// Every Route Target of AS 65000.
		{64, false, []string{"65000:100", "65000:101", "65000:200", "65000:0", "65000:100000"}},
		{80, false, []string{"65000:100", "65000:101", "65000:200", "65000:0"}},
		{95, false, []string{"65000:100", "65000:101"}},
		{96, false, []string{"65000:100"}},
	} {
		t.Run(strconv.Itoa(int(tt.len)), func(t *testing.T) {
			p := rtcPathFromWire(t, tt.len, 65001, advertised, 0)
			rtc := NewRouteTargetMembershipHandler()
			rtc.SyncAfterImport(p)
			assert.Equal(t, tt.all, rtc.InterestedIn(rtcInterestPath()))
			for _, s := range rts {
				rt, err := bgp.ParseRouteTarget(s)
				assert.NoError(t, err)
				assert.Equal(t, slices.Contains(tt.match, s), rtc.InterestedIn(rtcInterestPath(rt)), s)
			}

			rtc.SyncAfterImport(p.Clone(true))
			assert.False(t, rtc.InterestedIn(rtcInterestPath()))
			for _, s := range rts {
				rt, _ := bgp.ParseRouteTarget(s)
				assert.False(t, rtc.InterestedIn(rtcInterestPath(rt)), s)
			}
			assert.Empty(t, rtc.s.count)
		})
	}
}

// A Route Target part that is all zero is not the default RT. That happens
// with an all-zero Route Target at /96, and with a short prefix whose bits
// are all zero after the trailing bits are cleared, such as 65000:100 at
// /40. Neither may contain every Route Target, and neither may cancel the
// default RT when it is withdrawn, although both carry AS 0 like the default
// RT does.
func TestRouteTargetMembershipHandlerZeroRouteTarget(t *testing.T) {
	zero := make([]byte, 8)
	rt100 := []byte{0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64}
	other, _ := bgp.ParseRouteTarget("10.0.0.1:1")

	for _, tt := range []struct {
		name string
		len  uint8
		rt   []byte
	}{
		{"all-zero route target", 96, zero},
		{"route target prefix of one octet", 40, rt100},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := rtcPathFromWire(t, tt.len, 0, tt.rt, 1)
			key, err := p.GetNlri().(*bgp.RouteTargetMembershipNLRI).RouteTargetKey()
			assert.NoError(t, err)
			assert.Zero(t, key, "the NLRI has to have a zero key for this case to test anything")

			rtc := NewRouteTargetMembershipHandler()
			rtc.SyncAfterImport(p)
			assert.False(t, rtc.InterestedIn(rtcInterestPath()))
			assert.False(t, rtc.InterestedIn(rtcInterestPath(other)))

			def := rtcPathFromWire(t, 0, 0, nil, 1)
			rtc.SyncAfterImport(def)
			assert.True(t, rtc.InterestedIn(rtcInterestPath()))
			rtc.SyncAfterImport(p.Clone(true))
			assert.True(t, rtc.InterestedIn(rtcInterestPath()), "withdrawing it must leave the default RT alone")
			assert.True(t, rtc.InterestedIn(rtcInterestPath(other)))
		})
	}
}

// The default RT (/0) and an NLRI without a Route Target (/32) both contain
// every Route Target, but they are different NLRIs. Withdrawing one must keep
// the other, also when the /32 carries origin AS 0 like the default RT.
func TestRouteTargetMembershipHandlerDefaultAndOriginASOnly(t *testing.T) {
	rt, _ := bgp.ParseRouteTarget("65000:100")
	for _, as := range []uint32{65001, 0} {
		for _, first := range []uint8{0, 32} {
			t.Run(fmt.Sprintf("as %d withdraw /%d", as, first), func(t *testing.T) {
				def := rtcPathFromWire(t, 0, 0, nil, 0)
				asOnly := rtcPathFromWire(t, 32, as, nil, 0)
				rtc := NewRouteTargetMembershipHandler()
				rtc.SyncAfterImport(def)
				rtc.SyncAfterImport(asOnly)

				withdrawn, other := def, asOnly
				if first == 32 {
					withdrawn, other = asOnly, def
				}
				rtc.SyncAfterImport(withdrawn.Clone(true))
				assert.True(t, rtc.InterestedIn(rtcInterestPath()))
				assert.True(t, rtc.InterestedIn(rtcInterestPath(rt)))

				rtc.SyncAfterImport(other.Clone(true))
				assert.False(t, rtc.InterestedIn(rtcInterestPath()))
				assert.False(t, rtc.InterestedIn(rtcInterestPath(rt)))
			})
		}
	}
}

// Covers reports whether the present memberships contain every Route Target
// of an NLRI. Only a membership whose Route Target part is not longer can do
// that, and /0 and /32 both have an empty one.
func TestRouteTargetMembershipHandlerCovers(t *testing.T) {
	rt := []byte{0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64}    // 65000:100
	other := []byte{0x00, 0x02, 0xfd, 0xe9, 0x00, 0x00, 0x00, 0x64} // 65001:100
	nlri := func(p *Path) *bgp.RouteTargetMembershipNLRI {
		return p.GetNlri().(*bgp.RouteTargetMembershipNLRI)
	}
	p0 := rtcPathFromWire(t, 0, 0, nil, 0)
	p32 := rtcPathFromWire(t, 32, 65002, nil, 0)
	p64 := rtcPathFromWire(t, 64, 65002, rt, 0)
	p96 := rtcPathFromWire(t, 96, 65002, rt, 0)
	p96other := rtcPathFromWire(t, 96, 65002, other, 0)
	routeOrigin := rtcPathFromWire(t, 96, 65002, []byte{0x00, 0x03, 0xfd, 0xe8, 0, 0, 0, 0x64}, 0)

	for _, tt := range []struct {
		name    string
		present []*Path
		covered []*Path
		not     []*Path
	}{
		{"nothing", nil, nil, []*Path{p0, p32, p64, p96}},
		{"/96", []*Path{p96}, []*Path{p96}, []*Path{p0, p32, p64, p96other}},
		{"/64", []*Path{p64}, []*Path{p64, p96}, []*Path{p0, p32, p96other}},
		{"/32", []*Path{p32}, []*Path{p0, p32, p64, p96, p96other}, nil},
		{"/0", []*Path{p0}, []*Path{p0, p32, p64, p96, p96other}, nil},
		{"not kept", []*Path{p0}, nil, []*Path{routeOrigin}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rtc := NewRouteTargetMembershipHandler()
			for _, p := range tt.present {
				rtc.SyncAfterImport(p)
			}
			for _, p := range tt.covered {
				assert.True(t, rtc.Covers(nlri(p)), nlri(p).String())
			}
			for _, p := range tt.not {
				assert.False(t, rtc.Covers(nlri(p)), nlri(p).String())
			}
		})
	}
}

func TestRouteTargetMembershipContains(t *testing.T) {
	pi := &PeerInfo{}
	rt100, _ := bgp.ParseRouteTarget("65000:100")
	rt300, _ := bgp.ParseRouteTarget("65001:300")
	origin := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 65000, 100, true)

	p := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{rt100, rt300}, "10.7.0.0/24")
	q := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{origin}, "10.8.0.0/24")
	parse := func(s string) *bgp.RouteTargetMembershipNLRI {
		n, err := bgp.ParseRouteTargetMembershipNLRI(s)
		assert.NoError(t, err)
		return n
	}

	assert.True(t, RouteTargetMembershipContains(parse("65002:65000:100"), p))
	assert.False(t, RouteTargetMembershipContains(parse("65002:65000:200"), p))
	assert.True(t, RouteTargetMembershipContains(parse("65002:65001:0/64"), p), "65001:300 is in AS 65001")
	assert.True(t, RouteTargetMembershipContains(parse("65002:65000:0/64"), p))
	assert.False(t, RouteTargetMembershipContains(parse("65002:65003:0/64"), p))
	assert.True(t, RouteTargetMembershipContains(bgp.NewRouteTargetMembershipNLRI(0, nil), p))

	// A Route Origin is not a Route Target, so nothing contains it.
	assert.False(t, RouteTargetMembershipContains(parse("65002:65000:100"), q))
	assert.False(t, RouteTargetMembershipContains(bgp.NewRouteTargetMembershipNLRI(0, nil), q))
}

// rtmSet keeps an RTC NLRI only when its prefix can contain a Route Target.
// The NLRI may cover all of the Type Field, part of it or none of it.
func TestRTMSetRouteTargetOnly(t *testing.T) {
	for _, tt := range []struct {
		name string
		len  uint8
		rt   []byte
		kept bool
	}{
		{"default", 0, nil, true},
		{"origin AS only", 32, nil, true},
		{"two-octet AS route target", 96, []byte{0x00, 0x02, 0xfd, 0xe8, 0, 0, 0, 1}, true},
		{"IPv4 address route target", 96, []byte{0x01, 0x02, 10, 0, 0, 1, 0, 1}, true},
		{"four-octet AS route target", 96, []byte{0x02, 0x02, 0, 0, 0xfd, 0xe8, 0, 1}, true},
		{"route origin", 96, []byte{0x00, 0x03, 0xfd, 0xe8, 0, 0, 0, 1}, false},
		{"IPv4 address route origin", 96, []byte{0x01, 0x03, 10, 0, 0, 1, 0, 1}, false},
		{"all zero", 96, make([]byte, 8), false},
		{"non-transitive route target", 96, []byte{0x40, 0x02, 0xfd, 0xe8, 0, 0, 0, 1}, false},
		{"route origin at /48", 48, []byte{0x00, 0x03}, false},
		// The sub-type 0x03 loses its last bit at /47, so it fits 0x02.
		{"route origin at /47", 47, []byte{0x00, 0x03}, true},
		{"sub-type 0x04 at /47", 47, []byte{0x00, 0x04}, false},
		{"two-octet AS type at /40", 40, []byte{0x00}, true},
		{"IPv4 address type at /40", 40, []byte{0x01}, true},
		{"four-octet AS type at /40", 40, []byte{0x02}, true},
		{"non-transitive type at /40", 40, []byte{0x40}, false},
		// 0x03 loses its last two bits at /38 and fits all three types.
		{"opaque type at /38", 38, []byte{0x03}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newRtmSet()
			p := rtcPathFromWire(t, tt.len, 65001, tt.rt, 0)
			s.add(p)
			if tt.kept {
				assert.Len(t, s.m, 1)
			} else {
				assert.Empty(t, s.m)
				assert.Empty(t, s.count)
			}
			s.sub(p.Clone(true))
			assert.Empty(t, s.m)
			assert.Empty(t, s.count)
		})
	}
}

// rtmSet keeps count in step with the buckets: count[l] is the number of
// prefixes of length l, a length with no prefix is not listed, and reset
// clears it.
func TestRTMSetCount(t *testing.T) {
	rt := []byte{0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64}
	other := []byte{0x00, 0x02, 0xfd, 0xe9, 0x00, 0x00, 0x00, 0x64}
	s := newRtmSet()

	p96a := rtcPathFromWire(t, 96, 65001, rt, 0)
	p96b := rtcPathFromWire(t, 96, 65002, rt, 0)
	p96c := rtcPathFromWire(t, 96, 65001, other, 0)
	p64 := rtcPathFromWire(t, 64, 65001, rt, 0)
	def := rtcPathFromWire(t, 0, 0, nil, 0)

	s.add(p96a)
	s.add(p64)
	s.add(def)
	s.add(p96b)
	s.add(p96c)
	assert.Equal(t, map[uint8]int{0: 1, 64: 1, 96: 2}, s.count, "p96a and p96b share a bucket, p96c has its own")

	s.sub(p96a.Clone(true))
	assert.Equal(t, map[uint8]int{0: 1, 64: 1, 96: 2}, s.count, "p96b still holds the bucket")
	s.sub(p96b.Clone(true))
	assert.Equal(t, map[uint8]int{0: 1, 64: 1, 96: 1}, s.count)
	s.sub(p96b.Clone(true))
	assert.Equal(t, map[uint8]int{0: 1, 64: 1, 96: 1}, s.count, "a spurious withdraw changes nothing")
	s.sub(p96c.Clone(true))
	s.sub(p64.Clone(true))
	assert.Equal(t, map[uint8]int{0: 1}, s.count, "an unused length is deleted")

	s.reset()
	assert.Empty(t, s.count)
	assert.Empty(t, s.m)
	assert.Empty(t, s.masks)
	s.add(p96a)
	assert.Equal(t, map[uint8]int{96: 1}, s.count, "the set is usable after reset")
	assert.Equal(t, []rtMembershipMask{{length: 96, mask: rtMask(96)}}, s.masks)

	// Both default lengths must stay ahead of ordinary masks, including
	// when one default is withdrawn while the other is still present.
	asOnly := rtcPathFromWire(t, 32, 65001, nil, 0)
	s.add(def)
	s.add(asOnly)
	s.sub(asOnly.Clone(true))
	assert.Equal(t, uint8(0), s.masks[0].length)
	s.add(asOnly)
	s.sub(def.Clone(true))
	assert.Equal(t, uint8(32), s.masks[0].length)
	s.sub(asOnly.Clone(true))
	assert.Equal(t, []rtMembershipMask{{length: 96, mask: rtMask(96)}}, s.masks)
}

func TestRouteTargetMembershipHandlerSameRTAddPath(t *testing.T) {
	pi := &PeerInfo{}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}

	rt1, _ := bgp.ParseRouteTarget("65520:1000000")
	nlri1a := bgp.NewRouteTargetMembershipNLRI(65000, rt1)
	nlri1b := bgp.NewRouteTargetMembershipNLRI(65001, rt1) // same RT, different AS

	// Two ADD-PATH paths for the same (AS=65000, RT=rt1) NLRI, different path IDs.
	p1 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri1a, ID: 1}, false, attrs, time.Now(), false)
	p2 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri1a, ID: 2}, false, attrs, time.Now(), false)
	// Different AS, same RT.
	p3 := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri1b, ID: 1}, false, attrs, time.Now(), false)

	rtc := NewRouteTargetMembershipHandler()
	rtc.SyncAfterImport(p1)
	rtc.SyncAfterImport(p2)
	rtc.SyncAfterImport(p3)
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt1)))

	// Withdraw p1 -- p2 and p3 still hold rt1 interest.
	rtc.SyncAfterImport(p1.Clone(true))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt1)), "still has rt1 via p2 and p3")

	// Withdraw p3 -- p2 still holds rt1 interest.
	rtc.SyncAfterImport(p3.Clone(true))
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt1)), "still has rt1 via p2")

	// Spurious withdraw: same NLRI as p2 but unknown pathID -- must be a no-op.
	pSpurious := NewPath(bgp.RF_RTC_UC, pi, bgp.PathNLRI{NLRI: nlri1a, ID: 99}, true, attrs, time.Now(), false)
	rtc.SyncAfterImport(pSpurious)
	assert.True(t, rtc.InterestedIn(rtcInterestPath(rt1)), "spurious withdraw must not remove rt1 interest")

	// Withdraw p2 -- no more rt1 interest.
	rtc.SyncAfterImport(p2.Clone(true))
	assert.False(t, rtc.InterestedIn(rtcInterestPath(rt1)))
}

func makeVPNNLRI(t *testing.T, prefix string, rdAS, rdVal uint16) bgp.PathNLRI {
	t.Helper()
	rd := bgp.NewRouteDistinguisherTwoOctetAS(rdAS, uint32(rdVal))
	nlri, err := bgp.NewLabeledVPNIPAddrPrefix(
		netip.MustParsePrefix(prefix),
		*bgp.NewMPLSLabelStack(100),
		rd,
	)
	if err != nil {
		t.Fatalf("NewLabeledVPNIPAddrPrefix: %v", err)
	}
	return bgp.PathNLRI{NLRI: nlri}
}

func makeVPNPath(t *testing.T, pi *PeerInfo, rts []bgp.ExtendedCommunityInterface, prefix string) *Path {
	t.Helper()
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeExtendedCommunities(rts),
	}
	return NewPath(bgp.RF_IPv4_VPN, pi, makeVPNNLRI(t, prefix, 65000, 1), false, attrs, time.Now(), false)
}

// vpnWithdrawal returns a withdrawal of path as it is received from a peer:
// it has no attributes, so it has no Route Targets.
func vpnWithdrawal(path *Path) *Path {
	return NewPath(path.GetFamily(), path.GetSource(), bgp.PathNLRI{NLRI: path.GetNlri()}, true, nil, time.Now(), false)
}

func TestVPNRTIndexUpdate(t *testing.T) {
	pi := &PeerInfo{}
	rt1, _ := bgp.ParseRouteTarget("65000:1")
	rt2, _ := bgp.ParseRouteTarget("65000:2")

	p1 := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{rt1}, "10.1.0.0/24")
	p2 := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{rt2}, "10.2.0.0/24")
	d1 := newDestination(p1.GetNlri(), 0, p1)
	d2 := newDestination(p2.GetNlri(), 0, p2)

	idx := newVPNRTIndex()
	assert.Empty(t, idx.destinations(rt1))

	idx.update(d1, p1, nil)
	idx.update(d2, p2, nil)
	assert.Equal(t, []*destination{d1}, idx.destinations(rt1))
	assert.Equal(t, []*destination{d2}, idx.destinations(rt2))

	// A nil Route Target is not a wildcard here. The default RT is handled
	// by a walk of all destinations, not by the index.
	assert.Nil(t, idx.destinations(nil))

	// The last path of d1 is withdrawn, so d1 leaves the set and the set of
	// rt1 is deleted. The withdrawal has no Route Targets.
	d1.knownPathList = nil
	idx.update(d1, vpnWithdrawal(p1), p1)
	assert.Empty(t, idx.destinations(rt1))
	assert.Equal(t, []*destination{d2}, idx.destinations(rt2))
	assert.Len(t, idx.rts, 1)
}

// A destination stays in the set of a Route Target while any of its paths
// has the Route Target. Which path is the best path does not matter.
func TestVPNRTIndexKeepsDestinationWhileAPathHasRT(t *testing.T) {
	rt1, _ := bgp.ParseRouteTarget("65000:1")
	rt2, _ := bgp.ParseRouteTarget("65000:2")

	pa := &PeerInfo{Address: netip.MustParseAddr("10.0.0.1")}
	pb := &PeerInfo{Address: netip.MustParseAddr("10.0.0.2")}
	p1 := makeVPNPath(t, pa, []bgp.ExtendedCommunityInterface{rt1}, "10.3.0.0/24")
	p2 := makeVPNPath(t, pb, []bgp.ExtendedCommunityInterface{rt1, rt2}, "10.3.0.0/24")
	d := newDestination(p1.GetNlri(), 0, p1)

	idx := newVPNRTIndex()
	idx.update(d, p1, nil)
	d.knownPathList = []*Path{p1, p2}
	idx.update(d, p2, nil)
	assert.Equal(t, []*destination{d}, idx.destinations(rt1))
	assert.Equal(t, []*destination{d}, idx.destinations(rt2))

	// p1 is withdrawn, but p2 still has rt1.
	d.knownPathList = []*Path{p2}
	idx.update(d, vpnWithdrawal(p1), p1)
	assert.Equal(t, []*destination{d}, idx.destinations(rt1))
	assert.Equal(t, []*destination{d}, idx.destinations(rt2))

	// p2 is replaced by a path without rt2. No path has rt2 now.
	p3 := makeVPNPath(t, pb, []bgp.ExtendedCommunityInterface{rt1}, "10.3.0.0/24")
	d.knownPathList = []*Path{p3}
	idx.update(d, p3, p2)
	assert.Equal(t, []*destination{d}, idx.destinations(rt1))
	assert.Empty(t, idx.destinations(rt2))
	assert.Len(t, idx.rts, 1)
}

// Only Route Targets are indexed. A Route Origin, or an all-zero extended
// community, uses the same Go type as a two-octet AS Route Target but has a
// different sub-type, so it must not get a set.
func TestVPNRTIndexIgnoresNonRouteTargets(t *testing.T) {
	pi := &PeerInfo{}
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true)
	origin := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_ORIGIN, 65000, 1, true)
	zero := bgp.NewTwoOctetAsSpecificExtended(0, 0, 0, true)
	nonTransitive := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, false)

	p := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{rt, origin, zero, nonTransitive}, "10.6.0.0/24")
	d := newDestination(p.GetNlri(), 0, p)

	idx := newVPNRTIndex()
	idx.update(d, p, nil)
	assert.Equal(t, []*destination{d}, idx.destinations(rt))
	assert.Empty(t, idx.destinations(origin))
	assert.Empty(t, idx.destinations(zero))
	assert.Empty(t, idx.destinations(nonTransitive))
	assert.Len(t, idx.rts, 1)

	d.knownPathList = nil
	idx.update(d, vpnWithdrawal(p), p)
	assert.Empty(t, idx.rts)
}

func TestVPNRTIndexNilInputs(t *testing.T) {
	var nilIdx *vpnRTIndex
	// All methods must be no-ops on a nil receiver.
	nilIdx.update(nil, nil, nil)
	assert.Nil(t, nilIdx.destinations(nil))
}

func TestVPNRTIndexConcurrent(t *testing.T) {
	pi := &PeerInfo{}
	rt1, _ := bgp.ParseRouteTarget("65000:1")
	rt2, _ := bgp.ParseRouteTarget("65000:2")

	idx := newVPNRTIndex()

	const goroutines = 20
	const iters = 200

	var wg sync.WaitGroup

	// Concurrent writers: each goroutine adds and removes its own
	// destinations. The destinations have no paths left, so a withdrawal
	// removes them from the sets.
	for i := range goroutines {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p1 := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{rt1},
				"10."+strconv.Itoa(i)+".1.0/24")
			p2 := makeVPNPath(t, pi, []bgp.ExtendedCommunityInterface{rt2},
				"10."+strconv.Itoa(i)+".2.0/24")
			d1 := newDestination(p1.GetNlri(), 0)
			d2 := newDestination(p2.GetNlri(), 0)
			w1, w2 := vpnWithdrawal(p1), vpnWithdrawal(p2)
			for range iters {
				idx.update(d1, p1, nil)
				idx.update(d2, p2, nil)
				idx.update(d1, w1, p1)
				idx.update(d2, w2, p2)
			}
		}(i)
	}

	// Concurrent readers running throughout the writes.
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				_ = idx.destinations(rt1)
				_ = idx.destinations(nil)
			}
		}()
	}

	wg.Wait()
	assert.Empty(t, idx.rts)
}
