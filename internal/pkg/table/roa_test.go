package table

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
)

func strToASParam(str string) *bgp.PathAttributeAsPath {
	toList := func(asstr, sep string) []uint32 {
		as := make([]uint32, 0)
		l := strings.Split(asstr, sep)
		for _, s := range l {
			v, _ := strconv.ParseUint(s, 10, 32)
			as = append(as, uint32(v))
		}
		return as
	}
	var atype uint8
	var as []uint32
	if strings.HasPrefix(str, "{") {
		atype = bgp.BGP_ASPATH_ATTR_TYPE_SET
		as = toList(str[1:len(str)-1], ",")
	} else if strings.HasPrefix(str, "(") {
		atype = bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SET
		as = toList(str[1:len(str)-1], " ")
	} else {
		atype = bgp.BGP_ASPATH_ATTR_TYPE_SEQ
		as = toList(str, " ")
	}

	return bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(atype, as)})
}

func validateOne(rt *ROATable, cidr, aspathStr string) oc.RpkiValidationResultType {
	ip, r, _ := net.ParseCIDR(cidr)
	length, _ := r.Mask.Size()
	var family bgp.Family
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix(fmt.Sprintf("%s/%d", ip.String(), length)))
	if ip.To4() == nil {
		family = bgp.RF_IPv6_UC
	} else {
		family = bgp.RF_IPv4_UC
	}
	attrs := []bgp.PathAttributeInterface{strToASParam(aspathStr)}
	path := NewPath(family, &PeerInfo{LocalAS: 65500}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)
	ret := rt.Validate(path)
	return ret.Status
}

func TestValidate0(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("192.168.0.0").To4(), 24, 32, 100, ""))
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("192.168.0.0").To4(), 24, 24, 200, ""))

	r := validateOne(table, "192.168.0.0/24", "100")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "192.168.0.0/24", "100 200")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "192.168.0.0/24", "300")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	r = validateOne(table, "192.168.0.0/25", "100")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "192.168.0.0/25", "200")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	r = validateOne(table, "192.168.0.0/25", "300")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)
}

func TestValidate1(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 16, 65000, ""))

	r := validateOne(table, "10.0.0.0/16", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "10.0.0.0/16", "65001")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)
}

func TestValidate2(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)

	var r oc.RpkiValidationResultType

	r = validateOne(table, "10.0.0.0/16", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND)

	r = validateOne(table, "10.0.0.0/16", "65001")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND)
}

func TestValidate3(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 16, 65000, ""))

	r := validateOne(table, "10.0.0.0/8", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND)

	r = validateOne(table, "10.0.0.0/17", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	table = NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 65000, ""))

	r = validateOne(table, "10.0.0.0/17", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)
}

func TestValidate4(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 16, 65000, ""))
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 16, 65001, ""))

	r := validateOne(table, "10.0.0.0/16", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "10.0.0.0/16", "65001")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)
}

func TestValidate5(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 17, 17, 65000, ""))
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.128.0").To4(), 17, 17, 65000, ""))

	r := validateOne(table, "10.0.0.0/16", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND)
}

func TestValidate6(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 8, 32, 0, ""))

	r := validateOne(table, "10.0.0.0/7", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND)

	r = validateOne(table, "10.0.0.0/8", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	r = validateOne(table, "10.0.0.0/24", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)
}

func TestValidate7(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 65000, ""))

	// The origin ASN of a route whose final segment is an AS_SET is
	// "NONE" (RFC 6811 Section 2). No VRP matches it, so a covering VRP
	// makes the route invalid (RFC 6907 Sections 7.1.9 to 7.1.11).
	r := validateOne(table, "10.0.0.0/24", "{65000}")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	r = validateOne(table, "10.0.0.0/24", "{65001}")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	r = validateOne(table, "10.0.0.0/24", "{65000,65001}")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	// Without a covering VRP it stays not-found (RFC 6907 Section 7.1.8).
	r = validateOne(table, "192.168.0.0/24", "{65000}")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_NOT_FOUND)
}

func TestValidateASSetAfterSequence(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 65000, ""))

	// A peer must not turn an invalid route into a not-found one by
	// appending an AS_SET to its AS_PATH.
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	for _, set := range [][]uint32{{65000}, {65002}} {
		attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
			bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001}),
			bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SET, set),
		})}
		path := NewPath(bgp.RF_IPv4_UC, &PeerInfo{LocalAS: 65500}, bgp.PathNLRI{NLRI: nlri}, false, attrs, time.Now(), false)

		v := table.Validate(path)
		assert.Equal(v.Status, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)
		assert.Equal(v.Reason, RPKI_VALIDATION_REASON_TYPE_AS)
		assert.Empty(v.Matched)
	}
}

func TestValidate8(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 0, ""))
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 65000, ""))

	r := validateOne(table, "10.0.0.0/24", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "10.0.0.0/24", "65001")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)
}

func TestValidate9(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 24, 24, 65000, ""))
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 65001, ""))

	r := validateOne(table, "10.0.0.0/24", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)

	r = validateOne(table, "10.0.0.0/24", "65001")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)
}

func TestValidate10(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 24, 24, 0, ""))
	table.Add(NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 16, 24, 65001, ""))

	r := validateOne(table, "10.0.0.0/24", "65000")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_INVALID)

	r = validateOne(table, "10.0.0.0/24", "65001")
	assert.Equal(r, oc.RPKI_VALIDATION_RESULT_TYPE_VALID)
}

func TestSortROAs(t *testing.T) {
	assert := assert.New(t)

	table := NewROATable(logger)
	add := func(prefix string, prefixLen, maxLen uint8, as uint32, src string) {
		ip := net.ParseIP(prefix)
		family := bgp.AFI_IP6
		if ip.To4() != nil {
			ip = ip.To4()
			family = bgp.AFI_IP
		}
		table.Add(NewROA(family, ip, prefixLen, maxLen, as, src))
	}
	// Add the ROAs of each prefix out of order.
	add("10.0.0.0", 24, 25, 65001, "b")
	add("10.0.0.0", 24, 24, 65002, "a")
	add("10.0.0.0", 24, 25, 65001, "a")
	add("10.0.0.0", 24, 24, 65001, "a")
	add("10.0.0.0", 16, 24, 65003, "a")
	add("10.0.0.0", 16, 16, 65003, "a")
	add("2001:db8::", 32, 48, 65001, "a")
	add("2001:db8::", 32, 32, 65002, "a")

	l, err := table.List(bgp.Family(0))
	assert.NoError(err)
	SortROAs(l)

	got := make([]string, 0, len(l))
	for _, r := range l {
		got = append(got, fmt.Sprintf("%s %d %d %s", r.Network, r.MaxLen, r.AS, r.Src))
	}
	assert.Equal([]string{
		"10.0.0.0/16 16 65003 a",
		"10.0.0.0/16 24 65003 a",
		"10.0.0.0/24 24 65001 a",
		"10.0.0.0/24 24 65002 a",
		"10.0.0.0/24 25 65001 a",
		"10.0.0.0/24 25 65001 b",
		"2001:db8::/32 32 65002 a",
		"2001:db8::/32 48 65001 a",
	}, got)
}

func TestROATableDeleteStale(t *testing.T) {
	rt := NewROATable(logger)
	roa := func(prefix string, as uint32, src string) *ROA {
		p := netip.MustParsePrefix(prefix)
		return NewROA(bgp.AFI_IP, p.Addr().AsSlice(), uint8(p.Bits()), uint8(p.Bits()), as, src)
	}
	count := func() map[string]uint32 {
		r, _ := rt.Info(bgp.RF_IPv4_UC)
		return r
	}

	rt.Add(roa("10.0.0.0/24", 65000, "a"))
	rt.Add(roa("10.0.1.0/24", 65000, "a"))
	rt.Add(roa("10.0.1.0/24", 65001, "a"))
	rt.Add(roa("10.0.1.0/24", 65000, "b"))
	rt.Add(roa("10.0.2.0/24", 65000, "b"))

	rt.MarkStale("a")
	// Cache a sends 10.0.0.0/24 again, and a new one.
	rt.Add(roa("10.0.0.0/24", 65000, "a"))
	rt.Add(roa("10.0.3.0/24", 65000, "a"))
	// The stale ROAs are still used until DeleteStale.
	assert.Equal(t, map[string]uint32{"a": 4, "b": 2}, count())

	rt.DeleteStale("a")
	assert.Equal(t, map[string]uint32{"a": 2, "b": 2}, count())
	l, _ := rt.List(bgp.RF_IPv4_UC)
	got := make([]string, 0, len(l))
	for _, r := range l {
		got = append(got, fmt.Sprintf("%s %d %s", r.Network, r.AS, r.Src))
	}
	assert.ElementsMatch(t, []string{
		"10.0.0.0/24 65000 a",
		"10.0.3.0/24 65000 a",
		"10.0.1.0/24 65000 b",
		"10.0.2.0/24 65000 b",
	}, got)

	// A prefix with no ROA left is removed from the tree.
	rt.MarkStale("b")
	rt.DeleteStale("b")
	_, ok, _ := rt.trees[bgp.RF_IPv4_UC].Get(roa("10.0.2.0/24", 65000, "b").Network)
	assert.False(t, ok)
}
