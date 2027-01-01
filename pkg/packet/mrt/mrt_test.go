// Copyright (C) 2015 Nippon Telegraph and Telephone Corporation.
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

package mrt

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMrtHdr(t *testing.T) {
	h1, err := NewMRTHeader(time.Unix(10, 0), TABLE_DUMPv2, RIB_IPV4_MULTICAST, 20)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := h1.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := ParseHeader(b1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(h1, h2), true)
}

func TestMrtHdrTime(t *testing.T) {
	ttime1 := time.Unix(10, 0)
	h1, err := NewMRTHeader(ttime1, TABLE_DUMPv2, RIB_IPV4_MULTICAST, 20)
	if err != nil {
		t.Fatal(err)
	}
	h1time := h1.GetTime()
	t.Logf("this timestamp should be 10s after epoch:%v", h1time)
	assert.Equal(t, h1time, ttime1)

	ttime2 := time.Unix(20, 123000)
	h2, err := NewMRTHeader(ttime2, BGP4MP_ET, STATE_CHANGE, 20)
	if err != nil {
		t.Fatal(err)
	}
	h2time := h2.GetTime()
	t.Logf("this timestamp should be 20s and 123ms after epoch:%v", h2time)
	assert.Equal(t, h2time, ttime2)
}

func testPeer(t *testing.T, p1 *Peer) {
	b1, err := p1.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	p2 := &Peer{}
	rest, err := p2.decodeFromBytes(b1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, len(rest), 0)
	assert.Equal(t, reflect.DeepEqual(p1, p2), true)
}

func TestMrtPeer(t *testing.T) {
	p := NewPeer(netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("10.0.0.1"), 65000, false)
	testPeer(t, p)
}

func TestMrtPeerv6(t *testing.T) {
	p := NewPeer(netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("2001::1"), 65000, false)
	testPeer(t, p)
}

func TestMrtPeerAS4(t *testing.T) {
	p := NewPeer(netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("2001::1"), 135500, true)
	testPeer(t, p)
}

func TestMrtPeerIndexTable(t *testing.T) {
	p1 := NewPeer(netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("10.0.0.1"), 65000, false)
	p2 := NewPeer(netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("2001::1"), 65000, false)
	p3 := NewPeer(netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("2001::1"), 135500, true)
	pt1 := NewPeerIndexTable(netip.MustParseAddr("192.168.0.1"), "test", []*Peer{p1, p2, p3})
	b1, err := pt1.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := parsePeerIndexTable(b1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(pt1, pt2), true)
}

func TestParsePeerIndexTable_LargeViewNameDoesNotPanic(t *testing.T) {
	// Regression: viewLen is uint16 in the wire format. Using uint16 arithmetic
	// in slice indices can wrap (e.g., 6+0xffff == 5), causing a panic even when
	// the buffer is large enough.
	viewLen := 0xffff

	data := make([]byte, 0, 4+2+viewLen+2)
	data = append(data, 192, 0, 2, 1) // CollectorBgpId
	data = append(data, 0xff, 0xff)   // ViewName length
	data = append(data, bytes.Repeat([]byte{'a'}, viewLen)...)
	data = append(data, 0x00, 0x00) // PeerNum

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("parsePeerIndexTable must not panic: %v", r)
		}
	}()

	tbl, err := parsePeerIndexTable(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(tbl.ViewName) != viewLen {
		t.Fatalf("unexpected view name length: got %d want %d", len(tbl.ViewName), viewLen)
	}
}

func TestParseRibEntry_OversizedAttrLengthRejected(t *testing.T) {
	// Regression: p.Len() is an int, and an extended-length path attribute can
	// be up to 65539 bytes. Casting it to uint16 before the "exceeds remaining
	// attribute length" check wraps the value (65539 -> 3), letting an attribute
	// that overruns the declared attribute region slip past the bound. The parser
	// then consumes bytes past the region (belonging to following records) and
	// mis-frames every subsequent RIB entry.
	valueLen := 0xffff // p.Len() == 4 + 0xffff == 65539

	var data []byte
	data = append(data, 0x00, 0x01)             // PeerIndex
	data = append(data, 0x00, 0x00, 0x00, 0x00) // OriginatedTime
	data = append(data, 0x00, 0x03)             // Attribute Length: region declared as 3 bytes
	// optional extended-length unknown attribute overrunning the 3-byte region
	data = append(data, 0x90, 0xff, 0xff, 0xff) // flags(OPTIONAL|EXTENDED_LENGTH), type, length=0xffff
	data = append(data, bytes.Repeat([]byte{0}, valueLen)...)

	if _, _, err := parseRibEntry(data, bgp.RF_IPv4_UC, false); err == nil {
		t.Fatal("parseRibEntry accepted an attribute overrunning the declared attribute length")
	}
}

func TestMrtRibEntry(t *testing.T) {
	aspath1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{1000}),
		bgp.NewAs4PathParam(1, []uint32{1001, 1002}),
		bgp.NewAs4PathParam(2, []uint32{1003, 1004}),
	}
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("129.1.1.2"))
	p := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(3),
		bgp.NewPathAttributeAsPath(aspath1),
		panh,
		bgp.NewPathAttributeMultiExitDisc(1 << 20),
		bgp.NewPathAttributeLocalPref(1 << 22),
	}

	e1 := NewRibEntry(1, uint32(time.Now().Unix()), 0, p, false)
	b1, err := e1.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	e2, rest, err := parseRibEntry(b1, bgp.RF_IPv4_UC, false)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, len(rest), 0)
	assert.Equal(t, reflect.DeepEqual(e1, e2), true)
}

func TestMrtRibEntryWithAddPath(t *testing.T) {
	aspath1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{1000}),
		bgp.NewAs4PathParam(1, []uint32{1001, 1002}),
		bgp.NewAs4PathParam(2, []uint32{1003, 1004}),
	}
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("129.1.1.2"))
	p := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(3),
		bgp.NewPathAttributeAsPath(aspath1),
		panh,
		bgp.NewPathAttributeMultiExitDisc(1 << 20),
		bgp.NewPathAttributeLocalPref(1 << 22),
	}
	e1 := NewRibEntry(1, uint32(time.Now().Unix()), 200, p, true)
	b1, err := e1.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	e2, rest2, err := parseRibEntry(b1, bgp.RF_IPv4_UC, true)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, len(rest2), 0)
	assert.Equal(t, reflect.DeepEqual(e1, e2), true)
}

func TestMrtRib(t *testing.T) {
	aspath1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{1000}),
		bgp.NewAs4PathParam(1, []uint32{1001, 1002}),
		bgp.NewAs4PathParam(2, []uint32{1003, 1004}),
	}
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("129.1.1.2"))
	p := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(3),
		bgp.NewPathAttributeAsPath(aspath1),
		panh,
		bgp.NewPathAttributeMultiExitDisc(1 << 20),
		bgp.NewPathAttributeLocalPref(1 << 22),
	}

	e1 := NewRibEntry(1, uint32(time.Now().Unix()), 0, p, false)
	e2 := NewRibEntry(2, uint32(time.Now().Unix()), 0, p, false)
	e3 := NewRibEntry(3, uint32(time.Now().Unix()), 0, p, false)
	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("192.168.0.0/24"))
	r1 := NewRib(1, bgp.RF_IPv4_UC, nlri, []*RibEntry{e1, e2, e3})
	b1, err := r1.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	r2, err := parseRib(b1, bgp.RF_IPv4_UC, false)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(r1, r2), true)
}

func TestMrtRibWithAddPath(t *testing.T) {
	aspath1 := []bgp.AsPathParamInterface{
		bgp.NewAs4PathParam(2, []uint32{1000}),
		bgp.NewAs4PathParam(1, []uint32{1001, 1002}),
		bgp.NewAs4PathParam(2, []uint32{1003, 1004}),
	}
	panh, _ := bgp.NewPathAttributeNextHop(netip.MustParseAddr("129.1.1.2"))
	p := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(3),
		bgp.NewPathAttributeAsPath(aspath1),
		panh,
		bgp.NewPathAttributeMultiExitDisc(1 << 20),
		bgp.NewPathAttributeLocalPref(1 << 22),
	}

	e1 := NewRibEntry(1, uint32(time.Now().Unix()), 100, p, true)
	e2 := NewRibEntry(2, uint32(time.Now().Unix()), 200, p, true)
	e3 := NewRibEntry(3, uint32(time.Now().Unix()), 300, p, true)

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("192.168.0.0/24"))
	r1 := NewRib(1, bgp.RF_IPv4_UC, nlri, []*RibEntry{e1, e2, e3})
	b1, err := r1.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	r2, err := parseRib(b1, bgp.RF_IPv4_UC, true)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(r1, r2), true)
}

func TestMrtRibFamilyHeaderMatchesSubtype(t *testing.T) {
	// RFC 6396 4.3.3 puts AFI and SAFI at the start of a RIB_GENERIC entry
	// only. The four families that have their own TABLE_DUMP_V2 subtype (4.3.2)
	// carry the prefix directly, and parseRib reads them that way, so
	// Serialize has to agree on which of the two layouts it writes.
	panh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("129.1.1.2"))
	if err != nil {
		t.Fatal(err)
	}
	p := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		panh,
	}

	v4, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("192.168.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	v6, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8::/32"))
	if err != nil {
		t.Fatal(err)
	}
	rd, err := bgp.ParseRouteDistinguisher("100:100")
	if err != nil {
		t.Fatal(err)
	}
	vpn, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"), *bgp.NewMPLSLabelStack(100), rd)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		subType MRTSubTypeTableDumpv2
		family  bgp.Family
		nlri    bgp.NLRI
	}{
		{"ipv4-unicast", RIB_IPV4_UNICAST, bgp.RF_IPv4_UC, v4},
		{"ipv4-multicast", RIB_IPV4_MULTICAST, bgp.RF_IPv4_MC, v4},
		{"ipv6-unicast", RIB_IPV6_UNICAST, bgp.RF_IPv6_UC, v6},
		{"ipv6-multicast", RIB_IPV6_MULTICAST, bgp.RF_IPv6_MC, v6},
		{"generic-vpnv4", RIB_GENERIC, bgp.RF_IPv4_VPN, vpn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := NewRibEntry(1, uint32(time.Now().Unix()), 0, p, false)
			r1 := NewRib(1, tt.family, tt.nlri, []*RibEntry{e})
			m1, err := NewMRTMessage(time.Unix(10, 0), TABLE_DUMPv2, tt.subType, r1)
			if err != nil {
				t.Fatal(err)
			}
			b1, err := m1.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			h, err := ParseHeader(b1)
			if err != nil {
				t.Fatal(err)
			}
			m2, err := ParseBody(b1[MRT_COMMON_HEADER_LEN:], h)
			if err != nil {
				t.Fatal(err)
			}
			r2, ok := m2.Body.(*Rib)
			if !ok {
				t.Fatalf("unexpected body %T", m2.Body)
			}
			assert.Equal(t, r1.SequenceNumber, r2.SequenceNumber)
			assert.Equal(t, r1.Family, r2.Family)
			assert.Equal(t, r1.Prefix.String(), r2.Prefix.String())
			assert.Equal(t, len(r1.Entries), len(r2.Entries))
		})
	}
}

func TestParseRibGenericSetsFamily(t *testing.T) {
	rd, err := bgp.ParseRouteDistinguisher("100:100")
	if err != nil {
		t.Fatal(err)
	}
	vpn4, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"), *bgp.NewMPLSLabelStack(100), rd)
	if err != nil {
		t.Fatal(err)
	}
	vpn6, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("2001:db8::/32"), *bgp.NewMPLSLabelStack(200), rd)
	if err != nil {
		t.Fatal(err)
	}
	mpls4, err := bgp.NewLabeledIPAddrPrefix(netip.MustParsePrefix("198.51.100.0/24"), *bgp.NewMPLSLabelStack(300))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		subType   MRTSubTypeTableDumpv2
		family    bgp.Family
		nlri      bgp.NLRI
		nexthop   netip.Addr
		pathID    uint32
		isAddPath bool
	}{
		{"generic-vpnv4", RIB_GENERIC, bgp.RF_IPv4_VPN, vpn4, netip.MustParseAddr("192.0.2.1"), 0, false},
		{"generic-vpnv6", RIB_GENERIC, bgp.RF_IPv6_VPN, vpn6, netip.MustParseAddr("2001:db8::1"), 0, false},
		{"generic-ipv4-mpls", RIB_GENERIC, bgp.RF_IPv4_MPLS, mpls4, netip.MustParseAddr("192.0.2.2"), 0, false},
		{"generic-addpath-vpnv4", RIB_GENERIC_ADDPATH, bgp.RF_IPv4_VPN, vpn4, netip.MustParseAddr("192.0.2.1"), 42, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp, err := bgp.NewPathAttributeMpReachNLRI(tt.family, []bgp.PathNLRI{{NLRI: tt.nlri, ID: tt.pathID}}, tt.nexthop)
			if err != nil {
				t.Fatal(err)
			}
			attrs := []bgp.PathAttributeInterface{
				bgp.NewPathAttributeOrigin(0),
				mp,
			}
			e := NewRibEntry(1, 1700000000, tt.pathID, attrs, tt.isAddPath)
			r1 := NewRib(1, tt.family, tt.nlri, []*RibEntry{e})
			m1, err := NewMRTMessage(time.Unix(10, 0), TABLE_DUMPv2, tt.subType, r1)
			if err != nil {
				t.Fatal(err)
			}

			b1, err := m1.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			h1, err := ParseHeader(b1)
			if err != nil {
				t.Fatal(err)
			}
			m2, err := ParseBody(b1[MRT_COMMON_HEADER_LEN:], h1)
			if err != nil {
				t.Fatal(err)
			}
			r2, ok := m2.Body.(*Rib)
			if !ok {
				t.Fatalf("unexpected body %T", m2.Body)
			}

			assert.Equal(t, tt.family, r2.Family)
			assert.Equal(t, tt.pathID, r2.Entries[0].PathIdentifier)

			b2, err := m2.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, b1, b2)

			h2, err := ParseHeader(b2)
			if err != nil {
				t.Fatal(err)
			}
			m3, err := ParseBody(b2[MRT_COMMON_HEADER_LEN:], h2)
			if err != nil {
				t.Fatal(err)
			}
			r3, ok := m3.Body.(*Rib)
			if !ok {
				t.Fatalf("unexpected body %T", m3.Body)
			}
			assert.Equal(t, tt.family, r3.Family)
			assert.Equal(t, r1.Prefix.String(), r3.Prefix.String())
		})
	}
}

func TestMrtGeoPeerTable(t *testing.T) {
	p1, _ := NewGeoPeer(netip.MustParseAddr("192.168.0.1"), 28.031157, 86.899684)
	p2, _ := NewGeoPeer(netip.MustParseAddr("192.168.0.1"), 35.360556, 138.727778)
	pt1, _ := NewGeoPeerTable(netip.MustParseAddr("192.168.0.1"), 12.345678, 98.765432, []*GeoPeer{p1, p2})
	b1, err := pt1.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := parseGeoPeerTable(b1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(pt1, pt2), true)
}

func TestMrtBgp4mpStateChange(t *testing.T) {
	c1, _ := NewBGP4MPStateChange(65000, 65001, 1, netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("192.168.0.2"), false, ACTIVE, ESTABLISHED)
	b1, err := c1.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := parseBGP4MPStateChange(&BGP4MPHeader{}, b1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c2.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(c1, c2), true)
}

func TestMrtBgp4mpMessage(t *testing.T) {
	msg := bgp.NewBGPKeepAliveMessage()
	m1, _ := NewBGP4MPMessage(65000, 65001, 1, netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("192.168.0.2"), false, msg)
	b1, err := m1.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := parseBGP4MPMessage(&BGP4MPHeader{}, false, false, b1)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, reflect.DeepEqual(m1, m2), true)
}

// The subtype gives the size of the AS numbers in the BGP message.
func TestMrtBgp4mpMessageASSize(t *testing.T) {
	addr := netip.MustParseAddr("192.168.0.1")
	nh, err := bgp.NewPathAttributeNextHop(addr)
	require.NoError(t, err)
	agg, err := bgp.NewPathAttributeAggregator(65001, addr)
	require.NoError(t, err)
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	require.NoError(t, err)
	msg := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65001, 65002, 65003})}),
		nh,
		agg,
	}, []bgp.PathNLRI{{NLRI: nlri}})

	for _, isAS4 := range []bool{false, true} {
		t.Run(fmt.Sprintf("isAS4=%v", isAS4), func(t *testing.T) {
			m1, err := NewBGP4MPMessage(65000, 65001, 1, addr, addr, isAS4, msg)
			require.NoError(t, err)
			b1, err := m1.Serialize()
			require.NoError(t, err)

			m2, err := parseBGP4MPMessage(&BGP4MPHeader{isAS4: isAS4}, false, false, b1)
			require.NoError(t, err)
			attrs := m2.BGPMessage.Body.(*bgp.BGPUpdate).PathAttributes
			require.Len(t, attrs, 4)
			assert.Equal(t, []uint32{65001, 65002, 65003}, attrs[1].(*bgp.PathAttributeAsPath).Value[0].GetAS())
			assert.Equal(t, uint32(65001), attrs[3].(*bgp.PathAttributeAggregator).Value.AS)

			b2, err := m2.Serialize()
			require.NoError(t, err)
			assert.Equal(t, b1, b2)
		})
	}

	// A discarded attribute does not lose the message. The BGP message has
	// an AGGREGATOR for a two-octet session in a four-octet record.
	t.Run("discarded attribute", func(t *testing.T) {
		m1, err := NewBGP4MPMessage(65000, 65001, 1, addr, addr, true, nil)
		require.NoError(t, err)
		body := []byte{0, 0, 0, 13, 0x40, 1, 1, 0, 0xc0, 7, 6, 0xfd, 0xe9, 10, 0, 0, 1}
		m1.BGPMessagePayload = append(bytes.Repeat([]byte{0xff}, 16), 0, byte(bgp.BGP_HEADER_LENGTH+len(body)), bgp.BGP_MSG_UPDATE)
		m1.BGPMessagePayload = append(m1.BGPMessagePayload, body...)
		b1, err := m1.Serialize()
		require.NoError(t, err)

		m2, err := parseBGP4MPMessage(&BGP4MPHeader{isAS4: true}, false, false, b1)
		require.NoError(t, err)
		attrs := m2.BGPMessage.Body.(*bgp.BGPUpdate).PathAttributes
		require.Len(t, attrs, 1)
		assert.Equal(t, bgp.BGP_ATTR_TYPE_ORIGIN, attrs[0].GetType())
	})
}

func TestMrtSplit(t *testing.T) {
	var b bytes.Buffer
	numwrite, numread := 10, 0
	for range numwrite {
		msg := bgp.NewBGPKeepAliveMessage()
		m1, _ := NewBGP4MPMessage(65000, 65001, 1, netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("192.168.0.2"), false, msg)
		mm, _ := NewMRTMessage(time.Unix(1234, 0), BGP4MP, MESSAGE, m1)
		b1, err := mm.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		b.Write(b1)
	}
	t.Logf("wrote %d serialized MRT keepalives in the buffer", numwrite)
	r := bytes.NewReader(b.Bytes())
	scanner := bufio.NewScanner(r)
	scanner.Split(SplitMrt)
	for scanner.Scan() {
		numread += 1
	}
	t.Logf("scanner scanned %d serialized keepalives from the buffer", numread)
	assert.Equal(t, numwrite, numread)
}

type chunkedReader struct {
	chunks [][]byte
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	c := r.chunks[0]
	n := copy(p, c)
	if n < len(c) {
		r.chunks[0] = c[n:]
	} else {
		r.chunks = r.chunks[1:]
	}
	return n, nil
}

func TestSplitMrtStaleScannerBuffer(t *testing.T) {
	mkRec := func(ts uint32, body []byte) []byte {
		hdr, err := NewMRTHeader(time.Unix(int64(ts), 0), BGP4MP, STATE_CHANGE, uint32(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		b, err := hdr.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return append(b, body...)
	}

	// Record 1 is > 2048 bytes so bufio.Scanner resets its buffer on the next Read,
	// leaving stale bytes from record 1 in the unused capacity past len(data).
	body1 := make([]byte, 2488)
	binary.BigEndian.PutUint32(body1[24:28], 0xfffffff8)
	rec1 := mkRec(1000, body1)
	rec2 := mkRec(2000, make([]byte, 16))
	rec3 := mkRec(3000, make([]byte, 16))

	chunk2 := append(append([]byte{}, rec2...), rec3[:4]...)
	chunk3 := rec3[4:]

	sc := bufio.NewScanner(&chunkedReader{chunks: [][]byte{rec1, chunk2, chunk3}})
	sc.Split(SplitMrt)

	var lens []int
	for sc.Scan() {
		lens = append(lens, len(sc.Bytes()))
	}
	assert.NoError(t, sc.Err())
	assert.Equal(t, []int{len(rec1), len(rec2), len(rec3)}, lens)
}

func TestSplitMrtExtendedTimestamp(t *testing.T) {
	types := []struct {
		name string
		typ  MRTType
	}{
		{"bgp4mp_et", BGP4MP_ET},
		{"isis_et", ISIS_ET},
		{"ospfv3_et", OSPFv3_ET},
	}

	for _, tt := range types {
		t.Run(tt.name, func(t *testing.T) {
			// RFC 6396 Section 3: Length includes the 4-byte microsecond timestamp.
			hdr, err := NewMRTHeader(time.Unix(1000, 123456000), tt.typ, MESSAGE_AS4, 20)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := hdr.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			rec = append(rec, bytes.Repeat([]byte{0xaa}, 16)...)

			// Deliver 13 bytes first (< 16-byte extended header) to ensure SplitMrt asks for more data.
			sc := bufio.NewScanner(&chunkedReader{chunks: [][]byte{rec[:13], rec[13:]}})
			sc.Split(SplitMrt)

			assert.True(t, sc.Scan())
			assert.NoError(t, sc.Err())
			tok := sc.Bytes()
			assert.Equal(t, len(rec), len(tok))

			parsed, err := ParseHeader(tok)
			assert.NoError(t, err)
			assert.Equal(t, tt.typ, parsed.Type)
			assert.Equal(t, uint32(123456), parsed.ExtendedTimestampMicroseconds)
			assert.False(t, sc.Scan())
			assert.NoError(t, sc.Err())
		})
	}

	t.Run("et_len_smaller_than_extended_header", func(t *testing.T) {
		hdr, err := NewMRTHeader(time.Unix(1000, 0), BGP4MP_ET, MESSAGE_AS4, 2)
		if err != nil {
			t.Fatal(err)
		}
		b, err := hdr.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		adv, tok, err := SplitMrt(b, false)
		assert.Error(t, err)
		assert.Zero(t, adv)
		assert.Nil(t, tok)
	})
}

func TestSplitMrtLengthOverflow(t *testing.T) {
	for _, length := range []uint32{0xfffffff4, 0xfffffff8, 0xffffffff} {
		buf := make([]byte, 20)
		binary.BigEndian.PutUint16(buf[4:6], uint16(BGP4MP))
		binary.BigEndian.PutUint16(buf[6:8], uint16(STATE_CHANGE))
		binary.BigEndian.PutUint32(buf[8:12], length)

		adv, tok, err := SplitMrt(buf, false)
		assert.Error(t, err)
		assert.Zero(t, adv)
		assert.Nil(t, tok)
	}
}

//nolint:errcheck
func FuzzMRT(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < MRT_COMMON_HEADER_LEN {
			return
		}

		hdr, err := ParseHeader(data[:MRT_COMMON_HEADER_LEN])
		if err != nil {
			return
		}

		ParseBody(data[MRT_COMMON_HEADER_LEN:], hdr)
	})
}

//nolint:errcheck
func FuzzDecodeFromBytes(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		ParseHeader(data)
		parsePeerIndexTable(data)
		parseRibEntry(data, bgp.RF_IPv4_UC, false)
		parseRibEntry(data, bgp.RF_IPv4_UC, true)
		parseRib(data, bgp.RF_IPv4_UC, false)
		parseRib(data, bgp.RF_IPv4_UC, true)
		parseGeoPeerTable(data)
		(&GeoPeer{}).decodeFromBytes(data)
		(&Peer{}).decodeFromBytes(data)
		if len(data) > 12 {
			h := &BGP4MPHeader{isAS4: true}
			_, err := h.decodeFromBytes(data[:12])
			if err != nil {
				return
			}
			parseBGP4MPStateChange(h, data[12:])
			parseBGP4MPMessage(h, true, true, data[12:])
			parseBGP4MPMessage(h, true, false, data[12:])
			parseBGP4MPMessage(h, false, true, data[12:])
			parseBGP4MPMessage(h, false, false, data[12:])
		}
		if len(data) > 8 {
			h := &BGP4MPHeader{isAS4: false}
			_, err := h.decodeFromBytes(data[:8])
			if err != nil {
				return
			}
			parseBGP4MPStateChange(h, data[8:])
			parseBGP4MPMessage(h, true, true, data[8:])
			parseBGP4MPMessage(h, true, false, data[8:])
			parseBGP4MPMessage(h, false, true, data[8:])
			parseBGP4MPMessage(h, false, false, data[8:])
		}
	})
}
