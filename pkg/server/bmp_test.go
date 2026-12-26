package server

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	packetbmp "github.com/osrg/gobgp/v4/pkg/packet/bmp"
	"github.com/stretchr/testify/require"
)

func makeIPv4Path(t *testing.T, prefix, nexthop, src string, srcAS uint32, remoteID uint32) *table.Path {
	t.Helper()

	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)

	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr(nexthop))
	require.NoError(t, err)

	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
			// 4 byte AS_PATH, so that a serialized UPDATE built from
			// this path can be parsed back with the default options.
			bgp.NewAs4PathParam(2, []uint32{srcAS}),
		}),
		nh,
	}
	source := &table.PeerInfo{
		AS:      srcAS,
		ID:      netip.MustParseAddr(src),
		Address: netip.MustParseAddr(src),
	}
	return table.NewPath(
		bgp.RF_IPv4_UC,
		source,
		bgp.PathNLRI{NLRI: nlri, ID: remoteID},
		false,
		attrs,
		time.Unix(100, 0),
		false,
	)
}

func TestLocRIBPathsForBMPUsesDeltaListsFirst(t *testing.T) {
	p1 := makeIPv4Path(t, "10.0.0.0/24", "192.0.2.1", "198.51.100.1", 65001, 1)
	p2 := makeIPv4Path(t, "10.0.0.0/24", "192.0.2.2", "198.51.100.2", 65002, 2)
	w := p1.Clone(true)
	paths := locRIBPathsForBMP(&watchEventBestPath{
		UpdatePathList:   []*table.Path{p2},
		WithdrawPathList: []*table.Path{w},
		// These are ignored when delta lists are present.
		PathList:      []*table.Path{p1},
		MultiPathList: [][]*table.Path{{p1, p2}},
	})
	require.Len(t, paths, 2)
	require.True(t, paths[0].IsWithdraw)
	require.False(t, paths[1].IsWithdraw)
}

func TestLocRIBPathsForBMPFallsBackToMultiPathList(t *testing.T) {
	p1 := makeIPv4Path(t, "10.0.1.0/24", "192.0.2.11", "198.51.100.11", 65101, 11)
	p2 := makeIPv4Path(t, "10.0.1.0/24", "192.0.2.12", "198.51.100.12", 65102, 12)

	paths := locRIBPathsForBMP(&watchEventBestPath{
		PathList:      []*table.Path{p1.Clone(true)},
		MultiPathList: [][]*table.Path{{p1, p2}},
	})
	require.Len(t, paths, 2)
}

func TestBMPAddPathMarshallingOptionCarriesPathIDOnWithdraw(t *testing.T) {
	p := makeIPv4Path(t, "10.0.2.0/24", "192.0.2.21", "198.51.100.21", 65201, 0)
	w := p.Clone(true)

	options := bmpAddPathMarshallingOption(w.GetFamily())
	msg := table.CreateUpdateMsgFromPaths([]*table.Path{w}, options...)[0]

	payload, err := msg.Serialize(options...)
	require.NoError(t, err)

	decoded, err := bgp.ParseBGPMessage(payload, options...)
	require.NoError(t, err)

	// BGP header(19) + WithdrawnRoutesLen(2). For IPv4 /24 withdraw:
	// with Add-Path => 4(path-id) + 1(prefix-len) + 3(prefix bytes) = 8.
	require.GreaterOrEqual(t, len(payload), 21)
	require.Equal(t, uint16(8), binary.BigEndian.Uint16(payload[19:21]))

	update := decoded.Body.(*bgp.BGPUpdate)
	require.Len(t, update.WithdrawnRoutes, 1)
	// Loc-RIB sender-assigned path-id can be 0 for paths without local path-id assignment.
	// We only assert Add-Path encoding is in use (checked above by withdrawn length).
	_ = update.WithdrawnRoutes[0].ID
}

const (
	locRIBTestAS       = uint32(65002)
	locRIBTestRouterID = "100.1.1.102"
)

func localRIBPeerUp(t *testing.T) *packetbmp.BMPMessage {
	t.Helper()
	return bmpLocRIBPeerUp(
		locRIBTestAS,
		netip.MustParseAddr(locRIBTestRouterID),
		"global",
		0,
		time.Now().Unix(),
		// What the client passes: the families the Loc-RIB holds a table for.
		locRibFamilies(),
	)
}

func localRIBPeerUpOpen(t *testing.T) *bgp.BGPOpen {
	t.Helper()
	up := localRIBPeerUp(t).Body.(*packetbmp.BMPPeerUpNotification)
	return up.SentOpenMsg.Body.(*bgp.BGPOpen)
}

func findFourOctetASCapability(open *bgp.BGPOpen) *bgp.CapFourOctetASNumber {
	for _, p := range open.OptParams {
		param, ok := p.(*bgp.OptionParameterCapability)
		if !ok {
			continue
		}
		for _, c := range param.Capability {
			if fourOctet, ok := c.(*bgp.CapFourOctetASNumber); ok {
				return fourOctet
			}
		}
	}
	return nil
}

func findAddPathCapability(open *bgp.BGPOpen) *bgp.CapAddPath {
	for _, p := range open.OptParams {
		param, ok := p.(*bgp.OptionParameterCapability)
		if !ok {
			continue
		}
		for _, c := range param.Capability {
			if addPath, ok := c.(*bgp.CapAddPath); ok {
				return addPath
			}
		}
	}
	return nil
}

// Loc-RIB Route Monitoring messages are always marshalled with add-path (see
// TestBMPAddPathMarshallingOptionCarriesPathIDOnWithdraw), so the fabricated
// OPEN must always advertise the capability. Omitting it left receivers parsing
// the NLRIs 4 octets out of step. RFC 9069 5.2.
//
// Every family the Loc-RIB holds a table for is encoded that way, not only the
// two unicast ones, so every family needs the tuple.
func TestBMPLocRIBPeerUpAlwaysCarriesAddPathCapability(t *testing.T) {
	open := localRIBPeerUpOpen(t)
	addPath := findAddPathCapability(open)
	require.NotNil(t, addPath)

	advertised := make(map[bgp.Family]bgp.BGPAddPathMode, len(addPath.Tuples))
	for _, tuple := range addPath.Tuples {
		advertised[tuple.Family] = tuple.Mode
	}
	for _, f := range locRibFamilies() {
		require.Equal(t, bgp.BGP_ADD_PATH_BOTH, advertised[f], "family %s", f)
	}
	require.Len(t, advertised, len(locRibFamilies()))

	// One tuple per family is 4 octets, and the Optional Parameters Length of
	// an OPEN is a single octet. Serializing past 255 wraps that octet without
	// an error, and the receiver then reads a malformed OPEN, so the Peer Up
	// has to survive a round trip.
	buf, err := localRIBPeerUp(t).Serialize()
	require.NoError(t, err)
	msg, err := packetbmp.ParseBMPMessage(buf)
	require.NoError(t, err)
	reparsed := msg.Body.(*packetbmp.BMPPeerUpNotification).SentOpenMsg.Body.(*bgp.BGPOpen)
	require.Equal(t, len(addPath.Tuples), len(findAddPathCapability(reparsed).Tuples))
}

// The capability list is what a receiver decodes Route Monitoring with, so it
// has to cover the encoding of a family that is not unicast as well.
func TestBMPLocRIBRouteMonitoringDecodesWithTheAdvertisedCapability(t *testing.T) {
	rd, err := bgp.ParseRouteDistinguisher("65002:100")
	require.NoError(t, err)
	nlri, err := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.8.0.0/24"), *bgp.NewMPLSLabelStack(100), rd)
	require.NoError(t, err)
	nexthop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(2, []uint32{65002})}),
		nexthop,
	}
	p := table.NewPath(
		bgp.RF_IPv4_VPN,
		&table.PeerInfo{AS: 65002, ID: netip.MustParseAddr("198.51.100.1"), Address: netip.MustParseAddr("198.51.100.1")},
		bgp.PathNLRI{NLRI: nlri, ID: 7},
		false,
		attrs,
		time.Unix(100, 0),
		false,
	)

	msgs := bmpLocRIBRouteMonitoring(&watchEventBestPath{}, &table.PeerInfo{}, bmpTestLogger())
	require.Empty(t, msgs, "no paths, no messages")

	msgs = bmpLocRIBRouteMonitoring(&watchEventBestPath{PathList: []*table.Path{p}}, &table.PeerInfo{}, bmpTestLogger())
	require.Len(t, msgs, 1)
	payload := msgs[0].Body.(*packetbmp.BMPRouteMonitoring).BGPUpdatePayload

	// Decode with exactly what the fabricated OPEN advertises.
	addPath := findAddPathCapability(localRIBPeerUpOpen(t))
	require.NotNil(t, addPath)
	modes := make(map[bgp.Family]bgp.BGPAddPathMode, len(addPath.Tuples))
	for _, tuple := range addPath.Tuples {
		modes[tuple.Family] = tuple.Mode
	}
	decoded, err := bgp.ParseBGPMessage(payload, &bgp.MarshallingOption{AddPath: modes})
	require.NoError(t, err)

	reach := findMPReachNLRI(decoded.Body.(*bgp.BGPUpdate))
	require.NotNil(t, reach)
	require.Len(t, reach.Value, 1)
	require.Equal(t, nlri.String(), reach.Value[0].NLRI.String())
	// The Loc-RIB reports the identifier gobgp gave the path.
	require.Equal(t, p.LocalID(), reach.Value[0].ID)

	// A receiver that was not told about ADD-PATH for this family reads the
	// path identifier as the head of the NLRI and cannot parse it at all. That
	// is what the fabricated OPEN has to prevent.
	_, err = bgp.ParseBGPMessage(payload)
	require.Error(t, err)
}

func findMPReachNLRI(update *bgp.BGPUpdate) *bgp.PathAttributeMpReachNLRI {
	for _, attr := range update.PathAttributes {
		if reach, ok := attr.(*bgp.PathAttributeMpReachNLRI); ok {
			return reach
		}
	}
	return nil
}

// RFC 9069 5.2: "Capabilities MUST include the 4-octet ASN and all necessary
// capabilities to represent the Loc-RIB Route Monitoring messages."
//
// RFC 6793 3: the capability is advertised whatever the ASN is, and carries the
// real AS number. Only the 2-octet My Autonomous System field changes: it holds
// the AS when it fits, and AS_TRANS (23456) when it does not.
func TestBMPLocRIBPeerUpAlwaysCarriesFourOctetASCapability(t *testing.T) {
	const asTrans = uint16(23456)

	tests := []struct {
		name     string
		localAS  uint32
		wantMyAS uint16
	}{
		{"two-octet AS is carried in My AS", 65002, 65002},
		{"four-octet AS falls back to AS_TRANS in My AS", 4200000000, asTrans},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := bmpLocRIBPeerUp(tt.localAS, netip.MustParseAddr(locRIBTestRouterID), "global", 0, time.Now().Unix(), locRibFamilies())
			open := msg.Body.(*packetbmp.BMPPeerUpNotification).SentOpenMsg.Body.(*bgp.BGPOpen)

			require.Equal(t, tt.wantMyAS, open.MyAS)

			fourOctet := findFourOctetASCapability(open)
			require.NotNil(t, fourOctet, "the capability is advertised whatever the ASN is")
			require.Equal(t, tt.localAS, fourOctet.CapValue, "the capability carries the real AS number")

			// and the per-peer header always carries the real AS, never AS_TRANS
			require.Equal(t, tt.localAS, msg.PeerHeader.PeerAS)
		})
	}
}

// RFC 9069 5.1: only the Peer Address is zero-filled for a Loc-RIB Instance
// Peer. The Peer AS is the router's ASN and the Peer BGP ID is its router-id,
// and both must match the header carried by the Loc-RIB Route Monitoring
// messages, or a receiver cannot correlate the two and loses the capabilities
// negotiated in this Peer Up.
func TestBMPLocRIBPeerUpHeaderIdentifiesTheRouter(t *testing.T) {
	ph := localRIBPeerUp(t).PeerHeader
	require.Equal(t, packetbmp.BMP_PEER_TYPE_LOCAL_RIB, ph.PeerType)
	require.Equal(t, locRIBTestAS, ph.PeerAS)
	require.Equal(t, netip.MustParseAddr(locRIBTestRouterID), ph.PeerBGPID)
	require.False(t, ph.PeerAddress.IsValid(), "peer address must be zero-filled")
}

// bmpLocRIBPeerDown carries the same per-peer header as the Peer Up and the
// Route Monitoring messages, so a receiver can tie the teardown to the instance
// it was told about. RFC 9069 5.1.
func TestBMPLocRIBPeerDownHeaderIdentifiesTheRouter(t *testing.T) {
	msg := bmpLocRIBPeerDown(
		locRIBTestAS,
		netip.MustParseAddr(locRIBTestRouterID),
		"global",
		0,
		time.Now().Unix(),
	)
	ph := msg.PeerHeader
	require.Equal(t, packetbmp.BMP_PEER_TYPE_LOCAL_RIB, ph.PeerType)
	require.Equal(t, locRIBTestAS, ph.PeerAS)
	require.Equal(t, netip.MustParseAddr(locRIBTestRouterID), ph.PeerBGPID)
	require.False(t, ph.PeerAddress.IsValid(), "peer address must be zero-filled")
}

func bmpTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// A live update carries the bytes received on the wire. They must be forwarded
// as they are, without being decoded and encoded again.
func TestBMPRouteMonitoringForwardsWirePayload(t *testing.T) {
	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	msgs := bmpRouteMonitoring(&watchEventUpdate{
		PeerAddress: netip.MustParseAddr("198.51.100.1"),
		PeerAS:      65001,
		PeerID:      netip.MustParseAddr("198.51.100.1"),
		Payload:     payload,
		Timestamp:   time.Unix(100, 0),
		FourBytesAs: true,
		Neighbor:    &oc.Neighbor{},
	}, bmpTestLogger())

	require.Len(t, msgs, 1)
	body := msgs[0].Body.(*packetbmp.BMPRouteMonitoring)
	require.Equal(t, payload, body.BGPUpdatePayload)
	require.Equal(t, packetbmp.BMP_PEER_TYPE_GLOBAL, msgs[0].PeerHeader.PeerType)
}

// A locally originated route has no source peer, so the post-policy initial
// dump puts it in a group with no neighbor. RFC 9069 section 1 replaced
// RFC 7854 section 8.2, so such a route belongs to the Loc-RIB instance peer.
// Reporting it here would use a per-peer header of all zeros for a peer that
// no Peer Up ever announced.
func TestBMPRouteMonitoringSkipsTheGroupWithNoNeighbor(t *testing.T) {
	p := makeIPv4Path(t, "10.7.0.0/24", "192.0.2.1", "198.51.100.1", 65001, 0)

	require.Empty(t, bmpRouteMonitoring(&watchEventUpdate{
		PostPolicy: true,
		Init:       true,
		PathList:   []*table.Path{p},
	}, bmpTestLogger()))
}

// The same group also sends an End-of-RIB, which carries a payload rather than
// a path. RFC 7854 3.2 pairs an End-of-RIB with a Peer Up, so the one for a
// group that never had a Peer Up must be dropped too.
func TestBMPRouteMonitoringSkipsTheEndOfRibWithNoNeighbor(t *testing.T) {
	eor := bgp.NewEndOfRib(bgp.RF_IPv4_UC)
	payload, err := eor.Serialize()
	require.NoError(t, err)

	require.Empty(t, bmpRouteMonitoring(&watchEventUpdate{
		Message:    eor,
		Payload:    payload,
		PostPolicy: true,
		Init:       true,
		Timestamp:  time.Unix(100, 0),
	}, bmpTestLogger()))
}

// RFC 9069 Loc-RIB Route Monitoring uses Peer Type 3 and is always marshalled
// with Add-Path.
func TestBMPLocRIBRouteMonitoringUsesLocalRIBPeerType(t *testing.T) {
	p := makeIPv4Path(t, "10.1.2.0/24", "192.0.2.1", "198.51.100.1", 65001, 0)
	info := &table.PeerInfo{
		Address: netip.IPv4Unspecified(),
		AS:      locRIBTestAS,
		ID:      netip.MustParseAddr(locRIBTestRouterID),
	}

	msgs := bmpLocRIBRouteMonitoring(&watchEventBestPath{
		PathList: []*table.Path{p},
	}, info, bmpTestLogger())

	require.Len(t, msgs, 1)
	require.Equal(t, packetbmp.BMP_PEER_TYPE_LOCAL_RIB, msgs[0].PeerHeader.PeerType)

	// The payload is a whole BGP UPDATE, and it carries the 4 octet path
	// identifier that the plain encoding leaves out.
	body := msgs[0].Body.(*packetbmp.BMPRouteMonitoring)
	require.Equal(t, len(body.BGPUpdatePayload), int(binary.BigEndian.Uint16(body.BGPUpdatePayload[16:18])))

	plain, err := table.CreateUpdateMsgFromPaths([]*table.Path{p})[0].Serialize()
	require.NoError(t, err)
	require.Equal(t, len(plain)+4, len(body.BGPUpdatePayload))
}

// RFC 7854 4.7 asks for "verbatim duplication of messages as received". An
// UPDATE received from an ADD-PATH peer carries a 4 octet path identifier in
// front of every NLRI. Re-encoding the parsed message drops it, because the
// encoder is not told which families use ADD-PATH, so the mirrored message
// must be the bytes that arrived.
func TestBMPRouteMirroringIsVerbatim(t *testing.T) {
	options := []*bgp.MarshallingOption{{
		AddPath: map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_BOTH},
	}}
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix("10.3.0.0/24"))
	require.NoError(t, err)
	nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	update := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		nh,
	}, []bgp.PathNLRI{{NLRI: nlri, ID: 7}})

	wire, err := update.Serialize(options...)
	require.NoError(t, err)

	info := &table.PeerInfo{
		Address: netip.MustParseAddr("198.51.100.1"),
		AS:      65001,
		ID:      netip.MustParseAddr("198.51.100.1"),
	}
	buf, err := bmpPeerRouteMirroring(packetbmp.BMP_PEER_TYPE_GLOBAL, 0, info, 100, wire).Serialize()
	require.NoError(t, err)

	// Common header(6) + per-peer header(42) + TLV header(4).
	const tlvValueOffset = 6 + packetbmp.BMP_PEER_HEADER_SIZE + 4
	require.Equal(t, wire, buf[tlvValueOffset:])

	// What gobgp used to send: the parsed message encoded again. It is
	// 4 octets shorter, because the encoder is not given the options, so
	// the path identifier is gone and the receiver reads the NLRI out of
	// step.
	parsed, err := bgp.ParseBGPMessage(wire, options...)
	require.NoError(t, err)
	reencoded, err := parsed.Serialize()
	require.NoError(t, err)
	require.Len(t, reencoded, len(wire)-4)
}

// makeAddPathNeighbor is a peer that negotiated ADD-PATH receive for IPv4
// unicast, as s.toConfig() reports it on a watch event.
func makeAddPathNeighbor(receive bool) *oc.Neighbor {
	return &oc.Neighbor{
		AfiSafis: []oc.AfiSafi{{
			State:    oc.AfiSafiState{Family: bgp.RF_IPv4_UC},
			AddPaths: oc.AddPaths{State: oc.AddPathsState{Receive: receive}},
		}},
	}
}

// The Peer Up message carries the OPEN messages the session exchanged, so a
// receiver decodes Route Monitoring for an ADD-PATH peer expecting a 4 octet
// path identifier. The identifier reported is the one the peer sent
// (RFC 7911 2), not the one gobgp assigns when it re-advertises the path.
func TestBMPRouteMonitoringEncodesTheReceivedPathID(t *testing.T) {
	p := makeIPv4Path(t, "10.4.0.0/24", "192.0.2.1", "198.51.100.1", 65001, 9)
	require.Equal(t, uint32(9), p.RemoteID())
	require.Equal(t, uint32(0), p.LocalID())

	msgs := bmpRouteMonitoring(&watchEventUpdate{
		PeerAddress: netip.MustParseAddr("198.51.100.1"),
		PostPolicy:  true,
		Neighbor:    makeAddPathNeighbor(true),
		PathList:    []*table.Path{p},
	}, bmpTestLogger())
	require.Len(t, msgs, 1)

	payload := msgs[0].Body.(*packetbmp.BMPRouteMonitoring).BGPUpdatePayload
	options := []*bgp.MarshallingOption{{
		AddPath: map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_BOTH},
	}}
	decoded, err := bgp.ParseBGPMessage(payload, options...)
	require.NoError(t, err)
	update := decoded.Body.(*bgp.BGPUpdate)
	require.Len(t, update.NLRI, 1)
	require.Equal(t, uint32(9), update.NLRI[0].ID)
	require.Equal(t, "10.4.0.0/24", update.NLRI[0].NLRI.String())

	// The path in the RIB is untouched: reporting must not hand gobgp's own
	// re-advertisement the peer's identifier.
	require.Equal(t, uint32(0), p.LocalID())
}

// A peer that did not negotiate ADD-PATH gets the plain encoding. Its Peer Up
// says so, and a path identifier would put the receiver out of step.
func TestBMPRouteMonitoringOmitsPathIDWithoutAddPath(t *testing.T) {
	p := makeIPv4Path(t, "10.4.1.0/24", "192.0.2.1", "198.51.100.1", 65001, 9)

	msgs := bmpRouteMonitoring(&watchEventUpdate{
		PeerAddress: netip.MustParseAddr("198.51.100.1"),
		PostPolicy:  true,
		Neighbor:    makeAddPathNeighbor(false),
		PathList:    []*table.Path{p},
	}, bmpTestLogger())
	require.Len(t, msgs, 1)

	payload := msgs[0].Body.(*packetbmp.BMPRouteMonitoring).BGPUpdatePayload
	decoded, err := bgp.ParseBGPMessage(payload)
	require.NoError(t, err)
	update := decoded.Body.(*bgp.BGPUpdate)
	require.Len(t, update.NLRI, 1)
	require.Equal(t, "10.4.1.0/24", update.NLRI[0].NLRI.String())
}

// An ADD-PATH peer that advertises two paths of one prefix has both reported,
// each with the identifier the peer gave it.
func TestBMPRouteMonitoringReportsBothAddPathPaths(t *testing.T) {
	p1 := makeIPv4Path(t, "10.6.0.0/24", "192.0.2.1", "198.51.100.1", 65001, 1)
	p2 := makeIPv4Path(t, "10.6.0.0/24", "192.0.2.2", "198.51.100.1", 65001, 2)
	p2.SetSource(p1.GetSource())

	neighbor := makeAddPathNeighbor(true)
	options := []*bgp.MarshallingOption{{
		AddPath: map[bgp.Family]bgp.BGPAddPathMode{bgp.RF_IPv4_UC: bgp.BGP_ADD_PATH_BOTH},
	}}

	ids := make([]uint32, 0, 2)
	for _, p := range []*table.Path{p1, p2} {
		msgs := bmpRouteMonitoring(&watchEventUpdate{
			PeerAddress: netip.MustParseAddr("198.51.100.1"),
			PostPolicy:  true,
			Neighbor:    neighbor,
			PathList:    []*table.Path{p},
		}, bmpTestLogger())
		require.Len(t, msgs, 1)

		payload := msgs[0].Body.(*packetbmp.BMPRouteMonitoring).BGPUpdatePayload
		decoded, err := bgp.ParseBGPMessage(payload, options...)
		require.NoError(t, err)
		update := decoded.Body.(*bgp.BGPUpdate)
		require.Len(t, update.NLRI, 1)
		require.Equal(t, "10.6.0.0/24", update.NLRI[0].NLRI.String())
		ids = append(ids, update.NLRI[0].ID)
	}
	require.Equal(t, []uint32{1, 2}, ids)
}

func TestHandleFSMMessageForwardsEORToPrePolicyWatcherAndBMP(t *testing.T) {
	ctx := context.Background()
	s := runNewServer(t, 64512, "192.0.2.1", -1)
	t.Cleanup(s.Stop)

	err := s.AddPeer(ctx, &api.AddPeerRequest{
		Peer: &api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: "198.51.100.1",
				PeerAsn:         65001,
				AdminDown:       true,
			},
			AfiSafis: []*api.AfiSafi{
				{
					Config: &api.AfiSafiConfig{
						Family:  &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
						Enabled: true,
					},
				},
			},
		},
	})
	require.NoError(t, err)

	var p *peer
	require.NoError(t, s.mgmtOperation(func() error {
		p = s.neighborMap[netip.MustParseAddr("198.51.100.1")]
		return nil
	}, false))
	require.NotNil(t, p)

	open, err := bgp.NewBGPOpenMessage(65001, 90, netip.MustParseAddr("198.51.100.1"), nil)
	require.NoError(t, err)

	p.fsm.lock.Lock()
	conf := p.fsm.pConf.ReadCopy()
	conf.State.SessionState = oc.SESSION_STATE_ESTABLISHED
	conf.Timers.State.Uptime = time.Now().Add(-time.Minute).Unix()
	p.fsm.pConf.Update(&conf)
	p.fsm.recvOpen = open
	p.fsm.lock.Unlock()
	p.peerInfo.Store(&table.PeerInfo{
		AS:      65001,
		Address: netip.MustParseAddr("198.51.100.1"),
		ID:      netip.MustParseAddr("198.51.100.1"),
		LocalAS: 64512,
		LocalID: netip.MustParseAddr("192.0.2.1"),
	})
	p.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)

	w, err := s.watch(WatchUpdate(false, "", ""))
	require.NoError(t, err)
	t.Cleanup(w.Stop)

	for _, tc := range []struct {
		name   string
		family bgp.Family
	}{
		{name: "ipv4 unicast", family: bgp.RF_IPv4_UC},
		{name: "evpn mp_unreach_nlri", family: bgp.NewFamily(bgp.AFI_L2VPN, bgp.SAFI_EVPN)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := bgp.NewEndOfRib(tc.family).Serialize()
			require.NoError(t, err)
			msg, err := bgp.ParseBGPMessage(raw)
			require.NoError(t, err)

			s.handleFSMMessage(p, &fsmMsg{
				MsgType:   fsmMsgBGPMessage,
				MsgData:   msg,
				timestamp: time.Now(),
				payload:   raw,
			})

			select {
			case ev := <-w.Event():
				u, ok := ev.(*watchEventUpdate)
				require.True(t, ok, "expected *watchEventUpdate, got %T", ev)
				require.False(t, u.PostPolicy)
				require.Empty(t, u.PathList)
				require.Equal(t, raw, u.Payload)

				msgs := bmpRouteMonitoring(u, bmpTestLogger())
				require.Len(t, msgs, 1)
				body := msgs[0].Body.(*packetbmp.BMPRouteMonitoring)
				require.Equal(t, raw, body.BGPUpdatePayload)
			case <-time.After(time.Second):
				t.Fatalf("timed out waiting for EOR pre-policy update event (%s)", tc.name)
			}
		})
	}

	t.Run("suppressed updates do not emit before next eor", func(t *testing.T) {
		// Synthetic EOR without a wire payload must not be emitted.
		s.handleFSMMessage(p, &fsmMsg{
			MsgType:   fsmMsgBGPMessage,
			MsgData:   bgp.NewEndOfRib(bgp.RF_IPv4_UC),
			timestamp: time.Now(),
		})

		// An UPDATE whose attributes were discarded during validation has
		// TotalPathAttributeLen > 0 and empty PathAttributes, so it is not an EOR.
		nonEOR := &bgp.BGPMessage{
			Header: bgp.BGPHeader{Len: 27, Type: bgp.BGP_MSG_UPDATE},
			Body:   &bgp.BGPUpdate{TotalPathAttributeLen: 4},
		}
		s.handleFSMMessage(p, &fsmMsg{
			MsgType:   fsmMsgBGPMessage,
			MsgData:   nonEOR,
			timestamp: time.Now(),
			payload:   make([]byte, 27),
		})

		// The watcher channel is FIFO, so any event from the two suppressed
		// messages above would arrive ahead of this sentinel EOR.
		raw, err := bgp.NewEndOfRib(bgp.RF_IPv4_UC).Serialize()
		require.NoError(t, err)
		sentinel, err := bgp.ParseBGPMessage(raw)
		require.NoError(t, err)
		s.handleFSMMessage(p, &fsmMsg{
			MsgType:   fsmMsgBGPMessage,
			MsgData:   sentinel,
			timestamp: time.Now(),
			payload:   raw,
		})

		select {
		case ev := <-w.Event():
			u, ok := ev.(*watchEventUpdate)
			require.True(t, ok, "expected sentinel *watchEventUpdate, got %T", ev)
			require.Equal(t, raw, u.Payload)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for sentinel EOR event")
		}
	})
}
