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

package main

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	bgp "github.com/osrg/gobgp/v5/pkg/packet/bgp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func testIPv4Path(t *testing.T, prefix string, identifier, localIdentifier uint32) *api.Path {
	t.Helper()
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)
	p, err := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, nil, time.Time{})
	require.NoError(t, err)
	p.Identifier = identifier
	p.LocalIdentifier = localIdentifier
	return p
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	fn()
	require.NoError(t, w.Close())
	var buf bytes.Buffer
	_, err = io.Copy(&buf, r)
	require.NoError(t, err)
	return buf.String()
}

func Test_makeShowRouteArgsUndecodableNlri(t *testing.T) {
	assert := assert.New(t)
	// A path whose NLRI cannot be decoded must not panic the CLI formatter.
	p := &api.Path{}
	var args []any
	assert.NotPanics(func() {
		args = makeShowRouteArgs(p, 0, time.Now(), false, true, false, false, false, bgp.BGP_ADD_PATH_NONE)
	})
	assert.Contains(args, "?")
}

func Test_makeShowRouteArgsPathIDs(t *testing.T) {
	now := time.Now()
	// Documentation prefix. identifier=0 must be distinguishable from a
	// received/injected identifier of 7, and local_identifier must not be swapped.
	zero := testIPv4Path(t, "192.0.2.0/24", 0, 3)
	nonzero := testIPv4Path(t, "192.0.2.0/24", 7, 11)

	noneZero := makeShowRouteArgs(zero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_NONE)
	noneNonzero := makeShowRouteArgs(nonzero, 1, now, false, true, false, false, false, bgp.BGP_ADD_PATH_NONE)
	require.Equal(t, noneZero[1], noneNonzero[1], "default output must not include path identifiers")
	require.Equal(t, "192.0.2.0/24", noneZero[1])
	require.NotContains(t, noneZero, "0")
	require.NotContains(t, noneNonzero, "7")
	require.NotContains(t, noneNonzero, "11")

	recvZero := makeShowRouteArgs(zero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_RECEIVE)
	recvNonzero := makeShowRouteArgs(nonzero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_RECEIVE)
	assert.Equal(t, "0", recvZero[1])
	assert.Equal(t, "7", recvNonzero[1])
	assert.Equal(t, "192.0.2.0/24", recvZero[2])
	assert.NotEqual(t, "3", recvZero[1], "adj-in must show identifier, not local_identifier")
	assert.NotEqual(t, "11", recvNonzero[1])

	sendZero := makeShowRouteArgs(zero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_SEND)
	sendNonzero := makeShowRouteArgs(nonzero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_SEND)
	assert.Equal(t, "3", sendZero[1])
	assert.Equal(t, "11", sendNonzero[1])
	assert.NotEqual(t, "0", sendNonzero[1], "adj-out must show local_identifier, not identifier")
	assert.NotEqual(t, "7", sendNonzero[1])

	bothZero := makeShowRouteArgs(zero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_BOTH)
	bothNonzero := makeShowRouteArgs(nonzero, 0, now, false, true, false, false, false, bgp.BGP_ADD_PATH_BOTH)
	assert.Equal(t, []any{"0", "3", "192.0.2.0/24"}, bothZero[1:4])
	assert.Equal(t, []any{"7", "11", "192.0.2.0/24"}, bothNonzero[1:4])
}

func Test_showRoutePathIDsDefaultUnchanged(t *testing.T) {
	p1 := testIPv4Path(t, "192.0.2.0/24", 0, 1)
	p2 := testIPv4Path(t, "192.0.2.0/24", 7, 2)
	dsts := []*api.Destination{{Prefix: "192.0.2.0/24", Paths: []*api.Path{p1, p2}}}

	out := captureStdout(t, func() {
		showRoute(dsts, false, true, false, false, false, bgp.BGP_ADD_PATH_NONE)
	})
	require.Contains(t, out, "Network")
	require.NotContains(t, out, "LocalID")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.GreaterOrEqual(t, len(lines), 3)
	header := lines[0]
	assert.NotRegexp(t, `\bID\b`, header)
	assert.NotContains(t, lines[1], " 0 ")
	assert.NotContains(t, lines[2], " 7 ")
}

func Test_showRoutePathIDsBothColumns(t *testing.T) {
	p1 := testIPv4Path(t, "192.0.2.0/24", 0, 1)
	p2 := testIPv4Path(t, "192.0.2.0/24", 7, 2)
	dsts := []*api.Destination{{Prefix: "192.0.2.0/24", Paths: []*api.Path{p1, p2}}}

	out := captureStdout(t, func() {
		showRoute(dsts, false, true, false, false, false, bgp.BGP_ADD_PATH_BOTH)
	})
	require.Contains(t, out, "ID")
	require.Contains(t, out, "LocalID")
	require.Contains(t, out, "192.0.2.0/24")
	// identifier=0 must be printed, and the two local_identifiers must differ.
	require.Regexp(t, `(?m)^\S*\s+0\s+1\s+192\.0\.2\.0/24\b`, out)
	require.Regexp(t, `(?m)^\S*\s+7\s+2\s+192\.0\.2\.0/24\b`, out)
}

type testDisablePeerClient struct {
	api.GoBgpServiceClient
	request *api.DisablePeerRequest
}

func (c *testDisablePeerClient) DisablePeer(_ context.Context, request *api.DisablePeerRequest, _ ...grpc.CallOption) (*api.DisablePeerResponse, error) {
	c.request = request
	return &api.DisablePeerResponse{}, nil
}

func Test_disableNeighborSendsReason(t *testing.T) {
	previousClient, previousReason := client, neighborsOpts.Reason
	t.Cleanup(func() {
		client = previousClient
		neighborsOpts.Reason = previousReason
	})
	fake := &testDisablePeerClient{}
	client = fake
	neighborsOpts.Reason = "maintenance"

	require.NoError(t, stateChangeNeighbor(cmdDisable, "192.0.2.1", nil))
	require.NotNil(t, fake.request)
	assert.Equal(t, "192.0.2.1", fake.request.Address)
	assert.Equal(t, "maintenance", fake.request.Communication)
}

type testHardResetPeerClient struct {
	api.GoBgpServiceClient
	request *api.HardResetPeerRequest
}

func (c *testHardResetPeerClient) HardResetPeer(_ context.Context, request *api.HardResetPeerRequest, _ ...grpc.CallOption) (*api.HardResetPeerResponse, error) {
	c.request = request
	return &api.HardResetPeerResponse{}, nil
}

func Test_resetNeighborHard(t *testing.T) {
	previousClient, previousReason, previousFamily := client, neighborsOpts.Reason, subOpts.AddressFamily
	t.Cleanup(func() {
		client = previousClient
		neighborsOpts.Reason = previousReason
		subOpts.AddressFamily = previousFamily
	})
	fake := &testHardResetPeerClient{}
	client = fake
	neighborsOpts.Reason = "maintenance"

	// A hard reset closes the session, so it cannot be limited to a family.
	subOpts.AddressFamily = "ipv6"
	require.Error(t, resetNeighbor(cmdReset, "192.0.2.1", nil))
	require.Nil(t, fake.request)

	subOpts.AddressFamily = ""
	require.NoError(t, resetNeighbor(cmdReset, "192.0.2.1", nil))
	require.NotNil(t, fake.request)
	assert.Equal(t, "192.0.2.1", fake.request.Address)
	require.NotNil(t, fake.request.GetAdministrativeReset())
	assert.Equal(t, "maintenance", fake.request.GetAdministrativeReset().Communication)
}

type testSoftResetPeerClient struct {
	api.GoBgpServiceClient
	request *api.SoftResetPeerRequest
}

func (c *testSoftResetPeerClient) SoftResetPeer(_ context.Context, request *api.SoftResetPeerRequest, _ ...grpc.CallOption) (*api.SoftResetPeerResponse, error) {
	c.request = request
	return &api.SoftResetPeerResponse{}, nil
}

func Test_resetNeighborSoft(t *testing.T) {
	previousClient, previousReason, previousFamily := client, neighborsOpts.Reason, subOpts.AddressFamily
	t.Cleanup(func() {
		client = previousClient
		neighborsOpts.Reason = previousReason
		subOpts.AddressFamily = previousFamily
	})
	neighborsOpts.Reason = ""

	for _, tt := range []struct {
		cmd       string
		family    string
		direction api.SoftResetPeerRequest_Direction
		want      *api.Family
	}{
		{cmdSoftReset, "", api.SoftResetPeerRequest_DIRECTION_BOTH, nil},
		{cmdSoftResetIn, "ipv6", api.SoftResetPeerRequest_DIRECTION_IN, ipv6UC},
		{cmdSoftResetOut, "evpn", api.SoftResetPeerRequest_DIRECTION_OUT, evpn},
	} {
		t.Run(tt.cmd, func(t *testing.T) {
			fake := &testSoftResetPeerClient{}
			client = fake
			subOpts.AddressFamily = tt.family
			require.NoError(t, resetNeighbor(tt.cmd, "192.0.2.1", nil))
			require.NotNil(t, fake.request)
			assert.Equal(t, "192.0.2.1", fake.request.Address)
			assert.Equal(t, tt.direction, fake.request.Direction)
			assert.Equal(t, tt.want, fake.request.Family)
		})
	}

	// A soft reset sends no NOTIFICATION, so it has no reason.
	fake := &testSoftResetPeerClient{}
	client = fake
	subOpts.AddressFamily = ""
	neighborsOpts.Reason = "maintenance"
	require.Error(t, resetNeighbor(cmdSoftReset, "192.0.2.1", nil))
	require.Nil(t, fake.request)
}

type testConfigClient struct {
	api.GoBgpServiceClient
	peer   *api.Peer
	global *api.Global
}

func (c *testConfigClient) AddPeer(_ context.Context, request *api.AddPeerRequest, _ ...grpc.CallOption) (*api.AddPeerResponse, error) {
	c.peer = request.Peer
	return &api.AddPeerResponse{}, nil
}

func (c *testConfigClient) StartBgp(_ context.Context, request *api.StartBgpRequest, _ ...grpc.CallOption) (*api.StartBgpResponse, error) {
	c.global = request.Global
	return &api.StartBgpResponse{}, nil
}

// An option that is not given leaves the field unset.
func Test_unsetFields(t *testing.T) {
	previousClient := client
	t.Cleanup(func() { client = previousClient })
	fake := &testConfigClient{}
	client = fake

	require.NoError(t, modNeighbor(cmdAdd, []string{"192.0.2.1", "as", "0"}))
	assert.Equal(t, &api.PeerConf{NeighborAddress: new("192.0.2.1"), PeerAsn: new(uint32(0))}, fake.peer.Conf)

	require.NoError(t, modNeighbor(cmdAdd, []string{"interface", "eth0", "peer-group", "g"}))
	assert.Equal(t, &api.PeerConf{NeighborInterface: new("eth0"), PeerGroup: new("g")}, fake.peer.Conf)

	require.NoError(t, modGlobalConfig([]string{"as", "65000", "router-id", "192.0.2.1"}))
	assert.Equal(t, &api.Global{Asn: new(uint32(65000)), RouterId: new("192.0.2.1")}, fake.global)

	require.NoError(t, modGlobalConfig([]string{"as", "65000", "router-id", "192.0.2.1", "listen-port", "1179", "use-multipath"}))
	assert.Equal(t, new(int32(1179)), fake.global.ListenPort)
	assert.Equal(t, new(true), fake.global.UseMultiplePaths)
}
