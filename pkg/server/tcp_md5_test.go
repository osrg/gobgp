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
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v5/api"
)

// md5KeyTooLong is longer than the key field of the kernel TCP-MD5 socket
// option (TCP_MD5SIG_MAXKEYLEN, 80 octets), so installing it on a listening
// socket fails on every platform.
var md5KeyTooLong = strings.Repeat("a", 81)

func startMD5TestServer(t *testing.T, port int32) *BgpServer {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(context.Background(), &api.StartBgpRequest{Global: &api.Global{
		Asn:             65000,
		RouterId:        "192.0.2.254",
		ListenPort:      port,
		ListenAddresses: []string{"127.0.0.1"},
	}}))
	t.Cleanup(func() {
		require.NoError(t, s.StopBgp(context.Background(), &api.StopBgpRequest{}))
	})
	return s
}

func TestAddPeerWithUninstallableMD5Key(t *testing.T) {
	s := startMD5TestServer(t, 10279)

	err := s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: "127.0.0.1",
			PeerAsn:         65001,
			AuthPassword:    md5KeyTooLong,
		},
		Transport: &api.Transport{PassiveMode: true},
	}})
	require.Error(t, err)
	require.NoError(t, s.mgmtOperation(func() error {
		assert.NotContains(t, s.neighborMap, netip.MustParseAddr("127.0.0.1"))
		return nil
	}, true))
}

func TestAddDynamicNeighborWithUninstallableMD5Key(t *testing.T) {
	ctx := context.Background()
	s := startMD5TestServer(t, 10280)

	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: &api.PeerGroup{
		Conf: &api.PeerGroupConf{
			PeerGroupName: "md5",
			PeerAsn:       65001,
			AuthPassword:  md5KeyTooLong,
		},
	}}))

	err := s.AddDynamicNeighbor(ctx, &api.AddDynamicNeighborRequest{DynamicNeighbor: &api.DynamicNeighbor{
		Prefix:    "127.0.0.0/8",
		PeerGroup: "md5",
	}})
	require.Error(t, err)

	prefixes := make([]string, 0, 1)
	require.NoError(t, s.ListDynamicNeighbor(ctx, &api.ListDynamicNeighborRequest{}, func(dn *api.DynamicNeighbor) {
		prefixes = append(prefixes, dn.Prefix)
	}))
	assert.Empty(t, prefixes)
}
