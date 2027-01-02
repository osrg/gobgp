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
	"log/slog"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/netutils"
)

// requireMD5Connect checks that the listening socket has the given key for
// 127.0.0.1, or no key when password is empty. The kernel drops a SYN whose
// signature does not match the key, and also a signed SYN when there is no
// key, so the connection is made only when both sides agree.
func requireMD5Connect(t *testing.T, port int32, password string) {
	t.Helper()
	d := net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return netutils.DialerControl(slog.Default(), network, address, c, 0, 0, 0, password, "", 0, nil)
		},
	}
	conn, err := d.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}

func TestUpdatePeerGroupDynamicNeighborMD5Key(t *testing.T) {
	const port = 10281
	ctx := context.Background()
	s := startMD5TestServer(t, port)

	group := func(password string) *api.PeerGroup {
		return &api.PeerGroup{Conf: &api.PeerGroupConf{
			PeerGroupName: new("md5"),
			PeerAsn:       new(uint32(65001)),
			AuthPassword:  new(password),
		}}
	}
	update := func(password string) error {
		err := s.UpdatePeerGroup(ctx, &api.UpdatePeerGroupRequest{PeerGroup: group(password)})
		return err
	}
	addPrefix := func(prefix string) {
		require.NoError(t, s.AddDynamicNeighbor(ctx, &api.AddDynamicNeighborRequest{DynamicNeighbor: &api.DynamicNeighbor{
			Prefix:    prefix,
			PeerGroup: "md5",
		}}))
	}
	requireGroupPassword := func(password string) {
		require.NoError(t, s.mgmtOperation(func() error {
			require.Equal(t, password, s.peerGroupMap["md5"].Conf.Config.GetAuthPassword())
			return nil
		}, true))
	}

	require.NoError(t, s.AddPeerGroup(ctx, &api.AddPeerGroupRequest{PeerGroup: group("")}))
	addPrefix("127.0.0.0/8")
	requireMD5Connect(t, port, "")

	// Add a password, then change it.
	require.NoError(t, update("first"))
	requireMD5Connect(t, port, "first")
	require.NoError(t, update("second"))
	requireMD5Connect(t, port, "second")

	// A failed update keeps the old key and the old configuration.
	require.Error(t, update(md5KeyTooLong))
	requireMD5Connect(t, port, "second")
	requireGroupPassword("second")

	// Remove the password.
	require.NoError(t, update(""))
	requireMD5Connect(t, port, "")

	// The kernel does not take an IPv4-mapped IPv6 address on an IPv4
	// socket. The first prefix gets the key, the second one fails, and the
	// key of the first one is removed again.
	addPrefix("::ffff:127.0.0.0/104")
	require.Error(t, update("third"))
	requireMD5Connect(t, port, "")
	requireGroupPassword("")
}
