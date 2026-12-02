// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/packet/bmp"
	"github.com/stretchr/testify/require"
)

func TestBMPListConnectedCollector(t *testing.T) {
	ctx := context.Background()
	collector, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = collector.Close() })
	require.NoError(t, collector.SetDeadline(time.Now().Add(5*time.Second)))
	port := uint32(collector.Addr().(*net.TCPAddr).Port)
	s := runNewServer(t, 64512, "192.0.2.1", -1)
	t.Cleanup(s.Stop)
	require.NoError(t, s.AddBmp(ctx, &api.AddBmpRequest{Address: "127.0.0.1", Port: port}))
	t.Cleanup(func() {
		_ = s.DeleteBmp(ctx, &api.DeleteBmpRequest{Address: "127.0.0.1", Port: port})
	})
	conn, err := collector.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	// The watcher sends Initiation only after recording the connection time.
	var data [bmp.BMP_HEADER_SIZE]byte
	_, err = io.ReadFull(conn, data[:])
	require.NoError(t, err)
	var header bmp.BMPHeader
	require.NoError(t, header.DecodeFromBytes(data[:]))
	require.EqualValues(t, bmp.BMP_MSG_INITIATION, header.Type)

	var stations []*api.ListBmpResponse_BmpStation
	require.NoError(t, s.ListBmp(ctx, &api.ListBmpRequest{}, func(station *api.ListBmpResponse_BmpStation) {
		stations = append(stations, station)
	}))
	require.Len(t, stations, 1)
	require.Equal(t, port, stations[0].Conf.Port)
	require.Positive(t, stations[0].State.Uptime.Seconds)
}
