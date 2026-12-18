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

package netutils

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Closing the listener must not close a connection that it has already
// passed on: the receiver owns it, for example an FSM that still has to
// send a NOTIFICATION on it.
func TestListenerCloseKeepsPassedConn(t *testing.T) {
	connCh := make(chan net.Conn, 1)
	l, err := NewTCPListener(slog.Default(), "127.0.0.1", 0, "", connCh)
	require.NoError(t, err)
	defer l.Close()

	client, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	var server net.Conn
	select {
	case server = <-connCh:
	case <-time.After(10 * time.Second):
		t.Fatal("no connection was accepted")
	}
	defer server.Close()

	l.Close()

	_, err = server.Write([]byte("x"))
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))
	buf := make([]byte, 1)
	_, err = io.ReadFull(client, buf)
	require.NoError(t, err)
	require.Equal(t, byte('x'), buf[0])
}

// A connection that the listener has not passed on yet is closed by Close.
// Nothing reads connCh here, so the connection is either still in the accept
// queue of the kernel or waiting in the accept loop. In both cases the
// client sees the connection end.
func TestListenerCloseClosesPendingConn(t *testing.T) {
	l, err := NewTCPListener(slog.Default(), "127.0.0.1", 0, "", make(chan net.Conn))
	require.NoError(t, err)

	client, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	l.Close()

	require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err = client.Read(make([]byte, 1))
	require.Error(t, err)
	var netErr net.Error
	if errors.As(err, &netErr) {
		require.False(t, netErr.Timeout(), "the connection was not closed")
	}
}
