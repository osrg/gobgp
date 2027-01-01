// Copyright (C) 2015-2021 Nippon Telegraph and Telephone Corporation.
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

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/osrg/gobgp/v5/pkg/packet/rtr"
)

func Test_readRTRMessageRejectsOversizedLength(t *testing.T) {
	header := make([]byte, rtr.RTR_MIN_LEN)
	header[0] = 1 // Protocol Version
	header[1] = rtr.RTR_CACHE_RESET
	binary.BigEndian.PutUint32(header[4:8], 0xffffffff)

	if _, err := readRTRMessage(bytes.NewReader(header)); err == nil {
		t.Fatal("expected an error when the RTR Length is too large, got nil")
	}
}

func Test_readRTRMessageAcceptsValidLength(t *testing.T) {
	header := make([]byte, rtr.RTR_MIN_LEN)
	header[0] = 1 // Protocol Version
	header[1] = rtr.RTR_CACHE_RESET
	binary.BigEndian.PutUint32(header[4:8], rtr.RTR_MIN_LEN)

	data, err := readRTRMessage(bytes.NewReader(header))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(data) != rtr.RTR_MIN_LEN {
		t.Fatalf("expected %d bytes, got %d", rtr.RTR_MIN_LEN, len(data))
	}
}

func TestROAManagerDisableDeletesROAsByServerKey(t *testing.T) {
	rt := table.NewROATable(slog.Default())
	serverKey := net.JoinHostPort("192.0.2.1", "323")
	rt.Add(table.NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 24, 24, 65000, serverKey))

	m := &roaManager{
		clientMap: map[string]*roaClient{
			serverKey: {host: serverKey},
		},
		table:  rt,
		logger: slog.Default(),
	}

	if records, _ := rt.Info(bgp.RF_IPv4_UC); records[serverKey] != 1 {
		t.Fatalf("expected one ROA before disable, got %d", records[serverKey])
	}

	if err := m.Disable("192.0.2.1", 0); err != nil {
		t.Fatalf("unexpected disable error: %v", err)
	}

	if records, _ := rt.Info(bgp.RF_IPv4_UC); records[serverKey] != 0 {
		t.Fatalf("expected ROAs for %q to be deleted, got %d", serverKey, records[serverKey])
	}
}

func TestROAManagerResetQueryReplacesROAs(t *testing.T) {
	// No writer runs, so the queries stay in txCh and nothing reads conn.
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	rt := table.NewROATable(slog.Default())
	serverKey := net.JoinHostPort("192.0.2.1", "323")
	client := &roaClient{host: serverKey, conn: conn, txCh: make(chan []byte, 1)}
	m := &roaManager{
		clientMap: map[string]*roaClient{serverKey: client},
		table:     rt,
		logger:    slog.Default(),
	}
	recv := func(msg rtr.RTRMessage) {
		data, err := msg.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		m.handleRTRMsg(client, &client.state, data)
	}
	announce := func(prefix string) {
		recv(rtr.NewRTRIPPrefix(netip.MustParseAddr(prefix), 24, 24, 65000, 1))
	}
	records := func() uint32 {
		r, _ := rt.Info(bgp.RF_IPv4_UC)
		return r[serverKey]
	}

	// The Reset Query sent when the session comes up.
	client.softReset()
	recv(rtr.NewRTRCacheResponse(1))
	announce("10.0.0.0")
	announce("10.0.1.0")
	recv(rtr.NewRTREndOfData(1, 1))
	if got := records(); got != 2 {
		t.Fatalf("expected 2 ROAs after the first Reset Query, got %d", got)
	}

	// The cache cannot answer a Serial Query and sends Cache Reset.
	// 10.0.1.0/24 was removed in the meantime, so the answer to the
	// Reset Query no longer has it.
	recv(rtr.NewRTRCacheReset())
	recv(rtr.NewRTRCacheResponse(1))
	announce("10.0.0.0")
	recv(rtr.NewRTREndOfData(1, 5))
	if got := records(); got != 1 {
		t.Fatalf("expected 1 ROA after a Reset Query in the same session, got %d", got)
	}

	// The answer to a Serial Query is incremental.
	recv(rtr.NewRTRCacheResponse(1))
	announce("10.0.2.0")
	recv(rtr.NewRTREndOfData(1, 6))
	if got := records(); got != 2 {
		t.Fatalf("expected 2 ROAs after a Serial Query, got %d", got)
	}
}

func TestROAManagerIgnoresBogusPrefix(t *testing.T) {
	rt := table.NewROATable(slog.Default())
	serverKey := net.JoinHostPort("192.0.2.1", "323")
	// A session starts with a Reset Query.
	client := &roaClient{host: serverKey, syncState: roaSyncing}
	m := &roaManager{
		clientMap: map[string]*roaClient{serverKey: client},
		table:     rt,
		logger:    slog.Default(),
	}
	recv := func(msg rtr.RTRMessage) {
		data, err := msg.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		m.handleRTRMsg(client, &client.state, data)
	}
	records := func(family bgp.Family) uint32 {
		r, _ := rt.Info(family)
		return r[serverKey]
	}

	recv(rtr.NewRTRCacheResponse(1))
	// 10.0.8.0/20 and 2001:db8:8::/44 both set a bit in the octet their
	// prefix length ends in. 10.0.0.0/24 is canonical.
	recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.8.0"), 20, 24, 65000, 1))
	recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("2001:db8:8::"), 44, 48, 65000, 1))
	recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.0.0"), 24, 24, 65000, 1))
	recv(rtr.NewRTREndOfData(1, 1))

	if got := records(bgp.RF_IPv4_UC); got != 1 {
		t.Fatalf("expected only the canonical IPv4 VRP to be stored, got %d", got)
	}
	if got := records(bgp.RF_IPv6_UC); got != 0 {
		t.Fatalf("expected the bogus IPv6 VRP to be ignored, got %d", got)
	}

	// The session stays up and the PDUs are still counted as received.
	received := client.state.RpkiMessages.RpkiReceived
	if received.Ipv4Prefix != 2 || received.Ipv6Prefix != 1 {
		t.Fatalf("expected 2 IPv4 and 1 IPv6 Prefix PDUs, got %d and %d",
			received.Ipv4Prefix, received.Ipv6Prefix)
	}
	if received.EndOfData != 1 {
		t.Fatalf("expected the End of Data PDU to be processed, got %d", received.EndOfData)
	}
}

func TestROAManagerEndOfDataStopsLifetimeTimer(t *testing.T) {
	// The timers run on the fake clock of synctest.
	synctest.Test(t, func(t *testing.T) {
		// A canceled context keeps tryConnect from dialing.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		rt := table.NewROATable(slog.Default())
		serverKey := net.JoinHostPort("192.0.2.1", "323")
		eventCh := make(chan *roaEvent)
		client := &roaClient{host: serverKey, eventCh: eventCh, lifetime: 1, ctx: ctx}
		m := &roaManager{
			clientMap: map[string]*roaClient{serverKey: client},
			table:     rt,
			logger:    slog.Default(),
		}
		recv := func(msg rtr.RTRMessage) {
			data, err := msg.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			m.handleRTRMsg(client, &client.state, data)
		}
		reload := func(serial uint32) {
			// A new session starts with a Reset Query.
			client.syncState = roaSyncing
			recv(rtr.NewRTRCacheResponse(1))
			recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.0.0"), 24, 24, 65000, 1))
			recv(rtr.NewRTREndOfData(1, serial))
		}
		disconnect := func() {
			m.HandleROAEvent(&roaEvent{EventType: roaDisconnected, Src: serverKey})
		}
		records := func() uint32 {
			r, _ := rt.Info(bgp.RF_IPv4_UC)
			return r[serverKey]
		}

		reload(1)

		// The session drops, comes back and drops again before End of Data, and
		// the next session reloads the ROAs. The Session ID stays the same, as
		// it does unless the cache restarts.
		disconnect()
		disconnect()
		reload(2)

		select {
		case ev := <-eventCh:
			m.HandleROAEvent(ev)
		case <-time.After(1500 * time.Millisecond):
		}
		if got := records(); got != 1 {
			t.Fatalf("expected the reloaded ROA to outlive the lifetime, got %d", got)
		}

		// A cache that stays away still loses its ROAs.
		disconnect()
		select {
		case ev := <-eventCh:
			m.HandleROAEvent(ev)
		case <-time.After(5 * time.Second):
			t.Fatal("the lifetime timer did not fire")
		}
		if got := records(); got != 0 {
			t.Fatalf("expected the ROA to expire with the lifetime, got %d", got)
		}
	})
}

// The lifetime timer fires and its event waits for the main loop, which is
// busy with the End of Data of a new session. Stop cannot take the event back,
// so the event comes after the ROAs were loaded again and must not delete them.
func TestROAManagerLifetimeEventAfterEndOfData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A canceled context keeps tryConnect from dialing.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		rt := table.NewROATable(slog.Default())
		serverKey := net.JoinHostPort("192.0.2.1", "323")
		eventCh := make(chan *roaEvent)
		client := &roaClient{host: serverKey, eventCh: eventCh, lifetime: 60, ctx: ctx}
		m := &roaManager{
			clientMap: map[string]*roaClient{serverKey: client},
			table:     rt,
			logger:    slog.Default(),
		}
		recv := func(msg rtr.RTRMessage) {
			data, err := msg.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			m.handleRTRMsg(client, &client.state, data)
		}
		reload := func(serial uint32) {
			// A new session starts with a Reset Query.
			client.syncState = roaSyncing
			recv(rtr.NewRTRCacheResponse(1))
			recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.0.0"), 24, 24, 65000, 1))
			recv(rtr.NewRTREndOfData(1, serial))
		}
		disconnect := func() {
			m.HandleROAEvent(&roaEvent{EventType: roaDisconnected, Src: serverKey})
		}
		records := func() uint32 {
			r, _ := rt.Info(bgp.RF_IPv4_UC)
			return r[serverKey]
		}

		reload(1)
		disconnect()
		// The timer fires and its goroutine blocks on eventCh.
		time.Sleep(61 * time.Second)
		synctest.Wait()
		// The session came back with the same Session ID before the main
		// loop took the event.
		reload(2)
		m.HandleROAEvent(<-eventCh)
		if got := records(); got != 1 {
			t.Fatalf("expected a late lifetime event to keep the reloaded ROA, got %d", got)
		}

		// The same happens when the session drops again first: the late
		// event is not the one of the new timer.
		disconnect()
		time.Sleep(61 * time.Second)
		synctest.Wait()
		reload(3)
		disconnect()
		m.HandleROAEvent(<-eventCh)
		if got := records(); got != 1 {
			t.Fatalf("expected the event of an old timer to keep the ROA, got %d", got)
		}

		// The event of the running timer still deletes the ROAs.
		time.Sleep(61 * time.Second)
		m.HandleROAEvent(<-eventCh)
		if got := records(); got != 0 {
			t.Fatalf("expected the ROA to expire with the lifetime, got %d", got)
		}
	})
}

func TestDeleteRpki(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	add := func() error {
		return s.AddRpki(context.Background(), &api.AddRpkiRequest{Address: "192.0.2.1", Port: 323})
	}
	del := func() error {
		return s.DeleteRpki(context.Background(), &api.DeleteRpkiRequest{Address: "192.0.2.1", Port: 323})
	}

	if err := add(); err != nil {
		t.Fatal(err)
	}
	if err := del(); err != nil {
		t.Fatal(err)
	}
	// The server is gone, so it cannot be deleted twice, and it can be
	// added again.
	if err := del(); err == nil {
		t.Fatal("deleted a server twice")
	}
	if err := add(); err != nil {
		t.Fatal(err)
	}
	if err := del(); err != nil {
		t.Fatal(err)
	}
}

func TestDisableRpkiWithPort(t *testing.T) {
	s := runNewServer(t, 1, "1.1.1.1", -1)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	for _, port := range []uint32{323, 8282} {
		if err := s.AddRpki(context.Background(), &api.AddRpkiRequest{Address: "192.0.2.1", Port: port}); err != nil {
			t.Fatal(err)
		}
	}
	keep := net.JoinHostPort("192.0.2.1", "323")
	records := func() map[string]uint32 {
		var r map[string]uint32
		if err := s.mgmtOperation(func() error {
			r, _ = s.roaManager.table.Info(bgp.RF_IPv4_UC)
			return nil
		}, false); err != nil {
			t.Fatal(err)
		}
		return r
	}

	// The server to disable is picked from a map, so repeat to make a
	// lookup that ignores the port fail.
	for range 20 {
		if err := s.mgmtOperation(func() error {
			s.roaManager.table.Add(table.NewROA(bgp.AFI_IP, net.ParseIP("10.0.0.0").To4(), 24, 24, 65000, keep))
			return nil
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := s.DisableRpki(context.Background(), &api.DisableRpkiRequest{Address: "192.0.2.1", Port: 8282}); err != nil {
			t.Fatal(err)
		}
		if got := records()[keep]; got != 1 {
			t.Fatalf("disabling 192.0.2.1 port 8282 deleted the ROAs of %s", keep)
		}
	}
}

func TestRoaClientCancelRetryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// Fail address parsing immediately, without depending on network timeouts.
		c := &roaClient{host: "invalid address", ctx: ctx, cancelfnc: cancel}
		done := make(chan struct{})
		go func() {
			c.tryConnect()
			close(done)
		}()

		// Wait until tryConnect is blocked on the retry interval.
		synctest.Wait()
		start := time.Now()
		c.stop()
		<-done
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("canceled retry waited %s before returning", elapsed)
		}
	})
}

func TestRoaClientCancelEventSend(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &roaClient{
		host:      listener.Addr().String(),
		ctx:       ctx,
		cancelfnc: cancel,
		eventCh:   make(chan *roaEvent),
	}
	done := make(chan struct{})
	go func() {
		c.tryConnect()
		close(done)
	}()

	// Accept the connection without receiving its event from tryConnect.
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c.stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("tryConnect did not return after stop")
	}

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if n, err := conn.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("read after stop = (%d, %v), want (0, EOF)", n, err)
	}
}

// A cache that sends PDUs and never reads must not stop the main loop: the
// queries go to the writer goroutine, which is the only one that blocks.
func TestROAManagerCacheNotReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, cache := net.Pipe()
		defer cache.Close()

		ctx, cancel := context.WithCancel(context.Background())
		rt := table.NewROATable(slog.Default())
		serverKey := net.JoinHostPort("192.0.2.1", "323")
		eventCh := make(chan *roaEvent)
		client := &roaClient{host: serverKey, eventCh: eventCh, lifetime: 3600, ctx: ctx, cancelfnc: cancel}
		m := &roaManager{
			eventCh:   eventCh,
			clientMap: map[string]*roaClient{serverKey: client},
			table:     rt,
			logger:    slog.Default(),
		}
		m.HandleROAEvent(&roaEvent{EventType: roaConnected, Src: serverKey, conn: conn})

		// The cache sends Cache Reset many times and reads nothing.
		// net.Pipe has no buffer, so the writer is blocked on the first
		// Reset Query and the main loop answers each Cache Reset.
		const resets = 100
		go func() {
			data, _ := rtr.NewRTRCacheReset().Serialize()
			for range resets {
				if _, err := cache.Write(data); err != nil {
					return
				}
			}
		}()
		for range resets {
			ev := <-eventCh
			m.HandleROAEvent(ev)
		}
		_ = m.GetServers()
		sent := client.state.RpkiMessages.RpkiSent.ResetQuery
		if sent != resets+1 {
			t.Fatalf("expected %d Reset Queries, got %d", resets+1, sent)
		}
		synctest.Wait()
		if n := len(client.txCh); n != 1 {
			t.Fatalf("expected one query waiting for the writer, got %d", n)
		}

		// When the cache reads again, it gets the Reset Query being
		// written and the latest one; the ones in between were replaced.
		want, _ := rtr.NewRTRResetQuery().Serialize()
		for range 2 {
			got := make([]byte, len(want))
			if _, err := io.ReadFull(cache, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("expected a Reset Query, got %v", got)
			}
		}
		synctest.Wait()
		if n := len(client.txCh); n != 0 {
			t.Fatalf("expected no query waiting for the writer, got %d", n)
		}

		// The cache closes the session. The reader and the writer end;
		// synctest.Test fails if a goroutine of the bubble is left.
		cache.Close()
		ev := <-eventCh
		if ev.EventType != roaDisconnected {
			t.Fatalf("expected roaDisconnected, got %v", ev.EventType)
		}
		// Keep the client from connecting again.
		client.stop()
		m.HandleROAEvent(ev)
		client.timer.Stop()
	})
}

// A writer blocked on a cache that does not read ends when the client is
// stopped.
func TestROAClientStopWhileWriteBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, cache := net.Pipe()
		defer cache.Close()

		ctx, cancel := context.WithCancel(context.Background())
		serverKey := net.JoinHostPort("192.0.2.1", "323")
		eventCh := make(chan *roaEvent)
		client := &roaClient{host: serverKey, eventCh: eventCh, lifetime: 3600, ctx: ctx, cancelfnc: cancel}
		m := &roaManager{
			eventCh:   eventCh,
			clientMap: map[string]*roaClient{serverKey: client},
			table:     table.NewROATable(slog.Default()),
			logger:    slog.Default(),
		}
		m.HandleROAEvent(&roaEvent{EventType: roaConnected, Src: serverKey, conn: conn})
		// The writer is blocked on the Reset Query, and the reader waits
		// for a PDU.
		synctest.Wait()

		// DeleteServer: nobody receives roaDisconnected any more.
		if err := m.DeleteServer(serverKey); err != nil {
			t.Fatal(err)
		}
	})
}

// While the answer to a Reset Query is not complete, a Serial Notify must not
// send a Serial Query: it would replace the Reset Query that is waiting for
// the writer, and the Session ID and Serial Number are not known yet.
func TestROAManagerSerialNotifyDuringReset(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	serverKey := net.JoinHostPort("192.0.2.1", "323")
	client := &roaClient{host: serverKey, conn: conn, txCh: make(chan []byte, 1)}
	m := &roaManager{
		clientMap: map[string]*roaClient{serverKey: client},
		table:     table.NewROATable(slog.Default()),
		logger:    slog.Default(),
	}
	recv := func(msg rtr.RTRMessage) {
		data, err := msg.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		m.handleRTRMsg(client, &client.state, data)
	}
	resetQuery, _ := rtr.NewRTRResetQuery().Serialize()
	serialQuery, _ := rtr.NewRTRSerialQuery(1, 0).Serialize()

	client.softReset()
	recv(rtr.NewRTRSerialNotify(1, 1))
	recv(rtr.NewRTRCacheResponse(1))
	recv(rtr.NewRTRSerialNotify(1, 1))
	if got := <-client.txCh; !bytes.Equal(got, resetQuery) {
		t.Fatalf("expected the Reset Query to wait for the writer, got %v", got)
	}
	if n := client.state.RpkiMessages.RpkiSent.SerialQuery; n != 0 {
		t.Fatalf("expected no Serial Query before End of Data, got %d", n)
	}
	// The Enable API does not send one either.
	if err := m.Enable("192.0.2.1", 323); err != nil {
		t.Fatal(err)
	}
	if n := len(client.txCh); n != 0 {
		t.Fatalf("expected no query from Enable before End of Data, got %d", n)
	}

	recv(rtr.NewRTREndOfData(1, 0))
	recv(rtr.NewRTRSerialNotify(1, 1))
	if got := <-client.txCh; !bytes.Equal(got, serialQuery) {
		t.Fatalf("expected a Serial Query after End of Data, got %v", got)
	}
}

// A Session ID that is not the one of the session makes the router drop the
// session and flush the ROAs of the cache (RFC 6810 Section 4).
func TestROAManagerSessionIDChanged(t *testing.T) {
	tests := []struct {
		name string
		pdus []rtr.RTRMessage
	}{
		{
			name: "Cache Response answering a Serial Query",
			pdus: []rtr.RTRMessage{
				rtr.NewRTRCacheResponse(2),
				rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.2.0"), 24, 24, 65000, 1),
				rtr.NewRTREndOfData(2, 2),
			},
		},
		{
			name: "End of Data",
			pdus: []rtr.RTRMessage{
				rtr.NewRTRCacheResponse(1),
				rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.2.0"), 24, 24, 65000, 1),
				rtr.NewRTREndOfData(2, 2),
			},
		},
		{
			name: "Serial Notify",
			pdus: []rtr.RTRMessage{
				rtr.NewRTRSerialNotify(2, 2),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, cache := net.Pipe()
			defer cache.Close()

			rt := table.NewROATable(slog.Default())
			serverKey := net.JoinHostPort("192.0.2.1", "323")
			client := &roaClient{host: serverKey, conn: conn, txCh: make(chan []byte, 1)}
			m := &roaManager{
				clientMap: map[string]*roaClient{serverKey: client},
				table:     rt,
				logger:    slog.Default(),
			}
			recv := func(msg rtr.RTRMessage) {
				data, err := msg.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				m.HandleROAEvent(&roaEvent{EventType: roaRTR, Src: serverKey, Data: data})
			}
			records := func() uint32 {
				r, _ := rt.Info(bgp.RF_IPv4_UC)
				return r[serverKey]
			}

			client.softReset()
			recv(rtr.NewRTRCacheResponse(1))
			recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.0.0"), 24, 24, 65000, 1))
			recv(rtr.NewRTRIPPrefix(netip.MustParseAddr("10.0.1.0"), 24, 24, 65000, 1))
			recv(rtr.NewRTREndOfData(1, 1))
			if got := records(); got != 2 {
				t.Fatalf("expected 2 ROAs after the Reset Query, got %d", got)
			}

			for _, pdu := range tt.pdus {
				recv(pdu)
			}
			if got := records(); got != 0 {
				t.Fatalf("expected the ROAs of the cache to be flushed, got %d", got)
			}
			if client.conn != nil {
				t.Fatal("expected the session to be dropped")
			}
			// The connection is closed.
			if _, err := cache.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("expected the connection to be closed, got %v", err)
			}
		})
	}
}

// roaTestClient is a client whose session is driven by the test. No reader or
// writer runs: the queries stay in txCh.
type roaTestClient struct {
	t      *testing.T
	m      *roaManager
	client *roaClient
	key    string
}

func newROATestClient(t *testing.T, lifetime int64) *roaTestClient {
	// A canceled context keeps tryConnect from dialing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	key := net.JoinHostPort("192.0.2.1", "323")
	client := &roaClient{host: key, eventCh: make(chan *roaEvent), lifetime: lifetime, ctx: ctx, cancelfnc: cancel}
	return &roaTestClient{
		t: t,
		m: &roaManager{
			clientMap: map[string]*roaClient{key: client},
			table:     table.NewROATable(slog.Default()),
			logger:    slog.Default(),
		},
		client: client,
		key:    key,
	}
}

// connect starts a session, which sends a Reset Query.
func (c *roaTestClient) connect() {
	conn, peer := net.Pipe()
	c.t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	c.client.conn = conn
	c.client.txCh = make(chan []byte, 1)
	c.client.softReset()
}

func (c *roaTestClient) disconnect() {
	c.m.HandleROAEvent(&roaEvent{EventType: roaDisconnected, Src: c.key})
}

func (c *roaTestClient) recv(msg rtr.RTRMessage) {
	data, err := msg.Serialize()
	if err != nil {
		c.t.Fatal(err)
	}
	c.m.HandleROAEvent(&roaEvent{EventType: roaRTR, Src: c.key, Data: data})
}

func (c *roaTestClient) announce(prefix string) {
	c.recv(rtr.NewRTRIPPrefix(netip.MustParseAddr(prefix), 24, 24, 65000, 1))
}

func (c *roaTestClient) withdraw(prefix string) {
	c.recv(rtr.NewRTRIPPrefix(netip.MustParseAddr(prefix), 24, 24, 65000, 0))
}

// roas returns the prefixes of the ROAs of the cache.
func (c *roaTestClient) roas() []string {
	l, _ := c.m.table.List(bgp.RF_IPv4_UC)
	got := make([]string, 0, len(l))
	for _, r := range l {
		got = append(got, r.Network.IP.String())
	}
	slices.Sort(got)
	return got
}

func (c *roaTestClient) expect(want ...string) {
	c.t.Helper()
	if got := c.roas(); !slices.Equal(got, want) {
		c.t.Fatalf("expected ROAs %v, got %v", want, got)
	}
}

// Each Prefix PDU is applied when it comes. The answer to a Reset Query
// replaces the ROAs of the cache at its End of Data.
func TestROAManagerApplyPerPDU(t *testing.T) {
	c := newROATestClient(t, 3600)
	c.connect()
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.expect("10.0.0.0")
	c.announce("10.0.1.0")
	c.recv(rtr.NewRTREndOfData(1, 1))
	c.expect("10.0.0.0", "10.0.1.0")

	// An incremental answer.
	c.client.enable(1)
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.2.0")
	c.expect("10.0.0.0", "10.0.1.0", "10.0.2.0")
	c.withdraw("10.0.0.0")
	c.expect("10.0.1.0", "10.0.2.0")
	c.recv(rtr.NewRTREndOfData(1, 2))
	c.expect("10.0.1.0", "10.0.2.0")

	// The cache resets. Until End of Data, the old ROAs are used together
	// with the new ones.
	c.recv(rtr.NewRTRCacheReset())
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.2.0")
	c.announce("10.0.3.0")
	c.expect("10.0.1.0", "10.0.2.0", "10.0.3.0")
	c.recv(rtr.NewRTREndOfData(1, 5))
	c.expect("10.0.2.0", "10.0.3.0")
}

// A session that drops in the middle of the answer to a Reset Query keeps the
// old ROAs and the ones sent again. The next complete answer replaces them.
func TestROAManagerDisconnectDuringReset(t *testing.T) {
	c := newROATestClient(t, 3600)
	c.connect()
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.announce("10.0.1.0")
	c.recv(rtr.NewRTREndOfData(1, 1))

	c.disconnect()
	c.expect("10.0.0.0", "10.0.1.0")

	c.connect()
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.announce("10.0.2.0")
	c.disconnect()
	c.expect("10.0.0.0", "10.0.1.0", "10.0.2.0")

	c.connect()
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.announce("10.0.2.0")
	c.recv(rtr.NewRTREndOfData(1, 2))
	c.expect("10.0.0.0", "10.0.2.0")
	// End of Data stopped the lifetime timer.
	if c.client.timer != nil {
		t.Fatal("expected the lifetime timer to be stopped")
	}
}

// The lifetime ends while a new session sends its data: only the old data is
// deleted.
func TestROAManagerLifetimeDuringReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newROATestClient(t, 60)
		c.connect()
		c.recv(rtr.NewRTRCacheResponse(1))
		c.announce("10.0.0.0")
		c.announce("10.0.1.0")
		c.recv(rtr.NewRTREndOfData(1, 1))

		c.disconnect()
		c.connect()
		c.recv(rtr.NewRTRCacheResponse(1))
		c.announce("10.0.0.0")
		c.announce("10.0.2.0")

		time.Sleep(61 * time.Second)
		c.m.HandleROAEvent(<-c.client.eventCh)
		c.expect("10.0.0.0", "10.0.2.0")

		c.announce("10.0.3.0")
		c.recv(rtr.NewRTREndOfData(1, 2))
		c.expect("10.0.0.0", "10.0.2.0", "10.0.3.0")
	})
}

// A soft reset from the API keeps the ROAs until the answer is complete.
func TestROAManagerSoftResetKeepsROAs(t *testing.T) {
	c := newROATestClient(t, 3600)
	c.connect()
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.announce("10.0.1.0")
	c.recv(rtr.NewRTREndOfData(1, 1))

	if err := c.m.SoftReset("192.0.2.1", 323); err != nil {
		t.Fatal(err)
	}
	c.expect("10.0.0.0", "10.0.1.0")
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.1.0")
	c.expect("10.0.0.0", "10.0.1.0")
	c.recv(rtr.NewRTREndOfData(1, 2))
	c.expect("10.0.1.0")
}

// expectQuery takes the PDU that waits for the writer.
func (c *roaTestClient) expectQuery(want rtr.RTRMessage) {
	c.t.Helper()
	data, err := want.Serialize()
	if err != nil {
		c.t.Fatal(err)
	}
	select {
	case got := <-c.client.txCh:
		if !bytes.Equal(got, data) {
			c.t.Fatalf("expected the query %v, got %v", data, got)
		}
	default:
		c.t.Fatalf("expected the query %v, got none", data)
	}
}

func (c *roaTestClient) expectNoQuery() {
	c.t.Helper()
	if n := len(c.client.txCh); n != 0 {
		c.t.Fatalf("expected no query, got %v", <-c.client.txCh)
	}
}

// A cache that has no data yet sends a Serial Notify when it has some. The
// router must ask again then.
func TestROAManagerNoDataSerialNotify(t *testing.T) {
	c := newROATestClient(t, 3600)
	c.connect()
	c.expectQuery(rtr.NewRTRResetQuery())
	c.recv(rtr.NewRTRErrorReport(rtr.NO_DATA_AVAILABLE, nil, nil))
	c.expectNoQuery()

	c.recv(rtr.NewRTRSerialNotify(1, 1))
	c.expectQuery(rtr.NewRTRResetQuery())
	// The answer to the new Reset Query is in progress.
	c.recv(rtr.NewRTRSerialNotify(1, 1))
	c.expectNoQuery()

	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.recv(rtr.NewRTREndOfData(1, 1))
	c.expect("10.0.0.0")

	c.recv(rtr.NewRTRSerialNotify(1, 2))
	c.expectQuery(rtr.NewRTRSerialQuery(1, 1))
}

func TestROAManagerNoDataEnable(t *testing.T) {
	c := newROATestClient(t, 3600)
	c.connect()
	c.expectQuery(rtr.NewRTRResetQuery())
	c.recv(rtr.NewRTRErrorReport(rtr.NO_DATA_AVAILABLE, nil, nil))

	if err := c.m.Enable("192.0.2.1", 323); err != nil {
		t.Fatal(err)
	}
	c.expectQuery(rtr.NewRTRResetQuery())
}

// The Session ID and the Serial Number of the Serial Notify are the ones the
// router already has. It still has to ask for the data.
func TestROAManagerNoDataSameSerial(t *testing.T) {
	c := newROATestClient(t, 3600)
	c.connect()
	c.recv(rtr.NewRTRCacheResponse(1))
	c.announce("10.0.0.0")
	c.recv(rtr.NewRTREndOfData(1, 1))

	c.disconnect()
	c.connect()
	c.expectQuery(rtr.NewRTRResetQuery())
	c.recv(rtr.NewRTRErrorReport(rtr.NO_DATA_AVAILABLE, nil, nil))
	c.expect("10.0.0.0")

	c.recv(rtr.NewRTRSerialNotify(1, 1))
	c.expectQuery(rtr.NewRTRResetQuery())
}
