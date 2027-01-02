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
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/osrg/gobgp/v5/pkg/packet/rtr"
)

const (
	connectRetryInterval = 30
)

func before(a, b uint32) bool {
	return int32(a-b) < 0
}

type roaEventType uint8

const (
	roaConnected roaEventType = iota
	roaDisconnected
	roaRTR
	roaLifetimeout
)

type roaEvent struct {
	EventType roaEventType
	Src       string
	Data      []byte
	conn      net.Conn
	timerGen  uint64 // the lifetime timer that sent roaLifetimeout
	timestamp time.Time
}

type roaManager struct {
	eventCh   chan *roaEvent
	clientMap map[string]*roaClient
	table     *table.ROATable
	logger    *slog.Logger
}

func newROAManager(table *table.ROATable, logger *slog.Logger) *roaManager {
	m := &roaManager{
		eventCh:   make(chan *roaEvent),
		clientMap: make(map[string]*roaClient),
		table:     table,
		logger:    logger,
	}
	return m
}

func (m *roaManager) enabled() bool {
	return len(m.clientMap) != 0
}

func (m *roaManager) AddServer(host string, lifetime int64) error {
	address, port, err := net.SplitHostPort(host)
	if err != nil {
		return err
	}
	if lifetime == 0 {
		lifetime = 3600
	}
	if _, ok := m.clientMap[host]; ok {
		return fmt.Errorf("ROA server exists %s", host)
	}
	m.clientMap[host] = newRoaClient(address, port, m.eventCh, lifetime)
	return nil
}

func (m *roaManager) DeleteServer(host string) error {
	client, ok := m.clientMap[host]
	if !ok {
		return fmt.Errorf("ROA server does not exist %s", host)
	}
	client.stop()
	m.table.DeleteAll(host)
	delete(m.clientMap, host)
	return nil
}

// matchRoaServer reports whether the server keyed by network has the
// address, and the port unless port is 0.
func matchRoaServer(network, address string, port uint32) bool {
	add, p, _ := net.SplitHostPort(network)
	return add == address && (port == 0 || p == strconv.FormatUint(uint64(port), 10))
}

func (m *roaManager) Enable(address string, port uint32) error {
	for network, client := range m.clientMap {
		if matchRoaServer(network, address, port) {
			client.enable(client.serialNumber)
			return nil
		}
	}
	return fmt.Errorf("ROA server not found %s", address)
}

func (m *roaManager) Disable(address string, port uint32) error {
	for network, client := range m.clientMap {
		if matchRoaServer(network, address, port) {
			client.reset()
			m.table.DeleteAll(network)
			return nil
		}
	}
	return fmt.Errorf("ROA server not found %s", address)
}

func (m *roaManager) Reset(address string, port uint32) error {
	return m.Disable(address, port)
}

func (m *roaManager) SoftReset(address string, port uint32) error {
	for network, client := range m.clientMap {
		if matchRoaServer(network, address, port) {
			// The ROAs are kept until the answer is complete.
			client.softReset()
			return nil
		}
	}
	return fmt.Errorf("ROA server not found %s", address)
}

func (m *roaManager) ReceiveROA() chan *roaEvent {
	return m.eventCh
}

func (c *roaClient) lifetimeout(gen uint64) {
	c.eventCh <- &roaEvent{
		EventType: roaLifetimeout,
		Src:       c.host,
		timerGen:  gen,
		timestamp: time.Now(),
	}
}

// sendEvent passes an event of a session to the main loop. It gives up when
// the client is stopped, so that the reader of a deleted client does not wait
// forever.
func (c *roaClient) sendEvent(ev *roaEvent) bool {
	select {
	case c.eventCh <- ev:
		return true
	case <-c.ctx.Done():
		return false
	}
}

func (m *roaManager) HandleROAEvent(ev *roaEvent) {
	client, y := m.clientMap[ev.Src]
	if !y {
		if ev.EventType == roaConnected {
			ev.conn.Close()
		}
		m.logger.Error("Can't find ROA server configuration",
			slog.String("Topic", "rpki"),
			slog.Any("Key", ev.Src))
		return
	}
	switch ev.EventType {
	case roaDisconnected:
		m.logger.Info("ROA server is disconnected",
			slog.String("Topic", "rpki"),
			slog.Any("Key", ev.Src))
		client.state.Downtime = time.Now().Unix()
		// The ROAs are kept until the next session loads them again or
		// the lifetime ends. When the session drops in the middle of an
		// answer to a Reset Query, the stale ROAs and the ones sent again
		// are both kept: the old data with part of the update.
		client.refreshing = false
		client.state.RpkiMessages = oc.RpkiMessages{}
		client.conn = nil
		client.txCh = nil
		go client.tryConnect()
		// The ROAs are stale from the first disconnect on, so a session
		// that drops again before End of Data keeps the running timer.
		// End of Data stops only client.timer: a timer replaced here
		// would stay armed and delete the ROAs that were reloaded.
		if client.timer == nil {
			client.timerGen++
			gen := client.timerGen
			client.timer = time.AfterFunc(time.Duration(client.lifetime)*time.Second, func() {
				client.lifetimeout(gen)
			})
		}
	case roaConnected:
		m.logger.Info("ROA server is connected",
			slog.String("Topic", "rpki"),
			slog.Any("Key", ev.Src))
		client.conn = ev.conn
		client.txCh = make(chan []byte, 1)
		client.state.Uptime = time.Now().Unix()
		ctx, cancel := context.WithCancel(client.ctx)
		go client.write(ctx, ev.conn, client.txCh)
		go client.established(ev.conn, cancel)
		// A session starts with a Reset Query.
		client.softReset()
	case roaRTR:
		// The session was dropped and its reader has not seen it
		// yet. The PDUs it still passes belong to that session.
		if client.conn == nil {
			break
		}
		m.handleRTRMsg(client, &client.state, ev.Data)
	case roaLifetimeout:
		// Stop cannot take back an event that the timer has already
		// sent. Such an event comes after End of Data stopped the timer,
		// or after a new timer was started, and must not delete the
		// ROAs that were loaded since.
		if client.timer == nil || ev.timerGen != client.timerGen {
			break
		}
		client.timer = nil
		if client.refreshing {
			// The new session is sending its data. Delete only
			// what is left of the old data.
			m.logger.Info("Deleting stale ROAs due to timeout",
				slog.String("Topic", "rpki"),
				slog.String("Key", client.host),
			)
			m.table.DeleteStale(client.host)
			break
		}
		m.logger.Info("Deleting all ROAs due to timeout",
			slog.String("Topic", "rpki"),
			slog.String("Key", client.host),
		)
		m.table.DeleteAll(client.host)
	}
}

// dropSession ends a session whose cache sent another Session ID. RFC 6810
// Section 4: "If, at any time, either the router or the cache finds the value
// of the session identifier is not the same as the other's, they MUST
// completely drop the session and the router MUST flush all data learned
// from that cache." The next session starts with a Reset Query.
func (m *roaManager) dropSession(client *roaClient, sessionID uint16) {
	m.logger.Warn("Dropping the session, the cache sent another Session ID",
		slog.String("Topic", "rpki"),
		slog.String("Host", client.host),
		slog.Uint64("SessionID", uint64(client.sessionID)),
		slog.Uint64("ReceivedSessionID", uint64(sessionID)),
	)
	m.table.DeleteAll(client.host)
	client.refreshing = false
	if client.conn != nil {
		client.conn.Close()
	}
	client.conn = nil
	client.txCh = nil
}

func (m *roaManager) handleRTRMsg(client *roaClient, state *oc.RpkiServerState, buf []byte) {
	received := &state.RpkiMessages.RpkiReceived

	m1, err := rtr.ParseRTR(buf)
	if err == nil {
		switch msg := m1.(type) {
		case *rtr.RTRSerialNotify:
			switch {
			case client.syncState == roaNoData:
				client.softReset()
			case client.syncState == roaSyncing:
				// The answer to the Reset Query that is in progress
				// has all the data, so nothing is to be asked. The
				// Serial Number is not known before its End of Data
				// either.
			case msg.SessionID != client.sessionID:
				m.dropSession(client, msg.SessionID)
			case before(client.serialNumber, msg.SerialNumber):
				client.enable(client.serialNumber)
			case client.serialNumber == msg.SerialNumber:
				// nothing
			default:
				// should not happen. try to get the whole ROAs.
				client.softReset()
			}
			received.SerialNotify++
		case *rtr.RTRSerialQuery:
		case *rtr.RTRResetQuery:
		case *rtr.RTRCacheResponse:
			received.CacheResponse++
			if client.syncState == roaSyncing {
				// The answer to a Reset Query starts a new
				// session, which may have a new Session ID.
				client.sessionID = msg.SessionID
				// RFC 6810 5.5: "When replying to a Reset Query,
				// the cache sends the set of all data records it
				// has". Each record is applied when it comes; the
				// ROAs it does not send again are deleted at End
				// of Data. Until then, validation uses the old
				// data together with the new records.
				m.table.MarkStale(client.host)
				client.refreshing = true
			} else if msg.SessionID != client.sessionID {
				m.dropSession(client, msg.SessionID)
			}
		case *rtr.RTRIPPrefix:
			family := bgp.AFI_IP
			if msg.Type == rtr.RTR_IPV4_PREFIX {
				received.Ipv4Prefix++
			} else {
				family = bgp.AFI_IP6
				received.Ipv6Prefix++
			}
			// The ROA trees key a network on its address followed by
			// its prefix length, and a lookup masks the octet the
			// prefix length ends in while the stored key keeps that
			// octet as the cache sent it. A VRP whose prefix has a bit
			// set past its prefix length is keyed on that bit, so it
			// would be stored, counted and listed while covering no
			// route at all and leaving origin validation for the prefix
			// it covers at not-found. Ignore such a VRP as a bogus
			// prefix and keep the session up, as BIRD does.
			prefix := netip.PrefixFrom(msg.Prefix, int(msg.PrefixLen))
			if prefix != prefix.Masked() {
				m.logger.Warn("Ignored a VRP whose prefix has bits set past its prefix length",
					slog.String("Topic", "rpki"),
					slog.String("Host", client.host),
					slog.String("Prefix", prefix.String()),
					slog.Int("MaxLen", int(msg.MaxLen)),
					slog.Uint64("AS", uint64(msg.AS)),
				)
				break
			}
			roa := table.NewROA(family, msg.Prefix.AsSlice(), msg.PrefixLen, msg.MaxLen, msg.AS, client.host)
			if msg.Flags&1 == 1 {
				m.table.Add(roa)
			} else {
				m.table.Delete(roa)
			}
		case *rtr.RTREndOfData:
			received.EndOfData++
			// RFC 6810 5.8: "The Session ID MUST be the same as that
			// of the corresponding Cache Response that began the,
			// possibly null, sequence of data PDUs."
			if msg.SessionID != client.sessionID {
				m.dropSession(client, msg.SessionID)
				break
			}
			// The answer to a Reset Query is complete: delete the
			// ROAs that the cache did not send again.
			if client.refreshing {
				m.table.DeleteStale(client.host)
				client.refreshing = false
			}
			client.syncState = roaSynced
			client.serialNumber = msg.SerialNumber
			if client.timer != nil {
				client.timer.Stop()
				client.timer = nil
			}
		case *rtr.RTRCacheReset:
			client.softReset()
			received.CacheReset++
		case *rtr.RTRErrorReport:
			received.Error++
			// This error ends the answer to a query: no End of Data
			// follows it.
			if msg.ErrorCode == rtr.NO_DATA_AVAILABLE {
				client.syncState = roaNoData
			}
		}
	} else {
		m.logger.Info("Failed to parse an RTR message",
			slog.String("Topic", "rpki"),
			slog.String("Host", client.host),
			slog.String("Error", err.Error()),
		)
	}
}

func (m *roaManager) GetServers() []*oc.RpkiServer {
	recordsV4, prefixesV4 := m.table.Info(bgp.RF_IPv4_UC)
	recordsV6, prefixesV6 := m.table.Info(bgp.RF_IPv6_UC)

	l := make([]*oc.RpkiServer, 0, len(m.clientMap))
	for _, client := range m.clientMap {
		state := &client.state

		if client.conn == nil {
			state.Up = false
		} else {
			state.Up = true
		}
		f := func(m map[string]uint32, key string) uint32 {
			if r, ok := m[key]; ok {
				return r
			}
			return 0
		}
		state.RecordsV4 = f(recordsV4, client.host)
		state.RecordsV6 = f(recordsV6, client.host)
		state.PrefixesV4 = f(prefixesV4, client.host)
		state.PrefixesV6 = f(prefixesV6, client.host)
		state.SerialNumber = client.serialNumber

		addr, port, _ := net.SplitHostPort(client.host)
		l = append(l, &oc.RpkiServer{
			Config: oc.RpkiServerConfig{
				Address: netip.MustParseAddr(addr),
				// Note: RpkiServerConfig.Port is uint32 type, but the TCP/UDP
				// port is 16-bit length.
				Port: new(func() uint32 { p, _ := strconv.ParseUint(port, 10, 16); return uint32(p) }()),
			},
			State: client.state,
		})
	}
	return l
}

// roaSyncState tells what the router expects from an RTR cache.
type roaSyncState int

const (
	// No answer to a Reset Query is expected.
	roaSynced roaSyncState = iota
	// Waiting for the End of Data answering a Reset Query.
	roaSyncing
	// The cache had no data. The next Serial Notify sends a Reset Query.
	roaNoData
)

// roaClient is the state of one RTR cache. Only the main loop reads and
// writes it, except host, eventCh and ctx, which do not change. The
// goroutines of a connection get what they need as arguments and talk to the
// main loop through eventCh and txCh only.
type roaClient struct {
	host         string
	conn         net.Conn
	txCh         chan []byte // holds the PDU the writer has not taken yet
	state        oc.RpkiServerState
	eventCh      chan *roaEvent
	sessionID    uint16
	serialNumber uint32
	timer        *time.Timer
	timerGen     uint64 // counts the lifetime timers started
	lifetime     int64
	syncState    roaSyncState
	refreshing   bool // the ROAs of the cache are marked stale
	cancelfnc    context.CancelFunc
	ctx          context.Context
}

func newRoaClient(address, port string, ch chan *roaEvent, lifetime int64) *roaClient {
	ctx, cancel := context.WithCancel(context.Background())
	c := &roaClient{
		host:      net.JoinHostPort(address, port),
		eventCh:   ch,
		lifetime:  lifetime,
		ctx:       ctx,
		cancelfnc: cancel,
	}
	go c.tryConnect()
	return c
}

// send gives a PDU to the writer goroutine of the connection. It does not
// block, so a cache that does not read cannot stop the main loop, which holds
// the server lock here. txCh holds one PDU. A PDU that the writer has not
// taken yet is replaced: the router sends only queries, and the newer query
// is the one to send. Only the main loop sends to txCh, so it is empty after
// the drain.
func (c *roaClient) send(data []byte) {
	select {
	case <-c.txCh:
	default:
	}
	c.txCh <- data
}

func (c *roaClient) enable(serial uint32) {
	// A Serial Query would replace a Reset Query that the writer has not
	// taken yet. The answer to the Reset Query has all the data anyway.
	if c.conn == nil || c.syncState == roaSyncing {
		return
	}
	// The cache had no data, so a Serial Query has nothing to start from.
	if c.syncState == roaNoData {
		c.softReset()
		return
	}
	r := rtr.NewRTRSerialQuery(c.sessionID, serial)
	data, _ := r.Serialize()
	c.send(data)
	c.state.RpkiMessages.RpkiSent.SerialQuery++
}

func (c *roaClient) softReset() {
	if c.conn == nil {
		return
	}
	r := rtr.NewRTRResetQuery()
	data, _ := r.Serialize()
	c.send(data)
	c.state.RpkiMessages.RpkiSent.ResetQuery++
	c.syncState = roaSyncing
}

func (c *roaClient) reset() {
	if c.conn != nil {
		c.conn.Close()
	}
}

func (c *roaClient) stop() {
	c.cancelfnc()
	c.reset()
}

func (c *roaClient) tryConnect() {
	dialer := net.Dialer{}
	for c.ctx.Err() == nil {
		conn, err := dialer.DialContext(c.ctx, "tcp", c.host)
		if err != nil {
			retryCtx, cancel := context.WithTimeout(c.ctx, connectRetryInterval*time.Second)
			<-retryCtx.Done()
			cancel()
			continue
		}

		select {
		case c.eventCh <- &roaEvent{
			EventType: roaConnected,
			Src:       c.host,
			conn:      conn,
			timestamp: time.Now(),
		}:
		case <-c.ctx.Done():
			conn.Close()
		}
		return
	}
}

// write writes the PDUs that the main loop puts in txCh. Only this goroutine
// can block on a cache that does not read. Closing conn ends a blocked Write
// and canceling ctx ends the wait for a PDU.
func (c *roaClient) write(ctx context.Context, conn net.Conn, txCh <-chan []byte) {
	for {
		select {
		case data := <-txCh:
			if _, err := conn.Write(data); err != nil {
				// Make the reader see the error and end the session.
				conn.Close()
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

// established reads the PDUs of a session. When the session ends, it closes
// conn and cancels ctx of the writer, so that the writer ends too, whether it
// is blocked in Write or waits for a PDU.
func (c *roaClient) established(conn net.Conn, cancel context.CancelFunc) {
	defer func() {
		conn.Close()
		cancel()
		c.sendEvent(&roaEvent{
			EventType: roaDisconnected,
			Src:       c.host,
			timestamp: time.Now(),
		})
	}()

	for {
		data, err := readRTRMessage(conn)
		if err != nil {
			return
		}
		if !c.sendEvent(&roaEvent{
			EventType: roaRTR,
			Src:       c.host,
			Data:      data,
			timestamp: time.Now(),
		}) {
			return
		}
	}
}

func readRTRMessage(r io.Reader) ([]byte, error) {
	header := make([]byte, rtr.RTR_MIN_LEN)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	totalLen := binary.BigEndian.Uint32(header[4:8])
	if totalLen < rtr.RTR_MIN_LEN {
		return nil, fmt.Errorf("too short header length %v", totalLen)
	}
	if totalLen > rtr.RTR_MAX_LEN {
		return nil, fmt.Errorf("too large header length %v", totalLen)
	}

	body := make([]byte, totalLen-rtr.RTR_MIN_LEN)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}

	return append(header, body...), nil
}
