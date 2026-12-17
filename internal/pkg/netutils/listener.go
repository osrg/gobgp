// Copyright (C) 2016 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package netutils

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"syscall"
)

type TCPListener struct {
	ctx      context.Context
	cancel   context.CancelFunc
	l        *net.TCPListener
	connChan chan net.Conn
	stopWg   *sync.WaitGroup // used to wait for acceptLoop to finish
	logger   *slog.Logger
}

func listenControl(logger *slog.Logger, bindToDev string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		family := syscall.AF_INET
		if network == "tcp6" {
			family = syscall.AF_INET6
		}
		if bindToDev != "" {
			if err := SetBindToDevSockopt(c, bindToDev); err != nil {
				logger.Warn("failed to bind Listener to device ",
					slog.String("Topic", "Peer"),
					slog.String("Key", address),
					slog.String("BindToDev", bindToDev),
					slog.String("Error", err.Error()),
				)
				return err
			}
		}
		// Note: Set TTL=255 for incoming connection listener in order to accept
		// connection in case for the neighbor has TTL Security settings.
		if err := setSockOptIpTtl(c, family, 255); err != nil {
			logger.Warn("cannot set TTL (255) for TCPListener",
				slog.String("Topic", "Peer"),
				slog.String("Key", address),
				slog.String("Error", err.Error()))
		}
		return nil
	}
}

func (l *TCPListener) acceptLoop() {
	defer l.stopWg.Done()
	for {
		conn, err := l.l.AcceptTCP()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				l.logger.Warn("Failed to AcceptTCP",
					slog.String("Topic", "Peer"),
					slog.String("Error", err.Error()))
			}
			return
		}
		if err := conn.SetKeepAlive(false); err != nil {
			l.logger.Warn("Failed to SetKeepAlive",
				slog.String("Topic", "Peer"),
				slog.String("Key", conn.RemoteAddr().String()),
				slog.String("Error", err.Error()))
			_ = conn.Close()
			continue
		}

		// The receiver of connChan owns the connection after the send.
		select {
		case l.connChan <- conn:
		case <-l.ctx.Done():
			_ = conn.Close()
			return
		}
	}
}

// avoid mapped IPv6 address
func NewTCPListener(logger *slog.Logger, address string, port uint32, bindToDev string, connChan chan net.Conn) (*TCPListener, error) {
	proto := extractProtoFromAddress(address)
	config := net.ListenConfig{
		Control: listenControl(logger, bindToDev),
	}

	// Since 1.24, Go stdlib enables MPTCP for listeners by default. This
	// makes setsockopt to call MPTCP-specific handler. This breaks the
	// listener that enables TCP MD5 because it is not compatible with
	// MPTCP. This is a workaround for that.
	//
	// See: https://github.com/golang/go/issues/74643 for more details.
	config.SetMultipathTCP(false)

	addr := net.JoinHostPort(address, strconv.Itoa(int(port)))

	listener, err := config.Listen(context.Background(), proto, addr)
	if err != nil {
		return nil, err
	}
	netListener, ok := listener.(*net.TCPListener)
	if !ok {
		return nil, fmt.Errorf("unexpected connection listener (not for TCP)")
	}

	listenerCtx, listenerCancel := context.WithCancel(context.Background())
	// Create the stopWg to wait for acceptLoop to finish
	// when Close() is called.
	stopWg := &sync.WaitGroup{}
	stopWg.Add(1)
	l := &TCPListener{
		ctx:      listenerCtx,
		cancel:   listenerCancel,
		l:        netListener,
		stopWg:   stopWg,
		connChan: connChan,
		logger:   logger,
	}
	go l.acceptLoop()
	return l, nil
}

// Close stops accepting connections. It does not close the connections
// already sent to connChan: their receiver owns them.
func (l *TCPListener) Close() {
	l.cancel()
	_ = l.l.Close()
	l.stopWg.Wait()
}

func (l *TCPListener) Addr() net.Addr {
	if l.l == nil {
		return nil
	}
	return l.l.Addr()
}

func (l *TCPListener) Listener() *net.TCPListener {
	return l.l
}
