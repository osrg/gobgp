// Copyright (C) 2026 The GoBGP Authors.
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
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSockoptWithoutSocket(t *testing.T) {
	// Use a pipe here to get a net.Conn that is not a syscall.Conn.
	conn, remote := net.Pipe()
	defer conn.Close()
	defer remote.Close()

	assert.Error(t, SetTCPTTLSockopt(conn, 1))
	assert.Error(t, SetTCPMinTTLSockopt(conn, 1))
	assert.Error(t, SetTCPMSSSockopt(conn, 1000))
	assert.Error(t, SetIPTOSSockopt(conn, 1))
	assert.Error(t, SetUDPTTLSockopt(conn, 1))
}
