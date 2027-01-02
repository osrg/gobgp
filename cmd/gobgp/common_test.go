// Copyright (C) 2016 Nippon Telegraph and Telephone Corporation.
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
)

func Test_ExtractReserved(t *testing.T) {
	assert := assert.New(t)
	args := strings.Split("10 rt 100:100 med 10 nexthop 10.0.0.1 aigp metric 10 local-pref 100", " ")
	keys := map[string]int{
		"rt":         paramList,
		"med":        paramSingle,
		"nexthop":    paramSingle,
		"aigp":       paramList,
		"local-pref": paramSingle,
	}
	m, _ := extractReserved(args, keys)
	assert.True(len(m["rt"]) == 1)
	assert.True(len(m["med"]) == 1)
	assert.True(len(m["nexthop"]) == 1)
	assert.True(len(m["aigp"]) == 2)
	assert.True(len(m["local-pref"]) == 1)
}

func Test_getNextHopFromPathAttributes(t *testing.T) {
	globalNexthop := netip.MustParseAddr("2001:db8::1")
	linkLocalNexthop := netip.MustParseAddr("fe80::ade0")
	unspecified := netip.MustParseAddr("::")

	nlri, _ := bgp.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8:1::/64"))

	for _, tt := range []struct {
		name     string
		nexthops []netip.Addr
		want     netip.Addr
	}{
		{
			name:     "global and link-local",
			nexthops: []netip.Addr{globalNexthop, linkLocalNexthop},
			want:     globalNexthop,
		},
		{
			// BIRD sends this when it has no global address on the link.
			name:     "unspecified global and link-local",
			nexthops: []netip.Addr{unspecified, linkLocalNexthop},
			want:     linkLocalNexthop,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mpReach, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_IPv6_UC, []bgp.PathNLRI{{NLRI: nlri}}, tt.nexthops...)
			assert.NoError(t, err)
			assert.Equal(t, tt.want, getNextHopFromPathAttributes([]bgp.PathAttributeInterface{mpReach}))
		})
	}
}

// Test_loadKeyPEM checks that loadKeyPEM goes on to the next PEM block when
// a block is not a private key. "openssl ecparam -genkey" writes an
// "EC PARAMETERS" block before the "EC PRIVATE KEY" block.
func Test_loadKeyPEM(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)

	// The object identifier of prime256v1.
	params := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PARAMETERS",
		Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07},
	})
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})

	for _, tt := range []struct {
		name    string
		content []byte
		wantErr bool
	}{
		{
			name:    "key only",
			content: key,
		},
		{
			name:    "parameters before key",
			content: slices.Concat(params, key),
		},
		{
			name:    "no key",
			content: params,
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.pem")
			require.NoError(t, os.WriteFile(path, tt.content, 0o600))

			type result struct {
				key any
				err error
			}
			done := make(chan result, 1)
			go func() {
				k, err := loadKeyPEM(path)
				done <- result{k, err}
			}()

			select {
			case r := <-done:
				if tt.wantErr {
					require.Error(t, r.err)
					return
				}
				require.NoError(t, r.err)
				got, ok := r.key.(*ecdsa.PrivateKey)
				require.True(t, ok)
				assert.True(t, priv.Equal(got))
			case <-time.After(5 * time.Second):
				t.Fatal("loadKeyPEM did not return")
			}
		})
	}
}
