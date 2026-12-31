// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdateConfigUpdatesEveryChangedNeighbor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		addresses []string
	}{
		{"ipv4-first", []string{"192.0.2.2", "2001:db8::2"}},
		{"ipv6-first", []string{"2001:db8::2", "192.0.2.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			bgpServer, logs := newTestBgpServer(t)
			configFile := filepath.Join(t.TempDir(), "gobgpd.toml")
			configWithTTL := func(multihopTTL uint8) *oc.BgpConfigSet {
				text := `
[global.config]
  as = 65000
  router-id = "192.0.2.1"
  port = -1
`
				for _, address := range tc.addresses {
					text += fmt.Sprintf(`
[[neighbors]]
  [neighbors.config]
    neighbor-address = %q
    peer-as = 65001
  [neighbors.transport.config]
    passive-mode = true
`, address)
					if multihopTTL == 0 {
						text += `
  [neighbors.ttl-security.config]
    enabled = true
    ttl-min = 254
`
					} else {
						text += fmt.Sprintf(`
  [neighbors.ebgp-multihop.config]
    enabled = true
    multihop-ttl = %d
`, multihopTTL)
					}
				}
				require.NoError(t, os.WriteFile(configFile, []byte(text), 0o600))
				config, err := ReadConfigFile(configFile, "toml")
				require.NoError(t, err)
				return config
			}

			current, err := InitialConfig(ctx, bgpServer, configWithTTL(0), false)
			require.NoError(t, err)
			for _, ttl := range []uint8{2, 3} {
				current, err = UpdateConfig(ctx, bgpServer, current, configWithTTL(ttl))
				require.NoError(t, err)

				// Verify applied peer state, not only the returned desired config.
				peers := make(map[string]*api.Peer)
				err = bgpServer.ListPeer(ctx, &api.ListPeerRequest{}, func(peer *api.Peer) {
					peers[peer.Conf.NeighborAddress] = peer
				})
				require.NoError(t, err)
				require.Len(t, peers, len(tc.addresses))
				for _, address := range tc.addresses {
					require.Contains(t, peers, address)
					peer := peers[address]
					assert.True(t, peer.GetEbgpMultihop().GetEnabled(), address)
					assert.Equal(t, uint32(ttl), peer.GetEbgpMultihop().GetMultihopTtl(), address)
					assert.False(t, peer.GetTtlSecurity().GetEnabled(), address)
				}
			}
			assert.Empty(t, logs.Errors())
		})
	}
}
