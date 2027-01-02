package config

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"testing"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
	"github.com/osrg/gobgp/v5/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ExampleUpdateConfig shows how InitialConfig can be used without UpdateConfig
func ExampleInitialConfig() {
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()

	initialConfig, err := ReadConfigFile("gobgp.conf", "toml")
	if err != nil {
		// Handle error
		return
	}

	isGracefulRestart := true
	_, err = InitialConfig(context.Background(), bgpServer, initialConfig, isGracefulRestart)
	if err != nil {
		// Handle error
		return
	}
}

// ExampleUpdateConfig shows how UpdateConfig is used in conjunction with
// InitialConfig.
func ExampleUpdateConfig() {
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()

	initialConfig, err := ReadConfigFile("gobgp.conf", "toml")
	if err != nil {
		// Handle error
		return
	}

	isGracefulRestart := true
	currentConfig, err := InitialConfig(context.Background(), bgpServer, initialConfig, isGracefulRestart)
	if err != nil {
		// Handle error
		return
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)

	for range sigCh {
		newConfig, err := ReadConfigFile("gobgp.conf", "toml")
		if err != nil {
			// Handle error
			continue
		}

		currentConfig, err = UpdateConfig(context.Background(), bgpServer, currentConfig, newConfig)
		if err != nil {
			// Handle error
			continue
		}
	}
}

func TestTcpAoKeychainConfigLifecycle(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "gobgpd.toml")

	writeConfig := func(content string) *oc.BgpConfigSet {
		require.NoError(t, os.WriteFile(configFile, []byte(content), 0o600))
		config, err := ReadConfigFile(configFile, "toml")
		require.NoError(t, err)
		return config
	}
	global := `
[global.config]
  as = 65000
  router-id = "192.0.2.1"
  port = -1
`
	initial := writeConfig(global + `
[[keychains]]
  [keychains.config]
    name = "fabric"
  [[keychains.keys]]
    [keychains.keys.config]
      key-id = 1
      receive-id = 11
      crypto-algorithm = "hmac-sha-1-96"
      secret-key = "aW5pdGlhbA=="
`)
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()
	t.Cleanup(func() {
		require.NoError(t, bgpServer.StopBgp(context.Background(), &api.StopBgpRequest{}))
	})
	current, err := InitialConfig(context.Background(), bgpServer, initial, false)
	require.NoError(t, err)

	listed := listTcpAoKeychains(t, bgpServer)
	require.Contains(t, listed, "fabric")
	require.Len(t, listed["fabric"].Keys, 1)
	assert.Equal(t, uint32(1), listed["fabric"].Keys[0].SendId)
	assert.Empty(t, listed["fabric"].Keys[0].MasterKey)

	replacement := *current
	replacement.Keychains = append([]oc.Keychain(nil), current.Keychains...)
	replacement.Keychains[0].Keys = append([]oc.Key(nil), current.Keychains[0].Keys...)
	replacement.Keychains[0].Keys[0].Config.SecretKey = new("dXBkYXRlZA==")
	replacement.Keychains[0].Keys[0].Config.CryptoAlgorithm = new(oc.CRYPTO_TYPE_AES_128_CMAC_96)
	replacement.Keychains[0].Keys[0].Config.ExcludeTcpOptions = new(true)
	current, err = UpdateConfig(context.Background(), bgpServer, current, &replacement)
	require.NoError(t, err)

	listed = listTcpAoKeychains(t, bgpServer)
	require.Len(t, listed["fabric"].Keys, 1)
	assert.Equal(t, api.TcpAoAlgorithm_TCP_AO_ALGORITHM_AES_128_CMAC_96, listed["fabric"].Keys[0].Algorithm)
	assert.True(t, listed["fabric"].Keys[0].ExcludeTcpOptions)

	updated := writeConfig(global + `
[[keychains]]
  [keychains.config]
    name = "fabric"
  [[keychains.keys]]
    [keychains.keys.config]
      key-id = 2
      receive-id = 12
      crypto-algorithm = "aes-128-cmac-96"
      secret-key = "dXBkYXRlZA=="

[[keychains]]
  [keychains.config]
    name = "edge"
  [[keychains.keys]]
    [keychains.keys.config]
      key-id = 3
      receive-id = 13
      crypto-algorithm = "hmac-sha-1-96"
      exclude-tcp-options = true
      secret-key = "ZWRnZS1rZXk="
`)
	current, err = UpdateConfig(context.Background(), bgpServer, current, updated)
	require.NoError(t, err)

	listed = listTcpAoKeychains(t, bgpServer)
	require.Len(t, listed, 2)
	require.Len(t, listed["fabric"].Keys, 1)
	assert.Equal(t, uint32(2), listed["fabric"].Keys[0].SendId)
	assert.Equal(t, api.TcpAoAlgorithm_TCP_AO_ALGORITHM_AES_128_CMAC_96, listed["fabric"].Keys[0].Algorithm)
	assert.True(t, listed["edge"].Keys[0].ExcludeTcpOptions)
	removed := writeConfig(global + `
[[keychains]]
  [keychains.config]
    name = "fabric"
  [[keychains.keys]]
    [keychains.keys.config]
      key-id = 2
      receive-id = 12
      crypto-algorithm = "aes-128-cmac-96"
      secret-key = "dXBkYXRlZA=="
`)
	_, err = UpdateConfig(context.Background(), bgpServer, current, removed)
	require.NoError(t, err)

	listed = listTcpAoKeychains(t, bgpServer)
	assert.NotContains(t, listed, "edge")
}

func listTcpAoKeychains(t *testing.T, bgpServer *server.BgpServer) map[string]*api.TcpAoKeychain {
	t.Helper()
	result := make(map[string]*api.TcpAoKeychain)
	err := bgpServer.ListTcpAoKeychain(context.Background(), &api.ListTcpAoKeychainRequest{}, func(chain *api.TcpAoKeychain) {
		result[chain.Name] = chain
	})
	require.NoError(t, err)
	return result
}

func TestPeerGroupConfigLifecycle(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "gobgpd.toml")

	writeConfig := func(content string) *oc.BgpConfigSet {
		require.NoError(t, os.WriteFile(configFile, []byte(content), 0o600))
		config, err := ReadConfigFile(configFile, "toml")
		require.NoError(t, err)
		return config
	}
	global := `
[global.config]
  as = 65000
  router-id = "192.0.2.1"
  port = -1
`
	initial := writeConfig(global + `
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "pg1"
    peer-as = 65001
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.1"
    peer-group = "pg1"
`)
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()
	t.Cleanup(func() {
		require.NoError(t, bgpServer.StopBgp(context.Background(), &api.StopBgpRequest{}))
	})
	current, err := InitialConfig(context.Background(), bgpServer, initial, false)
	require.NoError(t, err)

	assert.Equal(t, []string{"pg1"}, listPeerGroupNames(t, bgpServer))
	assert.Equal(t, map[string]string{"198.51.100.1": "pg1"}, listPeerGroupMembers(t, bgpServer))

	// move the neighbor to a new peer group and delete the old one in the
	// same update
	moved := writeConfig(global + `
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "pg2"
    peer-as = 65001
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.1"
    peer-group = "pg2"
`)
	current, err = UpdateConfig(context.Background(), bgpServer, current, moved)
	require.NoError(t, err)

	assert.Equal(t, []string{"pg2"}, listPeerGroupNames(t, bgpServer))
	assert.Equal(t, map[string]string{"198.51.100.1": "pg2"}, listPeerGroupMembers(t, bgpServer))

	// delete the peer group and its neighbor in the same update
	_, err = UpdateConfig(context.Background(), bgpServer, current, writeConfig(global))
	require.NoError(t, err)

	assert.Empty(t, listPeerGroupNames(t, bgpServer))
	assert.Empty(t, listPeerGroupMembers(t, bgpServer))
}

// A change of a peer group in the configuration file reaches the neighbors of
// the group in the file. A value that a neighbor sets itself stays.
func TestUpdateConfigAppliesPeerGroupChangeToNeighbors(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "gobgpd.toml")

	const inherits, overrides = "198.51.100.11", "198.51.100.12"
	readConfig := func(holdTime int) *oc.BgpConfigSet {
		t.Helper()
		content := fmt.Sprintf(`
[global.config]
  as = 65000
  router-id = "192.0.2.1"
  port = -1
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "pg1"
    peer-as = 65001
  [peer-groups.timers.config]
    hold-time = %d
[[neighbors]]
  [neighbors.config]
    neighbor-address = "%s"
    peer-group = "pg1"
[[neighbors]]
  [neighbors.config]
    neighbor-address = "%s"
    peer-group = "pg1"
  [neighbors.timers.config]
    hold-time = 180
`, holdTime, inherits, overrides)
		require.NoError(t, os.WriteFile(configFile, []byte(content), 0o600))
		config, err := ReadConfigFile(configFile, "toml")
		require.NoError(t, err)
		return config
	}

	ctx := context.Background()
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()
	t.Cleanup(func() {
		require.NoError(t, bgpServer.StopBgp(ctx, &api.StopBgpRequest{}))
	})
	holdTimes := func() map[string]uint64 {
		t.Helper()
		got := make(map[string]uint64)
		require.NoError(t, bgpServer.ListPeer(ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
			got[p.Conf.GetNeighborAddress()] = p.Timers.Config.GetHoldTime()
		}))
		return got
	}

	current, err := InitialConfig(ctx, bgpServer, readConfig(90), false)
	require.NoError(t, err)
	assert.Equal(t, map[string]uint64{inherits: 90, overrides: 180}, holdTimes())

	_, err = UpdateConfig(ctx, bgpServer, current, readConfig(30))
	require.NoError(t, err)
	assert.Equal(t, map[string]uint64{inherits: 30, overrides: 180}, holdTimes())
}

// The default action of the global policy is accept again after it is removed
// from the configuration file.
func TestUpdateConfigRemovesGlobalDefaultPolicy(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "gobgpd.toml")
	readConfig := func(policy string) *oc.BgpConfigSet {
		t.Helper()
		content := fmt.Sprintf(`
[global.config]
  as = 65000
  router-id = "192.0.2.1"
  port = -1
[global.apply-policy.config]
  %s
`, policy)
		require.NoError(t, os.WriteFile(configFile, []byte(content), 0o600))
		config, err := ReadConfigFile(configFile, "toml")
		require.NoError(t, err)
		return config
	}

	ctx := context.Background()
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()
	t.Cleanup(func() {
		require.NoError(t, bgpServer.StopBgp(ctx, &api.StopBgpRequest{}))
	})
	check := func(wantImport, wantExport api.RouteAction) {
		t.Helper()
		got := make(map[api.PolicyDirection]api.RouteAction)
		require.NoError(t, bgpServer.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{Name: "global"}, func(a *api.PolicyAssignment) {
			got[a.Direction] = a.GetDefaultAction()
		}))
		assert.Equal(t, map[api.PolicyDirection]api.RouteAction{
			api.PolicyDirection_POLICY_DIRECTION_IMPORT: wantImport,
			api.PolicyDirection_POLICY_DIRECTION_EXPORT: wantExport,
		}, got)
	}

	current, err := InitialConfig(ctx, bgpServer, readConfig(`default-import-policy = "reject-route"`), false)
	require.NoError(t, err)
	check(api.RouteAction_ROUTE_ACTION_REJECT, api.RouteAction_ROUTE_ACTION_ACCEPT)

	_, err = UpdateConfig(ctx, bgpServer, current, readConfig(""))
	require.NoError(t, err)
	check(api.RouteAction_ROUTE_ACTION_ACCEPT, api.RouteAction_ROUTE_ACTION_ACCEPT)
}

// A policy that is removed from the configuration file is removed from the
// neighbor.
func TestUpdateConfigRemovesNeighborPolicy(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "gobgpd.toml")
	const addr = "198.51.100.11"
	readConfig := func(localAs int, policy string) *oc.BgpConfigSet {
		t.Helper()
		content := fmt.Sprintf(`
[global.config]
  as = 65000
  router-id = "192.0.2.1"
  port = -1
[[policy-definitions]]
  name = "p1"
[[neighbors]]
  [neighbors.config]
    neighbor-address = "%s"
    peer-as = 65001
    local-as = %d
  [neighbors.apply-policy.config]
    %s
`, addr, localAs, policy)
		require.NoError(t, os.WriteFile(configFile, []byte(content), 0o600))
		config, err := ReadConfigFile(configFile, "toml")
		require.NoError(t, err)
		return config
	}

	ctx := context.Background()
	bgpServer := server.NewBgpServer()
	go bgpServer.Serve()
	t.Cleanup(func() {
		require.NoError(t, bgpServer.StopBgp(ctx, &api.StopBgpRequest{}))
	})
	check := func(wantNames int, wantAction api.RouteAction) {
		t.Helper()
		var got *api.PolicyAssignment
		require.NoError(t, bgpServer.ListPolicyAssignment(ctx, &api.ListPolicyAssignmentRequest{
			Name: addr, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
		}, func(a *api.PolicyAssignment) { got = a }))
		require.NotNil(t, got)
		assert.Len(t, got.Policies, wantNames)
		assert.Equal(t, wantAction, got.GetDefaultAction())
	}

	both := "import-policy-list = [\"p1\"]\n    default-import-policy = \"reject-route\""
	current, err := InitialConfig(ctx, bgpServer, readConfig(65000, both), false)
	require.NoError(t, err)
	check(1, api.RouteAction_ROUTE_ACTION_REJECT)

	current, err = UpdateConfig(ctx, bgpServer, current, readConfig(65000, `default-import-policy = "reject-route"`))
	require.NoError(t, err)
	check(0, api.RouteAction_ROUTE_ACTION_REJECT)

	current, err = UpdateConfig(ctx, bgpServer, current, readConfig(65000, ""))
	require.NoError(t, err)
	check(0, api.RouteAction_ROUTE_ACTION_UNSPECIFIED)

	// The change of local-as adds the peer again. It has the new policy.
	_, err = UpdateConfig(ctx, bgpServer, current, readConfig(65100, both))
	require.NoError(t, err)
	check(1, api.RouteAction_ROUTE_ACTION_REJECT)
}

func listPeerGroupNames(t *testing.T, bgpServer *server.BgpServer) []string {
	t.Helper()
	var names []string
	err := bgpServer.ListPeerGroup(context.Background(), &api.ListPeerGroupRequest{}, func(pg *api.PeerGroup) {
		names = append(names, pg.Conf.GetPeerGroupName())
	})
	require.NoError(t, err)
	sort.Strings(names)
	return names
}

func listPeerGroupMembers(t *testing.T, bgpServer *server.BgpServer) map[string]string {
	t.Helper()
	members := make(map[string]string)
	err := bgpServer.ListPeer(context.Background(), &api.ListPeerRequest{}, func(p *api.Peer) {
		members[p.Conf.GetNeighborAddress()] = p.Conf.GetPeerGroup()
	})
	require.NoError(t, err)
	return members
}
