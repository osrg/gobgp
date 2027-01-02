package config

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/internal/pkg/table"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/osrg/gobgp/v5/pkg/server"
)

// ReadConfigFile parses a config file into a BgpConfigSet which can be applied
// using InitialConfig and UpdateConfig.
func ReadConfigFile(configFile, configType string) (*oc.BgpConfigSet, error) {
	return oc.ReadConfigfile(configFile, configType)
}

// WatchConfigFile calls the callback function anytime an update to the
// config file is detected.
func WatchConfigFile(configFile, configType string, callBack func()) {
	oc.WatchConfigFile(configFile, configType, callBack)
}

const (
	stopOnConfigError     = true
	continueOnConfigError = false
)

func marshalRouteTargets(l []string) ([]*api.RouteTarget, error) {
	rtList := make([]*api.RouteTarget, 0, len(l))
	for _, rtString := range l {
		rt, err := bgp.ParseRouteTarget(rtString)
		if err != nil {
			return nil, err
		}
		a, err := apiutil.MarshalRT(rt)
		if err != nil {
			return nil, err
		}
		rtList = append(rtList, a)
	}
	return rtList, nil
}

// assignPolicy replaces the policy of a neighbor or the global policy.
func assignPolicy(ctx context.Context, bgpServer *server.BgpServer, name string, a *oc.ApplyPolicyConfig, stopOnError bool) error {
	toDefaultTable := func(r oc.DefaultPolicyType) table.RouteType {
		switch {
		case r == oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE:
			return table.ROUTE_TYPE_REJECT
		case r == oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE, name == table.GLOBAL_RIB_NAME:
			// The global policy accepts routes if the file has no default.
			return table.ROUTE_TYPE_ACCEPT
		}
		return table.ROUTE_TYPE_NONE
	}

	for _, d := range []struct {
		dir      table.PolicyDirection
		def      oc.DefaultPolicyType
		policies []string
	}{
		{table.POLICY_DIRECTION_IMPORT, a.GetDefaultImportPolicy(), a.ImportPolicyList},
		{table.POLICY_DIRECTION_EXPORT, a.GetDefaultExportPolicy(), a.ExportPolicyList},
	} {
		policies := make([]*table.Policy, 0, len(d.policies))
		for _, n := range d.policies {
			policies = append(policies, &table.Policy{Name: n})
		}
		if err := bgpServer.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{
			Assignment: table.NewAPIPolicyAssignmentFromTableStruct(&table.PolicyAssignment{
				Name:     name,
				Type:     d.dir,
				Policies: policies,
				Default:  toDefaultTable(d.def),
			}),
		}); err != nil {
			bgpServer.Log().Error("failed to set policy assignment",
				slog.String("Topic", "config"),
				slog.String("Key", name),
				slog.String("Direction", d.dir.String()),
				slog.Any("Error", err),
			)
			if stopOnError {
				return fmt.Errorf("failed to set policy assignment: %w", err)
			}
		}
	}
	return nil
}

func addPeerGroups(ctx context.Context, bgpServer *server.BgpServer, addedPg []oc.PeerGroup, stopOnError bool) error {
	for _, pg := range addedPg {
		bgpServer.Log().Info("add peer group",
			slog.String("Topic", "config"),
			slog.String("Key", pg.Config.GetPeerGroupName()),
		)

		err := bgpServer.AddPeerGroup(ctx, &api.AddPeerGroupRequest{
			PeerGroup: oc.NewPeerGroupFromConfigStruct(&pg),
		})
		if err != nil {
			bgpServer.Log().Error("failed to add peer group",
				slog.String("Topic", "config"),
				slog.String("Key", pg.Config.GetPeerGroupName()),
				slog.Any("Error", err))
			if stopOnError {
				return fmt.Errorf("failed to add peer group: %w", err)
			}
		}
	}

	return nil
}

func deletePeerGroups(ctx context.Context, bgpServer *server.BgpServer, deletedPg []oc.PeerGroup) {
	for _, pg := range deletedPg {
		bgpServer.Log().Info("delete peer group",
			slog.String("Topic", "config"),
			slog.String("Key", pg.Config.GetPeerGroupName()),
		)
		err := bgpServer.DeletePeerGroup(ctx, &api.DeletePeerGroupRequest{
			Name: pg.Config.GetPeerGroupName(),
		})
		if err != nil {
			bgpServer.Log().Error("failed to delete peer group",
				slog.String("Topic", "config"),
				slog.String("Key", pg.Config.GetPeerGroupName()),
				slog.Any("Error", err),
			)
		}
	}
}

func updatePeerGroups(ctx context.Context, bgpServer *server.BgpServer, updatedPg []oc.PeerGroup) {
	for _, pg := range updatedPg {
		bgpServer.Log().Info("update peer group",
			slog.String("Topic", "config"),
			slog.String("Key", pg.Config.GetPeerGroupName()),
		)
		if err := bgpServer.UpdatePeerGroup(ctx, &api.UpdatePeerGroupRequest{
			PeerGroup: oc.NewPeerGroupFromConfigStruct(&pg),
		}); err != nil {
			bgpServer.Log().Error("failed to update peer group",
				slog.String("Topic", "config"),
				slog.String("Key", pg.Config.GetPeerGroupName()),
				slog.Any("Error", err),
			)
		}
	}
}

func addDynamicNeighbors(ctx context.Context, bgpServer *server.BgpServer, dynamicNeighbors []oc.DynamicNeighbor, stopOnError bool) error {
	for _, dn := range dynamicNeighbors {
		bgpServer.Log().Info("add dynamic neighbor to peer group",
			slog.String("Topic", "config"),
			slog.String("Key", dn.Config.GetPeerGroup()),
			slog.String("Prefix", dn.Config.Prefix.String()),
		)
		err := bgpServer.AddDynamicNeighbor(ctx, &api.AddDynamicNeighborRequest{
			DynamicNeighbor: &api.DynamicNeighbor{
				Prefix:    dn.Config.Prefix.String(),
				PeerGroup: dn.Config.GetPeerGroup(),
			},
		})
		if err != nil {
			bgpServer.Log().Error("failed to add dynamic neighbor to peer group",
				slog.String("Topic", "config"),
				slog.String("Key", dn.Config.GetPeerGroup()),
				slog.String("Prefix", dn.Config.Prefix.String()),
				slog.Any("Error", err),
			)
			if stopOnError {
				return fmt.Errorf("failed to add dynamic neighbor to peer group: %w", err)
			}
		}
	}

	return nil
}

// removedDynamicNeighbors returns the entries of oldDns that are not in newDns.
// An entry is identified by its prefix and peer group.
func removedDynamicNeighbors(oldDns, newDns []oc.DynamicNeighbor) []oc.DynamicNeighbor {
	type key struct {
		prefix    netip.Prefix
		peerGroup string
	}
	keep := make(map[key]struct{}, len(newDns))
	for _, dn := range newDns {
		keep[key{dn.Config.Prefix, dn.Config.GetPeerGroup()}] = struct{}{}
	}
	var removed []oc.DynamicNeighbor
	for _, dn := range oldDns {
		if _, ok := keep[key{dn.Config.Prefix, dn.Config.GetPeerGroup()}]; !ok {
			removed = append(removed, dn)
		}
	}
	return removed
}

func deleteDynamicNeighbors(ctx context.Context, bgpServer *server.BgpServer, deleted []oc.DynamicNeighbor) {
	for _, dn := range deleted {
		bgpServer.Log().Info("delete dynamic neighbor from peer group",
			slog.String("Topic", "config"),
			slog.String("Key", dn.Config.GetPeerGroup()),
			slog.String("Prefix", dn.Config.Prefix.String()),
		)
		err := bgpServer.DeleteDynamicNeighbor(ctx, &api.DeleteDynamicNeighborRequest{
			Prefix:    dn.Config.Prefix.String(),
			PeerGroup: dn.Config.GetPeerGroup(),
		})
		if err != nil {
			bgpServer.Log().Error("failed to delete dynamic neighbor from peer group",
				slog.String("Topic", "config"),
				slog.String("Key", dn.Config.GetPeerGroup()),
				slog.String("Prefix", dn.Config.Prefix.String()),
				slog.Any("Error", err),
			)
		}
	}
}

func addNeighbors(ctx context.Context, bgpServer *server.BgpServer, added []oc.Neighbor, stopOnError bool) error {
	for _, p := range added {
		bgpServer.Log().Info("add peer",
			slog.String("Topic", "config"),
			slog.String("Key", p.State.NeighborAddress.String()),
		)
		err := bgpServer.AddPeer(ctx, &api.AddPeerRequest{
			Peer:        oc.NewPeerFromConfigStruct(&p),
			ApplyPolicy: oc.NewApplyPolicyFromConfigStruct(&p.ApplyPolicy),
		})
		if err != nil {
			bgpServer.Log().Error("failed to add peer",
				slog.String("Topic", "config"),
				slog.String("Key", p.State.NeighborAddress.String()),
				slog.Any("Error", err))
			if stopOnError {
				return fmt.Errorf("failed to add peer: %w", err)
			}
		}
	}

	return nil
}

func deleteNeighbors(ctx context.Context, bgpServer *server.BgpServer, deleted []oc.Neighbor) {
	for _, p := range deleted {
		bgpServer.Log().Info("delete peer",
			slog.String("Topic", "config"),
			slog.String("Key", p.State.NeighborAddress.String()),
		)
		err := bgpServer.DeletePeer(ctx, &api.DeletePeerRequest{
			Address: p.State.NeighborAddress.String(),
		})
		if err != nil {
			bgpServer.Log().Error("failed to delete peer",
				slog.String("Topic", "config"),
				slog.String("Key", p.State.NeighborAddress.String()),
				slog.Any("Error", err),
			)
		}
	}
}

func updateNeighborPolicies(ctx context.Context, bgpServer *server.BgpServer, updated []oc.Neighbor) {
	for _, p := range updated {
		addr := p.State.NeighborAddress.String()
		bgpServer.Log().Info("update peer policy",
			slog.String("Topic", "config"), slog.String("Key", addr))
		_ = assignPolicy(ctx, bgpServer, addr, &p.ApplyPolicy.Config, continueOnConfigError)
	}
}

func updateNeighbors(ctx context.Context, bgpServer *server.BgpServer, updated []oc.Neighbor) {
	for _, p := range updated {
		bgpServer.Log().Info("update peer",
			slog.String("Topic", "config"), slog.String("Key", p.State.NeighborAddress.String()))
		if err := bgpServer.UpdatePeer(ctx, &api.UpdatePeerRequest{
			Peer: oc.NewPeerFromConfigStruct(&p),
		}); err != nil {
			bgpServer.Log().Error("failed to update peer",
				slog.String("Topic", "config"),
				slog.String("Key", p.State.NeighborAddress.String()),
				slog.Any("Error", err),
			)
		}
	}
}

// InitialConfig applies initial configuration to a pristine gobgp instance. It
// can only be called once for an instance. Subsequent changes to the
// configuration can be applied using UpdateConfig. The BgpConfigSet can be
// obtained by calling ReadConfigFile. If graceful restart behavior is desired,
// pass true for isGracefulRestart. Otherwise, pass false. Any error applying
// the initial configuration is returned.
func InitialConfig(ctx context.Context, bgpServer *server.BgpServer, newConfig *oc.BgpConfigSet, isGracefulRestart bool) (*oc.BgpConfigSet, error) {
	if err := bgpServer.StartBgp(ctx, &api.StartBgpRequest{
		Global: oc.NewGlobalFromConfigStruct(&newConfig.Global),
	}); err != nil {
		return nil, err
	}

	if newConfig.Zebra.Config.GetEnabled() {
		tps := newConfig.Zebra.Config.RedistributeRouteTypeList
		l := make([]string, 0, len(tps))
		l = append(l, tps...)
		err := bgpServer.EnableZebra(ctx, &api.EnableZebraRequest{
			Url:                  newConfig.Zebra.Config.GetUrl(),
			RouteTypes:           l,
			Version:              uint32(newConfig.Zebra.Config.GetVersion()),
			NexthopTriggerEnable: newConfig.Zebra.Config.GetNexthopTriggerEnable(),
			NexthopTriggerDelay:  uint32(newConfig.Zebra.Config.GetNexthopTriggerDelay()),
			MplsLabelRangeSize:   newConfig.Zebra.Config.GetMplsLabelRangeSize(),
			SoftwareName:         newConfig.Zebra.Config.GetSoftwareName(),
		})
		if err != nil {
			// Do not abort startup here. zebra.NewClient dials the zserv
			// socket once and never retries, so this fails when zebra is
			// not listening yet, not when the config is wrong.
			bgpServer.Log().Error("failed to set zebra config",
				slog.String("Topic", "config"), slog.Any("Error", err))
		}
	}

	for _, c := range newConfig.RpkiServers {
		err := bgpServer.AddRpki(ctx, &api.AddRpkiRequest{
			Address:  c.Config.Address.String(),
			Port:     c.Config.GetPort(),
			Lifetime: c.Config.GetRecordLifetime(),
		})
		if err != nil {
			bgpServer.Log().Error("failed to set rpki config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to set rpki config: %w", err)
		}
	}
	f := func(t oc.BmpRouteMonitoringPolicyType) api.AddBmpRequest_MonitoringPolicy {
		switch t {
		case oc.BMP_ROUTE_MONITORING_POLICY_TYPE_PRE_POLICY:
			return api.AddBmpRequest_MONITORING_POLICY_PRE
		case oc.BMP_ROUTE_MONITORING_POLICY_TYPE_POST_POLICY:
			return api.AddBmpRequest_MONITORING_POLICY_POST
		case oc.BMP_ROUTE_MONITORING_POLICY_TYPE_BOTH:
			return api.AddBmpRequest_MONITORING_POLICY_BOTH
		case oc.BMP_ROUTE_MONITORING_POLICY_TYPE_LOCAL_RIB:
			return api.AddBmpRequest_MONITORING_POLICY_LOCAL
		case oc.BMP_ROUTE_MONITORING_POLICY_TYPE_ALL:
			return api.AddBmpRequest_MONITORING_POLICY_ALL
		}
		return api.AddBmpRequest_MONITORING_POLICY_UNSPECIFIED
	}

	for _, c := range newConfig.BmpServers {
		err := bgpServer.AddBmp(ctx, &api.AddBmpRequest{
			Address:           c.Config.Address.String(),
			Port:              c.Config.GetPort(),
			SysName:           c.Config.GetSysName(),
			SysDescr:          c.Config.GetSysDescr(),
			Policy:            f(c.Config.GetRouteMonitoringPolicy()),
			StatisticsTimeout: int32(c.Config.GetStatisticsTimeout()),
		})
		if err != nil {
			bgpServer.Log().Error("failed to set bmp config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to set bmp config: %w", err)
		}
	}
	for _, vrf := range newConfig.Vrfs {
		rd, err := bgp.ParseRouteDistinguisher(vrf.Config.GetRd())
		if err != nil {
			bgpServer.Log().Error("failed to load vrf rd config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to load vrf rd config: %w", err)
		}

		importRtList, err := marshalRouteTargets(vrf.Config.ImportRtList)
		if err != nil {
			bgpServer.Log().Error("failed to load vrf import rt config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to load vrf import rt config: %w", err)
		}
		exportRtList, err := marshalRouteTargets(vrf.Config.ExportRtList)
		if err != nil {
			bgpServer.Log().Error("failed to load vrf export rt config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to load vrf export rt config: %w", err)
		}

		a, err := apiutil.MarshalRD(rd)
		if err != nil {
			bgpServer.Log().Error("failed to set vrf config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to set vrf config: %w", err)
		}
		err = bgpServer.AddVrf(ctx, &api.AddVrfRequest{
			Vrf: &api.Vrf{
				Name:     vrf.Config.GetName(),
				Rd:       a,
				Id:       vrf.Config.GetId(),
				ImportRt: importRtList,
				ExportRt: exportRtList,
			},
		})
		if err != nil {
			bgpServer.Log().Error("failed to set vrf config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to set vrf config: %w", err)
		}
	}
	for _, c := range newConfig.MrtDump {
		if len(c.Config.GetFileName()) == 0 {
			continue
		}

		dump_type := api.EnableMrtRequest_DUMP_TYPE_UNSPECIFIED
		switch c.Config.GetDumpType() {
		case oc.MRT_TYPE_UPDATES:
			dump_type = api.EnableMrtRequest_DUMP_TYPE_UPDATES
		case oc.MRT_TYPE_TABLE:
			dump_type = api.EnableMrtRequest_DUMP_TYPE_TABLE
		}

		err := bgpServer.EnableMrt(ctx, &api.EnableMrtRequest{
			DumpType:         dump_type,
			Filename:         c.Config.GetFileName(),
			DumpInterval:     c.Config.GetDumpInterval(),
			RotationInterval: c.Config.GetRotationInterval(),
		})
		if err != nil {
			bgpServer.Log().Error("failed to set mrt config",
				slog.String("Topic", "config"), slog.Any("Error", err))
			return nil, fmt.Errorf("failed to set mrt config: %w", err)
		}
	}
	p := oc.ConfigSetToRoutingPolicy(newConfig)
	rp, err := table.NewAPIRoutingPolicyFromConfigStruct(p)
	if err != nil {
		bgpServer.Log().Error("failed to update policy config",
			slog.String("Topic", "config"), slog.Any("Error", err))
		return nil, fmt.Errorf("failed to update policy config: %w", err)
	}
	if err := bgpServer.SetPolicies(ctx, &api.SetPoliciesRequest{
		DefinedSets: rp.DefinedSets,
		Policies:    rp.Policies,
	}); err != nil {
		bgpServer.Log().Error("failed to set policies",
			slog.String("Topic", "config"), slog.Any("Error", err))
		return nil, fmt.Errorf("failed to set policies: %w", err)
	}

	if err := assignPolicy(ctx, bgpServer, table.GLOBAL_RIB_NAME, &newConfig.Global.ApplyPolicy.Config, stopOnConfigError); err != nil {
		return nil, err
	}

	// keychains and new keys must exist before peers can reference them
	keychains, err := oc.NewTcpAoKeychainsFromConfigStruct(newConfig.Keychains)
	if err != nil {
		return nil, err
	}
	addTcpAoKeychains(ctx, bgpServer, keychains)

	added := newConfig.Neighbors
	addedPg := newConfig.PeerGroups
	if isGracefulRestart {
		for i, n := range added {
			if n.GracefulRestart.Config.GetEnabled() {
				added[i].GracefulRestart.State.LocalRestarting = true
			}
		}
	}

	if err := addPeerGroups(ctx, bgpServer, addedPg, stopOnConfigError); err != nil {
		return nil, err
	}
	if err := addDynamicNeighbors(ctx, bgpServer, newConfig.DynamicNeighbors, stopOnConfigError); err != nil {
		return nil, err
	}
	if err := addNeighbors(ctx, bgpServer, added, stopOnConfigError); err != nil {
		return nil, err
	}
	return newConfig, nil
}

// UpdateConfig updates the configuration of a running gobgp instance.
// InitialConfig must have been called once before this can be called for
// subsequent changes to config. The differences are that this call 1) does not
// hangle graceful restart and 2) requires a BgpConfigSet for the previous
// configuration so that it can compute the delta between it and the new
// config. The new BgpConfigSet can be obtained using ReadConfigFile.
// Reload keeps the previous runtime behavior: config apply errors are logged,
// but they do not abort the running daemon or reject the whole reload.
// UpdateConfig does not re-evaluate the routes that were already received or
// sent. Call SoftResetPeer to apply a policy change to them.
func UpdateConfig(ctx context.Context, bgpServer *server.BgpServer, c, newConfig *oc.BgpConfigSet) (*oc.BgpConfigSet, error) {
	addedPg, deletedPg, updatedPg := oc.UpdatePeerGroupConfig(bgpServer.Log(), c, newConfig)
	added, deleted, updated, policyUpdated := oc.UpdateNeighborConfig(bgpServer.Log(), c, newConfig)
	addedKeychains, deletedKeychains, upsertKeyUpdates, deleteKeyUpdates, err := tcpAoKeychainConfigChanges(c.Keychains, newConfig.Keychains)
	if err != nil {
		return c, err
	}

	if oc.CheckPolicyDifference(bgpServer.Log(), oc.ConfigSetToRoutingPolicy(c), oc.ConfigSetToRoutingPolicy(newConfig)) {
		bgpServer.Log().Info("policy config is updated", slog.String("Topic", "config"))
		p := oc.ConfigSetToRoutingPolicy(newConfig)
		rp, err := table.NewAPIRoutingPolicyFromConfigStruct(p)
		if err != nil {
			bgpServer.Log().Error("failed to update policy config",
				slog.String("Topic", "config"), slog.Any("Error", err))
		} else if err := bgpServer.SetPolicies(ctx, &api.SetPoliciesRequest{
			DefinedSets: rp.DefinedSets,
			Policies:    rp.Policies,
		}); err != nil {
			bgpServer.Log().Error("failed to set policies",
				slog.String("Topic", "config"), slog.Any("Error", err))
		}
	}
	// global policy update
	if !newConfig.Global.ApplyPolicy.Config.Equal(&c.Global.ApplyPolicy.Config) {
		_ = assignPolicy(ctx, bgpServer, table.GLOBAL_RIB_NAME, &newConfig.Global.ApplyPolicy.Config, continueOnConfigError)
	}

	// keychains and new keys must exist before peers can reference them
	addTcpAoKeychains(ctx, bgpServer, addedKeychains)
	updateTcpAoKeychains(ctx, bgpServer, upsertKeyUpdates)

	// peer groups must exist before peers can reference them
	_ = addPeerGroups(ctx, bgpServer, addedPg, continueOnConfigError)
	updatePeerGroups(ctx, bgpServer, updatedPg)

	// Removed dynamic neighbors go before the added ones: a prefix that moves
	// to another peer group is removed from the old group first, so the delete
	// cannot clear the key that the add sets for the new group. They also have
	// to go before the peer groups they belong to.
	deleteDynamicNeighbors(ctx, bgpServer, removedDynamicNeighbors(c.DynamicNeighbors, newConfig.DynamicNeighbors))
	_ = addDynamicNeighbors(ctx, bgpServer, newConfig.DynamicNeighbors, continueOnConfigError)
	_ = addNeighbors(ctx, bgpServer, added, continueOnConfigError)
	deleteNeighbors(ctx, bgpServer, deleted)
	// UpdatePeer can add the peer again, so the peer must have the new policy
	// before it.
	updateNeighborPolicies(ctx, bgpServer, policyUpdated)
	updateNeighbors(ctx, bgpServer, updated)

	// peer groups can only be removed after peers stop referencing them
	deletePeerGroups(ctx, bgpServer, deletedPg)

	// keys and keychains can only be removed after peers stop referencing them
	updateTcpAoKeychains(ctx, bgpServer, deleteKeyUpdates)
	deleteTcpAoKeychains(ctx, bgpServer, deletedKeychains)

	return newConfig, nil
}

func addTcpAoKeychains(ctx context.Context, bgpServer *server.BgpServer, chains []*api.TcpAoKeychain) {
	for _, chain := range chains {
		if err := bgpServer.AddTcpAoKeychain(ctx, &api.AddTcpAoKeychainRequest{Keychain: chain}); err != nil {
			bgpServer.Log().Error("failed to add TCP-AO keychain",
				slog.String("Topic", "config"),
				slog.String("Key", chain.Name),
				slog.Any("Error", err),
			)
		}
	}
}

func updateTcpAoKeychains(ctx context.Context, bgpServer *server.BgpServer, updates []*api.UpdateTcpAoKeychainRequest) {
	for _, update := range updates {
		if _, err := bgpServer.UpdateTcpAoKeychain(ctx, update); err != nil {
			bgpServer.Log().Error("failed to update TCP-AO keychain",
				slog.String("Topic", "config"),
				slog.String("Key", update.Name),
				slog.Any("Error", err),
			)
		}
	}
}

func deleteTcpAoKeychains(ctx context.Context, bgpServer *server.BgpServer, chains []string) {
	for _, name := range chains {
		if err := bgpServer.DeleteTcpAoKeychain(ctx, &api.DeleteTcpAoKeychainRequest{Name: name}); err != nil {
			bgpServer.Log().Error("failed to delete TCP-AO keychain",
				slog.String("Topic", "config"),
				slog.String("Key", name),
				slog.Any("Error", err),
			)
		}
	}
}

func tcpAoKeychainConfigChanges(current, desired []oc.Keychain) (
	added []*api.TcpAoKeychain,
	deleted []string,
	upsertKeyUpdates []*api.UpdateTcpAoKeychainRequest,
	deleteKeyUpdates []*api.UpdateTcpAoKeychainRequest,
	err error,
) {
	currentChains, err := oc.NewTcpAoKeychainsFromConfigStruct(current)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	desiredChains, err := oc.NewTcpAoKeychainsFromConfigStruct(desired)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	for _, desiredChain := range desiredChains {
		currentChain := findAPITcpAoKeychain(currentChains, desiredChain.Name)
		if currentChain == nil {
			added = append(added, desiredChain)
			continue
		}
		addKeys, deleteKeys := tcpAoKeyChanges(currentChain.Keys, desiredChain.Keys)
		if len(addKeys) == 0 && len(deleteKeys) == 0 {
			continue
		}
		update := &api.UpdateTcpAoKeychainRequest{
			Name:       desiredChain.Name,
			DeleteKeys: deleteKeys,
		}
		if len(addKeys) != 0 {
			update.AddKeys = addKeys
			upsertKeyUpdates = append(upsertKeyUpdates, update)
		} else {
			deleteKeyUpdates = append(deleteKeyUpdates, update)
		}
	}
	for _, currentChain := range currentChains {
		if findAPITcpAoKeychain(desiredChains, currentChain.Name) != nil {
			continue
		}
		deleted = append(deleted, currentChain.Name)
	}
	return added, deleted, upsertKeyUpdates, deleteKeyUpdates, nil
}

func findAPITcpAoKeychain(chains []*api.TcpAoKeychain, name string) *api.TcpAoKeychain {
	for _, chain := range chains {
		if chain.Name == name {
			return chain
		}
	}
	return nil
}

func tcpAoKeyChanges(current, desired []*api.TcpAoKey) (added, deleted []*api.TcpAoKey) {
	find := func(keys []*api.TcpAoKey, sendID, receiveID uint32) *api.TcpAoKey {
		for _, key := range keys {
			if key.SendId == sendID && key.ReceiveId == receiveID {
				return key
			}
		}
		return nil
	}
	for _, key := range current {
		desiredKey := find(desired, key.SendId, key.ReceiveId)
		if desiredKey == nil || !tcpAoKeysEqual(key, desiredKey) {
			deleted = append(deleted, &api.TcpAoKey{SendId: key.SendId, ReceiveId: key.ReceiveId})
		}
	}
	for _, key := range desired {
		currentKey := find(current, key.SendId, key.ReceiveId)
		if currentKey == nil || !tcpAoKeysEqual(key, currentKey) {
			added = append(added, key)
		}
	}
	return added, deleted
}

func tcpAoKeysEqual(a, b *api.TcpAoKey) bool {
	return a.SendId == b.SendId &&
		a.ReceiveId == b.ReceiveId &&
		a.Algorithm == b.Algorithm &&
		bytes.Equal(a.MasterKey, b.MasterKey) &&
		a.ExcludeTcpOptions == b.ExcludeTcpOptions
}
