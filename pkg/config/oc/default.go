package oc

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"

	"github.com/osrg/gobgp/v5/internal/pkg/version"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/osrg/gobgp/v5/pkg/packet/bmp"
	"github.com/osrg/gobgp/v5/pkg/packet/rtr"
	"github.com/osrg/gobgp/v5/pkg/zebra"
	"github.com/spf13/viper"
)

const (
	DEFAULT_HOLDTIME                  = 90
	DEFAULT_IDLE_HOLDTIME_AFTER_RESET = 30
	DEFAULT_CONNECT_RETRY             = 120
)

// maxLongLivedStaleTime is the largest Long-Lived Stale Time that fits in the
// Long-Lived Graceful Restart Capability. RFC 9494 Section 3.1 defines the
// field as "Long-Lived Stale Time (24 bits)".
const maxLongLivedStaleTime = 1<<24 - 1

// maxRestartTime is the largest Restart Time that fits in the Graceful Restart
// Capability. RFC 4724 Section 3 defines the field as "Restart Time in seconds
// (12 bits)".
const maxRestartTime = 1<<12 - 1

var configuredFields map[string]any

func RegisterConfiguredFields(addr string, n any) {
	if configuredFields == nil {
		configuredFields = make(map[string]any)
	}
	configuredFields[addr] = n
}

// neighborConfiguredFields returns the fields that the configuration file set
// for this neighbor. RegisterConfiguredFields stores the record under the
// neighbor address, or under the interface name when the address is missing,
// so look it up the same way. An unnumbered neighbor has no address here. Its
// address is resolved from the interface later.
func neighborConfiguredFields(c *Neighbor) (any, bool) {
	if c.Config.NeighborAddress.IsValid() {
		if val, ok := configuredFields[c.Config.NeighborAddress.String()]; ok {
			return val, true
		}
	}
	if c.Config.GetNeighborInterface() != "" {
		if val, ok := configuredFields[c.Config.GetNeighborInterface()]; ok {
			return val, true
		}
	}
	return nil, false
}

func defaultAfiSafi(typ AfiSafiType, enable bool) AfiSafi {
	return AfiSafi{
		Config: AfiSafiConfig{
			AfiSafiName: new(typ),
			Enabled:     new(enable),
		},
		State: AfiSafiState{
			AfiSafiName: typ,
			Family:      bgp.AddressFamilyValueMap[string(typ)],
		},
	}
}

// validateAfiSafis returns an error if the configuration of an address family
// has an invalid value.
func validateAfiSafis(afiSafis []AfiSafi) error {
	for i := range afiSafis {
		a := &afiSafis[i]
		if t := a.LongLivedGracefulRestart.Config.GetLongLivedStaleTime(); t > maxLongLivedStaleTime {
			return fmt.Errorf("long-lived-stale-time of %s is out of range (0-%d): %d", a.Config.GetAfiSafiName(), maxLongLivedStaleTime, t)
		}
		if p := a.PrefixLimit.Config.GetShutdownThresholdPct(); p > 100 {
			return fmt.Errorf("shutdown-threshold-pct of %s is out of range (0-100): %d", a.Config.GetAfiSafiName(), p)
		}
	}
	return nil
}

// validateTimers returns an error if a timer has an invalid value.
//
// RFC 4271 Section 4.2: "The Hold Time MUST be either zero or at least three
// seconds."
func validateTimers(c *TimersConfig) error {
	if t := c.GetHoldTime(); t != 0 && (t < 3 || t > math.MaxUint16) {
		return fmt.Errorf("hold-time must be 0 or 3-%d: %v", math.MaxUint16, t)
	}
	if t := c.GetKeepaliveInterval(); t < 0 || t > math.MaxUint16 {
		return fmt.Errorf("keepalive-interval is out of range (0-%d): %v", math.MaxUint16, t)
	}
	return nil
}

func validateGracefulRestart(c *GracefulRestartConfig) error {
	if t := c.GetRestartTime(); t > maxRestartTime {
		return fmt.Errorf("restart-time is out of range (0-%d): %d", maxRestartTime, t)
	}
	return nil
}

func validateNeighbor(n *Neighbor) error {
	if err := validateTimers(&n.Timers.Config); err != nil {
		return err
	}
	if err := validateGracefulRestart(&n.GracefulRestart.Config); err != nil {
		return err
	}
	return validateAfiSafis(n.AfiSafis)
}

// ValidatePeerGroup returns an error if the peer group has an invalid value.
func ValidatePeerGroup(pg *PeerGroup) error {
	if err := validateTimers(&pg.Timers.Config); err != nil {
		return err
	}
	if err := validateGracefulRestart(&pg.GracefulRestart.Config); err != nil {
		return err
	}
	return validateAfiSafis(pg.AfiSafis)
}

func SetDefaultNeighborConfigValues(n *Neighbor, pg *PeerGroup, g *Global) error {
	// Determines this function is called against the same Neighbor struct,
	// and if already called, returns immediately.
	if n.State.LocalAs != 0 {
		return nil
	}

	return setDefaultNeighborConfigValuesWithViper(nil, n, g, pg)
}

func setDefaultNeighborConfigValuesWithViper(v *viper.Viper, n *Neighbor, g *Global, pg *PeerGroup) error {
	if n == nil {
		return fmt.Errorf("neighbor config is nil")
	}
	if g == nil {
		return fmt.Errorf("global config is nil")
	}

	if v == nil {
		v = viper.New()
	}

	if pg != nil {
		if err := OverwriteNeighborConfigWithPeerGroup(n, pg); err != nil {
			return err
		}
	}

	if err := validateNeighbor(n); err != nil {
		return err
	}

	if n.Config.GetLocalAs() == 0 {
		n.Config.LocalAs = new(getLocalAsForPeer(g, n.Config.GetPeerAs()))
	}
	n.State.LocalAs = n.Config.GetLocalAs()

	n.Config.PeerType = new(getConfigPeerType(n.Config.GetPeerAs(), n.Config.GetLocalAs()))
	n.State.PeerType = n.Config.GetPeerType()
	if n.Config.GetPeerType() == PEER_TYPE_EXTERNAL {
		n.State.RemovePrivateAs = n.Config.GetRemovePrivateAs()
		n.AsPathOptions.State.ReplacePeerAs = n.AsPathOptions.Config.GetReplacePeerAs()
	} else {
		if string(n.Config.GetRemovePrivateAs()) != "" {
			return fmt.Errorf("can't set remove-private-as for iBGP peer")
		}
		if n.AsPathOptions.Config.GetReplacePeerAs() {
			return fmt.Errorf("can't set replace-peer-as for iBGP peer")
		}
	}

	if !n.State.NeighborAddress.IsValid() {
		n.State.NeighborAddress = n.Config.NeighborAddress
	}
	// An IPv4-mapped IPv6 address such as ::ffff:192.0.2.2 names an IPv4
	// peer, and the session runs over IPv4. Keep the IPv4 form, since the
	// peer map and the MRT writer compare this address with addresses
	// taken from the socket.
	n.State.NeighborAddress = n.State.NeighborAddress.Unmap()

	n.State.PeerAs = n.Config.GetPeerAs()
	n.AsPathOptions.State.AllowOwnAs = n.AsPathOptions.Config.GetAllowOwnAs()
	n.AsPathOptions.State.AllowAsPathLoopLocal = n.AsPathOptions.Config.GetAllowAsPathLoopLocal()

	if !v.IsSet("neighbor.error-handling.config.treat-as-withdraw") {
		n.ErrorHandling.Config.TreatAsWithdraw = new(true)
	}

	if !v.IsSet("neighbor.timers.config.connect-retry") && n.Timers.Config.GetConnectRetry() == 0 {
		n.Timers.Config.ConnectRetry = new(float64(DEFAULT_CONNECT_RETRY))
	}
	if !v.IsSet("neighbor.timers.config.hold-time") && n.Timers.Config.GetHoldTime() == 0 {
		n.Timers.Config.HoldTime = new(float64(DEFAULT_HOLDTIME))
	}
	if !v.IsSet("neighbor.timers.config.keepalive-interval") && n.Timers.Config.GetKeepaliveInterval() == 0 {
		n.Timers.Config.KeepaliveInterval = new(n.Timers.Config.GetHoldTime() / 3)
	}
	if !v.IsSet("neighbor.timers.config.idle-hold-time-after-reset") && n.Timers.Config.GetIdleHoldTimeAfterReset() == 0 {
		n.Timers.Config.IdleHoldTimeAfterReset = new(float64(DEFAULT_IDLE_HOLDTIME_AFTER_RESET))
	}

	if n.Config.GetNeighborInterface() != "" {
		if n.RouteServer.Config.GetRouteServerClient() {
			return fmt.Errorf("configuring route server client as unnumbered peer is not supported")
		}
		addr, err := GetIPv6LinkLocalNeighborAddress(n.Config.GetNeighborInterface())
		if err != nil {
			return err
		}
		n.State.NeighborAddress = netip.MustParseAddr(addr)
	}

	if !n.Transport.Config.LocalAddress.IsValid() {
		if !n.State.NeighborAddress.IsValid() {
			return fmt.Errorf("no neighbor address/interface specified")
		}
		ipAddr, err := net.ResolveIPAddr("ip", n.State.NeighborAddress.String())
		if err != nil {
			return err
		}
		localAddress := "0.0.0.0"
		if ipAddr.IP.To4() == nil {
			localAddress = "::"
			if ipAddr.Zone != "" {
				localAddress, err = getIPv6LinkLocalAddress(ipAddr.Zone)
				if err != nil {
					return err
				}
			}
		}
		n.Transport.Config.LocalAddress = netip.MustParseAddr(localAddress)
	}

	if len(n.AfiSafis) == 0 {
		if n.Config.GetNeighborInterface() != "" {
			n.AfiSafis = []AfiSafi{
				defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true),
				defaultAfiSafi(AFI_SAFI_TYPE_IPV6_UNICAST, true),
			}
		} else if ipAddr, err := net.ResolveIPAddr("ip", n.State.NeighborAddress.String()); err != nil {
			return fmt.Errorf("invalid neighbor address: %s", n.State.NeighborAddress)
		} else if ipAddr.IP.To4() != nil {
			n.AfiSafis = []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV4_UNICAST, true)}
		} else {
			n.AfiSafis = []AfiSafi{defaultAfiSafi(AFI_SAFI_TYPE_IPV6_UNICAST, true)}
		}
	} else {
		afs, err := extractArray(v.Get("neighbor.afi-safis"))
		if err != nil {
			return err
		}
		for i := range n.AfiSafis {
			vv := viper.New()
			if len(afs) > i {
				vv.Set("afi-safi", afs[i])
			}
			rf, err := bgp.GetFamily(string(n.AfiSafis[i].Config.GetAfiSafiName()))
			if err != nil {
				return err
			}
			n.AfiSafis[i].State.Family = rf
			n.AfiSafis[i].State.AfiSafiName = n.AfiSafis[i].Config.GetAfiSafiName()
			if !vv.IsSet("afi-safi.config.enabled") {
				n.AfiSafis[i].Config.Enabled = new(true)
			}
			n.AfiSafis[i].MpGracefulRestart.State.Enabled = n.AfiSafis[i].MpGracefulRestart.Config.GetEnabled()
			n.AfiSafis[i].AddPaths.State.Receive = n.AfiSafis[i].AddPaths.Config.GetReceive()
			n.AfiSafis[i].AddPaths.State.SendMax = n.AfiSafis[i].AddPaths.Config.GetSendMax()
		}
	}

	n.State.Description = n.Config.GetDescription()
	n.State.PeerGroup = n.Config.GetPeerGroup()
	n.State.AdminDown = n.Config.GetAdminDown()

	if n.GracefulRestart.Config.GetEnabled() {
		if !v.IsSet("neighbor.graceful-restart.config.restart-time") && n.GracefulRestart.Config.GetRestartTime() == 0 {
			// RFC 4724 4. Operation
			// A suggested default for the Restart Time is a value less than or
			// equal to the HOLDTIME carried in the OPEN.
			n.GracefulRestart.Config.RestartTime = new(uint16(min(n.Timers.Config.GetHoldTime(), maxRestartTime)))
		}
		if !v.IsSet("neighbor.graceful-restart.config.deferral-time") && n.GracefulRestart.Config.GetDeferralTime() == 0 {
			// RFC 4724 4.1. Procedures for the Restarting Speaker
			// The value of this timer should be large
			// enough, so as to provide all the peers of the Restarting Speaker with
			// enough time to send all the routes to the Restarting Speaker
			n.GracefulRestart.Config.DeferralTime = new(uint16(360))
		}
	}

	if n.EbgpMultihop.Config.GetEnabled() {
		if n.TtlSecurity.Config.GetEnabled() {
			return fmt.Errorf("ebgp-multihop and ttl-security are mutually exclusive")
		}
		if n.EbgpMultihop.Config.GetMultihopTtl() == 0 {
			n.EbgpMultihop.Config.MultihopTtl = new(uint8(255))
		}
	} else if n.TtlSecurity.Config.GetEnabled() {
		if n.TtlSecurity.Config.GetTtlMin() == 0 {
			n.TtlSecurity.Config.TtlMin = new(uint8(255))
		}
	}

	if n.RouteReflector.Config.GetRouteReflectorClient() {
		clusterId, err := getConfigClusterId(g, n.RouteReflector.Config.RouteReflectorClusterId)
		if err != nil {
			return err
		}
		n.RouteReflector.State.RouteReflectorClusterId = clusterId
	}
	if n.Bfd.Config.GetPort() == 0 {
		if n.Bfd.Config.GetMultihop() {
			// RFC 5883: multihop BFD control packets port
			n.Bfd.Config.Port = new(uint16(4784))
		} else {
			// RFC 5881: BFD control packets port
			n.Bfd.Config.Port = new(uint16(3784))
		}
	}
	if n.Bfd.Config.GetDetectionMultiplier() == 0 {
		n.Bfd.Config.DetectionMultiplier = new(uint8(3))
	}
	if n.Bfd.Config.GetDesiredMinimumTxInterval() == 0 {
		n.Bfd.Config.DesiredMinimumTxInterval = new(uint32(1000000)) // 1s in microseconds
	}
	if n.Bfd.Config.GetRequiredMinimumReceive() == 0 {
		n.Bfd.Config.RequiredMinimumReceive = new(uint32(1000000)) // 1s in microseconds
	}
	return nil
}

func getLocalAsForPeer(g *Global, peerAs uint32) uint32 {
	if g.Confederation.Config.GetEnabled() && !g.IsConfederation(peerAs) {
		return g.Confederation.Config.GetIdentifier()
	}
	return g.Config.GetAs()
}

func getConfigPeerType(peerAs, localAs uint32) PeerType {
	if peerAs != localAs {
		return PEER_TYPE_EXTERNAL
	}
	return PEER_TYPE_INTERNAL
}

func getConfigClusterId(g *Global, configClusterId netip.Addr) (netip.Addr, error) {
	if !configClusterId.IsValid() {
		return g.Config.RouterId, nil
	}
	if !configClusterId.Is4() {
		return netip.Addr{}, fmt.Errorf("route-reflector-cluster-id should be specified as IPv4 address")
	}
	return configClusterId, nil
}

func SetDefaultGlobalConfigValues(g *Global) error {
	// -1 means that the server does not listen.
	if p := g.Config.GetPort(); p < -1 || p > math.MaxUint16 {
		return fmt.Errorf("port must be -1 or 1-%d: %d", math.MaxUint16, p)
	}
	if err := validateGracefulRestart(&g.GracefulRestart.Config); err != nil {
		return err
	}
	if g.Config.GetPort() == 0 {
		g.Config.Port = new(int32(bgp.BGP_PORT))
	}

	if len(g.Config.LocalAddressList) == 0 {
		g.Config.LocalAddressList = []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
	}
	return nil
}

func setDefaultVrfConfigValues(v *Vrf) error {
	if v == nil {
		return fmt.Errorf("cannot set default values for nil vrf config")
	}

	if v.Config.GetName() == "" {
		return fmt.Errorf("specify vrf name")
	}

	_, err := bgp.ParseRouteDistinguisher(v.Config.GetRd())
	if err != nil {
		return fmt.Errorf("invalid rd for vrf %s: %s", v.Config.GetName(), v.Config.GetRd())
	}

	if len(v.Config.ImportRtList) == 0 {
		v.Config.ImportRtList = v.Config.BothRtList
	}
	for _, rtString := range v.Config.ImportRtList {
		_, err := bgp.ParseRouteTarget(rtString)
		if err != nil {
			return fmt.Errorf("invalid import rt for vrf %s: %s", v.Config.GetName(), rtString)
		}
	}

	if len(v.Config.ExportRtList) == 0 {
		v.Config.ExportRtList = v.Config.BothRtList
	}
	for _, rtString := range v.Config.ExportRtList {
		_, err := bgp.ParseRouteTarget(rtString)
		if err != nil {
			return fmt.Errorf("invalid export rt for vrf %s: %s", v.Config.GetName(), rtString)
		}
	}

	return nil
}

func SetDefaultConfigValues(b *BgpConfigSet) error {
	return setDefaultConfigValuesWithViper(nil, b)
}

func setDefaultPolicyConfigValuesWithViper(v *viper.Viper, p *PolicyDefinition) error {
	stmts, err := extractArray(v.Get("policy.statements"))
	if err != nil {
		return err
	}
	for i := range p.Statements {
		vv := viper.New()
		if len(stmts) > i {
			vv.Set("statement", stmts[i])
		}
		if !vv.IsSet("statement.actions.route-disposition") {
			p.Statements[i].Actions.RouteDisposition = new(ROUTE_DISPOSITION_NONE)
		}
	}
	return nil
}

func setDefaultConfigValuesWithViper(v *viper.Viper, b *BgpConfigSet) error {
	if v == nil {
		v = viper.New()
	}

	if err := SetDefaultGlobalConfigValues(&b.Global); err != nil {
		return err
	}

	for idx, server := range b.BmpServers {
		if server.Config.GetSysName() == "" {
			server.Config.SysName = new("GoBGP")
		}
		if server.Config.GetSysDescr() == "" {
			server.Config.SysDescr = new(version.Version())
		}
		if server.Config.GetPort() == 0 {
			server.Config.Port = new(uint32(bmp.BMP_DEFAULT_PORT))
		}
		if server.Config.GetRouteMonitoringPolicy() == "" {
			server.Config.RouteMonitoringPolicy = new(BMP_ROUTE_MONITORING_POLICY_TYPE_PRE_POLICY)
		}
		// statistics-timeout is uint16 value and implicitly less than 65536
		if server.Config.GetStatisticsTimeout() != 0 && server.Config.GetStatisticsTimeout() < 15 {
			return fmt.Errorf("too small statistics-timeout value: %d", server.Config.GetStatisticsTimeout())
		}
		b.BmpServers[idx] = server
	}

	vrfNames := make(map[string]struct{})
	vrfIDs := make(map[uint32]struct{})
	for idx, vrf := range b.Vrfs {
		if err := setDefaultVrfConfigValues(&vrf); err != nil {
			return err
		}

		if _, ok := vrfNames[vrf.Config.GetName()]; ok {
			return fmt.Errorf("duplicated vrf name: %s", vrf.Config.GetName())
		}
		vrfNames[vrf.Config.GetName()] = struct{}{}

		if vrf.Config.GetId() != 0 {
			if _, ok := vrfIDs[vrf.Config.GetId()]; ok {
				return fmt.Errorf("duplicated vrf id: %d", vrf.Config.GetId())
			}
			vrfIDs[vrf.Config.GetId()] = struct{}{}
		}

		b.Vrfs[idx] = vrf
	}
	// Auto assign VRF identifier
	for idx, vrf := range b.Vrfs {
		if vrf.Config.GetId() == 0 {
			for id := uint32(1); id < math.MaxUint32; id++ {
				if _, ok := vrfIDs[id]; !ok {
					vrf.Config.Id = new(id)
					vrfIDs[id] = struct{}{}
					break
				}
			}
		}
		b.Vrfs[idx] = vrf
	}

	if b.Zebra.Config.GetUrl() == "" {
		b.Zebra.Config.Url = new("unix:/var/run/quagga/zserv.api")
	}
	if b.Zebra.Config.GetVersion() < zebra.MinZapiVer {
		b.Zebra.Config.Version = new(zebra.MinZapiVer)
	} else if b.Zebra.Config.GetVersion() > zebra.MaxZapiVer {
		b.Zebra.Config.Version = new(zebra.MaxZapiVer)
	}

	if !v.IsSet("zebra.config.nexthop-trigger-enable") && !b.Zebra.Config.GetNexthopTriggerEnable() && b.Zebra.Config.GetVersion() > 2 {
		b.Zebra.Config.NexthopTriggerEnable = new(true)
	}
	if b.Zebra.Config.GetNexthopTriggerDelay() == 0 {
		b.Zebra.Config.NexthopTriggerDelay = new(uint8(5))
	}

	for i := range b.PeerGroups {
		pg := &b.PeerGroups[i]
		if err := ValidatePeerGroup(pg); err != nil {
			return fmt.Errorf("peer-group %s: %w", pg.Config.GetPeerGroupName(), err)
		}
	}

	list, err := extractArray(v.Get("neighbors"))
	if err != nil {
		return err
	}

	for idx, n := range b.Neighbors {
		vv := viper.New()
		if len(list) > idx {
			vv.Set("neighbor", list[idx])
		}

		pg, err := b.getPeerGroup(n.Config.GetPeerGroup())
		if err != nil {
			name := n.Config.GetNeighborInterface()
			if n.Config.NeighborAddress.IsValid() {
				name = n.Config.NeighborAddress.String()
			}
			return fmt.Errorf("neighbor %s: %w", name, err)
		}

		if pg != nil {
			identifier := vv.Get("neighbor.config.neighbor-address")
			if identifier == nil {
				identifier = vv.Get("neighbor.config.neighbor-interface")
			}
			RegisterConfiguredFields(identifier.(string), list[idx])
		}

		if err := setDefaultNeighborConfigValuesWithViper(vv, &n, &b.Global, pg); err != nil {
			return err
		}
		b.Neighbors[idx] = n
	}

	for _, d := range b.DynamicNeighbors {
		if err := d.validate(b); err != nil {
			return err
		}
	}

	for idx, r := range b.RpkiServers {
		if r.Config.GetPort() == 0 {
			b.RpkiServers[idx].Config.Port = new(uint32(rtr.RPKI_DEFAULT_PORT))
		}
	}

	list, err = extractArray(v.Get("policy-definitions"))
	if err != nil {
		return err
	}

	for idx, p := range b.PolicyDefinitions {
		vv := viper.New()
		if len(list) > idx {
			vv.Set("policy", list[idx])
		}
		if err := setDefaultPolicyConfigValuesWithViper(vv, &p); err != nil {
			return err
		}
		b.PolicyDefinitions[idx] = p
	}

	return nil
}

func OverwriteNeighborConfigWithPeerGroup(c *Neighbor, pg *PeerGroup) error {
	v := viper.New()

	// configuredFields is only filled while reading a configuration file. For a
	// neighbor added through the gRPC API viper reports every field as unset, so
	// overwriteConfig treats a non-zero value as explicitly set instead.
	val, configured := neighborConfiguredFields(c)
	if configured {
		v.Set("neighbor", val)
	} else {
		v.Set("neighbor.config.peer-group", c.Config.GetPeerGroup())
	}

	overwriteConfig(&c.Config, &pg.Config, "neighbor.config", v, configured)
	overwriteConfig(&c.Timers.Config, &pg.Timers.Config, "neighbor.timers.config", v, configured)
	overwriteConfig(&c.Transport.Config, &pg.Transport.Config, "neighbor.transport.config", v, configured)
	overwriteConfig(&c.TcpAo.Config, &pg.TcpAo.Config, "neighbor.tcp-ao.config", v, configured)
	overwriteConfig(&c.ErrorHandling.Config, &pg.ErrorHandling.Config, "neighbor.error-handling.config", v, configured)
	overwriteConfig(&c.LoggingOptions.Config, &pg.LoggingOptions.Config, "neighbor.logging-options.config", v, configured)
	overwriteConfig(&c.EbgpMultihop.Config, &pg.EbgpMultihop.Config, "neighbor.ebgp-multihop.config", v, configured)
	overwriteConfig(&c.RouteReflector.Config, &pg.RouteReflector.Config, "neighbor.route-reflector.config", v, configured)
	overwriteConfig(&c.AsPathOptions.Config, &pg.AsPathOptions.Config, "neighbor.as-path-options.config", v, configured)
	overwriteConfig(&c.GracefulRestart.Config, &pg.GracefulRestart.Config, "neighbor.graceful-restart.config", v, configured)
	overwriteConfig(&c.ApplyPolicy.Config, &pg.ApplyPolicy.Config, "neighbor.apply-policy.config", v, configured)
	overwriteConfig(&c.UseMultiplePaths.Config, &pg.UseMultiplePaths.Config, "neighbor.use-multiple-paths.config", v, configured)
	overwriteConfig(&c.RouteServer.Config, &pg.RouteServer.Config, "neighbor.route-server.config", v, configured)
	overwriteConfig(&c.TtlSecurity.Config, &pg.TtlSecurity.Config, "neighbor.ttl-security.config", v, configured)
	overwriteConfig(&c.Bfd.Config, &pg.Bfd.Config, "neighbor.bfd.config", v, configured)

	if configured {
		if !v.IsSet("neighbor.afi-safis") {
			c.AfiSafis = append([]AfiSafi{}, pg.AfiSafis...)
		}
	} else if len(c.AfiSafis) == 0 {
		c.AfiSafis = append([]AfiSafi{}, pg.AfiSafis...)
	}

	return nil
}

func isUnsetOrZero(v reflect.Value) bool {
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}
	return v.IsZero()
}

// overwriteConfig copies peer-group values into the neighbor config for every
// field the neighbor did not set itself. configured selects how "set" is
// decided: viper's view of the config file, or a non-zero value for API peers.
func overwriteConfig(c, pg any, tagPrefix string, v *viper.Viper, configured bool) {
	nValue := reflect.Indirect(reflect.ValueOf(c))
	pgValue := reflect.Indirect(reflect.ValueOf(pg))
	pgType := reflect.Indirect(pgValue).Type()

	for i := range pgType.NumField() {
		field := pgType.Field(i).Name
		tag := tagPrefix + "." + pgType.Field(i).Tag.Get("mapstructure")
		nField := nValue.FieldByName(field)
		if !nField.IsValid() {
			continue
		}
		if configured {
			if v.IsSet(tag) {
				continue
			}
		} else if !isUnsetOrZero(nField) {
			continue
		}
		nField.Set(pgValue.FieldByName(field))
	}
}
