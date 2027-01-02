// Copyright (C) 2015 Nippon Telegraph and Telephone Corporation.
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

package oc

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"time"

	tspb "google.golang.org/protobuf/types/known/timestamppb"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
)

// Returns config file type by retrieving extension from the given path.
// If no corresponding type found, returns the given def as the default value.
func detectConfigFileType(path, def string) string {
	switch ext := filepath.Ext(path); ext {
	case ".toml":
		return "toml"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	default:
		return def
	}
}

// yaml is decoded as []interface{}
// but toml is decoded as []map[string]interface{}.
// currently, viper can't hide this difference.
// handle the difference here.
func extractArray(intf any) ([]any, error) {
	if intf != nil {
		list, ok := intf.([]any)
		if ok {
			return list, nil
		}
		l, ok := intf.([]map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid configuration: neither []interface{} nor []map[string]interface{}")
		}
		list = make([]any, 0, len(l))
		for _, m := range l {
			list = append(list, m)
		}
		return list, nil
	}
	return nil, nil
}

func getIPv6LinkLocalAddress(ifname string) (string, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return "", err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", err
	}
	for _, addr := range addrs {
		ip := addr.(*net.IPNet).IP
		if ip.To4() == nil && ip.IsLinkLocalUnicast() {
			return fmt.Sprintf("%s%%%s", ip.String(), ifname), nil
		}
	}
	return "", fmt.Errorf("no ipv6 link local address for %s", ifname)
}

func (b *BgpConfigSet) getPeerGroup(n string) (*PeerGroup, error) {
	if n == "" {
		return nil, nil
	}
	for _, pg := range b.PeerGroups {
		if n == pg.Config.GetPeerGroupName() {
			return &pg, nil
		}
	}
	return nil, fmt.Errorf("no such peer-group: %s", n)
}

func (d *DynamicNeighbor) validate(b *BgpConfigSet) error {
	if d.Config.GetPeerGroup() == "" {
		return fmt.Errorf("dynamic neighbor requires the peer group config")
	}

	if _, err := b.getPeerGroup(d.Config.GetPeerGroup()); err != nil {
		return err
	}
	if _, _, err := net.ParseCIDR(d.Config.Prefix.String()); err != nil {
		return fmt.Errorf("invalid dynamic neighbor prefix %s", d.Config.Prefix)
	}
	return nil
}

func (g *Global) IsConfederationMember(peerAS uint32) bool {
	return slices.Contains(g.Confederation.Config.MemberAsList, peerAS)
}

func (g *Global) IsConfederation(peerAS uint32) bool {
	if peerAS == g.Config.GetAs() {
		return true
	}
	return g.IsConfederationMember(peerAS)
}

// IsEBGPPeer uses State.PeerAs, the AS of the session, because Config.PeerAs
// is 0 for a peer whose AS is learned from its OPEN.
func (n *Neighbor) IsEBGPPeer(g *Global) bool {
	return n.State.PeerAs != n.Config.GetLocalAs()
}

func (n *Neighbor) CreateRfMap() map[bgp.Family]bgp.BGPAddPathMode {
	rfMap := make(map[bgp.Family]bgp.BGPAddPathMode)
	for _, af := range n.AfiSafis {
		mode := bgp.BGP_ADD_PATH_NONE
		if af.AddPaths.State.Receive {
			mode |= bgp.BGP_ADD_PATH_RECEIVE
		}
		if af.AddPaths.State.SendMax > 0 {
			mode |= bgp.BGP_ADD_PATH_SEND
		}
		rfMap[af.State.Family] = mode
	}
	return rfMap
}

func (n *Neighbor) GetAfiSafi(family bgp.Family) *AfiSafi {
	for _, a := range n.AfiSafis {
		if string(a.Config.GetAfiSafiName()) == family.String() {
			return &a
		}
	}
	return nil
}

func (n *Neighbor) ExtractNeighborAddress() (string, error) {
	addr := n.State.NeighborAddress
	if !addr.IsValid() {
		addr = n.Config.NeighborAddress
		if !addr.IsValid() {
			return "", fmt.Errorf("NeighborAddress is not configured")
		}
	}
	return addr.String(), nil
}

func (n *Neighbor) IsAddPathReceiveEnabled(family bgp.Family) bool {
	for _, af := range n.AfiSafis {
		if af.State.Family == family {
			return af.AddPaths.State.Receive
		}
	}
	return false
}

type AfiSafis []AfiSafi

func (c AfiSafis) ToRfList() ([]bgp.Family, error) {
	rfs := make([]bgp.Family, 0, len(c))
	for _, af := range c {
		rfs = append(rfs, af.State.Family)
	}
	return rfs, nil
}

func inSlice(n Neighbor, b []Neighbor) int {
	for i, nb := range b {
		if nb.State.NeighborAddress == n.State.NeighborAddress {
			return i
		}
	}
	return -1
}

func existPeerGroup(n string, b []PeerGroup) int {
	for i, nb := range b {
		if nb.Config.GetPeerGroupName() == n {
			return i
		}
	}
	return -1
}

// EqualValue compares two configurations like Equal, but an unset field is
// equal to a field set to zero. Use it to decide if a running peer has to
// change, because the peer works in the same way in both cases.
func EqualValue[T any](a, b *T) bool {
	return equalValue(reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem())
}

func equalValue(a, b reflect.Value) bool {
	switch a.Kind() {
	case reflect.Pointer:
		if a.IsNil() && b.IsNil() {
			return true
		}
		if a.IsNil() {
			return b.Elem().IsZero()
		}
		if b.IsNil() {
			return a.Elem().IsZero()
		}
		return equalValue(a.Elem(), b.Elem())
	case reflect.Slice:
		if a.Len() != b.Len() {
			return false
		}
		for i := range a.Len() {
			if !equalValue(a.Index(i), b.Index(i)) {
				return false
			}
		}
		return true
	case reflect.Struct:
		t := a.Type()
		if t.PkgPath() != reflect.TypeFor[Neighbor]().PkgPath() {
			// netip.Addr or netip.Prefix
			return a.Equal(b)
		}
		for i := range t.NumField() {
			if t.Field(i).Name != "State" && !equalValue(a.Field(i), b.Field(i)) {
				return false
			}
		}
		return true
	default:
		return a.Equal(b)
	}
}

func isAfiSafiChanged(x, y []AfiSafi) bool {
	if len(x) != len(y) {
		return true
	}
	m := make(map[string]AfiSafi)
	for i, e := range x {
		m[string(e.Config.GetAfiSafiName())] = x[i]
	}
	for _, e := range y {
		if v, ok := m[string(e.Config.GetAfiSafiName())]; !ok || !EqualValue(&v.Config, &e.Config) || !EqualValue(&v.AddPaths.Config, &e.AddPaths.Config) || !EqualValue(&v.MpGracefulRestart.Config, &e.MpGracefulRestart.Config) {
			return true
		}
	}
	return false
}

func (n *Neighbor) NeedsResendOpenMessage(new *Neighbor) bool {
	return !EqualValue(&n.Config, &new.Config) ||
		!EqualValue(&n.Transport.Config, &new.Transport.Config) ||
		!EqualValue(&n.GracefulRestart.Config, &new.GracefulRestart.Config) ||
		isAfiSafiChanged(n.AfiSafis, new.AfiSafis) ||
		!EqualValue(&n.EbgpMultihop.Config, &new.EbgpMultihop.Config) ||
		!EqualValue(&n.TtlSecurity.Config, &new.TtlSecurity.Config) ||
		n.TcpAo.Config.GetKeychain() != new.TcpAo.Config.GetKeychain()
}

// TODO: these regexp are duplicated in api
var _regexpPrefixMaskLengthRange = regexp.MustCompile(`(\d+)\.\.(\d+)`)

func ParseMaskLength(prefix, mask string) (int, int, error) {
	p, err := netip.ParsePrefix(prefix)
	var rf bgp.Family
	if err != nil {
		p, err = bgp.ParseRTCPrefix(prefix)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid prefix: %s", prefix)
		}
		rf = bgp.RF_RTC_UC
	}
	if mask == "" {
		l := p.Bits()
		return l, l, nil
	}
	elems := _regexpPrefixMaskLengthRange.FindStringSubmatch(mask)
	if len(elems) != 3 {
		return 0, 0, fmt.Errorf("invalid mask length range: %s", mask)
	}
	// we've already checked the range is sane by regexp
	min, _ := strconv.ParseUint(elems[1], 10, 8)
	max, _ := strconv.ParseUint(elems[2], 10, 8)
	if min > max {
		return 0, 0, fmt.Errorf("invalid mask length range: %s", mask)
	}
	if rf == bgp.RF_RTC_UC {
		f := func(i uint64) bool {
			return i <= bgp.RouteTargetMembershipPrefixLen
		}
		if !f(min) || !f(max) {
			return 0, 0, fmt.Errorf("rtc mask length range outside scope :%s", mask)
		}
	} else {
		f := func(i uint64) bool {
			return i <= uint64(p.Addr().BitLen())
		}
		if !f(min) || !f(max) {
			return 0, 0, fmt.Errorf("ip mask length range outside scope :%s", mask)
		}
	}
	return int(min), int(max), nil
}

// ToPrefix parses the ip-prefix or rtc-prefix field (mutually exclusive) into a netip.Prefix and family.
func (c *Prefix) ToPrefix() (netip.Prefix, bgp.Family, error) {
	if c.IpPrefix.IsValid() && c.GetRtcPrefix() != "" {
		return netip.Prefix{}, 0, fmt.Errorf("ip-prefix and rtc-prefix are mutually exclusive")
	}
	switch {
	case c.IpPrefix.IsValid():
		rf := bgp.RF_IPv4_UC
		if c.IpPrefix.Addr().Is6() {
			rf = bgp.RF_IPv6_UC
		}
		return c.IpPrefix, rf, nil
	case c.GetRtcPrefix() != "":
		pfx, err := bgp.ParseRTCPrefix(c.GetRtcPrefix())
		if err != nil {
			return netip.Prefix{}, 0, err
		}
		return pfx, bgp.RF_RTC_UC, nil
	default:
		return netip.Prefix{}, 0, fmt.Errorf("prefix requires ip-prefix or rtc-prefix")
	}
}

func extractFamilyFromConfigAfiSafi(c *AfiSafi) uint32 {
	if c == nil {
		return 0
	}
	// If address family value is already stored in AfiSafiState structure,
	// we prefer to use this value.
	if c.State.Family != 0 {
		return uint32(c.State.Family)
	}
	// In case that Neighbor structure came from CLI or gRPC, address family
	// value in AfiSafiState structure can be omitted.
	// Here extracts value from AfiSafiName field in AfiSafiConfig structure.
	if rf, err := bgp.GetFamily(string(c.Config.GetAfiSafiName())); err == nil {
		return uint32(rf)
	}
	// Ignores invalid address family name
	return 0
}

// CopyOptional copies the value of an optional field, or returns nil if it is
// unset. The configuration and an API message must not share a pointer,
// because the caller of the API can change the message later.
func CopyOptional[T any](v *T) *T {
	if v == nil {
		return nil
	}
	return new(*v)
}

// ConvertOptional is like CopyOptional and also converts the number to type D.
func ConvertOptional[D, S number](v *S) *D {
	if v == nil {
		return nil
	}
	return new(D(*v))
}

type number interface {
	~uint8 | ~uint16 | ~uint32 | ~uint64 | ~float64
}

func newAfiSafiConfigFromConfigStruct(c *AfiSafi) *api.AfiSafiConfig {
	rf := extractFamilyFromConfigAfiSafi(c)
	family := bgp.Family(rf)
	return &api.AfiSafiConfig{
		Family:  &api.Family{Afi: api.Family_Afi(family.Afi()), Safi: api.Family_Safi(family.Safi())},
		Enabled: CopyOptional(c.Config.Enabled),
	}
}

func newApplyPolicyFromConfigStruct(c *ApplyPolicy) *api.ApplyPolicy {
	return &api.ApplyPolicy{
		ImportPolicy: newPeerPolicy(c.Config.DefaultImportPolicy, c.Config.ImportPolicyList),
		ExportPolicy: newPeerPolicy(c.Config.DefaultExportPolicy, c.Config.ExportPolicyList),
	}
}

// newPeerPolicy leaves a field unset if def or names is nil.
func newPeerPolicy(def *DefaultPolicyType, names []string) *api.PeerPolicy {
	p := &api.PeerPolicy{}
	if def != nil {
		switch *def {
		case DEFAULT_POLICY_TYPE_ACCEPT_ROUTE:
			p.DefaultAction = new(api.RouteAction_ROUTE_ACTION_ACCEPT)
		case DEFAULT_POLICY_TYPE_REJECT_ROUTE:
			p.DefaultAction = new(api.RouteAction_ROUTE_ACTION_REJECT)
		default:
			p.DefaultAction = new(api.RouteAction_ROUTE_ACTION_UNSPECIFIED)
		}
	}
	if names != nil {
		p.Policies = &api.PolicyNames{Names: slices.Clone(names)}
	}
	return p
}

func newPrefixLimitFromConfigStruct(c *AfiSafi) *api.PrefixLimit {
	if c.PrefixLimit.Config.MaxPrefixes == nil && c.PrefixLimit.Config.ShutdownThresholdPct == nil {
		return nil
	}
	return &api.PrefixLimit{
		Family:               &api.Family{Afi: api.Family_Afi(c.State.Family.Afi()), Safi: api.Family_Safi(c.State.Family.Safi())},
		MaxPrefixes:          CopyOptional(c.PrefixLimit.Config.MaxPrefixes),
		ShutdownThresholdPct: ConvertOptional[uint32](c.PrefixLimit.Config.ShutdownThresholdPct),
	}
}

func newRouteTargetMembershipFromConfigStruct(c *RouteTargetMembership) *api.RouteTargetMembership {
	return &api.RouteTargetMembership{
		Config: &api.RouteTargetMembershipConfig{
			DeferralTime: ConvertOptional[uint32](c.Config.DeferralTime),
		},
	}
}

func newLongLivedGracefulRestartFromConfigStruct(c *LongLivedGracefulRestart) *api.LongLivedGracefulRestart {
	return &api.LongLivedGracefulRestart{
		Config: &api.LongLivedGracefulRestartConfig{
			Enabled:            CopyOptional(c.Config.Enabled),
			LongLivedStaleTime: CopyOptional(c.Config.LongLivedStaleTime),
		},
		State: &api.LongLivedGracefulRestartState{
			Enabled:                c.State.Enabled,
			Received:               c.State.Received,
			Advertised:             c.State.Advertised,
			PeerLongLivedStaleTime: c.State.PeerLongLivedStaleTime,
			Running:                c.State.Running,
		},
	}
}

func newAddPathsFromConfigStruct(c *AddPaths) *api.AddPaths {
	return &api.AddPaths{
		Config: &api.AddPathsConfig{
			Receive: CopyOptional(c.Config.Receive),
			SendMax: ConvertOptional[uint32](c.Config.SendMax),
		},
	}
}

func newMpGracefulRestartFromConfigStruct(c *MpGracefulRestart) *api.MpGracefulRestart {
	return &api.MpGracefulRestart{
		Config: &api.MpGracefulRestartConfig{
			Enabled: CopyOptional(c.Config.Enabled),
		},
		State: &api.MpGracefulRestartState{
			Enabled:          c.State.Enabled,
			Received:         c.State.Received,
			Advertised:       c.State.Advertised,
			EndOfRibReceived: c.State.EndOfRibReceived,
			EndOfRibSent:     c.State.EndOfRibSent,
			Running:          c.State.Running,
		},
	}
}

func newAfiSafiFromConfigStruct(c *AfiSafi) *api.AfiSafi {
	return &api.AfiSafi{
		MpGracefulRestart:        newMpGracefulRestartFromConfigStruct(&c.MpGracefulRestart),
		Config:                   newAfiSafiConfigFromConfigStruct(c),
		ApplyPolicy:              newApplyPolicyFromConfigStruct(&c.ApplyPolicy),
		PrefixLimits:             newPrefixLimitFromConfigStruct(c),
		RouteTargetMembership:    newRouteTargetMembershipFromConfigStruct(&c.RouteTargetMembership),
		LongLivedGracefulRestart: newLongLivedGracefulRestartFromConfigStruct(&c.LongLivedGracefulRestart),
		AddPaths:                 newAddPathsFromConfigStruct(&c.AddPaths),
	}
}

func ProtoTimestamp(secs int64) *tspb.Timestamp {
	if secs == 0 {
		return nil
	}
	return tspb.New(time.Unix(secs, 0))
}

func optionalPeerType(t *PeerType) *api.PeerType {
	if t == nil {
		return nil
	}
	return new(toPeerType(*t))
}

func optionalRemovePrivate(o *RemovePrivateAsOption) *api.RemovePrivate {
	if o == nil {
		return nil
	}
	switch *o {
	case REMOVE_PRIVATE_AS_OPTION_ALL:
		return new(api.RemovePrivate_REMOVE_PRIVATE_ALL)
	case REMOVE_PRIVATE_AS_OPTION_REPLACE:
		return new(api.RemovePrivate_REMOVE_PRIVATE_REPLACE)
	default:
		return new(api.RemovePrivate_REMOVE_PRIVATE_UNSPECIFIED)
	}
}

// OptionalAddr returns nil if addr is unset.
func OptionalAddr(addr netip.Addr) *string {
	if !addr.IsValid() {
		return nil
	}
	return new(addr.String())
}

func toPeerType(t PeerType) api.PeerType {
	switch t {
	case PEER_TYPE_EXTERNAL:
		return api.PeerType_PEER_TYPE_EXTERNAL
	default:
		return api.PeerType_PEER_TYPE_INTERNAL
	}
}

// bfdSessionStateToAPI maps oc BfdSessionState string values to api.BfdSessionState.
// Do not cast BfdSessionState.ToInt() to the API enum: YANG-derived indices (0..3) are
// one less than protobuf values (BFD_SESSION_STATE_UP=1, etc.).
func bfdSessionStateToAPI(s BfdSessionState) api.BfdSessionState {
	switch s {
	case BFD_SESSION_STATE_UP:
		return api.BfdSessionState_BFD_SESSION_STATE_UP
	case BFD_SESSION_STATE_DOWN:
		return api.BfdSessionState_BFD_SESSION_STATE_DOWN
	case BFD_SESSION_STATE_ADMIN_DOWN:
		return api.BfdSessionState_BFD_SESSION_STATE_ADMIN_DOWN
	case BFD_SESSION_STATE_INIT:
		return api.BfdSessionState_BFD_SESSION_STATE_INIT
	default:
		return api.BfdSessionState_BFD_SESSION_STATE_UNSPECIFIED
	}
}

func bfdDiagnosticCodeToAPI(d BfdDiagnosticCode) api.BfdDiagnosticCode {
	i := d.ToInt()
	if i < 0 || i > int(api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_REVERSE_CONCATENATED_PATH_DOWN) {
		return api.BfdDiagnosticCode_BFD_DIAGNOSTIC_CODE_NO_DIAGNOSTIC
	}
	return api.BfdDiagnosticCode(i)
}

func NewPeerFromConfigStruct(pconf *Neighbor) *api.Peer {
	afiSafis := make([]*api.AfiSafi, 0, len(pconf.AfiSafis))
	for _, f := range pconf.AfiSafis {
		if afiSafi := newAfiSafiFromConfigStruct(&f); afiSafi != nil {
			afiSafis = append(afiSafis, afiSafi)
		}
	}

	timer := pconf.Timers
	s := pconf.State
	localAddress := pconf.Transport.Config.LocalAddress
	if pconf.Transport.State.LocalAddress.IsValid() {
		localAddress = pconf.Transport.State.LocalAddress
	}
	remoteCap, err := apiutil.MarshalCapabilities(pconf.State.RemoteCapabilityList)
	if err != nil {
		return nil
	}
	localCap, err := apiutil.MarshalCapabilities(pconf.State.LocalCapabilityList)
	if err != nil {
		return nil
	}
	var admin_state api.PeerState_AdminState
	switch s.AdminState {
	case ADMIN_STATE_UP:
		admin_state = api.PeerState_ADMIN_STATE_UP
	case ADMIN_STATE_DOWN:
		admin_state = api.PeerState_ADMIN_STATE_DOWN
	case ADMIN_STATE_PFX_CT:
		admin_state = api.PeerState_ADMIN_STATE_PFX_CT
	}
	var sessionState api.PeerState_SessionState
	switch s.SessionState {
	case SESSION_STATE_IDLE:
		sessionState = api.PeerState_SESSION_STATE_IDLE
	case SESSION_STATE_CONNECT:
		sessionState = api.PeerState_SESSION_STATE_CONNECT
	case SESSION_STATE_ACTIVE:
		sessionState = api.PeerState_SESSION_STATE_ACTIVE
	case SESSION_STATE_OPENSENT:
		sessionState = api.PeerState_SESSION_STATE_OPENSENT
	case SESSION_STATE_OPENCONFIRM:
		sessionState = api.PeerState_SESSION_STATE_OPENCONFIRM
	case SESSION_STATE_ESTABLISHED:
		sessionState = api.PeerState_SESSION_STATE_ESTABLISHED
	}

	return &api.Peer{
		ApplyPolicy: newApplyPolicyFromConfigStruct(&pconf.ApplyPolicy),
		Conf: &api.PeerConf{
			NeighborAddress:      OptionalAddr(pconf.Config.NeighborAddress),
			PeerAsn:              CopyOptional(pconf.Config.PeerAs),
			LocalAsn:             CopyOptional(pconf.Config.LocalAs),
			Type:                 optionalPeerType(pconf.Config.PeerType),
			AuthPassword:         CopyOptional(pconf.Config.AuthPassword),
			RouteFlapDamping:     CopyOptional(pconf.Config.RouteFlapDamping),
			Description:          CopyOptional(pconf.Config.Description),
			PeerGroup:            CopyOptional(pconf.Config.PeerGroup),
			NeighborInterface:    CopyOptional(pconf.Config.NeighborInterface),
			Vrf:                  CopyOptional(pconf.Config.Vrf),
			AllowOwnAsn:          ConvertOptional[uint32](pconf.AsPathOptions.Config.AllowOwnAs),
			AllowAspathLoopLocal: CopyOptional(pconf.AsPathOptions.Config.AllowAsPathLoopLocal),
			RemovePrivate:        optionalRemovePrivate(pconf.Config.RemovePrivateAs),
			ReplacePeerAsn:       CopyOptional(pconf.AsPathOptions.Config.ReplacePeerAs),
			AdminDown:            CopyOptional(pconf.Config.AdminDown),
			SendSoftwareVersion:  CopyOptional(pconf.Config.SendSoftwareVersion),
		},
		State: &api.PeerState{
			SessionState: sessionState,
			AdminState:   admin_state,
			Messages: &api.Messages{
				Received: &api.Message{
					Notification:   pconf.State.Messages.Received.Notification,
					Update:         pconf.State.Messages.Received.Update,
					Open:           pconf.State.Messages.Received.Open,
					Keepalive:      pconf.State.Messages.Received.Keepalive,
					Refresh:        pconf.State.Messages.Received.Refresh,
					Discarded:      pconf.State.Messages.Received.Discarded,
					Total:          pconf.State.Messages.Received.Total,
					WithdrawUpdate: uint64(pconf.State.Messages.Received.WithdrawUpdate),
					WithdrawPrefix: uint64(pconf.State.Messages.Received.WithdrawPrefix),
				},
				Sent: &api.Message{
					Notification: pconf.State.Messages.Sent.Notification,
					Update:       pconf.State.Messages.Sent.Update,
					Open:         pconf.State.Messages.Sent.Open,
					Keepalive:    pconf.State.Messages.Sent.Keepalive,
					Refresh:      pconf.State.Messages.Sent.Refresh,
					Discarded:    pconf.State.Messages.Sent.Discarded,
					Total:        pconf.State.Messages.Sent.Total,
				},
			},
			PeerAsn:         s.PeerAs,
			LocalAsn:        s.LocalAs,
			Description:     s.Description,
			PeerGroup:       s.PeerGroup,
			Type:            toPeerType(s.PeerType),
			NeighborAddress: apiutil.AddrOrEmpty(pconf.State.NeighborAddress),
			Queues:          &api.Queues{},
			RemoteCap:       remoteCap,
			LocalCap:        localCap,
			RouterId:        apiutil.AddrOrEmpty(s.RemoteRouterId),
			Flops:           s.Flops,
			BfdState: &api.BfdPeerState{
				SessionState:                 bfdSessionStateToAPI(pconf.Bfd.State.SessionState),
				RemoteSessionState:           bfdSessionStateToAPI(pconf.Bfd.State.RemoteSessionState),
				LastFailureTime:              pconf.Bfd.State.LastFailureTime,
				FailureTransitions:           pconf.Bfd.State.FailureTransitions,
				LocalDiscriminator:           pconf.Bfd.State.LocalDiscriminator,
				RemoteDiscriminator:          pconf.Bfd.State.RemoteDiscriminator,
				LocalDiagnosticCode:          bfdDiagnosticCodeToAPI(pconf.Bfd.State.LocalDiagnosticCode),
				RemoteDiagnosticCode:         bfdDiagnosticCodeToAPI(pconf.Bfd.State.RemoteDiagnosticCode),
				RemoteMinimumReceiveInterval: pconf.Bfd.State.RemoteMinimumReceiveInterval,
				BfdAsync: &api.BfdAsyncCounters{
					TransmittedPackets: pconf.Bfd.State.BfdAsync.TransmittedPackets,
					ReceivedPackets:    pconf.Bfd.State.BfdAsync.ReceivedPackets,
				},
			},
		},
		EbgpMultihop: &api.EbgpMultihop{
			Enabled:     CopyOptional(pconf.EbgpMultihop.Config.Enabled),
			MultihopTtl: ConvertOptional[uint32](pconf.EbgpMultihop.Config.MultihopTtl),
		},
		TtlSecurity: &api.TtlSecurity{
			Enabled: CopyOptional(pconf.TtlSecurity.Config.Enabled),
			TtlMin:  ConvertOptional[uint32](pconf.TtlSecurity.Config.TtlMin),
		},
		Timers: &api.Timers{
			Config: &api.TimersConfig{
				ConnectRetry:                 ConvertOptional[uint64](timer.Config.ConnectRetry),
				HoldTime:                     ConvertOptional[uint64](timer.Config.HoldTime),
				KeepaliveInterval:            ConvertOptional[uint64](timer.Config.KeepaliveInterval),
				IdleHoldTimeAfterReset:       ConvertOptional[uint64](timer.Config.IdleHoldTimeAfterReset),
				MinimumAdvertisementInterval: ConvertOptional[uint64](timer.Config.MinimumAdvertisementInterval),
			},
			State: &api.TimersState{
				KeepaliveInterval:  uint64(timer.State.KeepaliveInterval),
				NegotiatedHoldTime: uint64(timer.State.NegotiatedHoldTime),
				Uptime:             ProtoTimestamp(timer.State.Uptime),
				Downtime:           ProtoTimestamp(timer.State.Downtime),
			},
		},
		RouteReflector: &api.RouteReflector{
			RouteReflectorClient:    CopyOptional(pconf.RouteReflector.Config.RouteReflectorClient),
			RouteReflectorClusterId: OptionalAddr(pconf.RouteReflector.State.RouteReflectorClusterId),
		},
		RouteServer: &api.RouteServer{
			RouteServerClient: CopyOptional(pconf.RouteServer.Config.RouteServerClient),
			SecondaryRoute:    CopyOptional(pconf.RouteServer.Config.SecondaryRoute),
		},
		GracefulRestart: &api.GracefulRestart{
			Enabled:             CopyOptional(pconf.GracefulRestart.Config.Enabled),
			RestartTime:         ConvertOptional[uint32](pconf.GracefulRestart.Config.RestartTime),
			HelperOnly:          CopyOptional(pconf.GracefulRestart.Config.HelperOnly),
			DeferralTime:        ConvertOptional[uint32](pconf.GracefulRestart.Config.DeferralTime),
			NotificationEnabled: CopyOptional(pconf.GracefulRestart.Config.NotificationEnabled),
			LonglivedEnabled:    CopyOptional(pconf.GracefulRestart.Config.LongLivedEnabled),
			LocalRestarting:     pconf.GracefulRestart.State.LocalRestarting,
			PeerRestartTime:     uint32(pconf.GracefulRestart.State.PeerRestartTime),
			PeerRestarting:      pconf.GracefulRestart.State.PeerRestarting,
		},
		Transport: &api.Transport{
			RemotePort:    ConvertOptional[uint32](pconf.Transport.Config.RemotePort),
			LocalPort:     ConvertOptional[uint32](pconf.Transport.Config.LocalPort),
			LocalAddress:  OptionalAddr(localAddress),
			PassiveMode:   CopyOptional(pconf.Transport.Config.PassiveMode),
			BindInterface: CopyOptional(pconf.Transport.Config.BindInterface),
			TcpMss:        ConvertOptional[uint32](pconf.Transport.Config.TcpMss),
			IpTos:         ConvertOptional[uint32](pconf.Transport.Config.IpTos),
		},
		TcpAo:    newTcpAoPeerConfigFromConfigStruct(&pconf.TcpAo.Config),
		AfiSafis: afiSafis,
		Bfd: &api.BfdPeerConfig{
			Enabled:                  CopyOptional(pconf.Bfd.Config.Enabled),
			Port:                     ConvertOptional[uint32](pconf.Bfd.Config.Port),
			Multihop:                 CopyOptional(pconf.Bfd.Config.Multihop),
			DesiredMinimumTxInterval: CopyOptional(pconf.Bfd.Config.DesiredMinimumTxInterval),
			RequiredMinimumReceive:   CopyOptional(pconf.Bfd.Config.RequiredMinimumReceive),
			DetectionMultiplier:      ConvertOptional[uint32](pconf.Bfd.Config.DetectionMultiplier),
		},
	}
}

func NewTcpAoKeychainsFromConfigStruct(chains []Keychain) ([]*api.TcpAoKeychain, error) {
	result := make([]*api.TcpAoKeychain, 0, len(chains))
	names := make(map[string]struct{}, len(chains))
	for i := range chains {
		chain, err := newTcpAoKeychainFromConfigStruct(&chains[i])
		if err != nil {
			return nil, err
		}
		if _, ok := names[chain.Name]; ok {
			return nil, fmt.Errorf("duplicate TCP-AO keychain %q", chain.Name)
		}
		names[chain.Name] = struct{}{}
		result = append(result, chain)
	}
	return result, nil
}

func newTcpAoKeychainFromConfigStruct(chain *Keychain) (*api.TcpAoKeychain, error) {
	name := chain.Config.GetName()
	if name == "" {
		return nil, fmt.Errorf("TCP-AO keychain name is required")
	}
	result := &api.TcpAoKeychain{
		Name: name,
		Keys: make([]*api.TcpAoKey, 0, len(chain.Keys)),
	}
	for i, key := range chain.Keys {
		masterKey, err := readTcpAoMasterKey(key.Config.GetSecretKey())
		if err != nil {
			return nil, fmt.Errorf("TCP-AO keychain %q key %d: %w", name, i, err)
		}
		algorithm, err := tcpAoAlgorithmToAPI(key.Config.GetCryptoAlgorithm())
		if err != nil {
			return nil, fmt.Errorf("TCP-AO keychain %q key %d: %w", name, i, err)
		}
		result.Keys = append(result.Keys, &api.TcpAoKey{
			SendId:            uint32(key.Config.GetKeyId()),
			ReceiveId:         uint32(key.Config.GetReceiveId()),
			Algorithm:         algorithm,
			ExcludeTcpOptions: key.Config.GetExcludeTcpOptions(),
			MasterKey:         masterKey,
		})
	}
	return result, nil
}

func tcpAoAlgorithmToAPI(algorithm CryptoType) (api.TcpAoAlgorithm, error) {
	switch algorithm {
	case CRYPTO_TYPE_HMAC_SHA_1_96:
		return api.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA1_96, nil
	case CRYPTO_TYPE_AES_128_CMAC_96:
		return api.TcpAoAlgorithm_TCP_AO_ALGORITHM_AES_128_CMAC_96, nil
	case CRYPTO_TYPE_HMAC_SHA_256_96:
		return api.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA256_96, nil
	case CRYPTO_TYPE_HMAC_SHA_256_128:
		return api.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA256_128, nil
	default:
		return api.TcpAoAlgorithm_TCP_AO_ALGORITHM_UNSPECIFIED, fmt.Errorf("unsupported algorithm %q", algorithm)
	}
}

func readTcpAoMasterKey(secretKey string) ([]byte, error) {
	if secretKey == "" {
		return nil, fmt.Errorf("secret-key is required")
	}
	masterKey, err := base64.StdEncoding.DecodeString(secretKey)
	if err != nil {
		return nil, fmt.Errorf("secret-key must be base64 encoded: %w", err)
	}
	return masterKey, nil
}

func newTcpAoPeerConfigFromConfigStruct(config *TcpAoConfig) *api.TcpAoPeerConfig {
	if config.Keychain == nil && config.SendId == nil {
		return nil
	}
	var keychain *string
	if config.Keychain != nil {
		keychain = new(string(*config.Keychain))
	}
	return &api.TcpAoPeerConfig{
		Keychain: keychain,
		SendId:   ConvertOptional[uint32](config.SendId),
	}
}

func NewPeerGroupFromConfigStruct(pconf *PeerGroup) *api.PeerGroup {
	afiSafis := make([]*api.AfiSafi, 0, len(pconf.AfiSafis))
	for _, f := range pconf.AfiSafis {
		if afiSafi := newAfiSafiFromConfigStruct(&f); afiSafi != nil {
			afiSafis = append(afiSafis, afiSafi)
		}
	}

	timer := pconf.Timers
	s := pconf.State
	return &api.PeerGroup{
		ApplyPolicy: newApplyPolicyFromConfigStruct(&pconf.ApplyPolicy),
		Conf: &api.PeerGroupConf{
			PeerAsn:              CopyOptional(pconf.Config.PeerAs),
			LocalAsn:             CopyOptional(pconf.Config.LocalAs),
			Type:                 optionalPeerType(pconf.Config.PeerType),
			AuthPassword:         CopyOptional(pconf.Config.AuthPassword),
			RouteFlapDamping:     CopyOptional(pconf.Config.RouteFlapDamping),
			Description:          CopyOptional(pconf.Config.Description),
			PeerGroupName:        CopyOptional(pconf.Config.PeerGroupName),
			SendSoftwareVersion:  CopyOptional(pconf.Config.SendSoftwareVersion),
			RemovePrivate:        optionalRemovePrivate(pconf.Config.RemovePrivateAs),
			AllowOwnAsn:          ConvertOptional[uint32](pconf.AsPathOptions.Config.AllowOwnAs),
			ReplacePeerAsn:       CopyOptional(pconf.AsPathOptions.Config.ReplacePeerAs),
			AllowAspathLoopLocal: CopyOptional(pconf.AsPathOptions.Config.AllowAsPathLoopLocal),
		},
		Info: &api.PeerGroupState{
			PeerAsn:       s.PeerAs,
			Type:          toPeerType(s.PeerType),
			TotalPaths:    s.TotalPaths,
			TotalPrefixes: s.TotalPrefixes,
		},
		EbgpMultihop: &api.EbgpMultihop{
			Enabled:     CopyOptional(pconf.EbgpMultihop.Config.Enabled),
			MultihopTtl: ConvertOptional[uint32](pconf.EbgpMultihop.Config.MultihopTtl),
		},
		TtlSecurity: &api.TtlSecurity{
			Enabled: CopyOptional(pconf.TtlSecurity.Config.Enabled),
			TtlMin:  ConvertOptional[uint32](pconf.TtlSecurity.Config.TtlMin),
		},
		Timers: &api.Timers{
			Config: &api.TimersConfig{
				ConnectRetry:                 ConvertOptional[uint64](timer.Config.ConnectRetry),
				HoldTime:                     ConvertOptional[uint64](timer.Config.HoldTime),
				KeepaliveInterval:            ConvertOptional[uint64](timer.Config.KeepaliveInterval),
				IdleHoldTimeAfterReset:       ConvertOptional[uint64](timer.Config.IdleHoldTimeAfterReset),
				MinimumAdvertisementInterval: ConvertOptional[uint64](timer.Config.MinimumAdvertisementInterval),
			},
			State: &api.TimersState{
				KeepaliveInterval:  uint64(timer.State.KeepaliveInterval),
				NegotiatedHoldTime: uint64(timer.State.NegotiatedHoldTime),
				Uptime:             ProtoTimestamp(timer.State.Uptime),
				Downtime:           ProtoTimestamp(timer.State.Downtime),
			},
		},
		RouteReflector: &api.RouteReflector{
			RouteReflectorClient:    CopyOptional(pconf.RouteReflector.Config.RouteReflectorClient),
			RouteReflectorClusterId: OptionalAddr(pconf.RouteReflector.Config.RouteReflectorClusterId),
		},
		RouteServer: &api.RouteServer{
			RouteServerClient: CopyOptional(pconf.RouteServer.Config.RouteServerClient),
			SecondaryRoute:    CopyOptional(pconf.RouteServer.Config.SecondaryRoute),
		},
		GracefulRestart: &api.GracefulRestart{
			Enabled:             CopyOptional(pconf.GracefulRestart.Config.Enabled),
			RestartTime:         ConvertOptional[uint32](pconf.GracefulRestart.Config.RestartTime),
			HelperOnly:          CopyOptional(pconf.GracefulRestart.Config.HelperOnly),
			DeferralTime:        ConvertOptional[uint32](pconf.GracefulRestart.Config.DeferralTime),
			NotificationEnabled: CopyOptional(pconf.GracefulRestart.Config.NotificationEnabled),
			LonglivedEnabled:    CopyOptional(pconf.GracefulRestart.Config.LongLivedEnabled),
			LocalRestarting:     pconf.GracefulRestart.State.LocalRestarting,
		},
		Transport: &api.Transport{
			RemotePort:    ConvertOptional[uint32](pconf.Transport.Config.RemotePort),
			LocalPort:     ConvertOptional[uint32](pconf.Transport.Config.LocalPort),
			LocalAddress:  OptionalAddr(pconf.Transport.Config.LocalAddress),
			PassiveMode:   CopyOptional(pconf.Transport.Config.PassiveMode),
			BindInterface: CopyOptional(pconf.Transport.Config.BindInterface),
			TcpMss:        ConvertOptional[uint32](pconf.Transport.Config.TcpMss),
			IpTos:         ConvertOptional[uint32](pconf.Transport.Config.IpTos),
		},
		TcpAo:    newTcpAoPeerConfigFromConfigStruct(&pconf.TcpAo.Config),
		AfiSafis: afiSafis,
		Bfd: &api.BfdPeerConfig{
			Enabled:                  CopyOptional(pconf.Bfd.Config.Enabled),
			Port:                     ConvertOptional[uint32](pconf.Bfd.Config.Port),
			Multihop:                 CopyOptional(pconf.Bfd.Config.Multihop),
			DesiredMinimumTxInterval: CopyOptional(pconf.Bfd.Config.DesiredMinimumTxInterval),
			RequiredMinimumReceive:   CopyOptional(pconf.Bfd.Config.RequiredMinimumReceive),
			DetectionMultiplier:      ConvertOptional[uint32](pconf.Bfd.Config.DetectionMultiplier),
		},
	}
}

func NewGlobalFromConfigStruct(c *Global) *api.Global {
	l := make([]string, 0, len(c.Config.LocalAddressList))
	for _, addr := range c.Config.LocalAddressList {
		l = append(l, apiutil.AddrOrEmpty(addr))
	}

	return &api.Global{
		Asn:              CopyOptional(c.Config.As),
		RouterId:         OptionalAddr(c.Config.RouterId),
		ListenPort:       CopyOptional(c.Config.Port),
		ListenAddresses:  l,
		UseMultiplePaths: CopyOptional(c.UseMultiplePaths.Config.Enabled),
		BindToDevice:     CopyOptional(c.Config.BindToDevice),
		RouteSelectionOptions: &api.RouteSelectionOptionsConfig{
			AlwaysCompareMed:         CopyOptional(c.RouteSelectionOptions.Config.AlwaysCompareMed),
			IgnoreAsPathLength:       CopyOptional(c.RouteSelectionOptions.Config.IgnoreAsPathLength),
			ExternalCompareRouterId:  CopyOptional(c.RouteSelectionOptions.Config.ExternalCompareRouterId),
			AdvertiseInactiveRoutes:  CopyOptional(c.RouteSelectionOptions.Config.AdvertiseInactiveRoutes),
			EnableAigp:               CopyOptional(c.RouteSelectionOptions.Config.EnableAigp),
			IgnoreNextHopIgpMetric:   CopyOptional(c.RouteSelectionOptions.Config.IgnoreNextHopIgpMetric),
			DisableBestPathSelection: CopyOptional(c.RouteSelectionOptions.Config.DisableBestPathSelection),
		},
		DefaultRouteDistance: &api.DefaultRouteDistance{
			ExternalRouteDistance: ConvertOptional[uint32](c.DefaultRouteDistance.Config.ExternalRouteDistance),
			InternalRouteDistance: ConvertOptional[uint32](c.DefaultRouteDistance.Config.InternalRouteDistance),
		},
		Confederation: &api.Confederation{
			Enabled:      CopyOptional(c.Confederation.Config.Enabled),
			Identifier:   CopyOptional(c.Confederation.Config.Identifier),
			MemberAsList: c.Confederation.Config.MemberAsList,
		},
		GracefulRestart: &api.GracefulRestart{
			Enabled:             CopyOptional(c.GracefulRestart.Config.Enabled),
			RestartTime:         ConvertOptional[uint32](c.GracefulRestart.Config.RestartTime),
			StaleRoutesTime:     ConvertOptional[uint32](c.GracefulRestart.Config.StaleRoutesTime),
			HelperOnly:          CopyOptional(c.GracefulRestart.Config.HelperOnly),
			DeferralTime:        ConvertOptional[uint32](c.GracefulRestart.Config.DeferralTime),
			NotificationEnabled: CopyOptional(c.GracefulRestart.Config.NotificationEnabled),
			LonglivedEnabled:    CopyOptional(c.GracefulRestart.Config.LongLivedEnabled),
		},
	}
}

func newAPIPrefixFromConfigStruct(c Prefix) (*api.Prefix, error) {
	prefix := c.GetRtcPrefix()
	if c.IpPrefix.IsValid() {
		prefix = c.IpPrefix.String()
	}
	min, max, err := ParseMaskLength(prefix, c.GetMasklengthRange())
	if err != nil {
		return nil, err
	}
	ipPrefix := ""
	if c.IpPrefix.IsValid() {
		ipPrefix = c.IpPrefix.String()
	}
	return &api.Prefix{
		IpPrefix:      ipPrefix,
		RtcPrefix:     c.GetRtcPrefix(),
		MaskLengthMin: new(uint32(min)),
		MaskLengthMax: new(uint32(max)),
	}, nil
}

func NewAPIDefinedSetsFromConfigStruct(t *DefinedSets) ([]*api.DefinedSet, error) {
	definedSets := make([]*api.DefinedSet, 0)

	for _, ps := range t.PrefixSets {
		prefixes := make([]*api.Prefix, 0)
		for _, p := range ps.PrefixList {
			ap, err := newAPIPrefixFromConfigStruct(p)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, ap)
		}
		definedSets = append(definedSets, &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_PREFIX,
			Name:        ps.GetPrefixSetName(),
			Prefixes:    prefixes,
		})
	}

	for _, ns := range t.NeighborSets {
		definedSets = append(definedSets, &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
			Name:        ns.GetNeighborSetName(),
			List:        ns.NeighborInfoList,
		})
	}

	bs := t.BgpDefinedSets
	for _, cs := range bs.CommunitySets {
		definedSets = append(definedSets, &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_COMMUNITY,
			Name:        cs.GetCommunitySetName(),
			List:        cs.CommunityList,
		})
	}

	for _, es := range bs.ExtCommunitySets {
		definedSets = append(definedSets, &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_EXT_COMMUNITY,
			Name:        es.GetExtCommunitySetName(),
			List:        es.ExtCommunityList,
		})
	}

	for _, ls := range bs.LargeCommunitySets {
		definedSets = append(definedSets, &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_LARGE_COMMUNITY,
			Name:        ls.GetLargeCommunitySetName(),
			List:        ls.LargeCommunityList,
		})
	}

	for _, as := range bs.AsPathSets {
		definedSets = append(definedSets, &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_AS_PATH,
			Name:        as.GetAsPathSetName(),
			List:        as.AsPathList,
		})
	}

	return definedSets, nil
}
