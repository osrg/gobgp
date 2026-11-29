package table

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func BenchmarkRTCPathOperations(b *testing.B) {
	for _, count := range []int{1, 8, 32} {
		exts := make([]bgp.ExtendedCommunityInterface, count)
		for i := range exts {
			exts[i] = bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, uint32(i), true)
		}
		path := rtcInterestPath(exts...)
		b.Run(fmt.Sprintf("rt=%d", count), func(b *testing.B) {
			b.Run("UpdateSameRouteTargets", func(b *testing.B) {
				idx := newVPNRTIndex()
				dest := newDestination(path.GetNlri(), 0, path)
				idx.update(dest, path, nil)
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					idx.update(dest, path, path)
				}
			})
			b.Run("AddRemove", func(b *testing.B) {
				idx := newVPNRTIndex()
				// Keep the Route Target sets alive so this measures
				// destination churn, independently of allocating and
				// deleting the set maps.
				other := rtcInterestPath(exts...)
				idx.update(newDestination(other.GetNlri(), 0, other), other, nil)
				// dest has no paths left, so the withdrawal removes it.
				dest := newDestination(path.GetNlri(), 0)
				withdrawal := path.Clone(true)
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					idx.update(dest, path, nil)
					idx.update(dest, withdrawal, path)
				}
			})
			for _, match := range []string{"first", "last", "none"} {
				b.Run("Contains/"+match, func(b *testing.B) {
					rt := exts[0]
					switch match {
					case "last":
						rt = exts[count-1]
					case "none":
						rt = bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 0, true)
					}
					nlri := bgp.NewRouteTargetMembershipNLRI(65001, rt)
					b.ReportAllocs()
					b.ResetTimer()
					for range b.N {
						if got := RouteTargetMembershipContains(nlri, path); got != (match != "none") {
							b.Fatal("unexpected membership result")
						}
					}
				})
			}
		})
	}
}

func BenchmarkInterestedIn(b *testing.B) {
	for _, count := range []int{1, 8, 32} {
		for _, match := range []string{"first", "last", "none", "empty"} {
			b.Run(fmt.Sprintf("rt=%d/%s", count, match), func(b *testing.B) {
				exts := make([]bgp.ExtendedCommunityInterface, count)
				for i := range exts {
					exts[i] = bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, uint32(i), true)
				}
				path := NewPath(bgp.RF_IPv4_UC, nil, bgp.PathNLRI{}, false,
					[]bgp.PathAttributeInterface{bgp.NewPathAttributeExtendedCommunities(exts)}, time.Time{}, false)
				handler := NewRouteTargetMembershipHandler()
				index := 0
				if match == "last" {
					index = count - 1
				}
				if match != "empty" {
					rt := exts[index]
					if match == "none" {
						rt = bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65001, 0, true)
					}
					nlri := bgp.NewRouteTargetMembershipNLRI(65001, rt)
					handler.SyncAfterImport(NewPath(bgp.RF_RTC_UC, nil, bgp.PathNLRI{NLRI: nlri}, false,
						[]bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0)}, time.Time{}, false))
				}
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if got := handler.InterestedIn(path); got != (match == "first" || match == "last") {
						b.Fatal("unexpected membership result")
					}
				}
			})
		}
	}
}

// BenchmarkVPNUpdate measures a table update of a VPN destination. Each
// iteration replaces one path of the destination with a path that has the
// same Route Targets and a different MED. This is the most common update,
// and it does not change the Route Target index.
func BenchmarkVPNUpdate(b *testing.B) {
	rd, _ := bgp.ParseRouteDistinguisher("65001:1")
	nlri, _ := bgp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.0.1.0/24"), *bgp.NewMPLSLabelStack(100), rd)
	newPath := func(src int, id uint32, lp, med uint32, rts []bgp.ExtendedCommunityInterface) *Path {
		a := netip.AddrFrom4([4]byte{10, 0, 0, byte(src)})
		attrs := []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeLocalPref(lp),
			bgp.NewPathAttributeMultiExitDisc(med),
			bgp.NewPathAttributeExtendedCommunities(rts),
		}
		return NewPath(bgp.RF_IPv4_VPN, &PeerInfo{Address: a, ID: a}, bgp.PathNLRI{NLRI: nlri, ID: id}, false, attrs, time.Now(), false)
	}
	for _, nrt := range []int{1, 8, 32} {
		rts := make([]bgp.ExtendedCommunityInterface, nrt)
		for i := range rts {
			rts[i] = bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, uint32(i), true)
		}
		for _, npaths := range []int{1, 8} {
			for _, id := range []uint32{0, 1} {
				for _, which := range []string{"best", "last"} {
					if npaths == 1 && which == "last" {
						continue
					}
					name := fmt.Sprintf("rt=%d/paths=%d/id=%d/%s", nrt, npaths, id, which)
					b.Run(name, func(b *testing.B) {
						m := NewTableManager(logger, []bgp.Family{bgp.RF_IPv4_VPN}, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
						for i := range npaths {
							m.Update(newPath(i+1, id, uint32(1000-i), 0, rts))
						}
						src, lp := 1, uint32(1000)
						if which == "last" {
							src, lp = npaths, uint32(1000-npaths+1)
						}
						p := [2]*Path{newPath(src, id, lp, 1, rts), newPath(src, id, lp, 2, rts)}
						b.ReportAllocs()
						b.ResetTimer()
						for i := range b.N {
							m.Update(p[i%2])
						}
					})
				}
			}
		}
	}
}
