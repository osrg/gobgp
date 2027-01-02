package main

import (
	"bytes"
	"fmt"
	"net/netip"

	"github.com/BurntSushi/toml"
	"github.com/osrg/gobgp/v5/pkg/config/oc"
)

func main() {
	b := oc.Bgp{
		Global: oc.Global{
			Config: oc.GlobalConfig{
				As:       new(uint32(12332)),
				RouterId: netip.MustParseAddr("10.0.0.1"),
			},
		},
		Neighbors: []oc.Neighbor{
			{
				Config: oc.NeighborConfig{
					PeerAs:          new(uint32(12333)),
					AuthPassword:    new("apple"),
					NeighborAddress: netip.MustParseAddr("192.168.177.33"),
				},
				AfiSafis: []oc.AfiSafi{
					{
						Config: oc.AfiSafiConfig{
							AfiSafiName: new(oc.AfiSafiType("ipv4-unicast")),
						},
					},
					{
						Config: oc.AfiSafiConfig{
							AfiSafiName: new(oc.AfiSafiType("ipv6-unicast")),
						},
					},
				},
				ApplyPolicy: oc.ApplyPolicy{
					Config: oc.ApplyPolicyConfig{
						ImportPolicyList:    []string{"pd1"},
						DefaultImportPolicy: new(oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE),
					},
				},
			},

			{
				Config: oc.NeighborConfig{
					PeerAs:          new(uint32(12334)),
					AuthPassword:    new("orange"),
					NeighborAddress: netip.MustParseAddr("192.168.177.32"),
				},
			},

			{
				Config: oc.NeighborConfig{
					PeerAs:          new(uint32(12335)),
					AuthPassword:    new("grape"),
					NeighborAddress: netip.MustParseAddr("192.168.177.34"),
				},
			},
		},
	}

	var buffer bytes.Buffer
	encoder := toml.NewEncoder(&buffer)
	err := encoder.Encode(b)
	if err != nil {
		panic(err)
	}

	err = encoder.Encode(policy())
	if err != nil {
		panic(err)
	}
	fmt.Printf("%v\n", buffer.String())
}

func policy() oc.RoutingPolicy {
	ps := oc.PrefixSet{
		PrefixSetName: new("ps1"),
		PrefixList: []oc.Prefix{
			{
				IpPrefix:        netip.MustParsePrefix("10.3.192.0/21"),
				MasklengthRange: new("21..24"),
			},
		},
	}

	rps := oc.PrefixSet{
		PrefixSetName: new("rtc1"),
		PrefixList: []oc.Prefix{
			// /96: full NLRI (origin-AS + Route Target).
			{
				RtcPrefix:       new("65000:65000:100/96"),
				MasklengthRange: new("96..96"),
			},
			// /32: origin-AS only; Route Target is outside the prefix, use 0.
			{
				RtcPrefix:       new("65000:0:0/32"),
				MasklengthRange: new("32..96"),
			},
			// /64: origin-AS + 2-octet-AS Route Target AS (local-admin ignored).
			{
				RtcPrefix:       new("65000:65000:0/64"),
				MasklengthRange: new("64..96"),
			},
			// /80: + 4-octet/IPv4 Route Target AS (local-admin ignored).
			{
				RtcPrefix:       new("65000:100.1000:0/80"),
				MasklengthRange: new("80..96"),
			},
		},
	}

	ns := oc.NeighborSet{
		NeighborSetName:  new("ns1"),
		NeighborInfoList: []string{"10.0.0.2"},
	}

	cs := oc.CommunitySet{
		CommunitySetName: new("community1"),
		CommunityList:    []string{"65100:10"},
	}

	ecs := oc.ExtCommunitySet{
		ExtCommunitySetName: new("ecommunity1"),
		ExtCommunityList:    []string{"RT:65001:200"},
	}

	as := oc.AsPathSet{
		AsPathSetName: new("aspath1"),
		AsPathList:    []string{"^65100"},
	}

	bds := oc.BgpDefinedSets{
		CommunitySets:    []oc.CommunitySet{cs},
		ExtCommunitySets: []oc.ExtCommunitySet{ecs},
		AsPathSets:       []oc.AsPathSet{as},
	}

	ds := oc.DefinedSets{
		PrefixSets:     []oc.PrefixSet{ps, rps},
		NeighborSets:   []oc.NeighborSet{ns},
		BgpDefinedSets: bds,
	}

	al := oc.AsPathLength{
		Operator: new(oc.AttributeComparison("eq")),
		Value:    new(uint32(2)),
	}

	s := oc.Statement{
		Name: new("statement1"),
		Conditions: oc.Conditions{
			MatchPrefixSet: oc.MatchPrefixSet{
				PrefixSet:       new("ps1"),
				MatchSetOptions: new(oc.MATCH_SET_OPTIONS_RESTRICTED_TYPE_ANY),
			},

			MatchNeighborSet: oc.MatchNeighborSet{
				NeighborSet:     new("ns1"),
				MatchSetOptions: new(oc.MATCH_SET_OPTIONS_RESTRICTED_TYPE_ANY),
			},

			BgpConditions: oc.BgpConditions{
				MatchCommunitySet: oc.MatchCommunitySet{
					CommunitySet:    new("community1"),
					MatchSetOptions: new(oc.MATCH_SET_OPTIONS_TYPE_ANY),
				},

				MatchExtCommunitySet: oc.MatchExtCommunitySet{
					ExtCommunitySet: new("ecommunity1"),
					MatchSetOptions: new(oc.MATCH_SET_OPTIONS_TYPE_ANY),
				},

				MatchAsPathSet: oc.MatchAsPathSet{
					AsPathSet:       new("aspath1"),
					MatchSetOptions: new(oc.MATCH_SET_OPTIONS_TYPE_ANY),
				},
				AsPathLength: al,
			},
		},
		Actions: oc.Actions{
			RouteDisposition: new(oc.RouteDisposition("reject-route")),
			BgpActions: oc.BgpActions{
				SetCommunity: oc.SetCommunity{
					SetCommunityMethod: oc.SetCommunityMethod{
						CommunitiesList: []string{"65100:20"},
					},
					Options: new("ADD"),
				},
				SetMed: new(oc.BgpSetMedType("-200")),
			},
		},
	}

	pd := oc.PolicyDefinition{
		Name:       new("pd1"),
		Statements: []oc.Statement{s},
	}

	p := oc.RoutingPolicy{
		DefinedSets:       ds,
		PolicyDefinitions: []oc.PolicyDefinition{pd},
	}

	return p
}
