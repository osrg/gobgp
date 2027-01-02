package oc

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetDefaultNeighborConfigValuesRejectsNegativeTimers(t *testing.T) {
	tests := []struct {
		desc    string
		hold    float64
		ka      float64
		wantErr bool
	}{
		{desc: "valid timers", hold: 90, ka: 30},
		{desc: "unset timers", hold: 0, ka: 0},
		{desc: "negative hold-time", hold: -90, ka: 30, wantErr: true},
		{desc: "negative keepalive-interval", hold: 90, ka: -30, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			g := &Global{Config: GlobalConfig{As: 65000}}
			n := &Neighbor{
				Config: NeighborConfig{
					NeighborAddress: netip.MustParseAddr("192.0.2.2"),
					PeerAs:          65001,
				},
			}
			n.Timers.Config.HoldTime = tc.hold
			n.Timers.Config.KeepaliveInterval = tc.ka
			err := SetDefaultNeighborConfigValues(n, nil, g)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
