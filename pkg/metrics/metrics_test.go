package metrics

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
	"github.com/osrg/gobgp/v5/pkg/server"
)

func TestMetrics(test *testing.T) {
	assert, require := assert.New(test), require.New(test)
	s := server.NewBgpServer()

	registry := prometheus.NewRegistry()
	registry.MustRegister(NewBgpCollector(s))

	go s.Serve()
	err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(1)),
			RouterId:   new("1.1.1.1"),
			ListenPort: new(int32(10179)),
		},
	})
	assert.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	p1 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(2)),
		},
		Transport: &api.Transport{
			PassiveMode: new(true),
		},
	}
	err = s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p1})
	assert.NoError(err)

	t := server.NewBgpServer()
	go t.Serve()
	err = t.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	assert.NoError(err)
	defer t.StopBgp(context.Background(), &api.StopBgpRequest{})

	p2 := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: new("127.0.0.1"),
			PeerAsn:         new(uint32(1)),
		},
		Transport: &api.Transport{
			RemotePort: new(uint32(10179)),
		},
		Timers: &api.Timers{
			Config: &api.TimersConfig{
				ConnectRetry:           new(uint64(1)),
				IdleHoldTimeAfterReset: new(uint64(1)),
			},
		},
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	stateCh := make(chan struct{})
	err = s.WatchEvent(watchCtx, server.WatchEventMessageCallbacks{
		OnPeerUpdate: func(peer *apiutil.WatchEventMessage_PeerEvent, _ time.Time) {
			if peer.Type == apiutil.PEER_EVENT_STATE && peer.Peer.State.SessionState == bgp.BGP_FSM_ESTABLISHED {
				watchCancel()
				close(stateCh)
			}
		},
	}, server.WatchPeer())

	assert.NoError(err)

	err = t.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p2})
	assert.NoError(err)
	<-stateCh

	metrics, err := registry.Gather()
	assert.NoError(err)

	adminState := getMetric(metrics, "bgp_peer_admin_state")
	require.NotNil(adminState)
	assert.Equal(float64(api.PeerState_ADMIN_STATE_UP),
		adminState.Metric[0].Gauge.GetValue())

	sessionState := getMetric(metrics, "bgp_peer_session_state")
	require.NotNil(sessionState)
	assert.Equal(float64(api.PeerState_SESSION_STATE_ESTABLISHED),
		sessionState.Metric[0].Gauge.GetValue())

	peerType := getMetric(metrics, "bgp_peer_type")
	require.NotNil(peerType)
	assert.Equal(float64(api.PeerType_PEER_TYPE_EXTERNAL),
		peerType.Metric[0].Gauge.GetValue())

	family := &api.Family{
		Afi:  api.Family_AFI_IP,
		Safi: api.Family_SAFI_UNICAST,
	}

	nlri1 := &api.NLRI{Nlri: &api.NLRI_Prefix{Prefix: &api.IPAddressPrefix{
		Prefix:    "10.1.0.0",
		PrefixLen: 24,
	}}}

	attrs := []*api.Attribute{
		{
			Attr: &api.Attribute_Origin{Origin: &api.OriginAttribute{
				Origin: 0,
			}},
		},
		{
			Attr: &api.Attribute_NextHop{NextHop: &api.NextHopAttribute{
				NextHop: "10.0.0.1",
			}},
		},
	}
	apiPath := &api.Path{
		Family: family,
		Nlri:   nlri1,
		Pattrs: attrs,
	}

	ctx, cancel := context.WithCancel(context.Background())
	goroutineCh := make(chan any)
	go func() {
		for {
			select {
			case <-ctx.Done():
				close(goroutineCh)
				return
			default:
				family := bgp.NewFamily(uint16(apiPath.Family.Afi), uint8(apiPath.Family.Safi))
				nlri, err := apiutil.GetNativeNlri(apiPath)
				if err != nil {
					test.Errorf("invalid nlri: %v", err)
				}
				pattrs, err := apiutil.GetNativePathAttributes(apiPath)
				if err != nil {
					test.Errorf("invalid path attributes: %v", err)
				}
				_, err = t.AddPath(apiutil.AddPathRequest{
					Paths: []*apiutil.Path{
						{
							Family: family,
							Nlri:   nlri,
							Attrs:  pattrs,
						},
					},
				})

				assert.NoError(err)
				err = t.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{{
					Family: family,
					Nlri:   nlri,
					Attrs:  pattrs,
				}}})
				assert.NoError(err)
			}
		}
	}()

	for range 100 {
		metrics, err := registry.Gather()
		assert.NoError(err)
		assert.NotEmpty(metrics)
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-goroutineCh
}

func TestFSMLoopMetrics(t *testing.T) {
	assert, require := assert.New(t), require.New(t)

	fsmCollector := NewFSMTimingsCollector()
	registry := prometheus.NewRegistry()
	err := registry.Register(fsmCollector)
	assert.NoError(err)

	s := server.NewBgpServer(server.TimingHookOption(fsmCollector))
	go s.Serve()

	const metricName = "fsm_loop_mgmt_op_timing_sec"
	metrics, err := registry.Gather()
	require.NoError(err)
	hist := getMetric(metrics, metricName)
	require.NotNil(hist)
	assert.Equal(uint64(0), *hist.Metric[0].Histogram.SampleCount)

	err = s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        new(uint32(2)),
			RouterId:   new("2.2.2.2"),
			ListenPort: new(int32(-1)),
		},
	})
	require.NoError(err)
	defer s.StopBgp(context.Background(), &api.StopBgpRequest{})

	// wait to ensure we started BGP
	time.Sleep(1 * time.Second)

	// StartBgp counts as single management operation
	metrics, err = registry.Gather()
	require.NoError(err)
	hist = getMetric(metrics, metricName)
	require.NotNil(hist)
	assert.Equal(uint64(1), *hist.Metric[0].Histogram.SampleCount)
}

func getMetric(metrics []*dto.MetricFamily, metricName string) *dto.MetricFamily {
	for _, m := range metrics {
		if m.GetName() == metricName {
			return m
		}
	}
	return nil
}
