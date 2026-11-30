package p2p

import (
	"reflect"
	"testing"

	"github.com/hashhog/blockbrew/internal/consensus"
)

func TestMakePeerConfig_FullUnprunedAdvertisesNodeNetwork(t *testing.T) {
	pm := NewPeerManager(PeerManagerConfig{
		Network:                     MainnetMagic,
		ChainParams:                 consensus.MainnetParams(),
		UserAgent:                   "/blockbrew:0.1.0/",
		AdvertiseNodeNetworkLimited: false,
		PreferV2:                    true,
	})

	const want = ServiceNodeNetwork | ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2 // 0x0C09
	cfg := pm.makePeerConfig()
	if cfg.Services != want {
		t.Fatalf("makePeerConfig().Services = 0x%X, want 0x%X", cfg.Services, want)
	}
	if got := pm.LocalServices(); got != want {
		t.Fatalf("LocalServices() = 0x%X, want 0x%X", got, want)
	}
}

func TestMakePeerConfig_PruneModeClearsNodeNetwork(t *testing.T) {
	cases := []struct {
		name      string
		preferV2  bool
		bloom     bool
		wantLocal uint64
		wantPeer  uint64
	}{
		{
			name:      "pruned_v2_on_bloom_off",
			preferV2:  true,
			bloom:     false,
			wantLocal: ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2, // 0x0C08
			wantPeer:  ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2, // 0x0C08
		},
		{
			name:      "pruned_v2_off_bloom_off",
			preferV2:  false,
			bloom:     false,
			wantLocal: ServiceNodeWitness | ServiceNodeNetworkLimited, // 0x0408
			wantPeer:  ServiceNodeWitness | ServiceNodeNetworkLimited, // 0x0408
		},
		{
			name:      "pruned_v2_on_bloom_on",
			preferV2:  true,
			bloom:     true,
			wantLocal: ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2,                    // 0x0C08 (Core excludes BLOOM from g_local_services)
			wantPeer:  ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2 | ServiceNodeBloom, // 0x0C0C
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pm := NewPeerManager(PeerManagerConfig{
				Network:                     MainnetMagic,
				ChainParams:                 consensus.MainnetParams(),
				UserAgent:                   "/blockbrew:0.1.0/",
				AdvertiseNodeNetworkLimited: true, // -prune > 0
				PreferV2:                    tc.preferV2,
				AdvertiseNodeBloom:          tc.bloom,
			})

			peerCfg := pm.makePeerConfig()
			if peerCfg.Services&ServiceNodeNetwork != 0 {
				t.Errorf("makePeerConfig().Services = 0x%X: NODE_NETWORK (0x1) must be cleared in prune mode", peerCfg.Services)
			}
			if peerCfg.Services&ServiceNodeNetworkLimited == 0 {
				t.Errorf("makePeerConfig().Services = 0x%X: NODE_NETWORK_LIMITED (0x400) must remain set in prune mode", peerCfg.Services)
			}
			if peerCfg.Services != tc.wantPeer {
				t.Errorf("makePeerConfig().Services = 0x%X, want 0x%X", peerCfg.Services, tc.wantPeer)
			}

			local := pm.LocalServices()
			if local&ServiceNodeNetwork != 0 {
				t.Errorf("LocalServices() = 0x%X: NODE_NETWORK (0x1) must be cleared in prune mode", local)
			}
			if local&ServiceNodeNetworkLimited == 0 {
				t.Errorf("LocalServices() = 0x%X: NODE_NETWORK_LIMITED (0x400) must remain set in prune mode", local)
			}
			if local != tc.wantLocal {
				t.Errorf("LocalServices() = 0x%X, want 0x%X", local, tc.wantLocal)
			}
		})
	}
}

func TestMakePeerConfig_MissingBlock1HistoryClearsNodeNetwork(t *testing.T) {
	hasFull := false
	cfg := PeerManagerConfig{
		Network:                     MainnetMagic,
		ChainParams:                 consensus.MainnetParams(),
		UserAgent:                   "/blockbrew:0.1.0/",
		AdvertiseNodeNetworkLimited: false, // -prune=0, e.g. snapshot/pruned floor
		PreferV2:                    true,
	}

	// Wire HasFullHistoryFunc via reflection so this test compiles on base
	// master and fails by name there instead of failing compilation.
	field := reflect.ValueOf(&cfg).Elem().FieldByName("HasFullHistoryFunc")
	if !field.IsValid() {
		t.Fatal("PeerManagerConfig lacks HasFullHistoryFunc to gate NODE_NETWORK on missing historical block 1 body")
	}
	field.Set(reflect.ValueOf(func() bool { return hasFull }))

	pm := NewPeerManager(cfg)

	const (
		wantLimited = ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2                      // 0x0C08
		wantFull    = ServiceNodeNetwork | ServiceNodeWitness | ServiceNodeNetworkLimited | ServiceNodeP2PV2 // 0x0C09
	)

	// Missing block 1 body with -prune=0: NODE_NETWORK must be cleared.
	peerCfg := pm.makePeerConfig()
	if peerCfg.Services != wantLimited {
		t.Errorf("missing history: makePeerConfig().Services = 0x%X, want 0x%X (NODE_NETWORK cleared)", peerCfg.Services, wantLimited)
	}
	if local := pm.LocalServices(); local != wantLimited {
		t.Errorf("missing history: LocalServices() = 0x%X, want 0x%X (NODE_NETWORK cleared)", local, wantLimited)
	}

	// Full history restored/present with -prune=0: NODE_NETWORK must be set.
	hasFull = true
	peerCfgFull := pm.makePeerConfig()
	if peerCfgFull.Services != wantFull {
		t.Errorf("full history: makePeerConfig().Services = 0x%X, want 0x%X", peerCfgFull.Services, wantFull)
	}
	if localFull := pm.LocalServices(); localFull != wantFull {
		t.Errorf("full history: LocalServices() = 0x%X, want 0x%X", localFull, wantFull)
	}

	// Explicit prune mode still clears NODE_NETWORK even if HasFullHistoryFunc returns true.
	cfg.AdvertiseNodeNetworkLimited = true
	pmPruned := NewPeerManager(cfg)
	if got := pmPruned.makePeerConfig().Services; got != wantLimited {
		t.Errorf("prune mode + full history: makePeerConfig().Services = 0x%X, want 0x%X", got, wantLimited)
	}
	if got := pmPruned.LocalServices(); got != wantLimited {
		t.Errorf("prune mode + full history: LocalServices() = 0x%X, want 0x%X", got, wantLimited)
	}
}
