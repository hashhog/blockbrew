package rpc

import (
	"fmt"
	"reflect"
	"strconv"
	"testing"

	"github.com/hashhog/blockbrew/internal/consensus"
	"github.com/hashhog/blockbrew/internal/p2p"
	"github.com/hashhog/blockbrew/internal/storage"
)

func fetchNetworkInfoServices(t *testing.T, server *Server) (uint64, string, []string) {
	t.Helper()
	resp := testRPCRequest(t, server.handleRPC, "getnetworkinfo", []interface{}{}, "", "")
	if resp.Error != nil {
		t.Fatalf("getnetworkinfo error: %+v", resp.Error)
	}
	m, ok := resp.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("getnetworkinfo result type %T, want map", resp.Result)
	}
	hexStr, ok := m["localservices"].(string)
	if !ok {
		t.Fatalf("localservices missing or non-string: %v", m["localservices"])
	}
	bits, err := strconv.ParseUint(hexStr, 16, 64)
	if err != nil {
		t.Fatalf("parse localservices %q: %v", hexStr, err)
	}
	rawNames, ok := m["localservicesnames"].([]interface{})
	if !ok {
		t.Fatalf("localservicesnames missing or non-array: %v", m["localservicesnames"])
	}
	names := make([]string, 0, len(rawNames))
	for _, n := range rawNames {
		s, ok := n.(string)
		if !ok {
			t.Fatalf("localservicesnames element non-string: %T", n)
		}
		names = append(names, s)
	}
	return bits, hexStr, names
}

func assertServiceBitsAndNames(t *testing.T, bits uint64, hexStr string, names []string, wantNodeNetwork bool, wantBits uint64, wantNames []string) {
	t.Helper()
	wantHex := fmt.Sprintf("%016x", wantBits)
	if bits != wantBits || hexStr != wantHex {
		t.Errorf("localservices = %s (0x%X), want %s (0x%X)", hexStr, bits, wantHex, wantBits)
	}
	if hasNet := (bits & p2p.ServiceNodeNetwork) != 0; hasNet != wantNodeNetwork {
		t.Errorf("NODE_NETWORK bit set = %v, want %v (localservices=%s)", hasNet, wantNodeNetwork, hexStr)
	}
	if bits&p2p.ServiceNodeNetworkLimited == 0 {
		t.Errorf("NODE_NETWORK_LIMITED bit cleared in localservices=%s", hexStr)
	}
	if !reflect.DeepEqual(names, wantNames) {
		t.Errorf("localservicesnames = %v, want %v", names, wantNames)
	}
}

func TestGetNetworkInfo_FullUnprunedHeight0AdvertisesNodeNetwork(t *testing.T) {
	params := consensus.RegtestParams()
	idx := consensus.NewHeaderIndex(params)
	db := storage.NewChainDB(storage.NewMemDB())
	utxo := consensus.NewUTXOSet(db)
	cm := consensus.NewChainManager(consensus.ChainManagerConfig{
		Params:      params,
		HeaderIndex: idx,
		ChainDB:     db,
		UTXOSet:     utxo,
	})
	pm := p2p.NewPeerManager(p2p.PeerManagerConfig{
		Network:                     p2p.RegtestMagic,
		ChainParams:                 params,
		PreferV2:                    true,
		AdvertiseNodeNetworkLimited: false,
	})
	server := NewServer(
		RPCConfig{ListenAddr: "127.0.0.1:0"},
		WithChainParams(params),
		WithHeaderIndex(idx),
		WithChainManager(cm),
		WithChainDB(db),
		WithPeerManager(pm),
	)

	const wantBits = p2p.ServiceNodeNetwork | p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2
	bits, hexStr, names := fetchNetworkInfoServices(t, server)
	assertServiceBitsAndNames(t, bits, hexStr, names, true, wantBits, []string{"NETWORK", "WITNESS", "NETWORK_LIMITED", "P2P_V2"})
}

func TestGetNetworkInfo_FullUnprunedWithBlock1BodyAdvertisesNodeNetwork(t *testing.T) {
	rig := newCompleteChainRig(t, 5)
	pm := p2p.NewPeerManager(p2p.PeerManagerConfig{
		Network:                     p2p.RegtestMagic,
		ChainParams:                 consensus.RegtestParams(),
		PreferV2:                    true,
		AdvertiseNodeNetworkLimited: false,
	})
	rig.server.peerMgr = pm

	const wantBits = p2p.ServiceNodeNetwork | p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2
	bits, hexStr, names := fetchNetworkInfoServices(t, rig.server)
	assertServiceBitsAndNames(t, bits, hexStr, names, true, wantBits, []string{"NETWORK", "WITNESS", "NETWORK_LIMITED", "P2P_V2"})
}

func TestGetNetworkInfo_PruneModeClearsNodeNetwork(t *testing.T) {
	const wantLimited = p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2
	wantNames := []string{"WITNESS", "NETWORK_LIMITED", "P2P_V2"}

	cases := []struct {
		name     string
		pruneCfg storage.PruneConfig
		withPM   bool
	}{
		{
			name:     "auto_prune_with_peermgr",
			pruneCfg: storage.PruneConfig{TargetBytes: storage.MinPruneTargetBytes},
			withPM:   true,
		},
		{
			name:     "manual_prune_with_peermgr",
			pruneCfg: storage.PruneConfig{Manual: true},
			withPM:   true,
		},
		{
			name:     "auto_prune_rpc_only",
			pruneCfg: storage.PruneConfig{TargetBytes: storage.MinPruneTargetBytes},
			withPM:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := consensus.RegtestParams()
			db := storage.NewMemDB()
			defer db.Close()
			bs, err := storage.NewBlockStore(t.TempDir(), p2p.RegtestMagic, db)
			if err != nil {
				t.Fatalf("NewBlockStore: %v", err)
			}
			defer bs.Close()
			cdb := storage.NewChainDB(db)
			cdb.SetBlockStore(bs)
			pruner := storage.NewPruner(tc.pruneCfg, bs, cdb)

			opts := []ServerOption{
				WithChainParams(params),
				WithChainDB(cdb),
				WithPruner(pruner),
			}
			if tc.withPM {
				pm := p2p.NewPeerManager(p2p.PeerManagerConfig{
					Network:                     p2p.RegtestMagic,
					ChainParams:                 params,
					PreferV2:                    true,
					AdvertiseNodeNetworkLimited: true,
				})
				opts = append(opts, WithPeerManager(pm))
			}

			server := NewServer(RPCConfig{ListenAddr: "127.0.0.1:0"}, opts...)
			bits, hexStr, names := fetchNetworkInfoServices(t, server)
			assertServiceBitsAndNames(t, bits, hexStr, names, false, wantLimited, wantNames)
		})
	}
}

func TestGetNetworkInfo_MissingBlock1BodyClearsNodeNetwork(t *testing.T) {
	const wantLimited = p2p.ServiceNodeWitness | p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2
	wantNames := []string{"WITNESS", "NETWORK_LIMITED", "P2P_V2"}

	t.Run("dense_headers_missing_block1_body_prune_off", func(t *testing.T) {
		// Height 5, -prune=0 (no pruner), bodies 1..2 deleted on disk.
		rig := newConnectedBodyHoleRig(t, 3, 5)
		pm := p2p.NewPeerManager(p2p.PeerManagerConfig{
			Network:                     p2p.RegtestMagic,
			ChainParams:                 consensus.RegtestParams(),
			PreferV2:                    true,
			AdvertiseNodeNetworkLimited: false,
		})
		rig.server.peerMgr = pm

		bits, hexStr, names := fetchNetworkInfoServices(t, rig.server)
		assertServiceBitsAndNames(t, bits, hexStr, names, false, wantLimited, wantNames)
	})

	t.Run("snapshot_index_and_body_hole_prune_off", func(t *testing.T) {
		// Height 20, -prune=0, heights 1..9 absent from both index and body store.
		server := indexHoleServer(t, 10, 20)
		bits, hexStr, names := fetchNetworkInfoServices(t, server)
		assertServiceBitsAndNames(t, bits, hexStr, names, false, wantLimited, wantNames)
	})
}
