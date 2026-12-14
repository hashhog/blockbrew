package p2p

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashhog/blockbrew/internal/consensus"
	"github.com/hashhog/blockbrew/internal/wire"
)

// TestOutboundV2NegotiationTimesOutOnSilentPeer verifies that NewOutboundPeer
// bounds outbound BIP-324 v2 negotiation with a deadline instead of blocking
// indefinitely when a remote peer accepts TCP and never replies to our
// ElligatorSwift pubkey (e.g. a silent or v1-only peer waiting for v1 magic).
// Without a deadline, the hung dial holds a pendingFull slot forever and caps
// live full-relay outbound connections below DefaultMaxOutbound (Cell 3b).
func TestOutboundV2NegotiationTimesOutOnSilentPeer(t *testing.T) {
	clearV1OnlyCache()
	defer clearV1OnlyCache()

	origTimeout := ConnectTimeout
	ConnectTimeout = 150 * time.Millisecond
	defer func() { ConnectTimeout = origTimeout }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	var connsMu sync.Mutex
	var conns []net.Conn
	closeAll := func() {
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		connsMu.Unlock()
	}
	defer closeAll()

	var accepts int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
			n := atomic.AddInt32(&accepts, 1)
			if n == 1 {
				// First accept (v2 probe): stay completely silent and keep the
				// socket open, simulating a v1-only peer waiting for v1 magic.
				continue
			}
			// Second accept (v1 fallback redial): drain quietly.
			go func(cc net.Conn) { _, _ = io.Copy(io.Discard, cc) }(c)
		}
	}()

	cfg := PeerConfig{
		Network:         MainnetMagic,
		ProtocolVersion: ProtocolVersion,
		Services:        ServiceNodeNetwork,
		UserAgent:       "/blockbrew-test:0/",
		BestHeight:      1,
		PreferV2:        true,
	}

	type result struct {
		peer *Peer
		err  error
	}
	done := make(chan result, 1)
	go func() {
		p, err := NewOutboundPeer(addr, cfg)
		done <- result{peer: p, err: err}
	}()

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("NewOutboundPeer failed instead of falling back to v1: %v", res.err)
		}
		defer res.peer.Disconnect()
		if res.peer.v2Transport {
			t.Fatalf("expected v1 fallback after silent v2 probe, got v2")
		}
		if !isV1Only(addr) {
			t.Fatalf("expected %s to be cached v1-only after v2 timeout", addr)
		}
	case <-time.After(1500 * time.Millisecond):
		closeAll()
		<-done
		t.Fatalf("NewOutboundPeer hung in outbound v2 negotiation past 1.5s (ConnectTimeout=%s): no deadline on NegotiateTransport leaks pendingFull slots", ConnectTimeout)
	}
}

// TestOutboundManualPeerDoesNotConsumeFullRelaySlots verifies that manual
// connections (ConnManual, e.g. addnode) do not subtract from the 8 automatic
// outbound-full-relay slots (Cell 3b / Core CConnman parity).
func TestOutboundManualPeerDoesNotConsumeFullRelaySlots(t *testing.T) {
	r := newRefillRig(t, 60, 0, 0)

	// Connect 2 manual peers first.
	all := r.pm.addrBook.AllAddresses()
	if len(all) < 2 {
		t.Fatalf("expected >= 2 addresses in book, got %d", len(all))
	}
	for i := 0; i < 2; i++ {
		ka := all[i]
		go r.pm.connectToPeerWithType(ka, ConnManual)
	}
	waitUntil(t, 5*time.Second, func() bool {
		manual := 0
		for _, p := range r.pm.ConnectedPeers() {
			if r.pm.ConnTypeName(p.Address()) == "manual" {
				manual++
			}
		}
		return manual == 2
	})

	// Now refill automatic outbound slots.
	r.pm.openConnectionsTick()
	r.settle(t)

	fullRelay := 0
	manual := 0
	for _, p := range r.pm.ConnectedPeers() {
		switch r.pm.ConnTypeName(p.Address()) {
		case "outbound-full-relay":
			fullRelay++
		case "manual":
			manual++
		}
	}
	if manual != 2 {
		t.Fatalf("manual peers = %d, want 2", manual)
	}
	if fullRelay != DefaultMaxOutbound {
		t.Fatalf("outbound-full-relay peers = %d with %d manual peers connected, want %d (manual peers must not consume full-relay slots)",
			fullRelay, manual, DefaultMaxOutbound)
	}
}

// TestOutboundDisconnectTriggersImmediateRefill verifies that losing an
// automatic outbound full-relay peer wakes the connection loop immediately
// rather than waiting out the full ConnectionAttemptInterval (2s) ticker.
func TestOutboundDisconnectTriggersImmediateRefill(t *testing.T) {
	r := newRefillRig(t, 80, 0, 0)
	r.pm.config.NoDNSSeed = true
	r.pm.config.NoFixedSeeds = true

	if err := r.pm.Start(); err != nil {
		t.Fatalf("PeerManager.Start: %v", err)
	}
	defer r.pm.Stop()

	// Wait for the initial ticker pass to fill all 8 full-relay slots.
	waitUntil(t, 5*time.Second, func() bool {
		f, _ := r.counts()
		return f == DefaultMaxOutbound
	})

	// Wait briefly so we are right after a 2s ticker edge (almost a full
	// ConnectionAttemptInterval remains before the next periodic tick).
	time.Sleep(50 * time.Millisecond)

	peers := r.peersOfType(ConnFullRelay)
	if len(peers) == 0 {
		t.Fatal("no full-relay peer to drop")
	}
	victim := peers[0]
	dropAt := time.Now()
	victim.Disconnect()

	// Wait until the victim is gone AND full-relay is back at DefaultMaxOutbound.
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r.pm.GetPeer(victim.Address()) == nil {
			f, _ := r.counts()
			if f >= DefaultMaxOutbound {
				t.Logf("full-relay slot refilled in %s after disconnect", time.Since(dropAt).Round(time.Millisecond))
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	f, _ := r.counts()
	t.Fatalf("full-relay=%d after %s following disconnect (want %d within 600ms, well below ConnectionAttemptInterval=%s)",
		f, time.Since(dropAt).Round(time.Millisecond), DefaultMaxOutbound, ConnectionAttemptInterval)
}

// TestTipBlockMutePeerRotatesWithinTipTimeout verifies that at tip, when a
// peer asked for a tip block sends zero bytes and another peer has already
// announced that height, blockbrew rotates within ~10s rather than waiting out
// the longer IBD FirstByteTimeout (16s) or BaseStallTimeout (128s) (Cell 1b(a)).
func TestTipBlockMutePeerRotatesWithinTipTimeout(t *testing.T) {
	sm, announcer, others, req := announcerFixture(t, 2)
	second := others[0]

	sm.mu.Lock()
	hdr := sm.headerIndex.GetNode(req.Hash).Header
	sm.mu.Unlock()
	sm.HandleHeaders(second, &MsgHeaders{Headers: []wire.BlockHeader{hdr}})

	sm.requestBlocks()
	if got := drainGetData(announcer); len(got) != 1 || got[0] != req.Hash {
		t.Fatalf("initial getdata did not go to announcer: %v", got)
	}
	drainGetData(second)

	// 11s with zero bytes from announcer while second already announced it.
	sm.mu.Lock()
	req.RequestAt = time.Now().Add(-11 * time.Second)
	sm.mu.Unlock()

	sm.checkStaleRequests()
	sm.requestBlocks()

	gotSecond := drainGetData(second)
	if len(gotSecond) != 1 || gotSecond[0] != req.Hash {
		t.Fatalf("after 11s mute at tip with second announcer ready: second getdata=%v, want [%s]", gotSecond, req.Hash)
	}
}

// TestTipBlockSlowPeerHedgesToAnnouncingPeer verifies that at tip, if the peer
// assigned a tip block stamps FirstByteAt and then stalls mid-body, blockbrew
// does NOT wait BaseStallTimeout (128s) before asking another peer that already
// announced the tip header: it sends a hedged getdata within ~12-15s and
// connects the block as soon as the backup peer delivers it (Cell 1b(a)).
func TestTipBlockSlowPeerHedgesToAnnouncingPeer(t *testing.T) {
	params := consensus.RegtestParams()
	idx := consensus.NewHeaderIndex(params)
	genesis := idx.Genesis()
	block := nearMaxWeightBlock(t, genesis.Hash, genesis.Header.Timestamp+600)
	blockHash := block.Header.BlockHash()

	adv := &advancingChainConnector{mockChainConnector: mockChainConnector{tipHeight: 0, tipTimestamp: uint32(time.Now().Unix())}}
	pm := &PeerManager{}
	slow := createMockPeer("slow.example:8333", 1)
	fast := createMockPeer("fast.example:8333", 1)
	pm.InsertConnectedPeer(slow)
	pm.InsertConnectedPeer(fast)

	sm := NewSyncManager(SyncManagerConfig{
		ChainParams:    params,
		HeaderIndex:    idx,
		PeerManager:    pm,
		ChainManager:   adv,
		DownloadWindow: 8,
	})
	sm.mu.Lock()
	sm.headersSynced = true
	sm.mu.Unlock()
	sm.ibdActive.Store(false)
	sm.Start()
	defer sm.Stop()

	// Both peers announce the tip header.
	sm.HandleHeaders(slow, &MsgHeaders{Headers: []wire.BlockHeader{block.Header}})
	sm.HandleHeaders(fast, &MsgHeaders{Headers: []wire.BlockHeader{block.Header}})
	node := idx.GetNode(blockHash)
	if node == nil {
		t.Fatal("tip header not added")
	}

	req := &blockRequest{Hash: node.Hash, Height: node.Height, State: BlockDownloadPending}
	sm.mu.Lock()
	sm.blockQueue = []*blockRequest{req}
	sm.nextHeight = node.Height
	sm.mu.Unlock()

	sm.requestBlocks()
	if got := drainGetData(slow); len(got) != 1 || got[0] != node.Hash {
		t.Fatalf("first getdata did not go to slow announcer: %v", got)
	}
	drainGetData(fast)

	// slow starts sending the block (FirstByteAt stamped) and then stalls mid-body.
	sm.noteBlockFirstByte(slow, 1_500_000)
	sm.mu.Lock()
	req.RequestAt = time.Now().Add(-15 * time.Second)
	req.FirstByteAt = req.RequestAt.Add(100 * time.Millisecond)
	sm.mu.Unlock()

	sm.checkStaleRequests()

	gotFast := drainGetData(fast)
	if len(gotFast) != 1 || gotFast[0] != node.Hash {
		t.Fatalf("after 15s mid-body stall at tip with fast announcer ready: fast getdata=%v, want [%s] (must not wait BaseStallTimeout=%s)",
			gotFast, node.Hash, BaseStallTimeout)
	}

	// Fast peer delivers the block; it must connect promptly.
	sm.HandleBlock(fast, &MsgBlock{Block: block})
	waitUntil(t, 5*time.Second, func() bool {
		_, tip := adv.BestBlock()
		return tip == node.Height
	})
}

// blockingWtxMempool blocks inside GetTxByWTxid until release is closed,
// modelling mempool lock contention or a slow wtxid lookup during HandleInv.
type blockingWtxMempool struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWtxMempool) HasTransaction(wire.Hash256) bool { return false }
func (b *blockingWtxMempool) GetTransaction(wire.Hash256) *wire.MsgTx {
	return nil
}
func (b *blockingWtxMempool) GetTxByWTxid(wire.Hash256) *wire.MsgTx {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return nil
}

// TestTxInvLookupDoesNotBlockSyncManagerReadLock verifies that processing tx
// inv announcements (requestAnnouncedTxs -> mempool lookup) does not hold
// sm.mu.Lock(), so concurrent getpeerinfo RPC queries (PresyncHeightForPeer,
// InflightHeightsForPeer) and block/header handlers are never starved by tx
// inv bursts or mempool lock contention (Cells 3b + 1b(a)).
func TestTxInvLookupDoesNotBlockSyncManagerReadLock(t *testing.T) {
	mp := &blockingWtxMempool{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	sm := newRelayTestSyncManager(mp)
	peer := createMockPeer("txpeer.example:8333", 100)

	txHash := simpleTestTx(42).WTxHash()
	invDone := make(chan struct{})
	go func() {
		defer close(invDone)
		sm.HandleInv(peer, &MsgInv{
			InvList: []*InvVect{{Type: InvTypeWtx, Hash: txHash}},
		})
	}()

	select {
	case <-mp.entered:
	case <-time.After(2 * time.Second):
		close(mp.release)
		t.Fatal("HandleInv never called GetTxByWTxid")
	}

	// While GetTxByWTxid is blocked, getpeerinfo's SyncManager reads must not block.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_ = sm.PresyncHeightForPeer(peer.Address())
		_ = sm.InflightHeightsForPeer(peer)
	}()

	select {
	case <-readDone:
		close(mp.release)
		<-invDone
	case <-time.After(250 * time.Millisecond):
		close(mp.release)
		<-invDone
		<-readDone
		t.Fatal("PresyncHeightForPeer/InflightHeightsForPeer blocked while HandleInv was in mempool.GetTxByWTxid: requestAnnouncedTxs must not hold sm.mu across mempool lookups")
	}
}

// TestLaunchOutboundDoesNotShrinkPickBudget verifies that launchOutbound keeps
// a fixed pick budget for the pass rather than re-evaluating `picks < 4*n+8`
// against the shrinking remaining count `n` (which exited early at picks=12 when
// n dropped to 1, leaving full-relay at 7/8 even with plenty of unused peers).
func TestLaunchOutboundDoesNotShrinkPickBudget(t *testing.T) {
	const trials = 20
	for i := 0; i < trials; i++ {
		r := newRefillRig(t, 16, 0, 0)
		r.pm.openConnectionsTick()
		r.settle(t)
		full, block := r.counts()
		if full != DefaultMaxOutbound || block != DefaultMaxBlockRelayOnly {
			t.Fatalf("trial %d: after one pass with 16 addresses: full-relay=%d block-relay-only=%d, want %d and %d",
				i, full, block, DefaultMaxOutbound, DefaultMaxBlockRelayOnly)
		}
	}
}

// Sanity check that our helper types satisfy interfaces cleanly.
var _ MempoolTxSource = (*blockingWtxMempool)(nil)
var _ = fmt.Sprintf
