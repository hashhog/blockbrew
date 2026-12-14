package p2p

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"math/rand/v2"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashhog/blockbrew/internal/consensus"
	"github.com/hashhog/blockbrew/internal/storage"
	"github.com/hashhog/blockbrew/internal/wire"
)

const (
	// MaxHeadersPerRequest is the maximum headers we can receive per request.
	MaxHeadersPerRequest = 2000

	// HeadersResponseTime is how long a getheaders sent in answer to an
	// unconnecting headers message is treated as in flight: no second one
	// goes to the same peer until it connects, comes back empty, or this
	// expires. Core HEADERS_RESPONSE_TIME (net_processing.cpp,
	// MaybeSendGetHeaders). Unconnecting headers are never counted or
	// punished — Core dropped MAX_NUM_UNCONNECTING_HEADERS_MSGS; see
	// HandleUnconnectingHeaders and p2p_sendheaders.py part 5.
	HeadersResponseTime = 2 * time.Minute

	// HeaderSyncTimeout is the timeout for receiving headers from a peer.
	HeaderSyncTimeout = 2 * time.Minute

	// SyncRetryInterval is how long to wait before retrying sync with a new peer.
	SyncRetryInterval = 5 * time.Second

	// DefaultDownloadWindow is the max concurrent blocks in flight.
	DefaultDownloadWindow = 1024

	// MaxBlocksPerPeer is the max concurrent requests per peer.
	MaxBlocksPerPeer = 16

	// BlockRequestTimeout is the timeout for a single block request.
	BlockRequestTimeout = 2 * time.Minute

	// minLiveBlockThroughput is the slowest peer we still treat as live
	// (bytes/s). A mute peer sends nothing; 32 KiB/s still finishes a
	// max-serialized block. Live soak 2026-09-18 on 967513-967519
	// (≈1.54 MB, weight ≥3.99M): p90 stallDuration 38.1s / worst 56.0s
	// ⇒ ~27–40 KiB/s.
	minLiveBlockThroughput = 32 * 1024

	// BaseStallTimeout is the initial per-request timeout and the stall
	// detector's "nextHeight has not moved" threshold.
	//
	// 30s aborted live 4 M-weight bodies: the same soak rotated retries
	// 1..7 (peer=true) and sat at a 2-block lag while six other impls on
	// the same box stayed at tip. Sized for MaxBlockSerializedSize (4 MiB)
	// at minLiveBlockThroughput: 4_000_000 / 32768 ≈ 122s, rounded to 128s.
	// Core's BLOCK_DOWNLOAD_TIMEOUT_BASE is one block interval (600s).
	BaseStallTimeout = 128 * time.Second

	// FirstByteTimeout is how long we wait after getdata for the *start*
	// of a block payload. A mute peer sends nothing; a slow-but-live peer
	// starts the message header almost immediately and then streams.
	// Using BaseStallTimeout (sized for a 4 MiB *complete* transfer) as
	// the mute detector is why 967594 sat through three rotations for 13
	// minutes while six other impls on the same box stayed at tip.
	//
	// Applies only to the pipeline HEAD on a peer (lowest-height inflight
	// body). Siblings queued behind an in-progress transfer are waiting
	// on the same connection, not mute. Live 9ccaa90 (2026-09-18T20:33Z):
	// inflight=10 on 5.61.52.150, first-byte at 81ms, then the other 9
	// logged "no-first-byte — rotating" at 16s while that body was still
	// arriving, which cancelled the pipeline the previous commit added.
	FirstByteTimeout = 16 * time.Second

	// TipFirstByteTimeout is the tighter at-tip no-first-byte timeout used
	// when another connected witness peer has already announced the block's
	// height (Cell 1b(a)): rotates off a mute peer in 10s rather than 16s.
	TipFirstByteTimeout = 10 * time.Second

	// TipBackupTimeout is how long an at-tip block download that has already
	// stamped FirstByteAt may stay in flight before we hedge a parallel
	// getdata to another witness peer that already announced the block's
	// height. Prevents a mid-body stall or slow peer from delaying tip
	// connection for BaseStallTimeout (128s) or 256s-512s adaptive backoff.
	TipBackupTimeout = 12 * time.Second

	// MaxStallTimeout caps adaptive per-peer backoff (double on stall).
	MaxStallTimeout = 512 * time.Second

	// MaxRetriesBeforeRotate is how many timeouts before we avoid a peer.
	// 1 = skip the mute peer on the very next getdata (the 967495 stall
	// sat retries=0 for minutes because InFlight resets never incremented
	// RetryCount, so this gate never opened).
	MaxRetriesBeforeRotate = 1

	// ProgressLogInterval is how often to log IBD progress.
	ProgressLogInterval = 10 * time.Second

	// UTXOFlushInterval is how many blocks between UTXO flushes during IBD.
	UTXOFlushInterval = 2000

	// StaleTipCheckInterval is how often to check if our chain tip is stale.
	// Reference: Bitcoin Core STALE_CHECK_INTERVAL (10 minutes)
	StaleTipCheckInterval = 10 * time.Minute

	// StaleTipThreshold is how long without a new block before we consider the tip stale.
	// Reference: Bitcoin Core nPowTargetSpacing * 3 = 30 minutes
	StaleTipThreshold = 30 * time.Minute

	// PeriodicHeaderInterval is how often to send getheaders to a random peer
	// when synced, to discover new blocks missed by inv messages.
	PeriodicHeaderInterval = 5 * time.Minute

	// MaxTipAge is the maximum age of our best block tip before we consider
	// the node still in IBD.  Matches Bitcoin Core's DEFAULT_MAX_TIP_AGE (24h).
	// If the chain tip's block timestamp is older than this, IsIBDActive returns
	// true regardless of block height.
	MaxTipAge = 24 * time.Hour

	// MaxValidationWorkers caps how many concurrent validationWorker
	// goroutines Start() will spawn.  CheckBlockSanity (the main work the
	// validation worker does) is independent per block and CPU-bound, so
	// parallelising it drains validationChan faster and prevents the
	// "validation channel full, dropping unsolicited block" back-pressure
	// regime that caused the 6-minute stall cycle diagnosed in W63.
	// Reference: wave63-2026-04-18/BLOCKBREW-PROFILE.md (validation
	// state-machine stalled; validCh=1024/1024, connCh=1024/1024).
	MaxValidationWorkers = 4

	// MinValidationWorkers is the floor for validation-worker parallelism
	// so even on a 1-core VM we get at least two so the non-blocking
	// connection-channel send path keeps making forward progress under
	// transient connectionChan pressure.
	MinValidationWorkers = 2

	// ConnStatsLogEvery is how many successfully-connected blocks the
	// connectionWorker accumulates before emitting a [W75-CONN] line.
	// Matches the W72-DESER / W75-CONN cadence used in lunarblock so the
	// two logs line up visually at 500-block boundaries during a side-by-
	// side comparison between implementations.
	ConnStatsLogEvery = 500

	// OrphanExpireDriverInterval is how often the main loop fires the
	// orphan expiry sweep (mempool.ExpireOrphans).  Bitcoin Core calls
	// LimitOrphans inside every AddTx; blockbrew approximates that with a
	// once-per-minute timer in cmd/blockbrew/main.go.  This constant is
	// exported so the W103 BUG-22 test can assert the correct interval.
	OrphanExpireDriverInterval = time.Minute
)

// numValidationWorkers returns how many validationWorker goroutines to
// spawn.  The policy is runtime.NumCPU()/2, clamped to
// [MinValidationWorkers, MaxValidationWorkers].  We deliberately do NOT
// use all cores: the connectionWorker must remain the single serialisation
// point for chain extension, and over-parallelising CheckBlockSanity
// would only push back-pressure onto connectionChan sooner.
func numValidationWorkers() int {
	n := runtime.NumCPU() / 2
	if n < MinValidationWorkers {
		n = MinValidationWorkers
	}
	if n > MaxValidationWorkers {
		n = MaxValidationWorkers
	}
	return n
}

// BlockDownloadState tracks the download state of a block.
type BlockDownloadState int

const (
	BlockDownloadPending BlockDownloadState = iota
	BlockDownloadInFlight
	BlockDownloadReceived
	BlockDownloadValidated
	BlockDownloadConnected
)

// blockRequest tracks a pending block download.
type blockRequest struct {
	Hash       wire.Hash256
	Height     int32
	Peer       *Peer
	State      BlockDownloadState
	RequestAt  time.Time
	RetryCount int
	// FailedPeers records peer addresses that responded notfound for this
	// specific block hash.  Populated in HandleNotFound, consulted by
	// requestBlocks to avoid re-asking peers that have already told us they
	// don't have this block.  Without this, blockbrew round-robins back to
	// the same peer, gets the same notfound, and produces millions of log
	// lines of spam (observed haskoin flooding ~50k/min).
	FailedPeers map[string]struct{}
	// NextRetryAt gates re-requests after a stall reset or notfound:
	// requestBlocks skips this entry until the deadline passes. Exponential
	// (2s << StallResets, capped 60s). Without it the stall handler's
	// 30s reset + the 100ms request tick + a peer that GENUINELY lacks the
	// block (capped replay feeder) formed a hot retry loop — observed
	// 1037% CPU for six days on the genesis R4 rig (2026-08-14).
	NextRetryAt time.Time
	// StallResets counts stall-handler resets for this entry (backoff
	// exponent). Deliberately separate from RetryCount, which drives
	// peer rotation. RetryCount is NOT zeroed on a pending-reset:
	// stallRecoveryPlan uses it (with RequestAt) as the tried-and-failed
	// bit, and wiping it made every post-reset pass look never-issued
	// (13 min at 966196 on 2026-09-09).
	StallResets int

	// FastPathFailed latches when fastPathDispatch's disk read failed for
	// this request despite HasBlock=true; requestBlocks then stops
	// diverting it from the network (#73 layer D).
	FastPathFailed bool

	// pipelineBlock is the body last seen for this request at Received or
	// Validated. The stall detector re-injects it into the local pipeline
	// instead of discarding already-validated work back to the download
	// queue (mainnet 2026-09-17: state=3 reset to pending, 1 blk / 3–8 min).
	pipelineBlock *wire.MsgBlock

	// FirstByteAt is when the peer started sending this body (v1: the
	// 24-byte "block" header; v2: a payload long enough to be a block).
	// Zero means we have seen no bytes of the body since getdata — the
	// mute-peer observable. Distinguished from a slow-but-live transfer
	// which stamps this and then takes BaseStallTimeout to finish.
	FirstByteAt time.Time
	// PayloadSize is the advertised block payload length from the message
	// header (0 until first byte). Used for the fetch-rate log line.
	PayloadSize uint32

	// BackupPeers records peer addresses that have already been sent a hedged
	// at-tip backup getdata for this in-flight attempt (TipBackupTimeout).
	BackupPeers  map[string]struct{}
	LastBackupAt time.Time
}

// stallBackoff returns the re-request delay after the nth stall reset:
// 2s, 4s, 8s, 16s, 32s, then capped at 60s.
func stallBackoff(resets int) time.Duration {
	if resets > 5 {
		return 60 * time.Second
	}
	d := time.Duration(2<<uint(resets)) * time.Second
	if d > 60*time.Second {
		return 60 * time.Second
	}
	return d
}

// stallShouldRearm reports whether the stall handler may (re)arm the retry
// backoff for a Pending request. A Pending request whose NextRetryAt is
// still in the future must be left alone: requestBlocks will act the moment
// the armed backoff expires, and resetting it on every stall pass starves
// that gate forever (#73).
// stallRecoveryPlan decides how the stall handler should re-arm a Pending
// request: how long to wait before it may be requested again, and whether that
// wait counts as an escalation.
//
// #75: a request that was NEVER ISSUED — no assigned peer, no retries, nothing
// in flight, never dispatched — has no failed attempt to penalise. Charging it
// the escalating stallBackoff(StallResets) makes the node serve out a growing
// penalty for work it never attempted; observed on mainnet 2026-08-28 as
// ~5m43s per block at the tip, cleared only when a peer sent the block
// unsolicited. Such a request gets the BASE backoff and does not escalate, so
// it is retried promptly on a fresh peer.
//
// A request that WAS dispatched and failed keeps the escalating penalty — that
// is what stops a hot re-request loop against a peer that cannot serve us.
// Dispatch is stamped on RequestAt and is not cleared by stall/eviction
// resets; RetryCount and Peer are additional signals when they have not yet
// been reset. Without RequestAt, both reset sites (StartBlockDownload peer
// eviction and the pending-stall arm) nilled Peer and zeroed RetryCount, so
// every subsequent pass looked never-issued and StallResets froze — 13 min
// at height 966196 on 2026-09-09.
//
// This does not weaken #73: the caller only reaches this decision when no
// backoff is currently ticking (see stallShouldRearm), so the perpetual-re-arm
// starvation that wedged 964241 for 12+ minutes remains impossible.
func stallRecoveryPlan(req *blockRequest, inFlight bool) (time.Duration, bool) {
	neverIssued := req.RetryCount == 0 && req.Peer == nil && !inFlight && req.RequestAt.IsZero()
	if neverIssued {
		return stallBackoff(0), false
	}
	return stallBackoff(req.StallResets), true
}

// releasePeerSlot returns a queue entry to Pending after its owning peer is
// gone (W13 eviction). Peer is cleared so requestBlocks can assign a live
// one. RetryCount is kept: zeroing it made stallRecoveryPlan treat a tried
// request as never-issued.
func releasePeerSlot(req *blockRequest) {
	req.State = BlockDownloadPending
	req.Peer = nil
	req.FirstByteAt = time.Time{}
	req.PayloadSize = 0
	req.BackupPeers = nil
	req.LastBackupAt = time.Time{}
}

func (req *blockRequest) noteFailedPeer(addr string) {
	if req == nil || addr == "" {
		return
	}
	if req.FailedPeers == nil {
		req.FailedPeers = make(map[string]struct{})
	}
	req.FailedPeers[addr] = struct{}{}
}

// applyPendingStallRecovery re-arms a Pending request the stall detector
// has decided is not downloading. Peer is cleared so any live peer may
// take the slot; RetryCount is not. Tests drive this helper to reach the
// same escalation branch the production stall handler uses.
func applyPendingStallRecovery(req *blockRequest, now time.Time, inFlight bool) (time.Duration, bool) {
	backoff, escalate := stallRecoveryPlan(req, inFlight)
	req.Peer = nil
	req.NextRetryAt = now.Add(backoff)
	if escalate {
		req.StallResets++
	}
	return backoff, escalate
}

func stallShouldRearm(req *blockRequest, now time.Time) bool {
	if req.State != BlockDownloadPending {
		return true
	}
	return req.NextRetryAt.IsZero() || !now.Before(req.NextRetryAt)
}

// applyStallRecovery is the stall detector's per-request action at nextHeight.
// Must be called with sm.mu held. Non-blocking channel sends only.
//
// Pending: re-arm (or leave an existing backoff to expire).
// InFlight: a download in progress. Do NOT abort it just because nextHeight
// has not advanced — that was the 967495 stall: a near-max block's getdata
// was cancelled every 10s (`stuck in state 1, resetting to pending`),
// RetryCount never incremented (retries=0), and a 60s backoff left
// peer=false, inflight=0 while 8 peers were connected. Leave requests
// still inside getStallTimeout; once the request itself is stale,
// increment RetryCount, keep Peer so requestBlocks skips it, and retry
// immediately (no self-penalty). checkStaleRequests does the same on its
// 1s ticker; whichever fires first wins and the other is a no-op.
// Received/Validated: already downloaded. Core connects a block that passed
// validation on the same path that accepted it (ActivateBestChain); it does
// not re-queue that block for getdata. Resetting these states was the
// 2026-09-17 mainnet crawl: each HOL reached Validated, the stall detector
// threw it back to Pending (and the next 16 pipeline entries with it), and
// catch-up crawled at ~1 block per 3–8 min.
func (sm *SyncManager) applyStallRecovery(req *blockRequest, now time.Time) {
	if req == nil {
		return
	}
	_, inFlight := sm.inflight[req.Hash]
	if req.State == BlockDownloadPending && !stallShouldRearm(req, now) {
		log.Printf("sync: block %d stalled, backoff already armed (%s left) — waiting it out",
			req.Height, req.NextRetryAt.Sub(now).Round(time.Second))
		return
	}
	if req.State == BlockDownloadPending {
		// Mute-timeout rotation is in progress: Peer is the skip hint
		// requestBlocks uses once RetryCount >= MaxRetriesBeforeRotate, and
		// NextRetryAt is zero so the 100ms request tick may fire.
		// applyPendingStallRecovery would nil Peer ("clearing peer
		// restriction") and arm stallBackoff — live 967558 sat
		// inflight=0, peer=true, retries=3 for 10+ minutes on a 1.69 MB
		// body, then re-selected the mute peer. Leave the skip hint.
		if req.Peer != nil && req.RetryCount >= MaxRetriesBeforeRotate {
			log.Printf("sync: block %d pending rotation off %s (retries=%d) — leaving skip hint, not arming backoff",
				req.Height, req.Peer.Address(), req.RetryCount)
			return
		}
		backoff, escalate := applyPendingStallRecovery(req, now, inFlight)
		log.Printf("sync: block %d is pending but not downloading, clearing peer restriction (backoff %s, escalate=%v)",
			req.Height, backoff, escalate)
		delete(sm.inflight, req.Hash)
		return
	}
	if req.State == BlockDownloadReceived || req.State == BlockDownloadValidated {
		// Already in the local pipeline. Re-inject the body so a lost
		// wakeup (Validated but not in connectionWorker's pending map)
		// recovers without a getdata round-trip. Never assign Pending:
		// that was the 2026-09-17 crawl (state=3 → pending → 60s backoff).
		sm.nudgeStalledPipeline(req)
		return
	}
	if req.State == BlockDownloadConnected {
		return
	}
	// InFlight (and any unknown non-terminal download state).
	timeout := sm.requestTimeout(req)
	if now.Sub(req.RequestAt) <= timeout {
		peerAddr := ""
		if req.Peer != nil {
			peerAddr = req.Peer.Address()
		}
		log.Printf("sync: block %d in flight from %s for %s (timeout %s) — leaving it to finish",
			req.Height, peerAddr, now.Sub(req.RequestAt).Round(time.Second), timeout)
		return
	}
	log.Printf("sync: block %d in-flight timed out after %s, rotating peer (retries %d→%d)",
		req.Height, now.Sub(req.RequestAt).Round(time.Second), req.RetryCount, req.RetryCount+1)
	if req.FirstByteAt.IsZero() && sm.isPeerPipelineHeadLocked(req) {
		sm.rotateMutePeerPipelineLocked(req)
		return
	}
	sm.rotateTimedOutRequest(req)
}

// rotateTimedOutRequest returns an InFlight request to Pending so
// requestBlocks can pick another peer. The mute skip-hint (Peer) is kept.
// A peer that sent no first byte is recorded in FailedPeers so we do not
// cycle back to it after the next peer also times out (live 967594: three
// rotations, the third waited ~6 min because increaseStallTimeout had
// doubled the mute peer's window). Mid-body slowness still backs off.
// Caller MUST hold sm.mu.
func (sm *SyncManager) rotateTimedOutRequest(req *blockRequest) {
	if req == nil {
		return
	}
	mute := req.FirstByteAt.IsZero()
	if req.Peer != nil {
		req.noteFailedPeer(req.Peer.Address())
		if !mute {
			sm.increaseStallTimeout(req.Peer)
		}
	}
	peer := req.Peer
	req.State = BlockDownloadPending
	req.RetryCount++
	req.NextRetryAt = time.Time{}
	req.FirstByteAt = time.Time{}
	req.PayloadSize = 0
	req.BackupPeers = nil
	req.LastBackupAt = time.Time{}
	delete(sm.inflight, req.Hash)
	sm.armPeerPipelineHeadLocked(peer)
}

// isPeerPipelineHeadLocked reports whether req is the lowest-height
// inflight body on its peer. Bitcoin P2P is one-message-at-a-time per
// connection: later getdata wait behind the head, they are not mute.
// Caller MUST hold sm.mu.
func (sm *SyncManager) isPeerPipelineHeadLocked(req *blockRequest) bool {
	if req == nil || req.Peer == nil {
		return true
	}
	for _, other := range sm.inflight {
		if other == nil || other == req || other.Peer != req.Peer {
			continue
		}
		if other.Height < req.Height {
			return false
		}
	}
	return true
}

// armPeerPipelineHeadLocked restarts the mute-clock on the new pipeline
// head after an inflight body on this peer leaves (completed or rotated).
// Without this, a sibling whose getdata was sent 50s ago becomes head
// and immediately trips FirstByteTimeout. Caller MUST hold sm.mu.
func (sm *SyncManager) armPeerPipelineHeadLocked(peer *Peer) {
	if peer == nil {
		return
	}
	var head *blockRequest
	for _, req := range sm.inflight {
		if req == nil || req.Peer != peer {
			continue
		}
		if head == nil || req.Height < head.Height {
			head = req
		}
	}
	if head == nil || !head.FirstByteAt.IsZero() {
		return
	}
	head.RequestAt = time.Now()
}

// rotateMutePeerPipelineLocked rotates every inflight body on a peer
// whose pipeline head sent no first byte. Siblings will never see bytes
// from a mute connection either; leaving them inflight with the non-head
// 24h clock would pin them for a day. Caller MUST hold sm.mu.
func (sm *SyncManager) rotateMutePeerPipelineLocked(head *blockRequest) int {
	if head == nil {
		return 0
	}
	peer := head.Peer
	type sib struct {
		req  *blockRequest
		wait time.Duration
	}
	var siblings []sib
	if peer != nil {
		for _, req := range sm.inflight {
			if req == nil || req == head || req.Peer != peer {
				continue
			}
			wait := time.Duration(0)
			if !req.RequestAt.IsZero() {
				wait = time.Since(req.RequestAt)
			}
			siblings = append(siblings, sib{req: req, wait: wait})
		}
	}
	n := 0
	sm.rotateTimedOutRequest(head)
	n++
	for _, s := range siblings {
		if _, still := sm.inflight[s.req.Hash]; !still {
			continue
		}
		if s.req.FirstByteAt.IsZero() {
			addr := ""
			if peer != nil {
				addr = peer.Address()
			}
			log.Printf("sync: fetch no-first-byte height=%d peer=%s wait=%s ttfb-timeout=%s — rotating",
				s.req.Height, addr, s.wait.Round(time.Millisecond), FirstByteTimeout)
		}
		sm.rotateTimedOutRequest(s.req)
		n++
	}
	return n
}

// nudgeStalledPipeline re-injects a Received/Validated request into the
// local pipeline. Non-blocking: if the destination channel is full the
// body stays on req.pipelineBlock for the next stall pass.
// Must be called with sm.mu held.
func (sm *SyncManager) nudgeStalledPipeline(req *blockRequest) {
	if req == nil {
		return
	}
	block := req.pipelineBlock
	if block == nil {
		log.Printf("sync: stall at height %d state=%d: no body to re-inject — leaving in place, not resetting to pending",
			req.Height, req.State)
		return
	}
	bwr := &blockWithRequest{block: block, req: req}
	switch req.State {
	case BlockDownloadValidated:
		select {
		case sm.connectionChan <- bwr:
			log.Printf("sync: block %d is validated; nudging connect path (not re-downloading)", req.Height)
		default:
			log.Printf("sync: block %d is validated; connectionChan full — leaving in place (not resetting to pending)", req.Height)
		}
	case BlockDownloadReceived:
		select {
		case sm.validationChan <- bwr:
			log.Printf("sync: block %d is received; nudging validation path (not re-downloading)", req.Height)
		default:
			log.Printf("sync: block %d is received; validationChan full — leaving in place (not resetting to pending)", req.Height)
		}
	}
}

// applyNearbyStallReset resets stuck DOWNLOAD slots in (nh, nh+16].
// Only InFlight is eligible: Received/Validated are local-pipeline states
// and must not be thrown back to the download queue. The old "any
// non-Pending" window wiped the next 16 already-validated blocks on every
// HOL stall and is why catch-up went one block at a time.
func applyNearbyStallReset(queue []*blockRequest, nh int32, inflight map[wire.Hash256]*blockRequest) {
	resetWindow := int32(16)
	now := time.Now()
	for _, req := range queue {
		if req.Height > nh && req.Height <= nh+resetWindow && req.State == BlockDownloadInFlight {
			// Same young-download protection as applyStallRecovery: a
			// pipelined body still inside BaseStallTimeout is not stuck.
			if now.Sub(req.RequestAt) <= BaseStallTimeout {
				continue
			}
			req.State = BlockDownloadPending
			req.Peer = nil
			req.FirstByteAt = time.Time{}
			req.PayloadSize = 0
			req.BackupPeers = nil
			req.LastBackupAt = time.Time{}
			delete(inflight, req.Hash)
		}
	}
}

// blockWithRequest pairs a received block with its request metadata.
type blockWithRequest struct {
	block *wire.MsgBlock
	req   *blockRequest
	// from is the peer that delivered this body over the wire (nil for a body
	// re-read from local disk). It is the peer punished if the block turns out
	// to be consensus-invalid — Core's mapBlockSource. req.Peer is not enough:
	// it is cleared on requeue and is never set for an unsolicited block.
	from *Peer
}

// SyncManager coordinates header and block synchronization with peers.
type SyncManager struct {
	mu            sync.RWMutex
	chainParams   *consensus.ChainParams
	headerIndex   *consensus.HeaderIndex
	chainDB       *storage.ChainDB
	peerMgr       *PeerManager
	syncPeer      *Peer // Current peer we're syncing headers from
	headersSynced bool  // Whether we've caught up with headers
	quit          chan struct{}
	wg            sync.WaitGroup

	// Callbacks for external integration
	onSyncComplete   func()                                   // Called when header sync completes
	onBlockConnected func(block *wire.MsgBlock, height int32) // Called after block connected

	// Block download state
	blockQueue     []*blockRequest // Ordered list of blocks to download
	inflight       map[wire.Hash256]*blockRequest
	downloadWindow int   // Max concurrent downloads
	nextHeight     int32 // Next height to connect

	// IBD pipeline channels
	validationChan chan *blockWithRequest
	connectionChan chan *blockWithRequest

	// Peer stall tracking (adaptive timeout)
	peerStallTimeout map[string]time.Duration

	// Chain manager for block connection
	chainMgr ChainConnector

	// IBD state
	//
	// ibdActive is accessed lock-free via atomic operations so that RPC
	// readers (IsIBDActive) don't contend with sm.mu, which is held as a
	// write lock for long intervals during header/block processing. Go's
	// sync.RWMutex has writer preference, so a naive RLock-guarded read
	// starves the RPC goroutine indefinitely during IBD. See L1-7b.
	//
	// Semantics match Bitcoin Core's m_cached_is_ibd (validation.h):
	// the flag starts true and is latched to false (never back to true)
	// once the chain tip has a timestamp within MaxTipAge of wall-clock
	// time.  This means header sync is correctly reported as IBD, not
	// just block download.  See updateIBDStatus().
	ibdActive atomic.Bool // True while in IBD (header sync OR block download)
	// blockDownloadLoopRunning guards the single blockDownloadLoop goroutine.
	// StartBlockDownload can legitimately re-enter (drain/rebuild branch, peer
	// churn, periodic getheaders) and used to `go sm.blockDownloadLoop()`
	// unconditionally — but the existing loop only exits on quit or a drained
	// queue, so a rebuild spawned a SECOND loop while the first was still
	// alive. Each leaked loop carries its own request/stale/stall tickers:
	// duplicated getdata traffic, duplicated stall handling, and N× CPU.
	// Observed 2026-07-16..19 on genesis-blockbrew (GEN-BREW-665671): 207% CPU
	// and 733k identical "stall ... NOT IN QUEUE" lines logged MICROSECONDS
	// apart — the signature of many goroutines ticking together, not one loop
	// spinning. CompareAndSwap admits exactly one; the loop clears it on exit.
	blockDownloadLoopRunning atomic.Bool
	// Wedge escalation bookkeeping for the stall detector's "block NOT IN
	// QUEUE" branch (GEN-BREW-665671). Guarded by sm.mu like the rest of the
	// stall-check state.
	lastWedgeHeight int32
	wedgeStallCount int
	peerRoundIdx    int // Round-robin index for peer selection

	// Stale tip detection (Bitcoin Core: CheckForStaleTipAndEvictPeers)
	lastTipUpdate     time.Time // When our chain tip last advanced
	nextStaleTipCheck time.Time // When to next check for stale tip

	// lastRequeueLog holds the UnixNano timestamp of the last
	// "connection channel saturated, re-queued" message so
	// requeueForRedownload can rate-limit logging when
	// validationWorkers' non-blocking connectionChan sends fall back
	// under sustained back-pressure.  Accessed via atomic to avoid
	// contention between parallel validationWorkers.  W64 thread A.
	lastRequeueLog atomic.Int64

	// W75 instrumentation — per-block ConnectBlock latency window,
	// accumulated inside connectionWorker's goroutine.  All reads and
	// writes happen from that single goroutine (retry-ticker and
	// channel-receive branches both run inside the same for-select),
	// so no atomics or lock are needed.  Emitted as a [W75-CONN] log
	// line every connStatsLogEvery blocks.  connCh saturates at
	// 1024/1024 with observed IBD rate ≈ 290 blk/hr → per-block ceiling
	// around 12 s.  This probe attributes that to ConnectBlock wall
	// time so we can decide whether the lever is UTXO cache, RocksDB
	// batch flush, script validation, or lock contention.
	connStatsN        int64 // blocks in current window
	connStatsTotalNs  int64 // summed ConnectBlock latency (ns)
	connStatsMaxNs    int64 // max ConnectBlock latency in window (ns)
	connStatsTotalTxs int64 // summed tx count across window
	connStatsLifetime int64 // cumulative count since process start

	// chainstateCorrupted latches when connectPendingBlocks hits a
	// genuine validation failure during IBD (presumed chainstate
	// corruption per BUG-REPORT.md).  Once set, the connect loop early-
	// exits without re-running ConnectBlock, so the corruption notice is
	// printed at most once per retry tick (not 50k times/min like the
	// pre-fix skip-and-loop path).  Cleared only by process restart.
	chainstateCorrupted   atomic.Bool
	lastCorruptionWarning atomic.Int64 // unix nanos

	// Snapshot pre-base header backfill (see consensus.HeaderIndex.
	// AddBackfillHeaders). backfillReqAt is when the last backfill getheaders
	// was sent; guarded by mu.
	backfillReqAt time.Time
	backfillPeer  string // address the last backfill request went to; guarded by mu

	// pruner, when non-nil and configured with a target, is used by
	// HandleGetData to reject pre-prune-horizon block requests with a
	// `notfound` reply (BIP-159 peer-served-blocks gate).
	pruner *storage.Pruner

	// unconnectingAskedAt is, per peer address, when the last
	// getheaders answering an unconnecting headers message was sent.
	// Cleared when the peer's headers connect or come back empty.
	// Protected by `mu`. Core: Peer::m_last_getheaders_timestamp.
	unconnectingAskedAt map[string]time.Time

	// peerHeadersSync tracks the per-peer HeadersSyncState for the
	// PRESYNC/REDOWNLOAD pipeline (Bitcoin Core headerssync.cpp, Core 24+).
	// A state is created when we start syncing headers with a peer whose
	// chain work is below nMinimumChainWork, and destroyed when the sync
	// completes, fails, or the peer disconnects.  Protected by mu.
	peerHeadersSync map[string]*HeadersSyncState

	// mempool is the tx source the sync manager uses to participate in the
	// inv->getdata->tx relay loop: membership tests (avoid re-requesting a tx
	// we already have) on the REQUEST side, and full-tx lookup on the SERVE
	// side of HandleGetData.  nil disables both tx-relay paths (tests, or
	// nodes wired without a mempool).
	mempool MempoolTxSource

	// txInflight is the minimal request-dedup set for transactions we have
	// getdata-requested but not yet received.  Keyed by the announced hash
	// (wtxid for wtxid-relay peers, txid for legacy peers) so the same tx is
	// not re-requested from every peer that announces it.  Modelled on the
	// block `inflight` map above; entries expire after txInflightExpiry so a
	// dropped/never-served tx does not pin the slot forever (Core's
	// TxRequestTracker expiry).  Protected by txInflightMu (NOT sm.mu) so tx
	// inv handling never contends with header/block sync or getpeerinfo RPCs.
	txInflightMu sync.Mutex
	txInflight   map[wire.Hash256]time.Time

	// ttfbSamples are first-byte observations used to tell "this peer
	// is slow" from "we asked while another body was still on the
	// wire". Pipeline-head samples are peer latency; non-head samples
	// include our own pipeline delay. Compact-block false stamps are
	// dropped by retractNonBlockFirstByte. Guarded by sm.mu.
	ttfbSamples   []ttfbSample
	ttfbRetracted int
	lastTtfbDist  time.Time

	// blockAnnouncer is the first peer that sent us each newly-added header
	// in an announcement-sized headers message (≤ MaxBlocksPerPeer). The
	// body is requested from it first, as Core's HeadersDirectFetchBlocks
	// sends the getdata to the peer that delivered the headers. Bounded
	// by maxBlockAnnouncers; entries are dropped when the body arrives.
	// Guarded by sm.mu.
	blockAnnouncer map[wire.Hash256]*Peer
}

// maxBlockAnnouncers bounds blockAnnouncer. At tip one block arrives every
// ~10 minutes; the map is cleared wholesale if bodies never arrive.
const maxBlockAnnouncers = 256

// noteBlockAnnouncerLocked records peer as the announcer of hash unless
// another peer announced it first. Caller holds sm.mu.
func (sm *SyncManager) noteBlockAnnouncerLocked(hash wire.Hash256, peer *Peer) {
	if peer == nil {
		return
	}
	if sm.blockAnnouncer == nil || len(sm.blockAnnouncer) >= maxBlockAnnouncers {
		sm.blockAnnouncer = make(map[wire.Hash256]*Peer)
	}
	if _, ok := sm.blockAnnouncer[hash]; !ok {
		sm.blockAnnouncer[hash] = peer
	}
}

// MempoolTxSource is the minimal mempool interface the sync manager needs to
// take part in transaction relay.  internal/mempool.Mempool satisfies it via
// HasTransaction / GetTransaction / GetTxByWTxid.  The interface is declared
// here (rather than importing mempool) to avoid an import cycle between the
// p2p and mempool packages and to keep HandleInv/HandleGetData unit-testable
// with a stub.
type MempoolTxSource interface {
	// HasTransaction reports whether a tx with the given txid is in the pool.
	HasTransaction(txid wire.Hash256) bool
	// GetTransaction returns the pool tx with the given txid, or nil.
	GetTransaction(txid wire.Hash256) *wire.MsgTx
	// GetTxByWTxid returns the pool tx with the given witness txid, or nil.
	GetTxByWTxid(wtxid wire.Hash256) *wire.MsgTx
}

// txInflightExpiry bounds how long a getdata-requested tx stays in the
// txInflight dedup set before it may be re-requested.  Mirrors the spirit of
// Bitcoin Core's TxRequestTracker per-request expiry (GETDATA_TX_INTERVAL):
// if the announcer never serves the tx, the slot is reclaimed and another
// announcer's inv can trigger a fresh request.
const txInflightExpiry = 60 * time.Second

// ChainConnector is the interface for connecting blocks to the chain.
// This allows the sync manager to work with any chain manager implementation.
// chainWriterGate takes the chain manager's external-writer gate for one
// connect (consensus.ChainManager.ExternalWriter): while a dumptxoutset
// rollback holds the chain rewound, the connect loop waits instead of
// connecting over the rewound chainstate (Core: NetworkDisable around
// TemporaryRollback, rpc/blockchain.cpp dumptxoutset). Connectors without a
// gate (test mocks) get a no-op.
func (sm *SyncManager) chainWriterGate() func() {
	if g, ok := sm.chainMgr.(interface{ ExternalWriter() func() }); ok {
		return g.ExternalWriter()
	}
	return func() {}
}

type ChainConnector interface {
	// ConnectBlock validates and connects a block to the active chain.
	ConnectBlock(block *wire.MsgBlock) error
	// AdoptAppliedBlock advances the tip over a block whose UTXO effects are
	// already in the persisted set (marker-lag repair; see
	// consensus.ChainManager.AdoptAppliedBlock).
	AdoptAppliedBlock(block *wire.MsgBlock) error
	// AdoptIfAlreadyFlushed advances the tip over a block the DURABLE coins
	// marker proves the persisted UTXO set already reflects, without touching
	// the set, and reports whether it did. A pure no-op whenever that is not
	// provable. Asked BEFORE ConnectBlock so the connect loop never re-applies
	// a block the set already holds — see
	// consensus.ChainManager.AdoptIfAlreadyFlushed.
	AdoptIfAlreadyFlushed(block *wire.MsgBlock) (bool, error)
	// ProcessSubmittedBlock connects a block via the side-branch-aware path:
	// it extends the active tip (fast ConnectBlock path) when the block's
	// parent IS the tip, reorgs when the block is a heavier side branch, and
	// STORES the block returning consensus.ErrSideBranchAccepted when it is an
	// equal/less-work side branch. Used by the post-IBD competing-fork connect
	// path so fork bodies arriving bottom-up are stored (not rejected) until a
	// heavier fork tip drives ReorgTo. Caller contract: the header is already in
	// the index and the body is already persisted on disk (both guaranteed by
	// the headers-first download path before the block reaches the connect loop).
	// Mirrors the RPC submitblock path (rpc/methods.go) and Bitcoin Core's
	// AcceptBlock/ActivateBestChain split (validation.cpp).
	ProcessSubmittedBlock(block *wire.MsgBlock) error
	// BestBlock returns the current chain tip hash and height.
	BestBlock() (wire.Hash256, int32)
	// BestBlockNode returns the BlockNode for the current chain tip via
	// an atomic cache.  Used by updateIBDStatus to read the tip timestamp
	// without holding any lock.
	BestBlockNode() *consensus.BlockNode
	// ReloadChainState re-resolves the chain tip and assume-valid height
	// from the database after the header index has been populated.
	ReloadChainState()
	// HasPendingRecovery reports whether the chain manager is holding a
	// saved chain tip that hasn't yet been reconciled with the header
	// index.  Polled (lock-free) after each header batch so we can
	// invoke ReloadChainState as soon as the saved tip becomes reachable,
	// instead of waiting for OnSyncComplete which may never fire on a
	// long chain where every batch is a full MaxHeadersPerRequest.
	// (See W17 chainmgr-startup recovery fix.)
	HasPendingRecovery() bool
	// IsIBD reports whether the node is in Initial Block Download mode.
	// Sync uses this to soften misbehavior penalties during catch-up so a
	// transient header-ambiguity burst can't drain the outbound peer pool
	// (W15 root-cause fix).
	IsIBD() bool
	// IsPruning reports whether the node prunes block/undo data (-prune=N,
	// N>0). The fork-aware download descent uses it to decide whether the
	// MaxReorgDepth cap applies: an archive node follows the most-work chain
	// to any depth (Core-parity, no cap on a genuine below-tip reorg); a
	// pruned node keeps the cap (a reorg past its retained undo window is
	// un-appliable). Mirrors ChainManager.ReorgTo's pruning gate.
	IsPruning() bool
}

// SyncManagerConfig configures the sync manager.
type SyncManagerConfig struct {
	ChainParams      *consensus.ChainParams
	HeaderIndex      *consensus.HeaderIndex
	ChainDB          *storage.ChainDB
	PeerManager      *PeerManager
	ChainManager     ChainConnector
	OnSyncComplete   func()
	OnBlockConnected func(block *wire.MsgBlock, height int32) // Called after a block is connected
	DownloadWindow   int                                      // Max concurrent block downloads (default: 1024)
	// Pruner is the auto-prune subsystem.  When non-nil and the configured
	// target is non-zero, BIP-159 NODE_NETWORK_LIMITED is advertised and
	// HandleGetData rejects requests below the recent-288 keep window with
	// a `notfound` reply (Core net_processing.cpp behaviour).
	Pruner *storage.Pruner
	// Mempool is the tx source used for the inv->getdata->tx relay loop
	// (request unknown announced txs; serve requested txs).  Optional: when
	// nil both tx-relay paths are disabled.  internal/mempool.Mempool
	// satisfies MempoolTxSource.
	Mempool MempoolTxSource
}

// NewSyncManager creates a new sync manager.
func NewSyncManager(config SyncManagerConfig) *SyncManager {
	downloadWindow := config.DownloadWindow
	if downloadWindow <= 0 {
		downloadWindow = DefaultDownloadWindow
	}
	// W67d: clamp the download window to MaxPendingBlocks so the
	// connection worker's pending-map eviction never throws away blocks
	// that are still in flight. Violating this invariant produces a
	// cursor-skip stall (same shape as lunarblock's W65 bug).
	if downloadWindow > MaxPendingBlocks {
		log.Printf("sync: clamping configured DownloadWindow %d to MaxPendingBlocks %d "+
			"to preserve pending-map invariant", downloadWindow, MaxPendingBlocks)
		downloadWindow = MaxPendingBlocks
	}

	now := time.Now()
	sm := &SyncManager{
		chainParams:         config.ChainParams,
		headerIndex:         config.HeaderIndex,
		chainDB:             config.ChainDB,
		peerMgr:             config.PeerManager,
		quit:                make(chan struct{}),
		onSyncComplete:      config.OnSyncComplete,
		onBlockConnected:    config.OnBlockConnected,
		inflight:            make(map[wire.Hash256]*blockRequest),
		downloadWindow:      downloadWindow,
		validationChan:      make(chan *blockWithRequest, downloadWindow),
		connectionChan:      make(chan *blockWithRequest, downloadWindow),
		peerStallTimeout:    make(map[string]time.Duration),
		chainMgr:            config.ChainManager,
		lastTipUpdate:       now,
		nextStaleTipCheck:   now.Add(StaleTipCheckInterval),
		pruner:              config.Pruner,
		mempool:             config.Mempool,
		txInflight:          make(map[wire.Hash256]time.Time),
		unconnectingAskedAt: make(map[string]time.Time),
		peerHeadersSync:     make(map[string]*HeadersSyncState),
	}
	// IBD starts true from the moment the sync manager is created; it is
	// only latched to false by updateIBDStatus() once the chain tip is
	// recent.  This matches Bitcoin Core's m_cached_is_ibd{true} initial
	// value in validation.h.
	sm.ibdActive.Store(true)
	return sm
}

// SetPeerManager sets or updates the peer manager reference.
// This is needed to break the circular dependency between SyncManager and PeerManager
// during initialization: SyncManager needs PeerManager for block downloads, and
// PeerManager needs SyncManager's listeners for message handling.
func (sm *SyncManager) SetPeerManager(pm *PeerManager) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.peerMgr = pm
}

// Start begins the sync process.
func (sm *SyncManager) Start() {
	// Initialize nextHeight from the current chain tip so that unsolicited
	// blocks received before IBD starts are connected at the right height.
	if sm.chainMgr != nil {
		_, tipHeight := sm.chainMgr.BestBlock()
		sm.nextHeight = tipHeight + 1
	}

	sm.wg.Add(1)
	go sm.syncHandler()

	// Start IBD pipeline workers.
	//
	// W64 (thread A) — validationWorker is now parallelised: CheckBlockSanity
	// is independent per block, so running N of them drains validationChan
	// fast enough to prevent the 6-min "validation channel full, dropping
	// unsolicited block" stall cycle diagnosed in W63.  connectionWorker
	// remains a single goroutine because ConnectBlock must be ordered and
	// must own the chain-extension critical section.  Combined with the
	// non-blocking send to connectionChan inside validationWorker (which
	// falls back to re-queueing the block for re-download rather than
	// parking the goroutine), this breaks the pipeline deadlock.
	// Reference: wave63-2026-04-18/BLOCKBREW-PROFILE.md.
	nVal := numValidationWorkers()
	sm.wg.Add(2 + nVal)
	for i := 0; i < nVal; i++ {
		go sm.validationWorker()
	}
	go sm.connectionWorker()
	go sm.progressLogger()
}

// Stop halts synchronization.
func (sm *SyncManager) Stop() {
	close(sm.quit)
	sm.wg.Wait()
}

// syncHandler is the main sync loop.
func (sm *SyncManager) syncHandler() {
	defer sm.wg.Done()

	// Wait a bit for peers to connect
	select {
	case <-time.After(5 * time.Second):
	case <-sm.quit:
		return
	}

	// Start header synchronization
	sm.startHeaderSync()

	// Periodically check if we need to restart sync
	ticker := time.NewTicker(SyncRetryInterval)
	defer ticker.Stop()

	// Stale tip check timer — runs every 60s to detect stuck sync
	staleTipTicker := time.NewTicker(60 * time.Second)
	defer staleTipTicker.Stop()

	for {
		select {
		case <-ticker.C:
			sm.syncTick(time.Now())

		case <-staleTipTicker.C:
			sm.checkStaleTip()

		case <-sm.quit:
			return
		}
	}
}

// syncTick is one SyncRetryInterval pass of the sync loop.
func (sm *SyncManager) syncTick(now time.Time) {
	sm.mu.Lock()
	sm.expireUnconnectingAsksLocked(now)
	synced := sm.headersSynced
	syncPeer := sm.syncPeer
	sm.maybeRequestBackfillLocked(nil, false)
	sm.mu.Unlock()

	if !synced && syncPeer == nil {
		// Not yet synced — try to start header sync
		sm.startHeaderSync()
	} else if synced {
		// Already synced — send periodic getheaders to discover
		// new blocks.  This catches blocks missed by inv messages.
		// Reference: Bitcoin Core SendMessages() periodic header fetch.
		sm.sendPeriodicGetHeaders()
	}
}

// expireUnconnectingAsksLocked handles getheaders sent for an unconnecting
// headers message that got no connecting (or empty) reply within
// HeadersResponseTime — the peer never answered, or answered with more
// unconnecting headers, which the in-flight throttle does not re-ask for.
//
// During initial sync the sync peer holds the only header-sync slot
// (HandleHeaders drops other peers' headers), so leaving it there would stall
// IBD. Core bounds this with m_headers_sync_timeout (net_processing.cpp
// SendMessages): disconnect the sync peer when another peer could be used,
// otherwise reset so headers are requested again. Same here: when another
// connected peer is ahead of the header tip the sync peer is disconnected (no
// misbehaviour — a slow or confused peer is not malicious) and syncTick
// starts sync with that peer. Otherwise it is asked again: a peer at or below
// the tip cannot take over (selectSyncPeer would pick nobody or mark headers
// synced), and a snapshot backfill riding the connection keeps going.
// Caller must hold sm.mu.
func (sm *SyncManager) expireUnconnectingAsksLocked(now time.Time) {
	for addr, asked := range sm.unconnectingAskedAt {
		if now.Sub(asked) <= HeadersResponseTime {
			continue
		}
		delete(sm.unconnectingAskedAt, addr)
		// At tip the periodic getheaders already re-asks every peer.
		sp := sm.syncPeer
		if sm.headersSynced || sp == nil || sp.Address() != addr {
			continue
		}
		if sm.hasOtherPeerAheadLocked(sp) {
			log.Printf("sync: no connecting headers from sync peer %s within %v, disconnecting to sync from another peer",
				addr, HeadersResponseTime)
			sp.DisconnectAsync()
			sm.syncPeer = nil
			continue
		}
		if len(sm.peerHeadersSync) > 0 {
			continue
		}
		log.Printf("sync: no connecting headers from sync peer %s within %v, re-requesting headers",
			addr, HeadersResponseTime)
		sm.sendGetHeaders(sp, sm.headerIndex.BestTip().BuildLocator())
		sm.unconnectingAskedAt[addr] = now
	}
}

// hasOtherPeerAheadLocked reports whether a connected peer other than p has a
// start height above the header tip, i.e. one selectSyncPeer would pick.
// Caller must hold sm.mu.
func (sm *SyncManager) hasOtherPeerAheadLocked(p *Peer) bool {
	if sm.peerMgr == nil {
		return false
	}
	tip := sm.headerIndex.BestHeight()
	for _, q := range sm.peerMgr.ConnectedPeers() {
		if q != p && q.StartHeight() > tip {
			return true
		}
	}
	return false
}

// checkHeadersPoW is Core's CheckHeadersPoW (net_processing.cpp): every
// header meets its own nBits target and each builds on the one before it.
func checkHeadersPoW(headers []wire.BlockHeader, powLimit *big.Int) error {
	for i := range headers {
		if err := consensus.CheckProofOfWork(headers[i].BlockHash(), headers[i].Bits, powLimit); err != nil {
			return fmt.Errorf("header %d: %w", i, err)
		}
		if i > 0 && headers[i].PrevBlock != headers[i-1].BlockHash() {
			return fmt.Errorf("non-continuous headers at index %d", i)
		}
	}
	return nil
}

// startHeaderSync begins downloading headers from the best peer.
func (sm *SyncManager) startHeaderSync() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Already synced
	if sm.headersSynced {
		return
	}

	// Don't (re)start header sync while a PRESYNC/REDOWNLOAD pipeline is already
	// active. A periodic sync-ticker / retry call mid-pipeline would otherwise
	// delete the live HeadersSyncState (below, line ~503) and start a fresh
	// presync rooted at the current — and, with the addPipelineHeaders fix,
	// advancing — header-index tip, whose getheaders reply collides with the
	// in-flight redownload stream → false "non-continuous" abort + self-
	// disconnect (the genesis-IBD wedge). The active pipeline drives itself to
	// completion via HandleHeaders/NextLocator. Legitimate restarts (initial
	// sync, or after a pipeline failure) reach here with peerHeadersSync already
	// empty (the failure path deletes it first), so they are not blocked.
	if len(sm.peerHeadersSync) > 0 {
		return
	}

	// Select best peer
	syncPeer := sm.selectSyncPeer()
	if syncPeer == nil {
		log.Printf("sync: no peers available for header sync")
		return
	}

	sm.syncPeer = syncPeer
	log.Printf("sync: starting header sync with %s (height %d)", syncPeer.Address(), syncPeer.StartHeight())

	addr := syncPeer.Address()

	// Determine whether we need the PRESYNC/REDOWNLOAD pipeline.
	// We use it when our current chain tip has less work than nMinimumChainWork,
	// meaning we cannot yet trust that the peer's chain is legitimate.
	// This matches Bitcoin Core net_processing.cpp::ProcessHeadersMessage:
	// "if we're in initial headers sync and the peer's chain doesn't have enough
	//  work, start the headerssync process."
	if sm.needsHeadersSync() {
		chainStart := sm.headerIndex.BestTip()
		minWork := sm.computeMinimumRequiredWork()
		delete(sm.peerHeadersSync, addr) // clear any stale state
		sm.peerHeadersSync[addr] = NewHeadersSyncState(addr, sm.chainParams, chainStart, minWork)
		log.Printf("sync: starting PRESYNC pipeline with %s (tip_work < min_work)", addr)
	}

	// Build locator from our current best tip
	locator := sm.headerIndex.BestTip().BuildLocator()

	// Send getheaders request
	sm.sendGetHeaders(syncPeer, locator)

	// Snapshot boot: fetch the pre-base header chain alongside.
	sm.maybeRequestBackfillLocked(syncPeer, false)
}

// needsHeadersSync returns true if our current chain tip has less work than
// nMinimumChainWork, meaning we should use the PRESYNC/REDOWNLOAD pipeline.
// Must be called with sm.mu held.
func (sm *SyncManager) needsHeadersSync() bool {
	minWork := sm.chainParams.MinimumChainWork
	if minWork == nil || minWork.Sign() == 0 {
		return false
	}
	tip := sm.headerIndex.BestTip()
	if tip == nil || tip.TotalWork == nil {
		return true // no tip means definitely below threshold
	}
	return tip.TotalWork.Cmp(minWork) < 0
}

// pipelineOwnsHeadersLocked reports whether a tip-rooted getheaders to p must
// be held back because a PRESYNC/REDOWNLOAD pipeline owns that peer's header
// requests (its reply would re-enter the live HeadersSyncState out of order).
// During initial header sync any pipeline holds every request back: only the
// sync peer runs one (tryLowWorkHeadersSyncLocked refuses any other peer, even
// before a sync peer is chosen), and other peers' replies are dropped anyway. At tip the
// anti-DoS gate can start a pipeline for any peer, so only that peer's
// requests are held; one peer's low-work PRESYNC must not silence header
// requests to the rest. p == nil asks about requests to every peer.
// Caller must hold sm.mu (read or write).
func (sm *SyncManager) pipelineOwnsHeadersLocked(p *Peer) bool {
	if len(sm.peerHeadersSync) == 0 {
		return false
	}
	if !sm.headersSynced {
		return true
	}
	if p == nil {
		return false
	}
	_, ok := sm.peerHeadersSync[p.Address()]
	return ok
}

// computeMinimumRequiredWork returns the minimum chain work threshold that a
// peer's chain must meet.  This is the greater of the chain tip's work and
// nMinimumChainWork, matching Bitcoin Core net_processing.cpp:2643.
func (sm *SyncManager) computeMinimumRequiredWork() *big.Int {
	chainMinWork := sm.chainParams.MinimumChainWork
	if chainMinWork == nil {
		chainMinWork = big.NewInt(0)
	}
	tip := sm.headerIndex.BestTip()
	if tip == nil || tip.TotalWork == nil {
		return new(big.Int).Set(chainMinWork)
	}
	tipWork := tip.TotalWork
	if tipWork.Cmp(chainMinWork) > 0 {
		return new(big.Int).Set(tipWork)
	}
	return new(big.Int).Set(chainMinWork)
}

// sendGetHeaders sends a getheaders message to a peer.
func (sm *SyncManager) sendGetHeaders(peer *Peer, locator []wire.Hash256) {
	msg := &MsgGetHeaders{
		ProtocolVersion: uint32(peer.ProtocolVersion()),
		BlockLocators:   locator,
		HashStop:        wire.Hash256{}, // Get as many as possible
	}
	peer.SendMessage(msg)
}

// selectSyncPeer chooses the best peer to sync from (highest start height).
func (sm *SyncManager) selectSyncPeer() *Peer {
	peers := sm.peerMgr.ConnectedPeers()
	if len(peers) == 0 {
		return nil
	}

	var bestPeer *Peer
	var bestHeight int32

	for _, p := range peers {
		height := p.StartHeight()
		if height > bestHeight {
			bestHeight = height
			bestPeer = p
		}
	}

	// Only sync if the peer is ahead of us
	if bestPeer != nil && bestHeight <= sm.headerIndex.BestHeight() {
		// We're already caught up
		sm.headersSynced = true
		if sm.onSyncComplete != nil {
			// Run callback in a goroutine to avoid deadlock
			// (caller holds sm.mu, callback may also need sm.mu)
			go sm.onSyncComplete()
		}
		return nil
	}

	return bestPeer
}

// HandleHeaders processes a received headers message.
// This should be called from the peer manager's OnHeaders callback.
//
// When our chain work is below nMinimumChainWork the PRESYNC/REDOWNLOAD
// pipeline (Bitcoin Core headerssync.cpp) is used to avoid committing low-work
// headers to permanent memory.  Headers are only passed to headerIndex.AddHeader
// once the pipeline has verified they sit on a chain with sufficient PoW.
func (sm *SyncManager) HandleHeaders(peer *Peer, msg *MsgHeaders) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Check for too many headers (protocol violation)
	if len(msg.Headers) > MaxHeadersPerRequest {
		peer.Misbehaving(20, "too many headers in message")
		return
	}

	// Snapshot pre-base backfill reply: hash-linked to the genesis-rooted
	// backfill cursor, so it cannot be confused with the forward sync (which
	// is rooted at the grafted base) or a tip announcement.
	if len(msg.Headers) > 0 && sm.headerIndex.BackfillExpects(msg.Headers[0]) {
		sm.handleBackfillHeadersLocked(peer, msg.Headers)
		return
	}

	// Ignore headers from non-sync peers during INITIAL sync only.  The
	// comment always said "during initial sync" but the code applied the
	// gate unconditionally, so at tip a new block announced by any peer
	// other than the (single) sync peer was DROPPED — the "late learning"
	// half of the recurring at-tip lag (task #75; blocks learned 30s-15m
	// late, then fetched via notfound-cycling).  Core processes headers
	// from ANY peer (net_processing.cpp:4728).  Keep the single-peer
	// discipline for IBD (deliberate blockbrew design); at tip
	// (headersSynced) accept announcements from every peer.
	if sm.syncPeer != nil && peer != sm.syncPeer && !sm.headersSynced {
		return
	}

	addr := peer.Address()

	// -----------------------------------------------------------------------
	// PRESYNC / REDOWNLOAD pipeline (Core headerssync.cpp)
	// -----------------------------------------------------------------------
	// If a HeadersSyncState exists for this peer, route the batch through it
	// (see processHeadersSyncLocked).
	if hss, ok := sm.peerHeadersSync[addr]; ok {
		sm.processHeadersSyncLocked(peer, hss, msg.Headers)
		return
	}

	// Anti-DoS work gate (Core ProcessHeadersMessage → TryLowWorkHeadersSync).
	// Checked on EVERY headers message, from every peer: a chain whose claimed
	// work is below GetAntiDoSWorkThreshold() is never stored. A full message
	// starts a bounded PRESYNC/REDOWNLOAD for this peer; a shorter one is
	// ignored. Before this gate a HeadersSyncState existed only for the sync
	// peer and only while our tip was below MinimumChainWork, so low-work fork
	// headers from any other peer went straight into the index (AddHeader with
	// minPowChecked=true), were persisted, and were reloaded on every boot.
	if sm.tryLowWorkHeadersSyncLocked(peer, msg.Headers) {
		return
	}

	// -----------------------------------------------------------------------
	// Normal path (chain meets the anti-DoS work threshold)
	// -----------------------------------------------------------------------
	sm.addValidatedHeaders(peer, msg.Headers)
}

// processHeadersSyncLocked routes a headers batch through the peer's
// PRESYNC/REDOWNLOAD pipeline (Core headerssync.cpp, via
// IsContinuationOfLowWorkHeadersSync). The pipeline returns either:
//   - Success=false → disconnect/penalise the peer, abandon sync.
//   - Success=true + RequestMore=true → send a follow-up GETHEADERS.
//   - POWValidatedHeaders non-empty → promote these to the normal path.
//
// Once the state transitions to FINAL (i.e. success=true, request_more=false)
// we delete it and promote the validated headers. Caller must hold sm.mu.
func (sm *SyncManager) processHeadersSyncLocked(peer *Peer, hss *HeadersSyncState, headers []wire.BlockHeader) {
	addr := peer.Address()
	fullMsg := len(headers) == MaxHeadersPerRequest
	result := hss.ProcessNextHeaders(headers, fullMsg)

	if !result.Success {
		// Peer violated the protocol — penalise and restart.
		log.Printf("headerssync: pipeline failure with peer=%s, disconnecting", addr)
		delete(sm.peerHeadersSync, addr)
		peer.Misbehaving(ScoreHeadersDontConnect, "headerssync pipeline failure")
		// ASYNC: peer goroutine + sm.mu held. See Peer.Disconnect.
		peer.DisconnectAsync()
		// A low-work PRESYNC can now run for a peer that is not the sync
		// peer (the anti-DoS gate); only losing the sync peer restarts sync.
		if sm.syncPeer == nil || sm.syncPeer == peer {
			sm.syncPeer = nil
			go sm.startHeaderSync()
		}
		return
	}

	if result.RequestMore {
		// Still in PRESYNC or REDOWNLOAD — ask for the next batch. This is
		// the ONLY getheaders allowed to this peer while the pipeline is
		// active (Core MaybeSendGetHeaders inside the headerssync path).
		locator := hss.NextLocator(func(height int32) wire.Hash256 {
			n := sm.headerIndex.BestTip().GetAncestor(height)
			if n == nil {
				return wire.Hash256{}
			}
			return n.Hash
		})
		if len(locator) == 0 {
			locator = sm.headerIndex.BestTip().BuildLocator()
		}
		sm.sendGetHeaders(peer, locator)

		// Core parity (net_processing.cpp:2751 `headers.swap(result.
		// pow_validated_headers)`): during REDOWNLOAD the state machine drains
		// its validated-lookahead buffer on EVERY batch, not just the final
		// one. Promote those to the header index now (index-only — the pipeline
		// still owns the next getheaders via NextLocator above). The previous
		// early return DROPPED result.POWValidatedHeaders, so the index stayed
		// stuck at genesis through the entire redownload; only the final batch
		// tried to promote, its parent (height base-of-buffer) was never added
		// → ErrOrphanHeader → a spurious tip-rooted re-sync that wedged the IBD
		// at h102000. See _ibd-from-genesis-campaign finding #1.
		if len(result.POWValidatedHeaders) > 0 {
			sm.addPipelineHeaders(peer, result.POWValidatedHeaders)
		}
		return
	}

	// Pipeline complete (FINAL): promote the PoW-validated headers.
	// If addValidatedHeaders triggers sync completion, later calls are no-ops.
	delete(sm.peerHeadersSync, addr)
	if len(result.POWValidatedHeaders) > 0 {
		sm.addValidatedHeaders(peer, result.POWValidatedHeaders)
	}
}

// activeTipNodeLocked returns the header-index node of the chain manager's
// active tip (Core ActiveChain().Tip()), or nil when there is no chain
// manager or its tip is not indexed. Caller must hold sm.mu.
func (sm *SyncManager) activeTipNodeLocked() *consensus.BlockNode {
	if sm.chainMgr == nil || sm.headerIndex == nil {
		return nil
	}
	hash, _ := sm.chainMgr.BestBlock()
	return sm.headerIndex.GetNode(hash)
}

// antiDoSWorkThresholdLocked is Core's GetAntiDoSWorkThreshold
// (net_processing.cpp): the active tip's chain work minus 144 blocks of the
// tip's own proof (so forks from near the tip are still accepted), floored
// at zero, and never below MinimumChainWork. Caller must hold sm.mu.
func (sm *SyncManager) antiDoSWorkThresholdLocked() *big.Int {
	threshold := new(big.Int)
	if tip := sm.activeTipNodeLocked(); tip != nil && tip.TotalWork != nil {
		buffer := new(big.Int).Mul(big.NewInt(144), consensus.CalcWork(tip.Header.Bits))
		if buffer.Cmp(tip.TotalWork) > 0 {
			buffer.Set(tip.TotalWork)
		}
		threshold.Sub(tip.TotalWork, buffer)
	}
	if mw := sm.chainParams.MinimumChainWork; mw != nil && mw.Cmp(threshold) > 0 {
		threshold.Set(mw)
	}
	return threshold
}

// tryLowWorkHeadersSyncLocked is Core's anti-DoS step of ProcessHeadersMessage
// plus TryLowWorkHeadersSync. It reports true when the message was consumed
// here (low-work: PRESYNC started, or ignored, or bad PoW punished) and must
// not reach the header index. It reports false — leaving the message to the
// normal path — for an empty message, one that does not connect to the index
// (the unconnecting-headers path handles it), one whose last header is
// already an ancestor of the best header or the active tip, one from a noban
// peer, and one whose chain meets the threshold. Caller must hold sm.mu.
func (sm *SyncManager) tryLowWorkHeadersSyncLocked(peer *Peer, headers []wire.BlockHeader) bool {
	if len(headers) == 0 || sm.headerIndex == nil || sm.chainParams == nil {
		return false
	}
	chainStart := sm.headerIndex.GetNode(headers[0].PrevBlock)
	if chainStart == nil || chainStart.TotalWork == nil {
		return false
	}
	// Already have these headers on the best-header chain or the active
	// chain: skip the anti-DoS checks, as Core does.
	if last := sm.headerIndex.GetNode(headers[len(headers)-1].BlockHash()); last != nil {
		if best := sm.headerIndex.BestTip(); best != nil && best.GetAncestor(last.Height) == last {
			return false
		}
		if tip := sm.activeTipNodeLocked(); tip != nil && tip.GetAncestor(last.Height) == last {
			return false
		}
	}
	// Core: a NoBan peer bypasses the anti-DoS logic.
	if peer.IsNoBan() {
		return false
	}

	threshold := sm.antiDoSWorkThresholdLocked()
	total := new(big.Int).Set(chainStart.TotalWork)
	for i := range headers {
		total.Add(total, consensus.CalcWork(headers[i].Bits))
	}
	if total.Cmp(threshold) >= 0 {
		return false
	}

	// Core runs CheckHeadersPoW on every message before the anti-DoS step;
	// the normal path checks PoW inside AddHeader, but nothing here reaches
	// AddHeader, so check it explicitly.
	if err := checkHeadersPoW(headers, sm.chainParams.PowLimit); err != nil {
		log.Printf("sync: bad low-work headers from %s: %v", peer.Address(), err)
		peer.Misbehaving(ScoreInvalidBlock, fmt.Sprintf("invalid header: %v", err))
		// ASYNC: peer goroutine + sm.mu held. See Peer.Disconnect.
		peer.DisconnectAsync()
		if sm.syncPeer == peer {
			sm.syncPeer = nil
			go sm.startHeaderSync()
		}
		return true
	}

	if len(headers) != MaxHeadersPerRequest {
		// Not full: the peer has nothing after these, so its too-little-work
		// chain is not worth syncing. Not a misbehaviour.
		log.Printf("sync: ignoring low-work chain (height=%d) from %s",
			chainStart.Height+int32(len(headers)), peer.Address())
		return true
	}
	if !sm.headersSynced && peer != sm.syncPeer {
		// Initial header sync is single-peer: only the sync peer may own a
		// pipeline. A PRESYNC for any other peer — including one whose
		// message arrives before a sync peer is chosen (the read loop starts
		// before OnPeerConnected runs startHeaderSync) — would make
		// startHeaderSync return early and pipelineOwnsHeadersLocked hold
		// back every getheaders, stalling IBD for as long as that peer stays
		// connected. Ignore the message (nothing is stored); the chain is
		// fetched from the sync peer.
		log.Printf("sync: ignoring low-work headers from non-sync peer %s during initial sync",
			peer.Address())
		return true
	}
	addr := peer.Address()
	hss := NewHeadersSyncState(addr, sm.chainParams, chainStart, threshold)
	sm.peerHeadersSync[addr] = hss
	log.Printf("sync: starting PRESYNC pipeline with %s (low-work chain from height %d)",
		addr, chainStart.Height)
	sm.processHeadersSyncLocked(peer, hss, headers)
	return true
}

// backfillRetryInterval bounds how long an unanswered backfill getheaders is
// waited on before it is re-sent.
const backfillRetryInterval = 30 * time.Second

// maybeRequestBackfill sends the next pre-base header request when a grafted
// snapshot band is still detached from genesis. Block connection is held
// (ConnectBlock returns ErrSnapshotHeadersIncomplete) until the backfill
// splices the band, which is how Core's "base must be in the headers chain"
// precondition is met after the fact. force skips the retry timer (used right
// after a batch was accepted). Caller must hold sm.mu.
func (sm *SyncManager) maybeRequestBackfillLocked(peer *Peer, force bool) {
	if sm.headerIndex == nil {
		return
	}
	locator, stop, ok := sm.headerIndex.BackfillRequest()
	if !ok {
		return
	}
	if !force && !sm.backfillReqAt.IsZero() && time.Since(sm.backfillReqAt) < backfillRetryInterval {
		return
	}
	// Retry (timer expired, or the last batch was rejected): ROTATE to a
	// different peer. Re-asking the one that went silent — or that fed a
	// bad batch — can hold block connection forever (lunarblock e4b11ef
	// needed the same rotation). A reply that arrives late from the old
	// peer is still accepted: routing keys on the cursor, not the peer.
	retry := !force && !sm.backfillReqAt.IsZero()
	if peer == nil {
		var cands []*Peer
		if sm.syncPeer != nil && sm.syncPeer.IsConnected() {
			cands = append(cands, sm.syncPeer)
		}
		if sm.peerMgr != nil {
			cands = append(cands, sm.peerMgr.ConnectedPeers()...)
		}
		for _, c := range cands {
			if c == nil {
				continue
			}
			if retry && c.Address() == sm.backfillPeer && len(cands) > 1 {
				continue
			}
			peer = c
			break
		}
	}
	if peer == nil {
		return
	}
	if sm.backfillReqAt.IsZero() && sm.backfillPeer == "" {
		log.Printf("sync: snapshot pre-base header backfill started with %s (block connection held until the band links to genesis)",
			peer.Address())
	} else if retry && peer.Address() != sm.backfillPeer {
		log.Printf("sync: snapshot pre-base header backfill: no reply from %s in %s, rotating to %s",
			sm.backfillPeer, backfillRetryInterval, peer.Address())
	}
	sm.backfillPeer = peer.Address()
	sm.backfillReqAt = time.Now()
	peer.SendMessage(&MsgGetHeaders{
		ProtocolVersion: uint32(peer.ProtocolVersion()),
		BlockLocators:   locator,
		HashStop:        stop,
	})
}

// handleBackfillHeadersLocked feeds a backfill reply to the header index,
// persists what it accepted, and asks for the next batch. A batch that fails
// the full header checks costs the peer the same score as any invalid header.
// Caller must hold sm.mu.
func (sm *SyncManager) handleBackfillHeadersLocked(peer *Peer, headers []wire.BlockHeader) {
	added, done, err := sm.headerIndex.AddBackfillHeaders(headers)
	if sm.chainDB != nil && len(added) > 0 {
		entries := make([]storage.HeaderBatchEntry, 0, len(added))
		for _, n := range added {
			entries = append(entries, storage.HeaderBatchEntry{Hash: n.Hash, Header: &n.Header})
		}
		if ferr := sm.chainDB.StoreBlockHeadersBatch(entries); ferr != nil {
			log.Printf("sync: failed to persist %d backfilled headers: %v", len(entries), ferr)
		}
	}
	if err != nil {
		log.Printf("sync: snapshot pre-base backfill batch from %s rejected: %v", peer.Address(), err)
		peer.Misbehaving(ScoreHeadersDontConnect, fmt.Sprintf("bad pre-base backfill headers: %v", err))
		// Retry from a DIFFERENT peer on the next tick (backfillPeer still
		// names this one; an expired timestamp marks it as a retry).
		sm.backfillReqAt = time.Now().Add(-backfillRetryInterval)
		return
	}
	if done {
		log.Printf("sync: snapshot pre-base header backfill COMPLETE: band spliced onto genesis; block connection released")
		sm.backfillReqAt = time.Time{}
		sm.backfillPeer = ""
		// Forward headers deferred while the band was detached (see
		// addValidatedHeaders) were dropped, not queued: ask again now.
		sm.sendGetHeaders(peer, sm.headerIndex.BestTip().BuildLocator())
		return
	}
	if len(added) > 0 {
		last := added[len(added)-1]
		if last.Height%50000 < int32(len(added)) {
			log.Printf("sync: snapshot pre-base header backfill at height %d", last.Height)
		}
	}
	sm.maybeRequestBackfillLocked(peer, true)
}

// addPipelineHeaders adds PRESYNC/REDOWNLOAD-promoted headers to the header
// index ONLY. Unlike addValidatedHeaders it performs NO out-of-band side effects:
// no orphan getheaders re-request, no full-batch getheaders, no block-download
// kickoff, no headersSynced flip, no chain-recovery hook. Per-peer
// synced_headers is updated (Core UpdateBlockAvailability) because that is
// CNodeState, not a sync-completion side effect. The HeadersSyncState is
// still active and owns the next request via NextLocator (Core gates the
// "fetch more" getheaders on !have_headers_sync, net_processing.cpp:3104). The
// redownload set is pre-validated and strictly in order, so an AddHeader error
// here is unexpected — log and stop, but DO NOT send a getheaders (that ad-hoc
// re-request, rooted at a stale tip, is exactly the collision class that wedged
// the genesis IBD). Caller must hold sm.mu.
func (sm *SyncManager) addPipelineHeaders(peer *Peer, headers []wire.BlockHeader) {
	startHeight := sm.headerIndex.BestHeight()
	added := 0
	var pending []storage.HeaderBatchEntry
	if sm.chainDB != nil {
		pending = make([]storage.HeaderBatchEntry, 0, len(headers))
	}
	for i := range headers {
		node, err := sm.headerIndex.AddHeader(headers[i], true)
		if err != nil {
			if err == consensus.ErrDuplicateHeader {
				sm.notePeerAnnouncedHash(peer, headers[i].BlockHash())
				continue
			}
			// Pre-validated, in-order redownload headers should always connect;
			// an error means a real pipeline bug. Flush what we have and stop —
			// no getheaders, no disconnect (the pipeline retries/aborts itself).
			if sm.chainDB != nil && len(pending) > 0 {
				if ferr := sm.chainDB.StoreBlockHeadersBatch(pending); ferr != nil {
					log.Printf("headerssync: failed to flush %d pipeline headers: %v", len(pending), ferr)
				}
				pending = pending[:0]
			}
			log.Printf("headerssync: unexpected error promoting redownload header at height %d: %v",
				sm.headerIndex.BestHeight()+1, err)
			break
		}
		if peer != nil {
			peer.UpdateSyncedHeaders(node.Height)
		}
		added++
		if sm.chainDB != nil {
			pending = append(pending, storage.HeaderBatchEntry{Hash: node.Hash, Header: &headers[i]})
		}
	}
	if sm.chainDB != nil && len(pending) > 0 {
		if err := sm.chainDB.StoreBlockHeadersBatch(pending); err != nil {
			log.Printf("headerssync: failed to batch-store %d pipeline headers: %v", len(pending), err)
		}
	}
	if added > 0 {
		log.Printf("sync: added %d headers (%d -> %d)", added, startHeight, sm.headerIndex.BestHeight())
	}
}

// notePeerAnnouncedHash records that this peer announced a header we already
// have (Core UpdateBlockAvailability → pindexBestKnownBlock / nSyncHeight).
func (sm *SyncManager) notePeerAnnouncedHash(peer *Peer, hash wire.Hash256) {
	if sm.headerIndex == nil || peer == nil {
		return
	}
	if node := sm.headerIndex.GetNode(hash); node != nil {
		peer.UpdateSyncedHeaders(node.Height)
	}
}

// addValidatedHeaders inserts a batch of headers (already PoW-vetted) into the
// header index and drives the normal sync-completion / block-download logic.
// The caller must hold sm.mu.
func (sm *SyncManager) addValidatedHeaders(peer *Peer, headers []wire.BlockHeader) {
	addr := peer.Address()
	startHeight := sm.headerIndex.BestHeight()
	headersAdded := 0

	// Collect accepted headers for a single batched DB write at the end of
	// the loop.  A full headers message carries up to MaxHeadersPerRequest
	// (2000) entries; previously each triggered a separate pebble Set call
	// (one WAL record apiece), and IBD profiling showed this as the second-
	// biggest source of unnecessary WAL traffic after the now-flatfiled
	// block bodies.  Buffering into a single NewBatchNoSync collapses 2000
	// WAL records into one.
	//
	// On the early-return error path the buffered entries are flushed
	// before returning: crash recovery relies on successfully-validated
	// headers being on disk even when a later header in the same message
	// turns out to be invalid.
	var pendingHeaders []storage.HeaderBatchEntry
	if sm.chainDB != nil {
		pendingHeaders = make([]storage.HeaderBatchEntry, 0, len(headers))
	}

	for i := range headers {
		hdr := headers[i]
		// minPowChecked=true: these headers were already vetted by the
		// PRESYNC/REDOWNLOAD pipeline (or our chain is above MinimumChainWork
		// on the normal path), so no further work-threshold check is needed.
		node, err := sm.headerIndex.AddHeader(hdr, true)
		if err != nil {
			if err == consensus.ErrDuplicateHeader {
				// Already-known header this peer announced: Core
				// UpdateBlockAvailability still sets pindexBestKnownBlock.
				sm.notePeerAnnouncedHash(peer, hdr.BlockHash())
				continue
			}

			// Special case: ErrOrphanHeader on the FIRST header of a batch
			// is the Core "headers don't connect" path
			// (net_processing.cpp HandleUnconnectingHeaders): possibly a
			// BIP 130 announcement, so never a misbehaviour. Re-ask with
			// a getheaders, at most one in flight per peer
			// (MaybeSendGetHeaders, HeadersResponseTime).
			//
			// This used to count to MAX_NUM_UNCONNECTING_HEADERS_MSGS=10,
			// re-ask on every message, and disconnect on the 11th. A peer
			// whose header chain does not connect at its tip answered each
			// re-ask with the same unconnecting reply, so the count ran out
			// in milliseconds and the peer was dropped right after every
			// reconnect. On a snapshot resume that starved the pre-base
			// header backfill riding the same connection, and block
			// connection — held until the backfill finishes — sat at
			// base+1 for ~43 min (940k R4 arms, 2026-10-05).
			if err == consensus.ErrOrphanHeader && i == 0 {
				// Flush any earlier-good headers before bailing.
				if sm.chainDB != nil && len(pendingHeaders) > 0 {
					if ferr := sm.chainDB.StoreBlockHeadersBatch(pendingHeaders); ferr != nil {
						log.Printf("sync: failed to flush %d pending headers: %v",
							len(pendingHeaders), ferr)
					}
				}
				// Only valid-PoW, continuous headers may be a BIP 130
				// announcement. Core runs CheckHeadersPoW and Misbehaving
				// before HandleUnconnectingHeaders; without this a peer could
				// flood bad-PoW or non-linking headers for the life of the
				// connection, since an unconnecting first header returns
				// from AddHeader before its PoW is checked.
				if perr := checkHeadersPoW(headers, sm.chainParams.PowLimit); perr != nil {
					log.Printf("sync: bad unconnecting headers from %s: %v", addr, perr)
					peer.Misbehaving(ScoreInvalidBlock, fmt.Sprintf("invalid header: %v", perr))
					// ASYNC: peer goroutine + sm.mu held. See Peer.Disconnect.
					peer.DisconnectAsync()
					delete(sm.unconnectingAskedAt, addr)
					if sm.syncPeer == peer {
						sm.syncPeer = nil
						go sm.startHeaderSync()
					}
					return
				}
				if last, ok := sm.unconnectingAskedAt[addr]; ok && time.Since(last) <= HeadersResponseTime {
					return
				}
				// Do NOT send a tip-rooted getheaders while a headerssync pipeline
				// is active for any peer: it would re-enter the live HeadersSyncState
				// out of order and trip the continuity check (false "non-continuous"
				// abort). The pipeline owns header requests via NextLocator. Core
				// gates unconnecting-header handling on !have_headers_sync. (With the
				// addPipelineHeaders fix the redownload index now climbs in order, so
				// this orphan should no longer fire mid-pipeline; this is the general
				// class guard.)
				if sm.pipelineOwnsHeadersLocked(peer) {
					return
				}
				log.Printf("sync: orphan header from %s, re-requesting headers", addr)
				locator := sm.headerIndex.BestTip().BuildLocator()
				sm.sendGetHeaders(peer, locator)
				sm.unconnectingAskedAt[addr] = time.Now()
				return
			}

			// "Cannot decide yet" is NOT a bad header: an ancestor this
			// header's contextual checks need (its parent's 11-header MTP
			// window, a retarget period start) is below a still-detached
			// snapshot band. The peer did nothing wrong — penalising it
			// disconnected EVERY peer on a short-band snapshot boot (the
			// forward headers right above the base cross the band root),
			// so the backfill reply that would have fixed it never arrived.
			// Keep what was accepted, drive the backfill, and re-ask for the
			// forward headers once the band links (handleBackfillHeadersLocked).
			if consensus.IsMissingAncestorErr(err) {
				if sm.chainDB != nil && len(pendingHeaders) > 0 {
					if ferr := sm.chainDB.StoreBlockHeadersBatch(pendingHeaders); ferr != nil {
						log.Printf("sync: failed to flush %d pending headers: %v",
							len(pendingHeaders), ferr)
					}
				}
				log.Printf("sync: header from %s at height %d deferred until the snapshot pre-base backfill completes: %v",
					addr, sm.headerIndex.BestHeight()+1, err)
				sm.maybeRequestBackfillLocked(peer, false)
				return
			}

			// Genuinely bad header (PoW, fork-before-checkpoint, mid-batch
			// orphan, etc.).  Score depends on error type: most invalid =
			// 100 (instant ban); fork-before-checkpoint = 20 (IBD soft).
			// W15 root-cause fix (ref: wave14-2026-04-14/BLOCKBREW-DURABILITY.md):
			// during IBD catch-up we intentionally cap non-PoW header errors at a
			// small score so a transient chain-ambiguity burst from a single peer
			// (orphan window, checkpoint-fork false positive after a header-index
			// race) cannot drain the outbound peer pool in one hit.  A peer that
			// is genuinely feeding invalid PoW or a checkpoint-contradicting chain
			// still gets the full +100 — we key off error type, not peer identity.
			score := ScoreInvalidBlock
			switch err {
			case consensus.ErrOrphanHeader:
				// Mid-batch orphan: keep the legacy +20 (this should be
				// rare; the peer announced a chain that breaks part-way
				// through, which is closer to inconsistent than missing).
				score = ScoreHeadersDontConnect
			case consensus.ErrForkBeforeCheckpoint:
				// Reduced during IBD to avoid banning honest peers whose batches
				// briefly expose a cross-branch ancestor during catch-up.  Outside
				// IBD this error is unlikely and still deserves a heavier penalty.
				if sm.chainMgr != nil && sm.chainMgr.IsIBD() {
					score = ScoreHeadersDontConnectIBD
				}
			}
			log.Printf("sync: bad header from %s at height %d: %v",
				addr, sm.headerIndex.BestHeight()+1, err)
			// Flush any headers we accepted before the bad one so crash
			// recovery sees them.
			if sm.chainDB != nil && len(pendingHeaders) > 0 {
				if err := sm.chainDB.StoreBlockHeadersBatch(pendingHeaders); err != nil {
					log.Printf("sync: failed to flush %d pending headers: %v",
						len(pendingHeaders), err)
				}
			}
			peer.Misbehaving(score, fmt.Sprintf("invalid header: %v", err))
			// ASYNC: peer goroutine + sm.mu held. This is the exact line that
			// wedged mainnet on 2026-08-30 (bad-PoW header at 964713).
			peer.DisconnectAsync()
			sm.syncPeer = nil
			go sm.startHeaderSync() // Try another peer
			return
		}

		headersAdded++
		peer.UpdateSyncedHeaders(node.Height)
		// Announcement-sized batch (BIP130 tip announcement or a short
		// catch-up): remember who sent it so the body is asked of them
		// first. Full 2000-header IBD batches are not direct-fetch
		// candidates in Core either (MAX_BLOCKS_IN_TRANSIT_PER_PEER).
		if len(headers) <= MaxBlocksPerPeer {
			sm.noteBlockAnnouncerLocked(node.Hash, peer)
		}

		// Buffer the header for the batched DB write below.
		if sm.chainDB != nil {
			pendingHeaders = append(pendingHeaders, storage.HeaderBatchEntry{
				Hash:   node.Hash,
				Header: &headers[i],
			})
		}
	}

	// Single batched write for every accepted header in this message.
	if sm.chainDB != nil && len(pendingHeaders) > 0 {
		if err := sm.chainDB.StoreBlockHeadersBatch(pendingHeaders); err != nil {
			log.Printf("sync: failed to batch-store %d headers: %v",
				len(pendingHeaders), err)
		}
	}

	// Every header here connected (or the message was empty): treat it as
	// the answer to any outstanding getheaders (Core clears
	// m_last_getheaders_timestamp on connecting and on empty headers).
	delete(sm.unconnectingAskedAt, addr)

	newHeight := sm.headerIndex.BestHeight()
	if headersAdded > 0 {
		log.Printf("sync: added %d headers (%d -> %d)", headersAdded, startHeight, newHeight)
	}

	// W17 chainmgr-startup recovery: if the chain manager is still holding
	// a saved tip that wasn't yet in the header index at boot, retry the
	// reconciliation now that more headers have arrived.  Without this
	// hook the tip stays at genesis until OnSyncComplete fires — which
	// never happens on mainnet when every header batch is a full
	// MaxHeadersPerRequest (stale-tip detection re-triggers before a
	// short final batch is ever returned).  See
	// wave16-2026-04-15/BLOCKBREW-DURABILITY-VERIFIED.md.
	if headersAdded > 0 && sm.chainMgr != nil && sm.chainMgr.HasPendingRecovery() {
		sm.chainMgr.ReloadChainState()
	}

	// W17 block-download kickoff: once the chain manager has a non-genesis
	// tip AND headers have advanced past it AND no download pipeline is
	// active yet, start block download inline.  We check this every
	// header batch (not just immediately after recovery) because the
	// initial recovery may land at a height exactly equal to the current
	// bestTip height — StartBlockDownload short-circuits on
	// bestTip.Height <= startHeight, and we rely on the next header
	// batch to push bestTip above the restored tip before we can queue
	// any downloads.
	if headersAdded > 0 && sm.chainMgr != nil && len(sm.blockQueue) == 0 && !sm.headersSynced {
		if _, tipHeight := sm.chainMgr.BestBlock(); tipHeight > 0 && sm.headerIndex.BestHeight() > tipHeight {
			// Release sm.mu first because StartBlockDownload takes it.
			sm.mu.Unlock()
			log.Printf("sync: chain manager tip at height %d, headers at %d, starting block download",
				tipHeight, sm.headerIndex.BestHeight())
			sm.StartBlockDownload()
			sm.mu.Lock()
		}
	}

	// Check if we received a full batch
	if len(headers) == MaxHeadersPerRequest {
		// More headers available — request next batch
		locator := sm.headerIndex.BestTip().BuildLocator()
		sm.sendGetHeaders(peer, locator)
	} else {
		// Sync complete (received fewer than max headers).
		//
		// In the at-tip steady state the periodic getheaders broadcast
		// (sendPeriodicGetHeaders) delivers a short — usually empty — headers
		// message from every peer every few seconds.  Re-running the
		// completion side-effects (log line + onSyncComplete →
		// StartBlockDownload) on each of those is what produced the ~920k-line
		// "header sync complete" / "no blocks to download" log spam observed on
		// the mainnet node.  Only fire the completion path when this batch
		// actually advanced our header tip OR is the first transition into the
		// synced state; an empty/duplicate batch leaves nothing new to download.
		firstCompletion := !sm.headersSynced
		sm.headersSynced = true
		sm.syncPeer = nil

		if headersAdded > 0 || firstCompletion {
			log.Printf("sync: header sync complete at height %d", newHeight)

			// Persist the best header tip
			if sm.chainDB != nil {
				sm.persistHeaderTip()
			}

			if sm.onSyncComplete != nil {
				// Run callback in a goroutine to avoid deadlock:
				// HandleHeaders holds sm.mu, and StartBlockDownload
				// also needs sm.mu
				go sm.onSyncComplete()
			}
		}
	}
}

// persistHeaderTip saves the current best header to the database.
func (sm *SyncManager) persistHeaderTip() {
	tip := sm.headerIndex.BestTip()
	state := &storage.ChainState{
		BestHash:   tip.Hash,
		BestHeight: tip.Height,
	}

	// Use BestHeaderKey to distinguish from chain tip
	if err := sm.chainDB.DB().Put(storage.BestHeaderKey, state.Serialize()); err != nil {
		log.Printf("sync: failed to persist header tip: %v", err)
	}
}

// HandlePeerConnected is called when a new peer connects.
// Use this to potentially start or restart sync.
func (sm *SyncManager) HandlePeerConnected(peer *Peer) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// If we have no sync peer and aren't synced, start syncing
	if sm.syncPeer == nil && !sm.headersSynced {
		// Release lock before starting sync (it will acquire it)
		sm.mu.Unlock()
		sm.startHeaderSync()
		sm.mu.Lock()
		return
	}

	// If peer has a better height than our current sync peer, consider switching
	if sm.syncPeer != nil && peer.StartHeight() > sm.syncPeer.StartHeight() {
		// For simplicity, we don't switch mid-sync
		// In production, you might want to be more aggressive
	}
}

// HandlePeerDisconnected is called when a peer disconnects.
func (sm *SyncManager) HandlePeerDisconnected(peer *Peer) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Clean up any PRESYNC/REDOWNLOAD state for this peer.
	addr := peer.Address()
	delete(sm.peerHeadersSync, addr)
	delete(sm.unconnectingAskedAt, addr)

	// If our sync peer disconnected, find a new one
	if peer == sm.syncPeer {
		sm.syncPeer = nil
		if !sm.headersSynced {
			log.Printf("sync: sync peer %s disconnected, finding new peer", addr)
			// Release lock before starting sync
			sm.mu.Unlock()
			sm.startHeaderSync()
			sm.mu.Lock()
		}
	}
}

// IsSynced returns true if header sync is complete.
func (sm *SyncManager) IsSynced() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.headersSynced
}

// CurrentHeight returns the current best header height.
func (sm *SyncManager) CurrentHeight() int32 {
	return sm.headerIndex.BestHeight()
}

// SyncPeer returns the current sync peer, or nil.
func (sm *SyncManager) SyncPeer() *Peer {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.syncPeer
}

// HandleGetHeaders responds to a getheaders request from a peer.
// This allows us to serve headers to other nodes.
func (sm *SyncManager) HandleGetHeaders(peer *Peer, msg *MsgGetHeaders) {
	// Find the best starting point from the locators
	var startNode *consensus.BlockNode
	for _, hash := range msg.BlockLocators {
		node := sm.headerIndex.GetNode(hash)
		if node != nil {
			startNode = node
			break
		}
	}

	// If no locator matched, start from genesis
	if startNode == nil {
		startNode = sm.headerIndex.Genesis()
	}

	// Collect headers starting after startNode, from the ACTIVE (connected)
	// chain only. Core answers getheaders from ActiveChain()
	// (FindForkInGlobalIndex + ActiveChain().Next, net_processing.cpp
	// GETHEADERS handler). Serving the best-HEADER chain instead handed peers
	// headers whose bodies we had not downloaded yet; their getdata then went
	// unanswered and they stalled on the gap until their block-download
	// timeout (regtest relay test 2026-09-26: Core B stuck at height 1).
	headers := make([]wire.BlockHeader, 0, MaxHeadersPerRequest)
	bestTip := sm.activeTipNode()
	startNode = activeChainFork(startNode, bestTip)

	for height := startNode.Height + 1; height <= bestTip.Height && len(headers) < MaxHeadersPerRequest; height++ {
		node := bestTip.GetAncestor(height)
		if node == nil {
			break
		}
		headers = append(headers, node.Header)

		// Stop if we hit the stop hash
		if !msg.HashStop.IsZero() && node.Hash == msg.HashStop {
			break
		}
	}

	// Send response
	response := &MsgHeaders{
		Headers: headers,
	}
	peer.SendMessage(response)
}

// activeTipNode returns the header-index node of the connected chain tip,
// falling back to the best header only when no chain manager is wired (tests).
func (sm *SyncManager) activeTipNode() *consensus.BlockNode {
	if sm.chainMgr != nil {
		hash, _ := sm.chainMgr.BestBlock()
		if node := sm.headerIndex.GetNode(hash); node != nil {
			return node
		}
	}
	return sm.headerIndex.BestTip()
}

// activeChainFork returns the last ancestor of start (inclusive) that is on
// the chain ending at tip — Core's FindForkInGlobalIndex for one locator hit.
// A locator entry on a side branch or ahead of our connected tip maps to the
// fork point, so we never serve headers past the connected tip.
func activeChainFork(start, tip *consensus.BlockNode) *consensus.BlockNode {
	if start == nil || tip == nil {
		return start
	}
	n := start
	if n.Height > tip.Height {
		n = n.GetAncestor(tip.Height)
	}
	for n != nil && tip.GetAncestor(n.Height) != n {
		n = n.Parent
	}
	if n == nil {
		return start
	}
	return n
}

// CreatePeerListeners returns PeerListeners configured for sync.
// Use this to integrate with PeerManager.
func (sm *SyncManager) CreatePeerListeners() *PeerListeners {
	return &PeerListeners{
		OnHeaders: func(p *Peer, msg *MsgHeaders) {
			sm.HandleHeaders(p, msg)
		},
		OnGetHeaders: func(p *Peer, msg *MsgGetHeaders) {
			sm.HandleGetHeaders(p, msg)
		},
		OnBlock: func(p *Peer, msg *MsgBlock) {
			sm.HandleBlock(p, msg)
		},
		OnMessageHeader: func(p *Peer, cmd string, length uint32) {
			if cmd == "block" || (cmd == "" && length >= 80) {
				sm.noteBlockFirstByte(p, length)
			}
		},
		OnNonBlockPayload: func(p *Peer) {
			sm.retractNonBlockFirstByte(p)
		},
		OnGetData: func(p *Peer, msg *MsgGetData) {
			sm.HandleGetData(p, msg)
		},
		OnNotFound: func(p *Peer, msg *MsgNotFound) {
			sm.HandleNotFound(p, msg)
		},
		OnInv: func(p *Peer, msg *MsgInv) {
			sm.HandleInv(p, msg)
		},
		// BIP152: Handle compact block relay messages
		OnSendCmpct: func(p *Peer, msg *MsgSendCmpct) {
			log.Printf("[compact] Peer %s supports compact blocks: version=%d, announce=%v",
				p.Address(), msg.CmpctBlockVersion, msg.AnnounceUsingCmpctBlock)
		},
		OnCmpctBlock: func(p *Peer, msg *MsgCmpctBlock) {
			// We don't have a mempool, so we can't reconstruct the block from
			// short IDs. Fall back to requesting the full block via getdata.
			blockHash := msg.Header.BlockHash()

			// MAX_CMPCTBLOCK_DEPTH guard (Bitcoin Core net_processing.cpp:2466):
			// If the announced block is more than MaxCmpctBlockDepth below our
			// best tip, we would not serve it as a compact block ourselves —
			// log and request full block regardless (our current fallback).
			if sm.headerIndex != nil {
				tipHeight := sm.headerIndex.BestHeight()
				if node := sm.headerIndex.GetNode(blockHash); node != nil {
					p.UpdateSyncedHeaders(node.Height)
					depth := tipHeight - node.Height
					if depth > MaxCmpctBlockDepth {
						log.Printf("[compact] cmpctblock from %s is %d deep (limit %d), requesting full block (hash=%s)",
							p.Address(), depth, MaxCmpctBlockDepth, blockHash)
					}
				}
			}

			// Only NODE_WITNESS peers are asked for blocks (Core
			// CanServeWitnesses); the queue will fetch it from one.
			if !p.CanServeWitnesses() {
				return
			}
			log.Printf("[compact] Received cmpctblock from %s, falling back to full block request (hash=%s)",
				p.Address(), blockHash)
			inv := &MsgGetData{
				InvList: []*InvVect{
					{Type: InvTypeWitnessBlock, Hash: blockHash},
				},
			}
			p.SendMessage(inv)
		},
		OnGetBlockTxn: func(p *Peer, msg *MsgGetBlockTxn) {
			sm.HandleGetBlockTxn(p, msg)
		},
		OnBlockTxn: func(p *Peer, _ *MsgBlockTxn) {
			// Response to our getblocktxn request. Since we fall back to full
			// block download, we shouldn't receive these. Ignore.
			log.Printf("[compact] Received blocktxn from %s, ignoring", p.Address())
		},
	}
}

// HandleInv processes an inv message from a peer.
// When a peer announces new blocks via inv, request headers to learn
// about them.  This is how nodes at tip discover new blocks.
// Reference: Bitcoin Core net_processing.cpp ProcessMessage("inv").
// HandleInv processes an inv message from a peer.
// When a peer announces new blocks via inv, request headers to learn
// about them.  This is how nodes at tip discover new blocks.
// Reference: Bitcoin Core net_processing.cpp ProcessMessage("inv").
func (sm *SyncManager) HandleInv(peer *Peer, msg *MsgInv) {
	hasBlock := false
	var txReqs []*InvVect
	for _, inv := range msg.InvList {
		baseType := inv.Type &^ InvWitnessFlag
		switch baseType {
		case InvTypeBlock:
			hasBlock = true
			sm.notePeerAnnouncedHash(peer, inv.Hash)
		case InvTypeTx, InvTypeWtx:
			// Collect tx announcements to (maybe) request. Actual REQUEST
			// decision (IBD gate, block-relay-only, membership, dedup) is
			// made in maybeRequestTx below. baseType is InvTypeTx (MSG_TX=1,
			// txid) or InvTypeWtx (MSG_WTX=5, wtxid); InvTypeWitnessTx
			// (0x40000001) folds into InvTypeTx after stripping the witness
			// flag and is treated as a txid announcement.
			txReqs = append(txReqs, inv)
		}
	}

	// Block announcements → learn about the new block(s) via getheaders.
	if hasBlock {
		sm.sendGetHeadersTo(peer)
	}

	// Tx announcements → request any we don't already have. Reference:
	// Bitcoin Core net_processing.cpp ProcessMessage("inv"), which feeds
	// MSG_TX / MSG_WTX invs into the TxRequestTracker and later issues a
	// getdata for each not-already-known tx.
	if len(txReqs) > 0 {
		sm.requestAnnouncedTxs(peer, txReqs)
	}
}

// requestAnnouncedTxs issues getdata for transactions a peer announced via inv
// that we do not already have (mempool membership) and have not already
// requested (txInflight dedup). Mirrors Bitcoin Core's tx-inv handling:
//   - Skip entirely during IBD — we don't relay/accept loose txs until synced
//     (Core: `if (fInitialDownload) return;` guard around tx handling).
//   - Skip block-relay-only connections — no tx relay on those links.
//   - Skip txs already in the mempool or already in flight (dedup).
//
// The getdata reuses the exact type/hash the peer announced, which naturally
// respects the per-peer BIP-339 wtxid negotiation: a wtxid-relay peer
// announces MSG_WTX+wtxid (we request the same), a legacy peer announces
// MSG_TX+txid.
//
// NOTE: Bitcoin Core additionally suppresses re-requests of txs in its
// recently-rejected filter (m_recent_rejects). blockbrew has no such filter
// yet, so a peer can re-offer a rejected tx and we will re-request it once per
// txInflightExpiry window. Documented gap, not a correctness bug.
func (sm *SyncManager) requestAnnouncedTxs(peer *Peer, invs []*InvVect) {
	if sm.mempool == nil {
		return
	}
	// Skip during IBD: we are not participating in loose-tx relay yet.
	if sm.ibdActive.Load() {
		return
	}
	// Skip block-relay-only connections (no tx relay on those links).
	if peer != nil && peer.TxRelayDisabled() {
		return
	}

	var candidates []*InvVect
	for _, inv := range invs {
		baseType := inv.Type &^ InvWitnessFlag

		// Check mempool membership OUTSIDE any SyncManager lock so mempool
		// contention or lookups never block header/block sync or getpeerinfo.
		var have bool
		if baseType == InvTypeWtx {
			have = sm.mempool.GetTxByWTxid(inv.Hash) != nil
		} else {
			have = sm.mempool.HasTransaction(inv.Hash)
		}
		if !have {
			candidates = append(candidates, inv)
		}
	}
	if len(candidates) == 0 {
		return
	}

	var getData []*InvVect
	now := time.Now()

	sm.txInflightMu.Lock()
	for _, inv := range candidates {
		// Already requested (and not yet expired)? Don't re-request.
		if reqAt, ok := sm.txInflight[inv.Hash]; ok {
			if now.Sub(reqAt) < txInflightExpiry {
				continue
			}
			// Stale slot: fall through and re-request, refreshing the stamp.
		}

		sm.txInflight[inv.Hash] = now
		// Request the same type/hash the peer announced (respects BIP-339).
		getData = append(getData, &InvVect{Type: inv.Type, Hash: inv.Hash})
	}
	sm.txInflightMu.Unlock()

	if len(getData) > 0 {
		peer.SendMessage(&MsgGetData{InvList: getData})
	}
}

// NotifyTxReceived clears a transaction's entry from the request-dedup set
// once we have received (or otherwise resolved) it. Called from the tx-accept
// path so an accepted tx's in-flight slot is reclaimed immediately rather than
// waiting for txInflightExpiry. Both the txid and wtxid keys are cleared
// because either could have been the announced/in-flight hash depending on the
// announcing peer's BIP-339 negotiation.
func (sm *SyncManager) NotifyTxReceived(txid, wtxid wire.Hash256) {
	sm.txInflightMu.Lock()
	delete(sm.txInflight, txid)
	delete(sm.txInflight, wtxid)
	sm.txInflightMu.Unlock()
}

// sendPeriodicGetHeaders sends getheaders to connected peers to discover new
// blocks.  Called periodically after IBD completes.
//
// Previously this picked ONE uniformly-random peer and sent a single-hash
// locator.  On mainnet that is fragile: if the chosen peer is at-or-behind our
// tip (block-relay-only, feeler, or a laggard fleet node) it answers with an
// empty headers message and we make no progress.  When a running node falls
// behind the network tip and no fresh inv covers the gap (e.g. after an
// OOM-restart that left the chain a few dozen blocks back, or after the peers
// that were announcing churn out), the gap could persist for many minutes —
// the node only inched forward one header per freshly-mined block via the inv
// path and never bulk-recovered the gap.  Observed on the mainnet blockbrew
// node: header index pinned at 952342 while the network was at 952389,
// "no blocks to download, already at height 952342" looping every 5 s.
//
// Fix: broadcast getheaders to every connected peer using a FULL block locator
// (BuildLocator) from our best header tip.  Any peer that is ahead returns the
// gap (up to MaxHeadersPerRequest in one batch); peers that are not ahead reply
// empty and cost one cheap round-trip.  This mirrors Bitcoin Core's periodic
// header fetch in PeerManagerImpl::SendMessages, which solicits headers from
// peers rather than relying solely on inv announcements.
func (sm *SyncManager) sendPeriodicGetHeaders() {
	sm.mu.RLock()
	pm := sm.peerMgr
	// Do NOT send a tip-rooted getheaders to a peer whose headerssync pipeline
	// is active (during initial sync: while any pipeline is active) — the
	// reply would re-enter that peer's live
	// HeadersSyncState out of order (false "non-continuous" abort). The pipeline
	// owns header requests via NextLocator. Core's periodic header fetch in
	// SendMessages is likewise gated off while presync is active.
	if sm.pipelineOwnsHeadersLocked(nil) {
		sm.mu.RUnlock()
		return
	}
	// At tip, skip only the peers whose own pipeline owns their requests.
	var owned map[*Peer]bool
	if pm != nil {
		for _, p := range pm.ConnectedPeers() {
			if sm.pipelineOwnsHeadersLocked(p) {
				if owned == nil {
					owned = make(map[*Peer]bool)
				}
				owned[p] = true
			}
		}
	}
	// Build the locator once from the best header tip so we ask for everything
	// above our highest known header (not just above the connected chain tip).
	var locator []wire.Hash256
	if sm.headerIndex != nil {
		if tip := sm.headerIndex.BestTip(); tip != nil {
			locator = tip.BuildLocator()
		}
	}
	sm.mu.RUnlock()
	if pm == nil {
		return
	}
	if len(locator) == 0 {
		// Fall back to the chain-tip single-hash locator if the header index
		// has no usable tip yet.
		peers := pm.ConnectedPeers()
		if len(peers) > 0 && !owned[peers[0]] {
			sm.sendGetHeadersTo(peers[0])
		}
		return
	}

	peers := pm.ConnectedPeers()
	if len(peers) == 0 {
		return
	}
	for _, peer := range peers {
		if !peer.IsConnected() || owned[peer] {
			continue
		}
		sm.sendGetHeaders(peer, locator)
	}
}

// tipMayBeStale checks if our chain tip hasn't advanced in StaleTipThreshold.
// Reference: Bitcoin Core TipMayBeStale()
func (sm *SyncManager) tipMayBeStale() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	// Don't consider stale during active IBD with blocks in flight
	if len(sm.inflight) > 0 {
		return false
	}
	return time.Since(sm.lastTipUpdate) > StaleTipThreshold
}

// checkStaleTip detects when our chain tip hasn't advanced and triggers re-sync.
// Reference: Bitcoin Core CheckForStaleTipAndEvictPeers()
func (sm *SyncManager) checkStaleTip() {
	sm.mu.RLock()
	now := time.Now()
	nextCheck := sm.nextStaleTipCheck
	sm.mu.RUnlock()

	if now.Before(nextCheck) {
		return
	}

	// Schedule next check
	sm.mu.Lock()
	sm.nextStaleTipCheck = now.Add(StaleTipCheckInterval)
	sm.mu.Unlock()

	if !sm.tipMayBeStale() {
		return
	}

	// Do NOT re-issue a tip-rooted getheaders while a PRESYNC/REDOWNLOAD
	// headerssync pipeline is active. During a from-genesis IBD, presync
	// deliberately does not store low-work headers, so headerIndex.BestTip()
	// stays frozen (e.g. at 450000) and lastTipUpdate (advanced only on block
	// connect) never moves during the headers phase — so this stale-tip path
	// fires ~StaleTipThreshold (30min) in and sends a getheaders rooted at the
	// FROZEN tip to the active sync peer. That reply re-enters the live
	// HeadersSyncState whose lastHeaderReceived has already advanced, tripping
	// the continuity check → false "non-continuous at height=N (presync)" abort
	// and a self-inflicted disconnect (the genesis-IBD wedge at h452000).
	// Bitcoin Core's CheckForStaleTipAndEvictPeers never sends getheaders for
	// exactly this reason (net_processing.cpp:5372 only SetTryNewOutboundPeer);
	// legitimate presync next-batch requests flow through HeadersSyncState via
	// NextLocator in HandleHeaders. Skip while any pipeline is active.
	sm.mu.RLock()
	presyncActive := sm.pipelineOwnsHeadersLocked(nil)
	sm.mu.RUnlock()
	if presyncActive {
		return
	}

	sm.mu.RLock()
	staleDuration := time.Since(sm.lastTipUpdate)
	sm.mu.RUnlock()

	log.Printf("sync: potential stale tip detected (last tip update: %v ago), requesting headers from peers",
		staleDuration.Round(time.Second))

	// Get peer manager
	sm.mu.RLock()
	pm := sm.peerMgr
	sm.mu.RUnlock()
	if pm == nil {
		return
	}

	peers := pm.ConnectedPeers()
	if len(peers) == 0 {
		return
	}

	// Find our current height
	var ourHeight int32
	if sm.chainMgr != nil {
		_, ourHeight = sm.chainMgr.BestBlock()
	}

	// Find the peer with the highest tip and disconnect the worst peer
	var bestPeer *Peer
	var bestHeight int32
	var worstPeer *Peer
	var worstHeight int32 = int32(1<<31 - 1) // MaxInt32

	for _, p := range peers {
		peerHeight := p.StartHeight()
		if peerHeight > bestHeight {
			bestHeight = peerHeight
			bestPeer = p
		}
		if peerHeight < worstHeight {
			worstHeight = peerHeight
			worstPeer = p
		}
	}

	// If any peer reports a higher tip than ours, we're behind
	if bestPeer != nil && bestHeight > ourHeight {
		// Disconnect the worst peer to make room for better ones
		if worstPeer != nil && worstPeer != bestPeer && worstHeight < ourHeight {
			log.Printf("sync: disconnecting stale peer %s (height %d, ours %d)",
				worstPeer.Address(), worstHeight, ourHeight)
			// ASYNC: checkStaleTip runs on the sync loop; joining here can
			// block on a peer goroutine that is itself waiting for sm.mu.
			worstPeer.DisconnectAsync()
		}

		// Request headers from the best peer
		sm.mu.RLock()
		owned := sm.pipelineOwnsHeadersLocked(bestPeer)
		sm.mu.RUnlock()
		if !owned {
			log.Printf("sync: requesting headers from best peer %s (height %d)",
				bestPeer.Address(), bestHeight)
			sm.sendGetHeadersTo(bestPeer)
		}
	} else {
		// No peer ahead of us — send getheaders to random peer to discover
		sm.sendPeriodicGetHeaders()
	}
}

// sendGetHeadersTo sends a getheaders message to a specific peer using a full
// exponential block locator built from our best header tip.
//
// A degenerate single-hash locator ([chainTip]) only works when the peer's
// active chain contains exactly that block; if the peer is on a slightly
// different view (transient reorg, or it indexed our tip on a stale branch) it
// cannot find a common ancestor and replies empty.  A full locator (Core's
// CBlockLocator / GetLocator) lets the peer walk back to the real fork point
// and always return the headers above it.  We anchor on the header-index tip
// (not the connected chain tip) so that, when headers are ahead of the
// connected chain, we still solicit everything above our highest known header.
func (sm *SyncManager) sendGetHeadersTo(peer *Peer) {
	var locator []wire.Hash256
	if sm.headerIndex != nil {
		if tip := sm.headerIndex.BestTip(); tip != nil {
			locator = tip.BuildLocator()
		}
	}
	if len(locator) == 0 {
		// Fall back to the connected chain tip if the header index is empty.
		if sm.chainMgr == nil {
			return
		}
		bestHash, _ := sm.chainMgr.BestBlock()
		locator = []wire.Hash256{bestHash}
	}
	sm.sendGetHeaders(peer, locator)
}

// HandleNotFound processes a notfound message from a peer.
// When a peer doesn't have a requested block, it responds with notfound.
// We need to remove the block from inflight and mark it for retry with a
// different peer, otherwise it stays in-flight until it times out.
func (sm *SyncManager) HandleNotFound(peer *Peer, msg *MsgNotFound) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	for _, inv := range msg.InvList {
		baseType := inv.Type &^ InvWitnessFlag
		if baseType != InvTypeBlock {
			continue
		}

		req, ok := sm.inflight[inv.Hash]
		if !ok {
			continue
		}
		// Only the peer we asked can cancel the request. Core's NOTFOUND
		// handler calls RemoveBlockRequest(hash, pfrom.GetId()), which
		// removes the request only if it was made to the sender. Without
		// this check any peer could send notfound for blocks in flight to
		// other peers and cancel them over and over, stalling IBD and tip
		// sync.
		if req.Peer != peer {
			if peer != nil && req.BackupPeers != nil {
				if _, wasBackup := req.BackupPeers[peer.Address()]; wasBackup {
					req.noteFailedPeer(peer.Address())
				}
			}
			continue
		}

		// Record peer as unable to serve this block.  Log only on first
		// notice per (peer, block) pair — repeat notfounds from the same
		// peer for the same block are a spam source (14M log lines in a
		// day on mainnet) and add no new information.
		addr := peer.Address()
		if req.FailedPeers == nil {
			req.FailedPeers = make(map[string]struct{})
		}
		if _, seen := req.FailedPeers[addr]; !seen {
			req.FailedPeers[addr] = struct{}{}
			log.Printf("sync: peer %s does not have block height=%d hash=%s (failed_peers=%d), will retry with different peer",
				addr, req.Height, inv.Hash.String()[:16], len(req.FailedPeers))
		}

		// Remove from inflight and mark for retry with a different peer
		delete(sm.inflight, inv.Hash)
		req.State = BlockDownloadPending
		req.RetryCount++
		// Keep req.Peer so requestBlocks can avoid this peer
		// If EVERY connected peer has said notfound for this block, back
		// off before re-asking anyone: they cannot answer, and immediate
		// re-requests form a hot loop (the capped-replay-feeder finish-line
		// spin, 2026-08-14: 1037% CPU for six days asking one peer for a
		// block it declared it does not have).
		if sm.peerMgr != nil && len(req.FailedPeers) >= len(sm.peerMgr.ConnectedPeers()) {
			req.NextRetryAt = time.Now().Add(stallBackoff(req.StallResets))
			req.StallResets++
		}
	}
}

// blockDepth returns how many blocks below our best tip the given block's
// height is (negative if above), and whether the block is in the header index.
func (sm *SyncManager) blockDepth(hash wire.Hash256) (int32, bool) {
	if sm.headerIndex == nil || sm.chainMgr == nil {
		return 0, false
	}
	node := sm.headerIndex.GetNode(hash)
	if node == nil {
		return 0, false
	}
	_, tipHeight := sm.chainMgr.BestBlock()
	return tipHeight - node.Height, true
}

// buildCmpctBlockReply builds the BIP-152 cmpctblock Core would send for a
// getdata(MSG_CMPCT_BLOCK) at the given depth below the tip, or nil when the
// block is too deep (Core: pindex->nHeight >= tip - MAX_CMPCTBLOCK_DEPTH),
// in which case the caller sends the full block. The nonce is random per
// message.
func buildCmpctBlockReply(block *wire.MsgBlock, depth int32) *MsgCmpctBlock {
	if depth > MaxCmpctBlockDepth {
		return nil
	}
	var nb [8]byte
	if _, err := crand.Read(nb[:]); err != nil {
		return nil
	}
	nonce := binary.LittleEndian.Uint64(nb[:])
	return NewCompactBlockBuilder(&block.Header, nonce).Build(block)
}

// HandleGetBlockTxn answers getblocktxn with blocktxn, mirroring Core's
// net_processing.cpp ProcessMessage("getblocktxn"): unknown/unstored block ->
// ignore; deeper than MAX_BLOCKTXN_DEPTH below the tip -> the full block
// instead; any index out of range -> misbehaving.
//
// The depth check comes before any disk read, and a deeper request is not
// served here: it is queued as a MSG_WITNESS_BLOCK getdata item (Core pushes
// it onto Peer::m_getdata_requests), so it is read and sent by the getdata
// path, which pauses while the peer's send queue is backed up (H2). Reading
// it here and calling SendMessage directly let a peer that never reads make
// us read one block per getblocktxn and drop it on the full queue.
func (sm *SyncManager) HandleGetBlockTxn(p *Peer, msg *MsgGetBlockTxn) {
	depth, ok := sm.blockDepth(msg.BlockHash)
	if !ok || sm.chainDB == nil {
		log.Printf("[compact] getblocktxn from %s for unknown block %s, ignoring", p.Address(), msg.BlockHash)
		return
	}
	if depth > MaxBlocktxnDepth {
		log.Printf("[compact] getblocktxn from %s for block %s is %d deep (limit %d), queueing full block",
			p.Address(), msg.BlockHash, depth, MaxBlocktxnDepth)
		sm.HandleGetData(p, &MsgGetData{InvList: []*InvVect{{Type: InvTypeWitnessBlock, Hash: msg.BlockHash}}})
		return
	}
	block, err := sm.chainDB.GetBlock(msg.BlockHash)
	if err != nil {
		log.Printf("[compact] getblocktxn from %s: block %s not available: %v", p.Address(), msg.BlockHash, err)
		return
	}
	reply, err := buildBlockTxnReply(block, msg)
	if err != nil {
		p.Misbehaving(100, "getblocktxn with out-of-range index")
		return
	}
	p.SendMessage(reply)
}

// buildBlockTxnReply decodes the differentially-encoded indexes of a
// getblocktxn and returns the matching blocktxn, or an error if any index is
// outside the block.
func buildBlockTxnReply(block *wire.MsgBlock, msg *MsgGetBlockTxn) (*MsgBlockTxn, error) {
	var idx []uint32
	last := int64(-1)
	for _, d := range msg.Indexes {
		v := last + int64(d) + 1
		if v >= int64(len(block.Transactions)) {
			return nil, fmt.Errorf("index %d out of range (%d txs)", v, len(block.Transactions))
		}
		idx = append(idx, uint32(v))
		last = v
	}
	return CreateBlockTxn(block, idx)
}

// getdata serving limits (Core net_processing.cpp ProcessGetData).
const (
	// maxGetDataQueue caps a peer's unserved getdata items. Core needs no cap
	// because it reads no further message from a peer while its queue is
	// non-empty; blockbrew keeps reading (pings, headers), so it bounds the
	// queue at one full getdata instead.
	maxGetDataQueue = MaxInvVects

	// getDataPauseDepth is blockbrew's fPauseSend: serving stops while this
	// many messages are already waiting in the peer's send queue, and resumes
	// as the peer reads them. Half the queue is left free so pings, headers
	// and our own getdata requests are not dropped behind served blocks.
	getDataPauseDepth = SendQueueSize / 2

	// getDataResumePoll is how often a paused drain re-checks the send queue.
	getDataResumePoll = 10 * time.Millisecond
)

// HandleGetData queues a getdata's items on the peer and serves the first
// step of them (Core ProcessMessage GETDATA: append to m_getdata_requests,
// then ProcessGetData).
//
// One step serves the run of tx items at the head of the queue and then at
// most ONE block item ("Only process one BLOCK item per call, since they're
// uncommon and can be expensive to process"), and stops while the send queue
// is backed up instead of reading blocks only to drop them. Whatever is left
// is served by a per-peer drain goroutine, one block per step, paced by the
// peer reading what we send. It used to loop over the whole list in the
// peer's read goroutine: a 50,000-entry getdata of one recent block hash cost
// 50,000 disk reads and block builds, nearly all dropped on the full queue.
func (sm *SyncManager) HandleGetData(peer *Peer, msg *MsgGetData) {
	var overflow []*InvVect
	peer.getDataMu.Lock()
	room := maxGetDataQueue - len(peer.getDataQueue)
	if room < 0 {
		room = 0
	}
	items := msg.InvList
	if len(items) > room {
		overflow = items[room:]
		items = items[:room]
	}
	peer.getDataQueue = append(peer.getDataQueue, items...)
	peer.getDataMu.Unlock()
	if len(overflow) > 0 {
		log.Printf("sync: getdata queue for %s full (%d), declining %d items",
			peer.Address(), maxGetDataQueue, len(overflow))
		peer.SendMessage(&MsgNotFound{InvList: overflow})
	}

	if !peer.getDataSendPaused() {
		sm.processGetDataStep(peer)
	}

	peer.getDataMu.Lock()
	start := len(peer.getDataQueue) > 0 && !peer.getDataDraining
	if start {
		peer.getDataDraining = true
	}
	peer.getDataMu.Unlock()
	if start {
		go sm.drainGetData(peer)
	}
}

// drainGetData serves the rest of a peer's getdata queue one step at a time,
// waiting while the send queue is backed up. It exits when the queue is empty
// or the peer disconnects; getDataDraining is cleared under the queue lock in
// the same critical section that sees the queue empty, so an append from
// HandleGetData either sees the flag set or starts a new drain.
func (sm *SyncManager) drainGetData(peer *Peer) {
	for {
		select {
		case <-peer.quit:
			peer.getDataMu.Lock()
			peer.getDataQueue = nil
			peer.getDataDraining = false
			peer.getDataMu.Unlock()
			return
		default:
		}
		if peer.getDataSendPaused() {
			select {
			case <-peer.quit:
			case <-time.After(getDataResumePoll):
			}
			continue
		}
		sm.processGetDataStep(peer)
		peer.getDataMu.Lock()
		if len(peer.getDataQueue) == 0 {
			peer.getDataDraining = false
			peer.getDataMu.Unlock()
			return
		}
		peer.getDataMu.Unlock()
	}
}

// getDataSendPaused reports whether the peer's send queue is too full to
// serve more getdata replies (Core CNode::fPauseSend).
//
// Core sets fPauseSend on BYTES: nSendSize above -maxsendbuffer (net.cpp).
// A message count alone let a peer that stopped reading pin
// getDataPauseDepth full blocks (25 x up to 4 MB) in our send queue, so the
// byte budget is checked as well; the count stays so served blocks never
// fill the slots pings and headers need.
func (p *Peer) getDataSendPaused() bool {
	return len(p.sendQueue) >= getDataPauseDepth || p.sendBytes.Load() > MaxSendBuffer
}

// popGetData removes and returns the head of the peer's getdata queue when
// pred accepts it.
func (p *Peer) popGetData(pred func(*InvVect) bool) (*InvVect, bool) {
	p.getDataMu.Lock()
	defer p.getDataMu.Unlock()
	if len(p.getDataQueue) == 0 || !pred(p.getDataQueue[0]) {
		return nil, false
	}
	inv := p.getDataQueue[0]
	p.getDataQueue[0] = nil
	p.getDataQueue = p.getDataQueue[1:]
	if len(p.getDataQueue) == 0 {
		p.getDataQueue = nil
	}
	return inv, true
}

func isTxGetData(inv *InvVect) bool {
	base := inv.Type &^ InvWitnessFlag
	return base == InvTypeTx || base == InvTypeWtx
}

// processGetDataStep is one Core ProcessGetData call: the tx items at the
// head of the queue, then at most one other item (served if it is a block,
// discarded otherwise), stopping early while the send queue is backed up.
func (sm *SyncManager) processGetDataStep(peer *Peer) {
	peer.getDataServeMu.Lock()
	defer peer.getDataServeMu.Unlock()

	var notFound []*InvVect
	for !peer.getDataSendPaused() {
		inv, ok := peer.popGetData(isTxGetData)
		if !ok {
			break
		}
		if !sm.serveGetDataTx(peer, inv) {
			notFound = append(notFound, inv)
		}
	}
	if !peer.getDataSendPaused() {
		if inv, ok := peer.popGetData(func(*InvVect) bool { return true }); ok {
			switch inv.Type &^ InvWitnessFlag {
			case InvTypeBlock, InvTypeCmpctBlock:
				if !sm.serveGetDataBlock(peer, inv) {
					notFound = append(notFound, inv)
				}
			}
		}
	}
	if len(notFound) > 0 {
		peer.SendMessage(&MsgNotFound{InvList: notFound})
	}
}

// serveGetDataBlock answers one block item. It returns false when the peer
// should get a notfound for it.
//
// BIP-159 peer-served-blocks gate: when prune mode is on, refuse to serve
// blocks below the prune horizon (tip - MIN_BLOCKS_TO_KEEP).  Mirrors Core's
// net_processing.cpp `ProcessGetBlockData` which short-circuits and emits a
// `notfound` for any historical block the pruned node no longer has.  Without
// this gate a pruned node would attempt a disk read for a deleted block and
// either return a stale error to the peer or hang the request.
func (sm *SyncManager) serveGetDataBlock(peer *Peer, inv *InvVect) bool {
	pruneHorizon := int32(-1) // -1 = no gate
	if sm.pruner != nil && sm.pruner.TargetBytes() > 0 && sm.chainMgr != nil {
		_, tipHeight := sm.chainMgr.BestBlock()
		if tipHeight > int32(storage.MinBlocksToKeep) {
			pruneHorizon = tipHeight - int32(storage.MinBlocksToKeep)
		}
	}

	// InvTypeCmpctBlock (MSG_CMPCT_BLOCK, 4): how a Core peer fetches a
	// single directly-announced tip from a peer that sent sendcmpct
	// (HeadersDirectFetchBlocks). It used to hit no case at all -- no
	// block, no notfound -- so the peer waited out its download timeout.
	// Serve the full witness block, which is Core's own reply outside
	// MAX_CMPCTBLOCK_DEPTH (ProcessGetBlockData, IsMsgCmpctBlk arm).
	//
	// Prune-mode gate: if we're a NODE_NETWORK_LIMITED node and the
	// requested block is below tip-288, decline with notfound.
	if pruneHorizon >= 0 && sm.headerIndex != nil {
		if node := sm.headerIndex.GetNode(inv.Hash); node != nil &&
			node.Height < pruneHorizon {
			return false
		}
	}
	// Core ProcessGetBlockData: an unknown block, or one BlockRequestAllowed
	// refuses (off the active chain and not a recent fully-validated stale
	// block), is ignored -- no block and no notfound. Checked before the disk
	// read, so a refused request costs no read.
	if !sm.blockRequestAllowed(inv.Hash) {
		log.Printf("sync: ignoring getdata from %s for block %x that is not on the active chain or a recent valid stale block",
			peer.Address(), inv.Hash[:4])
		return true
	}
	block, err := sm.chainDB.GetBlock(inv.Hash)
	if err != nil {
		// On any read error in prune mode, send a notfound so the
		// peer can re-request from a NODE_NETWORK peer instead of
		// hanging.  Outside prune mode we keep the legacy log+skip.
		if pruneHorizon >= 0 {
			return false
		}
		log.Printf("sync: getdata block %x not found: %v", inv.Hash[:4], err)
		return true
	}
	// MSG_CMPCT_BLOCK within MAX_CMPCTBLOCK_DEPTH of our tip is answered
	// with a BIP-152 cmpctblock (Core ProcessGetBlockData); deeper
	// blocks fall through to the full block below.
	if inv.Type == InvTypeCmpctBlock {
		if depth, ok := sm.blockDepth(inv.Hash); ok && peer.CompactBlockState() != nil &&
			peer.CompactBlockState().ProvidesCompactBlocks() {
			if cb := buildCmpctBlockReply(block, depth); cb != nil {
				log.Printf("sync: serving cmpctblock at %x to peer %s", inv.Hash[:4], peer.Address())
				peer.SendMessage(cb)
				return true
			}
		}
	}
	log.Printf("sync: serving block at %x to peer %s", inv.Hash[:4], peer.Address())
	// MSG_BLOCK (no witness flag) is answered without witness data,
	// as Core does; only MSG_WITNESS_BLOCK gets the witness form.
	// MSG_CMPCT_BLOCK beyond the depth limit gets the witness block.
	peer.SendMessage(&MsgBlock{Block: block, NoWitness: inv.Type == InvTypeBlock})
	return true
}

// staleRelayAgeLimit is Core's STALE_RELAY_AGE_LIMIT (net_processing.cpp):
// a block off the active chain is served only if it is less than this far
// (in seconds, by header time and by proof-equivalent time) behind the best
// header.
const staleRelayAgeLimit = 30 * 24 * 60 * 60

// blockRequestAllowed reports whether a block may be served to a peer that
// asks for it by hash: Core's PeerManagerImpl::BlockRequestAllowed. Blocks on
// the active chain are always allowed. Any other block must have passed full
// validation (BLOCK_VALID_SCRIPTS: StatusFullyValid and not marked failed) and
// be within staleRelayAgeLimit of the best header, so a side-branch block that
// was never validated, a failed block, or an old stale block is not handed
// out (it would relay invalid data and lets a peer fingerprint which forks we
// have seen).
//
// A block missing from the header index is refused, as Core's
// LookupBlockIndex miss returns before serving. Without a header index or a
// chain manager there is no chain to check against (unit-test SyncManagers
// built only to exercise queueing), and the check is skipped.
func (sm *SyncManager) blockRequestAllowed(hash wire.Hash256) bool {
	if sm.headerIndex == nil || sm.chainMgr == nil {
		return true
	}
	return blockRequestAllowed(sm.headerIndex.GetNode(hash), sm.chainMgr.BestBlockNode(),
		sm.headerIndex.BestTip(), sm.chainParams)
}

// blockRequestAllowed is the check itself, on the requested node, the active
// tip and the best header.
func blockRequestAllowed(node, activeTip, bestHeader *consensus.BlockNode, params *consensus.ChainParams) bool {
	if node == nil {
		return false
	}
	// m_chainman.ActiveChain().Contains(&block_index)
	if activeTip != nil {
		if anc := activeTip.GetAncestor(node.Height); anc != nil && anc.Hash == node.Hash {
			return true
		}
	}
	// block_index.IsValid(BLOCK_VALID_SCRIPTS): IsValid is false for a block
	// marked failed, whatever its other flags say.
	if node.Status&consensus.StatusFullyValid == 0 || node.Status.IsInvalid() {
		return false
	}
	if bestHeader == nil || params == nil {
		return false
	}
	if int64(bestHeader.Header.Timestamp)-int64(node.Header.Timestamp) >= staleRelayAgeLimit {
		return false
	}
	return blockProofEquivalentTime(bestHeader, node, bestHeader, params.TargetSpacing) < staleRelayAgeLimit
}

// blockProofEquivalentTime is Core's GetBlockProofEquivalentTime (chain.cpp):
// the signed work difference to - from, expressed in seconds of block
// production at tip's difficulty, saturating at +/- math.MaxInt64.
func blockProofEquivalentTime(to, from, tip *consensus.BlockNode, targetSpacing int64) int64 {
	if to.TotalWork == nil || from.TotalWork == nil {
		return math.MaxInt64
	}
	r := new(big.Int)
	sign := int64(1)
	if to.TotalWork.Cmp(from.TotalWork) > 0 {
		r.Sub(to.TotalWork, from.TotalWork)
	} else {
		r.Sub(from.TotalWork, to.TotalWork)
		sign = -1
	}
	proof := consensus.CalcWork(tip.Header.Bits)
	if proof.Sign() <= 0 {
		return math.MaxInt64
	}
	r.Mul(r, big.NewInt(targetSpacing))
	r.Div(r, proof)
	if r.BitLen() > 63 {
		return sign * math.MaxInt64
	}
	return sign * r.Int64()
}

// serveGetDataTx answers one tx item from the mempool. It returns false when
// the peer should get a notfound for it.
//
// Mirrors Bitcoin Core's net_processing.cpp ProcessGetData ->
// FindTxForGetData: look the tx up in the mempool and send it as a `tx`
// message, or append to `notfound` on a miss so the peer can ask elsewhere.
// The base type is InvTypeTx (MSG_TX / MSG_WITNESS_TX -> txid lookup) or
// InvTypeWtx (MSG_WTX -> wtxid lookup, BIP-339). blockbrew always serializes
// transactions with their witness, so both branches return the full witness
// tx (no separate witness-stripping like Core's legacy MSG_TX path).
func (sm *SyncManager) serveGetDataTx(peer *Peer, inv *InvVect) bool {
	if sm.mempool == nil {
		return false
	}
	var tx *wire.MsgTx
	if inv.Type&^InvWitnessFlag == InvTypeWtx {
		tx = sm.mempool.GetTxByWTxid(inv.Hash)
	} else {
		tx = sm.mempool.GetTransaction(inv.Hash)
	}
	if tx == nil {
		return false
	}
	// MSG_TX (no witness flag) is answered without witness data
	// (Core: inv.IsMsgTx() ? TX_NO_WITNESS : TX_WITH_WITNESS).
	peer.SendMessage(&MsgTx{Tx: tx, NoWitness: inv.Type == InvTypeTx})
	// A peer has now fetched the tx: it is no longer unbroadcast
	// (Core ProcessGetData -> m_mempool.RemoveUnbroadcastTx).
	if u, ok := sm.mempool.(interface{ RemoveUnbroadcastTx(wire.Hash256) }); ok {
		u.RemoveUnbroadcastTx(tx.TxHash())
	}
	return true
}

// ============================================================================
// IBD (Initial Block Download) Pipeline
// ============================================================================

// StartBlockDownload begins downloading blocks after headers are synced.
// This is called automatically when header sync completes.
func (sm *SyncManager) StartBlockDownload() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Guard against duplicate invocations: check whether blockQueue was
	// already populated rather than ibdActive (which is now always true
	// until the tip is recent, not just during block download).
	if len(sm.blockQueue) > 0 {
		// W13 fix: before short-circuiting, sweep the queue for entries
		// whose owning peer has been disconnected/banned. W8/W12 post-mortem
		// showed this guard firing repeatedly while the queue was populated
		// entirely with stale in-flight slots held by banned peers, which
		// prevented any progress.
		evicted := 0
		for _, req := range sm.blockQueue {
			if req.Peer != nil && (!req.Peer.IsConnected() || req.Peer.ShouldBan()) {
				if req.State == BlockDownloadInFlight {
					delete(sm.inflight, req.Hash)
				}
				releasePeerSlot(req)
				evicted++
			}
		}
		if evicted > 0 {
			log.Printf("sync: StartBlockDownload evicted %d stale slots owned by dead peers", evicted)
		}

		// #30 fix: rebuild a STALE queue instead of pinning it forever. The queue
		// is built once from chainMgr.BestBlock() as the walk floor; on a
		// -load-snapshot boot that floor is a stale genesis (the snapshot base
		// header is not yet in the index, so BestBlock()==genesis), so the walk
		// floors at genesis and enqueues heights 1.. that the snapshot UTXO set
		// already covers. Once ReloadChainState adopts the real tip the queue is
		// stale, but the old unconditional "return" pinned it forever (nextH=1).
		//
		// Detect staleness by ANCESTRY, not height: rebuild iff the LOWEST queued
		// block is now ON the active validated chain (an ancestor of the validated
		// tip = already covered). This is exactly the snapshot case (floor=block1,
		// an ancestor of validated tip 944183). It is deliberately FALSE for a
		// below-tip heavier fork: that queue's floor (F+1) is on the FORK, NOT an
		// ancestor of the active tip H, so onActiveChain is false and the GAP2
		// fork-aware queue is left fully intact (reorg-drop invariant preserved —
		// see TestConnectPendingBlocks_BelowTipHeavierForkReorgs).
		stale := false
		var floorH int32
		if sm.chainMgr != nil && sm.headerIndex != nil && len(sm.blockQueue) > 0 {
			floor := sm.blockQueue[0]
			for _, req := range sm.blockQueue {
				if req.Height < floor.Height {
					floor = req
				}
			}
			floorH = floor.Height
			if tipHash, _ := sm.chainMgr.BestBlock(); tipHash != (wire.Hash256{}) {
				if at := sm.headerIndex.GetNode(tipHash); at != nil {
					if fn := sm.headerIndex.GetNode(floor.Hash); fn != nil {
						// CChain::Contains: fn is on the active chain iff it is at/
						// below the validated tip AND the tip's ancestor at fn.Height
						// is fn itself.
						stale = fn.Height <= at.Height && at.GetAncestor(fn.Height) == fn
					}
				}
			}
		}
		if stale {
			log.Printf("sync: StartBlockDownload rebuilding stale queue (floor height %d now on the active validated chain — rebuilding from the real tip)", floorH)
			// Drop the stale queue + its in-flight bookkeeping and fall through to a
			// fresh fork-aware build below; the running blockDownloadLoop exits via
			// its drain branch and this call relaunches one.
			for _, req := range sm.blockQueue {
				delete(sm.inflight, req.Hash)
			}
			sm.blockQueue = nil
			// fall through to the build path
		} else {
			extended := sm.extendBlockQueueLocked()
			if extended > 0 {
				headerH := int32(0)
				if sm.headerIndex != nil {
					headerH = sm.headerIndex.BestHeight()
				}
				log.Printf("sync: extended block queue by %d (now %d, header tip %d, floor=%d) — late headers while a body was in flight",
					extended, len(sm.blockQueue), headerH, floorH)
				if sm.blockDownloadLoopRunning.CompareAndSwap(false, true) {
					go sm.blockDownloadLoop()
				}
				return
			}
			if sm.blockDownloadLoopRunning.CompareAndSwap(false, true) {
				go sm.blockDownloadLoop()
			}
			log.Printf("sync: StartBlockDownload called but block queue already populated (floor=%d)", floorH)
			return
		}
	}

	// Determine where to start downloading from
	startHeight := int32(0)
	if sm.chainMgr != nil {
		_, startHeight = sm.chainMgr.BestBlock()
	}

	// Build the block queue from headers.
	bestTip := sm.headerIndex.BestTip()
	if bestTip == nil {
		log.Printf("sync: no blocks to download, header index empty (startHeight=%d)", startHeight)
		return
	}

	// GAP2 fix (Core FindNextBlocksToDownload, net_processing.cpp; ports the
	// shipped rustoshi Unit-E E3 fork-aware download floor). We must collect
	// EVERY block whose body we still need on the path from bestTip back to the
	// fork point — NOT just the blocks strictly above the active validated tip.
	//
	// The old code floored the walk at startHeight (= chainMgr.BestBlock()),
	// so for a heavier branch that forks BELOW the active tip (active tip H,
	// fork point F < H, fork tip T > H by work) it collected only H+1..T and
	// STOPPED at the sibling whose Height == H. The bridging fork bodies at
	// F+1..H were never enqueued → never getdata-d → ConnectBlock never saw the
	// fork tip → the (already P2P-reachable) ReorgTo trigger was starved. The
	// SOLE disqualifier for blockbrew's reorg path.
	//
	// Core's rule (line 1506): a block on the walk is skipped iff we already
	// HAVE its body (BLOCK_HAVE_DATA, here StatusDataStored) OR it is on the
	// active chain (Contains — covers a pruned-but-active body). We descend by
	// ancestry from bestTip and stop at the deepest ancestor that satisfies that
	// predicate — the common ancestor / fork point. With NO active-tip height
	// floor on the walk.
	//
	// Resolve the active validated tip BlockNode (chainMgr tip hash → index
	// node) so we can test "on active chain" precisely. When it cannot be
	// resolved (pre-init, or a stub connector with no real tip hash), fall back
	// to the legacy startHeight floor so steady-state behaviour is unchanged.
	var activeTip *consensus.BlockNode
	if sm.chainMgr != nil {
		if tipHash, _ := sm.chainMgr.BestBlock(); tipHash != (wire.Hash256{}) {
			activeTip = sm.headerIndex.GetNode(tipHash)
		}
	}

	// onActiveChain reports whether n is on the active validated chain (an
	// ancestor of, or equal to, the active tip). Mirrors CChain::Contains.
	onActiveChain := func(n *consensus.BlockNode) bool {
		if activeTip != nil {
			if n.Height > activeTip.Height {
				return false
			}
			return activeTip.GetAncestor(n.Height) == n
		}
		// Legacy fallback (no resolvable active tip node): treat everything at
		// or below the connected height as already-on-chain, exactly the old
		// startHeight floor.
		return n.Height <= startHeight
	}

	// needBody reports whether we still have to download n's block body: we do
	// NOT have its data AND it is not already on the active chain. The descent
	// stops at the first ancestor for which this is false — the fork point.
	needBody := func(n *consensus.BlockNode) bool {
		if n.Status&consensus.StatusDataStored != 0 {
			return false
		}
		return !onActiveChain(n)
	}

	// If bestTip itself is already covered, there is nothing to fetch. This
	// replaces the old `bestTip.Height <= startHeight` early-return: it does NOT
	// bail when bestTip has MORE WORK than the active tip but is not strictly
	// taller (a below-tip heavier fork), because needBody(bestTip) is true there.
	if !needBody(bestTip) {
		log.Printf("sync: no blocks to download, best tip already have-data/on-chain at height %d (startHeight=%d)",
			bestTip.Height, startHeight)
		return
	}

	// Walk from bestTip back to the fork point collecting the blocks we need,
	// then reverse to ascending order. O(n) parent walk (no repeated
	// GetAncestor). Cap the descent depth defensively so a pathologically deep
	// or malformed fork cannot enqueue an unbounded set — a reorg deeper than
	// MaxReorgDepth would be refused by ReorgTo anyway. We never floor on the
	// active tip height; the floor is purely the have-data / on-chain fork
	// point (Core BLOCK_HAVE_DATA), bounded by MaxReorgDepth.
	// #30 fix: descend-from-bestTip + the MaxReorgDepth cap is correct for a REORG
	// (a fork within MaxReorgDepth of the tip), but for a large IBD / forward-sync
	// gap (bestTip far above the validated floor) it would collect the TOP
	// MaxReorgDepth blocks near the header tip while sequential validation needs
	// the BOTTOM (startHeight+1) next — wedging the connect loop (the snapshot &
	// genesis fresh-sync stalls). When the gap exceeds MaxReorgDepth, start the
	// descent from a capped height just above the floor so we collect the bottom
	// window (startHeight+1 ..) in ascending order; the drain-rebuild advances the
	// window each time it empties. This does NOT change reorg behaviour: a legit
	// below-tip fork has bestTip within MaxReorgDepth of the active tip (deeper
	// reorgs are refused by ReorgTo), so the gap is <= MaxReorgDepth and
	// descendFrom stays bestTip — the fork-aware descent below the active tip is
	// untouched (GAP2 reorg-drop invariant preserved).
	// The MaxReorgDepth cap below serves TWO distinct roles and must only apply
	// to the first:
	//
	//  (1) Forward-IBD windowing. When bestTip is a straight EXTENSION of the
	//      active chain far ahead of the validated floor (a huge IBD gap), the
	//      descent would otherwise collect the TOP window near the header tip,
	//      while sequential validation needs the BOTTOM (startHeight+1). Capping
	//      descendFrom to startHeight+MaxReorgDepth collects the bottom window;
	//      the drain-rebuild advances it. This is pure batching — correct to keep.
	//
	//  (2) Below-tip reorg refusal. For a heavier fork that forks BELOW the
	//      active tip, capping the descent stops it before it reaches the true
	//      fork point, so the bottom bridging bodies (fork_point+1 ..) are never
	//      enqueued → ReorgTo never sees the fork tip → the node strands on the
	//      minority chain. Bitcoin Core (FindNextBlocksToDownload) follows the
	//      most-work header chain to the fork point at ANY depth. The old comment
	//      "a deeper reorg would be refused by ReorgTo" is now FALSE for an
	//      ARCHIVE node: ReorgTo's cap is gated on pruning (chainmanager.go), so
	//      an archive node reorgs to any depth and its download must too.
	//
	// Distinguish the two: bestTip is a forward extension iff its ancestor at the
	// active tip height IS the active tip. A genuine below-tip reorg on an
	// archive node (not pruning) must NOT be capped; every other case (forward
	// extension, pruned node, or an unresolved active tip where we cannot prove
	// it is a below-tip reorg) keeps the cap.
	isForwardExtension := activeTip != nil && bestTip.GetAncestor(activeTip.Height) == activeTip
	belowTipReorg := activeTip != nil && !isForwardExtension
	pruning := sm.chainMgr != nil && sm.chainMgr.IsPruning()
	capDescent := !(belowTipReorg && !pruning)

	descendFrom := bestTip
	if capDescent && bestTip.Height-startHeight > consensus.MaxReorgDepth {
		if capped := bestTip.GetAncestor(startHeight + consensus.MaxReorgDepth); capped != nil {
			descendFrom = capped
		}
	}
	nodes := make([]*consensus.BlockNode, 0, 64)
	node := descendFrom
	for node != nil && needBody(node) {
		nodes = append(nodes, node)
		if capDescent && len(nodes) >= consensus.MaxReorgDepth {
			log.Printf("sync: block-download descent hit MaxReorgDepth=%d at height %d without reaching the fork point; "+
				"capping (forward-IBD window or pruned node; a below-tip reorg on an archive node descends uncapped to the fork point)", consensus.MaxReorgDepth, node.Height)
			break
		}
		node = node.Parent
	}
	// Reverse to get ascending order.
	for i, j := 0, len(nodes)-1; i < j; i, j = i+1, j-1 {
		nodes[i], nodes[j] = nodes[j], nodes[i]
	}
	sm.blockQueue = make([]*blockRequest, 0, len(nodes))
	zeroHash := wire.Hash256{}
	for _, n := range nodes {
		if n.Hash == zeroHash {
			log.Printf("sync: WARNING: zero hash for block at height %d (parent=%v)", n.Height, n.Parent)
			continue // Skip zero-hash nodes
		}
		sm.blockQueue = append(sm.blockQueue, &blockRequest{
			Hash:   n.Hash,
			Height: n.Height,
			State:  BlockDownloadPending,
		})
	}

	// nextHeight is the height of the first block we will connect. For a normal
	// extension this is startHeight+1; for a below-tip fork it is the first
	// height above the fork point (which may be <= startHeight). Derive it from
	// the lowest node we actually enqueued rather than assuming startHeight+1,
	// so the connect/stall loop targets the right height on the fork.
	if len(nodes) > 0 {
		sm.nextHeight = nodes[0].Height
	} else {
		sm.nextHeight = startHeight + 1
	}

	log.Printf("sync: starting block download from height %d to %d (%d blocks, startHeight=%d)",
		sm.nextHeight, bestTip.Height, len(sm.blockQueue), startHeight)

	// Start requesting blocks — exactly one loop at a time (see
	// blockDownloadLoopRunning). A re-entrant StartBlockDownload whose loop is
	// still alive just feeds the rebuilt queue to that loop.
	if sm.blockDownloadLoopRunning.CompareAndSwap(false, true) {
		go sm.blockDownloadLoop()
	} else {
		log.Printf("sync: block-download loop already running — rebuilt queue handed to it (no second loop)")
	}
}

// extendBlockQueueLocked appends newly-arrived header-tip blocks onto an
// already-populated download queue without touching in-flight state.
//
// StartBlockDownload builds a SNAPSHOT of the header tip. At the live tip
// that snapshot is often one block; later headers then hit the "already
// populated" short-circuit and are not requested until the HOL body
// connects and the queue drains. Live 967594 (2026-09-18): 13 min for one
// 1.58 MB body while headers 967595–967601 arrived, stall line inflight=0,
// then a 5-block rebuild that timed out the same way. Core's
// FindNextBlocksToDownload recomputes the window every pass.
//
// Only a FORWARD extension of the queued chain is appended — the
// contiguous suffix after the current max queued height. Walking from the
// header tip would enqueue the TOP window and leave a gap after maxQ
// (GEN-BREW-665671). A below-tip heavier fork keeps its existing
// fork-aware queue (GAP2).
// Caller MUST hold sm.mu. Returns the number of requests appended.
func (sm *SyncManager) extendBlockQueueLocked() int {
	if sm.headerIndex == nil || len(sm.blockQueue) == 0 {
		return 0
	}
	bestTip := sm.headerIndex.BestTip()
	if bestTip == nil {
		return 0
	}

	maxQ := sm.blockQueue[0]
	queued := make(map[wire.Hash256]struct{}, len(sm.blockQueue))
	for _, req := range sm.blockQueue {
		queued[req.Hash] = struct{}{}
		if req.Height > maxQ.Height {
			maxQ = req
		}
	}
	if bestTip.Height <= maxQ.Height {
		return 0
	}
	maxNode := sm.headerIndex.GetNode(maxQ.Hash)
	if maxNode == nil {
		return 0
	}
	if anc := bestTip.GetAncestor(maxQ.Height); anc != maxNode {
		return 0
	}

	room := sm.downloadWindow - len(sm.blockQueue)
	if room <= 0 {
		return 0
	}
	if room > consensus.MaxReorgDepth {
		room = consensus.MaxReorgDepth
	}
	endHeight := bestTip.Height
	if maxQ.Height+int32(room) < endHeight {
		endHeight = maxQ.Height + int32(room)
	}

	added := 0
	for h := maxQ.Height + 1; h <= endHeight; h++ {
		n := bestTip.GetAncestor(h)
		if n == nil {
			break
		}
		if _, ok := queued[n.Hash]; ok {
			continue
		}
		if n.Status&consensus.StatusDataStored != 0 {
			continue
		}
		sm.blockQueue = append(sm.blockQueue, &blockRequest{
			Hash:   n.Hash,
			Height: n.Height,
			State:  BlockDownloadPending,
		})
		added++
	}
	return added
}

// healGappedBlockQueue breaks the GEN-BREW-665671 block-download livelock: a
// state where nextHeight points at a block that is ABSENT from the queue
// because the queue's lowest height is strictly above nextHeight, leaving the
// gap [nextHeight, floor-1] that requestBlocks can never close (it only
// requests blocks that are IN the queue) with nothing in flight to close it.
// The scheduler then spins forever logging "stall ... NOT IN QUEUE" while the
// node burns CPU and never advances (observed 3.5 days at height 665671, and
// again at 444235: queue floor 444247, tip 444234, so [444235,444246] absent).
//
// Root cause: StartBlockDownload builds the queue once and pins it; its only
// rebuild trigger is a STALE queue whose floor is already on the validated
// chain (floor <= tip). It has no handling for a floor ABOVE tip+1, so a queue
// that starts past the block we need to connect next is never rebuilt. Bitcoin
// Core avoids this entirely — FindNextBlocksToDownload (net_processing.cpp)
// recomputes the download window from the current tip on every pass, so it can
// never leave a permanent gap below the window.
//
// The heal: when floor > nextHeight with nothing in flight, drop the gapped
// queue + its inflight bookkeeping and return true. The caller's drain check
// (len(blockQueue)==0 && len(inflight)==0 with headers past the tip) then
// rebuilds the queue from the validated tip via the already-tested
// StartBlockDownload path. Returns false — leaving the queue untouched — for
// the legitimate below-tip heavier-fork case, whose floor is <= the validated
// tip < nextHeight and so is NOT above nextHeight; this preserves the
// reorg-drop invariant (TestConnectPendingBlocks_BelowTipHeavierForkReorgs).
//
// Caller MUST hold sm.mu.
func (sm *SyncManager) healGappedBlockQueue(nextHeight int32, inflightLen int) bool {
	if inflightLen != 0 || len(sm.blockQueue) == 0 {
		return false
	}
	minQ := sm.blockQueue[0].Height
	for _, req := range sm.blockQueue {
		if req.Height < minQ {
			minQ = req.Height
		}
	}
	if minQ <= nextHeight {
		return false
	}
	log.Printf("sync: block download WEDGE at height %d — queue floor is %d, so heights "+
		"[%d,%d] are absent from the queue and nothing is in flight; dropping the gapped "+
		"queue to force a rebuild from the validated tip (GEN-BREW-665671 self-heal)",
		nextHeight, minQ, nextHeight, minQ-1)
	for _, req := range sm.blockQueue {
		delete(sm.inflight, req.Hash)
	}
	sm.blockQueue = nil
	return true
}

// checkForStall is one stall-detector pass. Must be called with sm.mu held.
// lastNextHeight/lastAdvanceTime are the loop cursor; the return values replace them.
func (sm *SyncManager) checkForStall(now time.Time, lastNextHeight int32, lastAdvanceTime time.Time) (int32, time.Time) {
	nh := sm.nextHeight
	inflightLen := len(sm.inflight)
	stallDuration := now.Sub(lastAdvanceTime)

	if nh == lastNextHeight && stallDuration > BaseStallTimeout {
		// nextHeight hasn't advanced for BaseStallTimeout. Diagnose the stall.
		found := false
		for _, req := range sm.blockQueue {
			if req.Height == nh {
				found = true
				// A getdata still inside getStallTimeout is a live download,
				// not a stall. Logging it as "stall detected" was the soak
				// residual: 48 lines in 39 min of seven near-max blocks, all
				// peer=true, while the body was still arriving.
				if req.State == BlockDownloadInFlight && now.Sub(req.RequestAt) <= sm.getStallTimeout(req.Peer) {
					break
				}
				log.Printf("sync: stall detected at height %d: state=%d, inflight=%d, peer=%v, retries=%d, stallDuration=%v",
					nh, req.State, inflightLen, req.Peer != nil, req.RetryCount, stallDuration)

				sm.applyStallRecovery(req, now)
				break
			}
		}
		if !found {
			// Block not in queue at all - it was removed (connected or skipped).
			// This shouldn't happen if nextH points to it. Log for debugging.
			log.Printf("sync: stall at height %d but block NOT IN QUEUE, inflight=%d queue=%d",
				nh, inflightLen, len(sm.blockQueue))

			// ESCALATION (GEN-BREW-665671): this branch is an invariant
			// violation — nextHeight points at a block the queue does
			// not contain — and it does NOT self-heal: requestBlocks
			// has nothing to request, so the same line repeats forever
			// while the node looks "busy". On genesis-blockbrew it ran
			// 3.5 days (underlying cause: unreadable blocks behind a
			// corrupt pebble sstable). Mirror the [CHAINSTATE-CORRUPTION]
			// idiom: after a minute of the SAME height, say so once,
			// loudly, with the operator action — then rate-limit.
			// Silence-by-repetition is what hid the real failure.
			if nh == sm.lastWedgeHeight {
				sm.wedgeStallCount++
			} else {
				sm.lastWedgeHeight = nh
				sm.wedgeStallCount = 1
			}
			if sm.wedgeStallCount == 6 { // 6 x 10s ticker = ~1 min
				log.Printf("[SYNC-WEDGE] block download is STUCK at height %d: the block is absent "+
					"from the queue and cannot be re-requested, so this will not recover on its own "+
					"(%v with no tip advance). Common cause: block data is unreadable on disk (check "+
					"the log for 'pebble' / checksum errors above). Operator action: restart the node "+
					"— the startup consistency probe will roll back to the last known-good tip and "+
					"report if chaindata/ must be removed for a full re-sync.",
					nh, stallDuration.Round(time.Second))
			}

			// GEN-BREW-665671 self-heal: if the "NOT IN QUEUE" is because
			// the queue floor sits ABOVE nextHeight (an unfillable gap
			// below the queue, nothing in flight), drop the gapped queue
			// so the drain check below rebuilds from the validated tip.
			// This turns the forever-spin into a self-recovery; the
			// [SYNC-WEDGE] escalation above stays as a fallback for the
			// distinct on-disk-corruption cause (floor == nextHeight but
			// the block itself is unreadable), which a rebuild can't fix.
			if sm.healGappedBlockQueue(nh, inflightLen) {
				sm.wedgeStallCount = 0
				sm.lastWedgeHeight = 0
			}
		}

		// Also reset stuck DOWNLOAD slots near nextHeight so the
		// pipeline can flow. applyNearbyStallReset owns the policy
		// for which states are eligible.
		applyNearbyStallReset(sm.blockQueue, nh, sm.inflight)
	}
	if nh != lastNextHeight {
		return nh, now
	}
	return lastNextHeight, lastAdvanceTime
}

// blockDownloadLoop is the main loop for requesting blocks during IBD.
func (sm *SyncManager) blockDownloadLoop() {
	// Release the single-loop guard on EVERY exit path (quit, drained queue,
	// IBD complete, panic) so a later StartBlockDownload can legitimately
	// relaunch. Without this the first exit would wedge block download
	// permanently — a worse failure than the leak it prevents.
	defer sm.blockDownloadLoopRunning.Store(false)

	requestTicker := time.NewTicker(100 * time.Millisecond)
	defer requestTicker.Stop()

	staleTicker := time.NewTicker(time.Second)
	defer staleTicker.Stop()

	// Stall detection: if nextHeight hasn't advanced for this long,
	// re-request the block at nextHeight.
	stallCheckTicker := time.NewTicker(10 * time.Second)
	defer stallCheckTicker.Stop()
	lastNextHeight := int32(-1)
	lastAdvanceTime := time.Now()

	for {
		select {
		case <-requestTicker.C:
			sm.requestBlocks()

		case <-staleTicker.C:
			sm.checkStaleRequests()

		case <-stallCheckTicker.C:
			sm.mu.Lock()
			lastNextHeight, lastAdvanceTime = sm.checkForStall(time.Now(), lastNextHeight, lastAdvanceTime)
			sm.mu.Unlock()

		case <-sm.quit:
			return
		}

		// Check if IBD is complete
		sm.mu.RLock()
		done := len(sm.blockQueue) == 0 && len(sm.inflight) == 0
		var connectedH, headerH int32
		if done && sm.chainMgr != nil {
			_, connectedH = sm.chainMgr.BestBlock()
			headerH = sm.headerIndex.BestHeight()
		}
		sm.mu.RUnlock()

		if done {
			// The block queue is a SNAPSHOT of the header tip taken when
			// StartBlockDownload built it (line ~1456). Header sync runs
			// concurrently, so headers can advance AFTER the queue is built:
			// late header batches that arrive while this loop is still draining
			// hit StartBlockDownload's "already populated" short-circuit and are
			// dropped, and once sm.headersSynced is set the HandleHeaders
			// kickoff (gated on !headersSynced) stops firing on the periodic
			// empty batches. If we simply returned here, the loop would
			// terminate at that intermediate height and never resume — the node
			// wedges with a full header chain but blocks stuck short of the tip
			// (the 946000 stall on the 2026-06-06 blockbrew snapshot restore:
			// blocks=946000, headers=952612, queue=0, inflight=0). So when the
			// queue drains but headers still extend past the connected tip,
			// rebuild the queue from the current header tip and hand off to a
			// fresh loop instead of exiting.
			if headerH > connectedH {
				log.Printf("sync: block queue drained at height %d but headers extend to %d — rebuilding block queue",
					connectedH, headerH)
				sm.StartBlockDownload() // rebuilds the queue; THIS loop keeps servicing it (see below)
				// GEN-BREW-444534: do NOT return here. We are still inside the
				// loop, so our deferred blockDownloadLoopRunning.Store(false) has
				// NOT fired — StartBlockDownload's launch CAS therefore sees the
				// loop as "still running" and deliberately does NOT spawn a
				// second loop ("rebuilt queue handed to it"). If we returned, the
				// rebuilt queue would be left with NO loop to service it: queue
				// populated, inflight=0, tip frozen forever (observed live at
				// 444533->444534: 288 queued, 0 inflight, ~1h, tip stuck). So
				// continue THIS loop to drain the rebuilt queue.
				sm.mu.RLock()
				rebuilt := len(sm.blockQueue)
				sm.mu.RUnlock()
				if rebuilt > 0 {
					continue
				}
				// Rebuild produced nothing (should not happen when headers lead
				// the connected tip) — exit cleanly rather than spin; the next
				// header arrival relaunches via StartBlockDownload's CAS, which
				// now succeeds because this loop has exited.
				return
			}
			// Block queue drained AND the connected tip has reached the header
			// tip. Run the IBD status check (latches ibdActive to false once we
			// have a recent tip); also handles the empty-from-the-start case.
			// Steady-state tip-following past this point is driven by new header
			// announcements (HandleHeaders -> onSyncComplete -> StartBlockDownload).
			sm.updateIBDStatus()
			if sm.ibdActive.Load() {
				log.Printf("sync: block queue empty but tip is not yet recent — IBD remains active")
			} else {
				log.Printf("sync: IBD complete")
			}
			return
		}
	}
}

// requestJitter returns a random 0–500 ms offset added to each request's
// RequestAt timestamp. Without it, a batch of ~140 getdata requests all
// stamp RequestAt within the same millisecond, so their timeouts fire as
// a thundering herd 120 s later — producing the oscillating drain-refill
// pattern observed in W63's profile. Spreading the deadlines keeps the
// connection worker fed with a steady trickle of validated blocks (W69b).
func requestJitter() time.Duration {
	return time.Duration(rand.IntN(500)) * time.Millisecond
}

// requestBlocks sends block requests to peers up to the download window.
func (sm *SyncManager) requestBlocks() {
	// alreadyHave collects Pending block requests whose block bodies are
	// already persisted locally (flatfile or legacy "B"-blob). They bypass
	// the network and are pushed to the validation pipeline after the main
	// lock is released. See fastPathDispatch for the dispatch side.
	var alreadyHave []*blockRequest

	sm.mu.Lock()
	// LIFO defers: unlock runs first, THEN fast-path dispatch. Dispatch
	// reacquires the lock briefly per block; keeping it outside the main
	// critical section avoids holding mu across chainDB.GetBlock (a disk
	// read that can be slow during warmup).
	defer func() {
		for _, req := range alreadyHave {
			sm.fastPathDispatch(req)
		}
	}()
	defer sm.mu.Unlock()

	if sm.peerMgr == nil {
		return
	}

	// Count in-flight requests per peer
	peerInflight := make(map[string]int)
	for _, req := range sm.inflight {
		if req.Peer != nil {
			peerInflight[req.Peer.Address()]++
		}
	}

	// Get connected peers that can serve witness blocks. Every peer that
	// passes the version floor is kept connected, but — like Core's
	// FindNextBlocksToDownload / CanServeWitnesses — we only ask NODE_WITNESS
	// peers for blocks (we request MSG_WITNESS_BLOCK; a non-witness peer
	// cannot serve it). This filter also bounds the fallback loop below.
	var peers []*Peer
	for _, peer := range sm.peerMgr.ConnectedPeers() {
		if peer.CanServeWitnesses() {
			peers = append(peers, peer)
		}
	}
	if len(peers) == 0 {
		return
	}

	// Batch getdata requests per peer
	peerRequests := make(map[*Peer][]*InvVect)

	// Use round-robin peer index for better distribution (persists across calls)
	peerIdx := sm.peerRoundIdx

	for _, req := range sm.blockQueue {
		if req.State != BlockDownloadPending {
			continue
		}
		// Stall/notfound backoff: don't re-request before the deadline.
		// (Zero value = no backoff; see blockRequest.NextRetryAt.)
		if !req.NextRetryAt.IsZero() && time.Now().Before(req.NextRetryAt) {
			continue
		}
		if len(sm.inflight) >= sm.downloadWindow {
			break
		}
		// Never request (or fast-path dispatch) a block the index marks
		// failed — invalidateblock, a verdict, or a failed ancestor. The
		// queue was planned before the mark; purgeInvalidAndReplan drops the
		// entry on the next connect pass. Core FindNextBlocksToDownload
		// skips BLOCK_FAILED_MASK (net_processing.cpp).
		if sm.headerIndex != nil {
			if n := sm.headerIndex.GetNode(req.Hash); n != nil && n.Status.IsInvalid() {
				continue
			}
		}

		// Fast path: if the block body is already on disk (e.g. a prior
		// requeue already persisted it, or a restart rebuilt blockQueue
		// over indexed blocks), skip the network round-trip and queue
		// it for validation directly. Closes the gap the requeue comment
		// at requeueForRedownload has long claimed was already in place.
		if sm.chainDB != nil && !req.FastPathFailed && sm.chainDB.HasBlock(req.Hash) {
			alreadyHave = append(alreadyHave, req)
			continue
		}

		// Find a peer that can serve this block using round-robin.
		// After a failure, skip the previously-failed peer.
		var selectedPeer *Peer
		var lastFailedAddr string
		if req.Peer != nil && req.RetryCount >= MaxRetriesBeforeRotate {
			lastFailedAddr = req.Peer.Address()
		}
		eligible := func(peer *Peer) bool {
			if peer == nil || !peer.IsConnected() || peer.ShouldBan() || !peer.CanServeWitnesses() {
				return false
			}
			addr := peer.Address()
			if peerInflight[addr] >= MaxBlocksPerPeer {
				return false
			}
			// Skip the peer that just timed out on this block
			if lastFailedAddr != "" && addr == lastFailedAddr {
				return false
			}
			// Skip any peer that has already told us (via notfound) it
			// doesn't have this block — otherwise we round-robin back to
			// haskoin / other partially-synced peers and burn CPU plus
			// produce millions of log lines for the same misses.
			if req.FailedPeers != nil {
				if _, failed := req.FailedPeers[addr]; failed {
					return false
				}
			}
			return true
		}

		// 1. The peer that sent us this header (Core HeadersDirectFetchBlocks
		//    asks pfrom). A peer that has not announced the block may not
		//    have it, and Core's ProcessGetBlockData ignores a getdata for an
		//    unknown hash without a notfound — so it looks mute while it keeps
		//    relaying tx (live 975896 on 2026-11-15: two such picks, ~57s).
		//    Like Core's CanDirectFetch, only once our tip is recent: during
		//    IBD body download headersSynced is already true, and preferring
		//    announcers would send every head-of-line body to the few peers
		//    that have announced anything (the header sync peer).
		atTip := sm.headersSynced && !sm.ibdActive.Load()
		if a := sm.blockAnnouncer[req.Hash]; atTip && eligible(a) {
			selectedPeer = a
		}
		// 2. At tip, any other peer whose announced headers cover this height
		//    (Core FindNextBlocksToDownload only considers peers whose
		//    pindexBestKnownBlock includes the block). Not during IBD (see
		//    atTip). SyncedHeaders is a height, not a hash, so a peer on a
		//    competing branch at the same height also qualifies; if it lacks
		//    the block, the 16s mute rotation moves on as before.
		if selectedPeer == nil && atTip {
			for i := 0; i < len(peers); i++ {
				idx := (peerIdx + i) % len(peers)
				peer := peers[idx]
				if peer.SyncedHeaders() < req.Height || !eligible(peer) {
					continue
				}
				selectedPeer = peer
				peerIdx = (idx + 1) % len(peers)
				break
			}
		}
		// 3. Round-robin over every connected peer (none announced it, or
		//    every announcer is busy / already failed this block).
		for i := 0; selectedPeer == nil && i < len(peers); i++ {
			idx := (peerIdx + i) % len(peers)
			peer := peers[idx]
			if !eligible(peer) {
				continue
			}
			selectedPeer = peer
			peerIdx = (idx + 1) % len(peers)
		}
		// If no alternative found, fall back to any available peer
		// (including FailedPeers — liveness > avoidance when all else fails).
		if selectedPeer == nil && (lastFailedAddr != "" || req.FailedPeers != nil) {
			for _, peer := range peers {
				if !peer.IsConnected() {
					continue
				}
				if peerInflight[peer.Address()] >= MaxBlocksPerPeer {
					continue
				}
				selectedPeer = peer
				break
			}
		}

		if selectedPeer == nil {
			// All peers are at max capacity
			break
		}

		// Mark request as in-flight. Consume any leftover stall/notfound
		// backoff so a later mute timeout is not still gated by it
		// (checkStaleRequests used to leave NextRetryAt set, so the
		// 100ms request tick skipped the rotate).
		req.Peer = selectedPeer
		req.State = BlockDownloadInFlight
		req.RequestAt = time.Now().Add(requestJitter())
		req.NextRetryAt = time.Time{}
		sm.inflight[req.Hash] = req
		peerInflight[selectedPeer.Address()]++

		// Add to batch for this peer
		peerRequests[selectedPeer] = append(peerRequests[selectedPeer], &InvVect{
			Type: InvTypeWitnessBlock,
			Hash: req.Hash,
		})
	}

	// Save round-robin index for next call
	sm.peerRoundIdx = peerIdx

	// Send batched getdata requests, capped at MaxGetDataSize=1000 items per
	// message (Bitcoin Core MAX_GETDATA_SZ, net_processing.cpp:128). Previously
	// the entire invList was sent as one message, allowing up to MaxInvVects
	// (50000) items — 50× the protocol limit.
	for peer, invList := range peerRequests {
		for start := 0; start < len(invList); start += MaxGetDataSize {
			end := start + MaxGetDataSize
			if end > len(invList) {
				end = len(invList)
			}
			batch := invList[start:end]
			if !peer.SendMessage(&MsgGetData{InvList: batch}) {
				// #73/#74: the getdata never left the box (send queue full
				// or peer quitting). Revert these requests IMMEDIATELY —
				// leaving them InFlight against a request that was never
				// sent is exactly the chronic 30s+ tip stall (964241,
				// 964255: peers "never delivered" blocks they were never
				// asked for). Short retry backoff; requestBlocks' round-
				// robin picks a different peer next tick.
				// Already holding sm.mu (this function's outer lock);
				// re-Lock here deadlocked the download loop on a full
				// send queue.
				for _, inv := range batch {
					if req, ok := sm.inflight[inv.Hash]; ok && req.Peer == peer {
						req.State = BlockDownloadPending
						req.Peer = nil
						req.NextRetryAt = time.Now().Add(2 * time.Second)
						delete(sm.inflight, inv.Hash)
					}
				}
				log.Printf("sync: getdata batch of %d DROPPED for %s — requests reverted to pending",
					len(batch), peer.Address())
			}
		}
	}

}

// checkStaleRequests detects and handles timed-out block requests, and at tip
// hedges backup getdata requests to other announcing peers when a slow or
// mid-body stalled peer has not finished within TipBackupTimeout.
func (sm *SyncManager) checkStaleRequests() {
	type tipHedge struct {
		peer *Peer
		req  *blockRequest
	}
	var hedges []tipHedge

	sm.mu.Lock()

	now := time.Now()
	timedOut := 0
	evictedDead := 0
	var dead []wire.Hash256
	var stale []*blockRequest
	atTip := sm.headersSynced && !sm.ibdActive.Load()
	var peerInflight map[string]int
	if atTip && sm.peerMgr != nil && len(sm.inflight) > 0 {
		peerInflight = make(map[string]int, len(sm.inflight))
		for _, r := range sm.inflight {
			if r != nil && r.Peer != nil {
				peerInflight[r.Peer.Address()]++
			}
		}
	}
	for hash, req := range sm.inflight {
		// W13 fix: if the owning peer is gone (disconnected or flagged for
		// ban), free the slot immediately — don't wait for the adaptive
		// timeout (up to 120 s × 16 slots per dead peer = the W8/W12 wedge).
		if req.Peer == nil || !req.Peer.IsConnected() || req.Peer.ShouldBan() {
			dead = append(dead, hash)
			continue
		}
		if now.Sub(req.RequestAt) > sm.requestTimeout(req) {
			stale = append(stale, req)
			continue
		}
		// At tip, if a peer stamped FirstByteAt and has still not finished
		// within TipBackupTimeout, hedge a backup getdata to another witness
		// peer that already announced this height so a mid-body stall or slow
		// peer does not delay tip connection for BaseStallTimeout (128s+).
		if atTip && !req.FirstByteAt.IsZero() && sm.peerMgr != nil {
			since := req.RequestAt
			if !req.LastBackupAt.IsZero() {
				since = req.LastBackupAt
			}
			if now.Sub(since) >= TipBackupTimeout {
				if backup := sm.selectTipBackupPeerLocked(req, peerInflight); backup != nil {
					if req.BackupPeers == nil {
						req.BackupPeers = make(map[string]struct{})
					}
					req.BackupPeers[backup.Address()] = struct{}{}
					req.LastBackupAt = now
					peerInflight[backup.Address()]++
					hedges = append(hedges, tipHedge{peer: backup, req: req})
					log.Printf("sync: tip block %d still in flight from %s after %s — hedging getdata to announcer %s",
						req.Height, req.Peer.Address(), now.Sub(req.RequestAt).Round(time.Millisecond), backup.Address())
				}
			}
		}
	}
	for _, hash := range dead {
		req := sm.inflight[hash]
		delete(sm.inflight, hash)
		if req != nil {
			releasePeerSlot(req)
		}
		evictedDead++
	}
	for _, req := range stale {
		if _, still := sm.inflight[req.Hash]; !still {
			continue
		}
		timedOut++
		// W35: do NOT score misbehavior for block-download timeouts.
		// Mute (no first byte) uses FirstByteTimeout and does not
		// double the complete-transfer window — that doubling is
		// why 967594's third rotation waited ~6 min.
		if req.FirstByteAt.IsZero() {
			addr := ""
			if req.Peer != nil {
				addr = req.Peer.Address()
			}
			log.Printf("sync: fetch no-first-byte height=%d peer=%s wait=%s ttfb-timeout=%s — rotating",
				req.Height, addr, now.Sub(req.RequestAt).Round(time.Millisecond), sm.requestTimeout(req))
			if sm.isPeerPipelineHeadLocked(req) {
				extra := sm.rotateMutePeerPipelineLocked(req)
				if extra > 1 {
					timedOut += extra - 1
				}
				continue
			}
		}
		sm.rotateTimedOutRequest(req)
	}
	if evictedDead > 0 {
		log.Printf("sync: evicted %d in-flight blocks from disconnected/banned peers", evictedDead)
	}
	if timedOut > 0 {
		log.Printf("sync: %d block requests timed out, will retry with peer rotation", timedOut)
	}
	sm.mu.Unlock()

	for _, h := range hedges {
		if !h.peer.SendMessage(&MsgGetData{InvList: []*InvVect{{Type: InvTypeWitnessBlock, Hash: h.req.Hash}}}) {
			sm.mu.Lock()
			delete(h.req.BackupPeers, h.peer.Address())
			sm.mu.Unlock()
		}
	}
}

// hasAlternateTipPeerLocked reports whether another eligible connected witness
// peer has already announced a height covering req.Height. Caller holds sm.mu.
func (sm *SyncManager) hasAlternateTipPeerLocked(req *blockRequest) bool {
	if sm.peerMgr == nil || req == nil {
		return false
	}
	ownerAddr := ""
	if req.Peer != nil {
		ownerAddr = req.Peer.Address()
	}
	for _, p := range sm.peerMgr.ConnectedPeers() {
		if p == nil || p == req.Peer || !p.IsConnected() || p.ShouldBan() || !p.CanServeWitnesses() {
			continue
		}
		addr := p.Address()
		if addr == ownerAddr {
			continue
		}
		if req.FailedPeers != nil {
			if _, failed := req.FailedPeers[addr]; failed {
				continue
			}
		}
		if p.SyncedHeaders() >= req.Height {
			return true
		}
	}
	return false
}

// selectTipBackupPeerLocked picks an eligible connected witness peer that
// already announced req.Height and has not yet been asked for req.
// Caller holds sm.mu.
func (sm *SyncManager) selectTipBackupPeerLocked(req *blockRequest, peerInflight map[string]int) *Peer {
	if sm.peerMgr == nil || req == nil {
		return nil
	}
	ownerAddr := ""
	if req.Peer != nil {
		ownerAddr = req.Peer.Address()
	}
	for _, p := range sm.peerMgr.ConnectedPeers() {
		if p == nil || p == req.Peer || !p.IsConnected() || p.ShouldBan() || !p.CanServeWitnesses() {
			continue
		}
		addr := p.Address()
		if addr == ownerAddr {
			continue
		}
		if peerInflight[addr] >= MaxBlocksPerPeer {
			continue
		}
		if req.FailedPeers != nil {
			if _, failed := req.FailedPeers[addr]; failed {
				continue
			}
		}
		if req.BackupPeers != nil {
			if _, asked := req.BackupPeers[addr]; asked {
				continue
			}
		}
		if p.SyncedHeaders() >= req.Height {
			return p
		}
	}
	return nil
}

// getStallTimeout returns the current stall timeout for a peer.
func (sm *SyncManager) getStallTimeout(peer *Peer) time.Duration {
	if peer == nil {
		return BlockRequestTimeout
	}
	timeout, ok := sm.peerStallTimeout[peer.Address()]
	if !ok {
		return BaseStallTimeout
	}
	return timeout
}

// requestTimeout is the per-request download deadline. Mute (no first
// byte of the body) uses FirstByteTimeout (or TipFirstByteTimeout at tip when
// another peer has already announced the block's height) so we rotate in
// seconds, not the 128s complete-transfer window. Once bytes are flowing, the
// complete-transfer timeout (BaseStallTimeout, possibly adapted) applies.
//
// Non-head inflight bodies on the same peer are waiting on the
// connection, not on a mute peer — live 9ccaa90 cancelled 9 of 10
// inflight at 16s while the head was still arriving. They get a long
// timeout until they become the head (armPeerPipelineHeadLocked).
func (sm *SyncManager) requestTimeout(req *blockRequest) time.Duration {
	if req == nil {
		return BaseStallTimeout
	}
	timeout := sm.getStallTimeout(req.Peer)
	if req.Peer != nil && !sm.isPeerPipelineHeadLocked(req) {
		return 24 * time.Hour
	}
	if req.FirstByteAt.IsZero() {
		if sm.headersSynced && !sm.ibdActive.Load() && TipFirstByteTimeout < timeout && sm.hasAlternateTipPeerLocked(req) {
			return TipFirstByteTimeout
		}
		if FirstByteTimeout < timeout {
			return FirstByteTimeout
		}
	}
	return timeout
}

// retractNonBlockFirstByte clears a first-byte stamp that the v2
// length-only header hook applied to a message that was not a `block`.
// BIP324 encrypts the command inside the payload, so the hook fires with
// cmd=="" for every payload ≥80 bytes. A compact block (~162 KiB on live
// 967624 and 967626) is not the getdata body: leaving FirstByteAt set
// switches requestTimeout from FirstByteTimeout (16s) to BaseStallTimeout
// (128s) and rotateTimedOutRequest then doubles it. Live 416cbeb 23:13Z:
// 967626 first-byte size=162004 ttfb=-130ms from 71.183.49.199, then
// 4m22s of silence (256s doubled window) while Core sat on that tip.
func (sm *SyncManager) retractNonBlockFirstByte(peer *Peer) {
	if peer == nil {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for _, req := range sm.inflight {
		if req == nil || req.Peer != peer || req.FirstByteAt.IsZero() {
			continue
		}
		log.Printf("sync: fetch first-byte retracted height=%d peer=%s size=%d — not a block body",
			req.Height, peer.Address(), req.PayloadSize)
		sm.dropTtfbLocked(peer.Address(), req.Height)
		req.FirstByteAt = time.Time{}
		req.PayloadSize = 0
	}
}

// noteBlockFirstByte stamps FirstByteAt on the oldest inflight request
// from peer that has not yet seen a body byte. v1 calls this when the
// 24-byte "block" header arrives; v2 when a payload long enough to be a
// block starts. Caller must NOT hold sm.mu.
func (sm *SyncManager) noteBlockFirstByte(peer *Peer, payloadLen uint32) {
	if peer == nil {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	var oldest *blockRequest
	for _, req := range sm.inflight {
		if req.Peer != peer || !req.FirstByteAt.IsZero() {
			continue
		}
		// Lowest height, not earliest RequestAt: we issue getdata in
		// height order and the peer sends one body at a time. RequestAt
		// jitter plus map iteration made live 9ccaa90 stamp height
		// 967608 while the payload size matched 967597.
		if oldest == nil || req.Height < oldest.Height {
			oldest = req
		}
	}
	if oldest == nil {
		return
	}
	now := time.Now()
	oldest.FirstByteAt = now
	if payloadLen > 0 {
		oldest.PayloadSize = payloadLen
	}
	ttfb := time.Duration(0)
	if !oldest.RequestAt.IsZero() {
		ttfb = now.Sub(oldest.RequestAt)
	}
	head := sm.isPeerPipelineHeadLocked(oldest)
	log.Printf("sync: fetch first-byte height=%d peer=%s ttfb=%s size=%d inflight=%d head=%v",
		oldest.Height, peer.Address(), ttfb.Round(time.Millisecond), payloadLen, len(sm.inflight), head)
	sm.recordTtfbLocked(peer.Address(), ttfb, payloadLen, oldest.Height, head)
	sm.maybeLogTtfbDistLocked()
}

// logFetchLocked emits the complete-fetch rate line. Caller holds sm.mu.
func (sm *SyncManager) logFetchLocked(req *blockRequest, peer *Peer) {
	if req == nil {
		return
	}
	wait := time.Duration(0)
	ttfb := time.Duration(0)
	now := time.Now()
	if !req.RequestAt.IsZero() {
		wait = now.Sub(req.RequestAt)
		if wait < 0 {
			wait = 0
		}
	}
	if !req.FirstByteAt.IsZero() && !req.RequestAt.IsZero() {
		ttfb = req.FirstByteAt.Sub(req.RequestAt)
		if ttfb < 0 {
			ttfb = 0
		}
	} else {
		ttfb = wait
	}
	size := int(req.PayloadSize)
	rate := 0
	if wait > 0 && size > 0 {
		rate = int(float64(size) / wait.Seconds())
	}
	addr := ""
	if peer != nil {
		addr = peer.Address()
	}
	log.Printf("sync: fetch height=%d peer=%s ttfb=%s wait=%s size=%d rate=%d B/s inflight=%d queued=%d",
		req.Height, addr, ttfb.Round(time.Millisecond), wait.Round(time.Millisecond),
		size, rate, len(sm.inflight), len(sm.blockQueue))
}

// increaseStallTimeout doubles the timeout for a peer (adaptive backoff).
func (sm *SyncManager) increaseStallTimeout(peer *Peer) {
	if peer == nil {
		return
	}
	addr := peer.Address()
	current := sm.getStallTimeout(peer)
	newTimeout := current * 2
	if newTimeout > MaxStallTimeout {
		newTimeout = MaxStallTimeout
	}
	sm.peerStallTimeout[addr] = newTimeout
}

// decreaseStallTimeout reduces timeout on success (decay toward base).
func (sm *SyncManager) decreaseStallTimeout(peer *Peer) {
	if peer == nil {
		return
	}
	addr := peer.Address()
	current, ok := sm.peerStallTimeout[addr]
	if !ok || current <= BaseStallTimeout {
		return
	}
	// Decay by 25%
	newTimeout := current * 3 / 4
	if newTimeout < BaseStallTimeout {
		newTimeout = BaseStallTimeout
	}
	sm.peerStallTimeout[addr] = newTimeout
}

// HandleBlock processes a received block message.
func (sm *SyncManager) HandleBlock(peer *Peer, msg *MsgBlock) {
	// After Stop no block is stored: a peer goroutine that is still
	// unwinding must not start a block-store write that shutdown would then
	// have to wait for, or that would land after the DB is closed
	// ("panic: pebble: closed" in StoreBlockAt, testnet4 gate-5 repro
	// 2026-10-02).
	select {
	case <-sm.quit:
		return
	default:
	}

	hash := msg.Block.Header.BlockHash()

	// Mutation check on receipt, BEFORE any download state, storage or
	// validation sees the body (Core net_processing.cpp ProcessMessage
	// "block": IsBlockMutated when the parent is known -> Misbehaving
	// "mutated block", RemoveBlockRequest(hash, this peer), return). The
	// body says nothing about the block: it is not stored (a stored body
	// would satisfy HasBlock and be replayed from disk forever), the block
	// is not marked failed, and the request goes back to the queue for
	// another peer.
	if sm.rejectMutatedOnReceipt(peer, msg.Block, hash) {
		return
	}

	sm.mu.Lock()
	delete(sm.blockAnnouncer, hash) // body is here; no further direct fetch
	nh := sm.nextHeight
	req, ok := sm.inflight[hash]
	if !ok {
		// Block not in-flight — it may have timed out but the peer sent it late.
		// Check if it's still in our queue (pending retry). If so, accept it.
		req = sm.findInQueue(hash)
		if req == nil {
			nh := sm.nextHeight
			sm.mu.Unlock()
			// Not in queue either — process as an unsolicited block
			// (e.g., announced via inv from a miner).
			// First, add its header to the header index (headers-first requirement).
			log.Printf("sync: received unsolicited block %s from %s, processing header first", hash, peer.Address())
			resolvedHeight := false
			if sm.headerIndex != nil {
				// minPowChecked=false: this is an unsolicited P2P block whose
				// header has NOT been through the PRESYNC pipeline.  AddHeader
				// will enforce the MinimumChainWork gate itself.
				node, err := sm.headerIndex.AddHeader(msg.Block.Header, false)
				if err == nil && node != nil {
					log.Printf("sync: added header for unsolicited block (height %d)", node.Height)
					nh = node.Height
					resolvedHeight = true
					peer.UpdateSyncedHeaders(node.Height)
				} else if err == consensus.ErrDuplicateHeader {
					// Header already in the index — look up its canonical height.
					// Without this we would slot the block at pending[sm.nextHeight]
					// even though its true height differs, causing ConnectBlock
					// to reject it every retry ("prev != tip") for the lifetime
					// of the stuck slot. See W49 cascade-loop investigation.
					if existing := sm.headerIndex.GetNode(hash); existing != nil {
						if existing.Status.IsInvalid() {
							// Core BLOCK_CACHED_INVALID: a block we already
							// judged invalid is not processed again. Not a
							// punishment by itself (Core spares inbound peers).
							log.Printf("sync: ignoring unsolicited block %s from %s: already known invalid",
								hash.String()[:16], peer.Address())
							return
						}
						nh = existing.Height
						resolvedHeight = true
						peer.UpdateSyncedHeaders(existing.Height)
						// Ignore duplicate deliveries of a block already on the
						// active validated chain (e.g. the slower leg of a
						// hedged at-tip fetch finishing after the backup won).
						if sm.chainMgr != nil {
							if tipHash, tipH := sm.chainMgr.BestBlock(); tipHash != (wire.Hash256{}) && existing.Height <= tipH {
								if tipNode := sm.headerIndex.GetNode(tipHash); tipNode != nil && tipNode.GetAncestor(existing.Height) == existing {
									peer.UpdateSyncedBlocks(existing.Height)
									return
								}
							}
						}
					}
				} else if err != nil {
					log.Printf("sync: failed to add header for unsolicited block: %v — dropping", err)
				}
			}
			if !resolvedHeight {
				// Can't position this block in the pipeline without a known
				// height — dropping is safer than slotting at an arbitrary
				// cursor.
				return
			}
			// G19c fTooFarAhead gate (Bitcoin Core validation.cpp:4325).
			// An unrequested block more than MIN_BLOCKS_TO_KEEP (288) heights
			// ahead of our active tip is dropped without further processing.
			// Mirrors Core's `if (fTooFarAhead) return true;` on the
			// !fRequested path. Solicited (queue-driven) blocks are exempt
			// because they go through the inflight/blockQueue path above.
			if sm.chainMgr != nil {
				_, activeHeight := sm.chainMgr.BestBlock()
				if consensus.IsTooFarAhead(nh, activeHeight) {
					log.Printf("sync: dropping unsolicited block height=%d too far ahead of tip=%d (limit=%d)",
						nh, activeHeight, activeHeight+int32(storage.MinBlocksToKeep))
					return
				}
			}
			// #126 (2026-05-27): hand the block straight to validation. The
			// body persistence is folded into ConnectBlock's atomic batch
			// (chainmanager.go: every persistence arm now calls
			// chainDB.StoreBlockAtBatch in the same batch as undo data +
			// height map + UTXO set + chainstate). Pre-#126 the unsolicited
			// arm had to call StoreBlockAt + MarkDataStored ahead of the
			// channel send (the #115 fix); that pre-store is now redundant
			// for the active-tip path because ConnectBlock owns body
			// persistence end-to-end and a crash mid-write can no longer
			// leave the chainstate ahead of the body. The
			// inflight/queued arm below KEEPS its pre-store: those bodies
			// are downloaded along the headers-first projected best chain
			// and may belong to a side branch whose ancestors must be on
			// disk before ReorgTo's GetBlock can replay them. An unsolicited
			// block is by definition a single miner-announced inv whose
			// only role is to extend the active tip, so there is no
			// side-branch-ancestor that must be pre-staged.
			//
			// If ConnectBlock fails (e.g., heavier side branch triggers a
			// reorg, but the side branch's other body is missing from disk
			// because no queue download ran), the failure is loud and the
			// block can be re-requested.
			//
			// Mirrors haskoin f768a01 which removed the active-tip
			// putBlock from submitBlock once connectBlockAt's WriteBatch
			// folded in the body store.
			peer.UpdateSyncedBlocks(nh)
			select {
			case sm.validationChan <- &blockWithRequest{
				block: msg.Block,
				req:   &blockRequest{Hash: hash, Height: nh, State: BlockDownloadReceived},
				from:  peer,
			}:
			default:
				log.Printf("sync: validation channel full, dropping unsolicited block")
			}
			return
		}
		// Accept the late block: remove from queue's pending state
		if req.Height == nh || req.Height == nh+1 {
			log.Printf("sync: received late block height=%d (nextH=%d) from %s",
				req.Height, nh, peer.Address())
		}
		req.pipelineBlock = msg.Block
		req.State = BlockDownloadReceived
		if req.FirstByteAt.IsZero() {
			req.FirstByteAt = time.Now()
		}
		sm.logFetchLocked(req, peer)
		sm.mu.Unlock()
	} else {
		if req.Height == nh || req.Height == nh+1 {
			log.Printf("sync: received block height=%d (nextH=%d) from %s, sending to validation",
				req.Height, nh, peer.Address())
		}
		delete(sm.inflight, hash)
		req.pipelineBlock = msg.Block
		req.State = BlockDownloadReceived
		if req.FirstByteAt.IsZero() {
			req.FirstByteAt = time.Now()
		}
		sm.logFetchLocked(req, peer)

		// Reduce stall timeout for successful peer, and arm the next pipeline
		// head on whichever peer held the inflight slot.
		sm.decreaseStallTimeout(peer)
		slotOwner := req.Peer
		if slotOwner == nil {
			slotOwner = peer
		}
		sm.armPeerPipelineHeadLocked(slotOwner)
		sm.mu.Unlock()
	}

	peer.UpdateSyncedBlocks(req.Height)

	// Store block to database. Use StoreBlockAt so the flat-file
	// BlockFileInfo metadata records the chain height for this block.
	//
	// #126 (2026-05-27): this pre-store is RETAINED (not removed like the
	// unsolicited arm above) because the inflight/queued arm sees blocks
	// downloaded along the headers-first projected best chain — including
	// blocks that may belong to a side branch whose ancestors must be
	// resident on disk before ReorgTo's GetBlock can replay them. The
	// ConnectBlock atomic batch now ALSO stages the body via
	// StoreBlockAtBatch (chainmanager.go), so this pre-store is a no-op
	// on the hot path (HasBlock short-circuit) and acts purely as
	// side-branch staging for the out-of-order-P2P-fork case.
	//
	// MarkDataStored stays because side-branch nodes that have a body on
	// disk but have not yet been ConnectBlock'd need the in-memory flag
	// so recalculateBestTipLocked treats them as candidate tips.
	if sm.chainDB != nil {
		if err := sm.chainDB.StoreBlockAt(hash, msg.Block, req.Height); err != nil {
			log.Printf("sync: failed to store block %s: %v", hash.String()[:16], err)
		} else {
			// G1/G3 fix (W101): mark the header-index node as having block data
			// stored on disk. Mirrors Bitcoin Core's ReceivedBlockTransactions
			// (validation.cpp) which sets BLOCK_HAVE_DATA after the block body
			// lands on disk. This allows recalculateBestTipLocked to filter
			// data-absent nodes from chain selection.
			sm.headerIndex.MarkDataStored(hash)
		}
	}

	// Send to validation pipeline.
	// Use a non-blocking send to avoid blocking the peer's readHandler.
	// If the channel is full, the block is already persisted to DB, so we
	// reset its state to pending. The stall detector or next request cycle
	// will re-download it (from DB via fast path). This prevents unbounded
	// goroutine/memory growth from the old goroutine-fallback approach.
	select {
	case sm.validationChan <- &blockWithRequest{block: msg.Block, req: req, from: peer}:
		// Sent immediately
	default:
		// Pipeline backed up — block is already stored to DB.
		// Reset state so it gets re-requested when pipeline drains.
		sm.mu.Lock()
		req.State = BlockDownloadPending
		req.Peer = nil
		sm.mu.Unlock()
	}
}

// segwitActiveAfter reports DeploymentActiveAfter(prev, SEGWIT): segwit
// rules apply to the child of prev.
func (sm *SyncManager) segwitActiveAfter(prev *consensus.BlockNode) bool {
	if sm.chainParams == nil {
		return true
	}
	return prev.Height+1 >= sm.chainParams.SegwitHeight
}

// rejectMutatedOnReceipt runs Core's IsBlockMutated on a block that arrived
// over the wire, when its parent header is known (Core checks only then: the
// segwit rule set depends on the parent). On mutation it punishes the sender,
// frees only THAT peer's in-flight entry for the hash (noting it as a failed
// source so the retry goes elsewhere) and returns true; the caller drops the
// body. Nothing else changes: the block is not marked failed and nothing is
// stored. Cost: one txid + wtxid pass over the block (a few ms per MB).
func (sm *SyncManager) rejectMutatedOnReceipt(peer *Peer, block *wire.MsgBlock, hash wire.Hash256) bool {
	if sm.headerIndex == nil || block == nil {
		return false
	}
	prev := sm.headerIndex.GetNode(block.Header.PrevBlock)
	if prev == nil {
		return false
	}
	why := consensus.BlockMutation(block, sm.segwitActiveAfter(prev))
	if why == nil {
		return false
	}
	addr := ""
	if peer != nil {
		addr = peer.Address()
	}
	freed := false
	sm.mu.Lock()
	if req, ok := sm.inflight[hash]; ok && (req.Peer == nil || req.Peer == peer) {
		req.noteFailedPeer(addr)
		releasePeerSlot(req)
		req.NextRetryAt = time.Time{}
		delete(sm.inflight, hash)
		sm.armPeerPipelineHeadLocked(peer)
		freed = true
	}
	sm.mu.Unlock()
	log.Printf("sync: mutated block %s (height %d) from %s: %v — punishing the sender, not marking the block, re-requesting elsewhere (in-flight freed=%v)",
		hash.String()[:16], prev.Height+1, addr, why, freed)
	if peer != nil {
		peer.Misbehaving(100, fmt.Sprintf("mutated block: %v", why))
	}
	return true
}

// discardMutatedBody handles a body found MUTATED after it was accepted for
// processing (validation / connect): forget it on disk and in memory, punish
// the peer that delivered it over the wire (bwr.from; a disk replay punishes
// nobody), free the request and put it back in the queue for another peer.
// The block itself is never marked failed (Core BLOCK_MUTATED).
func (sm *SyncManager) discardMutatedBody(bwr *blockWithRequest, why error) {
	if bwr == nil || bwr.req == nil {
		return
	}
	hash := bwr.req.Hash
	if sm.chainDB != nil {
		if err := sm.chainDB.ForgetBlockBody(hash); err != nil {
			log.Printf("sync: mutated block %s: forgetting the stored body failed: %v", hash.String()[:16], err)
		}
	}
	if sm.headerIndex != nil {
		sm.headerIndex.ClearDataStored(hash)
	}
	from := bwr.from
	addr := ""
	if from != nil {
		addr = from.Address()
	}
	sm.mu.Lock()
	req := bwr.req
	req.noteFailedPeer(addr)
	req.pipelineBlock = nil
	if cur, ok := sm.inflight[hash]; ok && cur == req {
		delete(sm.inflight, hash)
	}
	releasePeerSlot(req)
	req.NextRetryAt = time.Time{}
	sm.mu.Unlock()
	log.Printf("sync: mutated body for block %d (%s) from %q: %v — body discarded, block NOT marked, re-requesting",
		req.Height, hash.String()[:16], addr, why)
	if from != nil {
		from.Misbehaving(100, fmt.Sprintf("mutated block: %v", why))
	}
}

// validationWorker validates blocks from the validation channel.
func (sm *SyncManager) validationWorker() {
	defer sm.wg.Done()

	for {
		select {
		case bwr := <-sm.validationChan:
			if bwr == nil {
				continue
			}

			// Recover from panics to keep the pipeline alive
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("sync: PANIC in validation worker for block height=%d hash=%s: %v",
							bwr.req.Height, bwr.req.Hash.String()[:16], r)
						// Reset block to pending so stall detector can retry
						sm.mu.Lock()
						bwr.req.State = BlockDownloadPending
						bwr.req.Peer = nil
						sm.mu.Unlock()
					}
				}()

				// Basic sanity check
				err := consensus.CheckBlockSanity(bwr.block, sm.chainParams.PowLimit)
				if err != nil {
					log.Printf("sync: block %s (height %d) failed sanity check: %v",
						bwr.req.Hash.String()[:16], bwr.req.Height, err)
					// BLOCK_MUTATED defense (Bitcoin Core validation.cpp:3843-3911):
					// The following errors all map to BLOCK_MUTATED (transient) in
					// Core — the block must be rejected but the block HASH must NOT
					// be marked permanently invalid, because the same hash can arrive
					// in a legitimate (non-mutated) form from an honest peer later.
					//
					// ErrBlockMutated: CVE-2012-2459 merkle-tree mutation. Duplicate
					//   adjacent leaves produce the same root as the legitimate block;
					//   the legitimate block has the same hash and is still valid.
					//   Core ref: validation.cpp:3850-3858 ("bad-txns-duplicate",
					//   BLOCK_MUTATED).
					//
					// ErrBadMerkleRoot: wrong block body delivered for a known-good
					//   header. In headers-first sync a misbehaving peer can send wrong
					//   transaction bytes for a header we already accepted. The block
					//   hash (which commits only to the header, including the declared
					//   MerkleRoot) is still valid; another peer may deliver the correct
					//   body. Core ref: validation.cpp:3843-3848 ("bad-txnmrklroot",
					//   BLOCK_MUTATED).
					//
					// ErrBadWitnessNonceSize / ErrUnexpectedWitnessInBlock: witness
					//   malleation. Witness data is NOT committed to by the block hash;
					//   an attacker can modify witness bytes on a valid block without
					//   changing its hash. Core ref: validation.cpp:3870-3916
					//   (CheckWitnessMalleation, BLOCK_MUTATED).
					// Core BLOCK_TIME_FUTURE (time-too-new): a header-receipt
					// wall-clock gate, not a verdict on the block — never
					// marked, never punished (net_processing.cpp
					// MaybePunishNodeForBlock: BLOCK_TIME_FUTURE -> break).
					// It was a persisted mark + Misbehaving(100) here. Hold it
					// and re-request later.
					if consensus.IsHeaderTimeFutureErr(err) {
						sm.requeueForRedownload(bwr)
						return
					}
					transientMutation := errors.Is(err, consensus.ErrBlockMutated) ||
						errors.Is(err, consensus.ErrBadMerkleRoot) ||
						errors.Is(err, consensus.ErrBadWitnessNonceSize) ||
						errors.Is(err, consensus.ErrUnexpectedWitnessInBlock)
					if transientMutation {
						// Normally caught on receipt (rejectMutatedOnReceipt);
						// reached for a block whose parent was unknown then,
						// or a body replayed from disk. HandleBlock stored the
						// body before validation: forget it, or the fast path
						// would replay the same bad bytes forever.
						sm.discardMutatedBody(bwr, err)
						return
					}
					if !transientMutation {
						// Mark failed (+ descendants, persisted, best header
						// recomputed) — the same verdict path as a ConnectBlock
						// consensus failure. The connect loop then drops it
						// via its known-invalid gate instead of connecting it.
						sm.markBlockFailed(bwr.req.Hash)
					}
					// Penalize the peer that sent the invalid block (the peer
					// is bad regardless: they shipped either an invalid block
					// or a mutated one).
					if p := bwr.deliverer(); p != nil {
						p.Misbehaving(100, fmt.Sprintf("invalid block: %v", err))
					}
					// On transient mutation, requeue for re-download from a
					// different peer instead of routing to the connection
					// pipeline (which would skip the height entirely).
					if transientMutation {
						sm.requeueForRedownload(bwr)
						return
					}
					// Still send to connection pipeline so it can skip this height
					// and continue with subsequent blocks. Mark it as failed so
					// connectionWorker knows to skip it.
					//
					// W64 (thread A): non-blocking send.  If connectionChan is
					// saturated we used to park here, which backed up
					// validationChan and caused the net handler to drop incoming
					// blocks ("validation channel full, dropping unsolicited
					// block" — see W63 profile).  Falling through to re-queue
					// lets validationChan keep draining; the block is already
					// stored to DB (handleBlock) and will be re-delivered via
					// the stall detector's re-request path once pressure eases.
					sm.mu.Lock()
					bwr.req.pipelineBlock = bwr.block
					bwr.req.State = BlockDownloadValidated
					sm.mu.Unlock()
					select {
					case sm.connectionChan <- bwr:
					case <-sm.quit:
						return
					default:
						sm.requeueForRedownload(bwr)
					}
					return
				}

				sm.mu.Lock()
				bwr.req.pipelineBlock = bwr.block
				bwr.req.State = BlockDownloadValidated
				sm.mu.Unlock()

				// Send to connection pipeline.
				//
				// W64 (thread A): non-blocking send with re-queue fallback.
				// See the comment above the failed-sanity send for context —
				// same rationale, same fallback path.  Dropping validated
				// work here is safe because the block body is persisted to
				// chainDB before this point (handleBlock line ~1365) and
				// the stall detector will re-request it once connectionChan
				// drains.
				select {
				case sm.connectionChan <- bwr:
				case <-sm.quit:
					return
				default:
					sm.requeueForRedownload(bwr)
				}
			}()

		case <-sm.quit:
			return
		}
	}
}

// requeueForRedownload resets a block's download state so the stall
// detector / next request cycle will re-download it.  Used as the
// back-pressure fallback when the validationWorker cannot push to
// connectionChan without blocking.  The block body has already been
// persisted to chainDB by handleBlock(), so re-download hits the DB
// fast path — no network round-trip is forced by the requeue.
//
// Rate-limited logging prevents a saturated pipeline from flooding the
// log; the progressLogger already reports validCh/connCh saturation
// every 10s, which is sufficient telemetry for this condition.
//
// W64 (thread A): added to break the single-validationWorker deadlock
// where a blocking send to a full connectionChan backed up validationChan
// and caused the 6-min stall cycle diagnosed in W63.
func (sm *SyncManager) requeueForRedownload(bwr *blockWithRequest) {
	if bwr == nil || bwr.req == nil {
		return
	}
	sm.mu.Lock()
	bwr.req.State = BlockDownloadPending
	bwr.req.Peer = nil
	delete(sm.inflight, bwr.req.Hash)
	sm.mu.Unlock()

	now := time.Now()
	last := sm.lastRequeueLog.Load()
	if last == 0 || now.Sub(time.Unix(0, last)) >= 30*time.Second {
		if sm.lastRequeueLog.CompareAndSwap(last, now.UnixNano()) {
			log.Printf("sync: connection channel saturated, re-queued block %d (%s) for later re-download",
				bwr.req.Height, bwr.req.Hash.String()[:16])
		}
	}
}

// fastPathDispatch reads a locally-persisted block from chainDB and queues
// it for validation, bypassing the network request cycle. Called by
// requestBlocks after the main lock is released, once per Pending block
// whose body the local chainDB already has on disk.
//
// Re-checks req.State under the lock because HandleBlock (via unsolicited
// inv or a racing arrival) may have advanced it between the outer
// collection and this call; a disk read + re-push would cause
// double-validation.
//
// On channel saturation or a surprise GetBlock miss, req stays Pending
// and the next requestBlocks tick will retry.
func (sm *SyncManager) fastPathDispatch(req *blockRequest) {
	if sm.chainDB == nil {
		return
	}
	block, err := sm.chainDB.GetBlock(req.Hash)
	if err != nil {
		// LOUD, and route around: HasBlock said the body exists but the
		// read failed (torn write / flatfile-index mismatch). Silence here
		// left the request diverted from the network every 100ms with no
		// trace — a silent-null hot path (#73 layer D). Flag the request
		// so requestBlocks stops diverting it and fetches from a peer.
		log.Printf("sync: FAST-PATH READ FAILED for block %s (h=%d) despite HasBlock=true: %v — falling back to network fetch",
			req.Hash.String()[:16], req.Height, err)
		sm.mu.Lock()
		req.FastPathFailed = true
		sm.mu.Unlock()
		return
	}

	sm.mu.Lock()
	if req.State != BlockDownloadPending {
		sm.mu.Unlock()
		return
	}
	req.pipelineBlock = block
	req.State = BlockDownloadReceived
	sm.mu.Unlock()

	select {
	case sm.validationChan <- &blockWithRequest{block: block, req: req}:
		// Queued for validation; state progresses via validationWorker.
	default:
		// Pipeline full. Revert so the next requestBlocks tick retries.
		sm.mu.Lock()
		req.State = BlockDownloadPending
		sm.mu.Unlock()
	}
}

// MaxPendingBlocks bounds the connection worker's pending map. W69a
// raised it 1024 → 2048 to absorb burst-arrival pileups during IBD
// without triggering the eviction path (which forces re-download of a
// validated block body). Invariant: DownloadWindow ≤ MaxPendingBlocks,
// enforced at startup (W67d).
const MaxPendingBlocks = 2048

// evictDistantPending re-queues blocks whose heights are beyond maxKeep
// for re-download. W69c: takes sm.mu once for a single pass over
// blockQueue instead of per evicted height (the old path held the lock
// O(N) times inside an inner O(M) scan, blocking requestBlocks for the
// duration of an eviction burst). `pending` is the connectionWorker's
// goroutine-local map, so deletes here need no lock.
func (sm *SyncManager) evictDistantPending(pending map[int32]*blockWithRequest, maxKeep int32) int {
	var evict []int32
	for h := range pending {
		if h > maxKeep {
			evict = append(evict, h)
		}
	}
	if len(evict) == 0 {
		return 0
	}
	evictSet := make(map[int32]struct{}, len(evict))
	for _, h := range evict {
		evictSet[h] = struct{}{}
	}
	sm.mu.Lock()
	for _, req := range sm.blockQueue {
		if _, ok := evictSet[req.Height]; ok {
			req.State = BlockDownloadPending
			req.Peer = nil
		}
	}
	sm.mu.Unlock()
	for _, h := range evict {
		delete(pending, h)
	}
	return len(evict)
}

// connectionWorker connects validated blocks to the chain in order.
func (sm *SyncManager) connectionWorker() {
	defer sm.wg.Done()

	// Buffer for out-of-order blocks
	pending := make(map[int32]*blockWithRequest)

	// Periodic retry timer: if the block at nextHeight is in pending but
	// ConnectBlock previously failed, we retry periodically instead of
	// waiting for new blocks to arrive on connectionChan.
	retryTicker := time.NewTicker(5 * time.Second)
	defer retryTicker.Stop()

	var lastPendingWarn time.Time // rate-limit "pending map too large" warnings

	connectPending := func() {
		// Halted: skip the whole connect loop.  Once the corruption
		// flag is latched (BUG-REPORT.md fix #4), connectPendingBlocks
		// is a no-op until the operator restarts. Prevents the 50k/min
		// retry storm we saw on May 1 (h=938361 wedge log).
		if sm.chainstateCorrupted.Load() || consensus.IsAborted() {
			return
		}

		// Evict blocks that are behind nextHeight (already connected or skipped)
		sm.mu.RLock()
		nh := sm.nextHeight
		sm.mu.RUnlock()
		for h := range pending {
			if h < nh {
				delete(pending, h)
			}
		}

		// If pending is too large, drop blocks that are far ahead
		// to prevent unbounded memory growth
		if len(pending) > MaxPendingBlocks {
			if time.Since(lastPendingWarn) >= 30*time.Second {
				log.Printf("sync: pending map too large (%d entries), evicting distant blocks", len(pending))
				lastPendingWarn = time.Now()
			}
			maxKeep := nh + int32(MaxPendingBlocks)
			sm.evictDistantPending(pending, maxKeep)
		}

		// Try to connect blocks in order, with panic recovery
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("sync: PANIC in connectionWorker while connecting blocks: %v", r)
					sm.mu.Lock()
					nh := sm.nextHeight
					for _, req := range sm.blockQueue {
						if req.Height == nh {
							req.State = BlockDownloadPending
							req.Peer = nil
							break
						}
					}
					sm.mu.Unlock()
					delete(pending, nh)
				}
			}()
			sm.connectPendingBlocks(pending)
		}()
	}

	for {
		select {
		case bwr := <-sm.connectionChan:
			if bwr == nil {
				continue
			}

			// Add to pending
			pending[bwr.req.Height] = bwr

			connectPending()

		case <-retryTicker.C:
			// Periodically retry connecting pending blocks.
			// This handles the case where ConnectBlock failed previously
			// and no new blocks are arriving on connectionChan.
			if len(pending) > 0 {
				connectPending()
			}

		case <-sm.quit:
			return
		}
	}
}

// connectPendingBlocks connects any blocks that are ready in order.
func (sm *SyncManager) connectPendingBlocks(pending map[int32]*blockWithRequest) {
	// Halt-on-corruption fast path (BUG-REPORT.md fix #4). Once
	// chainstateCorrupted is latched by an earlier ConnectBlock failure,
	// every subsequent call here is a no-op until the operator restarts
	// the node. Without this guard the retry ticker would re-enter the
	// connect loop every 5s and re-print the corruption banner.
	if sm.chainstateCorrupted.Load() {
		return
	}
	// Gate 6: after AbortNode no block is connected (Core: a fatal error
	// halts). The process is shutting down with a non-zero exit.
	if consensus.IsAborted() {
		return
	}

	// Snapshot boot with the pre-base header chain not yet backfilled: hold
	// every pending block (ConnectBlock would refuse with
	// ErrSnapshotHeadersIncomplete anyway). The retry ticker re-enters here.
	if sm.headerIndex != nil && sm.headerIndex.SnapshotHeadersPending() {
		return
	}

	sm.mu.Lock()
	nextHeight := sm.nextHeight
	sm.mu.Unlock()

	for {
		// Shutdown has begun: stop between blocks. Stop() waits for this
		// worker, and during IBD the pending map can hold hundreds of blocks;
		// draining them all is exactly what a SIGTERM must not wait for.
		// Leaving them unconnected is the same state as not having received
		// them yet — they are re-downloaded on the next start.
		select {
		case <-sm.quit:
			return
		default:
		}

		bwr, ok := pending[nextHeight]
		if !ok {
			break
		}

		// Known-invalid gate. A block already marked failed (by the
		// validation worker's context-free check, an earlier connect, a reorg
		// that failed on it, or invalidateblock) is never connected: drop it
		// and re-plan from the best valid header. Without this the IBD path,
		// whose ConnectBlock skips the sanity checks the worker already ran,
		// would connect a block the worker had just rejected.
		if sm.headerIndex != nil {
			if n := sm.headerIndex.GetNode(bwr.req.Hash); n != nil && n.Status.IsInvalid() {
				log.Printf("sync: dropping block %d (%s): already marked invalid",
					nextHeight, bwr.req.Hash.String()[:16])
				nextHeight = sm.purgeInvalidAndReplan(pending)
				continue
			}
		}

		// Connect the block
		if sm.chainMgr != nil {
			// MARKER FIRST (2026-09-02). Ask the durable coins marker whether
			// this block's effects are ALREADY in the persisted UTXO set
			// before attempting to apply them again.
			//
			// This loop used to learn that only from a failed connect: it
			// called ConnectBlock and routed to AdoptAppliedBlock when the
			// error contained "references missing UTXO" (the branch further
			// down). That inference cannot see a coinbase-only block — no
			// inputs, so no such error — and re-applying one puts its coinbase
			// output back even when a later block already spent it. Reachable
			// in normal operation, no crash required: any recovery that halts
			// below the coins marker leaves the tip low and this loop resumes
			// at tip+1 over blocks the persisted set already reflects.
			//
			// Core routes by the marker, never by an error: the tip comes FROM
			// coins_cache.GetBestBlock() (validation.cpp:4546 LoadChainTip) and
			// only blocks above it are rolled forward (validation.cpp:4773
			// ReplayBlocks). The error-string branch below stays as the
			// evidence-based repair for datadirs with no usable marker.
			releaseGate := sm.chainWriterGate()
			adopted, adoptErr := sm.chainMgr.AdoptIfAlreadyFlushed(bwr.block)
			releaseGate()
			if adoptErr != nil {
				log.Printf("sync: marker-first adopt at height %d failed: %v (falling through to connect)",
					nextHeight, adoptErr)
			} else if adopted {
				log.Printf("sync: height %d is already reflected in the persisted UTXO set "+
					"(coins marker); tip adopted, block NOT re-applied", nextHeight)
				bwr.req.State = BlockDownloadConnected
				delete(pending, nextHeight)
				sm.mu.Lock()
				sm.removeFromQueue(bwr.req.Hash)
				sm.nextHeight = nextHeight + 1
				sm.mu.Unlock()
				nextHeight++
				continue
			}

			// Recover from panics in ConnectBlock
			var connectErr error
			// sideBranchAccepted latches when the connect routed through the
			// side-branch-aware path and stored the block on a non-active
			// branch (reorg-drop fix part 2). It is a SUCCESS, not an error:
			// the active tip legitimately stays put, the cursor advances to
			// the next fork body, and a heavier fork tip later drives ReorgTo.
			var sideBranchAccepted bool
			// W75 instrumentation: wall-clock timing around the
			// ConnectBlock call.  Only success-path timings feed the
			// rolling window below (see post-call accumulator).
			_connStart := time.Now()
			func() {
				defer func() {
					if r := recover(); r != nil {
						// Gate 6: a panic mid-connect leaves the chain
						// view torn. The chain manager has already latched
						// AbortNode (latchOnPanic) when the panic came from
						// inside it; latch here too for a panic anywhere
						// else on this path. Never resume, never a verdict.
						connectErr = consensus.SystemFault("p2p connect",
							fmt.Errorf("%w: %v", consensus.ErrPanicDuringConnect, r))
						consensus.AbortNode(connectErr)
					}
				}()
				// reorg-drop fix part 2: post-IBD, route through the
				// side-branch-aware ProcessSubmittedBlock so a competing fork
				// forking BELOW the active tip is STORED (its bodies arrive
				// bottom-up, each lighter than the active chain) until the
				// fork tip's TotalWork overtakes the tip and triggers ReorgTo.
				// Raw ConnectBlock (chainmanager.go:512) rejects+discards such
				// a block ("does not connect to tip ... and has less work"),
				// which is exactly why fork bodies never accumulated (the
				// runtime-proven part-1 gap). During IBD proper we KEEP raw
				// ConnectBlock: blocks arrive in order and extend the tip, and
				// ConnectBlock intentionally refuses reorgs there (invariant 3).
				// The extension fast path is identical either way —
				// ProcessSubmittedBlock dispatches parent==tip straight to
				// ConnectBlock — so steady-state behaviour/performance is
				// unchanged (invariant 1).
				//
				// Exception (2026-10-03): during IBD a body whose parent is NOT
				// the active tip — a competing sibling/fork below or at the tip
				// — also takes the side-branch-aware path. Raw ConnectBlock can
				// only answer "does not connect to tip during IBD" for it, and
				// the cascade handler then evicted and re-fetched the same body
				// every 100 ms forever, wedging the cursor so even the valid
				// block extending the tip never connected (instrument
				// p2p-invalid-block-feed.py, scenario after/bip68, OBSERVED on
				// 985c117). Core's ActivateBestChain does not distinguish IBD
				// here. In-order IBD extensions — and a block above a gap on
				// the tip's own chain, which the cascade handler below re-fills
				// — keep raw ConnectBlock (invariant 1).
				// Chain-writer gate: a dumptxoutset rollback holds the chain
				// rewound; wait it out instead of connecting over the rewound
				// chainstate (Core NetworkDisable around TemporaryRollback).
				releaseGate := sm.chainWriterGate()
				defer releaseGate()
				if sm.chainMgr.IsIBD() && !sm.isForkOffActiveTip(bwr.req.Hash) {
					connectErr = sm.connectSanityCheckedBlock(bwr.block)
				} else {
					connectErr = sm.chainMgr.ProcessSubmittedBlock(bwr.block)
					if errors.Is(connectErr, consensus.ErrSideBranchAccepted) {
						// Side-branch store succeeded. Clear the error: this is
						// NOT a validation failure and must never reach the
						// wedge / chainstate-corruption path below (invariant 2).
						sideBranchAccepted = true
						connectErr = nil
					}
				}
			}()
			_connDurNs := time.Since(_connStart).Nanoseconds()

			if connectErr != nil && (consensus.IsSystemFault(connectErr) || consensus.IsAborted()) {
				// Gate 6: a local system fault (failed chainstate write after
				// a retry, coins-DB read error, panic) is never a verdict on
				// the block: no mark, no punishment, no corruption banner.
				// AbortNode is latched; the node shuts down and restarts on
				// its last durable batch, where this block is re-validated.
				log.Printf("[FATAL] sync: block %d (%s) not connected — system fault, not a verdict: %v",
					nextHeight, bwr.req.Hash.String()[:16], connectErr)
				break
			}
			if connectErr != nil && consensus.IsHeaderTimeFutureErr(connectErr) {
				// Core BLOCK_TIME_FUTURE: not a verdict, no punishment — the
				// block may simply be early (or our clock wrong). Keep it
				// pending; the retry ticker re-tries it.
				log.Printf("sync: block %d (%s) deferred: %v",
					nextHeight, bwr.req.Hash.String()[:16], connectErr)
				break
			}
			if connectErr != nil && consensus.IsMissingAncestorErr(connectErr) {
				// Not a verdict on the block: an ancestor header it needs is
				// not indexed yet. Keep it pending (no invalid mark, no
				// corruption latch, no peer penalty) and retry on the next
				// tick — fail closed, the way Core simply cannot reach this.
				log.Printf("sync: block %d (%s) deferred: %v",
					nextHeight, bwr.req.Hash.String()[:16], connectErr)
				break
			}
			if connectErr != nil && errors.Is(connectErr, consensus.ErrBlockMarkedInvalid) {
				// The block (or an ancestor on its branch) was marked failed
				// after the known-invalid gate above let it through — an
				// invalidateblock that ran while this connect was queued on
				// the chain locks (audit 2026-10-07 BB-4). Not a new verdict
				// and not the peer's fault: drop it and re-plan from the best
				// valid header, exactly like the gate. Never the
				// [CHAINSTATE-CORRUPTION] halt below.
				log.Printf("sync: dropping block %d (%s): marked invalid while queued to connect: %v",
					nextHeight, bwr.req.Hash.String()[:16], connectErr)
				nextHeight = sm.purgeInvalidAndReplan(pending)
				continue
			}
			if connectErr != nil && consensus.IsBlockMutationErr(connectErr) {
				// BLOCK_MUTATED (bad-witness-nonce-size, bad-witness-merkle-
				// match, unexpected-witness, bad-txnmrklroot, bad-txns-
				// duplicate): the BODY does not match the header, which says
				// nothing about the block. Core (validation.cpp
				// InvalidBlockFound skips BLOCK_MUTATED; net_processing.cpp
				// MaybePunishNodeForBlock punishes the source): drop the body
				// (memory AND disk — HandleBlock pre-stored it, and a stored
				// body is replayed via the fast path / stall nudge forever),
				// punish the peer that sent it, never mark the block, and
				// fetch it again from another peer. Before 2026-10-08 this
				// fell to the [CHAINSTATE-CORRUPTION] halt below and the
				// stall detector re-injected the same body every pass
				// ("block 5 is validated; nudging connect path") — any peer
				// could wedge the node with one witness-stripped block.
				log.Printf("sync: block %d (%s) body is mutated: %v — dropping the body, re-requesting from another peer",
					nextHeight, bwr.req.Hash.String()[:16], connectErr)
				delete(pending, nextHeight)
				sm.discardMutatedBody(bwr, connectErr)
				break
			}
			if bie, ok := consensus.AsBlockInvalid(connectErr); ok {
				// A consensus VERDICT (BlockInvalidError — never a missing
				// ancestor, a mutated body, a prevout missing from the local
				// UTXO set, or an I/O error; see consensus.blockVerdict). Do
				// what Core does (Chainstate::InvalidBlockFound + BlockChecked
				// -> MaybePunishNodeForBlock): mark the failing block
				// BLOCK_FAILED_VALID and its descendants FAILED_CHILD
				// (persisted), punish the peer that delivered it, drop it and
				// its descendants from the download queue, and continue on the
				// most-work VALID header chain — fetching the competitor.
				//
				// This used to fall through to the [CHAINSTATE-CORRUPTION]
				// latch below, which halted ALL block connection until a
				// restart: one invalid block from one peer froze the node,
				// and on restart the same peer could do it again.
				sm.handleConsensusInvalid(bwr, bie)
				nextHeight = sm.purgeInvalidAndReplan(pending)
				continue
			}
			if connectErr != nil {
				log.Printf("sync: failed to connect block %d (%s): %v",
					nextHeight, bwr.req.Hash.String()[:16], connectErr)

				// Check if this is a genuine validation failure vs. an ordering issue.
				// "does not connect to tip during IBD" means the previous block
				// was not connected — this is a cascading failure, NOT a bad block.
				errStr := connectErr.Error()
				isCascade := len(errStr) > 30 && errStr[:30] == "block does not connect to tip "

				if isCascade {
					// Check if a previous block was skipped, creating an
					// unrecoverable gap. If the chain tip is behind
					// nextHeight-1, the missing block was marked invalid and
					// removed from the queue. We need to re-download it.
					if sm.chainMgr != nil {
						_, tipH := sm.chainMgr.BestBlock()
						missingHeight := tipH + 1
						if missingHeight < nextHeight {
							// There is a gap: block at missingHeight was
							// skipped. Look it up in the header index and
							// re-insert it into the queue for re-download.
							sm.mu.Lock()
							alreadyQueued := false
							for _, req := range sm.blockQueue {
								if req.Height == missingHeight {
									alreadyQueued = true
									if req.State != BlockDownloadPending {
										req.State = BlockDownloadPending
										req.Peer = nil
										delete(sm.inflight, req.Hash)
									}
									// Do NOT clear a failure flag here. This
									// used to strip StatusInvalid "so it gets
									// re-downloaded" — a leftover from the
									// pre-2026-05-02 skip-on-failure handler
									// that no longer exists. Today the flag is
									// only set by a verdict or invalidateblock,
									// and clearing it silently undid the
									// operator's invalidation (Core: only
									// ReconsiderBlock resets BLOCK_FAILED_*).
									// The known-invalid gate drops the block
									// and re-plans instead.
									break
								}
							}
							if !alreadyQueued {
								// Find the block hash from the header index
								bestTip := sm.headerIndex.BestTip()
								if bestTip != nil {
									ancestor := bestTip.GetAncestor(missingHeight)
									if ancestor != nil && !ancestor.Status.IsInvalid() {
										log.Printf("sync: gap detected — re-queuing skipped block at height %d (%s)",
											missingHeight, ancestor.Hash.String()[:16])
										// Insert at the front of the queue
										newReq := &blockRequest{
											Hash:   ancestor.Hash,
											Height: missingHeight,
											State:  BlockDownloadPending,
										}
										sm.blockQueue = append([]*blockRequest{newReq}, sm.blockQueue...)
									}
								}
							}
							// Reset nextHeight to fill the gap
							sm.nextHeight = missingHeight
							sm.mu.Unlock()
							log.Printf("sync: resetting nextHeight to %d to fill gap (tip=%d, was=%d)",
								missingHeight, tipH, nextHeight)
							break
						}
						// missingHeight >= nextHeight: tip is at or ahead of
						// this slot, so the block in pending[nextHeight] cannot
						// connect (its PrevBlock does not match current tip).
						// Treat the delivered block as stale or mis-delivered:
						// evict the pending entry and re-queue the download, so
						// the retry ticker does not infinite-loop on a slot it
						// can never make progress on.
						log.Printf("sync: evicting stuck block at height %d (hash=%s, tip=%d) — re-requesting",
							nextHeight, bwr.req.Hash.String()[:16], tipH)
						delete(pending, nextHeight)
						sm.mu.Lock()
						requeued := false
						for _, req := range sm.blockQueue {
							if req.Height == nextHeight {
								req.State = BlockDownloadPending
								req.Peer = nil
								delete(sm.inflight, req.Hash)
								requeued = true
								break
							}
						}
						if !requeued {
							if bestTip := sm.headerIndex.BestTip(); bestTip != nil {
								if ancestor := bestTip.GetAncestor(nextHeight); ancestor != nil {
									sm.blockQueue = append([]*blockRequest{{
										Hash:   ancestor.Hash,
										Height: nextHeight,
										State:  BlockDownloadPending,
									}}, sm.blockQueue...)
								}
							}
						}
						sm.mu.Unlock()
						break
					}
					// chainMgr nil — can't verify; wait for next signal.
					break
				}

				// Check if this block has a script flag exception (e.g., the
				// BIP16 exception at height 170,060).  If so, the failure is
				// almost certainly because assume-valid was not resolved and
				// the flags override alone was insufficient.  Rather than
				// permanently skipping the block, force assume-valid resolution
				// and keep it pending so it gets retried.
				if sm.chainParams != nil && sm.chainParams.ScriptFlagExceptions != nil {
					if _, isException := sm.chainParams.ScriptFlagExceptions[bwr.req.Hash]; isException {
						log.Printf("sync: block %d (%s) is a script-flag exception — will not skip; retrying",
							nextHeight, bwr.req.Hash.String()[:16])
						// Try to force assume-valid resolution in the chain manager
						if sm.chainMgr != nil {
							sm.chainMgr.ReloadChainState()
						}
						// Leave the block pending for the retry timer
						break
					}
				}

				// Genuine validation error.  Pre-2026-05-02 the handler
				// here marked the header invalid + advanced nextHeight
				// past the failed block, but left chain_tip at the
				// previous block — meaning the *next* block would
				// always fail "block does not connect to tip" + the
				// gap-detection path would re-queue the same block,
				// re-fail validation, ad infinitum (the May 1 blockbrew
				// h=938361 wedge: 14M log lines, ~50k retries/min).
				//
				// Genuine validation failures during IBD are almost
				// always a symptom of chainstate corruption — same root
				// cause as lunarblock c6fd8a0 / project memory
				// `project_lunarblock_wedge_2026_04_28`: a hard crash
				// mid-IBD lost an unflushed UTXO write window, so a
				// later block's tx now references a coin that is no
				// longer in the persisted UTXO set.  Silently skipping
				// it would either (a) wedge as above, or (b) advance
				// the chain on a known-bad state — both are worse than
				// halting.
				//
				// Halt the connection loop and surface a loud
				// [CHAINSTATE-CORRUPTION] line.  The startup
				// VerifyChainstateConsistency probe (chainmanager.go)
				// will auto-rollback on the next restart; if that
				// recovery path also fails, the operator is told to
				// wipe chaindata/.  The block is NOT marked invalid in
				// the header index, so a recovered restart can validate
				// it cleanly.
				// MARKER-LAG REPAIR (2026-08-15, GEN-BREW T2-3 capture
				// post-mortem): a "missing UTXO" during in-order connect
				// has TWO causes with opposite remedies:
				//   (a) marker lag — the block was ALREADY APPLIED in a
				//       prior session (its spend is why the input is
				//       "missing"); chain_tip just lags the flushed
				//       coins. Remedy: adopt, do not re-apply.
				//   (b) lost UTXO writes — real corruption. Remedy: halt.
				// AdoptAppliedBlock distinguishes them with positive
				// evidence (one of the block's OWN outputs present in the
				// set proves its batch committed; false positives are
				// impossible). Only provable (a) is adopted; everything
				// else still halts. The 2026-08-14 false alarm advised
				// deleting a VALID 10.9-day from-genesis chainstate.
				if bwr.block != nil &&
					strings.Contains(connectErr.Error(), "references missing UTXO") {
					releaseGate := sm.chainWriterGate()
					adoptErr := sm.chainMgr.AdoptAppliedBlock(bwr.block)
					releaseGate()
					if adoptErr == nil {
						log.Printf("sync: MARKER-LAG repaired at height %d — block already applied in a prior session; tip adopted",
							nextHeight)
						bwr.req.State = BlockDownloadConnected
						delete(pending, nextHeight)
						sm.mu.Lock()
						sm.removeFromQueue(bwr.req.Hash)
						sm.nextHeight = nextHeight + 1
						sm.mu.Unlock()
						nextHeight++
						continue
					} else if errors.Is(adoptErr, consensus.ErrAdoptAboveAppliedTip) {
						// The block is above everything the UTXO view says it
						// may already reflect, so it cannot have been applied in
						// a prior session: its input really is missing or spent
						// on this chain. That is Core's
						// bad-txns-inputs-missingorspent verdict
						// (consensus/tx_verify.cpp CheckTxInputs; ConnectBlock
						// marks the block invalid), not local damage. Mark it,
						// punish the deliverer, continue on the valid chain —
						// a block re-including an already-confirmed transaction
						// used to be "adopted" here on output evidence alone.
						sm.handleConsensusInvalid(bwr, &consensus.BlockInvalidError{
							Hash: bwr.req.Hash,
							Err:  connectErr,
						})
						nextHeight = sm.purgeInvalidAndReplan(pending)
						continue
					} else if !errors.Is(adoptErr, consensus.ErrNoAdoptionEvidence) {
						log.Printf("sync: marker-lag adoption failed at height %d: %v (falling through to halt)",
							nextHeight, adoptErr)
					}
				}

				// Latch the flag + rate-limit the warning. First print is
				// always emitted; subsequent retries print at most once
				// per minute. Both lines fire on the first hit so the
				// operator sees both the symptom and the recovery hint.
				firstHit := sm.chainstateCorrupted.CompareAndSwap(false, true)
				now := time.Now().UnixNano()
				last := sm.lastCorruptionWarning.Load()
				if firstHit || now-last >= int64(time.Minute) {
					sm.lastCorruptionWarning.Store(now)
					log.Printf("[CHAINSTATE-CORRUPTION] sync: GENUINE validation failure at height %d hash=%s: %v",
						nextHeight, bwr.req.Hash.String()[:16], connectErr)
					if firstHit {
						log.Printf("[CHAINSTATE-CORRUPTION] halting block connection here (adopt-probe found no " +
							"evidence this block was already applied, so this is NOT provable marker lag). " +
							"Restart the node to run the startup consistency probe, which auto-rolls-back the " +
							"tip to the last known-good height. If the wedge recurs after a restart, do NOT " +
							"delete the datadir on this advice alone — the 2026-08-14 incident proved this " +
							"message can fire on a repairable state. Probe first: gettxout on the coinbase " +
							"outputs of blocks ABOVE the reported height (present => marker lag; file a bug). " +
							"Only a confirmed-corrupt state warrants a re-sync.")
					}
				}

				// Drop the block from the in-memory pending map so we
				// don't busy-loop on it.  Crucially we do NOT advance
				// nextHeight and do NOT mark the header invalid — the
				// next restart's consistency probe will peel chain_tip
				// back so this block becomes connectable again.
				delete(pending, nextHeight)

				// Stop connecting further blocks. The retry ticker will
				// re-enter this loop and re-print the corruption
				// message at most once per tick (10s in the default
				// config) so operators see the wedge but the log
				// volume is bounded — vs the 50k/min loop the old
				// skip-and-advance produced.
				break
			}

			// reorg-drop fix part 2: side-branch store path. The block was
			// validated + stored on a non-active branch (parent is NOT the
			// active tip and the branch is not yet heavier). The active tip
			// LEGITIMATELY did not move — there is no connected block to notify
			// on, no real ConnectBlock latency to record, no tip advance, and
			// the tip-anchored desync check below would false-fire (it expects
			// the tip to equal nextHeight). Simply advance the cursor to the
			// next fork body and continue: when the fork tip's TotalWork finally
			// overtakes the active tip, ProcessSubmittedBlock returns nil after
			// ReorgTo and falls through to the normal connected-block path below.
			if sideBranchAccepted {
				bwr.req.State = BlockDownloadConnected
				delete(pending, nextHeight)
				sm.mu.Lock()
				sm.removeFromQueue(bwr.req.Hash)
				nextHeight++
				sm.nextHeight = nextHeight
				sm.mu.Unlock()
				continue
			}

			// W75 instrumentation: success-path ConnectBlock latency.
			// Only connectionWorker's goroutine mutates these fields
			// (connectPendingBlocks is invoked only from there), so
			// plain reads/writes are race-free.
			sm.connStatsN++
			sm.connStatsTotalNs += _connDurNs
			sm.connStatsTotalTxs += int64(len(bwr.block.Transactions))
			if _connDurNs > sm.connStatsMaxNs {
				sm.connStatsMaxNs = _connDurNs
			}
			sm.connStatsLifetime++
			if sm.connStatsN >= ConnStatsLogEvery {
				avgMs := float64(sm.connStatsTotalNs/sm.connStatsN) / 1e6
				maxMs := float64(sm.connStatsMaxNs) / 1e6
				txsAvg := float64(sm.connStatsTotalTxs) / float64(sm.connStatsN)
				log.Printf(
					"[W75-CONN] window=%d total=%d connect_avg=%.1fms connect_max=%.0fms txs_avg=%.0f",
					sm.connStatsN, sm.connStatsLifetime, avgMs, maxMs, txsAvg)
				sm.connStatsN = 0
				sm.connStatsTotalNs = 0
				sm.connStatsMaxNs = 0
				sm.connStatsTotalTxs = 0
			}
		}

		bwr.req.State = BlockDownloadConnected
		delete(pending, nextHeight)

		// Notify listeners of connected block
		if sm.onBlockConnected != nil {
			sm.onBlockConnected(bwr.block, nextHeight)
		}

		// Check whether IBD should be considered complete now that this
		// block is connected.  updateIBDStatus latches ibdActive to false
		// once the tip is recent enough; it is a no-op once already false.
		sm.updateIBDStatus()

		// Update stale tip tracker — our chain tip just advanced
		sm.mu.Lock()
		sm.lastTipUpdate = time.Now()
		sm.removeFromQueue(bwr.req.Hash)
		sm.mu.Unlock()

		// Invariant: a successful ConnectBlock advances the validated tip to
		// exactly this height. Anchor nextHeight to the real chain tip rather
		// than a blind ++ — if the two ever disagree, the connect cursor has
		// desynced from the chainstate. That desync is the layer-A assumeUTXO
		// forward-sync thrash: nextHeight runs ahead of the tip, every block
		// then fails "does not connect", and the gap-handler churns the cursor
		// back and forth for hours. Halt loudly on the anomaly instead.
		//
		// A reorg (ProcessSubmittedBlock → ReorgTo on the fork tip) lands the
		// active tip on the fork tip, whose height can EXCEED nextHeight (the
		// fork tip may be higher than the body we were connecting). tipH >=
		// nextHeight after a reorg is healthy progress, not desync; only a tip
		// BEHIND nextHeight is the pathological forward-sync thrash this guard
		// targets. Anchor nextHeight to the real tip in both cases.
		if sm.chainMgr != nil {
			_, tipH := sm.chainMgr.BestBlock()
			if tipH < nextHeight {
				log.Printf("[IBD-DESYNC] sync: ConnectBlock(%d) succeeded but the "+
					"chain tip is %d — connect cursor desynced from the chainstate; "+
					"halting the connect loop (layer-A forward-sync thrash)",
					nextHeight, tipH)
				sm.mu.Lock()
				sm.nextHeight = tipH + 1
				sm.mu.Unlock()
				break
			}
			nextHeight = tipH + 1
		} else {
			nextHeight++
		}
		sm.mu.Lock()
		sm.nextHeight = nextHeight
		sm.mu.Unlock()
	}
}

// isForkOffActiveTip reports whether hash is a block that does NOT descend
// from the active tip (a sibling or a branch forking below it). Unknown nodes
// report false (treated as the in-order case, the pre-existing behaviour).
func (sm *SyncManager) isForkOffActiveTip(hash wire.Hash256) bool {
	if sm.headerIndex == nil || sm.chainMgr == nil {
		return false
	}
	node := sm.headerIndex.GetNode(hash)
	tipHash, _ := sm.chainMgr.BestBlock()
	tip := sm.headerIndex.GetNode(tipHash)
	if node == nil || tip == nil {
		return false
	}
	if node.Height <= tip.Height {
		return tip.GetAncestor(node.Height) != node // a sibling/fork, not an already-connected block
	}
	return node.GetAncestor(tip.Height) != tip
}

// deliverer is the peer to hold responsible for this block body: the peer it
// arrived from, else the peer it was requested from. Nil for a body re-read
// from disk with no recorded source.
func (bwr *blockWithRequest) deliverer() *Peer {
	if bwr == nil {
		return nil
	}
	if bwr.from != nil {
		return bwr.from
	}
	if bwr.req != nil {
		return bwr.req.Peer
	}
	return nil
}

// sanityCheckedConnector is implemented by *consensus.ChainManager. Optional
// on ChainConnector so test doubles need not implement it.
type sanityCheckedConnector interface {
	ConnectBlockSanityChecked(block *wire.MsgBlock) error
}

// connectSanityCheckedBlock connects a block from the connect loop. Every
// body reaching it was run through consensus.CheckBlockSanity by
// validationWorker (bwr.block, the same object, is what req.pipelineBlock
// holds once the request is Validated), so the chain manager may skip the
// repeated sanity pass during IBD. Connectors without the method get plain
// ConnectBlock.
func (sm *SyncManager) connectSanityCheckedBlock(block *wire.MsgBlock) error {
	if c, ok := sm.chainMgr.(sanityCheckedConnector); ok {
		return c.ConnectBlockSanityChecked(block)
	}
	return sm.chainMgr.ConnectBlock(block)
}

// blockFailureMarker is implemented by *consensus.ChainManager. Optional on
// ChainConnector so test doubles need not implement it.
type blockFailureMarker interface {
	MarkBlockFailed(hash wire.Hash256) bool
}

// markBlockFailed records a consensus verdict on hash: through the chain
// manager when it implements blockFailureMarker (failed + descendants,
// persisted, best header recomputed; it refuses blocks on the active chain),
// else directly on the header index without persistence.
func (sm *SyncManager) markBlockFailed(hash wire.Hash256) {
	if sm.chainMgr != nil {
		if m, ok := sm.chainMgr.(blockFailureMarker); ok {
			m.MarkBlockFailed(hash)
			return
		}
	}
	if sm.headerIndex == nil {
		return
	}
	node := sm.headerIndex.GetNode(hash)
	if node == nil {
		return
	}
	sm.mu.Lock()
	node.Status |= consensus.StatusInvalid
	queue := append([]*consensus.BlockNode(nil), node.Children...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.Status&consensus.StatusInvalid == 0 {
			cur.Status |= consensus.StatusInvalidChild
		}
		queue = append(queue, cur.Children...)
	}
	sm.mu.Unlock()
	sm.headerIndex.RecalculateBestHeader()
}

// handleConsensusInvalid applies a ConnectBlock/ReorgTo consensus verdict:
// mark the failing block (bie.Hash — for a failed reorg that is the culprit in
// the competing branch, not necessarily the block in hand, which is then
// already its invalid descendant) and punish the peer that delivered the block
// in hand. Core: Chainstate::InvalidBlockFound (validation.cpp) +
// MaybePunishNodeForBlock (net_processing.cpp; a local peer is disconnected,
// not discouraged — PeerManager.handlePeerBan does that split).
func (sm *SyncManager) handleConsensusInvalid(bwr *blockWithRequest, bie *consensus.BlockInvalidError) {
	// Gate 6: once the node has aborted, no verdict is trusted (it may have
	// been computed on a view missing coins): never mark, never punish.
	if consensus.IsAborted() {
		log.Printf("sync: suppressing verdict on block %d (%s) after AbortNode: %v",
			bwr.req.Height, bwr.req.Hash.String()[:16], bie)
		return
	}
	log.Printf("sync: block %d (%s) is INVALID: %v — marking %s failed (descendants invalid-child), "+
		"continuing on the most-work valid chain",
		bwr.req.Height, bwr.req.Hash.String()[:16], bie, bie.Hash.String()[:16])
	sm.markBlockFailed(bie.Hash)
	if p := bwr.deliverer(); p != nil {
		p.Misbehaving(100, fmt.Sprintf("invalid block %s: %v", bwr.req.Hash.String()[:16], bie))
	}
}

// purgeInvalidAndReplan removes every block now marked failed from the
// pending-connect map, the download queue and the in-flight set, re-anchors
// the connect cursor on the validated tip, and — if nothing is left queued —
// rebuilds the queue from the best valid header so the competing chain is
// fetched (Core: the failed block leaves setBlockIndexCandidates and
// FindNextBlocksToDownload walks from the recalculated best header). Returns
// the new connect cursor. Caller must NOT hold sm.mu.
func (sm *SyncManager) purgeInvalidAndReplan(pending map[int32]*blockWithRequest) int32 {
	isInvalid := func(hash wire.Hash256) bool {
		if sm.headerIndex == nil {
			return false
		}
		n := sm.headerIndex.GetNode(hash)
		return n != nil && n.Status.IsInvalid()
	}

	for h, p := range pending {
		if p == nil || p.req == nil || isInvalid(p.req.Hash) {
			delete(pending, h)
		}
	}

	var tipH int32
	if sm.chainMgr != nil {
		_, tipH = sm.chainMgr.BestBlock()
	}

	sm.mu.Lock()
	kept := make([]*blockRequest, 0, len(sm.blockQueue))
	dropped := 0
	for _, req := range sm.blockQueue {
		if isInvalid(req.Hash) {
			delete(sm.inflight, req.Hash)
			dropped++
			continue
		}
		kept = append(kept, req)
	}
	sm.blockQueue = kept
	for hash := range sm.inflight {
		if isInvalid(hash) {
			delete(sm.inflight, hash)
		}
	}
	sm.nextHeight = tipH + 1
	queueEmpty := len(sm.blockQueue) == 0
	sm.mu.Unlock()

	log.Printf("sync: dropped %d invalid block request(s); connect cursor re-anchored at height %d",
		dropped, tipH+1)
	if queueEmpty {
		// Rebuild from the best VALID header (RecalculateBestHeader ran in
		// the mark). With no valid header past the tip this is a no-op; the
		// next valid header announcement starts the download as usual.
		sm.StartBlockDownload()
	}
	sm.mu.RLock()
	nh := sm.nextHeight
	sm.mu.RUnlock()
	return nh
}

// findInQueue looks up a block request in the queue by hash.
// Must be called with sm.mu held.
func (sm *SyncManager) findInQueue(hash wire.Hash256) *blockRequest {
	for _, req := range sm.blockQueue {
		if req.Hash == hash {
			return req
		}
	}
	return nil
}

// removeFromQueue removes a block request from the queue.
func (sm *SyncManager) removeFromQueue(hash wire.Hash256) {
	for i, req := range sm.blockQueue {
		if req.Hash == hash {
			sm.blockQueue = append(sm.blockQueue[:i], sm.blockQueue[i+1:]...)
			return
		}
	}
}

// progressLogger logs IBD progress periodically.
func (sm *SyncManager) progressLogger() {
	defer sm.wg.Done()

	ticker := time.NewTicker(ProgressLogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			active := sm.ibdActive.Load()
			sm.mu.RLock()
			queueLen := len(sm.blockQueue)
			inflightLen := len(sm.inflight)
			nextHeight := sm.nextHeight
			sm.mu.RUnlock()

			if !active {
				continue
			}

			tipHeight := sm.headerIndex.BestHeight()
			if tipHeight <= 0 {
				continue
			}

			// Calculate progress
			var height int32
			if sm.chainMgr != nil {
				_, height = sm.chainMgr.BestBlock()
			} else {
				height = nextHeight - 1
			}

			pct := float64(height) / float64(tipHeight) * 100
			log.Printf("sync: IBD progress %d/%d (%.1f%%) [queue=%d, inflight=%d, validCh=%d/%d, connCh=%d/%d, nextH=%d]",
				height, tipHeight, pct, queueLen, inflightLen,
				len(sm.validationChan), cap(sm.validationChan),
				len(sm.connectionChan), cap(sm.connectionChan),
				nextHeight)

		case <-sm.quit:
			return
		}
	}
}

// IsIBDActive returns true if initial block download is in progress.
// Lock-free: the RPC handler (handleGetBlockchainInfo) calls this on every
// getblockchaininfo, and sm.mu is held as a write lock for seconds at a
// time during header/block processing. Using an atomic.Bool avoids the
// writer-preference starvation that made L1-7 also trip this path.
func (sm *SyncManager) IsIBDActive() bool {
	return sm.ibdActive.Load()
}

// RefreshIBDStatus re-evaluates the IBD latch from outside the P2P sync loop.
// Core calls ChainstateManager::UpdateIBDStatus() in ConnectTip on EVERY block
// connect, regardless of whether the block arrived via P2P or submitblock; the
// blockbrew sync loop only calls updateIBDStatus on the block-download drain
// path, so a chain advanced purely via submitblock (e.g. a miner or the
// byte-diff harness mirroring Core) would never leave IBD. This exported wrapper
// lets the submitblock handler trigger the same recheck after a successful
// connect. No-op once the latch has flipped to false (updateIBDStatus is sticky).
func (sm *SyncManager) RefreshIBDStatus() {
	sm.updateIBDStatus()
}

// updateIBDStatus checks whether IBD should be considered complete and, if so,
// latches ibdActive to false.  It is the Go equivalent of Bitcoin Core's
// ChainstateManager::UpdateIBDStatus() in validation.cpp.
//
// Rules (must ALL be true to leave IBD):
//  1. ibdActive is currently true (latch — never re-enters IBD once false).
//  2. The chain manager reports a best block (not at genesis-only state).
//  3. The best block's timestamp is within MaxTipAge (24h) of wall-clock time.
//
// This is called lock-free (no sm.mu needed) because ibdActive is an
// atomic.Bool and the chain manager's BestBlock / BestBlockNode are also
// designed to be read without the sync-manager lock.
func (sm *SyncManager) updateIBDStatus() {
	// Fast path: already left IBD — never flip back.
	if !sm.ibdActive.Load() {
		return
	}
	if sm.chainMgr == nil {
		return
	}
	_, tipHeight := sm.chainMgr.BestBlock()
	if tipHeight < 0 {
		return
	}
	tipNode := sm.chainMgr.BestBlockNode()
	if tipNode == nil {
		return
	}
	tipTime := time.Unix(int64(tipNode.Header.Timestamp), 0)
	if time.Since(tipTime) <= MaxTipAge {
		// Tip is recent enough — latch IBD to false.
		// CompareAndSwap ensures only one goroutine does the log line.
		if sm.ibdActive.CompareAndSwap(true, false) {
			log.Printf("sync: leaving InitialBlockDownload (tip age %v, height %d)",
				time.Since(tipTime).Round(time.Second), tipHeight)
		}
		return
	}

	// No other exit, on any network. Core's UpdateIBDStatus latches only on
	// CChain::IsTipRecent (chain.h); there is no regtest rule for a block tip
	// that has caught up to the best header, so a regtest chain whose tip is
	// older than max_tip_age stays in IBD (getblockchaininfo
	// initialblockdownload=true).
}

// BlocksInFlight returns the number of blocks currently being downloaded.
func (sm *SyncManager) BlocksInFlight() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.inflight)
}

// InflightHeightsForPeer returns the heights currently in flight from this
// peer (getpeerinfo.inflight). Core GetNodeStateStats walks
// CNodeState.vBlocksInFlight. Always a non-nil slice so JSON emits [].
func (sm *SyncManager) InflightHeightsForPeer(peer *Peer) []int {
	heights := make([]int, 0)
	if sm == nil || peer == nil {
		return heights
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	for _, req := range sm.inflight {
		if req != nil && req.Peer == peer {
			heights = append(heights, int(req.Height))
		}
	}
	sort.Ints(heights)
	return heights
}

// PeerSyncStats snapshots getpeerinfo's per-peer presynced_headers and
// inflight heights under a single sm.mu.RLock() instead of 2*N separate lock
// acquisitions.
func (sm *SyncManager) PeerSyncStats(peers []*Peer) (presync map[string]int32, inflight map[string][]int) {
	presync = make(map[string]int32, len(peers))
	inflight = make(map[string][]int, len(peers))
	if sm == nil || len(peers) == 0 {
		return presync, inflight
	}
	sm.mu.RLock()
	for _, p := range peers {
		if p == nil {
			continue
		}
		addr := p.Address()
		if hss, ok := sm.peerHeadersSync[addr]; ok && hss != nil {
			presync[addr] = hss.PresyncHeight()
		} else {
			presync[addr] = -1
		}
	}
	for _, req := range sm.inflight {
		if req != nil && req.Peer != nil {
			addr := req.Peer.Address()
			inflight[addr] = append(inflight[addr], int(req.Height))
		}
	}
	sm.mu.RUnlock()
	for addr, heights := range inflight {
		sort.Ints(heights)
		inflight[addr] = heights
	}
	return presync, inflight
}

// PresyncHeightForPeer is getpeerinfo.presynced_headers: the PRESYNC
// height for this peer, or -1 if no low-work headerssync is in progress.
// Core: HeadersSyncState::GetPresyncHeight (rpc/net.cpp:1836).
func (sm *SyncManager) PresyncHeightForPeer(addr string) int32 {
	if sm == nil {
		return -1
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if hss, ok := sm.peerHeadersSync[addr]; ok && hss != nil {
		return hss.PresyncHeight()
	}
	return -1
}

// BlockQueueLength returns the number of blocks waiting to be downloaded.
func (sm *SyncManager) BlockQueueLength() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.blockQueue)
}

// PendingConnectCount returns the number of validated blocks queued for
// connection but not yet connected to the tip. Reads the connection
// channel's current length (O(1), no lock). Used by the getsyncstate RPC
// to expose the same counter the W69 post-deploy diagnosis found
// saturated at 1024/1024.
func (sm *SyncManager) PendingConnectCount() int {
	return len(sm.connectionChan)
}

// LastTipUpdateTime returns the unix-seconds timestamp of when this node
// last advanced its best-chain tip. Returns 0 if the tip has never
// advanced (fresh datadir, pre-IBD). Used by the getsyncstate RPC.
func (sm *SyncManager) LastTipUpdateTime() int64 {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if sm.lastTipUpdate.IsZero() {
		return 0
	}
	return sm.lastTipUpdate.Unix()
}
