package p2p

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hashhog/blockbrew/internal/wire"
)

// DefaultConnectTimeout is how long an outbound TCP dial may take before it is
// given up: Core's DEFAULT_CONNECT_TIMEOUT (netbase.h, 5000 ms, -timeout).
// Each dial holds a reserved outbound slot until it fails, so a 30 s timeout
// kept a lost full-relay slot open for minutes when the first picks were
// unreachable.
const DefaultConnectTimeout = 5 * time.Second

// ConnectTimeout is the dial timeout in use; -timeout sets it at startup.
var ConnectTimeout = DefaultConnectTimeout

// Connection timeouts.
const (
	HandshakeTimeout = 60 * time.Second
	IdleTimeout      = 5 * time.Minute
	PingInterval     = 2 * time.Minute
	PingTimeout      = 30 * time.Second
	SendQueueSize    = 50
)

// OutboundHandshakeTimeout bounds the version/verack handshake on outbound
// connections so a peer that accepts TCP and stalls before verack cannot hold
// an automatic outbound slot open for the full 60 s inbound HandshakeTimeout.
var OutboundHandshakeTimeout = 15 * time.Second

// DefaultMaxSendBuffer is Core's -maxsendbuffer default in bytes
// (DEFAULT_MAXSENDBUFFER = 1000, times 1000; net.h, init.cpp).
const DefaultMaxSendBuffer = 1 * 1000 * 1000

// MaxSendBuffer is the per-peer send budget in bytes. Serving getdata replies
// pauses while the bytes queued for a peer plus the message being written to
// it exceed it (Core CNode::fPauseSend, net.cpp). There is no -maxsendbuffer
// flag yet, so it is always Core's default.
var MaxSendBuffer int64 = DefaultMaxSendBuffer

// BIP133 feefilter constants.
const (
	// FeeFilterBroadcastInterval is the average interval between feefilter broadcasts.
	// Bitcoin Core uses 10 minutes on average.
	FeeFilterBroadcastInterval = 10 * time.Minute

	// FeeFilterMaxChangeDelay is the maximum delay when feefilter changes significantly.
	// If the filter changes by >33% we reschedule to within this window.
	FeeFilterMaxChangeDelay = 5 * time.Minute

	// FeeFilterVersion is the minimum protocol version for feefilter support.
	// BIP133 was activated with protocol version 70013.
	FeeFilterVersion = 70013
)

// Errors for peer connections.
var (
	ErrPeerDisconnected = errors.New("peer disconnected")
	ErrHandshakeFailed  = errors.New("handshake failed")
	ErrSelfConnection   = errors.New("self connection detected")
	ErrSendQueueFull    = errors.New("send queue full")
)

// PeerConfig configures a new peer connection.
type PeerConfig struct {
	Network         uint32         // Network magic
	ProtocolVersion int32          // Our protocol version (70016)
	Services        uint64         // Our service flags
	UserAgent       string         // Our user agent string
	BestHeight      int32          // Our best block height
	DisableRelayTx  bool           // Whether to disable tx relay
	Listeners       *PeerListeners // Callbacks for received messages
	PreferV2        bool           // Whether to prefer BIP324 v2 transport
	// EnablePackageRelay gates the BIP-331 "sendpackages" handshake message.
	// Default OFF: Bitcoin Core v31.99 has no package-relay wire protocol and a
	// default node never emits sendpackages. The RECEIVE side (handling a
	// peer's sendpackages / answering getpkgtxns) stays enabled regardless.
	// Processing a received pkgtxns also requires this flag (acceptPkgTxns).
	// Opt in via -packagerelay / BLOCKBREW_PACKAGE_RELAY=1.
	EnablePackageRelay bool
	// LocalAddrFunc, when set, supplies our own address for the VERSION
	// addr_from field (ok=false keeps the 0.0.0.0:0 placeholder).
	LocalAddrFunc func() (ip net.IP, port uint16, ok bool)
}

// PeerListeners contains callbacks invoked when messages are received.
type PeerListeners struct {
	OnVersion func(p *Peer, msg *MsgVersion)
	OnVerAck  func(p *Peer, msg *MsgVerAck)
	OnInv     func(p *Peer, msg *MsgInv)
	OnHeaders func(p *Peer, msg *MsgHeaders)
	OnBlock   func(p *Peer, msg *MsgBlock)
	// OnMessageHeader is invoked after a valid message header is read and
	// before the payload. cmd is the command string (empty on BIP324 v2
	// until the payload is decrypted — then length is still the advertised
	// payload size). Used to stamp first-byte of an in-flight block body.
	OnMessageHeader func(p *Peer, cmd string, length uint32)
	// OnNonBlockPayload is invoked after a fully-decoded message whose
	// command is not "block". Retracts a v2 length-only first-byte stamp
	// (command unknown until decrypt) so a compact block does not arm the
	// 128s complete-transfer window.
	OnNonBlockPayload func(p *Peer)
	OnTx              func(p *Peer, msg *MsgTx)
	OnPing            func(p *Peer, msg *MsgPing)
	OnPong            func(p *Peer, msg *MsgPong)
	OnAddr            func(p *Peer, msg *MsgAddr)
	OnGetAddr         func(p *Peer, msg *MsgGetAddr)
	OnGetData         func(p *Peer, msg *MsgGetData)
	OnGetHeaders      func(p *Peer, msg *MsgGetHeaders)
	OnNotFound        func(p *Peer, msg *MsgNotFound)
	OnFeeFilter       func(p *Peer, msg *MsgFeeFilter)
	OnSendHeaders     func(p *Peer, msg *MsgSendHeaders)
	// BIP35 "Tx relay + mempool" callback — peer requests our mempool contents.
	OnMempool func(p *Peer, msg *MsgMempool)
	// BIP152 compact block callbacks
	OnSendCmpct   func(p *Peer, msg *MsgSendCmpct)
	OnCmpctBlock  func(p *Peer, msg *MsgCmpctBlock)
	OnGetBlockTxn func(p *Peer, msg *MsgGetBlockTxn)
	OnBlockTxn    func(p *Peer, msg *MsgBlockTxn)
	// BIP155 ADDRv2 callbacks
	OnSendAddrv2 func(p *Peer, msg *MsgSendAddrv2)
	OnAddrv2     func(p *Peer, msg *MsgAddrv2)
	// BIP330 Erlay callbacks
	OnSendTxRcncl  func(p *Peer, msg *MsgSendTxRcncl)
	OnReqReconcil  func(p *Peer, msg *MsgReqReconcil)
	OnSketch       func(p *Peer, msg *MsgSketch)
	OnReconcilDiff func(p *Peer, msg *MsgReconcilDiff)
	// BIP37 bloom filter callbacks
	OnFilterLoad  func(p *Peer, msg *MsgFilterLoad)
	OnFilterAdd   func(p *Peer, msg *MsgFilterAdd)
	OnFilterClear func(p *Peer, msg *MsgFilterClear)
	OnMerkleBlock func(p *Peer, msg *MsgMerkleBlock)
	// BIP157/158 compact block filter callbacks
	OnGetCFilters  func(p *Peer, msg *MsgGetCFilters)
	OnCFilter      func(p *Peer, msg *MsgCFilter)
	OnGetCFHeaders func(p *Peer, msg *MsgGetCFHeaders)
	OnCFHeaders    func(p *Peer, msg *MsgCFHeaders)
	OnGetCFCheckpt func(p *Peer, msg *MsgGetCFCheckpt)
	OnCFCheckpt    func(p *Peer, msg *MsgCFCheckpt)
	// BIP331 package-relay callbacks
	OnSendPackages func(p *Peer, msg *MsgSendPackages)
	OnGetPkgTxns   func(p *Peer, msg *MsgGetPkgTxns)
	OnPkgTxns      func(p *Peer, msg *MsgPkgTxns)
}

// PeerState represents the connection state.
type PeerState int

const (
	PeerStateDisconnected PeerState = iota
	PeerStateConnecting
	PeerStateHandshaking
	PeerStateConnected
	PeerStateBanned
)

// String returns a human-readable state name.
func (s PeerState) String() string {
	switch s {
	case PeerStateDisconnected:
		return "disconnected"
	case PeerStateConnecting:
		return "connecting"
	case PeerStateHandshaking:
		return "handshaking"
	case PeerStateConnected:
		return "connected"
	case PeerStateBanned:
		return "banned"
	default:
		return "unknown"
	}
}

// Misbehavior score threshold — at this score, peer is disconnected and banned.
const MisbehaviorThreshold = 100

// Misbehavior score values for specific infractions.
const (
	ScoreInvalidBlock          = 100 // Instant ban
	ScoreHeadersDontConnect    = 20  // Headers that don't connect to our chain
	ScoreHeadersDontConnectIBD = 10  // IBD-time soft penalty for transient header errors (W15)
	ScoreBlockDownloadStall    = 50  // Stalling block download
	ScoreUnrequestedData       = 5   // Sending unrequested data
)

// Peer represents a connection to a remote Bitcoin node.
type Peer struct {
	config            PeerConfig
	conn              net.Conn
	transport         Transport // v1 or v2 transport layer
	addr              string    // "host:port"
	state             PeerState
	mu                sync.RWMutex
	inbound           bool // Whether this is an inbound connection
	versionSent       bool
	versionRecvd      bool
	verAckRecvd       bool
	peerVersion       *MsgVersion    // Received version message
	sendQueue         chan Message   // Outbound message queue
	sendSizeMu        sync.Mutex     // serializes enqueues so sendSizes matches sendQueue order
	sendSizes         []int64        // wire size of each queued message, in sendQueue order
	sendBytes         atomic.Int64   // bytes queued plus the message being written (Core nSendSize)
	getDataMu         sync.Mutex     // guards getDataQueue, getDataDraining
	getDataQueue      []*InvVect     // getdata items not yet served (Core Peer::m_getdata_requests)
	getDataDraining   bool           // a drain goroutine owns the rest of getDataQueue
	getDataServeMu    sync.Mutex     // serializes serving so replies keep request order
	quit              chan struct{}  // Signal to stop goroutines
	quitOnce          sync.Once      // Ensure quit is closed only once
	discMu            sync.Mutex     // guards discBy / discReason
	discBy            string         // "remote" or "local": who closed the connection
	discReason        string         // why; the first recorded reason wins
	wg                sync.WaitGroup // Wait for goroutines to finish
	ownedMu           sync.Mutex     // guards owned
	owned             map[uint64]int // goroutine ids of this peer's own handlers
	lastRecv          time.Time
	lastSend          time.Time
	lastPingNonce     uint64
	lastPingTime      time.Time
	pingLatency       time.Duration
	startTime         time.Time
	bytesSent         uint64
	bytesRecvd        uint64
	versionReceivedAt time.Time // When we received the peer's VERSION message (for timeoffset)

	// Our local nonce for self-connection detection
	localNonce uint64

	// Protocol negotiation results
	sendHeadersPreferred bool // Peer prefers headers announcements (BIP130)
	wtxidRelaySupported  bool // Peer supports wtxid-based relay (BIP339)
	v2Transport          bool // Whether using BIP324 v2 transport
	wantsAddrv2          bool // Peer supports BIP155 ADDRv2 messages

	// BIP331 package relay: bitfield received in sendpackages.
	// 0 means peer did not advertise. Bit 0 (PackageRelayVersionAncestor)
	// is the one version this node implements: getpkgtxns / pkgtxns.
	packageVersions uint64

	// BIP331: true once our own sendpackages to this peer was queued.
	// Package relay is negotiated only if both sides announced it.
	sentSendPackages bool

	// BIP331: the wtxids of our outstanding getpkgtxns to this peer, in
	// request order. A pkgtxns is processed only if it carries exactly
	// these transactions in this order (see acceptPkgTxns); any pkgtxns
	// disarms the request, because a getpkgtxns gets one reply.
	pkgTxnsRequested []wire.Hash256

	// BIP152 compact block state
	compactBlockState *CompactBlockState

	// BIP330 Erlay state
	erlaySupported   bool   // Peer supports Erlay (received sendtxrcncl)
	erlaySalt        uint64 // Peer's Erlay salt from sendtxrcncl
	erlayVersion     uint32 // Peer's Erlay protocol version
	erlaySentTxRcncl bool   // Whether we sent sendtxrcncl to peer

	// BIP133 feefilter state
	feeFilterReceived int64      // Peer's minimum fee rate (sat/kvB), atomic
	feeFilterSent     int64      // Last fee filter we sent to peer (sat/kvB)
	nextFeeFilterTime time.Time  // When to next send feefilter
	feeFilterMu       sync.Mutex // Protects feefilter state

	// Handshake completion signal
	handshakeDone chan struct{}

	// Misbehavior tracking
	misbehaviorScore int         // Accumulated misbehavior score
	shouldBan        bool        // Set to true when threshold reached
	banCallback      func(*Peer) // Called when peer should be banned

	// W99 G2: NoBan flag — when set, the ban callback is suppressed entirely.
	// Bitcoin Core equivalent: HasPermission(NetPermissionFlags::NoBan).
	// Set by the peer manager for whitelisted / explicitly trusted peers.
	noBan bool

	// addrMu guards the getaddr/addr anti-DoS state below.
	addrMu sync.Mutex
	// getaddrRecvd records whether we have already answered a getaddr from
	// this peer. Bitcoin Core net_processing.cpp:4833 (peer.m_getaddr_recvd):
	// only the FIRST getaddr per connection is answered; subsequent ones are
	// ignored to reduce resource waste and discourage addr stamping.
	getaddrRecvd bool
	// addrTokenBucket is the INBOUND addr leaky token bucket. Core
	// net_processing.cpp:380 (m_addr_token_bucket) initialises to 1.0; it
	// refills at MaxAddrRatePerSecond tokens/sec (capped at
	// MaxAddrProcessingTokenBucket on the time-based refill) and each admitted
	// address consumes one token. A SINGLE bucket is shared by both the addr
	// and addrv2 handlers so addrv2 cannot bypass the limit.
	addrTokenBucket float64
	// addrTokenTimestamp is when addrTokenBucket was last refilled. Core
	// m_addr_token_timestamp (initialised to "now").
	addrTokenTimestamp time.Time
	// addrTokenInit guards lazy one-time initialisation of the bucket to 1.0
	// for peers constructed before this field existed.
	addrTokenInit bool
	// nextLocalAddrSend is when our own address is next announced to this
	// peer (Core Peer::m_next_local_addr_send); zero = never sent yet.
	nextLocalAddrSend time.Time
	// getaddrSent is Core Peer::m_getaddr_sent: we sent this peer a getaddr
	// and have not yet seen an addr message of fewer than 1000 entries.
	getaddrSent bool
	// addrKnown is Core Peer::m_addr_known: addresses this peer already has,
	// so relay never sends them to it again (see addr_relay.go).
	addrKnown addrKnownSet

	// Per-peer header/block sync heights surfaced by getpeerinfo.
	// Core: CNodeState.pindexBestKnownBlock / pindexLastCommonBlock
	// (net_processing.cpp GetNodeStateStats → nSyncHeight / nCommonHeight).
	// A zero-value Peer reports -1 until the first update; height 0 (genesis)
	// is a valid measurement and must not collapse to the unset sentinel.
	syncedHeaders    int32
	hasSyncedHeaders bool
	syncedBlocks     int32
	hasSyncedBlocks  bool
}

// markGetAddrRecvd records that we have answered a getaddr from this peer and
// returns true if this is the FIRST getaddr (i.e. it should be answered).
// Subsequent calls return false. Mirrors Bitcoin Core's m_getaddr_recvd
// one-time guard (net_processing.cpp:4833-4837).
func (p *Peer) markGetAddrRecvd() bool {
	p.addrMu.Lock()
	defer p.addrMu.Unlock()
	if p.getaddrRecvd {
		return false
	}
	p.getaddrRecvd = true
	return true
}

// GetAddrRecvd reports whether a getaddr from this peer has already been
// answered (test/inspection helper).
func (p *Peer) GetAddrRecvd() bool {
	p.addrMu.Lock()
	defer p.addrMu.Unlock()
	return p.getaddrRecvd
}

// takeAddrTokens refills this peer's inbound-addr token bucket and consumes up
// to `requested` tokens, returning how many of the `requested` addresses may be
// admitted. Mirrors the per-peer rate limiter in Bitcoin Core's ProcessAddrs
// (net_processing.cpp:5644-5671):
//
//   - the bucket refills by elapsed * MaxAddrRatePerSecond since the last call,
//     capped at MaxAddrProcessingTokenBucket (the time-based refill is skipped
//     once the bucket is already at/above the cap, exactly as Core's
//     "Don't increment bucket if it's already full" guard);
//   - each admitted address costs one token; once the bucket drops below 1.0
//     the remaining addresses are dropped (we never grant Addr-permission, so
//     all inbound addr traffic is rate-limited, matching Core's default).
//
// The same bucket is shared by both the addr and addrv2 paths.
func (p *Peer) takeAddrTokens(requested int) int {
	if requested <= 0 {
		return 0
	}
	now := time.Now()

	p.addrMu.Lock()
	defer p.addrMu.Unlock()

	if !p.addrTokenInit {
		// Lazy init for peers created before the bucket existed (and for the
		// inbound/outbound constructors that don't set it). Core inits to 1.0.
		p.addrTokenBucket = 1.0
		p.addrTokenTimestamp = now
		p.addrTokenInit = true
	}

	// Refill (skip when already at/above the soft cap — Core's
	// "Don't increment bucket if it's already full").
	if p.addrTokenBucket < MaxAddrProcessingTokenBucket {
		elapsed := now.Sub(p.addrTokenTimestamp).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		p.addrTokenBucket += elapsed * MaxAddrRatePerSecond
		if p.addrTokenBucket > MaxAddrProcessingTokenBucket {
			p.addrTokenBucket = MaxAddrProcessingTokenBucket
		}
	}
	p.addrTokenTimestamp = now

	// Admit up to floor(bucket) addresses, bounded by the request size.
	admit := int(p.addrTokenBucket)
	if admit > requested {
		admit = requested
	}
	p.addrTokenBucket -= float64(admit)
	return admit
}

// v2FallbackCacheMax bounds the v1-only address cache. Kept small: it only
// needs to remember peers we recently tried v2 against and failed, so we don't
// re-probe (and re-redial) them on every reconnect. Mirrors rustoshi's
// V2_FALLBACK_CACHE_MAX (network/src/peer.rs).
const v2FallbackCacheMax = 256

var (
	v1OnlyMu    sync.Mutex
	v1OnlyCache = make(map[string]struct{})
)

// isV1Only reports whether addr was previously observed to NOT speak BIP-324
// v2 (the v2 handshake timed out or the peer answered our ellswift pubkey with
// v1 magic). Outbound dials to such addresses skip the v2 probe and go straight
// to v1, avoiding a guaranteed-failed handshake plus a fresh redial every time.
func isV1Only(addr string) bool {
	v1OnlyMu.Lock()
	defer v1OnlyMu.Unlock()
	_, ok := v1OnlyCache[addr]
	return ok
}

// markV1Only records addr as v1-only. Bounded to v2FallbackCacheMax entries;
// when full it evicts one arbitrary entry (Go map iteration order is
// randomized, giving an effectively random eviction like rustoshi's HashSet).
func markV1Only(addr string) {
	v1OnlyMu.Lock()
	defer v1OnlyMu.Unlock()
	if _, ok := v1OnlyCache[addr]; ok {
		return
	}
	if len(v1OnlyCache) >= v2FallbackCacheMax {
		for victim := range v1OnlyCache {
			delete(v1OnlyCache, victim)
			break
		}
	}
	v1OnlyCache[addr] = struct{}{}
}

// clearV1OnlyCache resets the v1-only cache. Test-only helper.
func clearV1OnlyCache() {
	v1OnlyMu.Lock()
	defer v1OnlyMu.Unlock()
	v1OnlyCache = make(map[string]struct{})
}

// NewOutboundPeer creates a new outbound peer and initiates the TCP connection.
func NewOutboundPeer(addr string, config PeerConfig) (*Peer, error) {
	// Generate our local nonce for self-connection detection
	localNonce, err := randomUint64()
	if err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	p := &Peer{
		config:            config,
		addr:              addr,
		state:             PeerStateConnecting,
		inbound:           false,
		sendQueue:         make(chan Message, SendQueueSize),
		quit:              make(chan struct{}),
		localNonce:        localNonce,
		handshakeDone:     make(chan struct{}),
		compactBlockState: NewCompactBlockState(),
	}

	// Decide whether to probe BIP-324 v2. Skip the probe for addresses already
	// known to be v1-only, so we don't pay a doomed handshake + fresh redial
	// on every reconnect to a v1-only peer.
	tryV2 := config.PreferV2 && !isV1Only(addr)

	// Connect with timeout
	conn, err := net.DialTimeout("tcp", addr, ConnectTimeout)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", addr, err)
	}

	p.conn = conn
	p.setupConn()

	// Negotiate transport (v1 or v2)
	if tryV2 {
		// Bound outbound BIP-324 v2 negotiation with ConnectTimeout. Without a
		// socket deadline here, a v1-only or silent peer that accepts TCP and
		// never replies to our ElligatorSwift pubkey blocks NegotiateTransport
		// indefinitely, leaking the caller's pendingFull outbound reservation.
		v2Timeout := ConnectTimeout
		if v2Timeout <= 0 {
			v2Timeout = DefaultConnectTimeout
		}
		v2Deadline := time.Now().Add(v2Timeout)
		_ = conn.SetReadDeadline(v2Deadline)
		_ = conn.SetWriteDeadline(v2Deadline)
		transport, err := NegotiateTransport(conn, config.Network, true, true)
		if err != nil {
			// The v2 handshake failed. We have already written our ellswift
			// pubkey (64 bytes) + garbage to this socket, so a v1-only peer
			// has consumed those bytes as garbage v1 data and this socket is
			// now poisoned for a v1 handshake. Close it and DIAL A FRESH TCP
			// socket, then run v1 on the clean connection — mirroring Bitcoin
			// Core (net.cpp: v2 failure reconnects with use_v2transport=false)
			// and rustoshi's fresh-socket fallback (network/src/peer.rs). Also
			// mark the address v1-only so subsequent dials skip the v2 probe.
			log.Printf("v2 transport negotiation failed for %s, redialing fresh socket for v1: %v", addr, err)
			conn.Close()
			markV1Only(addr)

			fresh, derr := net.DialTimeout("tcp", addr, ConnectTimeout)
			if derr != nil {
				return nil, fmt.Errorf("v1 fallback redial to %s: %w", addr, derr)
			}
			p.conn = fresh
			p.setupConn()
			p.transport = NewV1Transport(fresh, config.Network)
		} else {
			_ = conn.SetReadDeadline(time.Time{})
			_ = conn.SetWriteDeadline(time.Time{})
			p.transport = transport
			p.v2Transport = transport.IsEncrypted()
			if p.v2Transport {
				// Positive v2-success log so the cross-impl BIP-324 interop
				// matrix harness can classify blockbrew-as-dialer pairs as
				// v2 instead of "unknown" (Phase D parity fix).
				log.Printf("BIP-324 v2 outbound connected (encrypted) peer=%s", p.addr)
			}
		}
	} else {
		p.transport = NewV1Transport(conn, config.Network)
	}

	return p, nil
}

// NewInboundPeer wraps an already-accepted TCP connection as an inbound peer.
//
// The transport is provisioned with a temporary V1Transport so any code path
// that touches `p.transport` before Start() (deadlines, Disconnect, tests)
// has a non-nil value to work with.  The real transport — v1 or v2,
// classified by peeking 64 bytes from the connection — is established by
// Start() before the read/write goroutines launch.  See peer.go:negotiateInboundTransport.
func NewInboundPeer(conn net.Conn, config PeerConfig) *Peer {
	// Generate our local nonce for self-connection detection
	localNonce, _ := randomUint64()

	p := &Peer{
		config:            config,
		conn:              conn,
		addr:              conn.RemoteAddr().String(),
		state:             PeerStateHandshaking,
		inbound:           true,
		sendQueue:         make(chan Message, SendQueueSize),
		quit:              make(chan struct{}),
		localNonce:        localNonce,
		handshakeDone:     make(chan struct{}),
		compactBlockState: NewCompactBlockState(),
	}

	p.setupConn()

	// Placeholder; replaced by negotiateInboundTransport during Start() when
	// PreferV2 is set.  Required so accidental early p.transport access
	// (e.g. from a misuse in tests or a racy Disconnect()) doesn't NPE.
	p.transport = NewV1Transport(conn, config.Network)

	return p
}

// setupConn configures TCP keepalive on the connection.
func (p *Peer) setupConn() {
	if tcpConn, ok := p.conn.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
	}
	p.startTime = time.Now()
	p.lastRecv = time.Now()
	p.lastSend = time.Now()
}

// Start begins the peer's read/write goroutines and initiates the handshake.
//
// For inbound connections that opted into BIP-324 v2 (config.PreferV2 set on
// the listener side), Start() drives the v1-vs-v2 classification and v2
// responder handshake BEFORE launching the read/write goroutines, so the
// goroutines never observe the placeholder V1Transport when the peer is
// actually speaking v2.
func (p *Peer) Start() error {
	p.mu.Lock()
	p.state = PeerStateHandshaking
	p.mu.Unlock()

	// Inbound v2 negotiation must happen here (not in NewInboundPeer) because
	// it does blocking I/O on the conn — we don't want to stall the accept
	// loop while peeking.
	if p.inbound && p.config.PreferV2 {
		if err := p.negotiateInboundTransport(); err != nil {
			p.Disconnect()
			return fmt.Errorf("inbound v2 negotiation: %w", err)
		}
	}

	// Start goroutines
	p.wg.Add(2)
	go p.readHandler()
	go p.writeHandler()

	// For outbound connections, we initiate the handshake
	if !p.inbound {
		if err := p.sendVersionMessage(); err != nil {
			p.noteIOError("send version", err)
			p.Disconnect()
			return fmt.Errorf("send version: %w", err)
		}
	}

	// Wait for handshake with timeout
	handshakeTimeout := HandshakeTimeout
	if !p.inbound && OutboundHandshakeTimeout > 0 && OutboundHandshakeTimeout < handshakeTimeout {
		handshakeTimeout = OutboundHandshakeTimeout
	}
	timer := time.NewTimer(handshakeTimeout)
	defer timer.Stop()
	select {
	case <-p.handshakeDone:
		// Handshake completed successfully
		return nil
	case <-timer.C:
		p.DisconnectFor(fmt.Sprintf("handshake not done after %s", handshakeTimeout))
		return ErrHandshakeFailed
	case <-p.quit:
		return ErrPeerDisconnected
	}
}

// negotiateInboundTransport peeks the first 64 bytes of an inbound connection
// to classify it as v1 (legacy plaintext) or v2 (BIP-324) and installs the
// appropriate Transport on p.transport.
//
// Wire algorithm (mirrors NegotiateTransport's responder branch and matches
// clearbit/peer.zig:633-700 + ouroboros/peer.py:_negotiate_v2):
//
//   - Read 64 bytes (size of an EllSwift public key).
//   - If first 16 bytes look like a v1 frame (network magic + "version\0\0\0\0\0"),
//     wrap the conn with the prefix already consumed and serve as v1.
//   - Otherwise treat those 64 bytes as the peer's EllSwift public key,
//     initialise the cipher with magic, and complete the responder
//     handshake (read garbage+terminator, send our pubkey+garbage+terminator+
//     version packet, read their version packet).
//
// On any error the connection is closed by the caller (Start()).
func (p *Peer) negotiateInboundTransport() error {
	// Bound the handshake — defends against a peer that opens TCP and then
	// stalls.  60s is the existing peer-wide HandshakeTimeout; we use the
	// same so the outer Start() select doesn't fire before we do.
	deadline := time.Now().Add(HandshakeTimeout)
	if err := p.conn.SetReadDeadline(deadline); err != nil {
		return fmt.Errorf("set read deadline: %w", err)
	}
	if err := p.conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	defer p.conn.SetReadDeadline(time.Time{})
	defer p.conn.SetWriteDeadline(time.Time{})

	transport, err := NegotiateTransport(p.conn, p.config.Network, false /* responder */, true /* preferV2 */)
	if err != nil {
		return err
	}

	p.transport = transport
	if transport.IsEncrypted() {
		p.mu.Lock()
		p.v2Transport = true
		p.mu.Unlock()
		// Positive v2-success log so the cross-impl BIP-324 interop matrix
		// harness can classify blockbrew-as-listener pairs as v2 instead of
		// "unknown" (Phase D parity fix).
		log.Printf("BIP-324 v2 inbound connected (encrypted) peer=%s", p.addr)
	}
	return nil
}

// sendVersionMessage constructs and queues our version message.
func (p *Peer) sendVersionMessage() error {
	// Build the version message
	msg := &MsgVersion{
		ProtocolVersion: p.config.ProtocolVersion,
		Services:        p.config.Services,
		Timestamp:       time.Now().Unix(),
		AddrRecv:        p.remoteNetAddress(),
		AddrFrom:        p.localNetAddress(),
		Nonce:           p.localNonce,
		UserAgent:       p.config.UserAgent,
		StartHeight:     p.config.BestHeight,
		Relay:           !p.config.DisableRelayTx,
	}

	p.mu.Lock()
	p.versionSent = true
	p.mu.Unlock()

	p.SendMessage(msg)
	return nil
}

// remoteNetAddress returns the NetAddress for the remote peer.
func (p *Peer) remoteNetAddress() NetAddress {
	addr, err := net.ResolveTCPAddr("tcp", p.addr)
	if err != nil {
		return NetAddress{}
	}
	return *NewNetAddress(addr, 0)
}

func (p *Peer) installHeaderHook() {
	if p.transport == nil {
		return
	}
	if ht, ok := p.transport.(headerHookTransport); ok {
		ht.SetHeaderHook(func(cmd string, length uint32) {
			if p.config.Listeners != nil && p.config.Listeners.OnMessageHeader != nil {
				p.config.Listeners.OnMessageHeader(p, cmd, length)
			}
		})
	}
}

// localNetAddress returns our own NetAddress for VERSION addr_from: the best
// known local address when there is one, else the 0.0.0.0:0 placeholder.
func (p *Peer) localNetAddress() NetAddress {
	if p.config.LocalAddrFunc != nil {
		if ip, port, ok := p.config.LocalAddrFunc(); ok {
			return NetAddress{Services: p.config.Services, IP: ip.To16(), Port: port}
		}
	}
	return NetAddress{
		Services: p.config.Services,
		IP:       net.IPv4zero.To16(),
		Port:     0,
	}
}

// AddrLocal returns the address the peer told us it sees us at (VERSION
// addr_recv; Core CNode::GetAddrLocal). Zero value before VERSION.
func (p *Peer) AddrLocal() NetAddress {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.peerVersion == nil {
		return NetAddress{}
	}
	return p.peerVersion.AddrRecv
}

// readHandler reads messages from the TCP connection in a loop.
func (p *Peer) readHandler() {
	defer p.wg.Done()
	defer p.signalDisconnect()
	p.enterPeerGoroutine()
	defer p.leavePeerGoroutine()
	p.installHeaderHook()
	for {
		// Check if we should stop
		select {
		case <-p.quit:
			return
		default:
		}

		// Set read deadline to detect dead connections
		p.transport.SetReadDeadline(time.Now().Add(IdleTimeout))

		msg, err := p.transport.ReadMessage()
		if err != nil {
			// Non-fatal errors (e.g., failed addrv2 deserialization) should not
			// kill the connection. The payload was fully consumed and checksum-
			// verified, so the TCP stream remains valid.
			if IsNonFatalMessageError(err) {
				// Bitcoin Core net_processing.cpp:4040 (inv) / :4131 (getdata):
				// an inv/getdata carrying > MAX_INV_SZ (50000) entries is peer
				// misbehavior — Misbehaving() + disconnect, NOT a silent skip.
				// blockbrew's MsgInv/MsgGetData.Deserialize surface this as a
				// NonFatalMessageError wrapping ErrTooManyInvVects; without this
				// guard an attacker could stream oversized invs forever unpenalised.
				var nfe *NonFatalMessageError
				if errors.As(err, &nfe) && errors.Is(nfe.Err, ErrTooManyInvVects) &&
					(nfe.Command == "inv" || nfe.Command == "getdata") {
					p.Misbehaving(100, fmt.Sprintf(
						"oversize %s message (> MAX_INV_SZ=%d)", nfe.Command, MaxInvVects))
					// This goroutine is in p.wg. Joining Disconnect waits 5s
					// for itself; signalling is enough.
					p.DisconnectAsync()
					return
				}
				log.Printf("peer %s: skipping bad message: %v", p.addr, err)
				continue
			}
			// Fatal errors (IO errors, bad magic, bad checksum) kill the connection
			log.Printf("peer %s: read error: %v", p.addr, err)
			p.noteIOError("read", err)
			return
		}

		p.mu.Lock()
		p.lastRecv = time.Now()
		p.mu.Unlock()

		// Track bytes received (approximate)
		atomic.AddUint64(&p.bytesRecvd, uint64(len(msg.Command())+24)) // header + command overhead

		if msg.Command() != "block" && p.config.Listeners != nil && p.config.Listeners.OnNonBlockPayload != nil {
			p.config.Listeners.OnNonBlockPayload(p)
		}

		p.handleMessage(msg)
	}
}

// writeHandler reads from the sendQueue channel and writes to TCP.
//
// All writes go through p.transport.WriteMessage so v2-negotiated peers
// see encrypted BIP-324 packets — the previous direct WriteMessage call
// silently bypassed the v2 transport and emitted plaintext v1 frames over
// the encrypted channel, which (combined with the FSChaCha20 cipher bug)
// is why outbound v2 was effectively dead pre-fix.
func (p *Peer) writeHandler() {
	defer p.wg.Done()
	defer p.signalDisconnect()
	p.enterPeerGoroutine()
	defer p.leavePeerGoroutine()
	for {
		select {
		case msg := <-p.sendQueue:
			// The message stays counted in sendBytes while it is being
			// written: a peer that stops reading holds it in flight.
			size := p.popSendSize()

			// Set write deadline via the transport so v2's wrapping
			// conn (if any) gets the deadline too.
			p.transport.SetWriteDeadline(time.Now().Add(30 * time.Second))

			err := p.transport.WriteMessage(msg)
			p.sendBytes.Add(-size)
			if err != nil {
				p.noteIOError("write "+msg.Command(), err)
				return
			}

			p.mu.Lock()
			p.lastSend = time.Now()
			p.mu.Unlock()

			// Track bytes sent (approximate)
			atomic.AddUint64(&p.bytesSent, uint64(len(msg.Command())+24))

		case <-p.quit:
			return
		}
	}
}

// pingHandler sends periodic pings to keep the connection alive.
func (p *Peer) pingHandler() {
	defer p.wg.Done()
	p.enterPeerGoroutine()
	defer p.leavePeerGoroutine()
	ticker := time.NewTicker(PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			p.SendPing()

		case <-p.quit:
			return
		}
	}
}

// handleMessage dispatches received messages to the appropriate handler.
func (p *Peer) handleMessage(msg Message) {
	// Messages before the handshake completes (Bitcoin Core
	// net_processing.cpp ProcessMessage):
	//   - before VERSION, every other message is logged and ignored
	//     ("non-version message before version handshake");
	//   - between VERSION and VERACK, Core PROCESSES verack, wtxidrelay,
	//     sendaddrv2, sendtxrcncl, sendheaders and sendcmpct (sendpackages is
	//     blockbrew's BIP-331 extension, handled the same way), and logs and
	//     ignores everything else ("Unsupported message prior to verack").
	// Neither case disconnects or scores the peer: a pre-verack ping, inv or
	// feefilter is not misbehaviour.
	p.mu.RLock()
	handshaking := p.state == PeerStateHandshaking
	versionRecvd := p.versionRecvd
	p.mu.RUnlock()
	if handshaking {
		if _, isVersion := msg.(*MsgVersion); !isVersion && !versionRecvd {
			log.Printf("peer %s: non-version message %q before version handshake, ignoring",
				p.addr, msg.Command())
			return
		}
		switch msg.(type) {
		case *MsgVersion, *MsgVerAck, *MsgWTxidRelay, *MsgSendCmpct, *MsgSendAddrv2, *MsgSendTxRcncl,
			*MsgSendPackages, *MsgSendHeaders:
			// Processed before verack.
		default:
			log.Printf("peer %s: unsupported message %q prior to verack, ignoring",
				p.addr, msg.Command())
			return
		}
	}

	switch m := msg.(type) {
	case *MsgVersion:
		p.handleVersion(m)
	case *MsgVerAck:
		p.handleVerAck(m)
	case *MsgPing:
		// Respond with pong immediately
		p.SendMessage(&MsgPong{Nonce: m.Nonce})
		if p.config.Listeners != nil && p.config.Listeners.OnPing != nil {
			p.config.Listeners.OnPing(p, m)
		}
	case *MsgPong:
		p.handlePong(m)
	case *MsgSendHeaders:
		p.mu.Lock()
		p.sendHeadersPreferred = true
		p.mu.Unlock()
		if p.config.Listeners != nil && p.config.Listeners.OnSendHeaders != nil {
			p.config.Listeners.OnSendHeaders(p, m)
		}
	case *MsgInv:
		if p.config.Listeners != nil && p.config.Listeners.OnInv != nil {
			p.config.Listeners.OnInv(p, m)
		}
	case *MsgHeaders:
		if p.config.Listeners != nil && p.config.Listeners.OnHeaders != nil {
			p.config.Listeners.OnHeaders(p, m)
		}
	case *MsgBlock:
		if p.config.Listeners != nil && p.config.Listeners.OnBlock != nil {
			p.config.Listeners.OnBlock(p, m)
		}
	case *MsgTx:
		if p.config.Listeners != nil && p.config.Listeners.OnTx != nil {
			p.config.Listeners.OnTx(p, m)
		}
	case *MsgAddr:
		if p.config.Listeners != nil && p.config.Listeners.OnAddr != nil {
			p.config.Listeners.OnAddr(p, m)
		}
	case *MsgGetAddr:
		if p.config.Listeners != nil && p.config.Listeners.OnGetAddr != nil {
			p.config.Listeners.OnGetAddr(p, m)
		}
	case *MsgGetData:
		if p.config.Listeners != nil && p.config.Listeners.OnGetData != nil {
			p.config.Listeners.OnGetData(p, m)
		}
	case *MsgGetHeaders:
		if p.config.Listeners != nil && p.config.Listeners.OnGetHeaders != nil {
			p.config.Listeners.OnGetHeaders(p, m)
		}
	case *MsgNotFound:
		if p.config.Listeners != nil && p.config.Listeners.OnNotFound != nil {
			p.config.Listeners.OnNotFound(p, m)
		}
	case *MsgFeeFilter:
		p.handleFeeFilter(m)
		if p.config.Listeners != nil && p.config.Listeners.OnFeeFilter != nil {
			p.config.Listeners.OnFeeFilter(p, m)
		}
	case *MsgMempool:
		// BIP35: peer requested our mempool contents.  Dispatched to listener
		// which (in main wiring) replies with one or more inv messages
		// enumerating mempool txids, mirroring Bitcoin Core's
		// net_processing.cpp NetMsgType::MEMPOOL handler.
		if p.config.Listeners != nil && p.config.Listeners.OnMempool != nil {
			p.config.Listeners.OnMempool(p, m)
		}
	case *MsgWTxidRelay:
		p.mu.Lock()
		p.wtxidRelaySupported = true
		p.mu.Unlock()
	case *MsgSendAddrv2:
		p.handleSendAddrv2(m)
	case *MsgAddrv2:
		if p.config.Listeners != nil && p.config.Listeners.OnAddrv2 != nil {
			p.config.Listeners.OnAddrv2(p, m)
		}
	case *MsgSendCmpct:
		// Record compact block preferences (BIP152)
		if p.compactBlockState != nil {
			p.compactBlockState.SetSendCmpct(m.AnnounceUsingCmpctBlock, m.CmpctBlockVersion)
		}
		if p.config.Listeners != nil && p.config.Listeners.OnSendCmpct != nil {
			p.config.Listeners.OnSendCmpct(p, m)
		}
	case *MsgCmpctBlock:
		// Compact block received
		if p.config.Listeners != nil && p.config.Listeners.OnCmpctBlock != nil {
			p.config.Listeners.OnCmpctBlock(p, m)
		}
	case *MsgGetBlockTxn:
		// Peer requesting missing transactions for compact block
		if p.config.Listeners != nil && p.config.Listeners.OnGetBlockTxn != nil {
			p.config.Listeners.OnGetBlockTxn(p, m)
		}
	case *MsgBlockTxn:
		// Missing transactions received for compact block reconstruction
		if p.config.Listeners != nil && p.config.Listeners.OnBlockTxn != nil {
			p.config.Listeners.OnBlockTxn(p, m)
		}
	// BIP330 Erlay messages
	case *MsgSendTxRcncl:
		p.handleSendTxRcncl(m)
	case *MsgReqReconcil:
		if p.config.Listeners != nil && p.config.Listeners.OnReqReconcil != nil {
			p.config.Listeners.OnReqReconcil(p, m)
		}
	case *MsgSketch:
		if p.config.Listeners != nil && p.config.Listeners.OnSketch != nil {
			p.config.Listeners.OnSketch(p, m)
		}
	case *MsgReconcilDiff:
		if p.config.Listeners != nil && p.config.Listeners.OnReconcilDiff != nil {
			p.config.Listeners.OnReconcilDiff(p, m)
		}
	// BIP37 bloom filter messages — accepted but not actively served
	case *MsgFilterLoad:
		if p.config.Listeners != nil && p.config.Listeners.OnFilterLoad != nil {
			p.config.Listeners.OnFilterLoad(p, m)
		}
	case *MsgFilterAdd:
		if p.config.Listeners != nil && p.config.Listeners.OnFilterAdd != nil {
			p.config.Listeners.OnFilterAdd(p, m)
		}
	case *MsgFilterClear:
		if p.config.Listeners != nil && p.config.Listeners.OnFilterClear != nil {
			p.config.Listeners.OnFilterClear(p, m)
		}
	case *MsgMerkleBlock:
		if p.config.Listeners != nil && p.config.Listeners.OnMerkleBlock != nil {
			p.config.Listeners.OnMerkleBlock(p, m)
		}
	// BIP157/158 compact block filter messages
	case *MsgGetCFilters:
		if p.config.Listeners != nil && p.config.Listeners.OnGetCFilters != nil {
			p.config.Listeners.OnGetCFilters(p, m)
		}
	case *MsgCFilter:
		if p.config.Listeners != nil && p.config.Listeners.OnCFilter != nil {
			p.config.Listeners.OnCFilter(p, m)
		}
	case *MsgGetCFHeaders:
		if p.config.Listeners != nil && p.config.Listeners.OnGetCFHeaders != nil {
			p.config.Listeners.OnGetCFHeaders(p, m)
		}
	case *MsgCFHeaders:
		if p.config.Listeners != nil && p.config.Listeners.OnCFHeaders != nil {
			p.config.Listeners.OnCFHeaders(p, m)
		}
	case *MsgGetCFCheckpt:
		if p.config.Listeners != nil && p.config.Listeners.OnGetCFCheckpt != nil {
			p.config.Listeners.OnGetCFCheckpt(p, m)
		}
	case *MsgCFCheckpt:
		if p.config.Listeners != nil && p.config.Listeners.OnCFCheckpt != nil {
			p.config.Listeners.OnCFCheckpt(p, m)
		}
	// BIP331 package-relay messages
	case *MsgSendPackages:
		p.handleSendPackages(m)
	case *MsgGetPkgTxns:
		if p.config.Listeners != nil && p.config.Listeners.OnGetPkgTxns != nil {
			p.config.Listeners.OnGetPkgTxns(p, m)
		}
	case *MsgPkgTxns:
		if !p.acceptPkgTxns(m) {
			return
		}
		if p.config.Listeners != nil && p.config.Listeners.OnPkgTxns != nil {
			p.config.Listeners.OnPkgTxns(p, m)
		}
	}
}

// pkgRelayRefusalLocked returns why this link does not qualify for BIP-331
// package relay, or "" if it does. Caller holds p.mu. BIP-331 requires:
//   - package relay enabled locally (-packagerelay; default off);
//   - we sent sendpackages (only done when the common version is at least
//     WTxidRelayVersion, in handleVersion) and the peer announced a version
//     we also announce (bit 0; BIP-331 negotiates the intersection);
//   - wtxidrelay from both sides (BIP-339; we send it in the same branch
//     as sendpackages, so sentSendPackages covers our side);
//   - the link relays transactions: not block-relay-only on our side, and
//     fRelay true in the peer's version message (Core's ProcessMessage
//     also drops tx messages when m_tx_relay == nullptr).
func (p *Peer) pkgRelayRefusalLocked() string {
	switch {
	case !p.config.EnablePackageRelay:
		return "package relay disabled"
	case !p.sentSendPackages:
		return "we did not send sendpackages"
	case p.packageVersions&PackageRelayVersionAncestor == 0:
		return "peer did not negotiate sendpackages"
	case !p.wtxidRelaySupported:
		return "peer did not send wtxidrelay"
	case p.config.DisableRelayTx:
		return "block-relay-only peer"
	case p.peerVersion == nil || !p.peerVersion.Relay:
		return "peer set fRelay=false"
	}
	return ""
}

// acceptPkgTxns reports whether a received pkgtxns may be handed to the
// mempool. BIP-331 lets a node send pkgtxns only in reply to our
// getpkgtxns, on a link where package relay was negotiated
// (pkgRelayRefusalLocked), and the reply must carry all the requested
// transactions in request order. Core v31 has no pkgtxns at all.
//
// Any pkgtxns disarms the outstanding request, whether or not it is
// accepted: BIP-331 answers a getpkgtxns with one pkgtxns (or notfound), so
// a wrong or partial reply cannot be followed by a second try, and a replay
// of an accepted reply is ignored.
func (p *Peer) acceptPkgTxns(m *MsgPkgTxns) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	req := p.pkgTxnsRequested
	p.pkgTxnsRequested = nil
	reason := p.pkgRelayRefusalLocked()
	if reason == "" {
		switch {
		case len(req) == 0:
			reason = "no outstanding getpkgtxns"
		case len(m.Txs) != len(req):
			reason = "reply does not carry exactly the requested txs"
		default:
			for i, tx := range m.Txs {
				if tx.WTxHash() != req[i] {
					reason = "reply does not carry exactly the requested txs in order"
					break
				}
			}
		}
	}
	if reason != "" {
		log.Printf("peer %s: ignoring pkgtxns (%d txs): %s", p.addr, len(m.Txs), reason)
		return false
	}
	return true
}

// RequestPkgTxns sends a BIP-331 getpkgtxns for wtxids and records them as
// outstanding, so the peer's pkgtxns reply passes acceptPkgTxns. It returns
// false without sending when the link does not qualify for package relay.
// The request is armed only after the send was queued, and the check, the
// send and the arming happen under p.mu, so a pkgtxns read meanwhile (which
// takes p.mu in acceptPkgTxns) cannot see a request that was never sent.
// If the send is dropped, nothing changes: an earlier outstanding request,
// whose getpkgtxns did go out, stays armed. A sent request replaces any
// outstanding one (one getpkgtxns in flight per peer).
func (p *Peer) RequestPkgTxns(wtxids []wire.Hash256) bool {
	if len(wtxids) == 0 || len(wtxids) > MaxGetPkgTxnsCount {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pkgRelayRefusalLocked() != "" {
		return false
	}
	req := append([]wire.Hash256(nil), wtxids...)
	// SendMessage never blocks and does not take p.mu.
	if !p.SendMessage(&MsgGetPkgTxns{WTxIDs: req}) {
		return false
	}
	p.pkgTxnsRequested = req
	return true
}

// handleVersion processes a received version message.
func (p *Peer) handleVersion(msg *MsgVersion) {
	p.mu.Lock()
	// Core: a second VERSION is logged and ignored ("redundant version
	// message") — it must not overwrite the negotiated state or re-send verack.
	if p.versionRecvd {
		p.mu.Unlock()
		log.Printf("peer %s: redundant version message, ignoring", p.addr)
		return
	}

	// Core MIN_PEER_PROTO_VERSION: disconnect peers older than 31800, inbound
	// and outbound alike ("peer using obsolete version"). This is a plain
	// disconnect, not misbehaviour. Anything at or above the floor is kept,
	// whatever its services: the NODE_WITNESS requirement only governs which
	// peers we download blocks from (Peer.CanServeWitnesses).
	if msg.ProtocolVersion < MinPeerProtoVersion {
		p.mu.Unlock()
		log.Printf("peer %s using obsolete version %d, disconnecting", p.addr, msg.ProtocolVersion)
		p.noteDisconnect("local", fmt.Sprintf("obsolete version %d", msg.ProtocolVersion))
		p.signalDisconnect()
		return
	}

	// Check for self-connection
	if msg.Nonce == p.localNonce {
		p.mu.Unlock()
		p.noteDisconnect("local", "connected to self")
		p.signalDisconnect()
		return
	}

	// Store the peer's version info
	p.peerVersion = msg
	p.versionRecvd = true
	p.versionReceivedAt = time.Now()
	inbound := p.inbound
	versionSent := p.versionSent
	listeners := p.config.Listeners
	p.mu.Unlock()

	// Call listener if set
	if listeners != nil && listeners.OnVersion != nil {
		listeners.OnVersion(p, msg)
	}

	// For inbound connections, send our version after receiving theirs
	if inbound && !versionSent {
		p.sendVersionMessage()
	}

	// Send feature negotiation messages before verack only when the common
	// version supports them (Core: greatest_common_version >= WTXID_RELAY_VERSION
	// for wtxidrelay; >= 70016 courtesy gate for sendaddrv2).
	if p.ProtocolVersion() >= WTxidRelayVersion {
		p.SendMessage(&MsgWTxidRelay{})
		// BIP155: Signal ADDRv2 support
		p.SendMessage(&MsgSendAddrv2{})
		// BIP-331: advertise package relay (bit 0, getpkgtxns / pkgtxns) so
		// peers may request "getpkgtxns" against us and answer ours.
		// Default OFF — Bitcoin Core v31.99 has no package-relay wire protocol,
		// so a default node must not emit sendpackages (honest-wire parity).
		// Opt in via -packagerelay / BLOCKBREW_PACKAGE_RELAY=1. The receive
		// side stays enabled unconditionally.
		if p.config.EnablePackageRelay {
			if p.SendMessage(&MsgSendPackages{Versions: PackageRelayVersionAncestor}) {
				p.mu.Lock()
				p.sentSendPackages = true
				p.mu.Unlock()
			}
		}
	}

	// Send verack
	p.SendMessage(&MsgVerAck{})

	// Check if handshake is complete
	p.checkHandshakeComplete()
}

// handleVerAck processes a received verack message.
func (p *Peer) handleVerAck(msg *MsgVerAck) {
	p.mu.Lock()
	p.verAckRecvd = true
	listeners := p.config.Listeners
	p.mu.Unlock()

	// Call listener if set
	if listeners != nil && listeners.OnVerAck != nil {
		listeners.OnVerAck(p, msg)
	}

	// Check if handshake is complete
	p.checkHandshakeComplete()
}

// handleSendAddrv2 processes a received sendaddrv2 message (BIP155).
// This must be received before verack to enable ADDRv2 support.
func (p *Peer) handleSendAddrv2(msg *MsgSendAddrv2) {
	p.mu.Lock()
	// Only accept sendaddrv2 before handshake complete
	if p.verAckRecvd {
		p.mu.Unlock()
		// BIP155: sendaddrv2 after verack is a protocol violation
		p.Misbehaving(10, "sendaddrv2 received after verack")
		return
	}
	p.wantsAddrv2 = true
	listeners := p.config.Listeners
	p.mu.Unlock()

	// Call listener if set
	if listeners != nil && listeners.OnSendAddrv2 != nil {
		listeners.OnSendAddrv2(p, msg)
	}
}

// handleSendTxRcncl processes a received sendtxrcncl message (BIP330 Erlay).
// This must be received before verack to enable Erlay support.
func (p *Peer) handleSendTxRcncl(msg *MsgSendTxRcncl) {
	p.mu.Lock()
	// Only accept sendtxrcncl before handshake complete
	if p.verAckRecvd {
		p.mu.Unlock()
		// BIP330: sendtxrcncl after verack is a protocol violation
		p.Misbehaving(10, "sendtxrcncl received after verack")
		return
	}

	// Validate version
	if msg.Version < MinReconciliationVersion {
		p.mu.Unlock()
		p.Misbehaving(10, "invalid sendtxrcncl version")
		return
	}

	// Store peer's Erlay info
	p.erlaySupported = true
	p.erlaySalt = msg.Salt
	p.erlayVersion = msg.Version
	listeners := p.config.Listeners
	p.mu.Unlock()

	// Call listener if set
	if listeners != nil && listeners.OnSendTxRcncl != nil {
		listeners.OnSendTxRcncl(p, msg)
	}
}

// handleSendPackages processes a received sendpackages message (BIP-331).
// This must be received before verack to enable package relay support.
func (p *Peer) handleSendPackages(msg *MsgSendPackages) {
	p.mu.Lock()
	// Only accept sendpackages before handshake complete
	if p.verAckRecvd {
		p.mu.Unlock()
		// BIP-331: sendpackages after verack is a protocol violation
		p.Misbehaving(10, "sendpackages received after verack")
		return
	}
	// Per BIP-331, sendpackages MAY be sent multiple times (each with a
	// different versions field). Combine them by OR-ing the bitfields.
	p.packageVersions |= msg.Versions
	listeners := p.config.Listeners
	p.mu.Unlock()

	// Call listener if set
	if listeners != nil && listeners.OnSendPackages != nil {
		listeners.OnSendPackages(p, msg)
	}
}

// checkHandshakeComplete checks if the handshake is done and transitions state.
func (p *Peer) checkHandshakeComplete() {
	p.mu.Lock()
	if !p.versionSent || !p.versionRecvd || !p.verAckRecvd || p.state != PeerStateHandshaking {
		p.mu.Unlock()
		return
	}

	p.state = PeerStateConnected
	p.mu.Unlock()

	// Signal handshake completion (only once)
	select {
	case <-p.handshakeDone:
		// Already closed
	default:
		close(p.handshakeDone)
	}

	// Start ping handler now that we're connected
	p.wg.Add(1)
	go p.pingHandler()

	// Feature messages are gated on the common version so an old peer
	// (anything from MinPeerProtoVersion up) is never sent a message it
	// cannot parse. Core: sendheaders needs SENDHEADERS_VERSION (70012,
	// MaybeSendSendHeaders), sendcmpct needs SHORT_IDS_BLOCKS_VERSION
	// (70014, VERACK handler).
	commonVersion := p.ProtocolVersion()

	// Send sendheaders (BIP130) to request header announcements
	if commonVersion >= SendHeadersVersion {
		p.SendMessage(&MsgSendHeaders{})
	}

	// Send sendcmpct (BIP152) to indicate we support compact blocks
	// Version 2 indicates segwit support (wtxid-based short IDs)
	// announce=false means low-bandwidth mode (we'll receive inv/headers first)
	if commonVersion >= ShortIDsBlocksVersion {
		p.SendMessage(&MsgSendCmpct{
			AnnounceUsingCmpctBlock: false,
			CmpctBlockVersion:       CmpctBlockVersion,
		})
	}
}

// handlePong processes a received pong message.
func (p *Peer) handlePong(msg *MsgPong) {
	p.mu.Lock()
	// Check if the nonce matches our last ping
	if msg.Nonce == p.lastPingNonce && p.lastPingNonce != 0 {
		p.pingLatency = time.Since(p.lastPingTime)
		p.lastPingNonce = 0 // Reset to avoid double-counting
	}
	listeners := p.config.Listeners
	p.mu.Unlock()

	if listeners != nil && listeners.OnPong != nil {
		listeners.OnPong(p, msg)
	}
}

// handleFeeFilter processes a received feefilter message (BIP133).
// The feefilter message tells us the minimum fee rate the peer will relay.
func (p *Peer) handleFeeFilter(msg *MsgFeeFilter) {
	// Validate the fee filter value (must be within valid money range)
	// Max satoshis is 21M BTC = 2,100,000,000,000,000 satoshis
	const maxMoney = 21_000_000 * 100_000_000
	if msg.MinFeeRate < 0 || msg.MinFeeRate > maxMoney {
		// Invalid value, ignore it
		return
	}

	// Store atomically
	atomic.StoreInt64(&p.feeFilterReceived, msg.MinFeeRate)
}

// FeeFilterReceived returns the peer's minimum fee rate in sat/kvB.
// A value of 0 means no filtering (send all transactions).
func (p *Peer) FeeFilterReceived() int64 {
	return atomic.LoadInt64(&p.feeFilterReceived)
}

// ShouldRelayTx returns true if the transaction should be relayed to this peer
// based on the peer's feefilter setting.
// fee is the transaction fee in satoshis, vsize is the virtual size in vbytes.
func (p *Peer) ShouldRelayTx(fee int64, vsize int64) bool {
	filterRate := atomic.LoadInt64(&p.feeFilterReceived)
	if filterRate == 0 {
		// No filter set, relay everything
		return true
	}

	// Calculate the minimum fee required for this transaction size
	// filterRate is in sat/kvB (satoshis per 1000 virtual bytes)
	minFee := (filterRate*vsize + 999) / 1000 // Round up

	return fee >= minFee
}

// MaybeSendFeeFilter sends a feefilter message to the peer if conditions are met.
// currentMinFee is the current minimum fee rate in sat/kvB that our node requires.
// This should be called periodically (e.g., every time the mempool state changes).
func (p *Peer) MaybeSendFeeFilter(currentMinFee int64) {
	// Don't send feefilter to peers that don't want tx relay
	if !p.WantsTxRelay() {
		return
	}

	// Check if peer supports feefilter (protocol version >= 70013)
	if p.ProtocolVersion() < FeeFilterVersion {
		return
	}

	p.feeFilterMu.Lock()
	defer p.feeFilterMu.Unlock()

	now := time.Now()

	// Check if it's time to send a feefilter
	shouldSend := false

	if now.After(p.nextFeeFilterTime) {
		// Regular broadcast interval elapsed
		shouldSend = true
	} else if currentMinFee != p.feeFilterSent {
		// Check for significant change (>33% increase or <25% decrease)
		// This triggers an early update if the fee environment changed dramatically
		if p.feeFilterSent > 0 {
			// Significant increase: currentMinFee > 4/3 * sent (>33% increase)
			if currentMinFee > (p.feeFilterSent*4)/3 {
				// Check if we're far from next scheduled send
				if now.Add(FeeFilterMaxChangeDelay).Before(p.nextFeeFilterTime) {
					// Reschedule to sooner
					p.nextFeeFilterTime = now.Add(time.Duration(rand.Int63n(int64(FeeFilterMaxChangeDelay))))
				}
			}
			// Significant decrease: currentMinFee < 3/4 * sent (<25% decrease)
			if currentMinFee < (p.feeFilterSent*3)/4 {
				if now.Add(FeeFilterMaxChangeDelay).Before(p.nextFeeFilterTime) {
					p.nextFeeFilterTime = now.Add(time.Duration(rand.Int63n(int64(FeeFilterMaxChangeDelay))))
				}
			}
		}
	}

	if !shouldSend {
		return
	}

	// Add privacy noise: ±10% randomization to prevent fingerprinting
	// (peers cannot determine exact mempool state from our feefilter)
	noisy := currentMinFee
	if currentMinFee > 0 {
		// Add noise in range [-10%, +10%]
		noise := currentMinFee / 10
		if noise > 0 {
			noisy = currentMinFee + rand.Int63n(noise*2) - noise
			if noisy < 0 {
				noisy = 0
			}
		}
	}

	// Send the feefilter message
	p.SendMessage(&MsgFeeFilter{MinFeeRate: noisy})

	// Update state
	p.feeFilterSent = currentMinFee
	// Schedule next send with exponential distribution for timing privacy
	delay := FeeFilterBroadcastInterval + time.Duration(rand.Int63n(int64(FeeFilterBroadcastInterval/2)))
	p.nextFeeFilterTime = now.Add(delay)
}

// SendFeeFilter immediately sends a feefilter message to the peer.
// This is typically called right after handshake completion.
func (p *Peer) SendFeeFilter(minFeeRate int64) {
	if !p.WantsTxRelay() {
		return
	}
	if p.ProtocolVersion() < FeeFilterVersion {
		return
	}

	p.feeFilterMu.Lock()
	defer p.feeFilterMu.Unlock()

	p.SendMessage(&MsgFeeFilter{MinFeeRate: minFeeRate})
	p.feeFilterSent = minFeeRate

	// Schedule next regular update
	delay := FeeFilterBroadcastInterval + time.Duration(rand.Int63n(int64(FeeFilterBroadcastInterval/2)))
	p.nextFeeFilterTime = time.Now().Add(delay)
}

// signalDisconnect is called by handlers when they exit due to errors.
// It triggers the disconnect process without waiting.
func (p *Peer) signalDisconnect() {
	p.quitOnce.Do(func() {
		p.mu.Lock()
		p.state = PeerStateDisconnected
		p.mu.Unlock()

		// Close quit channel to signal other goroutines
		close(p.quit)

		// Close the connection - this will unblock any pending reads
		if p.conn != nil {
			p.conn.Close()
		}
	})
}

// disconnectJoinTimeout bounds how long Disconnect waits for a peer's own
// goroutines to exit. It is a BACKSTOP, not a design: the correct caller from
// a peer-message path is DisconnectAsync (below). See the deadlock note there.
const disconnectJoinTimeout = 5 * time.Second

// Disconnect shuts down the peer connection and waits for its goroutines.
//
// NEVER CALL THIS FROM A PEER'S OWN GOROUTINE, OR WHILE HOLDING A LOCK THAT A
// PEER GOROUTINE NEEDS TO EXIT. p.wg joins readHandler, writeHandler and
// pingHandler, so a call from inside any of them waits for itself and never
// returns. On 2026-08-30 that wedged the live mainnet node for 3h22m:
//
//	Peer.readHandler -> handleMessage -> SyncManager.HandleHeaders
//	  -> addValidatedHeaders -> Peer.Disconnect -> wg.Wait   [forever]
//
// and because the SyncManager mutex was held across it, 22 more goroutines
// queued behind the lock. The node stayed up, answered RPC, kept
// NRestarts=0 — and never synced another block. Handler paths must use
// DisconnectAsync.
//
// The wait is bounded so that a caller which gets this wrong degrades into a
// 5-second stall and a loud log line instead of a permanent, silent wedge.
func (p *Peer) Disconnect() {
	p.noteLocalCaller()
	p.disconnectAndJoin()
}

// DisconnectFor is Disconnect with the reason recorded for the disconnect log.
func (p *Peer) DisconnectFor(reason string) {
	p.noteDisconnect("local", reason)
	p.disconnectAndJoin()
}

func (p *Peer) disconnectAndJoin() {
	p.signalDisconnect()

	// A message handler runs on readHandler, which is in p.wg. Waiting here
	// cannot succeed until this call returns, so it always burns the full
	// join timeout (5s) and holds whatever lock the handler took — the
	// shutdown leftover where the sync path disconnects a peer from inside
	// its own message handler. Signal only; the handler unwinds on quit.
	if p.inPeerGoroutine() {
		return
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(disconnectJoinTimeout):
		log.Printf("peer %s: Disconnect() timed out after %s waiting for its "+
			"goroutines — caller is joining from a peer goroutine or under a "+
			"lock a peer goroutine needs; use DisconnectAsync from message "+
			"handlers", p.Address(), disconnectJoinTimeout)
	}
}

// DisconnectAsync signals the peer to shut down and returns IMMEDIATELY,
// without joining its goroutines.
//
// This is the form every message handler must use. The peer's own goroutines
// observe the closed quit channel (and the closed socket) and unwind on their
// own; PeerManager reaps the entry afterwards. Signalling is all a handler
// ever needs — it has no reason to wait for its own unwinding, and waiting is
// exactly what deadlocks it.
func (p *Peer) DisconnectAsync() {
	p.noteLocalCaller()
	p.signalDisconnect()
}

// noteDisconnect records who closed the connection and why. Only the first
// call counts: later ones are the fallout of the first (our own Close makes
// the read loop fail with "use of closed network connection").
func (p *Peer) noteDisconnect(by, reason string) {
	p.discMu.Lock()
	defer p.discMu.Unlock()
	if p.discBy == "" {
		p.discBy, p.discReason = by, reason
	}
}

// noteLocalCaller records a local disconnect that gave no reason, naming the
// function that asked for it (the caller of Disconnect / DisconnectAsync).
func (p *Peer) noteLocalCaller() {
	reason := "disconnect requested"
	// Skip runtime.Callers, noteLocalCaller and Disconnect/DisconnectAsync.
	// CallersFrames (unlike FuncForPC) resolves inlined frames correctly.
	pcs := make([]uintptr, 1)
	if runtime.Callers(3, pcs) == 1 {
		frame, _ := runtime.CallersFrames(pcs).Next()
		if name := frame.Function; name != "" {
			if i := strings.LastIndex(name, "/"); i >= 0 {
				name = name[i+1:]
			}
			reason = "disconnect requested by " + name
		}
	}
	p.noteDisconnect("local", reason)
}

// noteIOError records a socket error. A clean or reset close from the far end
// is the remote hanging up; anything else (timeouts, framing errors) is our
// decision to drop the connection.
func (p *Peer) noteIOError(op string, err error) {
	var de *DeserializeError
	switch {
	case errors.As(err, &de):
		// Checked first: a truncated payload unwraps to io.EOF too.
		p.noteDisconnect("local", op+": malformed "+de.Command+": "+de.Err.Error())
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		p.noteDisconnect("remote", op+": "+err.Error())
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			p.noteDisconnect("local", op+" timeout: "+err.Error())
			return
		}
		p.noteDisconnect("local", op+" error: "+err.Error())
	}
}

// DisconnectReason reports who closed the connection ("remote" or "local")
// and why. Both are empty while the peer is connected.
func (p *Peer) DisconnectReason() (by, reason string) {
	p.discMu.Lock()
	defer p.discMu.Unlock()
	return p.discBy, p.discReason
}

// enterPeerGoroutine records that the current goroutine is one of this
// peer's own handlers (read, write, ping — the set p.wg joins).
func (p *Peer) enterPeerGoroutine() {
	id := currentGoroutineID()
	if id == 0 {
		return
	}
	p.ownedMu.Lock()
	if p.owned == nil {
		p.owned = make(map[uint64]int)
	}
	p.owned[id]++
	p.ownedMu.Unlock()
}

func (p *Peer) leavePeerGoroutine() {
	id := currentGoroutineID()
	if id == 0 {
		return
	}
	p.ownedMu.Lock()
	if n := p.owned[id]; n <= 1 {
		delete(p.owned, id)
	} else {
		p.owned[id] = n - 1
	}
	p.ownedMu.Unlock()
}

// inPeerGoroutine reports whether the caller is one of this peer's handlers.
func (p *Peer) inPeerGoroutine() bool {
	id := currentGoroutineID()
	if id == 0 {
		return false
	}
	p.ownedMu.Lock()
	defer p.ownedMu.Unlock()
	return p.owned[id] > 0
}

// currentGoroutineID parses the id from runtime.Stack. Go has no public
// goroutine id; the first line is "goroutine <id> [...]". 0 means unparsed.
func currentGoroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	const prefix = "goroutine "
	if n < len(prefix) {
		return 0
	}
	var id uint64
	for _, c := range buf[len(prefix):n] {
		if c < '0' || c > '9' {
			break
		}
		id = id*10 + uint64(c-'0')
	}
	return id
}

// waitStopped waits up to d for the peer's goroutines to exit and reports
// whether they did. Used by PeerManager.Stop to join every peer together
// after signalling them all; never call it from a peer's own goroutine.
func (p *Peer) waitStopped(d time.Duration) bool {
	return waitGroupWithin(&p.wg, d)
}

// SendMessage queues a message for sending.
// SendMessage queues msg for delivery. Returns true if the message was
// queued, false if it was DROPPED (send queue full, or peer quitting).
//
// #73/#74 (2026-08-27): the drop used to be SILENT — the exact
// silent-null hot path that produced blockbrew's chronic tip stalls:
// requestBlocks marked a block InFlight, SendMessage dropped the getdata
// on a mempool-relay-saturated queue, no peer ever answered a request
// that never left the box, and the stall detector looped. Callers with
// delivery-critical messages MUST check the return; the drop is now also
// logged (rate-limited by Go's log throughput — acceptable: drops are
// rare and each one used to cost a 30s+ stall).
func (p *Peer) SendMessage(msg Message) bool {
	// Check quit FIRST, deterministically.  A single select with both the
	// queue and the closed quit channel ready picks RANDOMLY, so a message
	// to a quitting peer reported "queued" about half the time — the #74
	// contract (false = dropped, caller reverts) needs the drop to be
	// reliable.  Its own pin (TestSendMessageReportsDrop) was the flake
	// that exposed this.
	select {
	case <-p.quit:
		return false
	default:
	}
	if p.tryEnqueue(msg, messageWireSize(msg)) {
		return true
	}
	select {
	case <-p.quit:
		return false
	default:
	}
	log.Printf("p2p: send queue FULL for %s — dropping %s", p.Address(), msg.Command())
	return false
}

// SendMessageWait queues a message and waits briefly for it to be sent.
// Returns error if the queue is full.
func (p *Peer) SendMessageWait(msg Message) error {
	size := messageWireSize(msg)
	deadline := time.Now().Add(100 * time.Millisecond)
	for {
		if p.tryEnqueue(msg, size) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return ErrSendQueueFull
		}
		select {
		case <-p.quit:
			return ErrPeerDisconnected
		case <-time.After(time.Millisecond):
		}
	}
}

// tryEnqueue puts msg on the send queue without blocking and counts its size
// in sendBytes (Core CConnman::PushMessage adds to nSendSize). The channel
// send and the sendSizes append happen under one lock, so sendSizes stays in
// the channel's order and writeHandler, which takes the same lock after its
// receive, always finds the size of the message it received.
func (p *Peer) tryEnqueue(msg Message, size int64) bool {
	p.sendSizeMu.Lock()
	defer p.sendSizeMu.Unlock()
	select {
	case p.sendQueue <- msg:
		p.sendSizes = append(p.sendSizes, size)
		p.sendBytes.Add(size)
		return true
	default:
		return false
	}
}

// popSendSize returns the size recorded for the message just received from
// sendQueue. The caller subtracts it from sendBytes once the message is
// written. Every send must go through tryEnqueue: a message put on the
// channel directly would have no entry and pair later messages with the
// wrong sizes. Nothing does that today.
func (p *Peer) popSendSize() int64 {
	p.sendSizeMu.Lock()
	defer p.sendSizeMu.Unlock()
	if len(p.sendSizes) == 0 {
		return 0
	}
	size := p.sendSizes[0]
	p.sendSizes = p.sendSizes[1:]
	if len(p.sendSizes) == 0 {
		p.sendSizes = nil
	}
	return size
}

// SendBufferBytes returns the bytes queued for the peer plus the message
// being written to it (Core CNode nSendSize).
func (p *Peer) SendBufferBytes() int64 {
	return p.sendBytes.Load()
}

// byteCounter is an io.Writer that only counts.
type byteCounter int64

func (c *byteCounter) Write(b []byte) (int, error) {
	*c += byteCounter(len(b))
	return len(b), nil
}

// messageWireSize returns the v1 wire size of msg: the 24-byte header plus
// the serialized payload.
func messageWireSize(msg Message) int64 {
	var c byteCounter
	if err := msg.Serialize(&c); err != nil {
		return MessageHeaderSize
	}
	return MessageHeaderSize + int64(c)
}

// Address returns the peer's remote address.
func (p *Peer) Address() string {
	return p.addr
}

// AddrBind returns the local socket address of the connection ("ip:port"),
// or "" when there is no socket. Core getpeerinfo "addrbind"
// (rpc/net.cpp:229, CNode::addrBind).
func (p *Peer) AddrBind() string {
	if p.conn == nil {
		return ""
	}
	la := p.conn.LocalAddr()
	if la == nil {
		return ""
	}
	return la.String()
}

// AddrLocalString returns the address the peer says it sees us at, from the
// addr_recv field of its version message ("ip:port"), or "" before the
// version arrived or when that address is not valid. Core getpeerinfo
// "addrlocal" (CNode::SetAddrLocal(addrMe), net_processing.cpp:3670).
func (p *Peer) AddrLocalString() string {
	p.mu.RLock()
	v := p.peerVersion
	p.mu.RUnlock()
	if v == nil {
		return ""
	}
	ip := v.AddrRecv.IP
	if ip == nil || ip.IsUnspecified() || ip.Equal(net.IPv4bcast) {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(v.AddrRecv.Port)))
}

// ProtocolVersion returns the negotiated protocol version.
func (p *Peer) ProtocolVersion() int32 {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.peerVersion == nil {
		return 0
	}

	// Negotiated version is the minimum of our version and peer's version
	peerVer := p.peerVersion.ProtocolVersion
	ourVer := p.config.ProtocolVersion
	if peerVer < ourVer {
		return peerVer
	}
	return ourVer
}

// Services returns the peer's advertised services.
func (p *Peer) Services() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.peerVersion == nil {
		return 0
	}
	return p.peerVersion.Services
}

// CanServeWitnesses reports whether the peer advertised NODE_WITNESS. We only
// download blocks from such peers (Core CanServeWitnesses, used by
// FindNextBlocksToDownload / compact-block fetch): a non-witness peer is a
// valid connection but cannot serve the witness data we validate.
func (p *Peer) CanServeWitnesses() bool {
	return p.Services()&ServiceNodeWitness != 0
}

// StartHeight returns the peer's advertised best height.
func (p *Peer) StartHeight() int32 {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.peerVersion == nil {
		return 0
	}
	return p.peerVersion.StartHeight
}

// SyncedHeaders is getpeerinfo.synced_headers: the last header we have in
// common with this peer (Core nSyncHeight). -1 until this peer announces a
// header we also have. Not the VERSION startHeight stub.
func (p *Peer) SyncedHeaders() int32 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.hasSyncedHeaders {
		return -1
	}
	return p.syncedHeaders
}

// SyncedBlocks is getpeerinfo.synced_blocks: the last full block we have in
// common with this peer (Core nCommonHeight). -1 until we receive a block
// body from this peer.
func (p *Peer) SyncedBlocks() int32 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.hasSyncedBlocks {
		return -1
	}
	return p.syncedBlocks
}

// UpdateSyncedHeaders records a header this peer announced that we also
// have (Core UpdateBlockAvailability → pindexBestKnownBlock). Height is
// monotonic: a lower announcement does not rewind the best-known tip.
func (p *Peer) UpdateSyncedHeaders(height int32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasSyncedHeaders || height > p.syncedHeaders {
		p.syncedHeaders = height
		p.hasSyncedHeaders = true
	}
}

// UpdateSyncedBlocks records a block body received from this peer (Core
// pindexLastCommonBlock). A received body implies the header is also in
// common, so synced_headers is advanced too.
func (p *Peer) UpdateSyncedBlocks(height int32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasSyncedBlocks || height > p.syncedBlocks {
		p.syncedBlocks = height
		p.hasSyncedBlocks = true
	}
	if !p.hasSyncedHeaders || height > p.syncedHeaders {
		p.syncedHeaders = height
		p.hasSyncedHeaders = true
	}
}

// NewTestPeer returns a connected peer with no socket. Tests use this to
// drive ConnectedPeers / getpeerinfo / sync handlers without I/O.
func NewTestPeer(addr string, startHeight int32) *Peer {
	return &Peer{
		config: PeerConfig{
			Network:         MainnetMagic,
			ProtocolVersion: ProtocolVersion,
		},
		addr:          addr,
		state:         PeerStateConnected,
		peerVersion:   &MsgVersion{StartHeight: startHeight},
		sendQueue:     make(chan Message, SendQueueSize),
		quit:          make(chan struct{}),
		handshakeDone: make(chan struct{}),
	}
}

// IsConnected returns true if the handshake is complete and the peer is live.
func (p *Peer) IsConnected() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.state == PeerStateConnected
}

// State returns the current peer state.
func (p *Peer) State() PeerState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.state
}

// SendPing sends a single BIP-31 ping (a fresh random nonce) to this peer and
// records it as the outstanding ping for round-trip measurement. It is
// fire-and-forget: the message is queued on the peer's send queue (it does NOT
// block on the network or wait for the matching pong). When the pong arrives,
// handlePong matches the nonce and stores the latency, which getpeerinfo
// surfaces as pingtime.
//
// This is blockbrew's per-peer ping-send primitive, used both by the periodic
// keepalive pingHandler and by the `ping` RPC (Core net.cpp ping ->
// PeerManager::SendPings, which sends one ping per connected peer). A failed
// nonce draw is a no-op for this peer (the next tick / call retries) so a
// caller iterating all peers is never aborted by one peer.
func (p *Peer) SendPing() {
	nonce, err := randomUint64()
	if err != nil {
		return
	}

	p.mu.Lock()
	p.lastPingNonce = nonce
	p.lastPingTime = time.Now()
	p.mu.Unlock()

	p.SendMessage(&MsgPing{Nonce: nonce})
}

// PingLatency returns the measured ping latency.
func (p *Peer) PingLatency() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pingLatency
}

// UserAgent returns the peer's user agent string.
func (p *Peer) UserAgent() string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.peerVersion == nil {
		return ""
	}
	return p.peerVersion.UserAgent
}

// Inbound returns true if this is an inbound connection.
func (p *Peer) Inbound() bool {
	return p.inbound
}

// LastRecv returns the time of the last received message.
func (p *Peer) LastRecv() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lastRecv
}

// LastSend returns the time of the last sent message.
func (p *Peer) LastSend() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lastSend
}

// BytesSent returns the total bytes sent.
func (p *Peer) BytesSent() uint64 {
	return atomic.LoadUint64(&p.bytesSent)
}

// BytesRecvd returns the total bytes received.
func (p *Peer) BytesRecvd() uint64 {
	return atomic.LoadUint64(&p.bytesRecvd)
}

// ConnTime returns how long the peer has been connected.
func (p *Peer) ConnTime() time.Duration {
	return time.Since(p.startTime)
}

// SendsHeaders returns true if the peer prefers header announcements (BIP130).
func (p *Peer) SendsHeaders() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.sendHeadersPreferred
}

// WTxidRelay returns true if the peer supports wtxid-based relay (BIP339).
func (p *Peer) WTxidRelay() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.wtxidRelaySupported
}

// WantsAddrv2 returns true if the peer supports BIP155 ADDRv2 messages.
func (p *Peer) WantsAddrv2() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.wantsAddrv2
}

// SupportsErlay returns true if the peer supports BIP330 Erlay reconciliation.
func (p *Peer) SupportsErlay() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.erlaySupported
}

// PackageVersions returns the bitfield of BIP-331 package-relay versions the
// peer announced via "sendpackages". 0 means the peer did not advertise
// package-relay support. Bit 0 = getpkgtxns / pkgtxns.
func (p *Peer) PackageVersions() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.packageVersions
}

// SupportsPackageRelay returns true if the peer announced any BIP-331
// package-relay variant.
func (p *Peer) SupportsPackageRelay() bool {
	return p.PackageVersions() != 0
}

// ErlaySalt returns the peer's Erlay salt from sendtxrcncl.
func (p *Peer) ErlaySalt() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.erlaySalt
}

// ErlayVersion returns the peer's Erlay protocol version.
func (p *Peer) ErlayVersion() uint32 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.erlayVersion
}

// ProvidesCompactBlocks returns true if the peer supports BIP152 compact blocks.
func (p *Peer) ProvidesCompactBlocks() bool {
	if p.compactBlockState == nil {
		return false
	}
	return p.compactBlockState.ProvidesCompactBlocks()
}

// WantsHBCompactBlocks returns true if the peer wants high-bandwidth compact blocks.
func (p *Peer) WantsHBCompactBlocks() bool {
	if p.compactBlockState == nil {
		return false
	}
	return p.compactBlockState.WantsHBCompactBlocks()
}

// CompactBlockState returns the peer's compact block state.
func (p *Peer) CompactBlockState() *CompactBlockState {
	return p.compactBlockState
}

// RelayTxes returns the peer's fRelay flag from their version message
// (BIP37). This matches Bitcoin Core's getpeerinfo.relaytxes semantics:
// whether the peer has asked us to relay transactions to it.
func (p *Peer) RelayTxes() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.peerVersion == nil {
		return false
	}
	return p.peerVersion.Relay
}

// TimeOffset returns the clock-skew at connection time in seconds:
// peer_version_timestamp - our_local_time_at_version_receipt.
// Matches Bitcoin Core CNode::nTimeOffset semantics.
func (p *Peer) TimeOffset() int64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.peerVersion == nil || p.versionReceivedAt.IsZero() {
		return 0
	}
	return p.peerVersion.Timestamp - p.versionReceivedAt.Unix()
}

// WantsTxRelay returns true if the peer wants to receive transaction announcements.
// This is based on the fRelay flag in the version message and whether we're configured
// to disable tx relay to this peer (block-relay-only connections).
func (p *Peer) WantsTxRelay() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	// If we're configured not to relay txs to this peer, respect that
	if p.config.DisableRelayTx {
		return false
	}

	// Check the peer's version message Relay flag
	if p.peerVersion == nil {
		return false
	}
	return p.peerVersion.Relay
}

// TxRelayDisabled reports whether this connection is configured to not relay
// transactions (a block-relay-only link). Used by the sync manager to skip the
// inv->getdata tx-request path on such peers, matching Bitcoin Core, which does
// no transaction relay on block-relay-only connections.
func (p *Peer) TxRelayDisabled() bool {
	return p.config.DisableRelayTx
}

// SetBanCallback sets the callback invoked when peer exceeds misbehavior threshold.
func (p *Peer) SetBanCallback(cb func(*Peer)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.banCallback = cb
}

// SetNoBan marks the peer as exempt from banning.
// Bitcoin Core equivalent: HasPermission(NetPermissionFlags::NoBan).
// When set, Misbehaving() never fires the ban callback regardless of score.
func (p *Peer) SetNoBan(v bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.noBan = v
}

// IsNoBan returns true if this peer is exempt from banning.
func (p *Peer) IsNoBan() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.noBan
}

// Misbehaving discourages a peer immediately on the first call.
//
// Bitcoin Core 2022 PR #25974: Misbehaving() now sets m_should_discourage=true
// on the first call regardless of the numeric score. There is no threshold
// accumulation — any single misbehavior event is sufficient to discourage the
// peer. The score parameter is retained for diagnostic logging only.
//
// W13 fix (still applies): once shouldBan is latched, further calls are a
// no-op so the ban callback is not re-fired after the async disconnect is
// already in flight.
//
// W99 G1 fix: replaced score-accumulate model with single-event discourage.
func (p *Peer) Misbehaving(score int, reason string) bool {
	p.mu.Lock()

	// W99 G2: NoBan peers are never banned regardless of score.
	// Bitcoin Core MaybeDiscourageAndDisconnect: HasPermission(NoBan) → return false.
	if p.noBan {
		log.Printf("peer %s misbehaving (%+d): %s (noBan — skipping ban)", p.addr, score, reason)
		p.mu.Unlock()
		return false
	}

	if p.shouldBan {
		// Already flagged for ban — don't re-fire the callback.
		// The ban is already in flight.
		p.mu.Unlock()
		return true
	}

	// Record score for diagnostics/logging (not used for ban decision).
	p.misbehaviorScore += score
	log.Printf("peer %s misbehaving (%+d): %s — discouraging immediately (Core PR #25974)",
		p.addr, score, reason)

	// Single-event discourage: any Misbehaving() call immediately flags for ban.
	p.shouldBan = true
	cb := p.banCallback
	p.mu.Unlock()

	// Call ban callback outside the lock with the real peer so
	// handlePeerBan → BanPeer can correctly match and disconnect.
	if cb != nil {
		go cb(p)
	}
	return true
}

// MisbehaviorScore returns the current misbehavior score.
func (p *Peer) MisbehaviorScore() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.misbehaviorScore
}

// ShouldBan returns true if the peer has exceeded the misbehavior threshold.
func (p *Peer) ShouldBan() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.shouldBan
}

// randomUint64 generates a cryptographically random uint64.
func randomUint64() (uint64, error) {
	var buf [8]byte
	_, err := cryptorand.Read(buf[:])
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}
