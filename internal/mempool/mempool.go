// Package mempool implements the transaction memory pool.
package mempool

import (
	"github.com/hashhog/blockbrew/internal/clock"
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hashhog/blockbrew/internal/consensus"
	"github.com/hashhog/blockbrew/internal/script"
	"github.com/hashhog/blockbrew/internal/wire"
)

// rollingFeeHalflife is the halflife for the rolling minimum fee rate decay.
// Core: txmempool.h:212 — ROLLING_FEE_HALFLIFE = 60 * 60 * 12 (12 hours).
const rollingFeeHalflife = float64(12 * 60 * 60) // 12 hours in seconds

// DefaultMempoolExpiryHours is the number of hours after which mempool
// transactions are expired. Core: kernel/mempool_options.h:23 —
// DEFAULT_MEMPOOL_EXPIRY_HOURS = 336 (14 days).
const DefaultMempoolExpiryHours = 336

// OrphanTxExpireTime is the maximum age of an orphan transaction before it
// is evicted from the orphan pool.  Matches Bitcoin Core's
// ORPHAN_TX_EXPIRE_TIME in net_processing.cpp / txorphanage.cpp:
//
//	static constexpr auto ORPHAN_TX_EXPIRE_TIME{20min};
//
// Core calls LimitOrphans (which eventually evicts old entries) after every
// AddTx; blockbrew drives ExpireOrphans on a periodic timer instead.
const OrphanTxExpireTime = 20 * time.Minute

// Mempool errors.
var (
	ErrAlreadyInMempool   = errors.New("transaction already in mempool")
	ErrCoinbaseNotAllowed = errors.New("coinbase transactions not allowed in mempool")
	ErrTxTooLarge         = errors.New("transaction exceeds maximum standard weight")
	ErrTxTooSmall         = errors.New("transaction non-witness size below minimum (65 bytes)")
	ErrTxVersion          = errors.New("transaction version out of standard range [1,3]")
	ErrScriptSigTooLarge  = errors.New("scriptsig exceeds maximum standard size (1650 bytes)")
	ErrScriptSigNotPushOnly = errors.New("scriptsig is not push-only")
	ErrDataCarrierTooLarge  = errors.New("total OP_RETURN payload exceeds datacarrier limit")
	ErrDoubleSpend        = errors.New("input already spent by mempool transaction")
	ErrMissingInputs      = errors.New("transaction references missing inputs")
	ErrNegativeFee        = errors.New("transaction fee is negative")
	ErrInsufficientFee    = errors.New("fee rate below minimum relay fee")
	ErrDustOutput         = errors.New("output is dust")
	ErrScriptValidation   = errors.New("script validation failed")
	// IsWitnessStandard gate 1: P2A input with non-empty witness.
	// Core: policy.cpp:283-285, reason "bad-witness-nonstandard".
	ErrWitnessStuffing = errors.New("witness stuffing: P2A input must have empty witness")

	// IsWitnessStandard gate 2: P2SH scriptSig failed to evaluate or produced
	// an empty stack (cannot extract redeemScript).
	ErrWitnessNonstandardP2SHRedeem = errors.New("bad-witness-nonstandard: P2SH scriptSig eval failed or empty stack")

	// IsWitnessStandard gate 3: non-witness prevScript paired with a witness.
	ErrWitnessNonstandardNonWitness = errors.New("bad-witness-nonstandard: witness on non-witness program")

	// IsWitnessStandard gate 4a: P2WSH witness script exceeds 3600 bytes.
	ErrWitnessNonstandardP2WSHScriptSize = errors.New("bad-witness-nonstandard: P2WSH script exceeds 3600 bytes")

	// IsWitnessStandard gate 4b: P2WSH stack depth (excluding script) exceeds 100.
	ErrWitnessNonstandardP2WSHStackDepth = errors.New("bad-witness-nonstandard: P2WSH stack depth exceeds 100 items")

	// IsWitnessStandard gate 4c: P2WSH stack item (excluding script) exceeds 80 bytes.
	ErrWitnessNonstandardP2WSHStackItemSize = errors.New("bad-witness-nonstandard: P2WSH stack item exceeds 80 bytes")

	// IsWitnessStandard gate 5a: taproot annex present (nonstandard).
	ErrWitnessNonstandardTaprootAnnex = errors.New("bad-witness-nonstandard: taproot annex present")

	// IsWitnessStandard gate 5b: taproot script-path empty control block.
	ErrWitnessNonstandardTaprootEmptyControl = errors.New("bad-witness-nonstandard: taproot empty control block")

	// IsWitnessStandard gate 5c: tapscript (leaf 0xc0) stack item exceeds 80 bytes.
	ErrWitnessNonstandardTapscriptStackItemSize = errors.New("bad-witness-nonstandard: tapscript stack item exceeds 80 bytes")

	// IsWitnessStandard gate 5d: taproot spend with empty witness stack.
	ErrWitnessNonstandardTaprootEmptyStack = errors.New("bad-witness-nonstandard: taproot spend with empty witness stack")
	ErrMempoolFull        = errors.New("mempool is full")
	ErrOrphanPoolFull     = errors.New("orphan pool is full")
	ErrRBFNotSignaled     = errors.New("conflicting transaction does not signal RBF")
	ErrRBFInsufficientFee = errors.New("replacement fee too low")
	ErrRBFTooManyConflicts = errors.New("replacement would evict too many transactions")

	// ErrRBFFeerateDiagram is returned when the replacement does not strictly
	// improve the mempool feerate diagram.
	// Mirrors Bitcoin Core rbf.cpp::ImprovesFeerateDiagram (Core 27+,
	// cluster-mempool).
	ErrRBFFeerateDiagram = errors.New("insufficient feerate: does not improve feerate diagram")

	// BIP-68 sequence-lock failure (mempool accept).
	ErrSequenceLockNotMet = errors.New("non-final transaction (BIP-68 sequence locks not met)")

	// IsFinalTx failure (BIP-113 nLockTime gate, mempool accept).
	ErrNonFinalTx = errors.New("non-final transaction (nLockTime not satisfied at tip+1)")

	// Coinbase maturity failure (mempool accept).
	ErrImmatureCoinbaseSpend = errors.New("immature coinbase spend: output does not have enough confirmations")

	// Output script is not a known standard type (Core: "scriptpubkey").
	ErrNonStandardOutput = errors.New("nonstandard output script")

	// ErrTxSigOpsCostTooHigh is returned when GetTransactionSigOpCost exceeds
	// MAX_STANDARD_TX_SIGOPS_COST (16000). Core: validation.cpp:941,
	// reason "bad-txns-too-many-sigops".
	ErrTxSigOpsCostTooHigh = errors.New("transaction sigops cost exceeds maximum standard limit (16000)")

	// ErrP2SHSigOpsTooMany is returned when a single P2SH input's redeemScript
	// contains more than MAX_P2SH_SIGOPS (15) sigops. Core: policy.cpp:255,
	// reason "bad-txns-nonstandard-inputs".
	ErrP2SHSigOpsTooMany = errors.New("P2SH redeemscript sigops exceed per-input limit (15)")

	// ErrTxLegacySigOpsTooMany is returned when the total number of non-witness
	// (legacy) sigops across all inputs exceeds MAX_TX_LEGACY_SIGOPS (2500).
	// Core: policy.cpp:188 (CheckSigopsBIP54), reason "bad-txns-nonstandard-inputs".
	ErrTxLegacySigOpsTooMany = errors.New("non-witness sigops exceed BIP54 limit (2500)")

	// NOTE: ErrTooManyAncestors / ErrTooManyDescendants /
	// ErrAncestorSizeTooLarge / ErrDescendantSizeTooLarge were removed with the
	// ancestor/descendant limits themselves. Their Core counterpart reason
	// string, "too-long-mempool-chain", occurs zero times in Core's source as
	// of v31. Cluster-limit rejections use ErrClusterTooLarge (cluster.go),
	// whose text is Core's replacement token "too-large-cluster".

	// BIP-125 Rule 2 (MempoolFullRBF disabled): replacement must not introduce
	// new unconfirmed inputs that were not already in the original conflicting
	// transactions or their in-mempool ancestors.
	ErrRBFNewUnconfirmedInput = errors.New("replacement adds new unconfirmed input not in conflicts' ancestor set")

	// ErrRBFAncestorConflict is returned when the replacement transaction's
	// in-mempool ancestors overlap with the set of direct conflicts — i.e., the
	// replacement spends an output of a transaction it is trying to replace.
	// Mirrors Bitcoin Core rbf.cpp::EntriesAndTxidsDisjoint (rbf.cpp:85-98),
	// called from validation.cpp:1356 with error "bad-txns-spends-conflicting-tx".
	ErrRBFAncestorConflict = errors.New("replacement spends conflicting transaction")

	// Package validation errors.
	ErrPackageEmpty            = errors.New("package is empty")
	ErrPackageTooManyTxs       = errors.New("package exceeds maximum transaction count")
	ErrPackageTooLarge         = errors.New("package exceeds maximum weight")
	ErrPackageDuplicateTx      = errors.New("package contains duplicate transactions")
	ErrPackageNotSorted        = errors.New("package is not topologically sorted")
	ErrPackageConflict         = errors.New("package contains conflicting transactions")
	ErrPackageNotChildWithParents = errors.New("package topology must be child-with-unconfirmed-parents")
	ErrPackageInsufficientFee  = errors.New("package feerate below minimum relay fee")
	// ErrPackageRBF is a package that conflicts with the mempool and fails
	// Core's PackageRBFChecks.
	ErrPackageRBF = errors.New("package RBF failed")

	// W96 ATMP gates (mirrors Bitcoin Core MemPoolAccept).

	// ErrSameTxidDifferentWitness fires when a transaction sharing the txid of
	// an in-mempool tx but with a different witness (different wtxid) is
	// submitted. Mirrors Core validation.cpp:828 — TX_CONFLICT,
	// "txn-same-nonwitness-data-in-mempool". Distinguishing this from the
	// vanilla wtxid-duplicate case lets p2p code suppress retransmission of a
	// known witness-mutated variant.
	ErrSameTxidDifferentWitness = errors.New("txn-same-nonwitness-data-in-mempool")

	// ErrTxnAlreadyKnown fires when a submitted tx's inputs are missing from
	// the UTXO view yet its own outputs are already cached in the UTXO set —
	// the wallet/peer is replaying a tx whose effects we already committed.
	// Mirrors Core validation.cpp:862 — TX_CONFLICT, "txn-already-known".
	// Distinguishes this case from a true orphan (missing parents), so the
	// caller does NOT add the tx to the orphan pool.
	ErrTxnAlreadyKnown = errors.New("txn-already-known")

	// ErrEphemeralDustNonZeroFee fires when a tx with a dust output is
	// submitted with non-zero fee. Mirrors Core PreCheckEphemeralTx
	// (policy/ephemeral_policy.cpp:23-30) — "tx with dust output must be
	// 0-fee". Ephemeral anchors must be CPFP-mined, so giving them
	// stand-alone mining incentive is a relay DoS vector.
	ErrEphemeralDustNonZeroFee = errors.New("dust: tx with dust output must be 0-fee")

	// ErrTxConsensus is returned when ConsensusScriptChecks (the second
	// CheckInputScripts pass run with the current tip's MANDATORY/consensus
	// block flags) fails AFTER PolicyScriptChecks (STANDARD flags) succeeded.
	// This indicates a real consensus divergence (or a bug in our STANDARD
	// flag handling). Mirrors Core validation.cpp:1184 — LogError
	// "BUG! PLEASE REPORT THIS! CheckInputScripts failed against latest-block
	// but not STANDARD flags". Returning a distinct error keeps the
	// TX_NOT_STANDARD/TX_CONSENSUS split visible to callers.
	ErrTxConsensus = errors.New("consensus-script-fail: STANDARD pass but block-flags reject")
)

// RBF constants (BIP125).
const (
	// MaxRBFReplacedTxs is the maximum number of distinct mempool clusters a
	// replacement may conflict with directly (Core MAX_REPLACEMENT_CANDIDATES,
	// policy/rbf.h). Since cluster mempool it bounds clusters, not evicted
	// transactions: GetEntriesForConflicts counts GetUniqueClusterCount of the
	// direct conflicts.
	MaxRBFReplacedTxs = 100

	// SequenceFinal is the maximum sequence number (disables RBF signaling).
	SequenceFinal = 0xFFFFFFFF

	// MaxBIP125RBFSequence is the largest nSequence value that opts a
	// transaction in to BIP-125 replaceability. Mirrors Bitcoin Core's
	// `MAX_BIP125_RBF_SEQUENCE = 0xfffffffd` (`src/util/rbf.h:12`,
	// SEQUENCE_FINAL−2). A tx signals RBF iff at least one input has
	// nSequence <= MaxBIP125RBFSequence.
	//
	// Note: this is intentionally tighter than the historical "any
	// nSequence < SEQUENCE_FINAL signals" reading. Wallets that set
	// nSequence = 0xfffffffe (anti-fee-snipe locktime, no RBF intent)
	// must NOT be marked replaceable.
	MaxBIP125RBFSequence uint32 = 0xFFFFFFFD

	// DefaultMempoolFullRBF is the default value of the -mempoolfullrbf
	// configuration switch. Mirrors Bitcoin Core's
	// `DEFAULT_MEMPOOL_FULL_RBF = true` (`src/policy/policy.h`, since v28).
	//
	// When true (the default): mempool replacement skips BIP-125 Rule 1
	// (opt-in signaling) and replaces any conflicting transaction that
	// satisfies the remaining policy gates (Rules 3/4/5 + ImprovesFeerateDiagram).
	// Core v28+ in fact hard-coded the Rule 1 short-circuit out of
	// validation.cpp::ReplacementChecks; the `fullrbf` field in
	// getmempoolinfo is marked DEPRECATED and always reports true. blockbrew
	// keeps the policy switch (and the RPC truth value) plumbed so operators
	// who need legacy opt-in-only mempool acceptance can still set
	// `-mempoolfullrbf=0` without recompiling.
	DefaultMempoolFullRBF = true
)

// Standard transaction policy constants (mirrors policy/policy.h).
const (
	// TxMinStandardVersion is the minimum standard transaction version.
	// Mirrors Bitcoin Core's TX_MIN_STANDARD_VERSION = 1.
	TxMinStandardVersion = 1

	// TxMaxStandardVersion is the maximum standard transaction version.
	// Mirrors Bitcoin Core's TX_MAX_STANDARD_VERSION = 3.
	TxMaxStandardVersion = 3

	// MaxStandardScriptSigSize is the maximum size in bytes of a standard
	// scriptSig. Mirrors Bitcoin Core's MAX_STANDARD_SCRIPTSIG_SIZE = 1650.
	MaxStandardScriptSigSize = 1650

	// MinStandardTxNonWitnessSize is the minimum non-witness serialized size
	// for a standard transaction, to mitigate CVE-2017-12842 (64-byte
	// transaction merkle-branch confusion). Mirrors Bitcoin Core's
	// MIN_STANDARD_TX_NONWITNESS_SIZE = 65 (policy.h:40, validation.cpp:813).
	MinStandardTxNonWitnessSize = 65

	// MaxOpReturnRelay is the maximum cumulative OP_RETURN (nulldata) payload
	// bytes allowed per transaction. Mirrors Bitcoin Core's
	// MAX_OP_RETURN_RELAY = MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR
	// = 400_000 / 4 = 100_000 bytes (policy.h:84).
	MaxOpReturnRelay = 100_000
)

// Package relay constants (BIP331 / Bitcoin Core policy).
const (
	// MaxPackageCount is the maximum number of transactions in a package.
	MaxPackageCount = 25

	// MaxPackageWeight is the maximum total weight of a package in weight units.
	// This matches the default ancestor size limit (~101 kvB).
	MaxPackageWeight = 404_000
)

// Ancestor/descendant/cluster chain limits matching Bitcoin Core
// (src/policy/policy.h, src/kernel/mempool_limits.h).
const (
	// DefaultAncestorLimit mirrors Core DEFAULT_ANCESTOR_LIMIT=25
	// (src/policy/policy.h:76). NOT ENFORCED at mempool admission. Core v31
	// describes -limitancestorcount as "Deprecated setting ... replaced by
	// cluster limits (see -limitclustercount) and only used by wallet for coin
	// selection" (init.cpp:650); the value reaches nothing but getPackageLimits
	// (node/interfaces.cpp:709-716). Retained for the same wallet/RPC-surface
	// reason Core retains it.
	DefaultAncestorLimit = 25

	// DefaultDescendantLimit mirrors Core DEFAULT_DESCENDANT_LIMIT=25
	// (src/policy/policy.h:78). NOT ENFORCED at admission — same deprecation as
	// DefaultAncestorLimit (init.cpp:656).
	DefaultDescendantLimit = 25

	// DefaultClusterSizeLimitKvB is the maximum total size of a cluster in
	// virtual kilobytes. Matches Core DEFAULT_CLUSTER_SIZE_LIMIT_KVB=101
	// (src/policy/policy.h:74) and kernel/mempool_limits.h:22's
	// cluster_size_vbytes = DEFAULT_CLUSTER_SIZE_LIMIT_KVB * 1'000.
	//
	// This is the kvB-denominated form Core reports over RPC as
	// `limitclustersize` (rpc/mempool.cpp:1062 reports cluster_size_vbytes,
	// i.e. 101_000 VBYTES). Enforcement, however, happens in WEIGHT units:
	// txmempool.cpp:181 multiplies by WITNESS_SCALE_FACTOR before handing the
	// bound to TxGraph. The enforced constant is MaxClusterSizeWeight
	// (cluster.go) = this value * vbytesPerKvB * 4 = 404_000 WU. The cluster
	// COUNT limit is MaxClusterCount=64 (cluster.go, Core policy.h:72).
	DefaultClusterSizeLimitKvB = 101

	// ExtraDescendantTxSizeLimit mirrors Core EXTRA_DESCENDANT_TX_SIZE_LIMIT
	// =10000 (src/policy/policy.h:90), the old CPFP carve-out allowance. Core
	// still declares the constant but no longer references it anywhere, because
	// the descendant limits the carve-out exempted from no longer exist. Kept
	// here for the same reason: documentation parity, zero enforcement.
	ExtraDescendantTxSizeLimit = 10_000

	// vbytesPerKvB is the byte/vbyte conversion factor used by the kvB-
	// denominated mempool limits. 1 kvB = 1000 vB.
	vbytesPerKvB = 1000
)

// ChainState is the read-only view of the active chain that the mempool needs
// for context-sensitive checks (BIP-68 sequence-locks, lock-time evaluation).
//
// All methods must be safe for concurrent callers. The implementation in
// production is the chain manager; tests provide fakes.
type ChainState interface {
	// TipHeight returns the current best chain tip height.
	TipHeight() int32

	// TipMTP returns the median time past at the chain tip (the timestamp used
	// to evaluate BIP-68 time-based sequence locks for transactions that would
	// be included in the next block).
	TipMTP() int64

	// MTPAtHeight returns the median time past of the block at the given
	// height in the active chain. Returns 0 when the height is unknown
	// (caller treats this as "no time-based lock satisfied").
	MTPAtHeight(height int32) int64
}

// Config configures the mempool.
type Config struct {
	MaxSize             int64 // Maximum mempool size in bytes (default: 300 MB)
	MinRelayFeeRate     int64 // Minimum fee rate in sat/kvB (default: 100, Core DEFAULT_MIN_RELAY_TX_FEE)
	IncrementalRelayFee int64 // Incremental relay fee in sat/kvB (default: 100, Core DEFAULT_INCREMENTAL_RELAY_FEE)
	MaxOrphanTxs        int   // Maximum orphan transactions (default: 100)
	ChainParams         *consensus.ChainParams

	// ChainState is optional. When provided, mempool accept enforces BIP-68
	// sequence-locks against the chain tip's MTP. When nil (legacy/test
	// callers), the BIP-68 check is skipped.
	ChainState ChainState

	// AncestorLimit overrides DefaultAncestorLimit when > 0.
	// Matches Core -limitancestorcount (src/node/mempool_args.cpp:39), which
	// Core v31 marks deprecated: it no longer affects mempool admission and is
	// read only by wallet coin selection. Accepted here for CLI compatibility
	// and ignored by the accept path, exactly as in Core.
	AncestorLimit int

	// DescendantLimit overrides DefaultDescendantLimit when > 0.
	// Matches Core -limitdescendantcount (src/node/mempool_args.cpp:41); same
	// deprecation and same lack of admission effect as AncestorLimit.
	DescendantLimit int

	// MempoolFullRBF mirrors Bitcoin Core's `-mempoolfullrbf` flag
	// (`src/init.cpp`; default `DEFAULT_MEMPOOL_FULL_RBF=true` since v28).
	// When true, mempool acceptance skips BIP-125 Rule 1 (opt-in signaling
	// check) and replacements proceed solely on Rules 3/4/5 +
	// ImprovesFeerateDiagram. When false, replacements MUST signal (directly
	// or via an in-mempool ancestor) to be accepted — the legacy BIP-125
	// behaviour.
	//
	// The zero value `false` is intentionally NOT the runtime default;
	// `mempool.New` rewrites a zero-value Config field to
	// `DefaultMempoolFullRBF` so test callers and `mempool.DefaultConfig`
	// both land on full RBF unless they explicitly opt out.
	//
	// MempoolFullRBFExplicit is the "user intentionally set this" sentinel
	// used by `New` to distinguish "operator set -mempoolfullrbf=false" from
	// "zero-valued Config struct" (which should default to true). Wire the
	// flag through to here when constructing the mempool from CLI options.
	MempoolFullRBF         bool
	MempoolFullRBFExplicit bool
}

// DefaultConfig returns a mempool config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		MaxSize:                300_000_000, // 300 MB
		MinRelayFeeRate:        100,         // 0.1 sat/vB (Core DEFAULT_MIN_RELAY_TX_FEE, policy.h:70)
		IncrementalRelayFee:    100,         // 0.1 sat/vB (Core DEFAULT_INCREMENTAL_RELAY_FEE, policy.h:48)
		MaxOrphanTxs:           100,
		ChainParams:            consensus.MainnetParams(),
		MempoolFullRBF:         DefaultMempoolFullRBF,
		MempoolFullRBFExplicit: true,
	}
}

// NoLimitsConfig returns a Config with the deprecated ancestor/descendant
// count knobs set to their unbounded values, matching Bitcoin Core's
// CTxMemPool::Limits::NoLimits() (src/kernel/mempool_limits.h:31).
//
// NOTE: since Core v31 this no longer relaxes anything at mempool admission —
// neither Core nor blockbrew consults these values there. The cluster limits
// (MaxClusterCount / MaxClusterSizeWeight) still apply and are not
// configurable. Intended for test-only use.
func NoLimitsConfig() Config {
	cfg := DefaultConfig()
	cfg.AncestorLimit = math.MaxInt
	cfg.DescendantLimit = math.MaxInt
	return cfg
}

// TxEntry represents a transaction in the mempool.
type TxEntry struct {
	Tx             *wire.MsgTx
	TxHash         wire.Hash256
	Fee            int64         // Transaction fee in satoshis
	Size           int64         // Transaction virtual size (weight / 4)
	FeeRate        float64       // Fee rate in sat/vB
	Time           time.Time     // When the transaction was added
	Height         int32         // Chain height when added
	Depends        []wire.Hash256 // Transactions this depends on (parent txids in mempool)
	SpentBy        []wire.Hash256 // Transactions that spend this transaction's outputs
	AncestorFee    int64         // Total fee of this tx + all ancestors
	AncestorSize   int64         // Total size of this tx + all ancestors
	DescendantFee  int64         // Total fee of this tx + all descendants
	DescendantSize int64         // Total size of this tx + all descendants
	// SpendsCoinbase is true if any input of this tx spends a coinbase output
	// from the UTXO set (not a mempool parent). Set in AcceptToMemoryPool /
	// AddTransaction's input loop. Mirrors Core's CTxMemPoolEntry::spendsCoinbase
	// (kernel/mempool_entry.h:101). Used by reorg handlers (Core
	// removeForReorg, validation.cpp:1191-1232) to re-scan transactions whose
	// coinbase parents may now be immature after a chain rewind.
	SpendsCoinbase bool

	// memInner is this entry's share of Core's cachedInnerUsage
	// (RecursiveDynamicUsage of the transaction), set when the entry enters
	// the pool. See memusage.go.
	memInner int64

	// wtxHash caches entry.Tx.WTxHash() while the entry is indexed in mp.byWtxid.
	wtxHash wire.Hash256
	hasWtx  bool
}

// AncestorFeeRate returns the ancestor fee rate (sat/vB).
func (e *TxEntry) AncestorFeeRate() float64 {
	if e.AncestorSize == 0 {
		return 0
	}
	return float64(e.AncestorFee) / float64(e.AncestorSize)
}

// DescendantFeeRate returns the descendant fee rate (sat/vB).
func (e *TxEntry) DescendantFeeRate() float64 {
	if e.DescendantSize == 0 {
		return 0
	}
	return float64(e.DescendantFee) / float64(e.DescendantSize)
}

// orphanEntry represents an orphan transaction awaiting its parents.
type orphanEntry struct {
	tx         *wire.MsgTx
	txHash     wire.Hash256
	addedTime  time.Time
	missingOut []wire.OutPoint // Missing parent outpoints
	// fromPeer is the address of the peer that announced this orphan to us
	// (empty for locally-originated / RPC txs and for orphans re-added from a
	// disconnected block during a reorg). Used by RemoveOrphansForPeer to evict
	// a disconnecting peer's contributed orphans — mirrors Bitcoin Core's
	// TxOrphanage::EraseForPeer (txorphanage.cpp), driven from FinalizeNode.
	fromPeer string
}

// MemPoolRemovalReason mirrors Core's `enum class MemPoolRemovalReason`
// (bitcoin-core/src/kernel/mempool_removal_reason.h). It is passed to the
// OnTxEvicted callback so that downstream subscribers (wallet, ZMQ, fee
// estimator, indexers) can classify why a tx left the mempool.
//
// Values match Core's ordering and semantics:
//
//	EXPIRY     — entry exceeded -mempoolexpiry (default 336h).
//	SIZELIMIT  — TrimToSize evicted entry to keep mempool ≤ -maxmempool.
//	REORG      — chain reorg invalidated entry (non-final / immature coinbase).
//	BLOCK      — entry was included in a connected block (CONFIRMED).
//	CONFLICT   — entry conflicts with a tx in a freshly-connected block.
//	REPLACED   — entry was evicted by an RBF replacement (BIP-125 / full-RBF).
//
// Wallet code MUST treat REPLACED differently from CONFLICT / EXPIRY /
// SIZELIMIT — a replaced tx is conceptually superseded (the replacement may
// confirm), whereas an expired tx is simply forgotten and may be
// re-broadcast. Conflating these is the W120 BUG-9 wallet-correctness
// failure mode (FIX-73). The ZMQ "pubrawtx" "R" prefix is reserved
// specifically for REPLACED.
type MemPoolRemovalReason int

const (
	// MempoolRemovalReasonUnknown is the zero value. A callback that sees
	// this should treat the eviction as "no information" — Core never emits
	// this; it exists only so an uninitialised reason variable is detectable
	// in tests.
	MempoolRemovalReasonUnknown MemPoolRemovalReason = iota
	// MempoolRemovalReasonExpiry — entry aged past -mempoolexpiry.
	MempoolRemovalReasonExpiry
	// MempoolRemovalReasonSizeLimit — TrimToSize / maxmempool eviction.
	MempoolRemovalReasonSizeLimit
	// MempoolRemovalReasonReorg — chain reorg invalidated entry.
	MempoolRemovalReasonReorg
	// MempoolRemovalReasonBlock — entry was confirmed in a connected block.
	MempoolRemovalReasonBlock
	// MempoolRemovalReasonConflict — entry conflicts with a tx in the
	// just-connected block (double-spend resolved by chain).
	MempoolRemovalReasonConflict
	// MempoolRemovalReasonReplaced — entry was evicted by an RBF replacement.
	MempoolRemovalReasonReplaced
)

// String returns the lowercase Core-canonical reason name.
// Mirrors src/kernel/mempool_removal_reason.cpp::RemovalReasonToString.
func (r MemPoolRemovalReason) String() string {
	switch r {
	case MempoolRemovalReasonExpiry:
		return "expiry"
	case MempoolRemovalReasonSizeLimit:
		return "sizelimit"
	case MempoolRemovalReasonReorg:
		return "reorg"
	case MempoolRemovalReasonBlock:
		return "block"
	case MempoolRemovalReasonConflict:
		return "conflict"
	case MempoolRemovalReasonReplaced:
		return "replaced"
	default:
		return "unknown"
	}
}

// PackageResult holds the result of a package acceptance attempt.
type PackageResult struct {
	// PackageFeerate is the aggregate feerate of the package (sat/vB).
	PackageFeerate float64

	// PackageError is a package-level error, if any.
	PackageError error

	// PackageMsg is Core's submitpackage package_msg for a failed package
	// ("transaction failed", "too-large-cluster", "TRUC-violation, ..."),
	// empty when the failure has no Core token here.
	PackageMsg string

	// TxResults contains per-transaction results.
	TxResults map[wire.Hash256]*TxAcceptResult

	// ReplacedTxs lists txids that were replaced via package RBF.
	ReplacedTxs []wire.Hash256
}

// TxAcceptResult holds the result for a single transaction in a package.
type TxAcceptResult struct {
	// TxID is the transaction ID.
	TxID wire.Hash256

	// WTxID is the witness transaction ID.
	WTxID wire.Hash256

	// Accepted indicates whether the transaction was accepted.
	Accepted bool

	// AlreadyInMempool indicates the transaction was already in the mempool.
	AlreadyInMempool bool

	// Fee is the transaction fee in satoshis (if accepted).
	Fee int64

	// VSize is the virtual size in vbytes (if accepted). On the multi-tx
	// package path it is Core's sigop-adjusted vsize (GetVirtualTransactionSize),
	// which equals the serialized vsize unless the transaction is sigop-heavy.
	VSize int64

	// Error is the rejection reason (if not accepted).
	Error error

	// EffectiveFeerate is the feerate used for this transaction (sat/vB).
	// For package transactions, this is the package aggregate feerate.
	EffectiveFeerate float64

	// EffectiveFee / EffectiveVSize are the fee and vsize EffectiveFeerate is
	// computed from (this transaction's own, or its subpackage's), kept as
	// integers so callers can report Core's truncated sat/kvB. Zero for a
	// transaction that was already in the mempool (Core reports no effective
	// feerate for it).
	EffectiveFee   int64
	EffectiveVSize int64

	// EffectiveIncludes lists wtxids included in the effective feerate calculation.
	EffectiveIncludes []wire.Hash256
}

// Mempool holds unconfirmed transactions.
type Mempool struct {
	mu          sync.RWMutex
	config      Config
	pool        map[wire.Hash256]*TxEntry     // txid -> TxEntry
	byWtxid     map[wire.Hash256]*TxEntry     // wtxid -> TxEntry (O(1) GetTxByWTxid)
	outpoints   map[wire.OutPoint]wire.Hash256 // spent outpoint -> spending txid
	orphans     map[wire.Hash256]*orphanEntry  // Orphan transactions (missing inputs)
	totalSize   int64                          // Total virtual size of all mempool txs
	utxoSet     consensus.UTXOView
	chainHeight int32
	// disconnectPool holds the non-coinbase transactions of blocks the chain
	// has disconnected but whose re-acceptance has not run yet, one slice per
	// block, most recently disconnected (= earliest confirmed) LAST. Core
	// DisconnectedBlockTransactions. Drained by UpdateForReorg.
	disconnectPool  [][]*wire.MsgTx
	disconnectBytes int64 // weight-based size of disconnectPool, see MaxDisconnectedTxPoolBytes
	clusters    *ClusterManager               // Cluster-based mempool structure

	// pkgView holds the package members validated so far while a package is
	// being evaluated before anything is added (Core
	// CCoinsViewMemPool::PackageAddTransaction, validation.cpp:1476): their
	// outputs are visible to later members as unconfirmed coins. Set and
	// cleared under mu by the package paths only; nil otherwise.
	pkgView map[wire.Hash256]*wire.MsgTx

	// Rolling minimum fee state (mirrors Core txmempool.cpp).
	// rollingMinimumFeeRate is the current floor in sat/kvB as a float64;
	// it is bumped when chunks are evicted (trackPackageRemovedLocked) and
	// decays toward zero between blocks (GetMinFeeRate / getMinFeeRateLocked).
	// blockSinceLastRollingFeeBump is true after each block is connected,
	// which arms the decay timer.  lastRollingFeeUpdate is the Unix timestamp
	// of the last decay computation.
	// Core: txmempool.h:207-212, txmempool.cpp:829-859.
	rollingMinimumFeeRate    float64 // sat/kvB
	blockSinceLastRollingFeeBump bool
	lastRollingFeeUpdate     int64   // Unix seconds

	// OnTxEvicted is called when a transaction is removed from the mempool for
	// ANY reason — including block confirmation (Core fires
	// TransactionRemovedFromMempool unconditionally with the right reason).
	// It is invoked with the txid AND a MemPoolRemovalReason just before the
	// entry is deleted from the pool.  The callback must not re-enter the
	// mempool (mu is held).  Mirrors Core's TransactionRemovedFromMempool
	// validation interface (src/validationinterface.h /
	// kernel/mempool_removal_reason.h).  Set by main.go to wire the
	// FeeEstimator's UnregisterTransaction path (FIX-47 BUG-22) and any
	// wallet that needs to distinguish replaced-vs-abandoned-vs-confirmed
	// (FIX-73 W120 BUG-9).
	//
	// Wallet semantics (Core src/wallet/wallet.cpp:1407
	// CWallet::transactionRemovedFromMempool):
	//   - REPLACED → wallet marks tx as replaced-by-fee (still possibly mined)
	//   - CONFLICT / BLOCK → wallet typically waits for block-disconnect to undo
	//   - EXPIRY / SIZELIMIT / REORG → wallet may abandon or re-broadcast
	OnTxEvicted func(txHash wire.Hash256, reason MemPoolRemovalReason)

	// mapDeltas holds operator-applied fee deltas keyed by txid. Mirrors
	// Bitcoin Core's CTxMemPool::mapDeltas (txmempool.h). Populated by
	// PrioritiseTransaction; consulted by GetModifiedFee everywhere a
	// "modified fee" is required (RBF Rule 3 in particular —
	// src/policy/rbf.cpp::PaysMoreThanConflicts uses GetModifiedFee, not
	// the raw fee, so a manual operator bump can defend an original tx
	// against a malicious replacement that just barely beats raw fee).
	//
	// Deltas are stored per-txid even when the tx is not in the pool, so
	// that a prioritisation issued before broadcast still applies when the
	// tx later arrives. This matches Core's behaviour at
	// txmempool.cpp::PrioritiseTransaction.
	//
	// Persisted via mempool.dat tail block — Core mempool_persist.cpp:166-203.
	// Two channels: deltas for txids that resolve to a current pool entry
	// ride along in the per-entry nFeeDelta slot; deltas for txids NOT in
	// the pool are emitted in the standalone tail block (num_deltas + per-
	// delta records). On load the tail block is fed back through
	// PrioritiseTransaction so the same shape is restored. See
	// persist.go::Dump / Load and the FIX-76 tests for the round-trip.
	mapDeltas map[wire.Hash256]int64

	// randomizedCap is the capacity Core's txns_randomized vector would have
	// after the same sequence of adds and removes. DynamicMemoryUsage charges
	// that vector by capacity, which the live entry count does not determine.
	randomizedCap int64
	// cachedInnerUsage is Core's CTxMemPool::cachedInnerUsage: the sum of
	// memInner over the pool, kept up to date on every add and remove.
	cachedInnerUsage int64

	// unbroadcast holds txids of locally submitted transactions (RPC
	// sendrawtransaction) that no peer has requested yet. Mirrors Core's
	// CTxMemPool::m_unbroadcast_txids: added by AddUnbroadcastTx, cleared
	// when a peer getdata fetches the tx (net_processing.cpp ProcessGetData)
	// or when the tx leaves the pool (txmempool.cpp removeUnchecked).
	// Persisted in the mempool.dat tail.
	unbroadcast map[wire.Hash256]struct{}
}

// New creates a new mempool.
func New(config Config, utxoSet consensus.UTXOView) *Mempool {
	// Apply defaults if not set
	if config.MaxSize == 0 {
		config.MaxSize = 300_000_000
	}
	if config.MinRelayFeeRate == 0 {
		config.MinRelayFeeRate = 100 // Core DEFAULT_MIN_RELAY_TX_FEE (policy.h:70)
	}
	if config.IncrementalRelayFee == 0 {
		config.IncrementalRelayFee = 100 // Core DEFAULT_INCREMENTAL_RELAY_FEE (policy.h:48)
	}
	if config.MaxOrphanTxs == 0 {
		config.MaxOrphanTxs = 100
	}
	if config.ChainParams == nil {
		config.ChainParams = consensus.MainnetParams()
	}
	if !config.MempoolFullRBFExplicit {
		// Operator (or test caller) did not explicitly set MempoolFullRBF.
		// Apply Core's `DEFAULT_MEMPOOL_FULL_RBF` so the zero-value Config
		// struct does NOT silently fall back to legacy opt-in-only RBF.
		// This was the W120 BUG-5 "comment-as-confession" failure mode:
		// `getmempoolinfo` advertised `fullrbf:true` while
		// `checkRBFLocked` unconditionally required signaling.
		config.MempoolFullRBF = DefaultMempoolFullRBF
		config.MempoolFullRBFExplicit = true
	}

	return &Mempool{
		config:               config,
		pool:                 make(map[wire.Hash256]*TxEntry),
		byWtxid:              make(map[wire.Hash256]*TxEntry),
		outpoints:            make(map[wire.OutPoint]wire.Hash256),
		orphans:              make(map[wire.Hash256]*orphanEntry),
		utxoSet:              utxoSet,
		clusters:             NewClusterManager(),
		lastRollingFeeUpdate: clock.Unix(),
		mapDeltas:            make(map[wire.Hash256]int64),
		unbroadcast:          make(map[wire.Hash256]struct{}),
	}
}

// PrioritiseTransaction stacks a fee delta (in satoshis) onto the per-txid
// entry in mapDeltas. Mirrors `bitcoin-core/src/txmempool.cpp::PrioritiseTransaction`:
//   - the new delta is ADDED to any existing delta (deltas stack).
//   - a zero net delta clears the entry from the map.
//   - the entry need NOT be in the pool — a prioritisation issued before
//     broadcast applies when the tx later arrives.
//
// Modified fees (raw + delta) are consulted by GetModifiedFee at every
// site where Core uses CTxMemPoolEntry::GetModifiedFee, in particular BIP-125
// Rule 3 (rbf.cpp:109-112: "Rule #3 of BIP125 [...] using modified fees
// rather than just fees"). Without this support, an operator's manual
// priority bump on an at-risk tx could be bypassed by a malicious
// replacement that just barely beats the raw fee — see W120 BUG-10.
//
// Persisted via mempool.dat (FIX-76): per-entry deltas ride along in the
// per-tx nFeeDelta slot; absent-txid deltas are written into the standalone
// tail block (mempool_persist.cpp:166-203 — Core LoadMempool's ApplyDelta
// loop). On load the tail block is fed back through this method so the
// same shape is restored.
func (mp *Mempool) PrioritiseTransaction(txid wire.Hash256, deltaSats int64) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.prioritiseTransactionLocked(txid, deltaSats)
}

// prioritiseTransactionLocked is the mu-held form. Used by the lock-already-held
// callers (none today; provided for future package admission hooks).
func (mp *Mempool) prioritiseTransactionLocked(txid wire.Hash256, deltaSats int64) {
	existing := mp.mapDeltas[txid]
	newDelta := saturatingAddInt64(existing, deltaSats)
	if newDelta == 0 {
		delete(mp.mapDeltas, txid)
		return
	}
	mp.mapDeltas[txid] = newDelta
}

// saturatingAddInt64 mirrors Core's util/check.h SaturatingAdd: clamps on
// overflow rather than wrapping. Without this an operator who repeatedly
// stacks +MaxInt64 deltas would silently flip to negative.
func saturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

// GetFeeDelta returns the operator-applied fee delta (in satoshis) for the
// given txid, or zero if no delta has been set. Mirrors the semantics of
// `bitcoin-core/src/txmempool.cpp::ApplyDelta` (an additive lookup against
// a default-zero base).
//
// Callers SHOULD prefer GetModifiedFee when they have an entry in hand;
// GetFeeDelta is useful when serializing prioritisetransaction RPC output
// (getprioritisedtransactions) where the consumer wants the raw delta, not
// the modified fee.
func (mp *Mempool) GetFeeDelta(txid wire.Hash256) int64 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.mapDeltas[txid]
}

// GetModifiedFee returns the modified fee for a mempool entry: the raw fee
// plus any operator-applied delta from mapDeltas. Mirrors
// `bitcoin-core/src/kernel/mempool_entry.h::CTxMemPoolEntry::GetModifiedFee`.
//
// `entry` MAY be nil — the modified fee is zero in that case (Core's
// ApplyDelta lookup is purely additive against a default-zero base, but
// the entry-method form returns base + delta and dereferences only the
// entry's fee; we preserve that semantics).
func (mp *Mempool) GetModifiedFee(entry *TxEntry) int64 {
	if entry == nil {
		return 0
	}
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.getModifiedFeeLocked(entry)
}

// getModifiedFeeLocked is the mu-held form. Used by checkRBFLocked and any
// other hot path that already holds mp.mu.
func (mp *Mempool) getModifiedFeeLocked(entry *TxEntry) int64 {
	if entry == nil {
		return 0
	}
	return saturatingAddInt64(entry.Fee, mp.mapDeltas[entry.TxHash])
}

// PrioritisedDeltaInfo is a single record returned by GetPrioritisedTransactions.
// Mirrors Core's CTxMemPool::delta_info (txmempool.h).
type PrioritisedDeltaInfo struct {
	// TxID is the prioritised transaction id.
	TxID wire.Hash256

	// FeeDelta is the cumulative operator delta in satoshis.
	FeeDelta int64

	// InMempool is true iff the txid resolves to a current pool entry.
	InMempool bool

	// ModifiedFee is the entry's modified fee (raw + delta) in satoshis,
	// valid only when InMempool is true. Zero otherwise.
	ModifiedFee int64
}

// GetPrioritisedTransactions returns a snapshot of every entry in mapDeltas.
// Mirrors `bitcoin-core/src/txmempool.cpp::GetPrioritisedTransactions`, used
// by the getprioritisedtransactions RPC.
func (mp *Mempool) GetPrioritisedTransactions() []PrioritisedDeltaInfo {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	out := make([]PrioritisedDeltaInfo, 0, len(mp.mapDeltas))
	for txid, delta := range mp.mapDeltas {
		entry, ok := mp.pool[txid]
		info := PrioritisedDeltaInfo{
			TxID:      txid,
			FeeDelta:  delta,
			InMempool: ok,
		}
		if ok {
			info.ModifiedFee = saturatingAddInt64(entry.Fee, delta)
		}
		out = append(out, info)
	}
	return out
}

// SignalsBIP125Replaceable returns the string Core's
// `src/rpc/mempool.cpp::MempoolEntryToJSON` and
// `src/wallet/rpc/util.cpp::WalletTxToJSON` ship in their
// `bip125-replaceable` JSON field:
//
//	"yes" - the transaction (or any of its in-mempool ancestors) signals
//	         BIP-125 opt-in.
//	"no"  - the transaction is in our mempool and neither it nor any of its
//	         in-mempool ancestors signal RBF.
//	"unknown" - the transaction is NOT in our mempool (caller passed a txid
//	         we have no entry for). Mirrors Core's RBFTransactionState::UNKNOWN.
//
// Walking unconfirmed ancestors matches BIP-125 §"Signaling implementation":
// a tx inherits its parents' opt-in status. The full-RBF policy is NOT
// consulted: Core's IsRBFOptIn reports signaling only, so under full RBF a
// non-signaling tx is "no" even though a conflict may still replace it.
// Reference: Bitcoin Core
// `src/policy/rbf.cpp::IsRBFOptIn` (the walker) and
// `MempoolEntryToJSON`'s "bip125-replaceable" emission for the string form.
func (mp *Mempool) SignalsBIP125Replaceable(txHash wire.Hash256) string {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.signalsBIP125ReplaceableLocked(txHash)
}

// signalsBIP125ReplaceableLocked is the lock-held form of
// SignalsBIP125Replaceable. Callers that already hold mp.mu (e.g. the RPC
// verbose-listing loops) use this to avoid re-acquiring the lock per entry.
func (mp *Mempool) signalsBIP125ReplaceableLocked(txHash wire.Hash256) string {
	entry, ok := mp.pool[txHash]
	if !ok {
		return "unknown"
	}
	if signalsRBF(entry.Tx) {
		return "yes"
	}
	visited := make(map[wire.Hash256]bool)
	for _, ancHash := range mp.collectAncestorsLocked(txHash, visited) {
		if ancEntry, ok := mp.pool[ancHash]; ok && signalsRBF(ancEntry.Tx) {
			return "yes"
		}
	}
	return "no"
}

// FullRBF reports the mempool's currently configured -mempoolfullrbf policy.
// True = Rule 1 (opt-in signaling) is SKIPPED on every replacement (Core
// v28+ default). False = legacy BIP-125 behaviour requiring at least one
// conflicting tx (or any in-mempool ancestor) to signal RBF.
//
// Consumed by `internal/rpc`'s getmempoolinfo handler so the advertised
// `fullrbf` field reflects actual runtime policy. Lock-free read on an
// immutable config field; safe to call from any goroutine.
func (mp *Mempool) FullRBF() bool {
	return mp.config.MempoolFullRBF
}

// MaxSize returns the configured mempool size limit in bytes (-maxmempool).
// Lock-free read on an immutable config field.
func (mp *Mempool) MaxSize() int64 {
	return mp.config.MaxSize
}

// SetChainHeight updates the chain height (called when blocks are connected/disconnected).
func (mp *Mempool) SetChainHeight(height int32) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.chainHeight = height
}

// ChainHeight returns the current chain height.
func (mp *Mempool) ChainHeight() int32 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.chainHeight
}

// AcceptToMemoryPool validates and adds a transaction to the mempool.
// This is the canonical entry point matching Bitcoin Core's naming convention.
// Performs all policy checks including BIP125 RBF, fee-rate validation,
// script verification, and cluster mempool limits.
// Returns nil if accepted, error with reason if rejected.
func (mp *Mempool) AcceptToMemoryPool(tx *wire.MsgTx) error {
	return mp.AddTransactionFrom(tx, "")
}

// TxOutputsInUTXOSet reports whether any output of tx is already a coin in the
// chainstate view, i.e. the tx is confirmed (Core BroadcastTransaction's
// AccessCoin loop; MemPoolAccept::PreChecks "txn-already-known").
func (mp *Mempool) TxOutputsInUTXOSet(tx *wire.MsgTx) bool {
	if mp.utxoSet == nil {
		return false
	}
	txid := tx.TxHash()
	for i := range tx.TxOut {
		if mp.utxoSet.GetUTXO(wire.OutPoint{Hash: txid, Index: uint32(i)}) != nil {
			return true
		}
	}
	return false
}

// AcceptToMemoryPoolNoOrphan is AcceptToMemoryPool for RPC submissions
// (sendrawtransaction). Core's BroadcastTransaction calls ATMP, which never
// enrols orphans (that is net_processing's job for P2P txs), so a tx with
// missing inputs is refused with ErrMissingInputs and left out of the orphan
// pool.
func (mp *Mempool) AcceptToMemoryPoolNoOrphan(tx *wire.MsgTx) (retErr error) {
	if consensus.IsAborted() {
		return consensus.ErrNodeAborted
	}
	defer func() {
		if retErr != nil && consensus.IsAborted() && !errors.Is(retErr, consensus.ErrNodeAborted) {
			retErr = fmt.Errorf("%w (suppressed: %v)", consensus.ErrNodeAborted, retErr)
		}
	}()
	mp.mu.Lock()
	defer mp.mu.Unlock()
	return mp.acceptLocked(tx, "", acceptOpts{noOrphan: true})
}

// AcceptToMemoryPoolFrom is AcceptToMemoryPool with peer attribution. fromPeer
// is the address of the peer that announced the tx (empty for locally-originated
// / RPC txs). When the tx is parked in the orphan pool, fromPeer is recorded so
// the orphan can later be evicted by RemoveOrphansForPeer on peer disconnect
// (mirrors Bitcoin Core's TxOrphanage::EraseForPeer).
func (mp *Mempool) AcceptToMemoryPoolFrom(tx *wire.MsgTx, fromPeer string) error {
	return mp.AddTransactionFrom(tx, fromPeer)
}

// AddTransaction validates and adds a transaction to the mempool.
// Returns nil if accepted, error with reason if rejected. The tx is treated as
// locally-originated for orphan peer-attribution purposes (fromPeer="");
// P2P callers that know the announcing peer should use AddTransactionFrom.
func (mp *Mempool) AddTransaction(tx *wire.MsgTx) error {
	return mp.AddTransactionFrom(tx, "")
}

// AddTransactionFrom is AddTransaction with peer attribution. fromPeer is the
// address of the peer that announced the tx (empty for locally-originated / RPC
// txs and for txs re-added from a disconnected block during a reorg). It is only
// consulted if the tx is parked in the orphan pool, where it is recorded on the
// orphan entry so RemoveOrphansForPeer can evict it on peer disconnect.
//
// Pipeline mirrors Bitcoin Core MemPoolAccept::PreChecks → ReplacementChecks
// → PolicyScriptChecks → ConsensusScriptChecks (validation.cpp:782-1190).
// The ordering of gates is deliberately consensus-faithful: cheap context-free
// checks first (sanity, coinbase, IsStandardTx, MIN_STANDARD_TX_NONWITNESS_SIZE,
// IsFinalTx), then sigops + chain-context (BIP-68 + CheckTxInputs), then
// expensive script verification last.
func (mp *Mempool) AddTransactionFrom(tx *wire.MsgTx, fromPeer string) error {
	return mp.addTransactionOpts(tx, fromPeer, acceptOpts{})
}

// addTransactionOpts is AddTransactionFrom with an explicit admission
// variant: the abort gate, then acceptLocked under mu.
func (mp *Mempool) addTransactionOpts(tx *wire.MsgTx, fromPeer string, opts acceptOpts) (retErr error) {
	// Gate 6: after AbortNode the mempool admits nothing — the chain view it
	// validates against may be torn — and any rejection produced while the
	// latch went up (a coins-DB read error reads as "missing inputs") is
	// reported as the system condition it is, not as a policy/consensus
	// reason a caller could cache or punish on.
	if consensus.IsAborted() {
		return consensus.ErrNodeAborted
	}
	defer func() {
		if retErr != nil && consensus.IsAborted() && !errors.Is(retErr, consensus.ErrNodeAborted) {
			retErr = fmt.Errorf("%w (suppressed: %v)", consensus.ErrNodeAborted, retErr)
		}
	}()
	mp.mu.Lock()
	defer mp.mu.Unlock()
	return mp.acceptLocked(tx, fromPeer, opts)
}

// acceptOpts selects the admission variant. The zero value is ordinary relay
// / RPC admission.
type acceptOpts struct {
	// reorg is the re-acceptance of a transaction from a disconnected block
	// (Core MaybeUpdateMempoolForReorg -> AcceptToMemoryPool with
	// bypass_limits=true): no mempool-min / relay fee floor and no size-limit
	// trim (the caller trims once at the end, Core LimitMempoolSize), no
	// TRUC checks (Core skips SingleTRUCChecks under bypass_limits), every
	// other check unchanged. A transaction whose inputs are missing is
	// rejected outright rather than parked as an orphan (Core's ATMP never
	// enrols orphans; that is net_processing's job), and the orphan pool is
	// not consulted, because the orphan step drops mp.mu and the reorg update
	// must hold it throughout.
	reorg bool

	// noOrphan refuses a tx with missing inputs instead of parking it in the
	// orphan pool (RPC submissions; see AcceptToMemoryPoolNoOrphan). Unlike
	// reorg it changes nothing else.
	noOrphan bool

	// inPackage is admission of one member of a submitpackage / pkgtxns
	// package (Core ATMPArgs::SingleInPackageAccept and the package members
	// of AcceptMultipleTransactions). A missing input is returned as
	// ErrMissingInputs without enrolling the transaction as an orphan — its
	// parent is usually an earlier member that is retried as a package — and
	// the size-limit trim and orphan step are left to the package caller,
	// which runs LimitMempoolSize once at the end (validation.cpp:1731).
	inPackage bool

	// testOnly runs every check and stops before the transaction is added
	// (Core m_test_accept): no entry, no RBF eviction. The fee and vsize
	// reach the caller through out.
	testOnly bool

	// skipFeeFloor drops the per-transaction min relay / mempool min fee
	// gate. Only for members of a multi-transaction subpackage, whose feerate
	// is checked in aggregate instead (Core m_package_feerates: PreChecks
	// skips CheckFeeRate, AcceptMultipleTransactionsInternal checks the
	// package feerate, validation.cpp:1507).
	skipFeeFloor bool

	// packageRBF leaves mempool conflicts to the caller's package RBF checks
	// instead of judging the transaction as a single-transaction replacement
	// (Core runs ReplacementChecks only for single transactions; a
	// subpackage's conflicts go through PackageRBFChecks,
	// validation.cpp:1515). Only with testOnly: nothing is evicted here.
	packageRBF bool

	// out receives the fee and vsize of a transaction that passed.
	out *acceptOut

	// replaced, when set, receives the txid of every entry this admission
	// evicts as an RBF replacement (the direct conflicts and their
	// descendants), in removal order. Per-call state, like Core's
	// Workspace::m_replaced_transactions: the package paths read it for
	// replaced-transactions instead of intercepting the shared OnTxEvicted
	// subscriber, which concurrent callers would race on.
	replaced *[]wire.Hash256
}

// acceptOut carries the fee and vsizes computed by acceptLocked. vsize is the
// serialized vsize (what the mempool entry stores); adjVSize is Core's
// GetVirtualTransactionSize(weight, sigop cost, bytes_per_sigop) — the vsize
// Core reports in package results and uses for package feerates and package
// RBF. They differ only for a sigop-heavy transaction.
type acceptOut struct {
	fee      int64
	vsize    int64
	adjVSize int64
}

// acceptLocked is AddTransactionFrom's body. Must be called with mp.mu held.
func (mp *Mempool) acceptLocked(tx *wire.MsgTx, fromPeer string, opts acceptOpts) error {
	txHash := tx.TxHash()
	wtxid := tx.WTxHash()

	// 1. Wtxid-aware duplicate detection (W96, mirrors Core validation.cpp:823-830).
	// Core makes two distinct exists() probes — first against the wtxid, then
	// against the txid — so that a witness-mutated variant of an already-known
	// tx is distinguishable from a vanilla duplicate. Both are TX_CONFLICT,
	// but the p2p layer caches them differently: "txn-already-in-mempool" can
	// be cleared on reorg, "txn-same-nonwitness-data-in-mempool" must remain
	// suppressed (the wire bytes are different but the consensus state is
	// already committed).
	if existing, ok := mp.pool[txHash]; ok {
		if existing.Tx.WTxHash() == wtxid {
			// Exact (wtxid) duplicate.
			return fmt.Errorf("%w: %s", ErrAlreadyInMempool, txHash)
		}
		// Same txid, different wtxid — witness-mutated variant.
		return fmt.Errorf("%w: %s", ErrSameTxidDifferentWitness, txHash)
	}

	// 2. Basic sanity checks
	if err := consensus.CheckTransactionSanity(tx); err != nil {
		return fmt.Errorf("transaction sanity check failed: %w", err)
	}

	// 3. Reject coinbase transactions
	if consensus.IsCoinbaseTx(tx) {
		return ErrCoinbaseNotAllowed
	}

	// 3a. Context-free IsStandardTx gates (version range, MIN_STANDARD_TX_
	// NONWITNESS_SIZE, scriptSig size + push-only, output script standardness +
	// OP_RETURN datacarrier budget). Shared with the package-member path
	// (validateTransactionLocked) via checkStandardnessLocked so submitpackage /
	// 1p1c relay applies the SAME standardness policy as single-tx admission.
	if err := mp.checkStandardnessLocked(tx); err != nil {
		return err
	}

	// 4. Check transaction weight (max standard tx weight: 400,000 WU)
	weight := consensus.CalcTxWeight(tx)
	if weight > consensus.MaxStandardTxWeight {
		return fmt.Errorf("%w: weight %d exceeds maximum %d", ErrTxTooLarge, weight, consensus.MaxStandardTxWeight)
	}

	// 5. Calculate virtual size
	vsize := (weight + 3) / 4 // Round up

	// 5c. IsFinalTx (BIP-113): reject non-final transactions at mempool admit.
	// Mempool holds txs for the *next* block, so check against tipHeight+1
	// and the current chain MTP (MEDIAN_TIME_PAST of the last 11 blocks).
	// Mirrors Bitcoin Core MemPoolAccept::PreChecks → CheckFinalTxAtTip
	// (validation.cpp:819).
	if mp.config.ChainState != nil {
		cs := mp.config.ChainState
		nextHeight := cs.TipHeight() + 1
		mtp := uint32(cs.TipMTP())
		if !consensus.IsFinalTx(tx, nextHeight, mtp) {
			return ErrNonFinalTx
		}
	}

	// 5d. Sigops policy gates.
	//
	// Gate 1 — per-tx sigops cost (BIP141 weighted, MAX_STANDARD_TX_SIGOPS_COST=16000).
	// Mirrors Bitcoin Core MemPoolAccept::PreChecks:
	//   nSigOpsCost = GetTransactionSigOpCost(tx, m_view, …)
	//   if nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST → reject "bad-txns-too-many-sigops"
	// Core: validation.cpp:908-943.
	//
	// We build a thin UTXOView over mp.lookupOutputLocked so P2SH redeem-script
	// and witness sigops are counted accurately (requires prevout scriptPubKey).
	var txSigOpsCost int64
	{
		mempoolView := &mempoolUTXOView{mp: mp}
		txSigOpsCost = consensus.GetTransactionSigOpCost(tx, mempoolView, mp.getConsensusScriptFlags())
		if txSigOpsCost > consensus.MaxStandardTxSigOpsCost {
			return fmt.Errorf("%w: cost %d > %d",
				ErrTxSigOpsCostTooHigh, txSigOpsCost, consensus.MaxStandardTxSigOpsCost)
		}
	}

	// This transaction's contribution to its cluster's size, in WEIGHT units.
	// Core: GetSigOpsAdjustedWeight(GetTransactionWeight(tx), sigops_cost,
	// nBytesPerSigOp) = max(weight, sigops*20), handed to TxGraph unrounded
	// (policy.cpp:390, txmempool.cpp:1017). Deliberately NOT the ceilinged
	// `vsize` above — see MaxClusterSizeWeight.
	clusterAdjWeight := consensus.GetSigOpsAdjustedWeight(weight, txSigOpsCost, consensus.DefaultBytesPerSigOp)

	// Gates 2 and 3 (P2SH redeemScript sigops, BIP54 legacy sigops) are part
	// of ValidateInputsStandardness, which runs after the input loop below:
	// Core runs it only once every coin is present and CheckTxInputs passed
	// (validation.cpp:903).

	// 6. Check for double spends (with RBF support) and gather input values
	var totalInputValue int64
	var missingInputs []wire.OutPoint
	var conflictingTxs map[wire.Hash256]bool // Transactions to replace via RBF
	// W96: fSpendsCoinbase — record whether ANY input spends a confirmed
	// coinbase output. Carried into the TxEntry so reorg handlers
	// (removeForReorg) can re-verify maturity when the chain shortens.
	// Mirrors Core CTxMemPoolEntry::spendsCoinbase + PreChecks loop at
	// validation.cpp:912-919.
	var spendsCoinbase bool

	for _, in := range tx.TxIn {
		// Check mempool double-spend
		if existingTxHash, ok := mp.outpoints[in.PreviousOutPoint]; ok {
			if conflictingTxs == nil {
				conflictingTxs = make(map[wire.Hash256]bool)
			}
			conflictingTxs[existingTxHash] = true
		}

		// Look up the UTXO (check mempool outputs first, then UTXO set)
		utxo := mp.lookupOutputLocked(in.PreviousOutPoint)
		if utxo == nil {
			missingInputs = append(missingInputs, in.PreviousOutPoint)
		} else {
			// Coinbase maturity (Gap B3): a confirmed coinbase output must
			// have at least CoinbaseMaturity (100) confirmations before it
			// can be spent.
			//
			// The mempool holds txs for the NEXT block, so the spend height
			// is tipHeight+1 — exactly what Bitcoin Core passes to
			// CheckTxInputs (validation.cpp:892 hands it
			// `m_chain.Height() + 1`, and tx_verify.cpp:179 rejects when
			// `nSpendHeight - coin.nHeight < COINBASE_MATURITY`). Using the
			// bare tipHeight here was off by one: it required the coinbase to
			// be one block DEEPER than consensus does, so the mempool would
			// false-reject a coinbase the connect-side validator
			// (CheckTransactionInputs, which already uses the block's own
			// height as the spend height) accepts. That one-block disagreement
			// made wallet spends of a just-matured coinbase flaky. Aligning on
			// the spend height (tip+1) restores Core parity and matches the
			// wallet's own coin-selection maturity rule
			// (confirmations = tip - height + 1 >= COINBASE_MATURITY).
			if utxo.IsCoinbase {
				spendsCoinbase = true
				if mp.config.ChainState != nil {
					spendHeight := mp.config.ChainState.TipHeight() + 1
					depth := spendHeight - utxo.Height
					if depth < consensus.CoinbaseMaturity {
						// Core Consensus::CheckTxInputs (consensus/tx_verify.cpp):
						// TX_PREMATURE_SPEND "bad-txns-premature-spend-of-coinbase",
						// "tried to spend coinbase at depth %d".
						return &RBFRejectError{
							Reason: "bad-txns-premature-spend-of-coinbase",
							Detail: fmt.Sprintf("tried to spend coinbase at depth %d", depth),
							Err:    ErrImmatureCoinbaseSpend,
						}
					}
				}
			}
			// W96: per-input MoneyRange check (Core CheckTxInputs at
			// tx_verify.cpp:179-184, called from PreChecks at
			// validation.cpp:892). Defence-in-depth: prevout amounts
			// pulled from UTXO storage must be in [0, MAX_MONEY].
			if utxo.Amount < 0 || utxo.Amount > consensus.MaxMoney {
				return fmt.Errorf("bad-txns-inputvalues-outofrange: input %s value %d",
					in.PreviousOutPoint.Hash, utxo.Amount)
			}
			totalInputValue += utxo.Amount
			// W96: accumulated MoneyRange (Core tx_verify.cpp:185-189).
			// A pathological set of barely-in-range inputs can still sum
			// past MAX_MONEY (overflow attack class CVE-2010-5139 territory).
			if totalInputValue < 0 || totalInputValue > consensus.MaxMoney {
				return fmt.Errorf("bad-txns-inputvalues-outofrange: accumulated %d",
					totalInputValue)
			}
		}
	}

	// 6b. ValidateInputsStandardness (Core policy.cpp AreInputsStandard,
	// validation.cpp:903): BIP54 legacy sigops, then Solver on each prevout
	// (NONSTANDARD and WITNESS_UNKNOWN refused) and, for P2SH, the scriptSig
	// evaluated with no flags (must succeed and leave a redeemScript of <= 15
	// sigops).
	//
	// Core reaches it only after every check it runs earlier has passed. This
	// path runs some of those later than Core does, so a tx that one of them
	// is certain to refuse is left to that check (which answers as before):
	//   - a missing input (TX_MISSING_INPUTS, validation.cpp:857-879);
	//   - more than one dust output with a non-zero fee (IsStandardTx "dust",
	//     policy.cpp, the first thing PreChecks runs; refused here at step 9);
	//   - BIP68 sequence locks (non-BIP68-final, validation.cpp:894; judged
	//     here at step 10b);
	//   - outputs above inputs (CheckTxInputs bad-txns-in-belowout,
	//     validation.cpp:899; judged here at step 7).
	if len(missingInputs) == 0 && mp.inputsStandardnessReachedLocked(tx, totalInputValue) {
		if err := ValidateInputsStandardness(tx, mp.lookupOutputLocked); err != nil {
			return err
		}
	}

	// If there are conflicting transactions, check RBF rules
	if len(conflictingTxs) > 0 && len(missingInputs) == 0 && opts.packageRBF {
		// Judged with the whole subpackage by packageRBFChecksLocked.
	} else if len(conflictingTxs) > 0 && len(missingInputs) == 0 {
		rbfErr := mp.checkRBFLocked(tx, conflictingTxs, totalInputValue)
		if rbfErr != nil {
			return rbfErr
		}
	} else if len(conflictingTxs) > 0 && !opts.inPackage {
		// Can't do RBF with missing inputs. A package member falls through
		// to the missing-inputs return instead: Core's PreChecks records
		// the conflicts and then fails on the missing coin
		// (TX_MISSING_INPUTS), so the member is retried with its parent and
		// its conflicts are judged by PackageRBFChecks.
		for txHash := range conflictingTxs {
			return fmt.Errorf("%w: input already spent by mempool tx %s",
				ErrDoubleSpend, txHash)
		}
	}

	// W96: tx-already-known distinction (Core validation.cpp:858-866).
	// When inputs are missing, scan our own UTXO set for outpoints of THIS
	// tx — if any of the tx's outputs are already present, the caller has
	// replayed a tx we already accepted (its parents were spent on commit).
	// This is TX_CONFLICT, not TX_MISSING_INPUTS, and we must NOT enrol it
	// in the orphan pool (it would just churn there until expiry).
	if len(missingInputs) > 0 && mp.utxoSet != nil {
		for outIdx := range tx.TxOut {
			op := wire.OutPoint{Hash: txHash, Index: uint32(outIdx)}
			if existing := mp.utxoSet.GetUTXO(op); existing != nil {
				return fmt.Errorf("%w: tx %s already committed (output %d in UTXO set)",
					ErrTxnAlreadyKnown, txHash, outIdx)
			}
		}
	}

	// If we have missing inputs, treat as orphan
	if len(missingInputs) > 0 && (opts.reorg || opts.noOrphan || opts.inPackage) {
		return fmt.Errorf("%w: %d missing inputs", ErrMissingInputs, len(missingInputs))
	}
	if len(missingInputs) > 0 {
		mp.addOrphanLocked(txHash, tx, missingInputs, fromPeer)
		return fmt.Errorf("%w: added as orphan with %d missing inputs", ErrMissingInputs, len(missingInputs))
	}

	// 7. Calculate fee
	var totalOutputValue int64
	for _, out := range tx.TxOut {
		totalOutputValue += out.Value
	}
	fee := totalInputValue - totalOutputValue
	if fee < 0 {
		return ErrNegativeFee
	}

	// 8. Check minimum fee rate (dynamic, accounts for mempool fullness)
	feeRate := float64(fee) / float64(vsize) * 1000 // sat/kvB
	minFeeRate := mp.getMinFeeRateLocked()
	if !opts.reorg && !opts.skipFeeFloor && int64(feeRate) < minFeeRate {
		return fmt.Errorf("%w: %.1f sat/kvB below minimum %d sat/kvB",
			ErrInsufficientFee, feeRate, minFeeRate)
	}

	// 9. PreCheckEphemeralTx + dust outputs (W96, BIP-431 ephemeral anchors).
	//
	// Core (policy/ephemeral_policy.cpp:23) carves out a narrow exception to
	// the dust rule: a transaction that pays ZERO FEE may have dust outputs,
	// on the understanding that it can only be mined via CPFP (a higher-fee
	// child that consumes the dust). Any non-zero fee + dust output
	// combination is rejected with "tx with dust output must be 0-fee".
	//
	// We wrap BOTH error paths through ErrDustOutput so existing callers
	// (errors.Is(err, ErrDustOutput)) still work, while the W96 sentinel
	// ErrEphemeralDustNonZeroFee is reachable as the wrapped cause for
	// callers that want the fee==0 distinction.
	for i, out := range tx.TxOut {
		if !mp.isDust(out) {
			continue
		}
		if fee == 0 {
			// Ephemeral anchor / 0-fee CPFP carrier: dust is permitted.
			// Continue scanning — other outputs may still need checking.
			continue
		}
		// Non-zero-fee tx with dust output. Wrap both sentinels so
		// callers asserting either ErrDustOutput (legacy) or
		// ErrEphemeralDustNonZeroFee (W96) succeed.
		return fmt.Errorf("%w (%w): output %d value %d",
			ErrDustOutput, ErrEphemeralDustNonZeroFee, i, out.Value)
	}

	// 9e. IsWitnessStandard (Core policy.cpp:265-352, validation.cpp:904).
	// Called only when the tx carries witness data, before script evaluation,
	// so rejections return descriptive sentinel errors unwrappable with errors.Is.
	if tx.HasWitness() {
		witnessLookup := func(op wire.OutPoint) *consensus.UTXOEntry {
			return mp.lookupOutputLocked(op)
		}
		if err := isWitnessStandard(tx, witnessLookup); err != nil {
			return err
		}
	}

	// 10b. BIP-68 sequence-lock check (Bitcoin Core
	//      validation.cpp::CheckSequenceLocksAtTip in PreChecks).
	//      Locks are evaluated against the *next* block (tip height + 1)
	//      and the chain tip's MTP. Skipped when no ChainState is wired.
	if err := mp.checkSequenceLocksLocked(tx); err != nil {
		return err
	}

	// 10c. Cluster limits — count (MaxClusterCount=64) and total sigop-adjusted
	//      weight (MaxClusterSizeWeight=404_000 WU), Core's strict ">" on each
	//      axis (txgraph.cpp:2059), reject token "too-large-cluster".
	//
	//      These REPLACE the ancestor/descendant count + size limits that used
	//      to stand here. Core v31 deleted that enforcement wholesale: the
	//      surviving DEFAULT_ANCESTOR_LIMIT / DEFAULT_DESCENDANT_LIMIT are
	//      documented as "Deprecated ... replaced by cluster limits ... only
	//      used by wallet for coin selection" (init.cpp:650, :656) and reach
	//      validation only through getPackageLimits (node/interfaces.cpp:
	//      709-716); the ancestor/descendant SIZE limits were removed outright
	//      and "too-long-mempool-chain" no longer occurs anywhere in Core's
	//      source. TRUC's 2/2 (step 10d) is the only surviving
	//      ancestor/descendant enforcement.
	//
	//      THE POSITION OF THIS GATE IS LOAD-BEARING. It is a READ-ONLY probe
	//      and it runs BEFORE the RBF conflict eviction at step 11. Core's
	//      ordering is the same and for the same reason: ReplacementChecks
	//      stages the conflicts for removal but does not apply them,
	//      CheckMemPoolPolicyLimits then returns Failure on a breach
	//      (validation.cpp:1341-1345), and only FinalizeSubpackage — the sole
	//      place conflicts actually leave the pool (validation.cpp:1198-1238) —
	//      runs afterwards, at validation.cpp:1393.
	//
	//      Deciding this after the eviction instead is a free eviction
	//      primitive. An attacker builds a cluster just under the cap, and any
	//      transaction that conflicts with a victim in it gets the victim
	//      deleted and is then rejected "too-large-cluster" — paying nothing,
	//      since a rejected transaction is never in the pool and never pays a
	//      fee. The mutating gate inside ClusterManager.AddTransaction stays as
	//      a belt-and-braces check after insertion, but it is no longer the
	//      decision point.
	//
	//      The conflicts ARE discounted here, exactly as Core discounts them:
	//      StageRemoval takes them out of TxGraph's staging level before
	//      IsOversized is asked (txmempool.cpp:1072-1080). Ignoring them would
	//      false-reject ordinary replacements into a near-full cluster.
	{
		removals := mp.replacementRemovalSetLocked(conflictingTxs)
		parents := mp.mempoolParentsLocked(tx)
		if err := mp.clusters.CheckLimits(clusterAdjWeight, parents, removals); err != nil {
			return err
		}
	}

	// 10d. BIP-431 TRUC (version=3) policy checks. Runs before script
	//      validation (expensive) to give fast policy rejections.
	//      Must run after outpoint/input resolution (step 6) so we know
	//      in-mempool parents. Uses sigop-adjusted vsize per
	//      truc_policy.h TRUC_MAX_VSIZE / TRUC_CHILD_MAX_VSIZE.
	//      Core: SingleTRUCChecks (truc_policy.cpp:171-261), called from
	//      MemPoolAccept::PreChecks (validation.cpp) before CheckInputScripts.
	//      Skipped on reorg re-acceptance: Core runs it only
	//      `if (!args.m_bypass_limits)`, so a mined transaction that TRUC
	//      would refuse still comes back and keeps its in-mempool spenders.
	if !opts.reorg {
		if err := mp.singleTRUCChecks(tx, conflictingTxs); err != nil {
			// Sibling eviction: caller could attempt RBF eviction of the sibling,
			// but in the single-tx path we conservatively reject. The caller of
			// AcceptPackage may handle sibling eviction in the package path.
			return err
		}
	}

	// 10. Validate scripts — two-pass STANDARD vs CONSENSUS split (W96).
	//
	// PolicyScriptChecks runs with STANDARD_SCRIPT_VERIFY_FLAGS (which is a
	// strict superset of consensus block flags: adds Core's 13 standard-only
	// flags, see consensus.GetStandardScriptFlags). A failure here means the
	// tx is non-standard.
	// Core: validation.cpp:1135-1156, mapped to TX_NOT_STANDARD.
	//
	// ConsensusScriptChecks then re-runs CheckInputScripts with the current
	// tip's MANDATORY/consensus block flags. Because STANDARD ⊇ CONSENSUS,
	// a STANDARD-pass result MUST also be a CONSENSUS-pass. If the second
	// pass fails, that is either a bug in our STANDARD flag handling or a
	// genuine consensus divergence — both are LogError "BUG! PLEASE REPORT"
	// territory (Core validation.cpp:1184) and must be surfaced as a
	// distinct error code (TX_CONSENSUS), NOT collapsed into TX_NOT_STANDARD.
	//
	// W96 fix: previously the mempool ran a single pass at STANDARD flags
	// only, so a true consensus reject would be reported as ErrScriptValidation
	// (interpreted by callers as policy-only). Now both passes run, and the
	// CONSENSUS reject path returns ErrTxConsensus, which p2p / RPC layers
	// can route to a louder warning channel.
	policyFlags := mp.getStandardScriptFlags()
	if err := mp.validateScriptsLocked(tx, policyFlags); err != nil {
		return fmt.Errorf("%w: %v", ErrScriptValidation, err)
	}
	consensusFlags := mp.getConsensusScriptFlags()
	if consensusFlags != policyFlags {
		if err := mp.validateScriptsLocked(tx, consensusFlags); err != nil {
			// This is a "BUG! PLEASE REPORT" scenario — we just passed the
			// strict superset of these flags. Returning ErrTxConsensus
			// (wrapped) keeps the policy / consensus distinction visible.
			return fmt.Errorf("%w: tx %s rejected at MANDATORY flags after STANDARD pass: %v",
				ErrTxConsensus, txHash, err)
		}
	}

	if opts.out != nil {
		opts.out.fee = fee
		opts.out.vsize = vsize
		opts.out.adjVSize = (clusterAdjWeight + consensus.WitnessScaleFactor - 1) / consensus.WitnessScaleFactor
	}
	if opts.testOnly {
		return nil
	}

	// 11. Create entry and add to mempool
	entry := &TxEntry{
		Tx:             tx,
		TxHash:         txHash,
		Fee:            fee,
		Size:           vsize,
		FeeRate:        float64(fee) / float64(vsize),
		Time:           clock.Now(),
		Height:         mp.chainHeight,
		AncestorFee:    fee,
		AncestorSize:   vsize,
		DescendantFee:  fee,
		DescendantSize: vsize,
		SpendsCoinbase: spendsCoinbase, // W96, see PreChecks loop above.
	}

	// Track dependencies (parent transactions in mempool)
	for _, in := range tx.TxIn {
		if parentEntry, ok := mp.pool[in.PreviousOutPoint.Hash]; ok {
			entry.Depends = append(entry.Depends, parentEntry.TxHash)
			parentEntry.SpentBy = append(parentEntry.SpentBy, txHash)
		}
	}

	// Update ancestor/descendant tracking
	mp.updateAncestorStateLocked(entry)
	mp.updateDescendantStateLocked(entry)

	// Execute RBF replacements if any. FIX-73: each conflict (and its
	// in-mempool descendants) is evicted with REPLACED so wallet
	// subscribers can mark the txs as superseded rather than abandoned.
	// Mirrors Core's RBF call site at validation.cpp::Finalize where
	// RemoveStaged is invoked with MemPoolRemovalReason::REPLACED.
	if len(conflictingTxs) > 0 {
		for conflictHash := range conflictingTxs {
			mp.removeReplacedLocked(conflictHash, opts.replaced)
		}
	}

	// Add to pool
	mp.pool[txHash] = entry
	mp.noteEntryAddedLocked(entry)
	for _, in := range tx.TxIn {
		mp.outpoints[in.PreviousOutPoint] = txHash
	}
	mp.totalSize += vsize

	// Register with the cluster manager. This enforces both Core cluster limits
	// again — count (MaxClusterCount=64) and total sigop-adjusted weight
	// (MaxClusterSizeWeight=404_000 WU), strict ">" on each axis — but it is NO
	// LONGER the decision point. Step 10c already answered the same question
	// read-only, against the same cluster minus the same removals, before the
	// eviction above ran. The two agree by construction: CheckLimits computes
	// the post-eviction component over the very reduced-parent edges
	// DepGraph.RemoveTransactions rebuilds from and splitCluster then walks.
	//
	// So this is a belt-and-braces assertion, kept because it is the last line
	// of defence for any future caller that reaches here without probing (and
	// because the ClusterManager must stay safe on its own terms). Reaching the
	// error branch means step 10c and the ClusterManager disagreed, which is a
	// bug — and the unwind below is exactly the eviction-after-decision shape
	// this wave removed, so it must never fire in practice.
	parentTxids := entry.Depends
	_, clusterErr := mp.clusters.AddTransaction(txHash, fee, int32(vsize), clusterAdjWeight, parentTxids)
	if clusterErr != nil {
		// Cluster too large - remove the transaction we just added.
		// SIZELIMIT classifies the bookkeeping unwind for subscribers (Core
		// equivalent: ATMP rejecting on TooLargeCluster never reaches the
		// global pool, but our two-phase add means we briefly inserted the
		// entry and now have to tell subscribers we yanked it).
		mp.removeSingleTxLocked(txHash, MempoolRemovalReasonSizeLimit)
		return clusterErr
	}

	if opts.reorg || opts.inPackage {
		// The reorg update links in-mempool children of this re-added
		// transaction (Core UpdateTransactionsFromBlock) and trims once at
		// the end; the orphan step would drop mp.mu mid-update. A package
		// member likewise leaves the trim to the package caller.
		return nil
	}

	// 12. Evict if mempool too large
	mp.maybeEvictLocked()

	// 13. Check if this resolves any orphans
	mp.processOrphansLocked(txHash)

	return nil
}

// lookupOutputLocked looks up a UTXO from mempool or UTXO set.
// Must be called with mu held.
//
// W96 slice-alias hardening: when the UTXO is sourced from a mempool tx's
// output, copy the PkScript bytes into a fresh slice rather than aliasing
// entry.Tx.TxOut[idx].PkScript. Callers (sigops counting, witness
// standardness, signature evaluators with script interning) may mutate or
// embed the returned PkScript in caches; sharing the backing array
// silently corrupts the source transaction. Same defect class as
// W82/W92/W93 PkScript aliasing in connect/disconnect paths.
func (mp *Mempool) lookupOutputLocked(outpoint wire.OutPoint) *consensus.UTXOEntry {
	// First check if a mempool transaction creates this output
	if entry, ok := mp.pool[outpoint.Hash]; ok {
		if int(outpoint.Index) < len(entry.Tx.TxOut) {
			out := entry.Tx.TxOut[outpoint.Index]
			pk := make([]byte, len(out.PkScript))
			copy(pk, out.PkScript)
			return &consensus.UTXOEntry{
				Amount:   out.Value,
				PkScript: pk,
				Height:   entry.Height,
				// Coinbase txs are rejected at PreChecks step 3, so a
				// mempool-output cannot be a coinbase. Leaving IsCoinbase
				// at its zero value (false) is correct.
			}
		}
	}
	// Then an earlier member of the package under evaluation, at the same
	// height a mempool parent gets.
	if ptx, ok := mp.pkgView[outpoint.Hash]; ok {
		if int(outpoint.Index) < len(ptx.TxOut) {
			out := ptx.TxOut[outpoint.Index]
			pk := make([]byte, len(out.PkScript))
			copy(pk, out.PkScript)
			return &consensus.UTXOEntry{
				Amount:   out.Value,
				PkScript: pk,
				Height:   mp.chainHeight,
			}
		}
		return nil
	}
	// Fall back to the UTXO set
	if mp.utxoSet != nil {
		return mp.utxoSet.GetUTXO(outpoint)
	}
	return nil
}

// GetUTXO implements consensus.UTXOView, allowing mempool to be used as a UTXO source.
func (mp *Mempool) GetUTXO(outpoint wire.OutPoint) *consensus.UTXOEntry {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.lookupOutputLocked(outpoint)
}

// TipContextForAccept returns the (nextHeight, mtp) pair the mempool's
// admission path uses for context-sensitive checks — IsFinalTx (BIP-113) and
// coinbase maturity. nextHeight is the tip height + 1 (the block the mempool is
// building for) and mtp is the tip's median-time-past. ok is false when no
// ChainState is wired (legacy/test callers), in which case callers must SKIP
// the context-sensitive checks, exactly as AddTransactionFrom guards them
// behind its `config.ChainState != nil` test (mempool.go PreChecks 5c / step 6).
//
// This exists so read-only twins of the accept path (e.g. testmempoolaccept)
// derive nextHeight/mtp from the SAME ChainState the real path uses, rather than
// re-deriving them from a separately-wired chain handle and drifting.
func (mp *Mempool) TipContextForAccept() (nextHeight int32, mtp uint32, ok bool) {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	if mp.config.ChainState == nil {
		return 0, 0, false
	}
	cs := mp.config.ChainState
	return cs.TipHeight() + 1, uint32(cs.TipMTP()), true
}

// mempoolUTXOView is a thin consensus.UTXOView adapter that calls
// mp.lookupOutputLocked without acquiring mp.mu. It is only valid to use
// while mp.mu is already held (e.g. inside AddTransaction).
type mempoolUTXOView struct {
	mp *Mempool
}

// GetUTXO implements consensus.UTXOView without acquiring mp.mu.
// Must only be called while the caller holds mp.mu.
func (v *mempoolUTXOView) GetUTXO(outpoint wire.OutPoint) *consensus.UTXOEntry {
	return v.mp.lookupOutputLocked(outpoint)
}

// isDust checks if an output is dust (uneconomical to spend).
// Mirrors Bitcoin Core's GetDustThreshold / IsDust (policy/policy.cpp):
// provably unspendable outputs (OP_RETURN / empty) have a dust threshold of 0
// and are therefore never dust — they carry no future spending cost.
//
// There is no pay-to-anchor (P2A) special case: Core's GetDustThreshold treats
// P2A (OP_1 <0x4e73>) like any witness program, so its threshold is
// (13 + 67) * 3 = 240 sat at the default dust relay fee. A 0-sat ephemeral
// anchor IS dust and is admitted only by the 0-fee rule in the callers
// (PreCheckEphemeralTx, policy/ephemeral_policy.cpp:27).
func (mp *Mempool) isDust(txOut *wire.TxOut) bool {
	// Provably unspendable outputs (OP_RETURN or empty) are never dust.
	// Core's GetDustThreshold returns 0 for IsUnspendable(), so IsDust is false.
	if consensus.IsUnspendable(txOut.PkScript) {
		return false
	}

	// Dust is defined as an output whose value is below the cost of spending
	// it. Delegate to the Core-faithful DustThreshold (policy.cpp
	// GetDustThreshold), which uses GetSerializeSize(txout) + a per-output
	// spending cost — NOT a flat per-shape table.
	return txOut.Value < DustThreshold(txOut, consensus.DustRelayFeeRate)
}

// DustThreshold computes the dust threshold (in satoshis) for an output at the
// given dust relay fee rate (sat/kvB), faithful to Core GetDustThreshold
// (policy/policy.cpp:27-63):
//
//	nSize = GetSerializeSize(txout) + spending_cost
//
// where GetSerializeSize(txout) = 8 (value) + CompactSize(scriptlen) + scriptlen
// and the spending cost is a fixed estimate of the CTxIn needed to spend it:
//   - witness program: 32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4 = 67
//   - non-witness:     32 + 4 + 1 + 107 + 4                          = 148
//
// The witness/non-witness branch is Core's IsWitnessProgram test — it is uniform
// across all witness versions/sizes (P2WPKH, P2WSH, P2TR and unknown witness
// programs all take the segwit-discounted 67), NOT a per-script-type table. The
// threshold is dustRelayFee.GetFee(nSize) = CeilDiv(nSize * fee, 1000). Provably
// unspendable outputs (OP_RETURN / empty) return 0 (Core IsUnspendable ⇒ 0).
//
// This is mempool RELAY policy (IsStandardTx / standardness) only — it is never
// reached from block or transaction consensus validation.
func DustThreshold(txOut *wire.TxOut, dustRelayFee int64) int64 {
	if consensus.IsUnspendable(txOut.PkScript) {
		return 0
	}

	// GetSerializeSize(txout): 8-byte value + CompactSize(scriptlen) + script.
	var buf bytes.Buffer
	_ = txOut.Serialize(&buf)
	nSize := int64(buf.Len())

	// IsWitnessProgram(version, program): ExtractWitnessProgram returns a
	// non-negative version exactly when the script is a witness program.
	version, _ := script.ExtractWitnessProgram(txOut.PkScript)
	if version >= 0 {
		nSize += 32 + 4 + 1 + (107 / consensus.WitnessScaleFactor) + 4 // 67
	} else {
		nSize += 32 + 4 + 1 + 107 + 4 // 148
	}

	// dustRelayFee.GetFee(nSize) = CeilDiv(nSize * fee, 1000).
	return (nSize*dustRelayFee + 999) / 1000
}

// IsDust is the exported, read-only accessor for the dust-output standardness
// check. It delegates to the same isDust the AddTransaction gate uses (Core's
// IsDust, policy/policy.cpp:66), so the testmempoolaccept RPC dry-run applies
// the IDENTICAL dust threshold as real mempool submission. Pure function of the
// output + the consensus DustRelayFeeRate (3000 sat/kvB) — does not mutate or lock the pool.
func (mp *Mempool) IsDust(txOut *wire.TxOut) bool {
	return mp.isDust(txOut)
}

// checkStandardnessLocked runs the context-free IsStandardTx gates that gate
// relay/admission on BOTH the single-tx path (AddTransactionFrom) and the
// package-member path (validateTransactionLocked in packageMode). Extracting
// them into one helper closes a relay-policy DoS hole: the package path used to
// skip these gates entirely, so submitpackage / 1p1c could admit + relay
// transactions the single-tx PreChecks reject (non-standard version, oversized
// or non-push scriptSig, nonstandard output scripts, over-budget OP_RETURN).
//
// Mirrors the per-member PreChecks that Core's AcceptMultipleTransactions runs
// (validation.cpp AcceptSubPackage → PreChecks → IsStandardTx, policy.cpp).
// These checks are pure functions of the transaction bytes (no fee dependence),
// so they are CPFP-safe: a low-fee package member still clears them, and the
// per-tx fee floor is the ONLY gate the package path deliberately bypasses.
func (mp *Mempool) checkStandardnessLocked(tx *wire.MsgTx) error {
	// Transaction version range check (Core IsStandardTx, policy.h
	// TX_MIN_STANDARD_VERSION=1 / TX_MAX_STANDARD_VERSION=3).
	if tx.Version < TxMinStandardVersion || tx.Version > TxMaxStandardVersion {
		return fmt.Errorf("%w: got %d, want [%d, %d]",
			ErrTxVersion, tx.Version, TxMinStandardVersion, TxMaxStandardVersion)
	}

	// Minimum non-witness size check (Core validation.cpp:813,
	// MIN_STANDARD_TX_NONWITNESS_SIZE = 65). Mitigates CVE-2017-12842.
	{
		var nwBuf bytes.Buffer
		_ = tx.SerializeNoWitness(&nwBuf)
		if nwBuf.Len() < MinStandardTxNonWitnessSize {
			return fmt.Errorf("%w: got %d bytes", ErrTxTooSmall, nwBuf.Len())
		}
	}

	// Per-input scriptSig policy (Core IsStandardTx input loop,
	// policy/policy.cpp:117-135): scriptSig size cap + push-only.
	if err := checkScriptSigStandard(tx); err != nil {
		return err
	}

	// Output script standardness + cumulative OP_RETURN datacarrier budget
	// (Core IsStandardTx vout loop, policy/policy.cpp:140-147).
	{
		var datacarrierBytesUsed int
		for i, out := range tx.TxOut {
			if !isStandardOutputScript(out.PkScript) {
				return fmt.Errorf("%w: output %d script is nonstandard", ErrNonStandardOutput, i)
			}
			if consensus.IsNullData(out.PkScript) {
				datacarrierBytesUsed += len(out.PkScript)
				if datacarrierBytesUsed > MaxOpReturnRelay {
					return fmt.Errorf("%w: %d bytes > %d",
						ErrDataCarrierTooLarge, datacarrierBytesUsed, MaxOpReturnRelay)
				}
			}
		}
	}

	return nil
}

// inputsStandardnessReachedLocked reports whether step 6b should run
// ValidateInputsStandardness for tx (all inputs present). It returns false
// only when a check Core runs before AreInputsStandard, and that this accept
// path runs later, is certain to refuse tx there: CheckTxInputs' outputs <=
// inputs (step 7), IsStandardTx's dust count (more than
// MAX_DUST_OUTPUTS_PER_TX = 1 dust output; step 9, which refuses dust only
// when the fee is non-zero), and BIP68 sequence locks (step 10b). In every
// other case the check runs here, so nothing it refused is admitted.
func (mp *Mempool) inputsStandardnessReachedLocked(tx *wire.MsgTx, totalInputValue int64) bool {
	var outSum int64
	dust := 0
	for _, out := range tx.TxOut {
		outSum += out.Value
		if mp.isDust(out) {
			dust++
		}
	}
	if outSum > totalInputValue {
		return false // step 7 refuses it (ErrNegativeFee)
	}
	// Core refuses more than one dust output as "dust" before anything else.
	// Step 9 refuses every dust output of a tx with a non-zero fee, so such a
	// tx is left to it. A 0-fee tx is NOT: step 9 lets its dust through (this
	// path does not enforce MAX_DUST_OUTPUTS_PER_TX), so skipping here would
	// admit what Core and the old sigop gates refuse. It is judged here.
	if dust > 1 && outSum < totalInputValue {
		return false
	}
	return mp.checkSequenceLocksLocked(tx) == nil
}

// isStandardOutputScript returns true if pkScript is a known-standard output
// type that blockbrew's mempool policy accepts.  Mirrors Bitcoin Core's
// IsStandard (policy/policy.cpp:80) output classification:
//
//   - P2PKH, P2SH, P2WPKH, P2WSH, P2TR — always standard
//   - P2A (pay-to-anchor) — standard
//   - Nulldata: OP_RETURN followed by IsPushOnly bytes (consensus.IsNullData) —
//     standard.  Starts-with-OP_RETURN but malformed (truncated push) → false.
//   - Unknown witness programs — accepted as future-soft-fork outputs (Core
//     TxoutType::WITNESS_UNKNOWN branch in IsStandard).
//   - Everything else — nonstandard.
func isStandardOutputScript(pkScript []byte) bool {
	switch {
	case consensus.IsP2PKH(pkScript),
		consensus.IsP2SH(pkScript),
		consensus.IsP2WPKH(pkScript),
		consensus.IsP2WSH(pkScript),
		consensus.IsP2TR(pkScript),
		consensus.IsPayToAnchor(pkScript):
		return true
	case consensus.IsNullData(pkScript):
		// Well-formed OP_RETURN with IsPushOnly remainder.
		return true
	case isBareMultisig(pkScript):
		// Bare (non-P2SH) m-of-n CHECKMULTISIG within Core's standardness
		// bounds. Core accepts bare multisig as standard when
		// -permitbaremultisig is true, which is the DEFAULT (policy.h
		// DEFAULT_PERMIT_BARE_MULTISIG=true; policy.cpp IsStandardTx MULTISIG
		// branch, n<=3). blockbrew previously rejected ALL bare multisig
		// outright — stricter than Core; this aligns to Core's default.
		return true
	case len(pkScript) > 0 && pkScript[0] == 0x6a:
		// Starts with OP_RETURN but is NOT well-formed nulldata (e.g. truncated
		// push bytes).  Core classifies this NONSTANDARD via its Solver check.
		return false
	default:
		// Unknown witness programs are accepted (forward-compat with soft forks).
		// A witness program is: OP_N (0x00|0x51..0x60) <2..40 byte push>.
		if isUnknownWitnessProgram(pkScript) {
			return true
		}
		// All other script forms are nonstandard.
		return false
	}
}

// IsStandardOutputScript is the exported accessor for the output-script
// standardness classifier used by the AddTransaction admission path. The
// testmempoolaccept dry-run calls it so the RPC applies the IDENTICAL
// output-standardness gate as real mempool submission (Core runs the same
// IsStandardTx vout classification in PreChecks, validation.cpp:808). Pure
// function of the script bytes — no lock, no mutation.
func IsStandardOutputScript(pkScript []byte) bool {
	return isStandardOutputScript(pkScript)
}

// isBareMultisig reports whether pkScript is a bare (non-P2SH) m-of-n
// CHECKMULTISIG output that Bitcoin Core classifies as STANDARD. Core accepts
// bare multisig when -permitbaremultisig is true (DEFAULT_PERMIT_BARE_MULTISIG
// = true, policy.h) AND the script matches Solver's MULTISIG pattern with
// n in [1,3] and m in [1,n] (policy.cpp IsStandard MULTISIG branch +
// solver.cpp MatchMultisig).
//
// Faithful to MatchMultisig: OP_m <pubkey>...<pubkey> OP_n OP_CHECKMULTISIG,
// where each pubkey is a canonical 33- or 65-byte push (CPubKey::ValidSize),
// m and n are OP_1..OP_16 small integers, and n equals the number of pushed
// keys. The extra n<=3 bound is Core's IsStandard MULTISIG standardness cap.
func isBareMultisig(pkScript []byte) bool {
	n := len(pkScript)
	// Must end in OP_CHECKMULTISIG and be long enough for OP_m <key> OP_n
	// OP_CHECKMULTISIG (minimum 1-of-1 with a 33-byte key = 37 bytes).
	if n < 4 || pkScript[n-1] != script.OP_CHECKMULTISIG {
		return false
	}

	pc := 0
	// Leading OP_m (required signatures) — a small-integer opcode.
	if pkScript[pc] < script.OP_1 || pkScript[pc] > script.OP_16 {
		return false
	}
	m := int(pkScript[pc] - script.OP_1 + 1)
	pc++

	// Pubkey pushes: each a push (direct or PUSHDATA) of exactly 33 or 65
	// bytes (CPubKey::ValidSize). Stop at the trailing OP_n small integer.
	numKeys := 0
	for pc < len(pkScript) {
		op := pkScript[pc]
		if op >= script.OP_1 && op <= script.OP_16 {
			break // reached the trailing OP_n
		}
		var size int
		switch {
		case op >= 0x01 && op <= 0x4b:
			size = int(op)
			pc++
		case op == script.OP_PUSHDATA1:
			if pc+1 >= len(pkScript) {
				return false
			}
			size = int(pkScript[pc+1])
			pc += 2
		case op == script.OP_PUSHDATA2:
			if pc+2 >= len(pkScript) {
				return false
			}
			size = int(pkScript[pc+1]) | int(pkScript[pc+2])<<8
			pc += 3
		case op == script.OP_PUSHDATA4:
			if pc+4 >= len(pkScript) {
				return false
			}
			size = int(pkScript[pc+1]) | int(pkScript[pc+2])<<8 |
				int(pkScript[pc+3])<<16 | int(pkScript[pc+4])<<24
			pc += 5
		default:
			return false
		}
		if size != 33 && size != 65 {
			return false
		}
		if pc+size > len(pkScript) {
			return false
		}
		pc += size
		numKeys++
	}

	// After the pubkeys, exactly OP_n then OP_CHECKMULTISIG must remain.
	if pc+2 != len(pkScript) {
		return false
	}
	if pkScript[pc] < script.OP_1 || pkScript[pc] > script.OP_16 {
		return false
	}
	nKeys := int(pkScript[pc] - script.OP_1 + 1)

	// Solver bounds: 1 <= m <= n; IsStandard MULTISIG cap: n <= 3.
	if nKeys != numKeys || m < 1 || m > nKeys || nKeys > 3 {
		return false
	}
	return true
}

// isUnknownWitnessProgram returns true for segwit v1+ witness programs that
// Core accepts as WITNESS_UNKNOWN (forward-compat for future soft forks).
// Format: OP_N <push of 2..40 bytes> where N is 0x51..0x60 (v1–v16).
//
// Version 0 is NEVER WITNESS_UNKNOWN: Core's Solver (src/script/solver.cpp:157-176)
// classifies a v0 program as WITNESS_V0_KEYHASH only at size 20 and
// WITNESS_V0_SCRIPTHASH only at size 32; any other v0 program size falls through
// to NONSTANDARD (the `if (witnessversion != 0)` guard at solver.cpp:172 excludes
// v0 from WITNESS_UNKNOWN). The size-20/32 v0 cases are matched above as
// P2WPKH/P2WSH, so a v0 program reaching here has a non-standard size and must
// be rejected. v1 (P2TR) at size 32 is also matched above; only v1..v16 land here.
func isUnknownWitnessProgram(pkScript []byte) bool {
	if len(pkScript) < 4 || len(pkScript) > 42 {
		return false
	}
	// First byte must be a witness version opcode in the v1..v16 range.
	// v0 is excluded: a v0 program of size ∉ {20, 32} is NONSTANDARD, not
	// WITNESS_UNKNOWN (Core solver.cpp:172 `if (witnessversion != 0)`).
	ver := pkScript[0]
	if ver < 0x51 || ver > 0x60 {
		return false
	}
	// Second byte is the push length; must push 2..40 bytes.
	pushLen := int(pkScript[1])
	if pushLen < 2 || pushLen > 40 {
		return false
	}
	return len(pkScript) == 2+pushLen
}

// getStandardScriptFlags returns script validation flags for mempool validation.
// Uses GetStandardScriptFlags which adds Core's standard-only flags
// (STANDARD_SCRIPT_VERIFY_FLAGS minus the mandatory ones) on top of the
// consensus flags.
func (mp *Mempool) getStandardScriptFlags() script.ScriptFlags {
	// Mempool uses current chain tip flags — no exception hash needed
	// (exceptions are only for historical blocks during IBD).
	var zeroHash wire.Hash256
	return consensus.GetStandardScriptFlags(mp.chainHeight, mp.config.ChainParams, zeroHash)
}

// getConsensusScriptFlags returns the script verification flags that would
// apply if this transaction were mined into the NEXT block at the current
// chain tip. These are the MANDATORY consensus flags only — no policy-only
// additions (no NULLFAIL / STRICTENC / WITNESS_PUBKEYTYPE).
//
// W96: used by ConsensusScriptChecks (the second of the PolicyScriptChecks /
// ConsensusScriptChecks pair). Mirrors Core's
// GetBlockScriptFlags(*m_active_chainstate.m_chain.Tip(), ...) called from
// validation.cpp:1181. When the consensus and standard flag sets coincide
// (no policy bits enabled at this height) the caller skips the second pass.
func (mp *Mempool) getConsensusScriptFlags() script.ScriptFlags {
	var zeroHash wire.Hash256
	return consensus.GetBlockScriptFlags(mp.chainHeight, mp.config.ChainParams, zeroHash)
}

// ConsensusScriptFlags exposes the mempool's consensus script flags to callers
// outside this package (testmempoolaccept), so a dry-run gates P2SH/witness
// sigop counting exactly as real acceptance does rather than re-deriving them.
// The zero hash is correct here: the mempool is not validating a block, so no
// script_flag_exception can apply.
func (mp *Mempool) ConsensusScriptFlags() script.ScriptFlags {
	return mp.getConsensusScriptFlags()
}

// validateScriptsLocked validates transaction scripts.
// Must be called with mu held (at least for reading).
func (mp *Mempool) validateScriptsLocked(tx *wire.MsgTx, flags script.ScriptFlags) error {
	// Build prevOuts slice for the transaction
	prevOuts := make([]*wire.TxOut, len(tx.TxIn))
	for i, in := range tx.TxIn {
		utxo := mp.lookupOutputLocked(in.PreviousOutPoint)
		if utxo == nil {
			return consensus.ErrMissingInput
		}
		prevOuts[i] = &wire.TxOut{
			Value:    utxo.Amount,
			PkScript: utxo.PkScript,
		}
	}

	// Validate each input
	for i, in := range tx.TxIn {
		utxo := mp.lookupOutputLocked(in.PreviousOutPoint)
		if utxo == nil {
			return consensus.ErrMissingInput
		}

		err := script.VerifyScript(
			in.SignatureScript,
			utxo.PkScript,
			tx,
			i,
			flags,
			utxo.Amount,
			prevOuts,
		)
		if err != nil {
			return err
		}
	}

	return nil
}

// updateAncestorStateLocked updates ancestor fee/size for a new entry.
// Must be called with mu held.
func (mp *Mempool) updateAncestorStateLocked(entry *TxEntry) {
	// Collect all ancestors
	visited := make(map[wire.Hash256]bool)
	ancestors := mp.collectAncestorsLocked(entry.TxHash, visited)

	for _, ancestorHash := range ancestors {
		if ancestor, ok := mp.pool[ancestorHash]; ok {
			entry.AncestorFee += ancestor.Fee
			entry.AncestorSize += ancestor.Size
		}
	}
}

// updateDescendantStateLocked updates descendant fees for ancestors when adding a new tx.
// Must be called with mu held.
func (mp *Mempool) updateDescendantStateLocked(entry *TxEntry) {
	// Update all ancestors' descendant counts
	visited := make(map[wire.Hash256]bool)
	ancestors := mp.collectAncestorsLocked(entry.TxHash, visited)

	for _, ancestorHash := range ancestors {
		if ancestor, ok := mp.pool[ancestorHash]; ok {
			ancestor.DescendantFee += entry.Fee
			ancestor.DescendantSize += entry.Size
		}
	}
}

// collectAncestorsLocked collects all ancestor transaction hashes.
// Must be called with mu held.
func (mp *Mempool) collectAncestorsLocked(txHash wire.Hash256, visited map[wire.Hash256]bool) []wire.Hash256 {
	if visited[txHash] {
		return nil
	}
	visited[txHash] = true

	entry, ok := mp.pool[txHash]
	if !ok {
		return nil
	}

	var result []wire.Hash256
	for _, parentHash := range entry.Depends {
		result = append(result, parentHash)
		result = append(result, mp.collectAncestorsLocked(parentHash, visited)...)
	}
	return result
}

// mempoolParentsLocked returns the in-mempool transactions tx spends from, in
// the same shape TxEntry.Depends carries — one entry per spent output, so a tx
// spending two outputs of the same parent yields that parent twice. Read-only;
// exists so the cluster gate can be evaluated before TxEntry is built and
// before any pool state is touched. Must be called with mu held.
func (mp *Mempool) mempoolParentsLocked(tx *wire.MsgTx) []wire.Hash256 {
	var parents []wire.Hash256
	for _, in := range tx.TxIn {
		if parentEntry, ok := mp.pool[in.PreviousOutPoint.Hash]; ok {
			parents = append(parents, parentEntry.TxHash)
		}
	}
	return parents
}

// replacementRemovalSetLocked returns every transaction that executing the RBF
// replacement would remove: each direct conflict plus all of its in-mempool
// descendants. That is precisely what the eviction loop does (one
// removeWithDescendantsLocked per conflict) and what Core stages for removal in
// ReplacementChecks, whose GetEntriesForConflicts expands each conflict to its
// descendant set before StageRemoval (validation.cpp:998, :1019).
//
// Returns nil when there are no conflicts, so the common non-RBF path allocates
// nothing. Read-only. Must be called with mu held.
func (mp *Mempool) replacementRemovalSetLocked(conflicts map[wire.Hash256]bool) map[wire.Hash256]bool {
	if len(conflicts) == 0 {
		return nil
	}
	removals := make(map[wire.Hash256]bool, len(conflicts))
	for conflictHash := range conflicts {
		removals[conflictHash] = true
		visited := make(map[wire.Hash256]bool)
		for _, descHash := range mp.collectDescendantsLocked(conflictHash, visited) {
			removals[descHash] = true
		}
	}
	return removals
}

// collectDescendantsLocked collects all descendant transaction hashes.
// Must be called with mu held.
func (mp *Mempool) collectDescendantsLocked(txHash wire.Hash256, visited map[wire.Hash256]bool) []wire.Hash256 {
	if visited[txHash] {
		return nil
	}
	visited[txHash] = true

	entry, ok := mp.pool[txHash]
	if !ok {
		return nil
	}

	var result []wire.Hash256
	for _, childHash := range entry.SpentBy {
		result = append(result, childHash)
		result = append(result, mp.collectDescendantsLocked(childHash, visited)...)
	}
	return result
}

// checkSequenceLocksLocked enforces BIP-68 (sequence locks) at mempool accept.
//
// Mirrors src/validation.cpp::CheckSequenceLocksAtTip: the lock is evaluated
// against the *next* block (tip height + 1) and the chain tip's MTP — i.e.,
// the values the transaction would see if mined into the next block. The
// per-input height is the height of the block that confirmed the spent UTXO
// (mempool parents are conservatively treated as confirming at tip+1, which
// matches Core's "use the next block height for not-yet-confirmed inputs").
//
// Skipped when no ChainState is wired (legacy and test callers).
// Must be called with mu held.
func (mp *Mempool) checkSequenceLocksLocked(tx *wire.MsgTx) error {
	if mp.config.ChainState == nil {
		return nil
	}
	// BIP-68 only applies to v2+ transactions; spare the work otherwise.
	// Compare UNSIGNED to match Core (consensus/tx_verify.cpp:51, uint32_t
	// version): a high-bit version (int32 -2 == uint32 0xFFFFFFFE >= 2) still
	// enforces BIP-68. A signed `< 2` here would skip the mempool sequence-lock
	// check for such a tx while block validation (chainmanager) enforces it —
	// mempool/consensus divergence. Mirrors CalculateSequenceLocks + OP_CSV.
	if uint32(tx.Version) < 2 {
		return nil
	}
	cs := mp.config.ChainState
	tipHeight := cs.TipHeight()
	if mp.config.ChainParams != nil && tipHeight < mp.config.ChainParams.CSVHeight {
		// CSV not yet active.
		return nil
	}
	nextHeight := tipHeight + 1

	prevHeights := make([]int32, len(tx.TxIn))
	for i, in := range tx.TxIn {
		// Mempool parent: would be in the same block as this tx, so use
		// nextHeight (Core uses tip+1 for unconfirmed parents).
		if _, ok := mp.pool[in.PreviousOutPoint.Hash]; ok {
			prevHeights[i] = nextHeight
			continue
		}
		if _, ok := mp.pkgView[in.PreviousOutPoint.Hash]; ok {
			prevHeights[i] = nextHeight
			continue
		}
		utxo := mp.lookupOutputLocked(in.PreviousOutPoint)
		if utxo == nil {
			// Caller already checked missing inputs; treat as "not yet
			// confirmed" so we don't crash.
			prevHeights[i] = nextHeight
			continue
		}
		prevHeights[i] = utxo.Height
	}

	// MTPAtHeight answers 0 when it cannot give Core's value (ancestor or its
	// 11-header window not indexed — a snapshot-booted node before its
	// pre-base headers are backfilled). 0 used to flow into the lock as a coin
	// MTP of 0, satisfying every time lock (fail-open); refuse instead.
	mtpUnknown := false
	getMTP := func(h int32) int64 {
		if h < 0 {
			h = 0
		}
		v := cs.MTPAtHeight(h)
		if v <= 0 {
			mtpUnknown = true
		}
		return v
	}
	lock := consensus.CalculateSequenceLocks(tx, prevHeights, getMTP)
	if mtpUnknown {
		return fmt.Errorf("%w: BIP-68 coin median-time-past unavailable (ancestor header not indexed)",
			ErrSequenceLockNotMet)
	}
	if !consensus.EvaluateSequenceLocks(lock, nextHeight, cs.TipMTP()) {
		return ErrSequenceLockNotMet
	}
	return nil
}

// NOTE: checkChainLimitsLocked / checkChainLimitsWithSizeLocked were removed
// here. They enforced the pre-v31 ancestor/descendant count (25/25) and size
// (101 kvB/101 kvB) caps. Core v31 deleted that enforcement entirely in favour
// of the cluster limits; the ancestor/descendant SIZE constants no longer
// exist in Core at all, and the count constants survive only as deprecated
// wallet coin-selection hints (init.cpp:650, :656). The replacement gate lives
// in ClusterManager.AddTransaction (cluster.go) and is reached from both
// admission paths: AddTransactionFrom and addTransactionLocked.

// RemoveTransaction removes a transaction and all its descendants from the
// mempool. The reason classifies the removal for OnTxEvicted subscribers
// (FIX-73). External callers from RPC paths (e.g. sendrawtransaction
// max-fee-rate rejection where the tx briefly entered the pool and is then
// pulled back) should pass MempoolRemovalReasonUnknown; the more specific
// reasons are reserved for internal eviction sites where the cause is
// authoritatively known (block-connect, reorg, expiry, size-limit, RBF
// replacement, in-block conflict).
func (mp *Mempool) RemoveTransaction(txHash wire.Hash256) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.removeWithDescendantsLocked(txHash, MempoolRemovalReasonUnknown)
}

// RemoveTransactionWithReason is the explicit-reason form of
// RemoveTransaction. Used by callers (FIX-73 wallet wiring, ZMQ
// publishers) that already know the removal cause.
func (mp *Mempool) RemoveTransactionWithReason(txHash wire.Hash256, reason MemPoolRemovalReason) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.removeWithDescendantsLocked(txHash, reason)
}

// removeWithDescendantsLocked removes a transaction and all descendants.
// Must be called with mu held. The reason is threaded through to every
// removeSingleTxLocked call so a single replacement that takes down a
// 25-deep CPFP chain still surfaces REPLACED to the wallet for every
// affected entry (matches Core's stage-walker behaviour at
// txmempool.cpp::RemoveStaged).
func (mp *Mempool) removeWithDescendantsLocked(txHash wire.Hash256, reason MemPoolRemovalReason) {
	visited := make(map[wire.Hash256]bool)
	descendants := mp.collectDescendantsLocked(txHash, visited)

	// Remove descendants first (children before parents for proper cleanup)
	// Reverse order to remove children first
	for i := len(descendants) - 1; i >= 0; i-- {
		mp.removeSingleTxLocked(descendants[i], reason)
	}

	// Remove the transaction itself
	mp.removeSingleTxLocked(txHash, reason)
}

// removeReplacedLocked evicts txHash and its descendants with REPLACED, in
// the same order as removeWithDescendantsLocked, and appends every txid it
// actually removed to *sink when sink is non-nil. Must be called with mu held.
func (mp *Mempool) removeReplacedLocked(txHash wire.Hash256, sink *[]wire.Hash256) {
	visited := make(map[wire.Hash256]bool)
	descendants := mp.collectDescendantsLocked(txHash, visited)
	remove := func(h wire.Hash256) {
		if _, ok := mp.pool[h]; !ok {
			return
		}
		mp.removeSingleTxLocked(h, MempoolRemovalReasonReplaced)
		if sink != nil {
			*sink = append(*sink, h)
		}
	}
	for i := len(descendants) - 1; i >= 0; i-- {
		remove(descendants[i])
	}
	remove(txHash)
}

// removeSingleTxLocked removes a single transaction without touching descendants.
// Must be called with mu held.
//
// FIX-73 (W120 BUG-9): the second parameter carries a MemPoolRemovalReason
// to the OnTxEvicted callback, mirroring Core's
// CTxMemPool::TransactionRemovedFromMempool signal. Wallet / fee-estimator /
// ZMQ subscribers can then classify the removal (REPLACED vs EXPIRY vs
// CONFLICT vs BLOCK vs REORG vs SIZELIMIT). The reason parameter has no
// effect on internal pool bookkeeping — it only fans out to subscribers.
func (mp *Mempool) removeSingleTxLocked(txHash wire.Hash256, reason MemPoolRemovalReason) {
	entry, ok := mp.pool[txHash]
	if !ok {
		return
	}

	// Remove from outpoints map
	for _, in := range entry.Tx.TxIn {
		delete(mp.outpoints, in.PreviousOutPoint)
	}

	// Update direct parents' SpentBy lists.
	for _, parentHash := range entry.Depends {
		if parent, ok := mp.pool[parentHash]; ok {
			parent.SpentBy = removeHash(parent.SpentBy, txHash)
		}
	}

	// Update direct children's Depends lists. A child survives a BLOCK
	// removal of its parent (Core txmempool.cpp:405-421 removeForBlock takes
	// only the confirmed tx; removeConflicts only evicts spenders of the SAME
	// prevouts), and from then on its parent set must not name the confirmed
	// tx: Core's entry parent links drop it on removal, and getmempoolentry
	// "depends" / ancestorcount are read straight off that set
	// (rpc/mempool.cpp entryToJSON). Before this, extra_methods.go:113 could
	// report a confirmed txid as an in-mempool parent.
	for _, childHash := range entry.SpentBy {
		if child, ok := mp.pool[childHash]; ok {
			child.Depends = removeHash(child.Depends, txHash)
		}
	}

	// Decrement DescendantFee/Size on ALL transitive ancestors, not just
	// direct parents.  Core delegates this to TxGraph which re-linearises
	// the full cluster on every removal; we replicate the same accounting
	// by walking the full ancestor set (W106 G2).
	// Pass an empty visited map so collectAncestorsLocked walks up through
	// all parents recursively (the removed tx itself is not in the pool yet
	// because we delete it below, but we must not include it in visited or
	// the function short-circuits on the first check).
	ancVisited := make(map[wire.Hash256]bool)
	for _, ancHash := range mp.collectAncestorsLocked(txHash, ancVisited) {
		if anc, ok := mp.pool[ancHash]; ok {
			anc.DescendantFee -= entry.Fee
			anc.DescendantSize -= entry.Size
		}
	}

	// Update total size
	mp.totalSize -= entry.Size

	// Remove from cluster manager
	mp.clusters.RemoveTransaction(txHash)

	// Remove from pool
	delete(mp.pool, txHash)
	mp.noteEntryRemovedLocked(entry)
	delete(mp.unbroadcast, txHash)

	// Notify fee estimator (and any other subscriber) that this tx has left
	// the mempool.  Called after the pool delete so the callback sees a
	// consistent state.  When the fee estimator's ProcessBlock is called
	// first (as in onBlockConnected), confirmed txids are already removed
	// from bucketMap, making this a safe no-op for them.
	//
	// FIX-73: reason classifies the removal — wallet code distinguishes
	// REPLACED (RBF supersession) from EXPIRY / CONFLICT / BLOCK / REORG /
	// SIZELIMIT so it can correctly mark the affected wallet tx as replaced
	// vs abandoned vs confirmed.
	if mp.OnTxEvicted != nil {
		mp.OnTxEvicted(txHash, reason)
	}
}

// removeHash removes a hash from a slice.
func removeHash(slice []wire.Hash256, hash wire.Hash256) []wire.Hash256 {
	result := make([]wire.Hash256, 0, len(slice))
	for _, h := range slice {
		if h != hash {
			result = append(result, h)
		}
	}
	return result
}

// GetTransaction returns a transaction from the mempool, or nil if not found.
func (mp *Mempool) GetTransaction(txHash wire.Hash256) *wire.MsgTx {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	if entry, ok := mp.pool[txHash]; ok {
		return entry.Tx
	}
	return nil
}

// GetEntry returns a transaction entry from the mempool, or nil if not found.
func (mp *Mempool) GetEntry(txHash wire.Hash256) *TxEntry {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.pool[txHash]
}

// GetAncestors returns the ancestor transaction hashes for the given transaction.
// The returned list does not include txHash itself.
func (mp *Mempool) GetAncestors(txHash wire.Hash256) []wire.Hash256 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	if _, ok := mp.pool[txHash]; !ok {
		return nil
	}
	visited := make(map[wire.Hash256]bool)
	return mp.collectAncestorsLocked(txHash, visited)
}

// GetDescendants returns the descendant transaction hashes for the given transaction.
// The returned list does not include txHash itself.
func (mp *Mempool) GetDescendants(txHash wire.Hash256) []wire.Hash256 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	if _, ok := mp.pool[txHash]; !ok {
		return nil
	}
	visited := make(map[wire.Hash256]bool)
	return mp.collectDescendantsLocked(txHash, visited)
}

// GetChildren returns the in-mempool transactions that spend an output of
// txHash, each once, sorted by txid the way Core's CTxMemPool::GetChildren
// does (CompareIteratorByHash: uint256 operator<, a memcmp of the internal
// little-endian bytes, which is not the order of the hex strings). This is
// what entryToJSON lists as spentby. nil when txHash is not in the pool.
func (mp *Mempool) GetChildren(txHash wire.Hash256) []wire.Hash256 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	entry, ok := mp.pool[txHash]
	if !ok {
		return nil
	}
	return uniqueSortedHashes(entry.SpentBy, func(a, b wire.Hash256) bool {
		return bytes.Compare(a[:], b[:]) < 0
	})
}

// GetParents returns the in-mempool transactions txHash spends from, each
// once, sorted by their hex txid: entryToJSON collects depends into a
// std::set<std::string>. nil when txHash is not in the pool.
func (mp *Mempool) GetParents(txHash wire.Hash256) []wire.Hash256 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	entry, ok := mp.pool[txHash]
	if !ok {
		return nil
	}
	return uniqueSortedHashes(entry.Depends, func(a, b wire.Hash256) bool {
		return a.String() < b.String()
	})
}

// uniqueSortedHashes returns a sorted copy of hs without duplicates.
func uniqueSortedHashes(hs []wire.Hash256, less func(a, b wire.Hash256) bool) []wire.Hash256 {
	seen := make(map[wire.Hash256]bool, len(hs))
	out := make([]wire.Hash256, 0, len(hs))
	for _, h := range hs {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

// RelativesData is the count, total vsize and total modified fee of a set
// of mempool transactions. Returned by CalculateAncestorData and
// CalculateDescendantData.
type RelativesData struct {
	Count       int
	Size        int64
	ModifiedFee int64
}

// CalculateAncestorData returns the count, vsize and modified fee of the
// transaction plus every in-mempool ancestor, each counted once. Mirrors
// Core's CTxMemPool::CalculateAncestorData (txmempool.cpp), which entryToJSON
// uses for ancestorcount / ancestorsize / fees.ancestor. ok is false when
// txHash is not in the pool.
//
// This walks the graph at call time instead of reading the TxEntry's
// AncestorFee/AncestorSize fields: those hold raw fees and are only as good
// as the incremental updates at admission.
func (mp *Mempool) CalculateAncestorData(txHash wire.Hash256) (RelativesData, bool) {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.relativesDataLocked(txHash, mp.collectAncestorsLocked)
}

// CalculateDescendantData is CalculateAncestorData for the descendant set.
// Mirrors Core's CTxMemPool::CalculateDescendantData.
func (mp *Mempool) CalculateDescendantData(txHash wire.Hash256) (RelativesData, bool) {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.relativesDataLocked(txHash, mp.collectDescendantsLocked)
}

// relativesDataLocked sums txHash and the set collect returns. collect may
// return a hash more than once (a diamond, or a parent spent twice), so the
// set is de-duplicated first. Must be called with mu held.
func (mp *Mempool) relativesDataLocked(
	txHash wire.Hash256,
	collect func(wire.Hash256, map[wire.Hash256]bool) []wire.Hash256,
) (RelativesData, bool) {
	if _, ok := mp.pool[txHash]; !ok {
		return RelativesData{}, false
	}
	set := map[wire.Hash256]bool{txHash: true}
	for _, h := range collect(txHash, make(map[wire.Hash256]bool)) {
		set[h] = true
	}
	var d RelativesData
	for h := range set {
		e, ok := mp.pool[h]
		if !ok {
			continue
		}
		d.Count++
		d.Size += e.Size
		d.ModifiedFee = saturatingAddInt64(d.ModifiedFee, mp.getModifiedFeeLocked(e))
	}
	return d, true
}

// HasTransaction returns true if the transaction is in the mempool.
func (mp *Mempool) HasTransaction(txHash wire.Hash256) bool {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	_, ok := mp.pool[txHash]
	return ok
}

// GetTxByWTxid returns the mempool transaction with the given witness txid,
// or nil if no such transaction is in the mempool. Used by BIP-339 tx-inv
// dedup, getdata serving, and BIP-331 getpkgtxns.
//
// Backed by the O(1) mp.byWtxid index maintained in noteEntryAddedLocked /
// noteEntryRemovedLocked. Falls back to scanning mp.pool only when a unit test
// bypassed the pool helpers and mutated mp.pool directly.
func (mp *Mempool) GetTxByWTxid(wtxid wire.Hash256) *wire.MsgTx {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	if entry, ok := mp.byWtxid[wtxid]; ok {
		return entry.Tx
	}
	if len(mp.byWtxid) == len(mp.pool) {
		return nil
	}
	for _, entry := range mp.pool {
		if entry.Tx != nil && entry.Tx.WTxHash() == wtxid {
			return entry.Tx
		}
	}
	return nil
}

// Count returns the number of transactions in the mempool.
func (mp *Mempool) Count() int {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return len(mp.pool)
}

// TotalSize returns the total virtual size of mempool transactions in bytes.
func (mp *Mempool) TotalSize() int64 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.totalSize
}

// GetAllTxHashes returns all transaction hashes in the mempool.
func (mp *Mempool) GetAllTxHashes() []wire.Hash256 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	hashes := make([]wire.Hash256, 0, len(mp.pool))
	for hash := range mp.pool {
		hashes = append(hashes, hash)
	}
	return hashes
}

// GetAllTransactions returns all transactions in the mempool.
// Used by compact block reconstruction.
func (mp *Mempool) GetAllTransactions() []*wire.MsgTx {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	txs := make([]*wire.MsgTx, 0, len(mp.pool))
	for _, entry := range mp.pool {
		txs = append(txs, entry.Tx)
	}
	return txs
}

// GetSortedByFeeRate returns transactions sorted by fee rate (highest first).
// Used by block template construction.
func (mp *Mempool) GetSortedByFeeRate() []*TxEntry {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	entries := make([]*TxEntry, 0, len(mp.pool))
	for _, entry := range mp.pool {
		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].FeeRate > entries[j].FeeRate
	})

	return entries
}

// GetSortedByAncestorFeeRate returns transactions sorted by ancestor fee rate (highest first).
// This is the correct metric for CPFP-aware mining.
// Deprecated: Use GetChunksForMining for cluster-based optimal ordering.
func (mp *Mempool) GetSortedByAncestorFeeRate() []*TxEntry {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	entries := make([]*TxEntry, 0, len(mp.pool))
	for _, entry := range mp.pool {
		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].AncestorFeeRate() > entries[j].AncestorFeeRate()
	})

	return entries
}

// GetChunksForMining returns all transaction chunks sorted by feerate (highest first).
// This provides optimal ordering for block template construction using cluster mempool.
// Chunks respect transaction dependencies - including a chunk means including all its transactions.
func (mp *Mempool) GetChunksForMining() []MiningChunk {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.clusters.GetChunksForMining()
}

// GetTransactionsForMining returns transactions in optimal mining order.
// Uses cluster linearization for globally optimal transaction ordering.
func (mp *Mempool) GetTransactionsForMining() []*TxEntry {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	chunks := mp.clusters.GetChunksForMining()
	var result []*TxEntry

	for _, mchunk := range chunks {
		// Get txids for this chunk from the cluster
		idxToHash := make(map[int]wire.Hash256)
		for txHash, idx := range mchunk.Cluster.Transactions {
			idxToHash[idx] = txHash
		}

		for _, idx := range mchunk.Chunk.Txs {
			if txHash, ok := idxToHash[idx]; ok {
				if entry, ok := mp.pool[txHash]; ok {
					result = append(result, entry)
				}
			}
		}
	}

	return result
}

// ChunkData returns the modified fee and sigops-adjusted weight of the chunk
// holding txHash in its cluster's linearization. Mirrors the
// GetMainChunkFeerate (FeePerWeight{fee, size}) that Core's entryToJSON
// emits as `fees.chunk` and `chunkweight`. ok is false when txHash is not in
// the pool or its cluster.
func (mp *Mempool) ChunkData(txHash wire.Hash256) (fee, weight int64, ok bool) {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	if _, in := mp.pool[txHash]; !in {
		return 0, 0, false
	}
	c := mp.clusters.GetCluster(txHash)
	if c == nil {
		return 0, 0, false
	}
	byIdx := make(map[int]wire.Hash256, len(c.Transactions))
	for h, i := range c.Transactions {
		byIdx[i] = h
	}
	self := c.Transactions[txHash]
	for _, ch := range c.GetChunks() {
		found := false
		for _, i := range ch.Txs {
			if i == self {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		for _, i := range ch.Txs {
			e, in := mp.pool[byIdx[i]]
			if !in {
				continue
			}
			fee = saturatingAddInt64(fee, mp.getModifiedFeeLocked(e))
			weight += mp.clusterAdjWeightLocked(e.Tx)
		}
		return fee, weight, true
	}
	return 0, 0, false
}

// GetCluster returns the cluster containing the specified transaction.
func (mp *Mempool) GetCluster(txHash wire.Hash256) *Cluster {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.clusters.GetCluster(txHash)
}

// GetAllClusters returns all transaction clusters in the mempool.
func (mp *Mempool) GetAllClusters() []*Cluster {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.clusters.GetAllClusters()
}

// CountDistinctClusters counts how many distinct clusters contain the given transactions.
// Used for RBF validation with cluster mempool.
func (mp *Mempool) CountDistinctClusters(txids []wire.Hash256) int {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.clusters.CountDistinctClusters(txids)
}

// CheckSpend checks if an outpoint is already spent by a mempool transaction.
// Returns the spending transaction hash, or nil if not spent.
func (mp *Mempool) CheckSpend(outpoint wire.OutPoint) *wire.Hash256 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	if txHash, ok := mp.outpoints[outpoint]; ok {
		return &txHash
	}
	return nil
}

// trackPackageRemovedLocked updates the rolling minimum fee rate when a chunk
// is evicted from the mempool.  The rate is set to the removed chunk's feerate
// (in sat/kvB) if that is higher than the current floor.  Also clears
// blockSinceLastRollingFeeBump so subsequent calls to getMinFeeRateLocked
// do not decay the rate immediately.
//
// Core: txmempool.cpp:853-859 (CTxMemPool::trackPackageRemoved).
// Must be called with mu held.
func (mp *Mempool) trackPackageRemovedLocked(feeRateSatKvB float64) {
	if feeRateSatKvB > mp.rollingMinimumFeeRate {
		mp.rollingMinimumFeeRate = feeRateSatKvB
		mp.blockSinceLastRollingFeeBump = false
	}
}

// maybeEvictLocked evicts transactions while the mempool's
// DynamicMemoryUsage exceeds -maxmempool (Core TrimToSize compares
// DynamicMemoryUsage(), not the transactions' total vsize, to the limit).
// Uses cluster-based eviction: removes the lowest-feerate chunk from the worst
// cluster.  After each eviction the rolling minimum fee rate is bumped via
// trackPackageRemovedLocked so that subsequent adds must pay incremental relay
// fee above the evicted chunk's rate.
// Core: txmempool.cpp:861-911 (CTxMemPool::TrimToSize).
// Must be called with mu held.
func (mp *Mempool) maybeEvictLocked() {
	for len(mp.pool) > 0 && mp.dynamicMemoryUsageLocked() > mp.config.MaxSize {
		// Use cluster-based eviction: find the worst chunk across all clusters
		worstCluster, worstChunk := mp.clusters.GetWorstChunkForEviction()

		if worstCluster == nil || worstChunk == nil {
			// Fallback to old behavior if no clusters
			var worst *TxEntry
			worstRate := math.MaxFloat64

			for _, entry := range mp.pool {
				rate := entry.DescendantFeeRate()
				if rate < worstRate {
					worstRate = rate
					worst = entry
				}
			}

			if worst == nil {
				break
			}

			// Bump rolling minimum: feerate of removed tx + incremental relay fee.
			// Core: txmempool.cpp:876-878.
			removedRateKvB := feePerKFloor(worst.DescendantFee, worst.DescendantSize)
			mp.trackPackageRemovedLocked(float64(removedRateKvB + mp.config.IncrementalRelayFee))

			// FIX-73: TrimToSize → SIZELIMIT reason.
			mp.removeWithDescendantsLocked(worst.TxHash, MempoolRemovalReasonSizeLimit)
			continue
		}

		// Compute the feerate for the worst chunk (total fee / total vsize * 1000).
		var chunkFee int64
		var chunkSize int64
		idxToHash := make(map[int]wire.Hash256)
		for txHash, idx := range worstCluster.Transactions {
			idxToHash[idx] = txHash
		}
		for _, idx := range worstChunk.Txs {
			if txHash, ok := idxToHash[idx]; ok {
				if entry, ok := mp.pool[txHash]; ok {
					chunkFee += entry.Fee
					chunkSize += entry.Size
				}
			}
		}

		// Bump rolling minimum: chunk feerate + incremental relay fee.
		// Core: txmempool.cpp:870-878 (removed += incremental_relay_feerate;
		// trackPackageRemoved(removed)).
		// CFeeRate{fee, vsize}.GetFeePerK() is whole sat/kvB rounded down
		// (EvaluateFeeDown), and CFeeRate += adds whole sat/kvB.
		if chunkSize > 0 {
			chunkRateKvB := feePerKFloor(chunkFee, chunkSize)
			mp.trackPackageRemovedLocked(float64(chunkRateKvB + mp.config.IncrementalRelayFee))
		}

		// Remove all transactions in the worst chunk.
		// FIX-73: cluster-eviction is SIZELIMIT (Core: TrimToSize).
		for _, idx := range worstChunk.Txs {
			if txHash, ok := idxToHash[idx]; ok {
				mp.removeWithDescendantsLocked(txHash, MempoolRemovalReasonSizeLimit)
			}
		}
	}
}

// Orphan pool management

// addOrphanLocked adds a transaction to the orphan pool. fromPeer is the address
// of the peer that announced it (empty for locally-originated / RPC / reorg
// re-add); it is recorded so RemoveOrphansForPeer can evict the orphan when that
// peer disconnects (Bitcoin Core txorphanage.cpp::AddTx records m_announcers).
// Must be called with mu held.
func (mp *Mempool) addOrphanLocked(txHash wire.Hash256, tx *wire.MsgTx, missingOuts []wire.OutPoint, fromPeer string) {
	// Check if already in orphan pool
	if _, ok := mp.orphans[txHash]; ok {
		return
	}

	// Evict random orphan if pool is full
	if len(mp.orphans) >= mp.config.MaxOrphanTxs {
		mp.evictRandomOrphanLocked()
	}

	mp.orphans[txHash] = &orphanEntry{
		tx:         tx,
		txHash:     txHash,
		addedTime:  clock.Now(),
		missingOut: missingOuts,
		fromPeer:   fromPeer,
	}
}

// evictRandomOrphanLocked removes a random orphan from the pool.
// Must be called with mu held.
func (mp *Mempool) evictRandomOrphanLocked() {
	if len(mp.orphans) == 0 {
		return
	}

	// First try to evict expired orphans (older than OrphanTxExpireTime)
	expiry := clock.Now().Add(-OrphanTxExpireTime)
	for hash, orphan := range mp.orphans {
		if orphan.addedTime.Before(expiry) {
			delete(mp.orphans, hash)
			return
		}
	}

	// No expired orphans, pick a random one
	idx := rand.Intn(len(mp.orphans))
	i := 0
	for hash := range mp.orphans {
		if i == idx {
			delete(mp.orphans, hash)
			return
		}
		i++
	}
}

// processOrphansLocked checks if any orphans can now be promoted to the mempool.
// Must be called with mu held.
func (mp *Mempool) processOrphansLocked(newTxHash wire.Hash256) {
	entry, ok := mp.pool[newTxHash]
	if !ok {
		return
	}

	// Find orphans that depend on outputs of the new transaction
	var toProcess []*orphanEntry
	for _, orphan := range mp.orphans {
		for i, missing := range orphan.missingOut {
			if missing.Hash == newTxHash && int(missing.Index) < len(entry.Tx.TxOut) {
				// This missing output is now available
				orphan.missingOut = append(orphan.missingOut[:i], orphan.missingOut[i+1:]...)
				break
			}
		}
		if len(orphan.missingOut) == 0 {
			toProcess = append(toProcess, orphan)
		}
	}

	// Promote orphans that have all inputs now
	for _, orphan := range toProcess {
		delete(mp.orphans, orphan.txHash)

		// Unlock and relock to avoid deadlock during recursive AddTransaction
		mp.mu.Unlock()
		_ = mp.AddTransaction(orphan.tx) // Ignore errors, orphan might still be invalid
		mp.mu.Lock()
	}
}

// ExpireOrphans removes orphans that have been in the pool longer than
// OrphanTxExpireTime.  Matches Bitcoin Core's ORPHAN_TX_EXPIRE_TIME (20
// minutes).  Called periodically by the main loop — see the orphanExpireTicker
// goroutine in cmd/blockbrew/main.go.
func (mp *Mempool) ExpireOrphans() {
	mp.mu.Lock()
	defer mp.mu.Unlock()

	expiry := clock.Now().Add(-OrphanTxExpireTime)
	for hash, orphan := range mp.orphans {
		if orphan.addedTime.Before(expiry) {
			delete(mp.orphans, hash)
		}
	}
}

// RemoveOrphansForPeer evicts every orphan announced by the given peer address
// and returns the number removed. Called when a peer disconnects so its
// contributed orphans do not linger in the pool until natural TTL/eviction.
//
// Mirrors Bitcoin Core's TxOrphanage::EraseForPeer (txorphanage.cpp), invoked
// from net_processing.cpp::FinalizeNode on peer disconnect. blockbrew records a
// single announcer per orphan (the peer that first parked it), so erase is an
// exact fromPeer match. Locally-originated / RPC / reorg-re-added orphans carry
// fromPeer=="" and are never matched by a real peer address, so they survive.
//
// Takes the same mu as the other orphan ops (addOrphanLocked / ExpireOrphans /
// processOrphansLocked) — safe to call from any goroutine.
func (mp *Mempool) RemoveOrphansForPeer(peerAddr string) int {
	// An empty address would erase all locally-originated orphans; refuse it so
	// a missing/blank peer address can never wipe the orphan pool.
	if peerAddr == "" {
		return 0
	}

	mp.mu.Lock()
	defer mp.mu.Unlock()

	removed := 0
	for hash, orphan := range mp.orphans {
		if orphan.fromPeer == peerAddr {
			delete(mp.orphans, hash)
			removed++
		}
	}
	return removed
}

// OrphanCount returns the number of orphan transactions.
func (mp *Mempool) OrphanCount() int {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return len(mp.orphans)
}

// OrphanTxInfo is a read-only snapshot of a single orphan-pool entry, used by
// the getorphantxs RPC. It mirrors the externally-observable fields of Bitcoin
// Core's node::TxOrphanage::OrphanInfo (txorphanage.h): the orphan transaction
// plus the set of peers that announced it. blockbrew records a single announcer
// per orphan (the peer that first parked it — txorphanage.cpp::AddTx records
// m_announcers; blockbrew records one fromPeer), so Announcers has at most one
// element. AddedTime + the package-level OrphanTxExpireTime TTL let the RPC
// derive the eviction deadline (Core's ExpireOrphans / ORPHAN_TX_EXPIRE_TIME).
type OrphanTxInfo struct {
	// Tx is the orphan transaction itself.
	Tx *wire.MsgTx
	// Announcers is the set of peers that announced this orphan, as recorded by
	// AddTransactionFrom. Empty for locally-originated / RPC / reorg-re-added
	// orphans (fromPeer==""). At most one element in blockbrew (single-announcer
	// tracking), as a peer address string rather than a numeric peer id.
	Announcers []string
	// AddedTime is when the orphan was parked. AddedTime.Add(OrphanTxExpireTime)
	// is the eviction deadline driven by ExpireOrphans.
	AddedTime time.Time
}

// GetOrphanTransactions returns a snapshot of every entry currently in the
// orphan pool, for the getorphantxs RPC. Mirrors Bitcoin Core
// PeerManager::GetOrphanTransactions -> TxOrphanage::GetOrphanTransactions
// (txorphanage.cpp): enumerate the orphanage and emit one OrphanInfo per unique
// orphan with its announcer set. Order is map-iteration order (unspecified),
// matching Core's "no guaranteed order" contract for this experimental call.
func (mp *Mempool) GetOrphanTransactions() []OrphanTxInfo {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	result := make([]OrphanTxInfo, 0, len(mp.orphans))
	for _, orphan := range mp.orphans {
		var announcers []string
		if orphan.fromPeer != "" {
			announcers = []string{orphan.fromPeer}
		}
		result = append(result, OrphanTxInfo{
			Tx:         orphan.tx,
			Announcers: announcers,
			AddedTime:  orphan.addedTime,
		})
	}
	return result
}

// Block connection/disconnection

// BlockConnected / BlockDisconnected / UpdateForReorg / RemoveForReorg live in
// reorg.go (Core removeForBlock, DisconnectedBlockTransactions,
// MaybeUpdateMempoolForReorg, removeForReorg).

// Expire removes transactions that were added before cutoff, along with all of
// their in-mempool descendants.  Returns the number of transactions removed.
// Callers typically pass (time.Now() - DefaultMempoolExpiryHours * time.Hour).
//
// Core: txmempool.cpp:811-827 (CTxMemPool::Expire).
func (mp *Mempool) Expire(cutoff time.Time) int {
	mp.mu.Lock()
	defer mp.mu.Unlock()

	// Collect all entries added before cutoff.
	var toExpire []wire.Hash256
	for txHash, entry := range mp.pool {
		if entry.Time.Before(cutoff) {
			toExpire = append(toExpire, txHash)
		}
	}

	// For each expired tx, also collect its in-mempool descendants so they
	// are removed together.  Core uses CalculateDescendants here.
	visited := make(map[wire.Hash256]bool)
	stage := make([]wire.Hash256, 0)
	for _, txHash := range toExpire {
		if !visited[txHash] {
			descs := mp.collectDescendantsLocked(txHash, visited)
			stage = append(stage, descs...)
			stage = append(stage, txHash)
			visited[txHash] = true
		}
	}

	// Remove collected transactions.
	// FIX-73: Expire → EXPIRY reason.
	for _, txHash := range stage {
		mp.removeSingleTxLocked(txHash, MempoolRemovalReasonExpiry)
	}
	return len(stage)
}

// Fee estimation

// EstimateFee returns the estimated fee rate (sat/vB) for confirmation within targetBlocks.
// Uses a simple heuristic based on current mempool state.
func (mp *Mempool) EstimateFee(targetBlocks int) float64 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	if len(mp.pool) == 0 {
		// Empty mempool, return minimum fee rate
		return float64(mp.config.MinRelayFeeRate) / 1000
	}

	// Sort by fee rate
	entries := make([]*TxEntry, 0, len(mp.pool))
	for _, entry := range mp.pool {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].FeeRate > entries[j].FeeRate
	})

	// Estimate how many transactions can fit in targetBlocks blocks
	// Assume ~4MB of transactions per block (4,000,000 WU / 4 = 1,000,000 vB)
	targetVSize := int64(targetBlocks) * 1_000_000

	var cumSize int64
	for _, entry := range entries {
		cumSize += entry.Size
		if cumSize >= targetVSize {
			return entry.FeeRate
		}
	}

	// All mempool fits, return minimum fee rate
	return float64(mp.config.MinRelayFeeRate) / 1000
}

// Utility functions

// CalcMinFee calculates the minimum fee for a transaction of given vsize.
func (mp *Mempool) CalcMinFee(vsize int64) int64 {
	return (vsize * mp.config.MinRelayFeeRate + 999) / 1000 // Round up
}

// GetMinFeeRate returns the current dynamic minimum fee rate in sat/kvB.
// This accounts for mempool fullness - when the mempool is full, the minimum
// fee rate increases to the lowest-feerate transaction plus the incremental relay fee.
// This value should be broadcast to peers via feefilter (BIP133).
func (mp *Mempool) GetMinFeeRate() int64 {
	// Write lock: the read decays the rolling rate and measures
	// DynamicMemoryUsage, which may relinearize a dirty cluster.
	mp.mu.Lock()
	defer mp.mu.Unlock()
	return mp.getMinFeeRateLocked()
}

// MinRelayFeeRateKvB returns the static minimum relay fee rate in sat/kvB
// (the configured -minrelaytxfee floor). This is the Core minrelaytxfee /
// relayfee value reported by getmempoolinfo and getnetworkinfo — distinct from
// the dynamic GetMinFeeRate(), which folds in the rolling-eviction floor.
// RLock-guarded read of the immutable-after-New config field.
func (mp *Mempool) MinRelayFeeRateKvB() int64 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.config.MinRelayFeeRate
}

// IncrementalRelayFeeKvB returns the incremental relay fee rate in sat/kvB
// (Core -incrementalrelayfee). Reported by getmempoolinfo.incrementalrelayfee
// and getnetworkinfo.incrementalfee. RLock-guarded read of the config field.
func (mp *Mempool) IncrementalRelayFeeKvB() int64 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.config.IncrementalRelayFee
}

// getMinFeeRateLocked returns the current dynamic minimum fee rate in sat/kvB.
// It implements the Core rolling-fee halflife decay:
//
//  1. If no block has been connected since the last eviction
//     (blockSinceLastRollingFeeBump is false), or the rolling rate is zero,
//     return the stored rate without decay.
//  2. Otherwise, if more than 10 seconds have elapsed since the last update,
//     decay the rate by pow(2, elapsed/halflife) where halflife is:
//     - 12 h (base) when mempool is >= sizelimit/2,
//     - 6 h (halved) when mempool is between sizelimit/4 and sizelimit/2,
//     - 3 h (quartered) when mempool is < sizelimit/4.
//  3. If the decayed rate falls below incremental_relay_feerate/2, zero it.
//  4. Return max(decayed_rate, incremental_relay_feerate), but always at
//     least config.MinRelayFeeRate.
//
// Core: txmempool.cpp:829-851 (CTxMemPool::GetMinFee).
// Must be called with mp.mu held.
func (mp *Mempool) getMinFeeRateLocked() int64 {
	incrementalKvB := float64(mp.config.IncrementalRelayFee)

	// No decay while blockSinceLastRollingFeeBump is false (just evicted).
	if !mp.blockSinceLastRollingFeeBump || mp.rollingMinimumFeeRate == 0 {
		rolling := int64(math.Round(mp.rollingMinimumFeeRate))
		return max64(rolling, mp.config.MinRelayFeeRate)
	}

	now := clock.Unix()
	if now > mp.lastRollingFeeUpdate+10 {
		// Choose halflife based on current mempool fullness.
		// Core: txmempool.cpp:836-840.
		// Fullness is DynamicMemoryUsage against -maxmempool, as in Core.
		halflife := rollingFeeHalflife
		sizelimit := mp.config.MaxSize
		usage := mp.dynamicMemoryUsageLocked()
		if usage*4 < sizelimit { // < sizelimit/4
			halflife /= 4
		} else if usage*2 < sizelimit { // < sizelimit/2
			halflife /= 2
		}

		elapsed := float64(now - mp.lastRollingFeeUpdate)
		mp.rollingMinimumFeeRate = mp.rollingMinimumFeeRate / math.Pow(2.0, elapsed/halflife)
		mp.lastRollingFeeUpdate = now

		// Zero out when decayed below incremental_relay_feerate/2.
		// Core: txmempool.cpp:845-848.
		if mp.rollingMinimumFeeRate < incrementalKvB/2 {
			mp.rollingMinimumFeeRate = 0
			return mp.config.MinRelayFeeRate
		}
	}

	// Return max(rollingMinimumFeeRate, incremental_relay_feerate), but at
	// least MinRelayFeeRate.  Core: txmempool.cpp:850.
	rolling := int64(math.Round(mp.rollingMinimumFeeRate))
	incremental := int64(math.Round(incrementalKvB))
	result := rolling
	if incremental > result {
		result = incremental
	}
	if mp.config.MinRelayFeeRate > result {
		result = mp.config.MinRelayFeeRate
	}
	return result
}

// max64 returns the larger of a and b.
func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// GetMinFee returns the minimum fee required for a transaction of given vsize.
// This uses the dynamic minimum fee rate (accounting for mempool fullness).
func (mp *Mempool) GetMinFee(vsize int64) int64 {
	mp.mu.Lock()
	defer mp.mu.Unlock()

	minRate := mp.getMinFeeRateLocked()
	// Convert from sat/kvB to satoshis for this transaction size
	return (minRate * vsize + 999) / 1000 // Round up
}

// GetRawMempool returns a map of txid -> fee rate for all mempool transactions.
func (mp *Mempool) GetRawMempool() map[wire.Hash256]float64 {
	mp.mu.RLock()
	defer mp.mu.RUnlock()

	result := make(map[wire.Hash256]float64, len(mp.pool))
	for hash, entry := range mp.pool {
		result[hash] = entry.FeeRate
	}
	return result
}

// Clear removes all transactions from the mempool.
func (mp *Mempool) Clear() {
	mp.mu.Lock()
	defer mp.mu.Unlock()

	mp.pool = make(map[wire.Hash256]*TxEntry)
	mp.byWtxid = make(map[wire.Hash256]*TxEntry)
	mp.outpoints = make(map[wire.OutPoint]wire.Hash256)
	mp.orphans = make(map[wire.Hash256]*orphanEntry)
	mp.totalSize = 0
	mp.cachedInnerUsage = 0
	mp.clusters.Clear()
}

// checkRBFLocked validates whether a replacement transaction satisfies BIP125 rules.
// Must be called with mu held.
//
// Gates enforced (mirroring Bitcoin Core):
//   1. Conflicting tx (or any of its in-mempool ancestors) signals RBF.
//      Core: IsRBFOptIn → SignalsOptInRBF + ancestor walk (rbf.cpp:24-50,
//      util/rbf.cpp:9-17).
//   2. Replacement must not introduce new unconfirmed inputs.
//      Core: checkRBFNoNewUnconfirmedInputsLocked (validation.cpp, BIP-125 Rule 2).
//   3. Replacement's in-mempool ancestors must not overlap with direct conflicts
//      (replacement cannot spend an output of the tx it replaces).
//      Core: EntriesAndTxidsDisjoint (rbf.cpp:85-98, validation.cpp:1356).
//   4. Rule #5: direct conflicts span ≤ MAX_REPLACEMENT_CANDIDATES (100)
//      distinct clusters. Core: GetEntriesForConflicts (policy/rbf.cpp).
//   5. Rule #3: replacement_fees >= original_fees (rbf.cpp:109-112).
//   6. Rule #4: additional_fees >= incremental_relay_fee × replacement_vsize
//      (rbf.cpp:114-123). Uses IncrementalRelayFee (not MinRelayFeeRate).
func (mp *Mempool) checkRBFLocked(newTx *wire.MsgTx, conflicting map[wire.Hash256]bool, totalInputValue int64) error {
	// Gate 1 + Gate 2: BIP-125 Rule 1 — each conflicting tx must signal
	// opt-in RBF. A conflicting tx is considered opt-in if:
	//   (a) it directly signals (any input nSequence <= 0xfffffffd), OR
	//   (b) any of its in-mempool ancestors signals.
	// Mirrors Bitcoin Core IsRBFOptIn (rbf.cpp:24-50) which checks the tx
	// itself first, then walks mempool ancestors via CalculateMemPoolAncestors.
	//
	// SKIPPED when `-mempoolfullrbf=1` (the runtime default; matches Core's
	// DEFAULT_MEMPOOL_FULL_RBF=true since v28). Core v28+ in fact removed
	// the Rule 1 short-circuit entirely from validation.cpp::ReplacementChecks
	// — every conflict is considered replaceable. We retain the legacy
	// signaling path so operators who explicitly run `-mempoolfullrbf=0` get
	// pre-v28 behaviour without a recompile (W120 BUG-5 / FIX-68).
	if !mp.config.MempoolFullRBF {
		for txHash := range conflicting {
			entry, ok := mp.pool[txHash]
			if !ok {
				continue
			}
			if !signalsRBF(entry.Tx) {
				// Check if any in-mempool ancestor signals RBF (inherited opt-in).
				// Core rbf.cpp:39-48.
				ancestorSignals := false
				visited := make(map[wire.Hash256]bool)
				for _, ancHash := range mp.collectAncestorsLocked(txHash, visited) {
					if ancEntry, ok := mp.pool[ancHash]; ok && signalsRBF(ancEntry.Tx) {
						ancestorSignals = true
						break
					}
				}
				if !ancestorSignals {
					return fmt.Errorf("%w: tx %s does not signal RBF (neither directly nor via ancestor)",
						ErrRBFNotSignaled, txHash)
				}
			}
		}
	}

	// Gate 3: BIP-125 Rule 2 — replacement must not introduce new unconfirmed
	// inputs that were not already in the conflicting txs' ancestor set.
	// Core: checkRBFNoNewUnconfirmedInputsLocked (validation.cpp).
	if err := mp.checkRBFNoNewUnconfirmedInputsLocked(newTx, conflicting); err != nil {
		return err
	}

	// Gate 4: EntriesAndTxidsDisjoint — the replacement's in-mempool ancestors
	// must not overlap with the direct conflicts. A replacement that spends an
	// output of a tx it is trying to replace is logically inconsistent.
	// Core: rbf.cpp:85-98, called from validation.cpp:1356.
	{
		visited := make(map[wire.Hash256]bool)
		for _, in := range newTx.TxIn {
			parentHash := in.PreviousOutPoint.Hash
			if _, inMempool := mp.pool[parentHash]; !inMempool {
				continue
			}
			// Walk ancestors of the replacement tx.
			for _, ancHash := range mp.collectAncestorsLocked(parentHash, visited) {
				if conflicting[ancHash] {
					return fmt.Errorf("%w: %s spends conflicting transaction %s",
						ErrRBFAncestorConflict, newTx.TxHash(), ancHash)
				}
			}
			// Also check the direct parent itself.
			if conflicting[parentHash] {
				return fmt.Errorf("%w: %s spends conflicting transaction %s",
					ErrRBFAncestorConflict, newTx.TxHash(), parentHash)
			}
		}
	}

	// Collect all transactions that would be evicted (conflicts + their descendants).
	//
	// Sum MODIFIED fees (raw + operator prioritisetransaction delta), not raw
	// fees — matches `bitcoin-core/src/policy/rbf.cpp::PaysMoreThanConflicts`
	// which uses CTxMemPoolEntry::GetModifiedFee. Without this an operator
	// who has bumped the priority of an at-risk tx via prioritisetransaction
	// cannot raise the bar for replacement — a malicious replacement that
	// just barely beats the RAW fee would slip past Rule 3.  W120 BUG-10 /
	// FIX-72.
	var totalConflictingFee int64
	var totalEvicted int

	for txHash := range conflicting {
		entry, ok := mp.pool[txHash]
		if !ok {
			continue
		}
		totalConflictingFee += mp.getModifiedFeeLocked(entry)
		totalEvicted++

		// Include descendants in fee sum and eviction count. Each descendant's
		// modified fee participates (descendant operator deltas defend their
		// own slot the same way the conflict's delta defends C).
		visited := make(map[wire.Hash256]bool)
		descendants := mp.collectDescendantsLocked(txHash, visited)
		for _, descHash := range descendants {
			if descEntry, ok := mp.pool[descHash]; ok {
				totalConflictingFee += mp.getModifiedFeeLocked(descEntry)
				totalEvicted++
			}
		}
	}

	// Gate 5: Rule #5 — the direct conflicts must span at most
	// MAX_REPLACEMENT_CANDIDATES (100) distinct clusters. Mirrors Core 31
	// GetEntriesForConflicts (policy/rbf.cpp), which counts
	// GetUniqueClusterCount(iters_conflicting). The number of evicted
	// transactions is not limited here: the cluster count limit already
	// bounds each cluster, so five conflicting clusters of 21 transactions
	// each are one replacement Core accepts.
	if n := mp.conflictingClusterCountLocked(conflicting); n > MaxRBFReplacedTxs {
		return &RBFRejectError{
			Reason: "too many potential replacements",
			Detail: fmt.Sprintf("rejecting replacement %s; too many conflicting clusters (%d > %d)",
				newTx.TxHash(), n, MaxRBFReplacedTxs),
			Err: ErrRBFTooManyConflicts,
		}
	}

	// Calculate new transaction fee.
	var totalOutputValue int64
	for _, out := range newTx.TxOut {
		totalOutputValue += out.Value
	}
	newFee := totalInputValue - totalOutputValue

	// Gate 6a: BIP-125 Rule #3 — replacement_fees >= original_modified_fees.
	// Core: rbf.cpp:109-112 — "using modified fees rather than just fees".
	// Note: equal fees must PASS Rule 3 (the fee bump to cover relay is
	// enforced by Rule 4 below). Pre-fix blockbrew used `<=` which
	// incorrectly rejected equal-fee replacements; pre-FIX-72 it also used
	// raw conflict fees instead of modified fees (W120 BUG-10).
	if newFee < totalConflictingFee {
		return &RBFRejectError{
			Reason: "insufficient fee",
			Detail: fmt.Sprintf("rejecting replacement %s, less fees than conflicting txs; %s < %s",
				newTx.TxHash(), formatMoney(newFee), formatMoney(totalConflictingFee)),
			Err: ErrRBFInsufficientFee,
		}
	}

	// Gate 6b: BIP-125 Rule #4 — additional_fees >= incremental_relay_fee × vsize.
	// Core: rbf.cpp:114-123. Uses IncrementalRelayFee (separate from
	// MinRelayFeeRate). Pre-fix blockbrew used MinRelayFeeRate here.
	weight := consensus.CalcTxWeight(newTx)
	newVSize := (weight + 3) / 4
	minFeeBump := (newVSize * mp.config.IncrementalRelayFee + 999) / 1000
	if newFee-totalConflictingFee < minFeeBump {
		return &RBFRejectError{
			Reason: "insufficient fee",
			Detail: fmt.Sprintf("rejecting replacement %s, not enough additional fees to relay; %s < %s",
				newTx.TxHash(), formatMoney(newFee-totalConflictingFee), formatMoney(minFeeBump)),
			Err: ErrRBFInsufficientFee,
		}
	}

	// Gate 7: ImprovesFeerateDiagram — the replacement must strictly improve
	// the mempool feerate diagram at every chunk boundary.
	// Core: rbf.cpp::ImprovesFeerateDiagram (Core 27+, cluster-mempool).
	// Build the full evicted set (conflicts + all descendants) to pass to the
	// diagram checker.
	evictedFull := make(map[wire.Hash256]bool, totalEvicted)
	for txHash := range conflicting {
		evictedFull[txHash] = true
		visited := make(map[wire.Hash256]bool)
		for _, descHash := range mp.collectDescendantsLocked(txHash, visited) {
			evictedFull[descHash] = true
		}
	}
	// Core runs CheckMemPoolPolicyLimits before the diagram
	// (validation.cpp ReplacementChecks): the cluster the replacement would
	// sit in, with the evictions applied, must stay within both limits.
	// ProspectiveCluster counts only the component the replacement
	// re-anchors to; a survivor the eviction cuts off is its own cluster.
	if err := mp.clusters.CheckLimits(mp.clusterAdjWeightLocked(newTx), mp.mempoolParentsLocked(newTx), evictedFull); err != nil {
		return err
	}
	if err := mp.checkRBFImprovesFeerateDiagramLocked(newTx, evictedFull, newFee, int64(newVSize)); err != nil {
		// Core ReplacementChecks: state.Invalid(TX_RECONSIDERABLE,
		// "replacement-failed", <ImprovesFeerateDiagram message>).
		if errors.Is(err, ErrRBFFeerateDiagram) {
			return &RBFRejectError{Reason: "replacement-failed", Detail: ErrRBFFeerateDiagram.Error(), Err: ErrRBFFeerateDiagram}
		}
		return err
	}

	return nil
}

// RBFRejectError is a refusal in Core's TxValidationState shape: Reason is
// the reject reason ("insufficient fee", "too many potential replacements",
// "replacement-failed", and also "bad-txns-premature-spend-of-coinbase" for an
// immature coinbase spend) and Detail the debug message. Err is the sentinel
// (ErrRBF*, ErrImmatureCoinbaseSpend), so errors.Is keeps matching it.
type RBFRejectError struct {
	Reason string
	Detail string
	Err    error
}

// Error renders Core's TxValidationState::ToString(): "reason, detail".
func (e *RBFRejectError) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ", " + e.Detail
}

func (e *RBFRejectError) Unwrap() error { return e.Err }

// conflictingClusterCountLocked is Core's GetUniqueClusterCount over the
// direct conflicts: the number of distinct clusters they belong to. A
// conflict the cluster manager does not know is its own cluster.
func (mp *Mempool) conflictingClusterCountLocked(conflicting map[wire.Hash256]bool) int {
	clusters := make(map[uint64]bool, len(conflicting))
	loose := 0
	for txHash := range conflicting {
		if _, ok := mp.pool[txHash]; !ok {
			continue
		}
		if id, ok := mp.clusters.txToCluster[txHash]; ok {
			clusters[id] = true
		} else {
			loose++
		}
	}
	return len(clusters) + loose
}

// formatMoney is Core's FormatMoney (util/moneystr.cpp): satoshis as BTC
// with trailing zeros trimmed down to two decimals.
func formatMoney(sats int64) string {
	neg := sats < 0
	if neg {
		sats = -sats
	}
	s := fmt.Sprintf("%d.%08d", sats/100_000_000, sats%100_000_000)
	for len(s) > 0 && s[len(s)-1] == '0' && s[len(s)-3] != '.' {
		s = s[:len(s)-1]
	}
	if neg {
		s = "-" + s
	}
	return s
}

// TestReplacement is the read-only, NON-mutating dry-run analogue of the
// conflict-handling branch in AddTransaction. It answers the question
// "if this tx were submitted, would it conflict with the mempool, and if so
// would BIP-125/full-RBF replacement be allowed?" WITHOUT inserting the tx or
// evicting anything.
//
// It exists so the `testmempoolaccept` RPC can surface the exact same
// RBF reject reasons that `sendrawtransaction` (which goes through
// AddTransaction → checkRBFLocked) produces. Before this method,
// testmempoolaccept reimplemented a thin subset of the policy gate that never
// looked at mempool conflicts, so a replacement that violates BIP-125 Rule 3
// or Rule 4 was falsely reported as `allowed: true` (a divergence from Bitcoin
// Core, whose testmempoolaccept runs the full MemPoolAccept including
// ReplacementChecks — validation.cpp:1290-1380).
//
// Return contract:
//   - (false, nil)        the tx does NOT conflict with any mempool tx — caller
//                         proceeds with its normal accept path (no RBF involved).
//   - (true,  nil)        the tx conflicts AND the replacement is permitted
//                         (Rules 1-5 + feerate-diagram all pass) — caller may
//                         report allowed.
//   - (true,  err)        the tx conflicts but the replacement is NOT permitted;
//                         err is the SAME Core-shaped error checkRBFLocked
//                         returns (ErrRBFInsufficientFee, ErrRBFNotSignaled,
//                         ErrRBFTooManyConflicts, …) so the caller can classify
//                         the reject-reason exactly as the submission path does.
//
// Inputs that are missing from both the UTXO set and the mempool are reported
// via ErrMissingInputs so the caller can fall back to its own missing-inputs
// handling (Core: TX_MISSING_INPUTS). This mirrors the AddTransaction guard
// that refuses RBF when any input is unresolved (mempool.go:1167-1172).
func (mp *Mempool) TestReplacement(tx *wire.MsgTx) (conflicts bool, err error) {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	return mp.testReplacementLocked(tx, nil)
}

// testReplacementLocked is TestReplacement's body. extra, when non-nil, is
// one more mempool transaction to treat as a direct conflict (a TRUC sibling
// offered for eviction). Must be called with mu held.
func (mp *Mempool) testReplacementLocked(tx *wire.MsgTx, extra *wire.Hash256) (conflicts bool, err error) {
	var conflictingTxs map[wire.Hash256]bool
	if extra != nil {
		conflictingTxs = map[wire.Hash256]bool{*extra: true}
	}
	var totalInputValue int64
	var missingInputs int

	for _, in := range tx.TxIn {
		if existingTxHash, ok := mp.outpoints[in.PreviousOutPoint]; ok {
			if conflictingTxs == nil {
				conflictingTxs = make(map[wire.Hash256]bool)
			}
			conflictingTxs[existingTxHash] = true
		}
		utxo := mp.lookupOutputLocked(in.PreviousOutPoint)
		if utxo == nil {
			missingInputs++
		} else {
			totalInputValue += utxo.Amount
		}
	}

	if len(conflictingTxs) == 0 {
		// No mempool conflict — nothing for RBF to decide.
		return false, nil
	}

	if missingInputs > 0 {
		// Cannot evaluate RBF with unresolved inputs (mirrors the
		// AddTransaction guard at mempool.go:1167). Caller falls back to its
		// own missing-inputs handling.
		return true, fmt.Errorf("%w: %d inputs unresolved", ErrMissingInputs, missingInputs)
	}

	// Run the identical Rule 1-5 + feerate-diagram gate the submission path
	// uses. checkRBFLocked is purely a read over mp.pool / mp.outpoints and
	// returns an error on any rule violation; it performs no eviction or
	// insertion, so it is safe under the read lock.
	if rbfErr := mp.checkRBFLocked(tx, conflictingTxs, totalInputValue); rbfErr != nil {
		return true, rbfErr
	}
	return true, nil
}

// signalsRBF returns true if the transaction signals BIP125 replaceability.
//
// A transaction opts in to RBF iff at least one input has
// nSequence <= MAX_BIP125_RBF_SEQUENCE (0xfffffffd, SEQUENCE_FINAL−2).
// Mirrors `bitcoin-core/src/util/rbf.cpp::SignalsOptInRBF`.
//
// Crucially this is NOT `< SEQUENCE_FINAL`: nSequence == 0xfffffffe
// (the anti-fee-snipe value used by many wallets that have no RBF
// intent) must be treated as non-signaling.
func signalsRBF(tx *wire.MsgTx) bool {
	for _, in := range tx.TxIn {
		if in.Sequence <= MaxBIP125RBFSequence {
			return true
		}
	}
	return false
}

// SignalsRBFForRPC is the exported wrapper around `signalsRBF`. The RPC
// layer needs to render the BIP-125 replaceable bit on objects (mempool
// entries, wallet transactions) without acquiring the mempool lock for an
// ancestor walk — e.g. when the tx in question is NOT in our mempool. This
// returns only the direct-signaling bit; callers that need the BIP-125
// "tx OR any unconfirmed ancestor" semantics should use
// `Mempool.SignalsBIP125Replaceable` instead.
//
// Mirrors Bitcoin Core's `bitcoin-core/src/util/rbf.cpp::SignalsOptInRBF`
// (the per-tx form, distinct from `policy/rbf.cpp::IsRBFOptIn` which walks
// ancestors). Renamed to ForRPC to make the intentional looseness obvious
// at call sites.
func SignalsRBFForRPC(tx *wire.MsgTx) bool {
	return signalsRBF(tx)
}

// InjectTestEntry inserts a TxEntry into the mempool's pool map without
// running validation. EXPORTED FOR TEST USE ONLY by the RPC package's
// `bip125-replaceable` field rendering test (which needs an in-pool entry
// without driving the full AcceptToMemoryPool path; the cross-package test
// has no access to the unexported `addPoolEntry` test helper).
//
// Do NOT call from production code. Wires outpoints and bumps the
// totalSize counter to keep mempool invariants minimally satisfied.
func InjectTestEntry(mp *Mempool, entry *TxEntry) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.pool[entry.TxHash] = entry
	mp.noteEntryAddedLocked(entry)
	for _, in := range entry.Tx.TxIn {
		mp.outpoints[in.PreviousOutPoint] = entry.TxHash
	}
	mp.totalSize += entry.Size
}

// checkRBFNoNewUnconfirmedInputsLocked enforces BIP-125 Rule 2: every
// mempool-resident parent of the replacement transaction must either be
// one of the directly-conflicting txs, or a mempool ancestor of one of
// those conflicts. Confirmed (UTXO-set) inputs are always allowed. Must
// be called with mu held.
func (mp *Mempool) checkRBFNoNewUnconfirmedInputsLocked(
	newTx *wire.MsgTx,
	conflicting map[wire.Hash256]bool,
) error {
	// Build the closure: { conflict txids } ∪ { ancestors of each conflict }.
	allowed := make(map[wire.Hash256]bool, len(conflicting)*4)
	for cHash := range conflicting {
		allowed[cHash] = true
		visited := make(map[wire.Hash256]bool)
		for _, anc := range mp.collectAncestorsLocked(cHash, visited) {
			allowed[anc] = true
		}
	}

	// Any input whose previous-output hash is in the mempool but NOT in
	// the allowed closure is a "new unconfirmed input". Inputs that
	// reference confirmed UTXOs (i.e., outpoints not in mp.pool) are fine.
	for _, in := range newTx.TxIn {
		parentHash := in.PreviousOutPoint.Hash
		if _, inMempool := mp.pool[parentHash]; !inMempool {
			continue
		}
		if !allowed[parentHash] {
			return fmt.Errorf("%w: input %s:%d references unconfirmed parent %s "+
				"that is not a conflict or conflict-ancestor",
				ErrRBFNewUnconfirmedInput,
				parentHash, in.PreviousOutPoint.Index, parentHash)
		}
	}
	return nil
}

// checkRBFImprovesFeerateDiagramLocked checks that the replacement transaction
// strictly improves the mempool feerate diagram, mirroring Bitcoin Core's
// ImprovesFeerateDiagram / CalculateChunksForRBF (rbf.cpp, Core 27+).
//
// Algorithmic choice: "simulated cluster replacement"
//   - We build a *temporary* in-memory DepGraph for each affected cluster
//     (those containing a direct conflict or a descendant of a conflict).
//   - The "before" diagram is the FeerateDiagram produced by the existing
//     cluster chunks.
//   - The "after" diagram is produced by removing all evicted transactions
//     (conflicts + their descendants) and adding the replacement with its
//     computed fee/vsize, inheriting the in-cluster parents it retains.
//   - We require after.Compare(before) == 1, i.e. strictly better.
//
// This is equivalent to Core's CalculateChunksForRBF which does the same
// simulation via CTxMemPool::ChangeSet::AddedTxInfo / removed set.
//
// Must be called with mp.mu held (read or write).
func (mp *Mempool) checkRBFImprovesFeerateDiagramLocked(
	newTx *wire.MsgTx,
	evicted map[wire.Hash256]bool, // conflicts + all their descendants
	newFee int64,
	newVSize int64,
) error {
	// Collect the distinct set of clusters that are affected.
	affectedClusters := make(map[uint64]*Cluster)
	for txHash := range evicted {
		if c := mp.clusters.GetCluster(txHash); c != nil {
			affectedClusters[c.ID] = c
		}
	}

	// If no clusters are tracked (e.g. empty or single-tx mempool with no
	// cluster manager data), skip the diagram check — we cannot compute it.
	if len(affectedClusters) == 0 {
		return nil
	}

	// The replacement joins the clusters of its surviving in-mempool parents
	// (merging them if there are several). With no surviving parent it is a
	// cluster of its own. Core's CalculateChunksForRBF compares the old
	// chunks of every affected cluster with the new chunks of the clusters
	// the staged change produces, so the replacement is always on the new
	// side. Before this, a replacement conflicting with more than one
	// cluster and spending only confirmed coins was left out of the "after"
	// diagram, and could never improve it.
	// Within a joined cluster only the component the replacement's parents
	// sit in after the eviction merges with it (the same component
	// ProspectiveCluster counts); the rest becomes clusters of their own.
	joined := make(map[uint64][]int)
	for _, in := range newTx.TxIn {
		parent := in.PreviousOutPoint.Hash
		if _, inPool := mp.pool[parent]; !inPool || evicted[parent] {
			continue
		}
		if c := mp.clusters.GetCluster(parent); c != nil {
			if _, ok := affectedClusters[c.ID]; ok {
				seeds := joined[c.ID]
				if idx, ok := c.Transactions[parent]; ok {
					seeds = append(seeds, idx)
				}
				joined[c.ID] = seeds
			}
		}
	}

	// Concatenate the chunks of all affected clusters into one before and
	// one after diagram, each sorted in descending feerate order below.
	var beforeChunks, afterChunks []Chunk

	newSim := NewDepGraph()
	newSimIdx := make(map[wire.Hash256]int)
	for _, cluster := range affectedClusters {
		beforeChunks = append(beforeChunks, cluster.GetChunks()...)
		var anchored BitSet
		if seeds, ok := joined[cluster.ID]; ok {
			survivors, _ := mp.clusters.survivingPositions(cluster, evicted)
			// With no resolvable seed take every survivor, as
			// ProspectiveCluster does.
			anchored = survivors
			if len(seeds) > 0 {
				anchored = cluster.DepGraph.ComponentAfterRemoval(survivors, seeds)
			}
			// The caller's CheckLimits bounds this component, with every
			// other one merged in, by MaxClusterCount, so newSim stays
			// within its BitSet.
			mp.addSurvivorsToSimLocked(cluster, func(h wire.Hash256, idx int) bool {
				return anchored.Has(idx)
			}, newSim, newSimIdx)
		}
		sim := NewDepGraph()
		simIdx := make(map[wire.Hash256]int)
		mp.addSurvivorsToSimLocked(cluster, func(h wire.Hash256, idx int) bool {
			return !evicted[h] && !anchored.Has(idx)
		}, sim, simIdx)
		if len(simIdx) > 0 {
			afterChunks = append(afterChunks, simChunks(cluster.ID, sim, simIdx)...)
		}
	}

	newFR := FeeFrac{Fee: newFee, Size: int32(newVSize)}
	if len(joined) == 0 {
		afterChunks = append(afterChunks, Chunk{FeeRate: newFR})
	} else {
		idx := newSim.AddTransaction(newFR)
		var parentSet BitSet
		for _, in := range newTx.TxIn {
			if pIdx, ok := newSimIdx[in.PreviousOutPoint.Hash]; ok {
				parentSet.Set(pIdx)
			}
		}
		if parentSet.Any() {
			newSim.AddDependencies(parentSet, idx)
		}
		afterChunks = append(afterChunks, simChunks(0, newSim, newSimIdx)...)
	}

	// Sort both chunk slices in descending feerate order so the combined
	// feerate diagram is well-formed (monotonically non-increasing feerate).
	sortChunksDesc(beforeChunks)
	sortChunksDesc(afterChunks)

	before := NewFeerateDiagram(beforeChunks)
	after := NewFeerateDiagram(afterChunks)

	if after.Compare(before) != 1 {
		return ErrRBFFeerateDiagram
	}
	return nil
}

// addSurvivorsToSimLocked adds the members of cluster that keep reports
// true for (by txid and cluster position) to sim, parents before children
// (the cluster's linearization is topological), with their in-pool
// spending edges.
func (mp *Mempool) addSurvivorsToSimLocked(cluster *Cluster, keep func(wire.Hash256, int) bool, sim *DepGraph, simIdx map[wire.Hash256]int) {
	byIdx := make(map[int]wire.Hash256, len(cluster.Transactions))
	for h, idx := range cluster.Transactions {
		byIdx[idx] = h
	}
	for _, origIdx := range cluster.GetLinearization() {
		txHash, ok := byIdx[origIdx]
		if !ok || !keep(txHash, origIdx) {
			continue
		}
		idx := sim.AddTransaction(cluster.DepGraph.FeeRate(origIdx))
		simIdx[txHash] = idx
		var parentSet BitSet
		for _, in := range mp.pool[txHash].Tx.TxIn {
			if pIdx, ok := simIdx[in.PreviousOutPoint.Hash]; ok {
				parentSet.Set(pIdx)
			}
		}
		if parentSet.Any() {
			sim.AddDependencies(parentSet, idx)
		}
	}
}

// simChunks chunks a simulated graph with the same linearization the live
// clusters use.
func simChunks(id uint64, sim *DepGraph, simIdx map[wire.Hash256]int) []Chunk {
	c := &Cluster{
		ID:           id,
		Transactions: make(map[wire.Hash256]int, len(simIdx)),
		DepGraph:     sim,
		dirty:        true,
	}
	for h, idx := range simIdx {
		c.Transactions[h] = idx
	}
	return c.GetChunks()
}

// sortChunksDesc sorts chunks in descending feerate order (highest feerate first).
func sortChunksDesc(chunks []Chunk) {
	sort.Slice(chunks, func(i, j int) bool {
		return chunks[i].FeeRate.Compare(chunks[j].FeeRate) > 0
	})
}

// Ensure Mempool implements consensus.UTXOView
var _ consensus.UTXOView = (*Mempool)(nil)

// TxSerializeSize returns the serialized size of a transaction without witness.
func txSerializeSize(tx *wire.MsgTx) int64 {
	var buf bytes.Buffer
	_ = tx.SerializeNoWitness(&buf)
	return int64(buf.Len())
}

// ============================================================================
// Package Validation
// ============================================================================

// IsTopoSortedPackage checks if the package is topologically sorted
// (parents appear before children).
func IsTopoSortedPackage(txns []*wire.MsgTx) bool {
	// Build a set of txids that appear later in the package
	laterTxids := make(map[wire.Hash256]bool)
	for i := len(txns) - 1; i >= 0; i-- {
		txid := txns[i].TxHash()
		// Check that no input spends a transaction that appears later
		for _, in := range txns[i].TxIn {
			if laterTxids[in.PreviousOutPoint.Hash] {
				return false
			}
		}
		laterTxids[txid] = true
	}
	return true
}

// IsConsistentPackage checks that no transactions in the package conflict
// (no duplicate txids, no inputs spending the same prevout).
func IsConsistentPackage(txns []*wire.MsgTx) bool {
	txids := make(map[wire.Hash256]bool)
	spentOutpoints := make(map[wire.OutPoint]bool)

	for _, tx := range txns {
		txid := tx.TxHash()

		// Core policy/packages.cpp:52-57: consistency is judged on inputs, so a
		// tx with no inputs cannot be judged and the package is rejected outright
		// (unconfirmed txs are never allowed to have an empty vin anyway).
		if len(tx.TxIn) == 0 {
			return false
		}

		// Check for duplicate txids
		if txids[txid] {
			return false
		}
		txids[txid] = true

		// Check for conflicting inputs
		for _, in := range tx.TxIn {
			if spentOutpoints[in.PreviousOutPoint] {
				return false
			}
			spentOutpoints[in.PreviousOutPoint] = true
		}
	}
	return true
}

// IsChildWithParents checks if the package is a valid child-with-unconfirmed-parents
// topology: all transactions except the last (child) must be direct parents of the child.
func IsChildWithParents(txns []*wire.MsgTx) bool {
	if len(txns) < 2 {
		return false
	}

	// The last transaction is the child
	child := txns[len(txns)-1]

	// Collect all txids the child references as inputs
	childInputTxids := make(map[wire.Hash256]bool)
	for _, in := range child.TxIn {
		childInputTxids[in.PreviousOutPoint.Hash] = true
	}

	// All parent transactions must be referenced by the child
	for i := 0; i < len(txns)-1; i++ {
		parentTxid := txns[i].TxHash()
		if !childInputTxids[parentTxid] {
			return false
		}
	}

	return true
}

// IsChildWithParentsTree is a stricter check: child-with-parents where
// parents don't depend on each other (tree structure, no inter-parent deps).
func IsChildWithParentsTree(txns []*wire.MsgTx) bool {
	if !IsChildWithParents(txns) {
		return false
	}

	// Check that no parent spends another parent's output
	parentTxids := make(map[wire.Hash256]bool)
	for i := 0; i < len(txns)-1; i++ {
		parentTxids[txns[i].TxHash()] = true
	}

	for i := 0; i < len(txns)-1; i++ {
		for _, in := range txns[i].TxIn {
			if parentTxids[in.PreviousOutPoint.Hash] {
				return false
			}
		}
	}

	return true
}

// CheckPackage performs context-free package validation.
func CheckPackage(txns []*wire.MsgTx) error {
	if len(txns) == 0 {
		return ErrPackageEmpty
	}

	if len(txns) > MaxPackageCount {
		return ErrPackageTooManyTxs
	}

	// Check total weight (only for multi-tx packages)
	if len(txns) > 1 {
		var totalWeight int64
		for _, tx := range txns {
			totalWeight += consensus.CalcTxWeight(tx)
		}
		if totalWeight > MaxPackageWeight {
			return ErrPackageTooLarge
		}
	}

	// Check for duplicates (via txid set)
	txids := make(map[wire.Hash256]bool)
	for _, tx := range txns {
		txid := tx.TxHash()
		if txids[txid] {
			return ErrPackageDuplicateTx
		}
		txids[txid] = true
	}

	// Check topological sorting
	if !IsTopoSortedPackage(txns) {
		return ErrPackageNotSorted
	}

	// Check for internal conflicts
	if !IsConsistentPackage(txns) {
		return ErrPackageConflict
	}

	return nil
}

// AcceptPackage validates and accepts a package of related transactions.
// The package must be in child-with-unconfirmed-parents topology.
// Returns detailed results for each transaction.
func (mp *Mempool) AcceptPackage(txns []*wire.MsgTx) (*PackageResult, error) {
	// Gate 6: see AddTransactionFrom.
	if consensus.IsAborted() {
		return nil, consensus.ErrNodeAborted
	}
	result := &PackageResult{
		TxResults: make(map[wire.Hash256]*TxAcceptResult),
	}

	// Context-free validation
	if err := CheckPackage(txns); err != nil {
		result.PackageError = err
		return result, err
	}

	// For multi-tx packages, verify child-with-parents topology
	if len(txns) > 1 && !IsChildWithParentsTree(txns) {
		result.PackageError = ErrPackageNotChildWithParents
		return result, ErrPackageNotChildWithParents
	}

	// Single-tx package is trivially valid topology
	if len(txns) == 1 {
		return mp.acceptSingleTxPackage(txns[0], result)
	}

	return mp.acceptMultiTxPackage(txns, result)
}

// acceptSingleTxPackage handles a single-transaction "package".
func (mp *Mempool) acceptSingleTxPackage(tx *wire.MsgTx, result *PackageResult) (*PackageResult, error) {
	txid := tx.TxHash()
	wtxid := tx.WTxHash()

	txResult := &TxAcceptResult{
		TxID:  txid,
		WTxID: wtxid,
	}
	result.TxResults[wtxid] = txResult

	// Check if already in mempool
	if mp.HasTransaction(txid) {
		txResult.AlreadyInMempool = true
		txResult.Accepted = true
		entry := mp.GetEntry(txid)
		if entry != nil {
			txResult.Fee = entry.Fee
			txResult.VSize = entry.Size
		}
		return result, nil
	}

	// FIX-73 (W120 BUG-9): REPLACED evictions surface in submitpackage /
	// sendrawtransaction responses as `replaced-transactions`; wallet
	// front-ends key off this list to mark their own pending txs as replaced
	// rather than abandoned. They are collected per call through
	// acceptOpts.replaced (Core Workspace::m_replaced_transactions). The
	// shared OnTxEvicted subscriber is left alone: swapping it here without
	// mu let overlapping calls (two peers' pkgtxns, or a peer and
	// submitpackage) restore out of order and leave a finished call's
	// wrapper installed for good.
	if err := mp.addTransactionOpts(tx, "", acceptOpts{replaced: &result.ReplacedTxs}); err != nil {
		txResult.Error = err
		result.PackageError = err
		result.PackageMsg = PackageMsgTxFailed
		return result, err
	}

	// Transaction accepted
	txResult.Accepted = true
	entry := mp.GetEntry(txid)
	if entry != nil {
		txResult.setAccepted(entry.Fee, entry.Size, entry.Fee, entry.Size, []wire.Hash256{wtxid})
		result.PackageFeerate = entry.FeeRate
	} else {
		txResult.EffectiveIncludes = []wire.Hash256{wtxid}
	}

	return result, nil
}

// acceptMultiTxPackage handles multi-transaction package acceptance, in the
// order Core's MemPoolAccept::AcceptPackage uses (validation.cpp:1622-1771):
//
//  1. A member already in the mempool is reported as such and takes no
//     further part; its fee is never counted again.
//  2. Every other member is first tried on its own. One that is valid alone
//     enters the mempool now and is reported with its own feerate.
//  3. One that failed only for its feerate or for missing inputs (its parent
//     is an earlier member that is itself deferred) is retried with the other
//     deferred members as a subpackage. Any other failure ends the package
//     ("transaction failed"); the members already accepted stay.
//  4. The subpackage's feerate is Σ fee / Σ vsize over exactly its members,
//     checked against min relay / mempool min fee (acceptSubpackageLocked).
func (mp *Mempool) acceptMultiTxPackage(txns []*wire.MsgTx, result *PackageResult) (*PackageResult, error) {
	mp.mu.Lock()
	defer mp.mu.Unlock()

	// FIX-73 (W120 BUG-9): REPLACED evictions are collected per call into
	// result.ReplacedTxs (SubmitPackageResult.ReplacedTransactions) through
	// acceptOpts.replaced and acceptSubpackageLocked, as in
	// acceptSingleTxPackage; the shared OnTxEvicted subscriber is not touched.

	var deferred []*wire.MsgTx
	var quitErr error
	for _, tx := range txns {
		txid := tx.TxHash()
		wtxid := tx.WTxHash()
		txResult := &TxAcceptResult{TxID: txid, WTxID: wtxid}
		result.TxResults[wtxid] = txResult

		// Already in the mempool (Core MempoolTx / MempoolTxDifferentWitness):
		// no effective feerate, because it is unknown whether a package
		// feerate was used when it was submitted.
		if entry, ok := mp.pool[txid]; ok {
			txResult.AlreadyInMempool = true
			txResult.Accepted = true
			txResult.Fee = entry.Fee
			txResult.VSize = (mp.clusterAdjWeightLocked(tx) + consensus.WitnessScaleFactor - 1) / consensus.WitnessScaleFactor
			continue
		}

		var out acceptOut
		err := mp.acceptLocked(tx, "", acceptOpts{inPackage: true, out: &out, replaced: &result.ReplacedTxs})
		if err == nil {
			txResult.setAccepted(out.fee, out.adjVSize, out.fee, out.adjVSize, []wire.Hash256{wtxid})
			continue
		}
		txResult.Error = mp.packageTxErrorLocked(tx, err)
		if isReconsiderablePackageError(err) {
			deferred = append(deferred, tx)
			continue
		}
		// Not fixable by a fee-bumping child: the package cannot succeed,
		// but keep trying the remaining members on their own (Core
		// quit_early, validation.cpp:1697-1711).
		if quitErr == nil {
			quitErr = fmt.Errorf("transaction %s failed: %w", txid, err)
		}
	}

	var err error
	switch {
	case quitErr != nil:
		err = quitErr
	case len(deferred) == 1:
		// A one-member subpackage is a plain single accept (Core
		// AcceptSubPackage, validation.cpp:1601-1611).
		tx := deferred[0]
		txResult := result.TxResults[tx.WTxHash()]
		var out acceptOut
		if aerr := mp.acceptLocked(tx, "", acceptOpts{inPackage: true, out: &out, replaced: &result.ReplacedTxs}); aerr != nil {
			txResult.Error = mp.packageTxErrorLocked(tx, aerr)
			err = fmt.Errorf("transaction %s failed: %w", tx.TxHash(), aerr)
		} else {
			txResult.setAccepted(out.fee, out.adjVSize, out.fee, out.adjVSize, []wire.Hash256{tx.WTxHash()})
		}
	case len(deferred) > 1:
		err = mp.acceptSubpackageLocked(deferred, result)
	}

	// Core LimitMempoolSize once, after the package (validation.cpp:1731). A
	// member it evicts is reported "mempool full".
	mp.maybeEvictLocked()
	for _, tx := range txns {
		txResult := result.TxResults[tx.WTxHash()]
		if txResult.Accepted && !txResult.AlreadyInMempool {
			if _, ok := mp.pool[tx.TxHash()]; !ok {
				txResult.Accepted = false
				txResult.Error = ErrMempoolFull
				if err == nil {
					err = fmt.Errorf("transaction %s failed: %w", tx.TxHash(), ErrMempoolFull)
				}
			}
		}
	}

	if err != nil {
		if result.PackageMsg == "" {
			result.PackageMsg = PackageMsgTxFailed
		}
		result.PackageError = err
		return result, err
	}
	return result, nil
}

// PackageMsgTxFailed is Core's package_msg for a package that failed because
// of one of its transactions (PackageValidationResult::PCKG_TX).
const PackageMsgTxFailed = "transaction failed"

// setAccepted records a member that is in (or, under test accept, would enter)
// the mempool. effFee / effVSize are the fee and vsize its effective feerate is
// computed from: its own, or its subpackage's.
func (r *TxAcceptResult) setAccepted(fee, vsize, effFee, effVSize int64, includes []wire.Hash256) {
	r.Accepted = true
	r.Error = nil
	r.Fee = fee
	r.VSize = vsize
	r.EffectiveFee = effFee
	r.EffectiveVSize = effVSize
	r.EffectiveFeerate = float64(effFee) / float64(effVSize)
	r.EffectiveIncludes = includes
}

// acceptSubpackageLocked is Core's AcceptMultipleTransactionsInternal for the
// deferred members of a package (validation.cpp:1432-1564): validate every
// member against the mempool plus the earlier members' outputs, check the
// subpackage feerate, then add them in order. Nothing is added unless every
// member passes. Must be called with mu held.
func (mp *Mempool) acceptSubpackageLocked(sub []*wire.MsgTx, result *PackageResult) error {
	fees := make([]int64, len(sub))
	vsizes := make([]int64, len(sub))    // serialized, for the mempool entry
	adjVSizes := make([]int64, len(sub)) // sigop-adjusted, for feerates and results
	wtxids := make([]wire.Hash256, len(sub))
	var totalFee, totalVSize int64

	mp.pkgView = make(map[wire.Hash256]*wire.MsgTx, len(sub))
	defer func() { mp.pkgView = nil }()

	for i, tx := range sub {
		txid := tx.TxHash()
		wtxid := tx.WTxHash()
		txResult := result.TxResults[wtxid]

		var out acceptOut
		if err := mp.acceptLocked(tx, "", acceptOpts{inPackage: true, testOnly: true, skipFeeFloor: true, packageRBF: true, out: &out}); err != nil {
			txResult.Error = mp.packageTxErrorLocked(tx, err)
			return fmt.Errorf("transaction %s failed validation: %w", txid, err)
		}
		mp.pkgView[txid] = tx
		fees[i], vsizes[i], adjVSizes[i], wtxids[i] = out.fee, out.vsize, out.adjVSize, wtxid
		totalFee += out.fee
		totalVSize += out.adjVSize
	}

	// BIP-431 PackageTRUCChecks over every member, with the full package as
	// context, BEFORE any member is added or any conflict evicted (Core
	// validation.cpp:1479-1486). Run after a member was inserted, its
	// in-package parent would also be found in the pool and counted twice.
	for i, tx := range sub {
		if err := mp.packageTRUCChecks(tx, mp.trucSigopVsize(tx), sub, i); err != nil {
			result.TxResults[wtxids[i]].Error = err
			result.PackageMsg = "TRUC-violation, " + err.Error()
			return fmt.Errorf("transaction %s failed TRUC package check: %w", tx.TxHash(), err)
		}
	}

	result.PackageFeerate = float64(totalFee) / float64(totalVSize)
	if err := mp.checkFeeRateLocked(totalVSize, totalFee); err != nil {
		// Core reports the fee failure on the last member only; the others
		// keep their individual results (validation.cpp:1510).
		result.TxResults[wtxids[len(sub)-1]].Error = err
		return fmt.Errorf("%w: %v", ErrPackageInsufficientFee, err)
	}

	// Package RBF (Core PackageRBFChecks, validation.cpp:1515): judged with
	// the members' outputs still in pkgView, before anything changes.
	conflicts := mp.packageConflictsLocked(sub)
	if len(conflicts) > 0 {
		if msg, err := mp.packageRBFChecksLocked(sub, fees, adjVSizes, totalFee, totalVSize, conflicts); err != nil {
			result.PackageMsg = msg
			return err
		}
	}

	// Add in order: each member's parents are in the pool by the time it is
	// added, so the cluster limits and dependency links see them. The
	// replaced transactions go first, with REPLACED (Core FinalizeSubpackage).
	// Every check that can refuse the package has run by now: TRUC above, and
	// for a replacement the read-only cluster-limit probe in
	// packageRBFChecksLocked, so the eviction is never followed by a refusal
	// that leaves the conflicts gone and the package out.
	mp.pkgView = nil
	for conflict := range conflicts {
		mp.removeReplacedLocked(conflict, &result.ReplacedTxs)
	}
	for i, tx := range sub {
		txid := tx.TxHash()
		txResult := result.TxResults[wtxids[i]]

		if err := mp.addTransactionLocked(tx, fees[i], vsizes[i]); err != nil {
			if errors.Is(err, ErrClusterTooLarge) {
				result.PackageMsg = ErrClusterTooLarge.Error()
			} else {
				txResult.Error = err
			}
			mp.rollbackPackageLocked(sub[:i])
			return fmt.Errorf("failed to add %s: %w", txid, err)
		}
	}

	for i := range sub {
		result.TxResults[wtxids[i]].setAccepted(fees[i], adjVSizes[i], totalFee, totalVSize, wtxids)
	}
	return nil
}

// packageConflictsLocked returns the mempool transactions that the members of
// sub directly conflict with. Must be called with mu held.
func (mp *Mempool) packageConflictsLocked(sub []*wire.MsgTx) map[wire.Hash256]bool {
	conflicts := make(map[wire.Hash256]bool)
	for _, tx := range sub {
		for _, in := range tx.TxIn {
			if h, ok := mp.outpoints[in.PreviousOutPoint]; ok {
				conflicts[h] = true
			}
		}
	}
	return conflicts
}

// packageRBFChecksLocked is Core's PackageRBFChecks (validation.cpp): a
// subpackage that conflicts with the mempool may replace those transactions
// only as a 1-parent-1-child package with no mempool ancestors that pays for
// the replacement, is a chunk of its own, keeps its cluster within the limits
// and improves the feerate diagram. On failure it returns Core's package_msg
// (PackageValidationState::ToString) and an error. Must be called with mu held
// and the members' outputs in pkgView.
func (mp *Mempool) packageRBFChecksLocked(sub []*wire.MsgTx, fees, vsizes []int64, totalFee, totalVSize int64, conflicts map[wire.Hash256]bool) (string, error) {
	// The error reads exactly as Core's package_msg and wraps ErrPackageRBF.
	fail := func(msg string) (string, error) {
		return msg, fmt.Errorf("%w%s", ErrPackageRBF, strings.TrimPrefix(msg, ErrPackageRBF.Error()))
	}

	if len(sub) != 2 || !IsChildWithParents(sub) {
		return fail("package RBF failed: package must be 1-parent-1-child")
	}
	// A mempool parent would make the new cluster larger than the package.
	for _, tx := range sub {
		for _, in := range tx.TxIn {
			if _, ok := mp.pool[in.PreviousOutPoint.Hash]; ok {
				return fail("package RBF failed: new transaction cannot have mempool ancestors")
			}
		}
	}

	// Everything that leaves: the direct conflicts and their descendants.
	evicted := make(map[wire.Hash256]bool)
	for h := range conflicts {
		evicted[h] = true
		for _, d := range mp.collectDescendantsLocked(h, make(map[wire.Hash256]bool)) {
			evicted[d] = true
		}
	}
	// Rule 5 as in checkRBFLocked: the merged direct conflicts of both
	// members may span at most MaxRBFReplacedTxs clusters (Core
	// GetEntriesForConflicts -> GetUniqueClusterCount). The number of
	// evicted transactions is not limited.
	if n := mp.conflictingClusterCountLocked(conflicts); n > MaxRBFReplacedTxs {
		return fail(fmt.Sprintf("package RBF failed: too many potential replacements, rejecting replacement %s; too many conflicting clusters (%d > %d)",
			sub[1].TxHash(), n, MaxRBFReplacedTxs))
	}
	var conflictFees int64
	for h := range evicted {
		if e, ok := mp.pool[h]; ok {
			conflictFees += mp.getModifiedFeeLocked(e)
		}
	}

	// PaysForRBF (policy/rbf.cpp), errors attributed to the child.
	child := sub[1].TxHash()
	if totalFee < conflictFees {
		return fail(fmt.Sprintf("package RBF failed: insufficient anti-DoS fees, rejecting replacement %s, less fees than conflicting txs; %s < %s",
			child, formatMoney(totalFee), formatMoney(conflictFees)))
	}
	if req := feeForVSize(float64(mp.config.IncrementalRelayFee), totalVSize); totalFee-conflictFees < req {
		return fail(fmt.Sprintf("package RBF failed: insufficient anti-DoS fees, rejecting replacement %s, not enough additional fees to relay; %s < %s",
			child, formatMoney(totalFee-conflictFees), formatMoney(req)))
	}

	// The package must be a chunk of its own: the child cannot be paying only
	// the anti-DoS fees. Compared as CFeeRate, i.e. truncated sat/kvB.
	parentPerK := fees[0] * 1000 / vsizes[0]
	packagePerK := totalFee * 1000 / totalVSize
	if packagePerK <= parentPerK {
		return fail(fmt.Sprintf("package RBF failed: package feerate is less than or equal to parent feerate, package feerate %s <= parent feerate is %s",
			feeRateString(packagePerK), feeRateString(parentPerK)))
	}

	// Cluster limits: with no mempool ancestors and every conflict removed,
	// the new cluster is exactly the two members (Core
	// ChangeSet::CheckMemPoolPolicyLimits; strict ">" on each axis).
	var adjWeight int64
	for _, tx := range sub {
		adjWeight += mp.clusterAdjWeightLocked(tx)
	}
	if len(sub) > MaxClusterCount || adjWeight > MaxClusterSizeWeight {
		return ErrClusterTooLarge.Error(), fmt.Errorf("%w: package cluster weight %d > %d", ErrClusterTooLarge, adjWeight, MaxClusterSizeWeight)
	}

	// ImprovesFeerateDiagram, with the package as one chunk. The parent
	// stands in for the package: neither member has a mempool parent, so the
	// parent's inputs carry the only cluster linkage.
	if err := mp.checkRBFImprovesFeerateDiagramLocked(sub[0], evicted, totalFee, totalVSize); err != nil {
		return fail("package RBF failed: " + ErrRBFFeerateDiagram.Error())
	}
	return "", nil
}

// feeRateString is CFeeRate::ToString for a rate in sat/kvB: "N.NNN sat/vB".
func feeRateString(perK int64) string {
	return fmt.Sprintf("%d.%03d sat/vB", perK/1000, perK%1000)
}

// TestAcceptPackage is testmempoolaccept for more than one transaction (Core
// ProcessNewPackage with test_accept=true → AcceptMultipleTransactions with
// ATMPArgs::PackageTestAccept, validation.cpp:1818-1820). Each member is
// checked in order against the mempool plus the earlier members' outputs and
// at its OWN feerate (m_package_feerates=false, so no CPFP); the first failure
// ends the evaluation and later members are returned as nil (Core:
// "validation unfinished"). The mempool is not modified.
//
// A non-nil error is a package-wide (PCKG_POLICY) failure of the context-free
// package checks; then no member has a result.
func (mp *Mempool) TestAcceptPackage(txns []*wire.MsgTx) ([]*TxAcceptResult, error) {
	if consensus.IsAborted() {
		return nil, consensus.ErrNodeAborted
	}
	if err := CheckPackage(txns); err != nil {
		return nil, err
	}

	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.pkgView = make(map[wire.Hash256]*wire.MsgTx, len(txns))
	defer func() { mp.pkgView = nil }()

	results := make([]*TxAcceptResult, len(txns))
	for i, tx := range txns {
		txid := tx.TxHash()
		wtxid := tx.WTxHash()
		r := &TxAcceptResult{TxID: txid, WTxID: wtxid}
		results[i] = r
		var out acceptOut
		if err := mp.acceptLocked(tx, "", acceptOpts{inPackage: true, testOnly: true, out: &out}); err != nil {
			r.Error = mp.packageTxErrorLocked(tx, err)
			break
		}
		mp.pkgView[txid] = tx
		r.setAccepted(out.fee, out.adjVSize, out.fee, out.adjVSize, []wire.Hash256{wtxid})
	}
	return results, nil
}

// FeeRateError is Core's CheckFeeRate failure (validation.cpp:703-711):
// Reason is "mempool min fee not met" or "min relay fee not met", and the
// message is Core's state string "<reason>, <fee> < <required fee>". It wraps
// ErrInsufficientFee.
type FeeRateError struct {
	Reason   string
	Fee      int64
	Required int64
}

func (e *FeeRateError) Error() string {
	return fmt.Sprintf("%s, %d < %d", e.Reason, e.Fee, e.Required)
}

func (e *FeeRateError) Unwrap() error { return ErrInsufficientFee }

// feeForVSize is CFeeRate::GetFee: the fee at rate sat/kvB for vsize vbytes,
// rounded up.
func feeForVSize(rateSatKvB float64, vsize int64) int64 {
	return int64(math.Ceil(rateSatKvB * float64(vsize) / 1000))
}

// checkFeeRateLocked is Core's CheckFeeRate for a fee paid over vsize vbytes:
// the mempool minimum first, then the min relay feerate. Must be called with
// mu held.
func (mp *Mempool) checkFeeRateLocked(vsize, fee int64) error {
	if floor := mp.getMinFeeRateLocked(); floor > mp.config.MinRelayFeeRate {
		if req := feeForVSize(float64(floor), vsize); req > 0 && fee < req {
			return &FeeRateError{Reason: "mempool min fee not met", Fee: fee, Required: req}
		}
	}
	if req := feeForVSize(float64(mp.config.MinRelayFeeRate), vsize); fee < req {
		return &FeeRateError{Reason: "min relay fee not met", Fee: fee, Required: req}
	}
	return nil
}

// packageTxErrorLocked turns acceptLocked's per-transaction fee-floor error
// into Core's CheckFeeRate state (reason + "fee < required"), which is what
// Core reports for that member in submitpackage / testmempoolaccept. Other
// errors are returned unchanged. Must be called with mu held.
func (mp *Mempool) packageTxErrorLocked(tx *wire.MsgTx, err error) error {
	if errors.Is(err, ErrScriptValidation) {
		// Core's state for a failed script check (see ScriptCheckError), as
		// the single-tx testmempoolaccept reports it.
		var se *ScriptCheckError
		if serr := mp.inputScriptsErrorLocked(tx); errors.As(serr, &se) {
			return &packageScriptError{se}
		}
		return err
	}
	if !errors.Is(err, ErrInsufficientFee) {
		return err
	}
	var in, out int64
	for _, txIn := range tx.TxIn {
		utxo := mp.lookupOutputLocked(txIn.PreviousOutPoint)
		if utxo == nil {
			return err
		}
		in += utxo.Amount
	}
	for _, txOut := range tx.TxOut {
		out += txOut.Value
	}
	vsize := (consensus.CalcTxWeight(tx) + 3) / 4
	if ferr := mp.checkFeeRateLocked(vsize, in-out); ferr != nil {
		return ferr
	}
	return err
}

// isReconsiderablePackageError reports whether a member that failed on its own
// may still be accepted with the other members of its package: Core retries
// only TX_RECONSIDERABLE (feerate below min relay / mempool min, a replacement
// that does not pay enough) and TX_MISSING_INPUTS (validation.cpp:1697-1715).
func isReconsiderablePackageError(err error) bool {
	return errors.Is(err, ErrMissingInputs) ||
		errors.Is(err, ErrInsufficientFee) ||
		errors.Is(err, ErrRBFInsufficientFee) ||
		errors.Is(err, ErrRBFFeerateDiagram)
}

// validateTransactionLocked validates a transaction without adding it.
// If packageMode is true, allows looking up parent outputs from earlier package txs.
// Returns fee and vsize on success.
// Must be called with mu held.
func (mp *Mempool) validateTransactionLocked(tx *wire.MsgTx, packageMode bool) (int64, int64, error) {
	txHash := tx.TxHash()

	// Reject if already in mempool
	if _, ok := mp.pool[txHash]; ok {
		return 0, 0, ErrAlreadyInMempool
	}

	// Basic sanity checks
	if err := consensus.CheckTransactionSanity(tx); err != nil {
		return 0, 0, fmt.Errorf("sanity check failed: %w", err)
	}

	// Reject coinbase
	if consensus.IsCoinbaseTx(tx) {
		return 0, 0, ErrCoinbaseNotAllowed
	}

	// Context-free IsStandardTx gates, shared with the single-tx path
	// (AddTransactionFrom) via checkStandardnessLocked. Previously the package-
	// member path skipped these entirely, so submitpackage / 1p1c could admit +
	// relay non-standard transactions (bad version, oversized/non-push
	// scriptSig, nonstandard output scripts, over-budget OP_RETURN) that the
	// single-tx PreChecks reject — a relay-policy DoS hole. Core runs PreChecks
	// → IsStandardTx per package member (validation.cpp AcceptSubPackage). These
	// gates are fee-independent, so they do NOT break CPFP: a low-fee parent
	// still clears them; only the per-tx fee floor is intentionally bypassed in
	// package mode (handled below).
	if err := mp.checkStandardnessLocked(tx); err != nil {
		return 0, 0, err
	}

	// IsFinalTx (BIP-113): reject non-final members, mirroring the single-tx
	// path. Checked against tip+1 and the chain MTP. Core PreChecks →
	// CheckFinalTxAtTip (validation.cpp:819).
	if mp.config.ChainState != nil {
		cs := mp.config.ChainState
		nextHeight := cs.TipHeight() + 1
		mtp := uint32(cs.TipMTP())
		if !consensus.IsFinalTx(tx, nextHeight, mtp) {
			return 0, 0, ErrNonFinalTx
		}
	}

	// Check weight
	weight := consensus.CalcTxWeight(tx)
	if weight > consensus.MaxStandardTxWeight {
		return 0, 0, ErrTxTooLarge
	}
	vsize := (weight + 3) / 4

	// Gather inputs and check for conflicts
	var totalInputValue int64
	var missingInputs []wire.OutPoint
	var conflictingTxs map[wire.Hash256]bool

	for _, in := range tx.TxIn {
		// Record mempool conflicts so they can be RBF-validated below. Under
		// -mempoolfullrbf=true (Core v28+ default) every conflict is replaceable
		// regardless of signaling — the Rule 1 short-circuit here is bypassed
		// and the final accept/reject decision is deferred to the full
		// `checkRBFLocked` walker (Rules 3/4/5 + ImprovesFeerateDiagram).
		// W120 BUG-5 / FIX-68.
		if existingTxHash, ok := mp.outpoints[in.PreviousOutPoint]; ok {
			existingEntry := mp.pool[existingTxHash]
			if existingEntry != nil && !mp.config.MempoolFullRBF && !signalsRBF(existingEntry.Tx) {
				return 0, 0, ErrRBFNotSignaled
			}
			if conflictingTxs == nil {
				conflictingTxs = make(map[wire.Hash256]bool)
			}
			conflictingTxs[existingTxHash] = true
		}

		// Look up the UTXO
		utxo := mp.lookupOutputLocked(in.PreviousOutPoint)
		if utxo == nil {
			missingInputs = append(missingInputs, in.PreviousOutPoint)
		} else {
			totalInputValue += utxo.Amount
		}
	}

	if len(missingInputs) > 0 {
		return 0, 0, fmt.Errorf("%w: %d missing inputs", ErrMissingInputs, len(missingInputs))
	}

	// Calculate fee
	var totalOutputValue int64
	for _, out := range tx.TxOut {
		totalOutputValue += out.Value
	}
	fee := totalInputValue - totalOutputValue
	if fee < 0 {
		return 0, 0, ErrNegativeFee
	}

	// Per-tx fee floor — CPFP CARVE-OUT. This is the ONLY single-tx gate the
	// package path intentionally bypasses: a low-fee parent is legitimately
	// allowed to pay below the individual min fee because its child pays for it,
	// and the aggregate package feerate is gated separately by the caller
	// (acceptMultiTxPackage checks PackageFeerate against MinRelayFeeRate). This
	// mirrors Core AcceptSubPackage, which uses the PACKAGE feerate for the fee
	// gate rather than rejecting an individual member on its own feerate. DO NOT
	// re-introduce a per-member individual-min-fee rejection in package mode.
	if !packageMode {
		feeRate := float64(fee) / float64(vsize) * 1000 // sat/kvB
		if int64(feeRate) < mp.config.MinRelayFeeRate {
			return 0, 0, fmt.Errorf("%w: %.1f sat/kvB below minimum %d sat/kvB",
				ErrInsufficientFee, feeRate, mp.config.MinRelayFeeRate)
		}
	}

	// PreCheckEphemeralTx + dust outputs, mirroring the single-tx path
	// (AddTransactionFrom step 9): a NON-zero-fee tx may not carry dust, but a
	// 0-fee tx may (ephemeral anchor / CPFP carrier, Core
	// policy/ephemeral_policy.cpp:23). Keeping the 0-fee carve-out preserves
	// CPFP: a dust-carrying 0-fee parent is still admissible inside a package.
	for i, out := range tx.TxOut {
		if !mp.isDust(out) {
			continue
		}
		if fee == 0 {
			continue
		}
		return 0, 0, fmt.Errorf("%w (%w): output %d value %d",
			ErrDustOutput, ErrEphemeralDustNonZeroFee, i, out.Value)
	}

	// RBF / conflict resolution. The single-tx path runs checkRBFLocked when a
	// candidate conflicts with the mempool; the package-member path used to skip
	// it, so a package member could silently replace (or fail to be validated
	// against) a mempool tx without satisfying BIP-125 Rules 3/4/5. Run the same
	// walker here. Missing-input conflicts are impossible at this point (we
	// returned above if any input was missing).
	if len(conflictingTxs) > 0 {
		if err := mp.checkRBFLocked(tx, conflictingTxs, totalInputValue); err != nil {
			return 0, 0, err
		}
	}

	// Validate scripts
	flags := mp.getStandardScriptFlags()
	if err := mp.validateScriptsLocked(tx, flags); err != nil {
		return 0, 0, fmt.Errorf("%w: %v", ErrScriptValidation, err)
	}

	// BIP-68 sequence-lock check (mirrors AddTransaction).
	if err := mp.checkSequenceLocksLocked(tx); err != nil {
		return 0, 0, err
	}

	// (removed) Ancestor/descendant chain limits — see the note in
	// AddTransactionFrom step 10c. Cluster limits replace them, and for this
	// path they are enforced in addTransactionLocked.

	// BIP-431 TRUC checks (single-tx path, no package context).
	// Core: SingleTRUCChecks (truc_policy.cpp:171-261).
	if err := mp.singleTRUCChecks(tx, nil); err != nil {
		return 0, 0, err
	}

	return fee, vsize, nil
}

// addTransactionLocked adds a validated transaction to the mempool.
// Must be called with mu held.
func (mp *Mempool) addTransactionLocked(tx *wire.MsgTx, fee, vsize int64) error {
	txHash := tx.TxHash()

	// Cluster contribution, computed before the pool is mutated so the sigop
	// count is taken against the same view the single-tx path sees.
	clusterAdjWeight := mp.clusterAdjWeightLocked(tx)

	// Cluster limits, as a READ-ONLY probe, before ANY pool mutation. The
	// mutating gate further down still runs, but on its own it only rejects
	// after the entry has been inserted, unwinding through removeSingleTxLocked
	// — which fires OnTxEvicted(SIZELIMIT) for a transaction subscribers were
	// never told about, and leaves this path's rejection only as-good-as the
	// unwind. Core rejects before anything is applied (validation.cpp:1115 for
	// the package path, before FinalizeSubpackage at :1253). This path has no
	// conflicts to evict — RBF eviction happens only in AddTransactionFrom — so
	// there is no removal set to discount.
	if err := mp.clusters.CheckLimits(clusterAdjWeight, mp.mempoolParentsLocked(tx), nil); err != nil {
		return err
	}

	entry := &TxEntry{
		Tx:             tx,
		TxHash:         txHash,
		Fee:            fee,
		Size:           vsize,
		FeeRate:        float64(fee) / float64(vsize),
		Time:           clock.Now(),
		Height:         mp.chainHeight,
		AncestorFee:    fee,
		AncestorSize:   vsize,
		DescendantFee:  fee,
		DescendantSize: vsize,
	}

	// Track dependencies
	for _, in := range tx.TxIn {
		if parentEntry, ok := mp.pool[in.PreviousOutPoint.Hash]; ok {
			entry.Depends = append(entry.Depends, parentEntry.TxHash)
			parentEntry.SpentBy = append(parentEntry.SpentBy, txHash)
		}
	}

	// Update ancestor/descendant tracking
	mp.updateAncestorStateLocked(entry)
	mp.updateDescendantStateLocked(entry)

	// Add to pool
	mp.pool[txHash] = entry
	mp.noteEntryAddedLocked(entry)
	for _, in := range tx.TxIn {
		mp.outpoints[in.PreviousOutPoint] = txHash
	}
	mp.totalSize += vsize

	// Register with the cluster manager and enforce the cluster caps. Before
	// this the package path (submitpackage / 1p1c relay) never touched the
	// ClusterManager: package members' cluster membership went untracked and
	// neither cluster cap applied to them. The single-tx path's gate is the
	// same call, so both admission paths now share one enforcement point.
	if _, err := mp.clusters.AddTransaction(txHash, fee, int32(vsize), clusterAdjWeight, entry.Depends); err != nil {
		// Unwind the insertion above; the package rollback only covers the
		// members added strictly before this one.
		mp.removeSingleTxLocked(txHash, MempoolRemovalReasonSizeLimit)
		return err
	}

	return nil
}

// clusterAdjWeightLocked returns the per-transaction quantity Core sums into a
// cluster's size: max(tx_weight, sigops_cost * DEFAULT_BYTES_PER_SIGOP), in
// WEIGHT units, with no per-transaction division and no per-transaction
// rounding.
//
// Core: GetSigOpsAdjustedWeight (policy/policy.cpp:390) as passed to
// TxGraph::AddTransaction (txmempool.cpp:1017).
//
// Must be called with mp.mu held (uses mempoolUTXOView → lookupOutputLocked).
func (mp *Mempool) clusterAdjWeightLocked(tx *wire.MsgTx) int64 {
	weight := consensus.CalcTxWeight(tx)
	view := &mempoolUTXOView{mp: mp}
	sigOpCost := consensus.GetTransactionSigOpCost(tx, view, mp.getConsensusScriptFlags())
	return consensus.GetSigOpsAdjustedWeight(weight, sigOpCost, consensus.DefaultBytesPerSigOp)
}

// rollbackPackageLocked removes transactions that were added as part of a failed package.
// Must be called with mu held.
//
// FIX-73: a partial-package failure is fundamentally a SIZELIMIT/policy
// unwind — the package never reached the consensus chain, so REORG / BLOCK /
// REPLACED are all wrong; EXPIRY is wrong (it didn't age out). SIZELIMIT is
// the closest reason in Core's enum (the rollback restores the size-cap
// invariant we just broke by partially admitting).
func (mp *Mempool) rollbackPackageLocked(txns []*wire.MsgTx) {
	// Remove in reverse order (children before parents)
	for i := len(txns) - 1; i >= 0; i-- {
		txHash := txns[i].TxHash()
		mp.removeSingleTxLocked(txHash, MempoolRemovalReasonSizeLimit)
	}
}
