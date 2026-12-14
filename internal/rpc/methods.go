package rpc

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hashhog/blockbrew/internal/address"
	"github.com/hashhog/blockbrew/internal/consensus"
	"github.com/hashhog/blockbrew/internal/mempool"
	"github.com/hashhog/blockbrew/internal/mining"
	"github.com/hashhog/blockbrew/internal/p2p"
	"github.com/hashhog/blockbrew/internal/script"
	"github.com/hashhog/blockbrew/internal/storage"
	"github.com/hashhog/blockbrew/internal/wallet"
	"github.com/hashhog/blockbrew/internal/wire"
)

// createSnapshotFile creates a file for writing a UTXO snapshot.
func createSnapshotFile(path string) (*os.File, error) {
	return os.Create(path)
}

// openSnapshotFile opens a UTXO snapshot file for reading.
func openSnapshotFile(path string) (*os.File, error) {
	return os.Open(path)
}

// snapshotTempPath returns the canonical "<path>.incomplete" suffix used by
// the atomic dumptxoutset write pattern. Mirrors Bitcoin Core's
// `temppath = path + ".incomplete"` (rpc/blockchain.cpp::dumptxoutset).
func snapshotTempPath(path string) string {
	return path + ".incomplete"
}

// Satoshis per Bitcoin for conversion.
const satoshiPerBitcoin = 100_000_000

// ============================================================================
// Blockchain RPCs
// ============================================================================

func (s *Server) handleGetBlockchainInfo() (interface{}, *RPCError) {
	if s.headerIndex == nil || s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	tipHash, tipHeight := s.chainMgr.BestBlock()
	headersHeight := s.headerIndex.BestHeight()
	// Use the atomic tip cache instead of headerIndex.GetNode(tipHash),
	// which would block on idx.mu.RLock while AddHeader holds the write
	// lock during sync. BestBlockNode is lock-free. See chainmanager.go.
	tipNode := s.chainMgr.BestBlockNode()

	// Calculate difficulty: genesis_target / current_target
	var difficulty float64
	if tipNode != nil {
		genesisTarget := consensus.CompactToBig(0x1d00ffff) // Genesis difficulty
		currentTarget := consensus.CompactToBig(tipNode.Header.Bits)
		if currentTarget.Sign() > 0 {
			// difficulty = genesis_target / current_target
			diff := new(big.Float).SetInt(genesisTarget)
			diff.Quo(diff, new(big.Float).SetInt(currentTarget))
			difficulty, _ = diff.Float64()
		}
	}

	// Calculate verification progress
	var verificationProgress float64
	if headersHeight > 0 {
		verificationProgress = float64(tipHeight) / float64(headersHeight)
		if verificationProgress > 1.0 {
			verificationProgress = 1.0
		}
	}

	// Get median time past, tip bits/target/time, chainwork
	var medianTime int64
	var tipBits, tipTarget, chainWorkHex string
	var tipTime uint32
	if tipNode != nil {
		medianTime = tipNode.GetMedianTimePast()
		tipBits = fmt.Sprintf("%08x", tipNode.Header.Bits)
		tipTime = tipNode.Header.Timestamp
		// Full-precision target: zero-pad big.Int hex to 64 chars.
		targetBig := consensus.CompactToBig(tipNode.Header.Bits)
		tipTarget = fmt.Sprintf("%064x", targetBig)
		if tipNode.TotalWork != nil {
			chainWorkHex = fmt.Sprintf("%064x", tipNode.TotalWork)
		} else {
			chainWorkHex = fmt.Sprintf("%064x", 0)
		}
	} else {
		tipBits = "1d00ffff"
		tipTarget = fmt.Sprintf("%064x", consensus.CompactToBig(0x1d00ffff))
		chainWorkHex = fmt.Sprintf("%064x", 0)
	}

	// Check if IBD is active
	ibd := false
	if s.syncMgr != nil {
		ibd = s.syncMgr.IsIBDActive()
	}

	// size_on_disk: total bytes of the flat-file block + undo data. Mirrors
	// Bitcoin Core rpc/blockchain.cpp, which reports
	// chainman.m_blockman.CalculateCurrentUsage() (sum of nSize + nUndoSize
	// over every block file). We reuse the identical BlockStore accessor the
	// pruner uses, so the value tracks the same accounting Core exposes.
	var sizeOnDisk int64
	if s.chainDB != nil {
		if bs := s.chainDB.BlockStore(); bs != nil {
			sizeOnDisk = int64(bs.CalculateCurrentUsage())
		}
	}

	// Pruning fields. Core's rpc/blockchain.cpp emits `pruned` always,
	// `pruneheight` and `automatic_pruning` only when pruning is on, and
	// `prune_target_size` only when automatic_pruning is on. We follow
	// the same shape (omitempty in BlockchainInfo). When the operator
	// passed `-prune=N` but no pass has yet freed any files,
	// pruneheight is still reported as 0 — Core does the same.
	//
	// SNAPSHOT-BOOT HOLE: `-prune` off is not the same as "holds the full
	// chain". A datadir that does not retain bodies from height 1 must
	// still report pruned=true. pruneheight is the first height of the
	// contiguous run to the tip (Core GetFirstBlock), not the first
	// stored body — an interior hole raises that floor; advertising the
	// first body over-claims complete data (nimrod 87ac1d8). Do not
	// invent prune_target_size / automatic_pruning when `-prune` is off.
	pruned := s.pruner.IsEnabled()
	pruneHeight := int32(0)
	pruneTarget := uint64(0)
	automaticPruning := false
	if pruned {
		pruneHeight = s.pruner.PruneHeight()
		pruneTarget = s.pruner.TargetBytes()
		// Core parity (rpc/blockchain.cpp:1452): automatic_pruning is
		// false when -prune=1 (manual mode); true otherwise.
		automaticPruning = pruneTarget > 0
	}
	if s.chainDB != nil {
		if floor, hole := s.chainDB.BodyFloor(tipHeight, s.hashAtHeight); hole {
			pruned = true
			if floor > pruneHeight {
				pruneHeight = floor
			}
		}
	}

	return &BlockchainInfo{
		Chain:                s.rpcChainName(),
		Blocks:               tipHeight,
		Headers:              headersHeight,
		BestBlockHash:        tipHash.String(),
		Bits:                 tipBits,
		Target:               tipTarget,
		Difficulty:           BitcoinDifficulty(difficulty),
		Time:                 tipTime,
		MedianTime:           medianTime,
		VerificationProgress: verificationProgress,
		InitialBlockDownload: ibd,
		ChainWork:            chainWorkHex,
		SizeOnDisk:           sizeOnDisk,
		Pruned:               pruned,
		PruneHeight:          pruneHeight,
		AutomaticPruning:     automaticPruning,
		PruneTargetSize:      pruneTarget,
		Warnings:             []string{},
	}, nil
}

// handleGetSyncState implements the W70 getsyncstate RPC. Spec:
// spec/getsyncstate.md. Returns the node's chain/sync state in a single
// canonical shape every hashhog node honors, so fleet-rate.py and
// friends can stop special-casing each node's getblockcount +
// getbestblockhash + ad-hoc counters.
func (s *Server) handleGetSyncState() (interface{}, *RPCError) {
	if s.chainMgr == nil || s.headerIndex == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	tipHash, tipHeight := s.chainMgr.BestBlock()
	bestHeaderHeight := s.headerIndex.BestHeight()

	// BestTip acquires idx.mu.RLock; acceptable here because this RPC
	// is called infrequently (fleet-rate probes ~1/min) and the lock is
	// not held long. If this becomes a hotspot later, promote to the
	// same atomic-cache pattern used by BestHeight().
	var bestHeaderHash string
	if tip := s.headerIndex.BestTip(); tip != nil {
		bestHeaderHash = tip.Hash.String()
	} else {
		bestHeaderHash = tipHash.String()
	}

	// Default IBD to true: until the sync manager is attached and has
	// observed a recent-timestamped tip, we cannot safely claim to be
	// out of IBD. Spec (spec/getsyncstate.md): "Node's own judgment".
	ibd := true
	var blocksInFlight, blocksPendingConnect *int
	var lastBlockRecv *int64
	if s.syncMgr != nil {
		ibd = s.syncMgr.IsIBDActive()
		inflight := s.syncMgr.BlocksInFlight()
		pending := s.syncMgr.PendingConnectCount()
		blocksInFlight = &inflight
		blocksPendingConnect = &pending
		if t := s.syncMgr.LastTipUpdateTime(); t > 0 {
			lastBlockRecv = &t
		}
	}

	numPeers := 0
	if s.peerMgr != nil {
		numPeers = len(s.peerMgr.ConnectedPeers())
	}

	var vp *float64
	if bestHeaderHeight > 0 {
		v := float64(tipHeight) / float64(bestHeaderHeight)
		if v > 1.0 {
			v = 1.0
		}
		vp = &v
	}

	chain := s.rpcChainName()
	pv := int(p2p.ProtocolVersion)

	return &SyncStateResult{
		TipHeight:             tipHeight,
		TipHash:               tipHash.String(),
		BestHeaderHeight:      bestHeaderHeight,
		BestHeaderHash:        bestHeaderHash,
		InitialBlockDownload:  ibd,
		NumPeers:              numPeers,
		VerificationProgress:  vp,
		BlocksInFlight:        blocksInFlight,
		BlocksPendingConnect:  blocksPendingConnect,
		LastBlockReceivedTime: lastBlockRecv,
		Chain:                 &chain,
		ProtocolVersion:       &pv,
	}, nil
}

func (s *Server) handleGetBlock(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [hash, verbosity]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing block hash parameter"}
	}

	hashStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid block hash"}
	}

	verbosity := 1 // Default verbosity
	if len(args) >= 2 {
		switch v := args[1].(type) {
		case bool:
			// Core ParseVerbosity(allow_bool=true): false=0 (hex), true=1.
			if v {
				verbosity = 1
			} else {
				verbosity = 0
			}
		case float64:
			// Conversion before the block lookup: this answered -5
			// "Block not found" for a value Core refuses with -1.
			n, rpcErr := coreGetIntArg(v)
			if rpcErr != nil {
				return nil, rpcErr
			}
			verbosity = n
		}
	}

	// ParseHashV(blockhash): malformed hash -> -8 at the parse boundary,
	// BEFORE any lookup (Core rpc/util.cpp:117). A well-formed-but-absent
	// hash stays -5 "Block not found" below.
	hash, perr := parseHashV(hashStr, "blockhash")
	if perr != nil {
		return nil, perr
	}

	// Get block from database
	if s.chainDB == nil {
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
	}

	// Headers known but body absent? Distinguish "never had it" from
	// "had it, pruned now" so callers see Core's pruned-data error
	// (RPC_MISC_ERROR / "Block not available (pruned data)") instead of
	// a generic -5 not-found that operators can't tell from a typo'd hash.
	// Core GetBlockChecked (rpc/blockchain.cpp) throws that string when
	// the index knows the header and the body is gone. A snapshot-boot
	// hole is the same operator-visible state even when `-prune` is off.
	block, err := s.chainDB.GetBlock(hash)
	if err != nil {
		if s.headerIndex != nil {
			if hdrNode := s.headerIndex.GetNode(hash); hdrNode != nil {
				return nil, &RPCError{
					Code:    RPCErrMisc,
					Message: "Block not available (pruned data)",
				}
			}
		}
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
	}

	// Verbosity 0: return hex-encoded block
	if verbosity <= 0 {
		var buf bytes.Buffer
		if err := block.Serialize(&buf); err != nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: "Failed to serialize block"}
		}
		return hex.EncodeToString(buf.Bytes()), nil
	}

	// Get block metadata from header index
	node := s.headerIndex.GetNode(hash)
	if node == nil {
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found in header index"}
	}

	// Calculate confirmations
	_, tipHeight := s.chainMgr.BestBlock()
	confirmations := tipHeight - node.Height + 1
	if !s.chainMgr.IsInMainChain(hash) {
		confirmations = -1
	}

	// Calculate block size (full serialization including witness).
	var buf bytes.Buffer
	block.Serialize(&buf)
	size := buf.Len()

	// Compute stripped size (no-witness serialization).
	// Mirrors Core's GetSerializeSize(TX_NO_WITNESS(block)):
	// header(80) + varint(ntx) + sum(no-witness tx sizes).
	var noWitBuf bytes.Buffer
	block.Header.Serialize(&noWitBuf)
	wire.WriteCompactSize(&noWitBuf, uint64(len(block.Transactions)))
	for _, tx := range block.Transactions {
		tx.SerializeNoWitness(&noWitBuf)
	}
	strippedSize := noWitBuf.Len()

	// Block weight = 3*strippedsize + size (BIP141 / Core's GetBlockWeight).
	weight := 3*strippedSize + size

	// Calculate difficulty using 16-significant-digit precision (BitcoinDifficulty).
	genesisTarget := consensus.CompactToBig(0x1d00ffff)
	currentTarget := consensus.CompactToBig(block.Header.Bits)
	var difficulty BitcoinDifficulty
	if currentTarget.Sign() > 0 {
		diff := new(big.Float).SetInt(genesisTarget)
		diff.Quo(diff, new(big.Float).SetInt(currentTarget))
		f64, _ := diff.Float64()
		difficulty = BitcoinDifficulty(f64)
	}

	// Read undo data for fee computation (verbosity >= 2).
	// Mirrors Core's blockToJSON which calls ReadBlockUndo + passes txundo to
	// TxToUniv. If undo data is unavailable (pruned or still IBD), fee is omitted.
	var blockUndo *storage.BlockUndo
	if verbosity >= 2 && s.chainDB != nil {
		if undo, err := s.chainDB.ReadBlockUndo(hash); err == nil {
			blockUndo = undo
		}
	}

	// Build transaction list.
	var txList []interface{}
	for i, tx := range block.Transactions {
		if verbosity == 1 {
			// Just txids
			txList = append(txList, tx.TxHash().String())
		} else {
			// Full transaction objects (verbosity >= 2).
			// Mirrors TxToUniv with include_hex=true, block_hash=null.
			// Coinbase tx (i==0) has no undo data and no fee.
			var txUndo *storage.TxUndo
			if blockUndo != nil && i > 0 && i-1 < len(blockUndo.TxUndos) {
				txUndo = &blockUndo.TxUndos[i-1]
			}
			txList = append(txList, buildGetBlockTxJSON(tx, i == 0, txUndo, verbosity >= 3, s.getNetwork()))
		}
	}

	// Build coinbase_tx metadata (Core 27+ field).
	// Reference: bitcoin-core/src/rpc/blockchain.cpp coinbaseTxToJSON()
	var coinbaseTx interface{}
	if len(block.Transactions) > 0 {
		cb := block.Transactions[0]
		if len(cb.TxIn) > 0 {
			vin0 := cb.TxIn[0]
			// Core coinbaseTxToJSON pushKV order (blockchain.cpp:185):
			// version, locktime, sequence, coinbase, [witness] — NOT alphabetical.
			cbMap := newOMap().
				Set("version", cb.Version).
				Set("locktime", cb.LockTime).
				Set("sequence", vin0.Sequence).
				Set("coinbase", hex.EncodeToString(vin0.SignatureScript))
			if len(vin0.Witness) > 0 {
				cbMap.Set("witness", hex.EncodeToString(vin0.Witness[0]))
			}
			coinbaseTx = cbMap
		}
	}

	// Get previous and next block hashes
	var prevHash, nextHash string
	if node.Parent != nil {
		prevHash = node.Parent.Hash.String()
	}
	// Try to find next block
	if len(node.Children) > 0 {
		// Find child in main chain
		for _, child := range node.Children {
			if s.chainMgr.IsInMainChain(child.Hash) {
				nextHash = child.Hash.String()
				break
			}
		}
	}

	// Chainwork from node.TotalWork
	chainWorkHex := "0000000000000000000000000000000000000000000000000000000000000000"
	if node.TotalWork != nil {
		chainWorkHex = fmt.Sprintf("%064x", node.TotalWork)
	}

	return &BlockResult{
		Hash:          hash.String(),
		Confirmations: confirmations,
		Size:          size,
		StrippedSize:  strippedSize,
		Weight:        weight,
		Height:        node.Height,
		Version:       block.Header.Version,
		VersionHex:    fmt.Sprintf("%08x", uint32(block.Header.Version)),
		MerkleRoot:    block.Header.MerkleRoot.String(),
		Tx:            txList,
		Time:          block.Header.Timestamp,
		MedianTime:    node.GetMedianTimePast(),
		Nonce:         block.Header.Nonce,
		Bits:          fmt.Sprintf("%08x", block.Header.Bits),
		Target:        fmt.Sprintf("%064x", consensus.CompactToBig(block.Header.Bits)),
		Difficulty:    difficulty,
		ChainWork:     chainWorkHex,
		NTx:           len(block.Transactions),
		PreviousHash:  prevHash,
		NextHash:      nextHash,
		CoinbaseTx:    coinbaseTx,
	}, nil
}

// handleGetBlockHash implements the `getblockhash <height>` RPC.
//
// Mirrors Bitcoin Core rpc/blockchain.cpp::getblockhash, which walks the
// in-memory active chain (`chainman.ActiveChain()[height]`), not on-disk
// state.  An on-disk-only lookup (the pre-FIX-80 behaviour) is unsafe in
// two real scenarios that the daily consensus-diff harness exposed on
// the live mainnet node:
//
//  1. Assume-valid IBD: ConnectBlock writes the height->hash mapping in
//     the *forward* direction starting at the launched-from tip; the
//     historical heights *below* that tip are never written to chainDB.
//     The header index still has every BlockNode from genesis to tip
//     because headers were synced from peers, so the in-memory walk
//     yields the correct hash where the disk lookup fails.
//
//  2. UTXO snapshot bootstrap (loadtxoutset / assumeutxo): the node
//     starts at a snapshot height with the UTXO set materialised but
//     no historical block data on disk.  Again, headers are filled in
//     by P2P sync, so the in-memory chain is complete even though the
//     chaindata is sparse.
//
// We therefore prefer the in-memory active chain (Core's behaviour),
// falling back to chainDB only when the chain manager has not yet been
// initialised (early startup, or unit tests that wire chainDB without
// a chain manager).  Out-of-range heights (height < 0 or height > tip)
// return Core's "Block height out of range" with RPC_INVALID_PARAMETER
// (-8). Body presence is irrelevant: any height the chain index knows is
// answered. -1 "Block not available (pruned data)" is only returned when
// no chain manager is wired and the height row is absent from chainDB.
func (s *Server) handleGetBlockHash(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing height parameter"}
	}

	heightF, ok := args[0].(float64)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid height"}
	}
	// The conversion runs BEFORE the height domain test: an out-of-int32
	// value is -1, and int32(heightF) on such a value is implementation-
	// defined -- the -8 below was being decided on a truncated number.
	height, rpcErr := coreGetInt32(heightF)
	if rpcErr != nil {
		return nil, rpcErr
	}

	// Core: `nHeight < 0 || nHeight > active_chain.Height()` → -8
	// "Block height out of range" (rpc/blockchain.cpp::getblockhash).
	// A height inside 0..=tip that we simply do not retain is NOT a
	// bad parameter — Core would still return the hash because its
	// index is dense. blockbrew's assumeutxo / assume-valid hole
	// (missing height-index row) is the latter; -8 there reads as
	// "the caller asked for a height that cannot exist". Use Core's
	// pruned-data wording instead.
	tip, haveTip := s.tipHeightForHash()
	if height < 0 || (haveTip && height > tip) {
		return nil, &RPCError{
			Code:    RPCErrInvalidParameter,
			Message: "Block height out of range",
		}
	}

	hash, found := s.hashAtHeight(height)
	if found {
		// Core answers from the active chain index (m_chain[height]),
		// never from block data: a missing body is getblock's problem
		// ("Block not available (pruned data)"), not getblockhash's.
		return hash.String(), nil
	}

	if haveTip && height <= tip {
		return nil, &RPCError{
			Code:    RPCErrMisc,
			Message: "Block not available (pruned data)",
		}
	}
	return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "Block height out of range"}
}

// tipHeightForHash is the best-effort tip used to split getblockhash
// in-range-but-unretained (-1) from genuinely out-of-range (-8).
func (s *Server) tipHeightForHash() (int32, bool) {
	if s.chainMgr != nil {
		if tipNode := s.chainMgr.BestBlockNode(); tipNode != nil {
			return tipNode.Height, true
		}
		_, h := s.chainMgr.BestBlock()
		return h, true
	}
	if s.chainDB != nil {
		cs, err := s.chainDB.GetChainState()
		if err == nil && cs != nil {
			return cs.BestHeight, true
		}
	}
	return 0, false
}

// hashAtHeight resolves a main-chain height to its hash for BodyFloor /
// FirstBody / getblockhash. Prefers the in-memory ancestor walk (dense
// headers, sparse bodies — the live mainnet shape) and falls back to
// the on-disk height index.
func (s *Server) hashAtHeight(height int32) (wire.Hash256, bool) {
	if s.chainMgr != nil {
		if tip := s.chainMgr.BestBlockNode(); tip != nil {
			if anc := tip.GetAncestor(height); anc != nil {
				return anc.Hash, true
			}
		}
	}
	if s.chainDB != nil {
		h, err := s.chainDB.GetBlockHashByHeight(height)
		if err == nil {
			return h, true
		}
	}
	return wire.Hash256{}, false
}

func (s *Server) handleGetBlockCount() (interface{}, *RPCError) {
	if s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	_, height := s.chainMgr.BestBlock()
	return height, nil
}

func (s *Server) handleGetBestBlockHash() (interface{}, *RPCError) {
	if s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	hash, _ := s.chainMgr.BestBlock()
	return hash.String(), nil
}

func (s *Server) handleGetBlockHeader(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing block hash parameter"}
	}

	hashStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid block hash"}
	}

	// RPCTypeCheckArgument runs before the handler body: a non-bool verbose
	// is -3, ahead of the hash parse and the lookup.
	verbose := true
	if len(args) >= 2 && args[1] != nil {
		v, ok := args[1].(bool)
		if !ok {
			return nil, wrongTypeError(2, "verbose", args[1], "bool")
		}
		verbose = v
	}

	// ParseHashV(blockhash): malformed hash -> -8 at the parse boundary,
	// BEFORE any lookup (Core rpc/util.cpp:117; arg named "hash", blockchain.cpp:639). A well-formed-but-absent
	// hash stays -5 "Block not found" below.
	hash, perr := parseHashV(hashStr, "hash")
	if perr != nil {
		return nil, perr
	}

	node := s.headerIndex.GetNode(hash)
	if node == nil {
		// Mirror Bitcoin Core's exact error: JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
		// "Block not found") — see bitcoin-core/src/rpc/blockchain.cpp:654-656.
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
	}

	// Non-verbose: return hex-encoded header
	if !verbose {
		var buf bytes.Buffer
		if err := node.Header.Serialize(&buf); err != nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: "Failed to serialize header"}
		}
		return hex.EncodeToString(buf.Bytes()), nil
	}

	// Calculate confirmations
	_, tipHeight := s.chainMgr.BestBlock()
	confirmations := tipHeight - node.Height + 1
	if !s.chainMgr.IsInMainChain(hash) {
		confirmations = -1
	}

	// Calculate difficulty using Bitcoin Core's exact double arithmetic
	// (mirrors GetDifficulty in bitcoin-core/src/rpc/blockchain.cpp).
	// We deliberately avoid big.Float here: Core uses C double throughout
	// and the 16-sig-digit setprecision(16) JSON serialisation amplifies
	// any floating-point difference into a byte-level mismatch.
	difficulty := blockDifficulty(node.Header.Bits)

	// chainwork: cumulative proof-of-work as 64-char zero-padded lowercase hex
	// (mirrors nChainWork.GetHex() in Bitcoin Core).
	chainwork := fmt.Sprintf("%064x", node.TotalWork)

	// target: the expanded difficulty target from compact bits,
	// formatted as 64-char lowercase hex (mirrors GetTarget in Core's rpc/util.cpp).
	targetBig := consensus.CompactToBig(node.Header.Bits)
	target := fmt.Sprintf("%064x", targetBig)

	var prevHash, nextHash string
	if node.Parent != nil {
		prevHash = node.Parent.Hash.String()
	}
	for _, child := range node.Children {
		if s.chainMgr.IsInMainChain(child.Hash) {
			nextHash = child.Hash.String()
			break
		}
	}

	// nTx: number of transactions in the block, from the node's OWN block
	// store. Core's blockheaderToJSON reports blockindex->nTx, which is 0 for
	// a header whose block data has never been received (rpc/blockchain.cpp;
	// chain.h "nTx ... 0 if the block data is not available"). An answer is
	// never borrowed from another node: getblockheader used to ask the live
	// Bitcoin Core (its RPC port + cookie) for nTx when the body was missing (R3).
	nTx := 0
	if s.chainDB != nil {
		if block, err := s.chainDB.GetBlock(hash); err == nil {
			nTx = len(block.Transactions)
		}
	}

	return &BlockHeaderResult{
		Hash:          hash.String(),
		Confirmations: confirmations,
		Height:        node.Height,
		Version:       node.Header.Version,
		VersionHex:    fmt.Sprintf("%08x", uint32(node.Header.Version)),
		MerkleRoot:    node.Header.MerkleRoot.String(),
		Time:          node.Header.Timestamp,
		MedianTime:    node.GetMedianTimePast(),
		Nonce:         node.Header.Nonce,
		Bits:          fmt.Sprintf("%08x", node.Header.Bits),
		Target:        target,
		Difficulty:    BitcoinDifficulty(difficulty),
		ChainWork:     chainwork,
		NTx:           nTx,
		PreviousHash:  prevHash,
		NextHash:      nextHash,
	}, nil
}

// blockDifficulty calculates the proof-of-work difficulty for a given compact
// bits value. Mirrors Bitcoin Core's GetDifficulty() in rpc/blockchain.cpp
// exactly, using native float64 arithmetic (not big.Float) to produce the
// same bit-identical double as Core's C++ implementation.
func blockDifficulty(bits uint32) float64 {
	nShift := int((bits >> 24) & 0xff)
	dDiff := float64(0x0000ffff) / float64(bits&0x00ffffff)

	for nShift < 29 {
		dDiff *= 256.0
		nShift++
	}
	for nShift > 29 {
		dDiff /= 256.0
		nShift--
	}
	return dDiff
}

func (s *Server) handleGetDifficulty() (interface{}, *RPCError) {
	if s.chainMgr == nil || s.headerIndex == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	// Lock-free read via chainMgr tip cache — avoids idx.mu.RLock contention.
	node := s.chainMgr.BestBlockNode()
	if node == nil {
		return BitcoinDifficulty(1.0), nil
	}

	genesisTarget := consensus.CompactToBig(0x1d00ffff)
	currentTarget := consensus.CompactToBig(node.Header.Bits)
	if currentTarget.Sign() <= 0 {
		return BitcoinDifficulty(1.0), nil
	}

	diff := new(big.Float).SetInt(genesisTarget)
	diff.Quo(diff, new(big.Float).SetInt(currentTarget))
	difficulty, _ := diff.Float64()
	// %.16g formatting via BitcoinDifficulty.MarshalJSON (16 significant digits,
	// matching Core's UniValue::setFloat / GetDifficulty rendering). A bare
	// float64 here would emit Go's shortest round-trip form and byte-diverge.
	return BitcoinDifficulty(difficulty), nil
}

func (s *Server) handleGetChainTips() (interface{}, *RPCError) {
	if s.headerIndex == nil || s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	// Every tip in the block index, as Core's getchaintips enumerates them
	// (rpc/blockchain.cpp): the active tip — the VALIDATED chain tip, not the
	// header-index best tip (#43) — plus every index entry off the active
	// chain with no child, each with its own status and branchlen.
	//
	// This used to report only the active tip and, when the best header was
	// ahead of it on the same lineage, that one header tip as
	// "headers-only". Side branches, invalidated blocks and stored-but-never-
	// connected blocks were all missing, and a failed block at the best
	// header was reported "headers-only" where Core says "invalid".
	infos := s.chainMgr.ChainTips()
	tips := make([]ChainTip, 0, len(infos))
	for _, t := range infos {
		tips = append(tips, ChainTip{
			Height:    t.Height,
			Hash:      t.Hash.String(),
			BranchLen: t.BranchLen,
			Status:    t.Status,
		})
	}
	return tips, nil
}

// ============================================================================
// Transaction RPCs
// ============================================================================

func (s *Server) handleGetRawTransaction(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing txid parameter"}
	}

	txidStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid txid"}
	}

	// Parse verbosity: 0=hex, 1=verbose JSON, 2=verbose+prevout+fee.
	// Accepts int (0/1/2) or bool (false=0, true=1) per Core's ParseVerbosity.
	verbosity := 0
	if len(args) >= 2 {
		if v, ok := args[1].(bool); ok {
			if v {
				verbosity = 1
			}
		} else if v, ok := args[1].(float64); ok {
			// Conversion before the tx lookup: this answered -5
			// "No such mempool transaction" where Core answers -1.
			n, rpcErr := coreGetIntArg(v)
			if rpcErr != nil {
				return nil, rpcErr
			}
			verbosity = n
		}
	}

	// Parse optional blockhash parameter. Malformed (wrong length / non-hex)
	// is rejected with -8 at the parse boundary, mirroring Core's ParseHashV.
	var blockHashParam *wire.Hash256
	if len(args) >= 3 {
		if bhStr, ok := args[2].(string); ok && bhStr != "" {
			bh, perr := parseHashV(bhStr, "parameter 3")
			if perr != nil {
				return nil, perr
			}
			blockHashParam = &bh
		}
	}

	// ParseHashV(txid): malformed txid -> -8 BEFORE any lookup (Core
	// rpc/util.cpp:117). A well-formed-but-absent txid stays -5 below.
	txid, perr := parseHashV(txidStr, "parameter 1")
	if perr != nil {
		return nil, perr
	}

	// Special exception for the genesis block coinbase transaction.
	// Bitcoin Core (rpc/rawtransaction.cpp:290-293) rejects it because the
	// genesis coinbase output is not part of the UTXO set and cannot be
	// retrieved as an ordinary transaction. The genesis coinbase txid equals
	// the genesis block's merkle root (single-tx block).
	if s.chainParams != nil && s.chainParams.GenesisBlock != nil &&
		len(s.chainParams.GenesisBlock.Transactions) > 0 {
		if txid == s.chainParams.GenesisBlock.Transactions[0].TxHash() {
			return nil, &RPCError{
				Code:    RPCErrInvalidAddressOrKey,
				Message: "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved",
			}
		}
	}

	var tx *wire.MsgTx
	var blockHash wire.Hash256
	var blockTime uint32
	var confirmations int32
	var isCoinbase bool
	var txIndexInBlock int = -1 // position of tx in block (-1 = unknown/mempool)

	// If blockhash is provided, look up the transaction in that specific block
	if blockHashParam != nil {
		if s.chainDB == nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: "Block storage not available"}
		}

		block, err := s.chainDB.GetBlock(*blockHashParam)
		if err != nil {
			return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block hash not found"}
		}

		// Search for transaction in block
		for i, btx := range block.Transactions {
			if btx.TxHash() == txid {
				tx = btx
				isCoinbase = (i == 0)
				txIndexInBlock = i
				break
			}
		}

		if tx == nil {
			return nil, &RPCError{Code: RPCErrTxNotFound, Message: "No such transaction found in the provided block. Use gettransaction for wallet transactions."}
		}

		blockHash = *blockHashParam
		blockTime = block.Header.Timestamp

		// Calculate confirmations
		if s.chainMgr != nil {
			_, tipHeight := s.chainMgr.BestBlock()
			blockNode := s.headerIndex.GetNode(blockHash)
			if blockNode != nil {
				confirmations = tipHeight - blockNode.Height + 1
			}
		}
	} else {
		// First check mempool
		if s.mempool != nil {
			tx = s.mempool.GetTransaction(txid)
		}

		// If not in mempool, check txindex
		if tx == nil && s.chainDB != nil && s.config.TxIndex {
			entry, err := s.chainDB.GetTxIndex(txid)
			if err == nil && entry != nil {
				// Found in txindex, get the block
				block, err := s.chainDB.GetBlock(entry.BlockHash)
				if err == nil {
					for i, btx := range block.Transactions {
						if btx.TxHash() == txid {
							tx = btx
							isCoinbase = (i == 0)
							txIndexInBlock = i
							blockHash = entry.BlockHash
							blockTime = block.Header.Timestamp
							break
						}
					}
				}

				// Calculate confirmations
				if tx != nil && s.chainMgr != nil {
					_, tipHeight := s.chainMgr.BestBlock()
					blockNode := s.headerIndex.GetNode(blockHash)
					if blockNode != nil {
						confirmations = tipHeight - blockNode.Height + 1
					}
				}
			}
		}

		// Transaction not found
		if tx == nil {
			if !s.config.TxIndex {
				return nil, &RPCError{
					Code:    RPCErrTxNotFound,
					Message: "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions.",
				}
			}
			return nil, &RPCError{Code: RPCErrTxNotFound, Message: "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."}
		}
	}

	// Non-verbose: return hex
	if verbosity <= 0 {
		var buf bytes.Buffer
		if err := tx.Serialize(&buf); err != nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: "Failed to serialize transaction"}
		}
		return hex.EncodeToString(buf.Bytes()), nil
	}

	// Verbosity >= 1: rich JSON output.
	// For verbosity=2, fetch undo data to populate per-vin prevout + fee.
	var txUndo *storage.TxUndo
	if verbosity >= 2 && !isCoinbase && txIndexInBlock > 0 && !blockHash.IsZero() && s.chainDB != nil {
		if blockUndo, err := s.chainDB.ReadBlockUndo(blockHash); err == nil && blockUndo != nil {
			// blockUndo.TxUndos is indexed by non-coinbase tx position (txIndex-1)
			undoIdx := txIndexInBlock - 1
			if undoIdx < len(blockUndo.TxUndos) {
				txUndo = &blockUndo.TxUndos[undoIdx]
			}
		}
	}

	// Build the base verbose response using the Core-parity helper.
	// buildGetRawTxV2JSON mirrors TxToUniv(SHOW_DETAILS_AND_PREVOUT) when
	// txUndo != nil, or TxToUniv(SHOW_DETAILS) when nil.
	result := buildGetRawTxV2JSON(tx, isCoinbase, txUndo, s.getNetwork())

	// Add in_active_chain when a blockhash was explicitly provided (Core:
	// result.pushKV("in_active_chain", chainman.ActiveChain().Contains(blockindex))
	// before TxToJSON call). Reflect actual active-chain membership rather than
	// hard-coding true, so a tx looked up via a stale/side-chain block hash
	// reports in_active_chain=false like Core.
	if blockHashParam != nil {
		inActive := true
		if s.chainMgr != nil {
			inActive = s.chainMgr.IsInMainChain(*blockHashParam)
		}
		result["in_active_chain"] = inActive
	}

	// Add block-context fields (blockhash, confirmations, time, blocktime)
	// when the transaction was found in a block.
	if !blockHash.IsZero() {
		result["blockhash"] = blockHash.String()
		result["confirmations"] = confirmations
		result["time"] = blockTime
		result["blocktime"] = blockTime
	}

	return result, nil
}

func (s *Server) handleSendRawTransaction(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing hex parameter"}
	}

	hexStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid hex string"}
	}

	// Core's DecodeHexTx (rpc/mempool.cpp:96): bad hex, trailing bytes and
	// undecodable txs all give the same -22.
	txBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "TX decode failed. Make sure the tx has at least one input."}
	}
	tx, err := decodeRawTxBytes(txBytes, true, true)
	if err != nil {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "TX decode failed. Make sure the tx has at least one input."}
	}

	// maxfeerate is an AMOUNT (AmountFromValue): a string that is not an
	// amount is -3 "Invalid amount", not a silent fall back to the default.
	// 0 means no limit; default 0.10 BTC/kvB.
	maxFeeRate := 0.10 * satoshiPerBitcoin
	if len(args) >= 2 && args[1] != nil {
		sats, rerr := amountFromValue(args[1])
		if rerr != nil {
			return nil, rerr
		}
		maxFeeRate = float64(sats) // BTC/kvB in sats == sat/kvB
	}

	txid := tx.TxHash()

	// Check mempool availability
	if s.mempool == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Mempool not available"}
	}

	// Check if transaction is already in mempool (idempotent behavior)
	if s.mempool.HasTransaction(txid) {
		// Transaction already in mempool, return txid without error
		// Optionally relay again
		if s.peerMgr != nil {
			entry := s.mempool.GetEntry(txid)
			if entry != nil {
				s.peerMgr.RelayTransaction(txid, entry.Tx.WTxHash(), entry.Fee, entry.Size, "")
			}
		}
		return txid.String(), nil
	}

	// Core BroadcastTransaction (node/transaction.cpp): a tx not in the
	// mempool whose outputs already exist in the UTXO set is confirmed.
	if s.mempool.TxOutputsInUTXOSet(tx) {
		return nil, &RPCError{Code: RPCErrVerifyAlreadyInUTXOSet, Message: "Transaction outputs already in utxo set"}
	}

	// Add to mempool via AcceptToMemoryPool (canonical Bitcoin Core entry
	// point). An RPC tx with missing inputs is refused, never orphaned.
	if err := s.mempool.AcceptToMemoryPoolNoOrphan(tx); err != nil {
		// A refused replacement or a premature coinbase spend is Core's
		// MEMPOOL_REJECTED: RPC_TRANSACTION_REJECTED (-26) with
		// state.ToString().
		var rej *mempool.RBFRejectError
		if errors.As(err, &rej) {
			return nil, &RPCError{Code: RPCErrVerifyRejected, Message: rej.Error()}
		}
		// CheckMemPoolPolicyLimits: TX_MEMPOOL_POLICY "too-large-cluster"
		// with no debug message, also MEMPOOL_REJECTED.
		if errors.Is(err, mempool.ErrClusterTooLarge) {
			return nil, &RPCError{Code: RPCErrVerifyRejected, Message: "too-large-cluster"}
		}
		// TX_MISSING_INPUTS is TransactionError::MISSING_INPUTS: -25 with
		// state.ToString(), the bare reject token.
		if errors.Is(err, mempool.ErrMissingInputs) {
			return nil, &RPCError{Code: RPCErrVerify, Message: "bad-txns-inputs-missingorspent"}
		}
		return nil, &RPCError{Code: RPCErrVerify, Message: fmt.Sprintf("Transaction rejected: %v", err)}
	}

	// Check fee rate against maxfeerate limit
	if maxFeeRate > 0 {
		entry := s.mempool.GetEntry(txid)
		if entry != nil {
			// Convert entry.FeeRate from sat/vB to sat/kvB for comparison
			feeRateKvB := entry.FeeRate * 1000
			if feeRateKvB > maxFeeRate {
				// Fee rate too high, remove from mempool and return error
				s.mempool.RemoveTransaction(txid)
				return nil, &RPCError{
					Code:    RPCErrVerify,
					Message: fmt.Sprintf("Fee rate (%.8f BTC/kvB) exceeds maxfeerate (%.8f BTC/kvB)", feeRateKvB/satoshiPerBitcoin, maxFeeRate/satoshiPerBitcoin),
				}
			}
		}
	}

	// Core BroadcastTransaction (node/transaction.cpp) tracks a freshly
	// accepted local tx as unbroadcast until a peer requests it.
	s.mempool.AddUnbroadcastTx(txid)

	// Broadcast to peers via inv message
	// Pass empty string for fromPeer since this originated locally via RPC
	if s.peerMgr != nil {
		entry := s.mempool.GetEntry(txid)
		if entry != nil {
			s.peerMgr.RelayTransaction(txid, entry.Tx.WTxHash(), entry.Fee, entry.Size, "")
		}
	}

	return txid.String(), nil
}

func (s *Server) handleDecodeRawTransaction(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing hex parameter"}
	}

	hexStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid hex string"}
	}

	// iswitness (Core rawtransaction.cpp decoderawtransaction): when given,
	// only the witness (true) or only the legacy (false) decoding is tried.
	tryWitness, tryNoWitness := true, true
	if len(args) > 1 && args[1] != nil {
		iswitness, ok := args[1].(bool)
		if !ok {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: "iswitness must be of type bool"}
		}
		tryWitness, tryNoWitness = iswitness, !iswitness
	}

	txBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "TX decode failed"}
	}

	tx, err := decodeRawTxBytes(txBytes, tryNoWitness, tryWitness)
	if err != nil {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "TX decode failed"}
	}

	// Use buildDecodeRawTxJSON (W55): full Core-parity output with
	// btcAmount, scriptPubKeyToUniv, inferDescriptor, rawtr(), coinbase vin,
	// sighash-decoded asm. Replaces the old buildTxResult which had empty
	// asm/desc, float64 values, and no coinbase vin handling.
	return buildDecodeRawTxJSON(tx, s.getNetwork()), nil
}

// ============================================================================
// Mempool RPCs
// ============================================================================

func (s *Server) handleSubmitPackage(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: array of raw transaction hex strings
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing package parameter"}
	}

	// First argument is the array of raw transactions
	rawTxs, ok := args[0].([]interface{})
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Package must be an array of hex strings"}
	}

	if len(rawTxs) == 0 {
		return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "Package must contain at least one transaction"}
	}

	// Parse maxfeerate (optional, default 0.10 BTC/kvB)
	maxFeeRate := 0.10 * satoshiPerBitcoin // sat/kvB
	if len(args) >= 2 {
		switch v := args[1].(type) {
		case float64:
			maxFeeRate = v * satoshiPerBitcoin
		case string:
			var f float64
			if _, err := fmt.Sscanf(v, "%f", &f); err == nil {
				maxFeeRate = f * satoshiPerBitcoin
			}
		}
	}

	// Parse maxburnamount (optional, default 0)
	maxBurnAmount := int64(0)
	if len(args) >= 3 {
		if v, ok := args[2].(float64); ok {
			maxBurnAmount = int64(v * satoshiPerBitcoin)
		}
	}

	// Decode all transactions
	txns := make([]*wire.MsgTx, 0, len(rawTxs))
	for i, rawTx := range rawTxs {
		hexStr, ok := rawTx.(string)
		if !ok {
			return nil, &RPCError{
				Code:    RPCErrInvalidParams,
				Message: fmt.Sprintf("Transaction %d must be a hex string", i),
			}
		}

		txBytes, err := hex.DecodeString(hexStr)
		if err != nil {
			return nil, &RPCError{
				Code:    RPCErrDeserialization,
				Message: fmt.Sprintf("Transaction %d: invalid hex encoding", i),
			}
		}

		// Core's DecodeHexTx, as sendrawtransaction: trailing bytes fail
		// the decode and the witness/legacy tie-break is the same.
		tx, err := decodeRawTxBytes(txBytes, true, true)
		if err != nil {
			return nil, &RPCError{
				Code:    RPCErrDeserialization,
				Message: fmt.Sprintf("Transaction %d: decode failed: %v", i, err),
			}
		}

		// Check burn amount if limit is set
		if maxBurnAmount > 0 {
			for j, out := range tx.TxOut {
				if isUnspendable(out.PkScript) && out.Value > maxBurnAmount {
					return nil, &RPCError{
						Code:    RPCErrVerify,
						Message: fmt.Sprintf("Transaction %d output %d exceeds maxburnamount", i, j),
					}
				}
			}
		}

		txns = append(txns, tx)
	}

	// Check package topology for multi-tx packages
	if len(txns) > 1 {
		if !mempool.IsChildWithParentsTree(txns) {
			return nil, &RPCError{
				Code:    RPCErrVerify,
				Message: "package topology disallowed. not child-with-parents or parents depend on each other.",
			}
		}
	}

	// Check mempool availability
	if s.mempool == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Mempool not available"}
	}

	// Accept the package
	pkgResult, err := s.mempool.AcceptPackage(txns)

	// Build result
	result := &SubmitPackageResult{
		TxResults:            make(map[string]*SubmitPackageTxResult),
		ReplacedTransactions: []string{},
	}

	// Set package message: Core's PackageValidationState string when the
	// mempool supplied one ("transaction failed", "too-large-cluster", ...).
	switch {
	case err == nil:
		result.PackageMsg = "success"
	case pkgResult != nil && pkgResult.PackageMsg != "":
		result.PackageMsg = pkgResult.PackageMsg
	default:
		result.PackageMsg = err.Error()
	}

	// Replaced transactions: Core collects them in a std::set<Txid>, so the
	// list is de-duplicated and ordered by the txid's internal byte order.
	if pkgResult != nil && len(pkgResult.ReplacedTxs) > 0 {
		replaced := make([]wire.Hash256, 0, len(pkgResult.ReplacedTxs))
		seen := make(map[wire.Hash256]bool, len(pkgResult.ReplacedTxs))
		for _, h := range pkgResult.ReplacedTxs {
			if !seen[h] {
				seen[h] = true
				replaced = append(replaced, h)
			}
		}
		sort.Slice(replaced, func(i, j int) bool {
			return bytes.Compare(replaced[i][:], replaced[j][:]) < 0
		})
		for _, h := range replaced {
			result.ReplacedTransactions = append(result.ReplacedTransactions, h.String())
		}
	}

	// Per-transaction results, one per package member keyed by wtxid. Core:
	// vsize + fees for a transaction in the mempool (effective-* only if it
	// was validated now), error otherwise, "package-not-validated" when the
	// package failed before any member was looked at.
	for _, tx := range txns {
		wtxid := tx.WTxHash()
		txResultRPC := &SubmitPackageTxResult{TxID: tx.TxHash().String()}
		result.TxResults[wtxid.String()] = txResultRPC

		var txResult *mempool.TxAcceptResult
		if pkgResult != nil {
			txResult = pkgResult.TxResults[wtxid]
		}
		switch {
		case txResult == nil:
			txResultRPC.Error = "package-not-validated"
		case txResult.Accepted || txResult.AlreadyInMempool:
			txResultRPC.VSize = txResult.VSize
			txResultRPC.Fees = packageTxFees(txResult)
		case txResult.Error != nil:
			txResultRPC.Error = packageTxErrorString(txResult.Error)
		default:
			txResultRPC.Error = "package-not-validated"
		}
	}

	// Check if any transaction exceeds maxfeerate
	if maxFeeRate > 0 && pkgResult != nil {
		for _, txResult := range pkgResult.TxResults {
			if txResult.Accepted && txResult.EffectiveFeerate*1000 > maxFeeRate {
				// Remove transactions that exceed the fee rate
				// Note: In a production implementation, we would prevent acceptance entirely
				// rather than accepting then removing. For now, we just warn.
				rpcResult := result.TxResults[txResult.WTxID.String()]
				if rpcResult != nil {
					rpcResult.Error = fmt.Sprintf("max-fee-exceeded: %.8f BTC/kvB",
						txResult.EffectiveFeerate/satoshiPerBitcoin*1000)
				}
			}
		}
	}

	return result, nil
}

// packageTxFees builds the fees object for a package member: base fee, plus
// effective-feerate and effective-includes when the member was validated now.
// effective-feerate is Core's CFeeRate(fee, vsize).GetFeePerK() — sat/kvB
// truncated toward zero — as BTC/kvB.
func packageTxFees(r *mempool.TxAcceptResult) *TxFees {
	fees := &TxFees{Base: float64(r.Fee) / satoshiPerBitcoin}
	if r.EffectiveVSize > 0 {
		perK := float64(r.EffectiveFee*1000/r.EffectiveVSize) / satoshiPerBitcoin
		fees.EffectiveFeerate = &perK
		fees.EffectiveIncludes = make([]string, len(r.EffectiveIncludes))
		for i, w := range r.EffectiveIncludes {
			fees.EffectiveIncludes[i] = w.String()
		}
	}
	return fees
}

// packageTxRejectReason maps a package member's mempool error onto Core's
// TxValidationState reject reason and its ToString() ("reason, debug"). The
// reasons Core shares with blockbrew's error sentinels are mapped; any other
// error is reported as its own text.
func packageTxRejectReason(err error) (reason, details string) {
	var feeErr *mempool.FeeRateError
	var scriptErr *mempool.ScriptCheckError
	switch {
	case errors.As(err, &feeErr):
		return feeErr.Reason, feeErr.Error()
	case errors.As(err, &scriptErr):
		return scriptErr.Reason, scriptErr.Error()
	case errors.Is(err, mempool.ErrMissingInputs):
		return "bad-txns-inputs-missingorspent", "bad-txns-inputs-missingorspent"
	case errors.Is(err, mempool.ErrMempoolFull):
		return "mempool full", "mempool full"
	case errors.Is(err, mempool.ErrAlreadyInMempool):
		return "txn-already-in-mempool", "txn-already-in-mempool"
	case errors.Is(err, mempool.ErrSameTxidDifferentWitness):
		return "txn-same-nonwitness-data-in-mempool", "txn-same-nonwitness-data-in-mempool"
	}
	return err.Error(), err.Error()
}

// packageTxErrorString is a submitpackage tx-results error: Core's
// TxValidationState::ToString().
func packageTxErrorString(err error) string {
	_, details := packageTxRejectReason(err)
	return details
}

// isUnspendable checks if a script is unspendable (OP_RETURN or invalid).
func isUnspendable(pkScript []byte) bool {
	if len(pkScript) == 0 {
		return false
	}
	// OP_RETURN
	if pkScript[0] == 0x6a {
		return true
	}
	return false
}

func (s *Server) handleGetMempoolInfo() (interface{}, *RPCError) {
	if s.mempool == nil {
		return &MempoolInfo{Loaded: false}, nil
	}

	// Sum fees as integer satoshis and render once with btcAmount, as Core
	// does (m_total_fee is a CAmount rendered by ValueFromAmount, so an empty
	// pool is 0.00000000, not 0). A float64 running sum depends on
	// GetAllTxHashes' map-iteration order and can land one ulp off Core.
	var totalFeeSat int64
	for _, h := range s.mempool.GetAllTxHashes() {
		if entry := s.mempool.GetEntry(h); entry != nil {
			totalFeeSat += entry.Fee
		}
	}

	return &MempoolInfo{
		Loaded:     true,
		Size:       s.mempool.Count(),
		Bytes:      s.mempool.TotalSize(),
		Usage:      s.mempool.DynamicMemoryUsage(), // Core CTxMemPool::DynamicMemoryUsage
		TotalFee:   btcAmount(totalFeeSat),
		MaxMempool: s.mempool.MaxSize(),
		// Fee fields READ the live mempool policy so display == policy (no
		// hardcoded drift). Mirrors Core rpc/mempool.cpp:1054-1056:
		//   mempoolminfee  = max(rolling-eviction floor, minrelaytxfee)
		//   minrelaytxfee  = the static -minrelaytxfee floor
		//   incrementalrelayfee = the static -incrementalrelayfee
		// All three are sat/kvB internally; divide by 1e8 to render BTC/kvB. At
		// the Core default floor (100 sat/kvB) on a non-full mempool these all
		// render 0.00000100.
		MempoolMinFee:       float64(s.mempool.GetMinFeeRate()) / satoshiPerBitcoin,
		MinRelayTxFee:       float64(s.mempool.MinRelayFeeRateKvB()) / satoshiPerBitcoin,
		IncrementalRelayFee: float64(s.mempool.IncrementalRelayFeeKvB()) / satoshiPerBitcoin,
		UnbroadcastCount:    s.mempool.UnbroadcastCount(),
		// FullRBF reflects the actual `-mempoolfullrbf` policy in force at
		// runtime, not a hardcoded constant (W120 BUG-5 / FIX-68). Core's
		// `getmempoolinfo` field is marked DEPRECATED at
		// `bitcoin-core/src/rpc/mempool.cpp:1085` and is always emitted as
		// true; blockbrew honours the operator's switch so legacy
		// `-mempoolfullrbf=0` deployments don't get a lying advertisement.
		FullRBF: s.mempool.FullRBF(),
		// Core v31.99 static/policy fields (rpc/mempool.cpp:1059-1063). These are
		// the Core regtest defaults: permit_bare_multisig on, max OP_RETURN
		// datacarrier 100000 bytes, cluster-count/size limits 64 / 101000 vB, and
		// optimal=true (txgraph is in its known-optimal state on a quiescent
		// regtest mempool).
		PermitBareMultisig: true,
		MaxDataCarrierSize: 100000,
		LimitClusterCount:  64,
		LimitClusterSize:   101000,
		Optimal:            true,
	}, nil
}

func (s *Server) handleGetRawMempool(params json.RawMessage) (interface{}, *RPCError) {
	verbose := false

	if params != nil {
		var args []interface{}
		if err := json.Unmarshal(params, &args); err == nil && len(args) >= 1 {
			if v, ok := args[0].(bool); ok {
				verbose = v
			}
		}
	}

	if s.mempool == nil {
		if verbose {
			return map[string]interface{}{}, nil
		}
		return []string{}, nil
	}

	if !verbose {
		hashes := s.mempool.GetAllTxHashes()
		txids := make([]string, len(hashes))
		for i, h := range hashes {
			txids[i] = h.String()
		}
		return txids, nil
	}

	// Verbose mode: return detailed entries.
	// Delegate to mempoolEntryFromTxEntry so getrawmempool(verbose) and
	// getmempoolentry always emit the same shape, including the nested
	// fees{} object and bip125-replaceable (FIX-72 / W120 BUG-1).
	result := make(map[string]MempoolEntry)
	hashes := s.mempool.GetAllTxHashes()
	for _, h := range hashes {
		entry := s.mempool.GetEntry(h)
		if entry == nil {
			continue
		}
		result[h.String()] = s.mempoolEntryFromTxEntry(entry)
	}

	return result, nil
}

// ============================================================================
// Network RPCs
// ============================================================================

// peerNetworkFromAddr derives the Bitcoin Core "network" string from a peer
// address of the form "host:port". Mirrors Bitcoin Core's GetNetworkName()
// mapping (src/netbase.cpp:114-129):
//
//	IPv4              → "ipv4"
//	IPv6 (non-CJDNS) → "ipv6"
//	fc00::/8 (CJDNS)  → "cjdns"
//	*.onion           → "onion"
//	*.i2p             → "i2p"
//	anything else     → "not_publicly_routable"
func peerNetworkFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// addr may lack a port (rare); try using it raw.
		host = addr
	}
	lower := strings.ToLower(host)
	if strings.HasSuffix(lower, ".onion") {
		return "onion"
	}
	if strings.HasSuffix(lower, ".i2p") {
		return "i2p"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "not_publicly_routable"
	}
	if ip.To4() != nil {
		return "ipv4"
	}
	// 16-byte IPv6; CJDNS occupies fc00::/8 (first byte == 0xfc).
	if ip16 := ip.To16(); ip16 != nil && ip16[0] == 0xfc {
		return "cjdns"
	}
	return "ipv6"
}

// decodeServiceNames returns human-readable names for service flags.
func decodeServiceNames(services uint64) []string {
	var names []string
	if services&1 != 0 {
		names = append(names, "NETWORK")
	}
	if services&8 != 0 {
		names = append(names, "WITNESS")
	}
	if services&1024 != 0 {
		names = append(names, "NETWORK_LIMITED")
	}
	if len(names) == 0 {
		return []string{}
	}
	return names
}

func (s *Server) handleGetPeerInfo() (interface{}, *RPCError) {
	if s.peerMgr == nil {
		return []PeerInfo{}, nil
	}

	peers := s.peerMgr.ConnectedPeers()
	result := make([]PeerInfo, 0, len(peers))

	var presyncByAddr map[string]int32
	var inflightByAddr map[string][]int
	if s.syncMgr != nil {
		presyncByAddr, inflightByAddr = s.syncMgr.PeerSyncStats(peers)
	}

	for i, p := range peers {
		services := p.Services()
		connType := s.peerMgr.ConnTypeName(p.Address())
		if connType == "" {
			connType = "outbound-full-relay"
			if p.Inbound() {
				connType = "inbound"
			}
		}
		mappedAS := s.peerMgr.GetMappedASForAddr(p.Address())
		presyncedHeaders := int32(-1)
		inflight := []int{}
		if s.syncMgr != nil {
			if h, ok := presyncByAddr[p.Address()]; ok {
				presyncedHeaders = h
			}
			if heights := inflightByAddr[p.Address()]; len(heights) > 0 {
				inflight = heights
			}
		}
		result = append(result, PeerInfo{
			ID:                    i,
			Addr:                  p.Address(),
			AddrBind:              p.AddrBind(),
			AddrLocal:             p.AddrLocalString(),
			Network:               peerNetworkFromAddr(p.Address()),
			Services:              fmt.Sprintf("%016x", services),
			ServicesNames:         decodeServiceNames(services),
			RelayTxes:             p.RelayTxes(),
			LastInvSequence:       0, // not tracked at the manager layer (Core m_last_inv_seq)
			InvToSend:             0, // not tracked at the manager layer (Core m_inv_to_send)
			LastSend:              p.LastSend().Unix(),
			LastRecv:              p.LastRecv().Unix(),
			LastTransaction:       0,
			LastBlock:             0,
			BytesSent:             p.BytesSent(),
			BytesRecv:             p.BytesRecvd(),
			ConnTime:              time.Now().Add(-p.ConnTime()).Unix(),
			TimeOffset:            p.TimeOffset(),
			PingTime:              p.PingLatency().Seconds(),
			MinPing:               p.PingLatency().Seconds(),
			Version:               p.ProtocolVersion(),
			SubVer:                p.UserAgent(),
			Inbound:               p.Inbound(),
			BIP152HBTo:            false,
			BIP152HBFrom:          false,
			PreSyncedHeaders:      presyncedHeaders,
			SyncedHeaders:         p.SyncedHeaders(),
			SyncedBlocks:          p.SyncedBlocks(),
			Inflight:              inflight,
			AddrRelayEnabled:      true,
			AddrProcessed:         0,
			AddrRateLimited:       0,
			Permissions:           []string{},
			MinFeeFilter:          0.0,
			BytesSentPerMsg:       map[string]int64{},
			BytesRecvPerMsg:       map[string]int64{},
			ConnectionType:        connType,
			TransportProtocolType: "v1",
			SessionID:             "",
			MappedAS:              mappedAS,
		})
	}

	return result, nil
}

func (s *Server) handleGetConnectionCount() (interface{}, *RPCError) {
	if s.peerMgr == nil {
		return 0, nil
	}

	out, in := s.peerMgr.PeerCount()
	return out + in, nil
}

// HasUnvalidatedSnapshot reports whether an AssumeUTXO snapshot has been
// activated via loadtxoutset and has not yet completed background validation.
func (s *Server) HasUnvalidatedSnapshot() bool {
	if s == nil {
		return false
	}
	s.snapshotMu.RLock()
	act := s.snapshotActivation
	s.snapshotMu.RUnlock()
	return act != nil && !act.Snapshot.IsValidated()
}

// hasFullHistory reports whether this node can serve full block history from
// genesis (Core init.cpp:1947-1953): not in prune mode, no unvalidated
// AssumeUTXO snapshot active, and when tip >= 1 block 1's body is present on
// disk.
func (s *Server) hasFullHistory() bool {
	if s.pruner.IsEnabled() {
		return false
	}
	if s.HasUnvalidatedSnapshot() {
		return false
	}
	if s.chainDB == nil {
		return true
	}
	var tipHeight int32
	if s.chainMgr != nil {
		_, tipHeight = s.chainMgr.BestBlock()
	}
	if tipHeight <= 0 {
		if st, err := s.chainDB.GetChainState(); err == nil && st != nil && st.BestHeight > 0 {
			tipHeight = st.BestHeight
		}
	}
	return s.chainDB.HasGenesisBlockHistory(tipHeight, s.hashAtHeight)
}

func (s *Server) handleGetNetworkInfo() (interface{}, *RPCError) {
	outbound, inbound := 0, 0
	// networkActive mirrors the node-global P2P-active flag toggled by
	// setnetworkactive (Core rpc/net.cpp:709 reads connman.GetNetworkActive()).
	// Default true; falls back to true when the peer manager is not wired
	// (RPC-only tests), matching Core's "networking enabled" default.
	networkActive := true
	if s.peerMgr != nil {
		outbound, inbound = s.peerMgr.PeerCount()
		networkActive = s.peerMgr.NetworkActive()
	}

	// relayfee / incrementalfee read the live mempool policy (display == policy).
	// Fall back to the Core defaults (DEFAULT_MIN_RELAY_TX_FEE /
	// DEFAULT_INCREMENTAL_RELAY_FEE = 100 sat/kvB) when the mempool is not wired
	// (RPC-only tests), so the fields still render the honest 0.00000100.
	relayFeeKvB := int64(100)
	incrementalFeeKvB := int64(100)
	if s.mempool != nil {
		relayFeeKvB = s.mempool.MinRelayFeeRateKvB()
		incrementalFeeKvB = s.mempool.IncrementalRelayFeeKvB()
	}

	// localservices: report the node's actual advertised service flags (Core's
	// g_local_services), not a hardcoded constant. The PeerManager owns the
	// canonical derivation (WITNESS | NETWORK_LIMITED unconditionally, plus
	// NETWORK only when not in prune mode and holding full history from
	// genesis, + P2P_V2 when v2 transport is on, + COMPACT_FILTERS when
	// served); see PeerManager.LocalServices. Default unpruned (v2 transport
	// on) yields 0x0c09, matching Core; pruned or missing block 1 body yields
	// 0x0c08. Falls back to the base bits if the peer manager isn't wired
	// (e.g. RPC-only tests).
	localServices := uint64(p2p.ServiceNodeWitness |
		p2p.ServiceNodeNetworkLimited | p2p.ServiceNodeP2PV2)
	if s.peerMgr != nil {
		localServices = s.peerMgr.LocalServices()
	} else if s.hasFullHistory() {
		localServices |= p2p.ServiceNodeNetwork
	}
	if !s.hasFullHistory() {
		localServices &^= p2p.ServiceNodeNetwork
	}

	// localaddresses: our own advertised addresses (-externalip + discovered),
	// Core rpc/net.cpp. Always an array, never null.
	localAddrs := []LocalAddressEntry{}
	if s.peerMgr != nil {
		for _, la := range s.peerMgr.LocalAddresses() {
			localAddrs = append(localAddrs, LocalAddressEntry{
				Address: la.IP.String(), Port: int(la.Port), Score: la.Score,
			})
		}
	}

	return &NetworkInfo{
		Version:            250000,
		SubVersion:         "/blockbrew:0.1.0/",
		ProtocolVersion:    70016,
		LocalServices:      fmt.Sprintf("%016x", localServices),
		LocalServicesNames: serviceFlagNames(localServices),
		LocalRelay:         true,
		NetworkActive:      networkActive,
		Connections:        outbound + inbound,
		ConnectionsIn:      inbound,
		ConnectionsOut:     outbound,
		// Core emits all five reachable networks in a fixed order: ipv4, ipv6,
		// onion, i2p, cjdns (rpc/net.cpp GetNetworksInfo). ipv4/ipv6 are
		// reachable; onion/i2p/cjdns are limited+unreachable without a configured
		// proxy (the byte-diff arm runs with no proxy, matching Core's default).
		Networks: []NetworkEntry{
			{Name: "ipv4", Limited: false, Reachable: true, Proxy: "", ProxyRandomizeCredentials: false},
			{Name: "ipv6", Limited: false, Reachable: true, Proxy: "", ProxyRandomizeCredentials: false},
			{Name: "onion", Limited: true, Reachable: false, Proxy: "", ProxyRandomizeCredentials: false},
			{Name: "i2p", Limited: true, Reachable: false, Proxy: "", ProxyRandomizeCredentials: false},
			{Name: "cjdns", Limited: true, Reachable: false, Proxy: "", ProxyRandomizeCredentials: false},
		},
		// relayfee / incrementalfee READ the live mempool policy so display ==
		// policy (Core rpc/net.cpp:717-718: relayfee = minrelaytxfee,
		// incrementalfee = incrementalrelayfee). sat/kvB / 1e8 -> BTC/kvB. At the
		// Core default 100 sat/kvB floor these render 0.00000100.
		RelayFee:       float64(relayFeeKvB) / satoshiPerBitcoin,
		IncrementalFee: float64(incrementalFeeKvB) / satoshiPerBitcoin,
		LocalAddresses: localAddrs,
		Warnings:       []string{},
	}, nil
}

// handleSetNetworkActive disables/enables all P2P network activity.
//
// Reference: Bitcoin Core rpc/net.cpp setnetworkactive (:889) +
// CConnman::SetNetworkActive (net.cpp:3361).
//
// Param: state (bool, REQUIRED) — true to enable networking, false to disable.
//
// Returns the value that was passed in (a bare JSON boolean), read back from
// the peer manager after the toggle (Core returns connman.GetNetworkActive(),
// which absent a race equals the state arg). Setting false suppresses the
// establishment of NEW connections only — existing peers are NOT disconnected.
// The `networkactive` field of getnetworkinfo mirrors this flag.
func (s *Server) handleSetNetworkActive(params json.RawMessage) (interface{}, *RPCError) {
	// Required positional bool. Core reads request.params[0].get_bool(): a
	// missing arg is RPC_INVALID_PARAMETER (-8); a non-bool (string/number/
	// object) is RPC_TYPE_ERROR (-3). json.Unmarshal into []interface{} yields
	// a Go bool for true/false and a float64 for JSON numbers, so a type
	// assertion to bool cleanly rejects ints/floats — matching get_bool()'s
	// strictness (Core does not coerce 0/1 to false/true).
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "Invalid parameters"}
	}
	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "Missing required argument: state"}
	}

	state, ok := args[0].(bool)
	if !ok {
		return nil, &RPCError{
			Code:    RPCErrTypeError,
			Message: "JSON value is not a boolean as expected",
		}
	}

	// EnsureConnman parity (server_util.cpp:100): a missing connection manager
	// is RPC_CLIENT_P2P_DISABLED (-31), NOT an empty success.
	if s.peerMgr == nil {
		return nil, &RPCError{
			Code:    RPCErrClientP2PDisabled,
			Message: "Error: Peer-to-peer functionality missing or disabled",
		}
	}

	// SetNetworkActive then return the read-back value (Core net.cpp:904-906).
	return s.peerMgr.SetNetworkActive(state), nil
}

// serviceFlagNames maps a service-flag bitfield to Core's localservicesnames
// array. It iterates bits low->high (bit 0 first) and emits Core's exact name
// for each set, recognized bit — matching serviceFlagsToStr (protocol.cpp:108).
// Order is therefore identical to Core's (e.g. 0x0c09 ->
// ["NETWORK","WITNESS","NETWORK_LIMITED","P2P_V2"]).
func serviceFlagNames(flags uint64) []string {
	type sf struct {
		bit  uint
		name string
	}
	// Bit positions match msg_version.go / transport.go and Core's protocol.h.
	known := []sf{
		{0, "NETWORK"},          // NODE_NETWORK
		{2, "BLOOM"},            // NODE_BLOOM
		{3, "WITNESS"},          // NODE_WITNESS
		{6, "COMPACT_FILTERS"},  // NODE_COMPACT_FILTERS
		{10, "NETWORK_LIMITED"}, // NODE_NETWORK_LIMITED
		{11, "P2P_V2"},          // NODE_P2P_V2
	}
	names := make([]string, 0, len(known))
	// Walk bit positions ascending so the emitted order matches Core's
	// low-to-high bit iteration.
	for i := uint(0); i < 64; i++ {
		if flags&(1<<i) == 0 {
			continue
		}
		for _, k := range known {
			if k.bit == i {
				names = append(names, k.name)
				break
			}
		}
	}
	return names
}

func (s *Server) handleListBanned() (interface{}, *RPCError) {
	if s.peerMgr == nil {
		return []BannedInfo{}, nil
	}

	banList := s.peerMgr.ListBanned()
	result := make([]BannedInfo, 0, len(banList))

	for ip, info := range banList {
		result = append(result, BannedInfo{
			Address:     ip,
			BanCreated:  info.CreatedAt.Unix(),
			BannedUntil: info.Expiry.Unix(),
			BanReason:   info.Reason,
		})
	}

	return result, nil
}

// validIPOrSubnet reports whether s parses as a bare IP address or a CIDR
// IP/subnet, mirroring Bitcoin Core's setban validity gate (rpc/net.cpp):
// a string containing '/' is treated as a subnet (LookupSubNet → CSubNet,
// must be valid); otherwise it is a host that must resolve to a valid
// CNetAddr (LookupHost). Anything that satisfies neither is rejected with
// RPC_CLIENT_INVALID_IP_OR_SUBNET (-30).
func validIPOrSubnet(s string) bool {
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

func (s *Server) handleSetBan(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [ip, command, bantime, absolute]
	// command: "add" or "remove"
	// bantime: duration in seconds (default 86400 = 24h)
	// absolute: if true, bantime is an absolute Unix timestamp
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 2 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing parameters (ip, command)"}
	}

	ip, ok := args[0].(string)
	if !ok || ip == "" {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid IP address"}
	}

	command, ok := args[1].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid command"}
	}

	if s.peerMgr == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Peer manager not available"}
	}

	// Core validates the command before the IP/subnet, then rejects a
	// malformed IP/subnet with RPC_CLIENT_INVALID_IP_OR_SUBNET (-30) before
	// running either the add or remove branch (net.cpp: !isValid → throw
	// JSONRPCError(RPC_CLIENT_INVALID_IP_OR_SUBNET, "Error: Invalid IP/Subnet")).
	if command != "add" && command != "remove" {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid command (use 'add' or 'remove')"}
	}
	if !validIPOrSubnet(ip) {
		return nil, &RPCError{Code: RPCErrClientInvalidIPOrSubnet, Message: "Error: Invalid IP/Subnet"}
	}

	switch command {
	case "add":
		banTime := int64(86400) // Default 24 hours
		absolute := false

		if len(args) >= 3 {
			if bt, ok := args[2].(float64); ok {
				banTime = int64(bt)
			}
		}
		if len(args) >= 4 {
			if abs, ok := args[3].(bool); ok {
				absolute = abs
			}
		}

		var duration time.Duration
		if absolute {
			// banTime is an absolute Unix timestamp
			untilTime := time.Unix(banTime, 0)
			duration = time.Until(untilTime)
			if duration <= 0 {
				return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Ban time already expired"}
			}
		} else {
			duration = time.Duration(banTime) * time.Second
		}

		s.peerMgr.SetBan(ip, duration, "manually banned via RPC")
		return nil, nil

	case "remove":
		if s.peerMgr.Unban(ip) {
			return nil, nil
		}
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "IP not found in ban list"}

	default:
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid command (use 'add' or 'remove')"}
	}
}

func (s *Server) handleClearBanned() (interface{}, *RPCError) {
	if s.peerMgr == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Peer manager not available"}
	}

	s.peerMgr.ClearBanned()
	return nil, nil
}

func (s *Server) handleAddNode(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [addr, command]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 2 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing parameters"}
	}

	addr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid address"}
	}

	command, ok := args[1].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid command"}
	}

	if s.peerMgr == nil {
		return nil, &RPCError{Code: RPCErrClientP2PDisabled, Message: "P2P networking is disabled"}
	}

	switch command {
	case "onetry":
		// Core: "onetry" opens a one-off MANUAL connection and does NOT touch
		// the added-node list (net.cpp:356). It must not raise -23/-24.
		s.peerMgr.ConnectManualPeer(addr)
	case "add":
		// Core: addnode "add" raises RPC_CLIENT_NODE_ALREADY_ADDED (-23) when
		// the node is already on the added-node list (net.cpp:359-363,
		// CConnman::AddNode returns false). Record the string first; only
		// initiate the manual connection on a fresh add.
		if !s.peerMgr.AddAddedNode(addr) {
			return nil, &RPCError{
				Code:    RPCErrClientNodeAlreadyAdded,
				Message: "Error: Node already added",
			}
		}
		s.peerMgr.ConnectManualPeer(addr)
	case "remove":
		// Core: addnode "remove" raises RPC_CLIENT_NODE_NOT_ADDED (-24) when
		// the node was never added (net.cpp:365-369, CConnman::RemoveAddedNode
		// returns false).
		if !s.peerMgr.RemoveAddedNode(addr) {
			return nil, &RPCError{
				Code:    RPCErrClientNodeNotAdded,
				Message: "Error: Node could not be removed. It has not been added previously.",
			}
		}
		// Disconnect if currently connected (best-effort, matches the prior
		// observable success-path behaviour).
		if peer := s.peerMgr.GetPeer(addr); peer != nil {
			peer.Disconnect()
		}
	default:
		// Core net.cpp addnode: unknown command is RPC_MISC_ERROR (-1).
		return nil, &RPCError{Code: RPCErrMisc, Message: "Invalid command (use add, remove, or onetry)"}
	}

	return nil, nil
}

// ============================================================================
// Mining RPCs
// ============================================================================

// parseGBTClientRules extracts template_request.rules from the GBT argument
// object. Mirrors Core rpc/mining.cpp:715-760 (setClientRules). A missing
// or null template_request yields an empty set, which the caller then
// rejects as missing-segwit. A non-object first argument is a type error.
func parseGBTClientRules(params json.RawMessage) (map[string]struct{}, *RPCError) {
	rules := make(map[string]struct{})
	var args []json.RawMessage
	if err := json.Unmarshal(params, &args); err != nil || len(args) < 1 {
		return rules, nil
	}
	var oparam map[string]interface{}
	if err := json.Unmarshal(args[0], &oparam); err != nil {
		var any interface{}
		_ = json.Unmarshal(args[0], &any)
		return nil, &RPCError{
			Code:    RPCErrTypeError,
			Message: fmt.Sprintf("JSON value of type %s is not of expected type object", jsonTypeName(any)),
		}
	}
	raw, ok := oparam["rules"]
	if !ok || raw == nil {
		return rules, nil
	}
	arr, ok := raw.([]interface{})
	if !ok {
		return nil, &RPCError{
			Code:    RPCErrTypeError,
			Message: fmt.Sprintf("JSON value of type %s is not of expected type array", jsonTypeName(raw)),
		}
	}
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			return nil, &RPCError{
				Code:    RPCErrTypeError,
				Message: fmt.Sprintf("JSON value of type %s is not of expected type string", jsonTypeName(v)),
			}
		}
		rules[s] = struct{}{}
	}
	return rules, nil
}

func (s *Server) handleGetBlockTemplate(params json.RawMessage) (interface{}, *RPCError) {
	if s.templateGen == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Mining not available"}
	}

	// Parse template_request and enforce client rules before generating.
	// Core (rpc/mining.cpp:715-857): missing "segwit" in rules[] is
	// RPC_INVALID_PARAMETER (-8). The live R5 missing-segwit-rule probe
	// is params=[{}].
	setClientRules, rpcErr := parseGBTClientRules(params)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if s.chainParams != nil && s.chainParams.Name == "signet" {
		if _, ok := setClientRules["signet"]; !ok {
			return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "getblocktemplate must be called with the signet rule set (call with {\"rules\": [\"segwit\", \"signet\"]})"}
		}
	}
	if _, ok := setClientRules["segwit"]; !ok {
		return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})"}
	}

	// Generate template with default config
	config := mining.TemplateConfig{
		MinerAddress: nil, // Caller needs to set this
	}

	template, err := s.templateGen.GenerateTemplate(config)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Template generation failed: %v", err)}
	}

	// Build transaction list (Core rpc/mining.cpp:897-935). Per-tx fee and
	// sigops cost come from the template's TxFees / TxSigOpsCost slices
	// (parallel to non-coinbase txs); see mining.selectPackages. depends lists,
	// for every input, the block index of its prevout's tx when that tx is
	// earlier in the block (setTxIndex; the coinbase is index 0).
	txs := make([]BlockTemplateTx, 0, len(template.Block.Transactions)-1)
	txIndex := make(map[wire.Hash256]int, len(template.Block.Transactions))
	for i, tx := range template.Block.Transactions {
		txHash := tx.TxHash()
		txIndex[txHash] = i
		if i == 0 {
			continue // Skip coinbase
		}

		var buf bytes.Buffer
		tx.Serialize(&buf)

		depends := []int{}
		for _, in := range tx.TxIn {
			if idx, ok := txIndex[in.PreviousOutPoint.Hash]; ok {
				depends = append(depends, idx)
			}
		}

		var sigOps, fee int64
		if idx := i - 1; idx < len(template.TxSigOpsCost) {
			sigOps = template.TxSigOpsCost[idx]
		}
		if idx := i - 1; idx < len(template.TxFees) {
			fee = template.TxFees[idx]
		}

		txs = append(txs, BlockTemplateTx{
			Data:    hex.EncodeToString(buf.Bytes()),
			TxID:    txHash.String(),
			Hash:    tx.WTxHash().String(),
			Depends: depends,
			Fee:     fee,
			SigOps:  sigOps,
			Weight:  int64(consensus.CalcTxWeight(tx)),
		})
	}

	// Calculate target
	target := consensus.CompactToBig(template.Block.Header.Bits)
	targetHex := fmt.Sprintf("%064x", target)

	// default_witness_commitment is the coinbase commitment output script
	// the miner places verbatim: OP_RETURN, push 36, aa21a9ed, 32-byte
	// commitment (Core rpc/mining.cpp:1028-1031, validation.cpp
	// GenerateCoinbaseCommitment).
	var witnessCommitment string
	if template.WitnessCommitment != nil {
		commitScript := append([]byte{0x6a, 0x24}, consensus.WitnessCommitmentMagic...)
		commitScript = append(commitScript, template.WitnessCommitment...)
		witnessCommitment = hex.EncodeToString(commitScript)
	}

	// Build rules[] and vbavailable{} per BIP-9 / Core rpc/mining.cpp:950-983.
	//
	// rules[]: active softfork rules the miner must understand.
	//   "csv"     — always present (BIP 68/112/113, buried, always active on mainnet).
	//   "!segwit" — present with "!" prefix once segwit is active (mandatory rule).
	//   "taproot" — present without "!" (informational) once taproot is active.
	//   "!signet" — present on signet networks (mandatory rule).
	//
	// vbavailable{}: BIP-9 deployments currently STARTED or LOCKED_IN, mapped
	//   name → bit number (so pools can signal them in their block version).
	//
	// Reference: bitcoin-core/src/rpc/mining.cpp:950-983.
	var gbtRules []string
	gbtVbavailable := make(map[string]int)

	// Determine tip height for buried-deployment checks.
	tipHeight := template.Height - 1 // template.Height is the NEW block height

	// CSV — always present on any chain where it is active.
	if s.chainParams != nil && tipHeight >= s.chainParams.CSVHeight {
		gbtRules = append(gbtRules, "csv")
	} else {
		// Pre-activation: still include "csv" per Core (always added first).
		gbtRules = append(gbtRules, "csv")
	}

	// fPreSegWit: segwit NOT yet active → emit nothing for segwit/taproot.
	// Post-segwit: emit "!segwit" (mandatory) and "taproot" (informational).
	fPreSegWit := s.chainParams == nil || tipHeight < s.chainParams.SegwitHeight
	if !fPreSegWit {
		gbtRules = append(gbtRules, "!segwit")
		if s.chainParams != nil && tipHeight >= s.chainParams.TaprootHeight {
			gbtRules = append(gbtRules, "taproot")
		}
	}

	// Signet mandatory rule.
	if s.chainParams != nil && s.chainParams.Name == "signet" {
		gbtRules = append(gbtRules, "!signet")
	}

	// BIP-9 vbavailable: STARTED and LOCKED_IN deployments.
	// Core loops gbtstatus.signalling and gbtstatus.locked_in — we replicate
	// that by calling GetDeploymentState for each registered BIP9 deployment.
	if s.chainParams != nil {
		var vbCache *consensus.VersionBitsCache
		var tipNode *consensus.BlockNode
		if s.chainMgr != nil {
			tipNode = s.chainMgr.BestBlockNode()
		}
		for i, dep := range s.chainParams.Deployments {
			state := consensus.GetDeploymentState(dep, i, tipNode, s.chainParams, vbCache)
			if state == consensus.DeploymentStarted || state == consensus.DeploymentLockedIn {
				gbtVbavailable[dep.Name] = dep.Bit
			}
		}
	}

	return &BlockTemplateResult{
		// Core rpc/mining.cpp:948 always lists "proposal" (BIP-23 mode=proposal).
		Capabilities:      []string{"proposal"},
		Version:           template.Block.Header.Version,
		Rules:             gbtRules,
		Vbavailable:       gbtVbavailable,
		Vbrequired:        0,
		PreviousBlockHash: template.Block.Header.PrevBlock.String(),
		Transactions:      txs,
		CoinbaseAux:       map[string]string{},
		CoinbaseValue:     template.CoinbaseValue,
		Target:            targetHex,
		// MinTime: GetMinimumTime(pindexPrev, diffAdjInterval) per Core rpc/mining.cpp:1004.
		// = max(MTP+1, prevBlockTime−MAX_TIMEWARP) at retarget boundaries (BIP-94).
		// Bug fixed: was template.Block.Header.Timestamp (current time, not consensus minimum).
		MinTime:                  template.MinTime,
		Mutable:                  []string{"time", "transactions", "prevblock"},
		NonceRange:               "00000000ffffffff",
		SigOpLimit:               consensus.MaxBlockSigOpsCost,
		SizeLimit:                consensus.MaxBlockSerializedSize, // Core rpc/mining.cpp:1008 MAX_BLOCK_SERIALIZED_SIZE (segwit buried everywhere -> no /4)
		WeightLimit:              consensus.MaxBlockWeight,
		CurTime:                  int64(template.Block.Header.Timestamp),
		Bits:                     fmt.Sprintf("%08x", template.Block.Header.Bits),
		Height:                   template.Height,
		DefaultWitnessCommitment: witnessCommitment,
	}, nil
}

// bip22ResultString maps a submitblock rejection error to the canonical short
// ASCII string defined in BIP-22 and Bitcoin Core BIP22ValidationResult()
// (src/rpc/mining.cpp).  Returns "rejected" for unrecognised errors so callers
// never leak verbose internal messages to mining pools.
func bip22ResultString(err error) string {
	if err == nil {
		return "" // caller should return null (success)
	}
	switch {
	// A reorg that could not disconnect a block of the active chain is a
	// local failure, not a verdict on the submitted block. Core's
	// ActivateBestChainStep fails on DisconnectTip before the block is ever
	// checked, so submitblock's state catcher never fires: "inconclusive"
	// (rpc/mining.cpp submitblock). Checked first: the wrapped cause is a
	// storage error whose text must never reach the catch-all below.
	case errors.Is(err, consensus.ErrDisconnectFailed):
		return "inconclusive"
	// Core AcceptBlockHeader: BLOCK_CACHED_INVALID for a block (or a child of
	// a block) already marked failed; BLOCK_INVALID_PREV for a header whose
	// parent is failed (audit 2026-10-07 BB-3).
	case errors.Is(err, consensus.ErrBlockMarkedInvalid):
		return "duplicate-invalid"
	case errors.Is(err, consensus.ErrInvalidParentHeader):
		return "bad-prevblk"
	// Core AcceptBlockHeader: parent not in the block index is
	// BLOCK_MISSING_PREV "prev-blk-not-found" (validation.cpp:4217).
	case errors.Is(err, consensus.ErrOrphanHeader):
		return "prev-blk-not-found"
	// Proof-of-work failure (hash above target)
	case errors.Is(err, consensus.ErrDifficultyTooLow),
		errors.Is(err, consensus.ErrNegativeTarget),
		errors.Is(err, consensus.ErrTargetTooHigh):
		return "high-hash"
	// nBits field doesn't match required difficulty
	case errors.Is(err, consensus.ErrBadDifficultyBits),
		errors.Is(err, consensus.ErrBadDifficulty):
		return "bad-diffbits"
	// Merkle root
	case errors.Is(err, consensus.ErrBadMerkleRoot):
		return "bad-txnmrklroot"
	// Merkle tree malleability (CVE-2012-2459): the txid list contains a
	// duplicated adjacent pair/subtree, so the (matching) merkle root could
	// have come from a different transaction list. Core CheckMerkleRoot
	// (validation.cpp:3850-3857) reports this as "bad-txns-duplicate" /
	// "duplicate transaction" — distinct from bad-txnmrklroot (root mismatch)
	// above and from bad-txns-BIP30 (dup txid over UTXO) below. This arm was
	// absent, so corpus entries reject-leaf-dup / reject-subtree-dup fell
	// through to the generic "rejected". Decision unchanged; R2 reason-code
	// parity only.
	case errors.Is(err, consensus.ErrBlockMutated):
		return "bad-txns-duplicate"
	// Witness commitment hash mismatch (BIP-141). Core CheckWitnessMalleation
	// validation.cpp:3896: "bad-witness-merkle-match". (A block with witness
	// data but NO commitment output is ErrUnexpectedWitnessInBlock below, not
	// this — Core has no missing-commitment reason.)
	case errors.Is(err, consensus.ErrBadWitnessCommitment):
		return "bad-witness-merkle-match"
	// Witness reserved value shape: coinbase scriptWitness must be exactly one
	// 32-byte stack element, checked BEFORE the commitment-hash compare.
	// Core CheckWitnessMalleation validation.cpp:3883: "bad-witness-nonce-size".
	// This arm was absent, so corpus entry C7-reserved-nonce-31-bytes fell
	// through to the generic "rejected".
	case errors.Is(err, consensus.ErrBadWitnessNonceSize):
		return "bad-witness-nonce-size"
	// Witness data present in a block that does not commit to witness data
	// (no commitment output post-segwit, or any witness pre-segwit).
	// Core CheckWitnessMalleation validation.cpp:3910: "unexpected-witness"
	// (corpus entries C2-witness-tx-no-commitment / C10-commitment-truncated-37b).
	case errors.Is(err, consensus.ErrUnexpectedWitnessInBlock):
		return "unexpected-witness"
	// Negative output value (consensus/tx_check.cpp::CheckTransaction — Core parity)
	case errors.Is(err, consensus.ErrNegativeOutput):
		return "bad-txns-vout-negative"
	// Output value > MAX_MONEY (consensus/tx_check.cpp::CheckTransaction — Core parity)
	case errors.Is(err, consensus.ErrOutputTooLarge):
		return "bad-txns-vout-toolarge"
	// Coinbase scriptSig length (consensus/tx_check.cpp:49 — 2..100 bytes)
	case errors.Is(err, consensus.ErrCoinbaseScriptSize):
		return "bad-cb-length"
	// First transaction is not a coinbase. Core CheckBlock
	// (validation.cpp:3952) emits "bad-cb-missing" / "first tx is not
	// coinbase". This arm was absent, so the error fell through to the
	// generic "rejected" default.
	//
	// Found by the 2026-08-02 corpus sweep, entry F-coinbase-prevout-nonnull:
	// a coinbase whose prevout is non-null fails IsCoinBase(), so Core reports
	// bad-cb-missing. SEVEN of ten impls answered the generic form on this
	// entry — only beamchain and rustoshi were correct — so this is a shared
	// gap, not a blockbrew quirk.
	//
	// Decision is unchanged (the block is rejected either way): R2
	// reason-code parity, not a chain-split fix.
	case errors.Is(err, consensus.ErrFirstTxNotCoinbase):
		return "bad-cb-missing"
	// More than one coinbase in the block. Core CheckBlock validation.cpp:3955
	// emits "bad-cb-multiple" / "more than one coinbase". This arm was absent,
	// so corpus entries A5-two-coinbases / A6-coinbase-at-index2 fell through
	// to the generic "rejected". Decision unchanged; reason-code parity only.
	case errors.Is(err, consensus.ErrMultipleCoinbase):
		return "bad-cb-multiple"
	// Coinbase value / subsidy
	case errors.Is(err, consensus.ErrBadCoinbaseValue):
		return "bad-cb-amount"
	// Sigops budget
	case errors.Is(err, consensus.ErrSigOpsCostTooHigh):
		return "bad-blk-sigops"
	// Block size gate (non-witness size × WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT).
	// Core CheckBlock validation.cpp:3948: state.Invalid(..., "bad-blk-length").
	// An EMPTY block (zero transactions) is part of the SAME Core check —
	// "block.vtx.empty() || ... size limits failed" — so ErrNoTransactions maps
	// to bad-blk-length too (corpus entry A2-empty-block; previously fell
	// through to the generic "rejected").
	case errors.Is(err, consensus.ErrBlockLengthTooHigh),
		errors.Is(err, consensus.ErrNoTransactions):
		return "bad-blk-length"
	// Witness-inclusive block weight gate (GetBlockWeight > MAX_BLOCK_WEIGHT).
	// Core ContextualCheckBlock validation.cpp:4180: state.Invalid(..., "bad-blk-weight").
	case errors.Is(err, consensus.ErrBlockWeightTooHigh):
		return "bad-blk-weight"
	// Missing or already-spent prevout (ConnectBlock input check, CVE-2012-2459 path)
	case errors.Is(err, consensus.ErrMissingInput):
		return "bad-txns-inputs-missingorspent"
	// Empty output vector (CheckTransaction vout.empty()).
	// Core consensus/tx_check.cpp:17: state.Invalid(..., "bad-txns-vout-empty").
	// This fires before the coinbase-specific scriptSig-length check, so a
	// coinbase with an empty vout also reports bad-txns-vout-empty (corpus
	// entries coinbase-empty-vout / empty-vout).
	case errors.Is(err, consensus.ErrNoOutputs):
		return "bad-txns-vout-empty"
	// Empty input vector (CheckTransaction vin.empty()).
	// Core consensus/tx_check.cpp:15: state.Invalid(..., "bad-txns-vin-empty").
	case errors.Is(err, consensus.ErrNoInputs):
		return "bad-txns-vin-empty"
	// Duplicate inputs within one transaction (same outpoint spent twice).
	// Core consensus/tx_check.cpp:44: state.Invalid(..., "bad-txns-inputs-duplicate").
	// Distinct from BIP-30 (ErrDuplicateTx) below: this is CheckTransaction's
	// intra-tx dup-vin gate, not ConnectBlock's dup-txid-over-UTXO gate
	// (corpus entry dup-inputs-within-tx).
	case errors.Is(err, consensus.ErrDuplicateInput):
		return "bad-txns-inputs-duplicate"
	// Non-coinbase transaction with a null prevout.
	// Core consensus/tx_check.cpp:56: state.Invalid(..., "bad-txns-prevout-null").
	case errors.Is(err, consensus.ErrNullInput):
		return "bad-txns-prevout-null"
	// BIP-30 duplicate txid: a transaction whose txid collides with an
	// existing unspent output (would overwrite a live UTXO). Core ConnectBlock
	// validation.cpp:2471: state.Invalid(..., "bad-txns-BIP30"). blockbrew's
	// ErrDuplicateTx/ErrDuplicateCoinbase are raised only from CheckBIP30
	// (blockvalidation.go), so they map to the BIP30 token — NOT the merkle
	// CVE-2012-2459 dup case, which is ErrBlockMutated (corpus entry
	// bip30-duplicate-txid). Previously reported the generic
	// "bad-txns-duplicate" (CheckTransaction's dup-vin token), which is the
	// wrong stage.
	case errors.Is(err, consensus.ErrDuplicateTx),
		errors.Is(err, consensus.ErrDuplicateCoinbase):
		return "bad-txns-BIP30"
	// BIP-34 coinbase height encoding
	case errors.Is(err, consensus.ErrBadBIP34Height):
		return "bad-cb-height"
	// Non-final transaction (IsFinalTx / nLockTime check) and BIP-68
	// SequenceLocks failure (relative locktime not met).
	// Core validation.cpp:2558 maps both to "bad-txns-nonfinal".
	case errors.Is(err, consensus.ErrNonFinalTx),
		errors.Is(err, consensus.ErrSequenceLockNotMet):
		return "bad-txns-nonfinal"
	// Time checks
	case errors.Is(err, consensus.ErrTimestampBeforeMTP),
		errors.Is(err, consensus.ErrTimestampTooEarly):
		return "time-too-old"
	case errors.Is(err, consensus.ErrTimestampTooFar):
		return "time-too-new"
	// Coinbase maturity violation (consensus/tx_verify.cpp::CheckTxInputs).
	// Core: state.Invalid(TX_PREMATURE_SPEND, "bad-txns-premature-spend-of-coinbase")
	case errors.Is(err, consensus.ErrImmatureCoinbase):
		return "bad-txns-premature-spend-of-coinbase"
	// Non-coinbase tx where sum(inputs) < sum(outputs).
	// Core consensus/tx_verify.cpp::CheckTxInputs:
	//   state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout", ...)
	case errors.Is(err, consensus.ErrInsufficientFunds):
		return "bad-txns-in-belowout"
	// Script / signature verification failures (connect-block stage).
	// Core validation.cpp:2122: "block-script-verify-flag-failed (%s)".
	// Covers ErrDisabledOpcode (OP_CAT + 14 peers), ErrScriptFailed,
	// ErrScriptTooLong, ErrScriptNotClean, and any other script engine error
	// that bubbles up as a wrapped "script failed" string.
	case errors.Is(err, script.ErrDisabledOpcode),
		errors.Is(err, script.ErrScriptFailed),
		errors.Is(err, script.ErrScriptTooLong),
		errors.Is(err, script.ErrScriptNotClean):
		return "block-script-verify-flag-failed"
	// Catch-all string match for errors wrapped with fmt.Errorf("tx %d script: ...").
	// The errors.Is chain above covers sentinel errors; this catches the
	// format-wrapped variants that lose the sentinel through multiple wraps.
	default:
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "script") || strings.Contains(msg, "disabled opcode") {
			return "block-script-verify-flag-failed"
		}
		return "rejected"
	}
}

// bip22ResultStringForBlock is bip22ResultString extended with the reject
// reasons that embed a field taken from the block itself. Core's
// ContextualCheckBlockHeader emits strprintf("bad-version(0x%08x)",
// block.nVersion) (validation.cpp:4116) for the mandatory-version-bump gate
// (buried BIP34/66/65), so that rejection carries the offending nVersion inline
// and cannot be a fixed token. blockbrew enforces the same gate in
// CheckBlockContext (ErrBlockVersionTooLow); routing the connect/active-tip
// reject path through this helper produces the exact bad-version(0x%08x) form
// instead of the generic "rejected". The %08x is on the UNSIGNED reinterpret of
// the int32 nVersion, so high-bit (0x80000000) and -1 (0xffffffff) print
// correctly. The side-branch store path already formats this directly (see
// handleSubmitBlock); this keeps the two paths byte-identical.
func bip22ResultStringForBlock(block *wire.MsgBlock, err error) string {
	if errors.Is(err, consensus.ErrBlockVersionTooLow) {
		return fmt.Sprintf("bad-version(0x%08x)", uint32(block.Header.Version))
	}
	return bip22ResultString(err)
}

// checkSideBranchContext runs Core's ContextualCheckBlock for a block that
// submitblock is about to store on a side branch (AcceptBlock,
// validation.cpp:4350-4357), against the block's own parent: its height, the
// parent header and the parent's median-time-past (BIP113 cutoff). verdict is
// a consensus rejection; on one that is not a mutation, the block is marked
// failed as Core's InvalidBlockFound does, so a resubmit answers
// "duplicate-invalid". A bad-version verdict is not marked: Core refuses that
// header before indexing it at all. fault means the parent's MTP window is
// not available, which is no verdict on the block.
func (s *Server) checkSideBranchContext(block *wire.MsgBlock, node *consensus.BlockNode) (verdict, fault error) {
	if node == nil || node.Parent == nil {
		return nil, nil
	}
	mtp, err := node.Parent.GetMedianTimePastChecked()
	if err != nil {
		return nil, err
	}
	prev := node.Parent.Header
	verdict = consensus.CheckBlockContext(block, &prev, node.Height, s.chainParams, uint32(mtp))
	if verdict == nil {
		return nil, nil
	}
	if s.chainMgr != nil && !consensus.IsBlockMutationErr(verdict) &&
		!errors.Is(verdict, consensus.ErrBlockVersionTooLow) {
		_ = s.chainWrite(func() error {
			s.chainMgr.MarkBlockFailed(node.Hash)
			return nil
		})
	}
	return verdict, nil
}

func (s *Server) handleSubmitBlock(params json.RawMessage) (result interface{}, rpcErr *RPCError) {
	// Recover from any panic during block deserialization or processing to
	// prevent a malformed submitblock from crashing the node (DoS vector).
	defer func() {
		if r := recover(); r != nil {
			log.Printf("WARN: panic in handleSubmitBlock recovered: %v", r)
			result = nil
			if consensus.IsAborted() {
				// The panic came from inside a chain mutation, which
				// latched AbortNode (gate 6): a fatal error, not a
				// malformed submission.
				rpcErr = &RPCError{Code: RPCErrVerify, Message: consensus.ErrNodeAborted.Error()}
				return
			}
			rpcErr = &RPCError{Code: RPCErrDeserialization, Message: fmt.Sprintf("Block processing panic: %v", r)}
		}
	}()

	// Gate 6: after AbortNode the node accepts nothing and judges nothing.
	// Core answers a submitblock whose processing hit a FatalError with
	// RPC_VERIFY_ERROR (BIP22ValidationResult: state.IsError()), never a
	// BIP-22 reject token.
	if consensus.IsAborted() {
		return nil, &RPCError{Code: RPCErrVerify, Message: consensus.ErrNodeAborted.Error()}
	}

	// NetworkDisable gate: refuse submissions while a `dumptxoutset
	// rollback` dance is in progress. Mirrors Core's NetworkDisable RAII
	// around TemporaryRollback in rpc/blockchain.cpp::dumptxoutset.
	if s.IsBlockSubmissionPaused() {
		return "rejected: block submission paused (dumptxoutset rollback in progress)", nil
	}

	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing hex parameter"}
	}

	hexStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid hex string"}
	}

	// Reject obviously oversized payloads before decoding hex.
	// A 4MB block encodes to 8MB of hex characters.
	if len(hexStr) > wire.MaxBlockSerializedSize*2 {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "Block hex data exceeds maximum block size"}
	}

	// Decode block
	blockBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "Invalid hex encoding"}
	}

	if len(blockBytes) > wire.MaxBlockSerializedSize {
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "Block data exceeds maximum serialized size"}
	}

	block := &wire.MsgBlock{}
	if err := block.Deserialize(bytes.NewReader(blockBytes)); err != nil {
		// Core-exact decode-failure surface.  bitcoin-core
		// rpc/mining.cpp:1080 throws JSONRPCError(RPC_DESERIALIZATION_ERROR,
		// "Block decode failed") — a FIXED string.  The underlying
		// std::ios_base::failure ("non-canonical ReadCompactSize()",
		// serialize.h:344/350/356) never reaches the client, because
		// DecodeHexBlk swallows it and returns a bare bool.
		//
		// Appending ": %v" here leaked blockbrew's internal decoder text
		// into the message, which is R2 reason-token divergence: the
		// diff-test normalizer extracts the "non-canonical" substring and
		// reports reject:non-canonical against Core's
		// reject:block-decode-failed (corpus
		// _tierc-guards-2026-07-06/C1-noncanonical-compactsize, 4/4 rows).
		// The decision was always identical (both REJECT, tip unchanged) —
		// only the reason string differed.
		//
		// The detail is still worth having, so log it rather than throwing
		// it away (same call the camlcoin handler makes before collapsing
		// to a BIP-22 token).
		log.Printf("rpc: submitblock decode failed: %v", err)
		return nil, &RPCError{Code: RPCErrDeserialization, Message: "Block decode failed"}
	}

	// Validate block sanity
	if s.chainParams == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Chain params not configured"}
	}

	// CheckBlockSanity covers PoW, merkle root, weight, sigops, etc.
	// Failures are mapped to BIP-22 result strings (not RPC errors) per spec.
	if err := consensus.CheckBlockSanity(block, s.chainParams.PowLimit); err != nil {
		return bip22ResultStringForBlock(block, err), nil
	}

	// Add header to index.
	//
	// minPowChecked=TRUE. Core's min_pow_checked is a CALLER-SUPPLIED
	// anti-DoS assertion, not a property of the header: AcceptBlockHeader
	// refuses to create a NEW index entry when the caller did not vouch —
	//
	//	if (!min_pow_checked) {
	//	    LogDebug(BCLog::VALIDATION, "%s: not adding new block header %s,
	//	            missing anti-dos proof-of-work validation\n", ...);
	//	    return state.Invalid(BlockValidationResult::BLOCK_HEADER_LOW_WORK,
	//	                         "too-little-chainwork");
	//	}
	//	                              (bitcoin-core validation.cpp:4229-4233)
	//
	// — and every RPC entry point in Core hard-codes the vouch, because an
	// authenticated RPC caller is not the flooding peer the gate exists to
	// stop: submitblock passes /*min_pow_checked=*/true (rpc/mining.cpp:1095),
	// as do generateblock (:157) and submitheader (:1138). The gate's real
	// caller is net_processing, which only vouches after the headers-presync
	// anti-DoS check has run.
	//
	// This site passed FALSE, so blockbrew's analogue — "reject unless the
	// new tip's cumulative work already meets MinimumChainWork"
	// (headerindex.go:474-479) — ran on the RPC path. On a normally-synced
	// mainnet node the tip's work is astronomically past the threshold and
	// nothing was ever observed. At an assumeUTXO snapshot base it is fatal
	// and PERMANENT: the base is a real early-chain block (6299, cumulative
	// work 0x189c189c189c) many orders of magnitude below mainnet's
	// nMinimumChainWork, so EVERY child of the base was refused before it
	// could be indexed, and submitblock answered a bare "rejected" for a
	// block Core accepts. That is the divergence the 2026-09-05 boundary
	// campaign caught at block 6300 (run 20260905T174115Z). The same hole
	// exists on any node that is legitimately below the threshold — a
	// genesis-IBD mainnet node fed by submitblock — the snapshot base just
	// makes it inescapable, since nothing can ever raise the work.
	//
	// handleSubmitHeader has vouched since 200b5ba (2026-06-24), when the
	// submitheader review caught exactly this divergence on the method it was
	// reviewing; the pre-existing submitblock site was out of that scope and
	// was left behind. The two RPCs now agree with each other and with Core.
	//
	// This grants an RPC caller no capability it did not already have:
	// submitheader admits the identical header today. The P2P arm
	// (p2p/sync.go:2686, an unrequested block message) still passes false,
	// which is where Core's anti-DoS assertion actually belongs.
	hash := block.Header.BlockHash()
	hdrNode, err := s.headerIndex.AddHeader(block.Header, true)
	if err != nil {
		if errors.Is(err, consensus.ErrDuplicateHeader) {
			// A known HEADER is not a duplicate BLOCK.
			//
			// Core answers "duplicate" only when the block DATA was already
			// known AND accepted — `if (!new_block && accepted)` after an
			// UNCONDITIONAL ProcessNewBlock (rpc/mining.cpp:1094-1098). It
			// looks up only the PARENT hash beforehand, and solely to run
			// UpdateUncommittedBlockStructures. The header-lookup early-return
			// at mining.cpp:742-749 belongs to getblocktemplate "proposal"
			// mode, NOT to submitblock.
			//
			// Returning here on a known header meant a block whose header had
			// already arrived — via submitheader, or over P2P ahead of its
			// body — could never be submitted at all: the body was never
			// stored and ProcessSubmittedBlock never ran, while the caller was
			// told "duplicate". Proven directly: with a prior submitheader,
			// submitblock answered "duplicate" and getblockcount stayed 0;
			// without it, the same blocks connected and getblockcount reached
			// 2.
			//
			// It also silently defeated boot-smoke's own mitigation —
			// feed_bodies counts BIP-22 "duplicate" as accepted, so the gate
			// reported "bodies via submitblock: 299" while ZERO bodies were
			// stored. blockbrew was added to BODY_FEED_IMPLS on 2026-07-15 to
			// fix exactly the bg-validator "failed to get block at height 1"
			// error that this bug then re-created; the mitigation has been
			// inert since the day it landed.
			//
			// StatusDataStored mirrors Core's BLOCK_HAVE_DATA, so it is the
			// faithful analogue of Core's `!new_block`.
			existing := s.headerIndex.GetNode(hash)
			if existing == nil {
				return bip22ResultStringForBlock(block, err), nil
			}
			// Core AcceptBlockHeader: a known header whose block is marked
			// failed (BLOCK_FAILED_MASK — invalidateblock, a verdict, or a
			// failed ancestor) answers BLOCK_CACHED_INVALID
			// "duplicate-invalid" and is never activated. This path used to
			// answer "duplicate" and call ProcessSubmittedBlock, which
			// reconnected an invalidated block and stamped it FullyValid
			// while it was still flagged Invalid (audit 2026-10-07 BB-3).
			if existing.Status.IsInvalid() {
				return "duplicate-invalid", nil
			}
			if existing.Status&consensus.StatusDataStored != 0 {
				// #73: a stored body is NOT proof the block was ever
				// CONNECTED. Core's submitblock answers "duplicate" for a
				// known block but STILL runs ProcessNewBlock unconditionally
				// (rpc/mining.cpp:1094-1098), whose ActivateBestChain will
				// connect a stored-but-unconnected best-chain block. Our
				// early return skipped that, so "duplicate" permanently
				// blocked the manual repair path for the 964241 strand
				// (submitblock(964241)="duplicate", tip stayed 964240).
				// Match Core: if the block is not on the active chain at
				// its height, attempt activation before answering.
				onActive := false
				if s.chainDB != nil {
					if ah, herr := s.chainDB.GetBlockHashByHeight(existing.Height); herr == nil && ah == hash {
						onActive = true
					}
				}
				if !onActive && s.chainMgr != nil {
					if perr := s.chainWrite(func() error { return s.chainMgr.ProcessSubmittedBlock(block) }); perr != nil &&
						!errors.Is(perr, consensus.ErrSideBranchAccepted) {
						log.Printf("rpc: submitblock duplicate-activation of %s (h=%d) failed: %v",
							hash.String()[:16], existing.Height, perr)
					}
				}
				return "duplicate", nil
			}
			// Header known, body not — fall through and process the block.
			hdrNode = existing
		} else {
			return bip22ResultStringForBlock(block, err), nil
		}
	}

	// Active-tip vs side-branch discrimination (mirrors the P2P
	// unsolicited-vs-inflight split closed in #126 / sync.go:1848).
	//
	// #126 (2026-05-27 — folded body store into ConnectBlock's atomic batch)
	// turned the standalone chainDB.StoreBlock into a no-op on the active-tip
	// path: ConnectBlock now stages StoreBlockAtBatch alongside undo + height
	// map + chainstate. The pre-store remains useful only for the
	// side-branch case (ProcessSubmittedBlock → ReorgTo loads each connect
	// node via chainDB.GetBlock, so the just-submitted side-branch body must
	// already be on disk).
	//
	// Discriminate here on parent==tip so the active-tip arm skips the
	// redundant write. Mirrors haskoin commit f768a01 which removed
	// putBlock from submitBlock's active-tip arm but retained it inside
	// submitBlockSideBranch.
	isActiveTip := false
	if s.chainMgr != nil {
		tipHash, _ := s.chainMgr.BestBlock()
		isActiveTip = block.Header.PrevBlock == tipHash
	}

	// Side-branch pre-store (NOT removed): if the parent is not the active
	// tip, ProcessSubmittedBlock will route through ReorgTo (if heavier) or
	// store the block as a side-branch (if lighter). Both arms need the body
	// resident on disk — ReorgTo replays the block via chainDB.GetBlock, and
	// the side-branch-stored arm needs the body durable for a future reorg
	// dispatch when a sibling extends this branch past tip work.
	if !isActiveTip && s.chainDB != nil {
		// Block-contextual gates on the side-branch store path.
		//
		// Core's AcceptBlock runs CheckBlock + ContextualCheckBlock
		// (validation.cpp:4350-4357) on EVERY block it is about to write,
		// including a lower- or equal-work side branch it will not connect:
		// finality (bad-txns-nonfinal), BIP34 (bad-cb-height), the witness
		// commitment / unexpected-witness, and the witness-inclusive weight
		// (bad-blk-weight). This arm used to run only the witness commitment
		// and the BIP34/66/65 header version (corpus sweep 2026-08-02,
		// submitblock-sidebranch/bad-version-v3), so any other contextual
		// failure was stored and answered "inconclusive". CheckBlockContext is
		// the same function ConnectBlock runs on the active-tip arm, given the
		// side block's own parent, height and parent MTP; it covers both
		// earlier gates, and bip22ResultStringForBlock keeps the
		// bad-version(0x%08x) form.
		if verdict, fault := s.checkSideBranchContext(block, hdrNode); fault != nil {
			return nil, &RPCError{Code: RPCErrVerify, Message: fault.Error()}
		} else if verdict != nil {
			return bip22ResultStringForBlock(block, verdict), nil
		}
		if err := s.chainDB.StoreBlock(hash, block); err != nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to store block: %v", err)}
		}
		// The body is on disk: record it on the index node, as Core's
		// AcceptBlock does via ReceivedBlockTransactions (BLOCK_HAVE_DATA)
		// right after WriteBlock and before ActivateBestChain. Without it a
		// lighter side-branch block stayed "header only" in the index, so the
		// already-have check above (Core's fAlreadyHave) missed on a resubmit
		// and answered "inconclusive" again where Core answers "duplicate".
		s.headerIndex.MarkDataStored(hash)
		if s.chainMgr != nil {
			s.chainMgr.GetHeaderIndex().MarkDataStored(hash)
		}
	}

	// Add header to index before connecting (ignore duplicate — headers may
	// already be present from P2P header sync). minPowChecked=true for the
	// same reason as the first AddHeader above (Core rpc/mining.cpp:1095):
	// leaving it false here would re-reject the header this handler just
	// admitted whenever the two indexes are distinct objects.
	if s.chainMgr != nil {
		if _, err := s.chainMgr.GetHeaderIndex().AddHeader(block.Header, true); err != nil && !errors.Is(err, consensus.ErrDuplicateHeader) {
			return bip22ResultStringForBlock(block, err), nil
		}

		// ProcessSubmittedBlock decouples block storage from active-chain
		// extension (Pattern Y closure 2026-05-05; cross-impl reference
		// rustoshi 68a422b). Three outcomes:
		//
		//   nil                       → block extended active chain or
		//                                triggered a reorg → BIP-22 null
		//                                ("accept").
		//   ErrSideBranchAccepted     → block stored on a non-active
		//                                branch with insufficient work to
		//                                overtake tip → BIP-22 "inconclusive"
		//                                (Core convention, rpc/mining.cpp
		//                                ::submitblock).
		//   other error               → connection / validation failure,
		//                                map via bip22ResultString.
		//
		// This mirrors Bitcoin Core's split between AcceptBlock (storage +
		// header index entry) and ActivateBestChain (tip selection) in
		// validation.cpp.
		if err := s.chainWrite(func() error { return s.chainMgr.ProcessSubmittedBlock(block) }); err != nil {
			if errors.Is(err, consensus.ErrSideBranchAccepted) {
				return "inconclusive", nil
			}
			// Gate 6: a system fault (failed chainstate write, coins-DB read
			// error, AbortNode) is not a BIP-22 verdict. It used to fall
			// through to the generic "rejected" (or, for a coins-DB read
			// error, "bad-txns-inputs-missingorspent"). Core:
			// BIP22ValidationResult -> state.IsError() -> RPC_VERIFY_ERROR.
			if consensus.IsSystemFault(err) || consensus.IsAborted() {
				return nil, &RPCError{Code: RPCErrVerify, Message: err.Error()}
			}
			return bip22ResultStringForBlock(block, err), nil
		}

		// Core re-evaluates the IBD latch in ConnectTip on every block connect,
		// regardless of source (P2P or submitblock). The sync loop only does so
		// on the block-download drain path, so a chain advanced purely via
		// submitblock would never leave IBD. Trigger the same recheck here.
		if s.syncMgr != nil {
			s.syncMgr.RefreshIBDStatus()
		}
	}

	// Broadcast to peers
	if s.peerMgr != nil {
		// TODO: Broadcast block inv to peers
	}

	return nil, nil // null = success per BIP-22
}

// handleSubmitBlockBatch processes multiple blocks in a single RPC call.
// Params: [[hex1, hex2, ...]]  — array of hex-encoded block strings.
// Returns: [null, null, "error-string", ...] — per-block results.
func (s *Server) handleSubmitBlockBatch(params json.RawMessage) (result interface{}, rpcErr *RPCError) {
	// Recover from any panic during batch block processing.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("WARN: panic in handleSubmitBlockBatch recovered: %v", r)
			result = nil
			rpcErr = &RPCError{Code: RPCErrDeserialization, Message: fmt.Sprintf("Batch block processing panic: %v", r)}
		}
	}()

	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}
	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing hex array parameter"}
	}

	hexArr, ok := args[0].([]interface{})
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "First parameter must be an array of hex strings"}
	}

	results := make([]interface{}, len(hexArr))
	for i, raw := range hexArr {
		hexStr, ok := raw.(string)
		if !ok {
			results[i] = "invalid hex string"
			continue
		}

		if len(hexStr) > wire.MaxBlockSerializedSize*2 {
			results[i] = "block hex data exceeds maximum block size"
			continue
		}

		blockBytes, err := hex.DecodeString(hexStr)
		if err != nil {
			results[i] = "invalid hex encoding"
			continue
		}

		if len(blockBytes) > wire.MaxBlockSerializedSize {
			results[i] = "block data exceeds maximum serialized size"
			continue
		}

		block := &wire.MsgBlock{}
		if err := block.Deserialize(bytes.NewReader(blockBytes)); err != nil {
			results[i] = fmt.Sprintf("block decode failed: %v", err)
			continue
		}

		if s.chainParams != nil {
			if err := consensus.CheckBlockSanity(block, s.chainParams.PowLimit); err != nil {
				results[i] = fmt.Sprintf("block sanity check failed: %v", err)
				continue
			}
		}

		hash := block.Header.BlockHash()
		// minPowChecked=true: same as submitblock — Core hard-codes the vouch
		// at every RPC block-submission entry point (rpc/mining.cpp:1095); the
		// anti-DoS assertion is net_processing's to make, not an authenticated
		// caller's. See the long note in handleSubmitBlock.
		if _, err := s.headerIndex.AddHeader(block.Header, true); err != nil && err != consensus.ErrDuplicateHeader {
			results[i] = fmt.Sprintf("header validation failed: %v", err)
			continue
		}

		// Active-tip vs side-branch discrimination — same logic as
		// handleSubmitBlock above. ConnectBlock now stages the body via
		// StoreBlockAtBatch on the active-tip path (#126), so the standalone
		// pre-store is redundant there. The side-branch path (ConnectBlock
		// post-IBD dispatching ReorgTo on heavier-work mismatch) STILL needs
		// the body on disk because ReorgTo calls chainDB.GetBlock per connect
		// node. Mirrors haskoin f768a01 + the P2P arm split closed in #126.
		isActiveTipBatch := false
		if s.chainMgr != nil {
			tipHash, _ := s.chainMgr.BestBlock()
			isActiveTipBatch = block.Header.PrevBlock == tipHash
		}

		if !isActiveTipBatch && s.chainDB != nil {
			// Same AcceptBlock-time contextual gate as handleSubmitBlock.
			if verdict, fault := s.checkSideBranchContext(block, s.headerIndex.GetNode(hash)); fault != nil {
				results[i] = fmt.Sprintf("block context check failed: %v", fault)
				continue
			} else if verdict != nil {
				results[i] = fmt.Sprintf("block context check failed: %v", verdict)
				continue
			}
			if err := s.chainDB.StoreBlock(hash, block); err != nil {
				results[i] = fmt.Sprintf("failed to store block: %v", err)
				continue
			}
		}

		if s.chainMgr != nil {
			if _, err := s.chainMgr.GetHeaderIndex().AddHeader(block.Header, true); err != nil && err != consensus.ErrDuplicateHeader {
				results[i] = fmt.Sprintf("failed to add header: %v", err)
				continue
			}
			// Through the marker gate (ConnectOrAdoptBlock), not raw
			// ConnectBlock: after a halted recovery the tip sits below the
			// coins marker and a submitted block may already be in the
			// persisted UTXO set, where re-applying it re-adds coins later
			// blocks already spent.
			if err := s.chainWrite(func() error { return s.chainMgr.ConnectOrAdoptBlock(block) }); err != nil {
				results[i] = fmt.Sprintf("block connection failed: %v", err)
				continue
			}
		}

		results[i] = nil // success
	}

	return results, nil
}

// ============================================================================
// Fee Estimation RPCs
// ============================================================================

func (s *Server) handleEstimateSmartFee(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	confTarget := 6 // Default
	if len(args) >= 1 {
		if v, ok := args[0].(float64); ok {
			// Core: ParseConfirmTarget (rpc/util.cpp) reads conf_target with
			// getInt<int> and then REJECTS anything outside
			// [1, HighestTargetTracked] -- it does not clamp, and it does not
			// substitute a default. Answering for a target the caller never
			// asked about, as a success, is the fabrication this closes.
			if v != float64(int64(v)) || v < math.MinInt32 || v > math.MaxInt32 {
				return nil, &RPCError{Code: RPCErrMiscError, Message: "JSON integer out of range"}
			}
			confTarget = int(v)
		}
	}
	if confTarget < 1 || confTarget > 1008 {
		return nil, &RPCError{
			Code:    RPCErrInvalidParameter,
			Message: "Invalid conf_target, must be between 1 and 1008",
		}
	}
	// estimate_mode (positional 1): Core validates it with FeeModeFromString
	// (common/messages.cpp), case-insensitively, and rejects anything else.
	if len(args) >= 2 && args[1] != nil {
		mode, ok := args[1].(string)
		if !ok {
			return nil, &RPCError{
				Code:    RPCErrTypeError,
				Message: fmt.Sprintf("JSON value of type %s is not of expected type string", jsonTypeName(args[1])),
			}
		}
		switch strings.ToUpper(mode) {
		case "UNSET", "ECONOMICAL", "CONSERVATIVE":
		default:
			return nil, &RPCError{
				Code:    RPCErrInvalidParameter,
				Message: `Invalid estimate_mode parameter, must be one of: "unset", "economical", "conservative"`,
			}
		}
	}

	// Use the bucket-based fee estimator if available, otherwise fall back to mempool heuristic
	var feeRate float64
	var actualTarget int
	if s.feeEstimator != nil {
		feeRate, actualTarget = s.feeEstimator.EstimateSmartFee(confTarget)
	} else if s.mempool != nil {
		feeRate = s.mempool.EstimateFee(confTarget)
		actualTarget = confTarget
	}

	if feeRate <= 0 {
		return &SmartFeeResult{
			Errors: []string{"Insufficient data or no feerate found"},
			Blocks: confTarget,
		}, nil
	}

	// Convert from sat/vB to BTC/kvB
	feeRateBTC := feeRate / satoshiPerBitcoin * 1000

	blocks := confTarget
	if actualTarget > 0 {
		blocks = actualTarget
	}
	return &SmartFeeResult{
		FeeRate: feeRateBTC,
		Blocks:  blocks,
	}, nil
}

// ============================================================================
// Control RPCs
// ============================================================================

// handleStop asks the daemon to shut down and returns at once. Core: `stop`
// calls StartShutdown() (rpc/server.cpp) — the same path SIGTERM takes — and
// the reply goes out before the HTTP server stops.
//
// It used to call s.Stop() itself: that closed only the RPC HTTP server and
// left the node running with no RPC (a no-op stop), and a SIGTERM afterwards
// then ran Stop a second time and panicked on the already-closed channel. Now
// it only signals; the daemon's main loop runs the full shutdown, which stops
// this server exactly once.
// The reply string is Core's CLIENT_NAME " stopping" (rpc/server.cpp:147).
func (s *Server) handleStop() (interface{}, *RPCError) {
	s.RequestStop()
	return "Bitcoin Core stopping", nil
}

// handleFlushChainState durably flushes the chainstate memtable to disk and
// returns null on success. NOT a Bitcoin Core RPC — Core flushes internally via
// FlushStateToDisk (on shutdown, gettxoutsetinfo, etc.) and exposes no
// flushchainstate RPC. This is the hashhog convention used by
// tools/stop_mainnet.sh, which pipes flushchainstate -> SIGTERM -> (SIGKILL
// fallback). Flushing first shrinks pebble's memtable so the subsequent
// graceful Close() writes less, narrowing the window in which the SIGKILL
// fallback could land mid-write and corrupt the chainstate (missing sstables —
// see receipts/GEN-BREW-pebble-corruption-sigkill.md). Same RPC-parity gap
// previously noted for rustoshi/lunarblock.
func (s *Server) handleFlushChainState() (interface{}, *RPCError) {
	if s.chainDB == nil {
		return nil, &RPCError{Code: RPCErrMisc, Message: "chain database unavailable"}
	}
	// The flush runs on its own goroutine so that a node shutting down does
	// not wait for it: on an I/O-saturated disk a memtable flush outlasts
	// stop_mainnet.sh's 10 s curl, the SIGTERM that follows finds this
	// handler still running, and the RPC server's Stop then waited its full
	// drain timeout for it at every mainnet stop ("RPC server stop error:
	// context deadline exceeded"). Nothing is lost by not waiting: the
	// shutdown sequence syncs the WAL and closes the database itself.
	done := make(chan error, 1)
	go func() { done <- s.chainDB.Flush() }()
	select {
	case err := <-done:
		if err != nil {
			return nil, &RPCError{Code: RPCErrMisc, Message: fmt.Sprintf("flushchainstate failed: %v", err)}
		}
		return nil, nil
	case <-s.shutdown:
		return nil, &RPCError{Code: RPCErrMisc, Message: "flushchainstate interrupted: node is shutting down (the shutdown sequence makes the chainstate durable)"}
	}
}

func (s *Server) handleUptime() (interface{}, *RPCError) {
	return int64(time.Since(s.startTime).Seconds()), nil
}

func (s *Server) handleGetInfo() (interface{}, *RPCError) {
	// Deprecated but included for compatibility
	var blocks int32
	if s.chainMgr != nil {
		_, blocks = s.chainMgr.BestBlock()
	}

	connections := 0
	if s.peerMgr != nil {
		out, in := s.peerMgr.PeerCount()
		connections = out + in
	}

	return map[string]interface{}{
		"version":         1,
		"protocolversion": 70016,
		"blocks":          blocks,
		"connections":     connections,
		"proxy":           "",
		"difficulty":      1.0,
		"testnet":         false,
		"relayfee":        0.00001,
	}, nil
}

// ============================================================================
// Helper Functions
// ============================================================================

// calcBlockWeight calculates the weight of a block.
func calcBlockWeight(block *wire.MsgBlock) int {
	weight := int64(0)
	for _, tx := range block.Transactions {
		weight += consensus.CalcTxWeight(tx)
	}
	// Add header weight (80 bytes * 4 = 320)
	weight += 80 * consensus.WitnessScaleFactor
	return int(weight)
}

// buildTxResult builds a TxResult from a transaction.
func buildTxResult(tx *wire.MsgTx, isCoinbase bool) *TxResult {
	// Serialize for size calculation
	var buf bytes.Buffer
	tx.Serialize(&buf)
	size := buf.Len()

	var noWitBuf bytes.Buffer
	tx.SerializeNoWitness(&noWitBuf)

	weight := int(consensus.CalcTxWeight(tx))
	vsize := (weight + 3) / 4

	// Build vin
	vin := make([]VinResult, len(tx.TxIn))
	for i, in := range tx.TxIn {
		if isCoinbase && i == 0 {
			vin[i] = VinResult{
				Coinbase: hex.EncodeToString(in.SignatureScript),
				Sequence: in.Sequence,
			}
		} else {
			var scriptSig *Script
			if len(in.SignatureScript) > 0 {
				scriptSig = &Script{
					Hex: hex.EncodeToString(in.SignatureScript),
					Asm: "", // Would need script disassembler
				}
			}

			var witness []string
			if len(in.Witness) > 0 {
				witness = make([]string, len(in.Witness))
				for j, w := range in.Witness {
					witness[j] = hex.EncodeToString(w)
				}
			}

			vin[i] = VinResult{
				TxID:        in.PreviousOutPoint.Hash.String(),
				Vout:        in.PreviousOutPoint.Index,
				ScriptSig:   scriptSig,
				TxInWitness: witness,
				Sequence:    in.Sequence,
			}
		}
	}

	// Build vout
	vout := make([]VoutResult, len(tx.TxOut))
	for i, out := range tx.TxOut {
		scriptType := "unknown"
		if consensus.IsP2PKH(out.PkScript) {
			scriptType = "pubkeyhash"
		} else if consensus.IsP2SH(out.PkScript) {
			scriptType = "scripthash"
		} else if consensus.IsP2WPKH(out.PkScript) {
			scriptType = "witness_v0_keyhash"
		} else if consensus.IsP2WSH(out.PkScript) {
			scriptType = "witness_v0_scripthash"
		} else if consensus.IsP2TR(out.PkScript) {
			scriptType = "witness_v1_taproot"
		} else if len(out.PkScript) > 0 && out.PkScript[0] == 0x6a {
			scriptType = "nulldata"
		}

		vout[i] = VoutResult{
			Value: float64(out.Value) / satoshiPerBitcoin,
			N:     i,
			ScriptPubKey: ScriptPubKey{
				Hex:  hex.EncodeToString(out.PkScript),
				Asm:  "", // Would need script disassembler
				Type: scriptType,
			},
		}
	}

	return &TxResult{
		TxID:     tx.TxHash().String(),
		Hash:     tx.WTxHash().String(),
		Version:  tx.Version,
		Size:     size,
		VSize:    vsize,
		Weight:   weight,
		LockTime: tx.LockTime,
		Vin:      vin,
		Vout:     vout,
		Hex:      hex.EncodeToString(buf.Bytes()),
	}
}

// ============================================================================
// Descriptor RPCs
// ============================================================================

func (s *Server) handleGetDescriptorInfo(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [descriptor]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing descriptor parameter"}
	}

	desc, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid descriptor"}
	}

	// Determine network from chain params
	net := s.getNetwork()

	// Get descriptor info
	info, err := wallet.GetDescriptorInfo(desc, net)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidAddressOrKey, Message: err.Error()}
	}

	return &DescriptorInfoResult{
		Descriptor:     info.Descriptor,
		Checksum:       info.Checksum,
		IsRange:        info.IsRange,
		IsSolvable:     info.IsSolvable,
		HasPrivateKeys: info.HasPrivateKeys,
	}, nil
}

func (s *Server) handleDeriveAddresses(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [descriptor, [start, end]]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing descriptor parameter"}
	}

	desc, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid descriptor"}
	}

	// Core Parse(..., require_checksum=true) (output_script.cpp:315).
	// Missing/bad checksum is RPC_INVALID_ADDRESS_OR_KEY (-5), not a
	// silent accept. The live R5 missing-checksum probe is a bare wpkh().
	if err := wallet.RequireDescriptorChecksum(desc); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidAddressOrKey, Message: err.Error()}
	}

	// Parse optional range parameter
	var start, end uint32 = 0, 0
	if len(args) >= 2 {
		// Range can be a number or [start, end] array
		switch r := args[1].(type) {
		case float64:
			// Single number means [0, n]
			end = uint32(r)
		case []interface{}:
			if len(r) == 2 {
				if s, ok := r[0].(float64); ok {
					start = uint32(s)
				}
				if e, ok := r[1].(float64); ok {
					end = uint32(e)
				}
			}
		}
	}

	// Determine network from chain params
	net := s.getNetwork()

	// Parse descriptor to check if it's ranged
	parsed, err := wallet.ParseDescriptor(desc, net)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidAddressOrKey, Message: err.Error()}
	}

	// Core output_script.cpp:320-326: range is forbidden on an un-ranged
	// descriptor (-8) and required on a ranged one (-8).
	if !parsed.IsRange() && len(args) >= 2 {
		return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "Range should not be specified for an un-ranged descriptor"}
	}
	if parsed.IsRange() && len(args) < 2 {
		return nil, &RPCError{Code: RPCErrInvalidParameter, Message: "Range must be specified for a ranged descriptor"}
	}

	// For non-ranged descriptors, derive a single address
	if !parsed.IsRange() {
		addresses, err := wallet.DeriveAddresses(desc, net, 0, 0)
		if err != nil {
			return nil, &RPCError{Code: RPCErrInvalidAddressOrKey, Message: err.Error()}
		}
		return addresses, nil
	}

	addresses, err := wallet.DeriveAddresses(desc, net, start, end)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: err.Error()}
	}

	return addresses, nil
}

// getNetwork returns the address.Network based on chain params.
func (s *Server) getNetwork() address.Network {
	if s.chainParams == nil {
		return address.Mainnet
	}
	switch s.chainParams.Name {
	case "testnet4", "testnet":
		return address.Testnet
	case "regtest":
		return address.Regtest
	case "signet":
		return address.Signet
	default:
		return address.Mainnet
	}
}

// ============================================================================
// AssumeUTXO RPCs
// ============================================================================

// handleDumpTxOutSet implements the dumptxoutset RPC. Mirrors Bitcoin Core
// (rpc/blockchain.cpp:dumptxoutset) including the optional rollback path.
//
// Accepted parameter shapes (positional, JSON array):
//
//	[path]                              -> "latest" (existing behavior)
//	[path, "latest"]                    -> equivalent to above
//	[path, "rollback"]                  -> rollback to the highest assumeutxo
//	                                        height <= current tip
//	[path, "rollback", {"rollback": h}] -> rollback to a specific height/hash
//	[path, "",         {"rollback": h}] -> same; "type" omitted
//
// Behavior on rollback:
//  1. Resolve target node via header index (height or block-hash string).
//  2. Use ChainManager.ReorgTo(target) to disconnect the active tip back to
//     the target. Because target is on the active chain, FindFork(tip,target)
//     == target and ReorgTo just disconnects without reconnecting anything.
//  3. Write the snapshot at the rolled-back tip.
//  4. Re-apply blocks back to the original tip via ReorgTo(originalTip).
//
// If step (4) fails (block data missing on disk, etc.) the chain is left
// at the lower height and the error is returned to the caller. The dump
// itself has already been written.
func (s *Server) handleDumpTxOutSet(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [path, type?, options?]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing path parameter"}
	}

	path, ok := args[0].(string)
	if !ok || path == "" {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid path"}
	}

	snapshotType := ""
	if len(args) >= 2 {
		if args[1] != nil {
			st, stOK := args[1].(string)
			if !stOK {
				return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid type parameter (must be string)"}
			}
			snapshotType = st
		}
	}

	var rollbackOpt interface{}
	rollbackSpecified := false
	if len(args) >= 3 && args[2] != nil {
		opts, optsOK := args[2].(map[string]interface{})
		if !optsOK {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid options parameter (must be object)"}
		}
		if v, present := opts["rollback"]; present {
			rollbackOpt = v
			rollbackSpecified = true
		}
	}

	// Reject contradictory inputs (Core: rpc/blockchain.cpp:3117).
	if rollbackSpecified && snapshotType != "" && snapshotType != "rollback" {
		return nil, &RPCError{
			Code:    RPCErrInvalidParams,
			Message: fmt.Sprintf("Invalid snapshot type %q specified with rollback option", snapshotType),
		}
	}

	if s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Chain manager not available"}
	}

	// Snapshot the current ("real") tip up front.
	originalTipHash, originalTipHeight := s.chainMgr.BestBlock()
	originalTipNode := s.chainMgr.BestBlockNode()

	// Resolve target node.
	var targetNode *consensus.BlockNode
	switch {
	case rollbackSpecified:
		var rerr *RPCError
		targetNode, rerr = s.resolveRollbackTarget(rollbackOpt)
		if rerr != nil {
			return nil, rerr
		}
	case snapshotType == "rollback":
		// Default: highest assumeutxo height <= current tip. Routed through
		// the same AssumeUTXOParamsForNetwork chokepoint as loadtxoutset/
		// -load-snapshot so this sees the regtest Core-parity table and any
		// campaign-appended entries too (not just the immutable mainnet/
		// testnet4 chainparams table).
		auParams := consensus.AssumeUTXOParamsForNetwork(s.chainParams)
		if auParams == nil || len(auParams.Data) == 0 {
			return nil, &RPCError{
				Code:    RPCErrInvalidParams,
				Message: "No assumeutxo snapshot heights available for this network",
			}
		}
		var bestHeight int32 = -1
		var bestData *consensus.AssumeUTXOData
		for i := range auParams.Data {
			d := &auParams.Data[i]
			if d.Height <= originalTipHeight && d.Height > bestHeight {
				bestHeight = d.Height
				bestData = d
			}
		}
		if bestData == nil {
			return nil, &RPCError{
				Code: RPCErrInvalidParams,
				Message: fmt.Sprintf(
					"No assumeutxo snapshot height <= current tip height %d", originalTipHeight),
			}
		}
		// Prefer header-index lookup by hash (definitive); fall back to height.
		if s.headerIndex != nil {
			if n := s.headerIndex.GetNode(bestData.BlockHash); n != nil {
				targetNode = n
			}
		}
		if targetNode == nil && originalTipNode != nil {
			targetNode = originalTipNode.GetAncestor(bestData.Height)
		}
		if targetNode == nil {
			return nil, &RPCError{
				Code: RPCErrInternal,
				Message: fmt.Sprintf(
					"Could not locate assumeutxo target block at height %d", bestData.Height),
			}
		}
	case snapshotType == "" || snapshotType == "latest":
		// Stay at the current tip — no rollback.
		targetNode = originalTipNode
	default:
		return nil, &RPCError{
			Code: RPCErrInvalidParams,
			Message: fmt.Sprintf(
				"Invalid snapshot type %q specified. Please specify \"rollback\" or \"latest\"",
				snapshotType),
		}
	}

	// Bail out cleanly if we're being asked to roll back but have no path.
	if targetNode == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Could not resolve target block"}
	}

	// If the target is above the active tip, that's a forward jump we can't do.
	if targetNode.Height > originalTipHeight {
		return nil, &RPCError{
			Code: RPCErrInvalidParams,
			Message: fmt.Sprintf(
				"Target height %d is above current tip %d", targetNode.Height, originalTipHeight),
		}
	}

	// Verify target is on the active chain (otherwise rollback is undefined).
	if originalTipNode != nil && targetNode.Height < originalTipHeight {
		ancestor := originalTipNode.GetAncestor(targetNode.Height)
		if ancestor == nil || ancestor.Hash != targetNode.Hash {
			return nil, &RPCError{
				Code: RPCErrInvalidParams,
				Message: fmt.Sprintf(
					"Target block %s is not on the active chain", targetNode.Hash.String()),
			}
		}
	}

	// Validate that we have the needed UTXO set type before we touch the chain.
	utxoSet := s.chainMgr.UTXOSet()
	if utxoSet == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "UTXO set not available"}
	}
	if _, ok := utxoSet.(*consensus.UTXOSet); !ok {
		return nil, &RPCError{Code: RPCErrInternal, Message: "UTXO set type not supported for snapshots"}
	}

	// Refuse an existing destination BEFORE touching the chain (Core checks
	// the path and opens the temp file before TemporaryRollback).
	if rerr := checkSnapshotDestination(path); rerr != nil {
		return nil, rerr
	}

	// Pruned-mode pre-check (Core: rpc/blockchain.cpp:dumptxoutset, the
	// `IsPruneMode() && target_index->nHeight < GetFirstBlock()->nHeight`
	// guard). Blockbrew does not implement block pruning today (Cat C audit
	// `project_storage_parity_category_c` — Pruning MISSING in blockbrew).
	// Every block from genesis is on disk, so any rollback target is reachable
	// and the check is a no-op. Documented gap: revisit once `-prune` lands.

	rolledBack := targetNode.Hash != originalTipHash
	if rolledBack {
		// TemporaryRollback + NetworkDisable (Core rpc/blockchain.cpp
		// dumptxoutset). The pause is CHAIN-level: the P2P connect loop,
		// submitblock, generate* and invalidate/reconsider/precious all wait
		// on cm.ExternalWriter, so nothing can connect over the rewound
		// chainstate (BB-2: the old flag gated only RPC submitblock; the sync
		// loop rolled the chain forward mid-dump and the restore then dragged
		// the tip back below it). Held from the rewind through the dump to
		// the restore, released on every return path.
		resume := s.chainMgr.PauseExternalWriters()
		defer resume()
		restoreFlag := s.networkDisable()
		defer restoreFlag()

		// Re-read the tip under the pause: an external writer may have moved
		// it between the resolution above and the pause taking effect.
		originalTipHash, originalTipHeight = s.chainMgr.BestBlock()
		originalTipNode = s.chainMgr.BestBlockNode()
		if originalTipNode == nil || originalTipNode.GetAncestor(targetNode.Height) == nil ||
			originalTipNode.GetAncestor(targetNode.Height).Hash != targetNode.Hash {
			return nil, &RPCError{Code: RPCErrInvalidParams,
				Message: fmt.Sprintf("Target block %s is not on the active chain", targetNode.Hash.String())}
		}

		// Restore = reconnect upward to the best block we left, on every
		// path out of here (Core: ~TemporaryRollback -> ReconsiderBlock ->
		// ActivateBestChain). Nothing else can connect while paused, so the
		// tip we left is still the best valid tip.
		restored := false
		restore := func() error {
			if restored {
				return nil
			}
			restored = true
			if h, _ := s.chainMgr.BestBlock(); h == originalTipHash {
				return nil
			}
			return s.chainMgr.ReorgTo(originalTipNode)
		}
		defer func() {
			if err := restore(); err != nil {
				log.Printf("rpc: dumptxoutset failed to restore tip %s (height %d): %v",
					originalTipHash.String()[:16], originalTipHeight, err)
			}
		}()

		log.Printf("rpc: dumptxoutset rolling back from height %d to %d (%s)",
			originalTipHeight, targetNode.Height, targetNode.Hash.String()[:16])
		// ReorgTo(target), target an ancestor of the tip: disconnects
		// tip-first down to target (FindFork == target, nothing reconnected).
		if err := s.chainMgr.ReorgTo(targetNode); err != nil {
			return nil, &RPCError{
				Code:    RPCErrInternal,
				Message: fmt.Sprintf("Failed to roll back to target height %d: %v", targetNode.Height, err),
			}
		}
		if gotHash, _ := s.chainMgr.BestBlock(); gotHash != targetNode.Hash {
			// Core: "Could not roll back to requested height."
			return nil, &RPCError{Code: RPCErrMisc, Message: "Could not roll back to requested height."}
		}

		dumpResult, dumpErr := s.dumpUtxoSnapshotAt(path, targetNode)
		if err := restore(); err != nil {
			return nil, &RPCError{
				Code: RPCErrInternal,
				Message: fmt.Sprintf("Snapshot dumped at height %d but failed to restore tip to height %d: %v",
					targetNode.Height, originalTipHeight, err),
			}
		}
		if dumpErr != nil {
			return nil, dumpErr
		}
		logDumpComplete(dumpResult)
		return dumpResult, nil
	}

	// latest: no rollback, no pause. One storage snapshot, labelled from its
	// own coins marker (BB-2b: the label used to come from BestBlock() read
	// before three separately flushed passes).
	dumpResult, dumpErr := s.dumpUtxoSnapshotAt(path, nil)
	if dumpErr != nil {
		return nil, dumpErr
	}
	logDumpComplete(dumpResult)
	return dumpResult, nil
}

// chainWrite runs one external chain mutation (submitblock, generateblock,
// invalidate/reconsider/precious) under the chain-writer gate, so it waits
// while a dumptxoutset rollback holds the chain rewound (Core: these RPCs
// queue on cs_main; P2P is NetworkDisable'd).
func (s *Server) chainWrite(fn func() error) error {
	release := s.chainMgr.ExternalWriter()
	defer release()
	return fn()
}

// logDumpComplete logs the result too: a multi-minute dump outlives impatient
// HTTP clients (and any write deadline), and the operator needs the hash even
// when the response connection is gone (2026-08-14 R4 capture).
func logDumpComplete(r *DumpTxOutSetResult) {
	log.Printf("rpc: dumptxoutset COMPLETE path=%s coins=%d base_height=%d base_hash=%s txoutset_hash=%s",
		r.Path, r.CoinsWritten, r.BaseHeight, r.BaseHash, r.TxOutSetHash)
}

// checkSnapshotDestination refuses an existing destination — Core's
// "already exists. If you are sure this is what you want, move it out of the
// way first". The .incomplete temp is fine to overwrite (a previous crashed
// dump's leftover).
func checkSnapshotDestination(path string) *RPCError {
	if _, statErr := os.Stat(path); statErr == nil {
		return &RPCError{
			Code:    RPCErrInvalidParams,
			Message: fmt.Sprintf("%s already exists. If you are sure this is what you want, move it out of the way first.", path),
		}
	} else if !os.IsNotExist(statErr) {
		return &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to stat %s: %v", path, statErr)}
	}
	return nil
}

// dumpUtxoSnapshotAt is Core's PrepareUTXOSnapshot + WriteUTXOSnapshot: under
// the chain locks, flush and open ONE storage snapshot of the coins DB
// (cm.OpenUTXOSnapshot), then — with no lock held — count, hash and write
// every coin from that snapshot, labelled from the snapshot's own coins
// marker. A block connecting meanwhile can neither tear the file nor relabel
// it, and nothing here flushes the live cache outside the chain lock (BB-1:
// the old path called ScanUTXOs three times, each flushing under u.mu only,
// so a flush could land mid-ConnectBlock and persist a partial block under the
// previous block's marker).
//
// want, when non-nil, is the block the caller rolled back to; a snapshot
// labelled differently is refused (Core: "Could not roll back to requested
// height").
func (s *Server) dumpUtxoSnapshotAt(path string, want *consensus.BlockNode) (*DumpTxOutSetResult, *RPCError) {
	if rerr := checkSnapshotDestination(path); rerr != nil {
		return nil, rerr
	}
	snap, err := s.chainMgr.OpenUTXOSnapshot()
	if err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to open UTXO snapshot: %v", err)}
	}
	defer snap.Close()
	if want != nil && (snap.BestHash != want.Hash || snap.BestHeight != want.Height) {
		return nil, &RPCError{Code: RPCErrMisc, Message: fmt.Sprintf(
			"Could not roll back to requested height (coins snapshot is at %d/%s, wanted %d/%s)",
			snap.BestHeight, snap.BestHash.String(), want.Height, want.Hash.String())}
	}
	baseHash, baseHeight := snap.BestHash, snap.BestHeight

	tempPath := snapshotTempPath(path)
	cleanupTemp := func() {
		if rmErr := os.Remove(tempPath); rmErr != nil && !os.IsNotExist(rmErr) {
			log.Printf("rpc: dumptxoutset failed to remove temp file %s: %v", tempPath, rmErr)
		}
	}
	f, err := createSnapshotFile(tempPath)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Failed to create file: %v", err)}
	}

	scan := func(visit func(wire.OutPoint, *consensus.UTXOEntry) bool) (uint64, error) {
		return snap.Scan(nil, visit)
	}
	stats, utxoHash, err := consensus.WriteSnapshotFromScan(f, scan, baseHash, s.chainParams.NetworkMagic)
	if err != nil {
		_ = f.Close()
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to write snapshot: %v", err)}
	}

	// fsync so durability is guaranteed before the atomic rename. Without
	// this, a power loss between rename and the OS flushing dirty pages
	// could leave <path> visible but with zero-length / torn contents.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to fsync snapshot: %v", err)}
	}
	if err := f.Close(); err != nil {
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to close snapshot: %v", err)}
	}
	if err := os.Rename(tempPath, path); err != nil {
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to rename snapshot to final path: %v", err)}
	}

	// nchaintx = the base block's m_chain_tx_count (Core result field), not
	// the coin count.
	var nChainTx uint64
	if s.headerIndex != nil {
		if node := s.headerIndex.GetNode(baseHash); node != nil {
			if n, known := s.chainTxCount(node); known {
				nChainTx = n
			}
		}
	}

	return &DumpTxOutSetResult{
		CoinsWritten: stats.CoinsWritten,
		BaseHash:     baseHash.String(),
		BaseHeight:   baseHeight,
		Path:         path,
		TxOutSetHash: utxoHash.String(),
		NChainTx:     nChainTx,
	}, nil
}

// resolveRollbackTarget parses the `rollback` named-option value, which Core
// accepts as either a number (height) or a hex string (block hash). We accept
// JSON numbers, JSON strings of decimal digits, and 64-hex-character block
// hashes. Returns the corresponding BlockNode on the active chain, or an
// RPC error.
func (s *Server) resolveRollbackTarget(v interface{}) (*consensus.BlockNode, *RPCError) {
	if s.headerIndex == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Header index not available"}
	}

	var asHeight int32 = -1
	var asHashStr string

	switch t := v.(type) {
	case float64:
		// JSON numbers always come back as float64 from encoding/json. Reject
		// anything that isn't an integer in int32 range.
		if t < 0 || t > float64(int32(0x7fffffff)) || t != float64(int32(t)) {
			return nil, &RPCError{
				Code:    RPCErrInvalidParams,
				Message: fmt.Sprintf("Invalid rollback height %v", t),
			}
		}
		asHeight = int32(t)
	case string:
		if len(t) == 64 {
			asHashStr = t
		} else if h, err := strconv.ParseInt(t, 10, 32); err == nil && h >= 0 {
			asHeight = int32(h)
		} else {
			return nil, &RPCError{
				Code:    RPCErrInvalidParams,
				Message: fmt.Sprintf("Invalid rollback target %q (expected height or 64-char block hash)", t),
			}
		}
	default:
		return nil, &RPCError{
			Code:    RPCErrInvalidParams,
			Message: "Invalid rollback option (expected number or string)",
		}
	}

	if asHashStr != "" {
		hash, err := wire.NewHash256FromHex(asHashStr)
		if err != nil {
			return nil, &RPCError{
				Code:    RPCErrInvalidParams,
				Message: fmt.Sprintf("Invalid block hash %q: %v", asHashStr, err),
			}
		}
		node := s.headerIndex.GetNode(hash)
		if node == nil {
			return nil, &RPCError{
				Code:    RPCErrInvalidParams,
				Message: fmt.Sprintf("Block %s not found", asHashStr),
			}
		}
		return node, nil
	}

	node := s.headerIndex.GetHeaderByHeight(asHeight)
	if node == nil {
		return nil, &RPCError{
			Code:    RPCErrInvalidParams,
			Message: fmt.Sprintf("Block at height %d not found", asHeight),
		}
	}
	return node, nil
}

// writeUtxoSnapshotFile writes the UTXO set to the given path and returns the
// dumptxoutset result. Factored out so the rollback path can run it after the
// chain is rewound.
//
// Atomic write protocol: writes to "<path>.incomplete", fsyncs via
// File.Sync(), then renames to <path>. Mirrors Bitcoin Core's
// `temppath = path + ".incomplete"` flow (rpc/blockchain.cpp::dumptxoutset)
// so that operators copying mid-dump never see a torn file, and a SIGKILL
// during dump leaves only the .incomplete artifact behind for cleanup. The
// caller is also expected to refuse if <path> already exists.
func (s *Server) writeUtxoSnapshotFile(
	path string,
	us *consensus.UTXOSet,
	tipHash wire.Hash256,
	tipHeight int32,
) (*DumpTxOutSetResult, *RPCError) {
	// Refuse to overwrite an existing destination — matches Core's
	// behaviour. The .incomplete temp is fine to overwrite (a previous
	// crashed dump's leftover).
	if _, statErr := os.Stat(path); statErr == nil {
		return nil, &RPCError{
			Code:    RPCErrInvalidParams,
			Message: fmt.Sprintf("%s already exists. If you are sure this is what you want, move it out of the way first.", path),
		}
	} else if !os.IsNotExist(statErr) {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to stat %s: %v", path, statErr)}
	}

	tempPath := snapshotTempPath(path)
	// Best-effort cleanup helper for any error-path return.
	cleanupTemp := func() {
		if rmErr := os.Remove(tempPath); rmErr != nil && !os.IsNotExist(rmErr) {
			log.Printf("rpc: dumptxoutset failed to remove temp file %s: %v", tempPath, rmErr)
		}
	}

	f, err := createSnapshotFile(tempPath)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Failed to create file: %v", err)}
	}

	networkMagic := s.chainParams.NetworkMagic
	stats, err := consensus.WriteSnapshot(f, us, tipHash, networkMagic)
	if err != nil {
		_ = f.Close()
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to write snapshot: %v", err)}
	}
	stats.Height = tipHeight

	// fsync so durability is guaranteed before the atomic rename. Without
	// this, a power loss between rename and the OS flushing dirty pages
	// could leave <path> visible but with zero-length / torn contents.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to fsync snapshot: %v", err)}
	}
	if err := f.Close(); err != nil {
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to close snapshot: %v", err)}
	}

	// Compute Core-compatible HASH_SERIALIZED over the UTXO set. This is the
	// value compared against `assumeutxo` whitelist entries on the load side
	// (validation.cpp:5912-5914) and the same one Core's `dumptxoutset`
	// reports as `txoutset_hash`.
	utxoHash, coinsCount, err := consensus.ComputeHashSerialized(us)
	if err != nil {
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to compute UTXO hash: %v", err)}
	}

	if err := os.Rename(tempPath, path); err != nil {
		cleanupTemp()
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to rename snapshot to final path: %v", err)}
	}

	return &DumpTxOutSetResult{
		CoinsWritten: stats.CoinsWritten,
		BaseHash:     tipHash.String(),
		BaseHeight:   tipHeight,
		Path:         path,
		TxOutSetHash: utxoHash.String(),
		NChainTx:     coinsCount, // Note: this is coins count, not chain tx count
	}, nil
}

// assumeUTXOParamsForNetwork returns the AssumeUTXO whitelist that applies to
// the server's network. Mainnet/testnet4 use the immutable chainparams table;
// regtest uses the runtime-registerable whitelist (Core's regtest
// m_assumeutxo_data is a purpose-built mockable table — see
// consensus.RegtestAssumeUTXOParams). Returns nil if the network has no table
// (e.g. testnet3/signet with AssumeUTXO==nil).
func (s *Server) assumeUTXOParamsForNetwork() *consensus.AssumeUTXOParams {
	return consensus.AssumeUTXOParamsForNetwork(s.chainParams)
}

// snapshotGetBlockByHeight returns a getBlock(height)->block closure over the
// node's shared block store for the background validator. The bg chainstate
// owns only its coins (Core shares BlockManager across chainstates); block
// bodies come from chainDB. It resolves height->hash via the persisted
// height->hash index, falling back to the header index, then reads the body
// from chainDB.
func (s *Server) snapshotGetBlockByHeight() func(height int32) (*wire.MsgBlock, error) {
	return func(height int32) (*wire.MsgBlock, error) {
		var hash wire.Hash256
		var resolved bool
		if s.chainDB != nil {
			if h, err := s.chainDB.GetBlockHashByHeight(height); err == nil {
				hash = h
				resolved = true
			}
		}
		if !resolved && s.headerIndex != nil {
			if node := s.headerIndex.GetHeaderByHeight(height); node != nil {
				hash = node.Hash
				resolved = true
			}
		}
		if !resolved {
			return nil, fmt.Errorf("no block hash for height %d", height)
		}
		if s.chainDB == nil {
			return nil, fmt.Errorf("no block store to read height %d", height)
		}
		block, err := s.chainDB.GetBlock(hash)
		if err != nil {
			return nil, fmt.Errorf("read block %s at height %d: %w", hash.String(), height, err)
		}
		return block, nil
	}
}

// handleLoadTxOutSet imports a Bitcoin Core-format UTXO snapshot and drives the
// trustless background re-derivation (Core's loadtxoutset RPC / ActivateSnapshot
// + AddChainstate + MaybeCompleteSnapshotValidation, bitcoin-core/src/
// validation.cpp:5588 / 6170 / 5967).
//
// Flow (cross-impl reference: camlcoin 3140ab9, lunarblock a39dd42):
//
//  1. Parse metadata, verify network magic.
//  2. AssumeUTXO table lookup by snapshot base block hash (mainnet/testnet4 =
//     immutable chainparams table; regtest = runtime whitelist).
//  3. Preconditions: mempool empty; base block not invalid; base block on the
//     best header chain; metadata/table heights agree.
//  4. LOAD-TIME CONTENT GATE: deserialise coins into the SNAPSHOT chainstate's
//     OWN coins store and recompute HASH_SERIALIZED; it must match the
//     committed assumeutxo hash. This AUTHENTICATES THE FILE (a tampered file
//     whose coins don't hash to the commitment is rejected here, with an
//     Error).
//  5. BACKGROUND RE-DERIVATION: ActivateSnapshotWithBackground builds a SECOND
//     (background) chainstate with a SEPARATE coins store, then RunToBase
//     re-connects every block genesis->base into it and recomputes the hash
//     independently. Finish flips the snapshot chainstate to Validated (match)
//     or Invalid (mismatch).
//
// A BACKGROUND MISMATCH must NOT silently succeed, but — mirroring Core's
// ASYNCHRONOUS MaybeCompleteSnapshotValidation / AbortNode model — loadtxoutset
// itself still returns SUCCESS; the verdict is surfaced via the snapshot
// chainstate's role (read by getchainstates: validated=false on mismatch). The
// LOAD-TIME gate (step 4) is synchronous and DOES return an Error when the file
// itself fails to authenticate. The activation is recorded on the Server so
// getchainstates reads validated / snapshot_blockhash from it.
func (s *Server) handleLoadTxOutSet(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}
	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing path parameter"}
	}
	path, ok := args[0].(string)
	if !ok || path == "" {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid path"}
	}

	if s.chainDB == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "no chain database configured"}
	}

	// --- Step 1: open file + parse metadata header.
	f, err := os.Open(path)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Couldn't open file %s for reading: %v", path, err)}
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 8*1024*1024)

	sr, err := consensus.NewSnapshotReader(reader)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Unable to parse snapshot metadata: %v", err)}
	}
	meta := sr.Metadata()
	if meta.NetworkMagic != s.chainParams.NetworkMagic {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: consensus.ErrNetworkMismatch.Error()}
	}

	// --- Step 2: AssumeUTXO table lookup by base block hash (BEFORE coin I/O).
	auParams := s.assumeUTXOParamsForNetwork()

	// HASHHOG_UNSAFE_SNAPSHOT_HEIGHT — DEVELOPMENT-ONLY escape from the
	// whitelist. loadtxoutset is a trust shortcut for end users, which is why
	// Core hardcodes the anchors. This project needs to validate arbitrary
	// block ranges in parallel from a locally generated snapshot ladder;
	// correctness there is established by checking each range's OUTPUT utxo
	// hash against an independent commitment, not by trusting the input
	// snapshot. Unset (the shipped default) keeps production trust semantics
	// intact — the rejections below fire exactly as they do today.
	// See consensus.UnsafeSnapshotHeight.
	unsafeHeight, unsafeSet, unsafeErr := consensus.UnsafeSnapshotHeight()
	if unsafeErr != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: unsafeErr.Error()}
	}

	if auParams == nil && !unsafeSet {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("network %q has no AssumeUTXO params; snapshot loading not supported", s.chainParams.Name)}
	}
	var expected *consensus.AssumeUTXOData
	if auParams != nil {
		expected = auParams.ForBlockHash(meta.BlockHash)
	}
	if expected == nil && !unsafeSet {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
			"assumeutxo block hash in snapshot metadata not recognized (hash: %s). The following snapshot heights are available: %v",
			meta.BlockHash.String(), auParams.AvailableHeights())}
	}
	// unsafeBypass is true only when the base hash was NOT found in the table
	// AND the env var authorised proceeding anyway. It relaxes exactly two
	// things: whitelist membership (here) and the hardcoded hash_serialized
	// comparison (step 4). Every other guard below still runs.
	unsafeBypass := expected == nil
	if unsafeBypass {
		consensus.LogUnsafeSnapshotBypass(meta.BlockHash, unsafeHeight)
		// The whitelist entry is normally what supplies the base height, so
		// synthesise a stand-in entry from the env-supplied height.
		expected = &consensus.AssumeUTXOData{Height: unsafeHeight, BlockHash: meta.BlockHash}
	}
	// Cross-check metadata/table height agreement (BUG-W102-14). Meaningless
	// under the bypass: there is no table entry to cross-check against.
	if !unsafeBypass {
		if byHeight := auParams.ForHeight(expected.Height); byHeight == nil || byHeight.BlockHash != expected.BlockHash {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
				"%v: table entry at height %d has unexpected block hash", consensus.ErrSnapshotHeightMismatch, expected.Height)}
		}
	}

	// --- Step 3: preconditions.
	// Mempool must be empty (Core ActivateSnapshot:5627-5630).
	if s.mempool != nil && s.mempool.Count() > 0 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
			"%v: %d transactions pending", consensus.ErrMempoolNotEmpty, s.mempool.Count())}
	}
	if s.headerIndex != nil {
		baseNode := s.headerIndex.GetNode(meta.BlockHash)
		if baseNode == nil {
			// Core: the base block header must appear in the headers chain.
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
				"The base block header (%s) must appear in the headers chain. Make sure all headers are syncing, and call loadtxoutset again",
				meta.BlockHash.String())}
		}
		if baseNode.Status.IsInvalid() {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
				"%v: %s", consensus.ErrSnapshotBaseBlockInvalid, meta.BlockHash.String())}
		}
		if bestTip := s.headerIndex.BestTip(); bestTip != nil {
			if ancestor := bestTip.GetAncestor(expected.Height); ancestor != nil && ancestor.Hash != meta.BlockHash {
				return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
					"%v: best-header ancestor at height %d is %s, snapshot base is %s",
					consensus.ErrSnapshotBaseBlockNotOnBestChain, expected.Height, ancestor.Hash.String(), meta.BlockHash.String())}
			}
		}
	}

	// --- Step 4: LOAD-TIME CONTENT GATE — load coins into the snapshot
	// chainstate's OWN coins store and authenticate against the commitment.
	//
	// The snapshot coins live in a dedicated in-memory ChainDB so they are a
	// genuinely separate object from the background validator's store (the
	// aliasing guard in ActivateSnapshotWithBackground requires this).
	snapDB := storage.NewChainDB(storage.NewMemDB())
	maxCache := int64(consensus.DefaultCacheMaxBytes)
	if s.chainMgr != nil {
		if live, ok := s.chainMgr.UTXOSet().(*consensus.UTXOSet); ok && live != nil {
			maxCache = live.MaxCacheBytes()
		}
	}
	loaded, _, err := consensus.LoadSnapshotCoinsWithCache(sr, snapDB, expected.Height, maxCache)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Unable to load snapshot coins: %v", err)}
	}
	computed, _, err := consensus.ComputeHashSerialized(loaded)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Unable to compute snapshot UTXO hash: %v", err)}
	}
	if !unsafeBypass && computed != expected.HashSerialized {
		// Load-time authentication failure (the file's own coins don't hash to
		// the committed value). Core returns an error from ActivateSnapshot in
		// this synchronous phase; surface it as an RPC error.
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf(
			"%v: expected %s, got %s", consensus.ErrSnapshotHashMismatch,
			expected.HashSerialized.String(), computed.String())}
	}
	if unsafeBypass {
		// No chainparams commitment exists for this base hash, so there is
		// nothing to authenticate the file against at load time — that single
		// comparison is what the bypass gives up. Adopt the file's own computed
		// hash as the background validator's target so step 5's independent
		// genesis->base re-derivation still runs and still has to agree.
		// (`expected` here is the locally synthesised entry, never a pointer
		// into the chainparams table, so this mutates nothing global.)
		expected.HashSerialized = computed
	}
	// Persist the authenticated snapshot coins durably in the snapshot store so
	// the snapshot chainstate serves the loaded coins on demand.
	if err := loaded.Flush(); err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Unable to flush snapshot coins: %v", err)}
	}

	// --- Step 5: BACKGROUND RE-DERIVATION (the trustless re-verification).
	snapshotCS := consensus.NewSnapshotChainstate(loaded, meta.BlockHash)
	bgUTXO := consensus.NewUTXOSet(storage.NewChainDB(storage.NewMemDB()))
	activation, actErr := consensus.ActivateSnapshotWithBackground(
		snapshotCS, bgUTXO, expected, s.snapshotGetBlockByHeight())
	if actErr != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Unable to activate snapshot: %v", actErr)}
	}

	// Drive the background validation to its terminal verdict. RunToBase
	// connects genesis->base into the SEPARATE bg store and recomputes the
	// hash; Finish flips the snapshot chainstate to Validated (match) or
	// Invalid (mismatch). A mismatch is surfaced ONLY via the chainstate's
	// role (read by getchainstates) — loadtxoutset still returns success, the
	// Core async AbortNode model. The bg error is logged, not returned.
	_, _ = activation.Background.RunToBase()
	validated, finishErr := activation.Finish()
	if !validated && finishErr != nil {
		log.Printf("[snapshot] background validation rejected snapshot %s: %v (getchainstates.validated=false)",
			meta.BlockHash.String(), finishErr)
	}

	// Persist the activated snapshot into the LIVE chainstate so a restart
	// keeps the loaded tip. The coins above live in a throwaway MemDB used
	// for the load-time hash gate and the background re-derivation; without
	// this step getblockcount is 299 only while the process is up (body-feed
	// ConnectBlock is in-memory during IBD) and a clean restart recovers
	// getblockcount=298 — boot-smoke `restart FAIL 298`. Core writes the
	// snapshot chainstate to disk and WriteSnapshotBaseBlockhash
	// (validation.cpp:5709-5714, node/utxo_snapshot.cpp) before returning
	// from ActivateSnapshot.
	if err := s.persistActivatedSnapshot(meta, expected, loaded); err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf(
			"Unable to persist activated snapshot: %v", err)}
	}

	// Record the activation on the server so getchainstates can read
	// validated / snapshot_blockhash from the snapshot chainstate.
	s.snapshotMu.Lock()
	s.snapshotActivation = activation
	s.snapshotBaseHashHex = meta.BlockHash.String()
	s.snapshotMu.Unlock()

	loadStats, _ := s.computeLoadResult(meta, expected.Height)
	return loadStats, nil
}

// persistActivatedSnapshot writes the authenticated snapshot into the live
// chain database so a restart presents the same tip. Three things have to
// land together, all with a Sync batch (IBD ConnectBlock uses NoSync, and
// the SIGTERM shutdown path can return before the atomic chainstate flush):
//
//  1. Coins + coins marker at the snapshot base. During IBD the live UTXO
//     cache holds every connect since the last 2000-block flush; a restart
//     without this flush has nothing to replay past the last durable body.
//  2. Every header from height 1 through the base. submitheader is
//     in-memory only, so HydrateFromDB otherwise loads 0 headers and
//     RecoverFromPersistedBlocks can only rebuild from bodies that survived.
//  3. Chainstate pointer (BestHash/BestHeight) at the snapshot base, so
//     loadChainState adopts it once the headers are in the index.
//
// When the live chain is still at genesis (headers fed, bodies not
// connected), the snapshot coins are copied from `loaded` into the live
// UTXO set and the chain manager adopts the base as its tip — Core's
// m_chain.SetTip(*snapshot_start_block).
func (s *Server) persistActivatedSnapshot(meta *consensus.SnapshotMetadata, expected *consensus.AssumeUTXOData, loaded *consensus.UTXOSet) error {
	if s.chainDB == nil {
		return nil
	}
	baseHash := meta.BlockHash
	baseHeight := expected.Height

	var tipH int32
	if s.chainMgr != nil {
		_, tipH = s.chainMgr.BestBlock()
	}

	if s.chainMgr != nil {
		if live, ok := s.chainMgr.UTXOSet().(*consensus.UTXOSet); ok && live != nil {
			if tipH < baseHeight && loaded != nil {
				if _, err := loaded.ScanUTXOs(func(op wire.OutPoint, e *consensus.UTXOEntry) bool {
					live.AddUTXO(op, e)
					return true
				}); err != nil {
					return fmt.Errorf("copy snapshot coins into live chainstate: %w", err)
				}
			}
			live.SetAppliedTip(baseHash, baseHeight)
			if err := live.Flush(); err != nil {
				return fmt.Errorf("flush snapshot coins: %w", err)
			}
		}
	}

	batch := s.chainDB.NewBatch()
	if s.headerIndex != nil {
		if baseNode := s.headerIndex.GetNode(baseHash); baseNode != nil {
			for h := int32(1); h <= baseHeight; h++ {
				n := baseNode.GetAncestor(h)
				if n == nil {
					continue
				}
				var buf bytes.Buffer
				hdr := n.Header
				if err := hdr.Serialize(&buf); err != nil {
					return fmt.Errorf("serialize snapshot header %d: %w", h, err)
				}
				val := make([]byte, buf.Len())
				copy(val, buf.Bytes())
				batch.Put(storage.MakeBlockHeaderKey(n.Hash), val)
				s.chainDB.SetBlockHeightBatch(batch, h, n.Hash)
			}
		}
	}
	s.chainDB.SetChainStateBatch(batch, &storage.ChainState{
		BestHash:   baseHash,
		BestHeight: baseHeight,
	})
	// Record the base so the startup consistency probe stops there: the
	// heights below it have no bodies or undo data on this datadir. No chain
	// work — the headers below the base are genesis-rooted (written above),
	// so there is no detached band for boot to re-graft. Only when the
	// snapshot actually became the chainstate: a node already at or past the
	// base keeps its own validated history and its full probe depth.
	if tipH < baseHeight {
		if err := s.chainDB.SetSnapshotBaseBatch(batch, &storage.SnapshotBase{
			Hash:   baseHash,
			Height: baseHeight,
		}); err != nil {
			return fmt.Errorf("persist snapshot base record: %w", err)
		}
	}
	if err := batch.Write(); err != nil {
		return fmt.Errorf("persist snapshot chain view: %w", err)
	}

	if s.chainMgr != nil && tipH < baseHeight {
		if err := s.chainMgr.AdoptSnapshotTip(baseHash, baseHeight); err != nil {
			return err
		}
	}
	log.Printf("[snapshot] persisted activation at %s@%d (headers+coins+chainstate durable)",
		baseHash.String(), baseHeight)
	return nil
}

// computeLoadResult builds the LoadTxOutSetResult for a completed load.
func (s *Server) computeLoadResult(meta *consensus.SnapshotMetadata, baseHeight int32) (*LoadTxOutSetResult, *RPCError) {
	return &LoadTxOutSetResult{
		CoinsLoaded: meta.CoinsCount,
		TipHash:     meta.BlockHash.String(),
		BaseHeight:  baseHeight,
		Path:        "",
	}, nil
}

func (s *Server) handleGetChainStates() (interface{}, *RPCError) {
	headersHeight := int32(-1)
	if s.headerIndex != nil {
		headersHeight = s.headerIndex.BestHeight()
	}

	result := &ChainStatesResult{
		Headers:     headersHeight,
		Chainstates: make([]ChainstateInfo, 0),
	}

	// Add the main chainstate
	if s.chainMgr != nil {
		tipHash, tipHeight := s.chainMgr.BestBlock()

		var difficulty float64
		// Lock-free read via chainMgr tip cache — avoids idx.mu.RLock contention.
		tipNode := s.chainMgr.BestBlockNode()
		if tipNode != nil {
			genesisTarget := consensus.CompactToBig(0x1d00ffff)
			currentTarget := consensus.CompactToBig(tipNode.Header.Bits)
			if currentTarget.Sign() > 0 {
				diff := new(big.Float).SetInt(genesisTarget)
				diff.Quo(diff, new(big.Float).SetInt(currentTarget))
				difficulty, _ = diff.Float64()
			}
		}

		var verificationProgress float64
		if headersHeight > 0 {
			verificationProgress = float64(tipHeight) / float64(headersHeight)
			if verificationProgress > 1.0 {
				verificationProgress = 1.0
			}
		}

		// Coins-cache budgets (Core: m_coinsdb_cache_size_bytes /
		// m_coinstip_cache_size_bytes — always emitted). blockbrew exposes the
		// in-memory coins (UTXO) cache budget via *UTXOSet.MaxCacheBytes; the
		// separate on-disk (Pebble) coins-db block-cache budget is computed in
		// cmd/blockbrew/main.go::computeCacheSplit and is not plumbed through to
		// the RPC layer, so it is honestly reported as 0 (Core's "or 0 if no
		// source" parity). Both fields are emitted unconditionally.
		var coinsTipCacheBytes int64
		if us, ok := s.chainMgr.UTXOSet().(*consensus.UTXOSet); ok && us != nil {
			coinsTipCacheBytes = us.MaxCacheBytes()
		}

		// AssumeUTXO awareness (Core getchainstates / make_chain_data,
		// rpc/blockchain.cpp:3462-3519). When a snapshot has been activated via
		// loadtxoutset, the active chainstate is the snapshot one: it carries
		// snapshot_blockhash (the snapshot base) and validated reflects whether
		// the background re-validation has matched the base UTXO hash yet
		// (false while the background pass runs / after a mismatch, true after a
		// match — Core ChainstateRole.validated from the snapshot chainstate's
		// m_assumeutxo). With no snapshot active we keep the single
		// fully-validated chainstate (validated=true, snapshot_blockhash
		// omitted).
		validated := true
		snapshotBlockHash := ""
		s.snapshotMu.RLock()
		act := s.snapshotActivation
		baseHashHex := s.snapshotBaseHashHex
		s.snapshotMu.RUnlock()
		if act != nil {
			validated = act.Snapshot.IsValidated()
			snapshotBlockHash = baseHashHex
		}

		info := ChainstateInfo{
			Blocks:               tipHeight,
			BestBlockHash:        tipHash.String(),
			Difficulty:           BitcoinDifficulty(difficulty),
			VerificationProgress: verificationProgress,
			CoinsDBCacheBytes:    0,
			CoinsTipCacheBytes:   coinsTipCacheBytes,
			// validated mirrors Core's m_assumeutxo == VALIDATED. With no active
			// snapshot it is always true; once loadtxoutset activates a snapshot
			// it reflects the background validator's verdict (false until the
			// genesis->base replay matches the committed hash, false forever on
			// a mismatch). snapshot_blockhash (OPTIONAL — Core only pushes it
			// for a from-snapshot chainstate) is emitted only while a snapshot
			// is active.
			Validated:         validated,
			SnapshotBlockHash: snapshotBlockHash,
		}

		if tipNode != nil {
			info.Bits = fmt.Sprintf("%08x", tipNode.Header.Bits)
			// Full 64-hex uint256 (Core emits the zero-padded target); .Text(16)
			// drops leading zeros and diverges from Core's RPCHelpForChainstate.
			info.Target = fmt.Sprintf("%064x", consensus.CompactToBig(tipNode.Header.Bits))
		}

		result.Chainstates = append(result.Chainstates, info)
	}

	return result, nil
}

// DumpTxOutSetResult is the result of the dumptxoutset RPC.
type DumpTxOutSetResult struct {
	CoinsWritten uint64 `json:"coins_written"`
	BaseHash     string `json:"base_hash"`
	BaseHeight   int32  `json:"base_height"`
	Path         string `json:"path"`
	TxOutSetHash string `json:"txoutset_hash"`
	NChainTx     uint64 `json:"nchaintx"`
}

// LoadTxOutSetResult is the result of the loadtxoutset RPC.
type LoadTxOutSetResult struct {
	CoinsLoaded uint64 `json:"coins_loaded"`
	TipHash     string `json:"tip_hash"`
	BaseHeight  int32  `json:"base_height"`
	Path        string `json:"path"`
}

// ChainStatesResult is the result of the getchainstates RPC.
type ChainStatesResult struct {
	Headers     int32            `json:"headers"`
	Chainstates []ChainstateInfo `json:"chainstates"`
}

// ChainstateInfo contains information about a single chainstate.
//
// Field shape mirrors Bitcoin Core's RPCHelpForChainstate
// (rpc/blockchain.cpp::make_chain_data). coins_db_cache_bytes /
// coins_tip_cache_bytes are ALWAYS emitted (Core pushKVs them
// unconditionally), so they must NOT carry omitempty. snapshot_blockhash is
// OPTIONAL — Core only pushes it for a from-snapshot chainstate — so it keeps
// omitempty and is left empty for blockbrew's single validated chainstate.
type ChainstateInfo struct {
	Blocks        int32  `json:"blocks"`
	BestBlockHash string `json:"bestblockhash"`
	Bits          string `json:"bits,omitempty"`
	Target        string `json:"target,omitempty"`
	// Difficulty uses BitcoinDifficulty so it serializes with Core's %.16g
	// (16 significant digits) precision (rpc/blockchain.cpp emits the double
	// via UniValue) rather than Go's shortest round-trip float form.
	Difficulty           BitcoinDifficulty `json:"difficulty"`
	VerificationProgress float64           `json:"verificationprogress"`
	CoinsDBCacheBytes    int64             `json:"coins_db_cache_bytes"`
	CoinsTipCacheBytes   int64             `json:"coins_tip_cache_bytes"`
	SnapshotBlockHash    string            `json:"snapshot_blockhash,omitempty"`
	Validated            bool              `json:"validated"`
}

// ============================================================================
// Generate RPCs (for regtest)
// ============================================================================

func (s *Server) handleGenerateToAddress(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [nblocks, address, maxtries]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 2 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing required parameters (nblocks, address)"}
	}

	// Parse nblocks
	nblocks, ok := args[0].(float64)
	if !ok || nblocks < 0 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid nblocks parameter"}
	}

	// Parse address
	addrStr, ok := args[1].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid address parameter"}
	}

	// Parse optional maxtries
	maxTries := mining.DefaultMaxTries
	if len(args) >= 3 {
		if mt, ok := args[2].(float64); ok {
			maxTries = int(mt)
		}
	}

	// Validate address and get scriptPubKey
	net := s.getNetwork()
	addr, err := address.DecodeAddress(addrStr, net)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Invalid address: %v", err)}
	}
	coinbaseScript := addr.ScriptPubKey()

	// Create the block miner
	miner := s.createBlockMiner()
	if miner == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Mining not available"}
	}

	// Generate blocks
	hashes, err := miner.GenerateBlocks(int(nblocks), coinbaseScript, maxTries)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Block generation failed: %v", err)}
	}

	// Announce each new block to connected peers, honoring BIP-130 (sendheaders).
	// Peers that opted in via `sendheaders` get the header directly; others get an inv.
	if s.peerMgr != nil {
		for _, h := range hashes {
			if node := s.headerIndex.GetNode(h); node != nil {
				s.peerMgr.AnnounceBlock(node.Header, h)
			} else {
				// Fallback: header not yet indexed — announce via inv only.
				inv := &p2p.MsgInv{}
				inv.AddInvVect(&p2p.InvVect{Type: p2p.InvTypeBlock, Hash: h})
				s.peerMgr.BroadcastMessage(inv)
			}
			log.Printf("rpc: announced block %x to peers", h[:4])
		}
	}

	// Convert hashes to strings
	result := make([]string, len(hashes))
	for i, h := range hashes {
		result[i] = h.String()
	}

	return result, nil
}

func (s *Server) handleGenerateToDescriptor(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [num_blocks, descriptor, maxtries]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 2 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing required parameters (num_blocks, descriptor)"}
	}

	// Parse num_blocks
	numBlocks, ok := args[0].(float64)
	if !ok || numBlocks < 0 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid num_blocks parameter"}
	}

	// Parse descriptor
	descriptor, ok := args[1].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid descriptor parameter"}
	}

	// Parse optional maxtries
	maxTries := mining.DefaultMaxTries
	if len(args) >= 3 {
		if mt, ok := args[2].(float64); ok {
			maxTries = int(mt)
		}
	}

	// Derive address from descriptor
	net := s.getNetwork()
	addresses, err := wallet.DeriveAddresses(descriptor, net, 0, 0)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Invalid descriptor: %v", err)}
	}
	if len(addresses) == 0 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Descriptor did not produce any addresses"}
	}

	// Get scriptPubKey from the first derived address
	addr, err := address.DecodeAddress(addresses[0], net)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Failed to decode derived address: %v", err)}
	}
	coinbaseScript := addr.ScriptPubKey()

	// Create the block miner
	miner := s.createBlockMiner()
	if miner == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Mining not available"}
	}

	// Generate blocks
	hashes, err := miner.GenerateBlocks(int(numBlocks), coinbaseScript, maxTries)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Block generation failed: %v", err)}
	}

	// Announce each new block to connected peers, honoring BIP-130 (sendheaders).
	if s.peerMgr != nil {
		for _, h := range hashes {
			if node := s.headerIndex.GetNode(h); node != nil {
				s.peerMgr.AnnounceBlock(node.Header, h)
			} else {
				inv := &p2p.MsgInv{}
				inv.AddInvVect(&p2p.InvVect{Type: p2p.InvTypeBlock, Hash: h})
				s.peerMgr.BroadcastMessage(inv)
			}
		}
	}

	// Convert hashes to strings
	result := make([]string, len(hashes))
	for i, h := range hashes {
		result[i] = h.String()
	}

	return result, nil
}

func (s *Server) handleGenerateBlock(params json.RawMessage) (interface{}, *RPCError) {
	// Parse parameters: [output, transactions, submit]
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 2 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing required parameters (output, transactions)"}
	}

	// Parse output (address or descriptor)
	output, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid output parameter"}
	}

	// Parse transactions array
	txsRaw, ok := args[1].([]interface{})
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid transactions parameter"}
	}

	// Parse optional submit parameter (default true)
	submit := true
	if len(args) >= 3 {
		if sub, ok := args[2].(bool); ok {
			submit = sub
		}
	}

	// Get coinbase script from output (try as address first, then descriptor)
	net := s.getNetwork()
	var coinbaseScript []byte

	// Try as address first
	addr, err := address.DecodeAddress(output, net)
	if err == nil {
		coinbaseScript = addr.ScriptPubKey()
	} else {
		// Try as descriptor
		addresses, err := wallet.DeriveAddresses(output, net, 0, 0)
		if err != nil || len(addresses) == 0 {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid output: not a valid address or descriptor"}
		}
		addr, err := address.DecodeAddress(addresses[0], net)
		if err != nil {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Failed to decode derived address: %v", err)}
		}
		coinbaseScript = addr.ScriptPubKey()
	}

	// Parse transactions (can be txids from mempool or raw tx hex)
	var txs []*wire.MsgTx
	for i, txRaw := range txsRaw {
		txStr, ok := txRaw.(string)
		if !ok {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: fmt.Sprintf("Transaction %d must be a string", i)}
		}

		// Try as txid first (lookup in mempool)
		if len(txStr) == 64 {
			txid, err := wire.NewHash256FromHex(txStr)
			if err == nil && s.mempool != nil {
				if tx := s.mempool.GetTransaction(txid); tx != nil {
					txs = append(txs, tx)
					continue
				}
			}
		}

		// Try as raw transaction hex
		txBytes, err := hex.DecodeString(txStr)
		if err != nil {
			return nil, &RPCError{Code: RPCErrDeserialization, Message: fmt.Sprintf("Transaction %d: invalid hex", i)}
		}

		tx := &wire.MsgTx{}
		if err := tx.Deserialize(bytes.NewReader(txBytes)); err != nil {
			return nil, &RPCError{Code: RPCErrDeserialization, Message: fmt.Sprintf("Transaction %d: decode failed: %v", i, err)}
		}
		txs = append(txs, tx)
	}

	// Generate the block template
	config := mining.TemplateConfig{
		MinerAddress: coinbaseScript,
	}

	if s.templateGen == nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Mining not available"}
	}

	template, err := s.templateGen.GenerateTemplate(config)
	if err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Template generation failed: %v", err)}
	}

	block := template.Block

	// Replace transactions with the provided ones
	coinbase := block.Transactions[0]
	block.Transactions = make([]*wire.MsgTx, 0, len(txs)+1)
	block.Transactions = append(block.Transactions, coinbase)
	block.Transactions = append(block.Transactions, txs...)

	// Recalculate merkle root
	txHashes := make([]wire.Hash256, len(block.Transactions))
	for i, tx := range block.Transactions {
		txHashes[i] = tx.TxHash()
	}
	block.Header.MerkleRoot = consensus.CalcMerkleRoot(txHashes)

	// Recalculate witness commitment if segwit is active
	if s.chainParams.SegwitHeight <= template.Height {
		wtxids := make([]wire.Hash256, len(block.Transactions))
		wtxids[0] = wire.Hash256{} // Coinbase wtxid is all zeros
		for i := 1; i < len(block.Transactions); i++ {
			wtxids[i] = block.Transactions[i].WTxHash()
		}
		witnessReserved := make([]byte, 32)
		commitment := consensus.CalcWitnessCommitment(wtxids, witnessReserved)
		mining.UpdateCoinbaseWitnessCommitment(coinbase, commitment[:])
	}

	// Mine the block
	target := consensus.CompactToBig(block.Header.Bits)
	var blockHash wire.Hash256
	found := false

	for nonce := uint32(0); nonce < uint32(mining.DefaultMaxTries); nonce++ {
		block.Header.Nonce = nonce
		hash := block.Header.BlockHash()

		hashNum := consensus.HashToBig(hash)
		if hashNum.Cmp(target) <= 0 {
			blockHash = hash
			found = true
			break
		}
	}

	if !found {
		return nil, &RPCError{Code: RPCErrInternal, Message: "Failed to mine block (max tries exceeded)"}
	}

	result := &GenerateBlockResult{
		Hash: blockHash.String(),
	}

	// If not submitting, return the hex
	if !submit {
		var buf bytes.Buffer
		if err := block.Serialize(&buf); err != nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: "Failed to serialize block"}
		}
		result.Hex = hex.EncodeToString(buf.Bytes())
		return result, nil
	}

	// Submit the block. Mining builds atop the active tip (template was
	// fetched from templateGen, which anchors at tip), so this is normally
	// the active-tip path. Discriminate defensively in case a P2P block
	// raced in between template generation and submission — that would make
	// our just-mined block a side branch which ConnectBlock would dispatch
	// to ReorgTo, requiring the body on disk for the GetBlock replay.
	// Mirrors the active-tip-vs-side-branch split in handleSubmitBlock /
	// handleSubmitBlockBatch above, the P2P arm split closed in #126
	// (sync.go:1848), and haskoin f768a01.
	isActiveTipMine := false
	if s.chainMgr != nil {
		tipHash, _ := s.chainMgr.BestBlock()
		isActiveTipMine = block.Header.PrevBlock == tipHash
	}

	if !isActiveTipMine && s.chainDB != nil {
		if err := s.chainDB.StoreBlock(blockHash, block); err != nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: fmt.Sprintf("Failed to store block: %v", err)}
		}
	}

	if s.chainMgr != nil {
		// Through the marker gate, for the same reason as handleSubmitBlockBatch.
		if err := s.chainWrite(func() error { return s.chainMgr.ConnectOrAdoptBlock(block) }); err != nil {
			return nil, &RPCError{Code: RPCErrVerify, Message: fmt.Sprintf("Block connection failed: %v", err)}
		}
	}

	// Announce the new block to peers, honoring BIP-130 (sendheaders).
	if s.peerMgr != nil {
		if node := s.headerIndex.GetNode(blockHash); node != nil {
			s.peerMgr.AnnounceBlock(node.Header, blockHash)
		} else {
			inv := &p2p.MsgInv{}
			inv.AddInvVect(&p2p.InvVect{Type: p2p.InvTypeBlock, Hash: blockHash})
			s.peerMgr.BroadcastMessage(inv)
		}
	}

	return result, nil
}

func (s *Server) handleGenerate(params json.RawMessage) (interface{}, *RPCError) {
	// The 'generate' RPC is deprecated in Bitcoin Core
	// It has been replaced by 'generatetoaddress'
	return nil, &RPCError{
		Code:    RPCErrMethodNotFound,
		Message: "The 'generate' RPC has been replaced by 'generatetoaddress'. Please use 'generatetoaddress' instead.",
	}
}

// createBlockMiner creates a BlockMiner for instant block generation.
func (s *Server) createBlockMiner() *mining.BlockMiner {
	if s.templateGen == nil {
		return nil
	}

	return mining.NewBlockMiner(
		s.templateGen,
		s.chainMgr,
		s.chainDB,
		s.headerIndex,
		s.chainParams,
	)
}

// ============================================================================
// Chain Management RPCs
// ============================================================================

// handleInvalidateBlock marks a block as permanently invalid.
// If the block is in the active chain, it triggers a reorg to the best valid chain.
func (s *Server) handleInvalidateBlock(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing blockhash parameter"}
	}

	hashStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid blockhash"}
	}

	// ParseHashV: a malformed (non-hex / wrong-length) blockhash -> -8
	// RPC_INVALID_PARAMETER at the parse boundary with Core's message (was
	// -32602). A well-formed-but-absent hash stays -5 "Block not found" below.
	hash, perr := parseHashV(hashStr, "blockhash")
	if perr != nil {
		return nil, perr
	}

	if s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	// Check if block exists
	if s.headerIndex.GetNode(hash) == nil {
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
	}

	// Invalidate the block
	if err := s.chainWrite(func() error { return s.chainMgr.InvalidateBlock(hash) }); err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: err.Error()}
	}

	return nil, nil
}

// handleReconsiderBlock removes the invalid status from a block and its descendants.
// This undoes the effect of invalidateblock.
func (s *Server) handleReconsiderBlock(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing blockhash parameter"}
	}

	hashStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid blockhash"}
	}

	// ParseHashV: a malformed (non-hex / wrong-length) blockhash -> -8
	// RPC_INVALID_PARAMETER at the parse boundary with Core's message (was
	// -32602). A well-formed-but-absent hash stays -5 "Block not found" below.
	hash, perr := parseHashV(hashStr, "blockhash")
	if perr != nil {
		return nil, perr
	}

	if s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	// Check if block exists
	if s.headerIndex.GetNode(hash) == nil {
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
	}

	// Reconsider the block
	if err := s.chainWrite(func() error { return s.chainMgr.ReconsiderBlock(hash) }); err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: err.Error()}
	}

	return nil, nil
}

// handlePreciousBlock treats a block as if it were received before others with the same work.
// This gives the block's chain priority in chain selection when there are ties.
// The effect is ephemeral - lost on restart - and new calls override previous ones.
// handleGetDeploymentInfo implements the getdeploymentinfo RPC.
// It accepts an optional block hash parameter (default: chain tip) and returns
// deployment state for all known soft-fork deployments (buried and BIP9).
func (s *Server) handleGetDeploymentInfo(params json.RawMessage) (interface{}, *RPCError) {
	if s.headerIndex == nil || s.chainMgr == nil || s.chainParams == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	// Parse optional blockhash parameter.
	var blockNode *consensus.BlockNode
	if len(params) > 0 && string(params) != "null" && string(params) != "[]" {
		var args []interface{}
		if err := json.Unmarshal(params, &args); err != nil {
			return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid params"}
		}
		if len(args) > 0 && args[0] != nil {
			hashStr, ok := args[0].(string)
			if !ok {
				return nil, &RPCError{Code: RPCErrInvalidParams, Message: "blockhash must be a string"}
			}
			hash, err := wire.NewHash256FromHex(hashStr)
			if err != nil {
				return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid blockhash format"}
			}
			blockNode = s.headerIndex.GetNode(hash)
			if blockNode == nil {
				return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
			}
		}
	}
	if blockNode == nil {
		blockNode = s.headerIndex.BestTip()
		if blockNode == nil {
			return nil, &RPCError{Code: RPCErrInternal, Message: "No chain tip available"}
		}
	}

	result := &DeploymentInfoResult{
		Hash:        blockNode.Hash.String(),
		Height:      blockNode.Height,
		Deployments: buildDeploymentMap(blockNode, s.chainParams),
	}
	return result, nil
}

// buildDeploymentMap is the single shared source-of-truth for softfork deployment
// state.  Both getblockchaininfo (.softforks) and getdeploymentinfo (.deployments)
// call this helper so the two RPCs always read from the same data source:
// chainparams + active chain state via GetDeploymentState / GetStateSinceHeight.
// No hard-coded tables; every entry is derived from cp.BIP*Height / cp.Deployments.
func buildDeploymentMap(tip *consensus.BlockNode, cp *consensus.ChainParams) map[string]DeploymentEntry {
	// Pass a nil cache; GetDeploymentState accepts nil and simply skips caching.
	// A shared cache can be wired in later as an optimisation.
	var cache *consensus.VersionBitsCache

	deployments := make(map[string]DeploymentEntry)

	// ---- Buried deployments (height-activated) ----
	// BIP34: coinbase height in scriptSig
	addBuriedDeployment(deployments, "bip34", tip.Height, cp.BIP34Height)
	// BIP65: CHECKLOCKTIMEVERIFY
	addBuriedDeployment(deployments, "bip65", tip.Height, cp.BIP65Height)
	// BIP66: strict DER signatures
	addBuriedDeployment(deployments, "bip66", tip.Height, cp.BIP66Height)
	// CSV (BIP68/BIP112/BIP113)
	addBuriedDeployment(deployments, "csv", tip.Height, cp.CSVHeight)
	// Segwit (BIP141/BIP143/BIP147)
	addBuriedDeployment(deployments, "segwit", tip.Height, cp.SegwitHeight)
	// Taproot (BIP341/BIP342)
	addBuriedDeployment(deployments, "taproot", tip.Height, cp.TaprootHeight)

	// ---- BIP9 deployments ----
	for i, dep := range cp.Deployments {
		entry := buildBIP9DeploymentEntry(dep, i, tip, cp, cache)
		deployments[dep.Name] = entry
	}

	return deployments
}

// addBuriedDeployment adds a buried (height-activated) deployment entry to the map.
// active is true when the current block height is at or above the activation height.
// Following Bitcoin Core getdeploymentinfo semantics: active means "enforced for
// the mempool and next block", so we check height >= activationHeight.
func addBuriedDeployment(deployments map[string]DeploymentEntry, name string, tipHeight, activationHeight int32) {
	active := tipHeight >= activationHeight
	h := activationHeight
	entry := DeploymentEntry{
		Type:   "buried",
		Height: &h,
		Active: active,
	}
	deployments[name] = entry
}

// buildBIP9DeploymentEntry builds a DeploymentEntry for a BIP9 deployment.
func buildBIP9DeploymentEntry(
	dep *consensus.BIP9Deployment,
	depIndex int,
	tip *consensus.BlockNode,
	params *consensus.ChainParams,
	cache *consensus.VersionBitsCache,
) DeploymentEntry {
	// The state for the next block after tip is determined by passing tip as pindexPrev.
	currentState := consensus.GetDeploymentState(dep, depIndex, tip, params, cache)
	nextState := consensus.GetDeploymentState(dep, depIndex, tip, params, cache)
	// next state: state for the block after (tip+1), i.e. pass tip itself
	// currentState is state for blocks at the tip (pindexPrev = tip.Parent)
	// To match Bitcoin Core: current = GetStateFor(tip.Parent), next = GetStateFor(tip)
	var parentState consensus.DeploymentState
	if tip.Parent != nil {
		parentState = consensus.GetDeploymentState(dep, depIndex, tip.Parent, params, cache)
	} else {
		parentState = consensus.GetDeploymentState(dep, depIndex, nil, params, cache)
	}
	_ = nextState
	currentState = parentState
	nextState = consensus.GetDeploymentState(dep, depIndex, tip, params, cache)

	sinceHeight := consensus.GetStateSinceHeight(dep, depIndex, tip.Parent, params, cache)
	if tip.Parent == nil {
		sinceHeight = 0
	}

	// Determine if the bit should be shown (started or locked_in states).
	hasSignal := currentState == consensus.DeploymentStarted || currentState == consensus.DeploymentLockedIn

	var bitPtr *int
	if hasSignal {
		bit := dep.Bit
		bitPtr = &bit
	}

	bip9 := &BIP9Info{
		Bit:                 bitPtr,
		StartTime:           dep.StartTime,
		Timeout:             dep.Timeout,
		MinActivationHeight: dep.MinActivationHeight,
		Status:              currentState.String(),
		Since:               sinceHeight,
		StatusNext:          nextState.String(),
	}

	// Add statistics for started/locked_in states.
	if hasSignal {
		stats := consensus.GetDeploymentStats(dep, tip, params)
		if stats != nil {
			possible := stats.Possible
			statsResult := &BIP9StatsResult{
				Period:  stats.Period,
				Elapsed: stats.Elapsed,
				Count:   stats.Count,
			}
			if currentState == consensus.DeploymentStarted {
				statsResult.Threshold = stats.Threshold
				statsResult.Possible = &possible
			}
			bip9.Statistics = statsResult
		}
	}

	// Determine active status and height.
	// A BIP9 deployment is "active" if currentState == ACTIVE.
	// height is set to the activation height when active or becoming active next block.
	isActive := currentState == consensus.DeploymentActive
	var activationHeight *int32
	if isActive {
		// Find the height at which it became active (same as sinceHeight for active state).
		activeSince := consensus.GetStateSinceHeight(dep, depIndex, tip.Parent, params, cache)
		activationHeight = &activeSince
	} else if nextState == consensus.DeploymentActive {
		// Will become active with the next block.
		nextHeight := tip.Height + 1
		activationHeight = &nextHeight
	}

	return DeploymentEntry{
		Type:   "bip9",
		Height: activationHeight,
		Active: isActive,
		BIP9:   bip9,
	}
}

func (s *Server) handlePreciousBlock(params json.RawMessage) (interface{}, *RPCError) {
	var args []interface{}
	if err := json.Unmarshal(params, &args); err != nil {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid parameters"}
	}

	if len(args) < 1 {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Missing blockhash parameter"}
	}

	hashStr, ok := args[0].(string)
	if !ok {
		return nil, &RPCError{Code: RPCErrInvalidParams, Message: "Invalid blockhash"}
	}

	// ParseHashV: a malformed (non-hex / wrong-length) blockhash -> -8
	// RPC_INVALID_PARAMETER at the parse boundary with Core's message (was
	// -32602). A well-formed-but-absent hash stays -5 "Block not found" below.
	hash, perr := parseHashV(hashStr, "blockhash")
	if perr != nil {
		return nil, perr
	}

	if s.chainMgr == nil {
		return nil, &RPCError{Code: RPCErrInWarmup, Message: "Node is warming up"}
	}

	// Check if block exists
	if s.headerIndex.GetNode(hash) == nil {
		return nil, &RPCError{Code: RPCErrBlockNotFound, Message: "Block not found"}
	}

	// Mark the block as precious
	if err := s.chainWrite(func() error { return s.chainMgr.PreciousBlock(hash) }); err != nil {
		return nil, &RPCError{Code: RPCErrInternal, Message: err.Error()}
	}

	return nil, nil
}
