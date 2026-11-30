package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/hashhog/blockbrew/internal/wire"
)

// ErrNotFound is returned when a requested item does not exist.
var ErrNotFound = errors.New("not found")

// ChainDB provides higher-level chain data access on top of DB.
//
// Block bodies are stored either in flat files (when blockStore is set,
// the production path) or inline in Pebble under the legacy "B" prefix
// (when blockStore is nil — used by tests/benchmarks against MemDB and
// for backwards compatibility with datadirs created before the flatfile
// migration). Reads always try the flat-file index first and fall back
// to the legacy Pebble blob, allowing pre-existing datadirs to keep
// working without an offline migration step.
type ChainDB struct {
	db         DB
	blockStore *BlockStore
}

// NewChainDB creates a new ChainDB wrapping the given database.
func NewChainDB(db DB) *ChainDB {
	return &ChainDB{db: db}
}

// DB returns the underlying database.
func (c *ChainDB) DB() DB {
	return c.db
}

// Flush durably flushes the underlying database's buffered writes (memtable) to
// disk. Called by the flushchainstate RPC before a graceful stop.
func (c *ChainDB) Flush() error {
	return c.db.Flush()
}

// SetBlockStore attaches a flat-file block store. After this call,
// StoreBlock writes block bodies to blk*.dat files (and a 6-byte position
// index in Pebble) instead of inlining them under the "B" prefix.
// Existing "B"-prefixed blocks remain readable via the GetBlock fallback.
func (c *ChainDB) SetBlockStore(bs *BlockStore) {
	c.blockStore = bs
}

// BlockStore returns the attached flat-file block store, or nil.
func (c *ChainDB) BlockStore() *BlockStore {
	return c.blockStore
}

// StoreBlockHeader persists a block header.
func (c *ChainDB) StoreBlockHeader(hash wire.Hash256, header *wire.BlockHeader) error {
	key := MakeBlockHeaderKey(hash)

	buf := new(bytes.Buffer)
	if err := header.Serialize(buf); err != nil {
		return err
	}

	return c.db.Put(key, buf.Bytes())
}

// HeaderBatchEntry pairs a block hash with its header for batched writes.
type HeaderBatchEntry struct {
	Hash   wire.Hash256
	Header *wire.BlockHeader
}

// StoreBlockHeadersBatch persists a slice of block headers in a single
// pebble batch.  Used by the headers-message processing path to collapse
// up to MaxHeadersPerRequest (2000) per-header WAL writes into one batched
// write — the second-largest source of unnecessary Pebble WAL traffic
// during IBD after the now-flatfiled block bodies.
//
// Uses NewBatchNoSync to match the existing per-header semantics: header
// durability during IBD is handled by the periodic chain-state checkpoint
// (and a subsequent re-headers fetch on the next startup), not by per-batch
// fsync.  Empty input is a no-op.
//
// Each header is the only on-disk side-effect of the per-header path in
// sync.go (no auxiliary chain-index keys are written), so batching the
// MakeBlockHeaderKey writes is sufficient.
func (c *ChainDB) StoreBlockHeadersBatch(entries []HeaderBatchEntry) error {
	if len(entries) == 0 {
		return nil
	}

	batch := c.NewBatchNoSync()

	var buf bytes.Buffer
	for _, e := range entries {
		if e.Header == nil {
			continue
		}
		buf.Reset()
		if err := e.Header.Serialize(&buf); err != nil {
			batch.Reset()
			return err
		}
		key := MakeBlockHeaderKey(e.Hash)
		// Copy because batch.Put borrows the slice and buf will be reused.
		val := make([]byte, buf.Len())
		copy(val, buf.Bytes())
		batch.Put(key, val)
	}

	return batch.Write()
}

// GetBlockHeader retrieves a block header by hash.
func (c *ChainDB) GetBlockHeader(hash wire.Hash256) (*wire.BlockHeader, error) {
	key := MakeBlockHeaderKey(hash)

	data, err := c.db.Get(key)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}

	header := &wire.BlockHeader{}
	if err := header.Deserialize(bytes.NewReader(data)); err != nil {
		return nil, err
	}

	return header, nil
}

// StoreBlock persists a full block. Equivalent to StoreBlockAt with
// height 0 (height is purely metadata for BlockFileInfo, not used on
// the read path).
func (c *ChainDB) StoreBlock(hash wire.Hash256, block *wire.MsgBlock) error {
	return c.StoreBlockAt(hash, block, 0)
}

// StoreBlockAt persists a full block, recording the height in
// BlockFileInfo metadata. The hot path (sync.go HandleBlock) calls this
// with the block's chain height; non-hot callers (genesis init, mining,
// RPC submitblock) can use StoreBlock with height 0 since the metadata
// is not consulted by reads.
func (c *ChainDB) StoreBlockAt(hash wire.Hash256, block *wire.MsgBlock, height int32) error {
	buf := new(bytes.Buffer)
	if err := block.Serialize(buf); err != nil {
		return err
	}

	if c.blockStore != nil {
		// Flat-file path: append the serialized block to blk*.dat and
		// write a 6-byte position index entry to Pebble. The "B" Pebble
		// blob is NOT written, keeping the LSM small.
		h := uint32(0)
		if height > 0 {
			h = uint32(height)
		}
		_, err := c.blockStore.WriteAndIndexBlock(hash, buf.Bytes(), h, uint64(block.Header.Timestamp))
		return err
	}

	// Legacy path (no flat-file store attached): inline the block under
	// the "B" prefix. Used by unit tests and benchmarks that wrap a
	// MemDB without a flat-file store.
	key := MakeBlockDataKey(hash)
	return c.db.Put(key, buf.Bytes())
}

// StoreBlockAtBatch persists a block body and stages every Pebble write
// that references it on the provided batch. Used by ConnectBlock so the
// body's position index (flat-file path) or inline blob (legacy "B"-prefix
// path) lands atomically with the undo data, height map, UTXO set, and
// chainstate (#126, 2026-05-27).
//
// Flat-file path: WriteAndIndexBlockBatch fsyncs the body bytes immediately
// to blk*.dat, but stages the position-index PUT on the batch. A crash
// before batch.Write leaves orphaned bytes in blk*.dat that no Pebble key
// references (same failure mode as the older WriteAndIndexBlock; on retry
// the block is rewritten because HasBlock returns false).
//
// Legacy "B"-prefix path (MemDB-backed tests / pre-flatfile datadirs):
// the entire serialized block goes through batch.Put. Body + chainstate
// are perfectly atomic on commit.
//
// Idempotent: if HasBlock(hash) returns true (block already on disk),
// the batch is not modified and nil is returned. This lets callers
// (sync.go pre-store + ConnectBlock self-heal) invoke this twice without
// double-writing.
//
// Mirrors haskoin f768a01 (which folded PrefixBlockData into connectBlockAt's
// WriteBatch). See `Verified: ...` footer on the commit message for the
// pre/post behavior diff.
func (c *ChainDB) StoreBlockAtBatch(batch Batch, hash wire.Hash256, block *wire.MsgBlock, height int32) error {
	// Idempotent fast-path: skip serialisation entirely if the body is
	// already persisted. WriteAndIndexBlockBatch has the same check, but
	// short-circuiting before serialisation also avoids the legacy-path
	// re-PUT below.
	if c.HasBlock(hash) {
		return nil
	}

	buf := new(bytes.Buffer)
	if err := block.Serialize(buf); err != nil {
		return err
	}

	if c.blockStore != nil {
		h := uint32(0)
		if height > 0 {
			h = uint32(height)
		}
		_, err := c.blockStore.WriteAndIndexBlockBatch(batch, hash, buf.Bytes(), h, uint64(block.Header.Timestamp))
		return err
	}

	// Legacy path: inline the block under the "B" prefix via the batch.
	// Copy the bytes because batch.Put borrows the slice and buf goes out
	// of scope when this function returns.
	key := MakeBlockDataKey(hash)
	val := make([]byte, buf.Len())
	copy(val, buf.Bytes())
	batch.Put(key, val)
	return nil
}

// ForgetBlockBody drops the body index entry for hash (flat-file position
// and the legacy "B" blob) so HasBlock is false and the block is downloaded
// again. Used when a stored body turns out to be MUTATED (it does not match
// the header's commitments): the honest body has the same hash, and the
// idempotent StoreBlockAtBatch would otherwise keep the bad bytes forever.
// The bytes stay in blk*.dat unreferenced (same as a crash before the index
// write). Never call it for a block on the active chain.
func (c *ChainDB) ForgetBlockBody(hash wire.Hash256) error {
	if c.blockStore != nil {
		if err := c.blockStore.DeleteBlockIndex(hash); err != nil {
			return err
		}
	}
	return c.db.Delete(MakeBlockDataKey(hash))
}

// HasBlock returns true if the block data is already persisted, either in
// the flat-file store (W87) or in the legacy "B"-prefix Pebble blob. Does
// not read or deserialize the block body.
func (c *ChainDB) HasBlock(hash wire.Hash256) bool {
	if c.blockStore != nil && c.blockStore.HasBlock(hash) {
		return true
	}
	key := MakeBlockDataKey(hash)
	has, _ := c.db.Has(key)
	return has
}

// GetBlock retrieves a full block by hash. With a flat-file store
// attached the index is consulted first; if there is no flat-file
// position recorded the lookup falls back to the legacy "B"-prefix
// Pebble blob. The fallback lets pre-flatfile datadirs keep serving
// reads without a one-shot migration.
func (c *ChainDB) GetBlock(hash wire.Hash256) (*wire.MsgBlock, error) {
	if c.blockStore != nil {
		data, err := c.blockStore.ReadBlockByHash(hash)
		if err == nil {
			block := &wire.MsgBlock{}
			if derr := block.Deserialize(bytes.NewReader(data)); derr != nil {
				return nil, derr
			}
			return block, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		// fall through to legacy "B"-prefix lookup
	}

	key := MakeBlockDataKey(hash)
	data, err := c.db.Get(key)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}

	block := &wire.MsgBlock{}
	if err := block.Deserialize(bytes.NewReader(data)); err != nil {
		return nil, err
	}

	return block, nil
}

// SetBlockHeight maps a height to a block hash.
func (c *ChainDB) SetBlockHeight(height int32, hash wire.Hash256) error {
	key := MakeBlockHeightKey(height)
	return c.db.Put(key, hash[:])
}

// GetBlockHashByHeight retrieves the block hash at a given height.
func (c *ChainDB) GetBlockHashByHeight(height int32) (wire.Hash256, error) {
	key := MakeBlockHeightKey(height)

	data, err := c.db.Get(key)
	if err != nil {
		return wire.Hash256{}, err
	}
	if data == nil {
		return wire.Hash256{}, ErrNotFound
	}

	var hash wire.Hash256
	copy(hash[:], data)
	return hash, nil
}

// HistoryFloor is FirstBody: the lowest height in 1..tip whose block
// BODY is stored, if height 1 has no body. ok=false means no prefix hole
// (tip==0 or height 1 has a body). Does not notice interior holes —
// that is BodyFloor. Used as the default audit floor so a hole above
// the first body is visible.
//
// Bitcoin Core's block index is dense from genesis even on a pruned node
// — getblockhash(1) always resolves, and pruned/pruneheight describe
// missing *bodies*. blockbrew snapshot-boot / assume-valid datadirs keep
// genesis plus a suffix of bodies and nothing in 1..floor-1. Live mainnet
// (2026-09-17): getblock misses at 1 / 500000 / 900000 / 940000 and HAVEs
// from 960000, while getblockchaininfo claimed pruned:false.
//
// hashAt resolves height→hash. nil means GetBlockHashByHeight (the on-disk
// index). RPC passes an in-memory ancestor walk so a dense header chain
// with missing bodies is still detected. This is an honest-limitation
// detector only — it does not backfill genesis→floor.
func (c *ChainDB) HistoryFloor(tip int32, hashAt func(int32) (wire.Hash256, bool)) (int32, bool) {
	return c.FirstBody(tip, hashAt)
}

// FirstBody is the lowest height > 0 whose body is stored, if height 1
// is missing. 0,false means no prefix gap. Binary search, O(log tip).
func (c *ChainDB) FirstBody(tip int32, hashAt func(int32) (wire.Hash256, bool)) (int32, bool) {
	if c == nil || tip <= 0 {
		return 0, false
	}
	if c.hasBodyAt(1, hashAt) {
		return 0, false
	}
	if !c.hasBodyAt(tip, hashAt) {
		return tip, true
	}
	lo, hi := int32(1), tip
	for lo < hi {
		mid := lo + (hi-lo)/2
		if c.hasBodyAt(mid, hashAt) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo, true
}

// HasGenesisBlockHistory reports whether the block store holds block 1's body
// whenever the chain tip is at or above height 1. At height 0 (fresh datadir
// before sync) there is no block 1 yet, so it returns true. When tip >= 1 and
// block 1 cannot be resolved or its body is absent on disk (pruned or snapshot
// floor), it returns false in O(1) time.
func (c *ChainDB) HasGenesisBlockHistory(tip int32, hashAt func(int32) (wire.Hash256, bool)) bool {
	if c == nil || tip <= 0 {
		return true
	}
	return c.hasBodyAt(1, hashAt)
}

// BodyFloor is the first height of the contiguous body run ending at
// tip. Core BlockManager::GetFirstBlock / getblockchaininfo.pruneheight:
// "the first block unpruned, all previous blocks were pruned". Walk
// tip→genesis until the parent is missing. 0,false means height 1..tip
// are all present. Otherwise H such that H..tip all have bodies and H-1
// does not (or tip if even the tip is missing).
//
// An interior hole raises this above FirstBody. Live nimrod 2026-09-18:
// first body 952185, hole 966302..967347, suffix 967348 — pruneheight
// must be 967348, not 952185. Does not backfill. O(contiguous suffix).
func (c *ChainDB) BodyFloor(tip int32, hashAt func(int32) (wire.Hash256, bool)) (int32, bool) {
	if c == nil || tip <= 0 {
		return 0, false
	}
	if !c.hasBodyAt(tip, hashAt) {
		return tip, true
	}
	h := tip
	for h > 0 {
		if !c.hasBodyAt(h-1, hashAt) {
			if h == 1 {
				return 0, false
			}
			return h, true
		}
		h--
	}
	return 0, false
}

// RetainedBodyAudit is the result of walking [floor, tip] and asking
// whether each connected active-chain body is actually readable.
type RetainedBodyAudit struct {
	Floor     int32   // lowest height treated as retained (inclusive)
	Tip       int32   // scan upper bound
	Checked   int     // heights inspected in [floor, tip]
	HoleCount int     // connected heights whose body is missing
	Holes     []int32 // sample of hole heights, ascending, capped at maxHoles
	Truncated bool    // true if HoleCount > len(Holes)
}

// AuditRetainedBodies walks every height between the retained floor and
// tip and records connected blocks whose body is unreadable.
//
// Floor is pruneHeight when that is >= 0. Otherwise it is FirstBody —
// the lowest height getblockchaininfo might have claimed — so a hole
// above that floor is reported. Inferring the floor from the contiguous
// suffix made the audit structurally unable to fail: the hole decided
// where it started looking (nimrod 87ac1d8: floor 967348, checked=145,
// hole 966302..967347 never visited).
//
// A height with no index row is not "connected" — that is a snapshot
// hole, not a retained-range body hole. Does not abort the node.
func (c *ChainDB) AuditRetainedBodies(tip, pruneHeight int32, maxHoles int, hashAt func(int32) (wire.Hash256, bool)) RetainedBodyAudit {
	var result RetainedBodyAudit
	result.Tip = tip
	if c == nil || tip < 0 {
		return result
	}
	floor := pruneHeight
	if pruneHeight < 0 {
		first, hole := c.FirstBody(tip, hashAt)
		if hole {
			floor = first
		} else {
			floor = 0
		}
	}
	if floor > tip {
		result.Floor = floor
		return result
	}
	result.Floor = floor
	result.Checked = int(tip - floor + 1)
	if maxHoles <= 0 {
		maxHoles = 64
	}
	for h := floor; h <= tip; h++ {
		hash, indexed := c.hashAtHeight(h, hashAt)
		have := indexed && c.HasBlockBody(hash)
		if indexed && !have {
			result.HoleCount++
			if len(result.Holes) < maxHoles {
				result.Holes = append(result.Holes, h)
			}
		}
	}
	result.Truncated = result.HoleCount > len(result.Holes)
	return result
}

func (c *ChainDB) hasBodyAt(height int32, hashAt func(int32) (wire.Hash256, bool)) bool {
	hash, found := c.hashAtHeight(height, hashAt)
	if !found {
		return false
	}
	return c.HasBlockBody(hash)
}

func (c *ChainDB) hashAtHeight(height int32, hashAt func(int32) (wire.Hash256, bool)) (wire.Hash256, bool) {
	if hashAt != nil {
		return hashAt(height)
	}
	h, err := c.GetBlockHashByHeight(height)
	return h, err == nil
}

// GetChainState retrieves the current chain state.
func (c *ChainDB) GetChainState() (*ChainState, error) {
	data, err := c.db.Get(ChainStateKey)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}

	return DeserializeChainState(data)
}

// SetChainState persists the chain state.
func (c *ChainDB) SetChainState(state *ChainState) error {
	return c.db.Put(ChainStateKey, state.Serialize())
}

// SetChainStateBatch adds a chain state write to an existing batch (for atomic writes).
func (c *ChainDB) SetChainStateBatch(batch Batch, state *ChainState) {
	batch.Put(ChainStateKey, state.Serialize())
}

// GetCoinsTip retrieves the coins-database best block: the block through
// which the ON-DISK UTXO set is reflected (Core's DB_BEST_BLOCK, txdb.cpp:87
// CCoinsViewDB::GetBestBlock). Returns ErrNotFound on a datadir written
// before the marker existed — callers must treat that as "unknown", not as
// height 0.
func (c *ChainDB) GetCoinsTip() (*ChainState, error) {
	data, err := c.db.Get(CoinsTipKey)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}
	return DeserializeChainState(data)
}

// CoinsFlushWindow is the recorded span of an INTERRUPTED multi-batch coin
// flush: the marker the persisted set was at (From) and the one the flush was
// moving to (To). Core's DB_HEAD_BLOCKS (txdb.cpp:128-129). Its presence means
// the persisted coin set is somewhere between the two and NEITHER marker
// describes it.
type CoinsFlushWindow struct {
	From *ChainState
	To   *ChainState
}

// GetCoinsFlushWindow returns the interrupted-coin-flush record, or (nil, nil)
// when no flush was interrupted. Callers MUST fail closed on a non-nil result:
// the coins marker is not trustworthy while this record exists.
func (c *ChainDB) GetCoinsFlushWindow() (*CoinsFlushWindow, error) {
	data, err := c.db.Get(CoinsFlushKey)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}
	if len(data) < 72 {
		return nil, fmt.Errorf("interrupted-flush record too short: %d bytes", len(data))
	}
	from, err := DeserializeChainState(data[:36])
	if err != nil {
		return nil, err
	}
	to, err := DeserializeChainState(data[36:72])
	if err != nil {
		return nil, err
	}
	return &CoinsFlushWindow{From: from, To: to}, nil
}

// SnapshotBase is the assumeUTXO snapshot base a datadir was bootstrapped
// from. See SnapshotBaseKey for why blockbrew has to persist it and Bitcoin
// Core does not.
//
// Chainwork is the cumulative work at the base when the activation persisted a
// DETACHED header band (the base-tail band from the assumeutxo entry); boot
// re-grafts that band from it. It is zero when there is no detached band —
// the entry carried no base-tail headers, or the headers below the base are
// genesis-rooted (loadtxoutset requires the base header already synced). The
// record is still written in that case: it is what tells the startup
// consistency probe where the body-less range ends.
type SnapshotBase struct {
	Hash      wire.Hash256
	Height    int32
	Chainwork *big.Int // cumulative chain work AT the base; zero = no detached band (never nil once read back)
}

// HasDetachedBand reports whether the record carries the chain work of a
// persisted detached band, i.e. whether boot has a band to re-graft.
func (sb *SnapshotBase) HasDetachedBand() bool {
	return sb != nil && sb.Chainwork != nil && sb.Chainwork.Sign() > 0
}

// SetSnapshotBase records the snapshot base. Written once, by the
// -load-snapshot / loadtxoutset activation path, in the same startup as the
// coin import it describes. A nil Chainwork records a base with no detached
// band (see SnapshotBase).
func (c *ChainDB) SetSnapshotBase(sb *SnapshotBase) error {
	buf, err := serializeSnapshotBase(sb)
	if err != nil {
		return err
	}
	return c.db.Put(SnapshotBaseKey, buf)
}

// SetSnapshotBaseBatch stages the snapshot-base record into an existing batch,
// so it can ride the same write as the chain view it describes.
func (c *ChainDB) SetSnapshotBaseBatch(batch Batch, sb *SnapshotBase) error {
	buf, err := serializeSnapshotBase(sb)
	if err != nil {
		return err
	}
	batch.Put(SnapshotBaseKey, buf)
	return nil
}

func serializeSnapshotBase(sb *SnapshotBase) ([]byte, error) {
	if sb == nil {
		return nil, errors.New("SetSnapshotBase: nil record")
	}
	if sb.Chainwork != nil && sb.Chainwork.Sign() < 0 {
		return nil, errors.New("SetSnapshotBase: negative chainwork")
	}
	var work []byte
	if sb.Chainwork != nil {
		work = sb.Chainwork.Bytes() // big-endian, minimal; empty for zero
	}
	buf := make([]byte, 0, 32+4+len(work))
	buf = append(buf, sb.Hash[:]...)
	var h [4]byte
	binary.LittleEndian.PutUint32(h[:], uint32(sb.Height))
	buf = append(buf, h[:]...)
	buf = append(buf, work...)
	return buf, nil
}

// GetSnapshotBase returns the recorded snapshot base, or ErrNotFound when the
// datadir was not bootstrapped from a snapshot (the overwhelmingly common
// case). Callers MUST treat ErrNotFound as "no snapshot", never as height 0.
func (c *ChainDB) GetSnapshotBase() (*SnapshotBase, error) {
	data, err := c.db.Get(SnapshotBaseKey)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}
	if len(data) < 36 {
		return nil, fmt.Errorf("snapshot-base record too short: %d bytes", len(data))
	}
	sb := &SnapshotBase{
		Height:    int32(binary.LittleEndian.Uint32(data[32:36])),
		Chainwork: new(big.Int).SetBytes(data[36:]),
	}
	copy(sb.Hash[:], data[:32])
	return sb, nil
}

// SetCoinsTipBatch stages the coins-database best block into an existing
// batch. It MUST ride the same batch as the coin writes it describes —
// that atomicity is the whole guarantee (Core: txdb.cpp:158-159).
func (c *ChainDB) SetCoinsTipBatch(batch Batch, state *ChainState) {
	batch.Put(CoinsTipKey, state.Serialize())
}

// SetBlockHeightBatch adds a height->hash mapping to an existing batch (for atomic writes).
func (c *ChainDB) SetBlockHeightBatch(batch Batch, height int32, hash wire.Hash256) {
	key := MakeBlockHeightKey(height)
	batch.Put(key, hash[:])
}

// DeleteBlockHeightBatch removes the height->hash entry for a height that is
// no longer on the active chain (DisconnectBlock). The "N" map is the ACTIVE
// chain index (Core's m_chain); leaving a disconnected block in it lets the
// boot-time replay (RecoverFromPersistedBlocks) read it as an unflushed block
// "ahead of the tip" and reconnect it — which is how an invalidateblock'd
// branch came back after a restart.
func (c *ChainDB) DeleteBlockHeightBatch(batch Batch, height int32) {
	batch.Delete(MakeBlockHeightKey(height))
}

// DeleteBlockHeight is the unbatched form of DeleteBlockHeightBatch.
func (c *ChainDB) DeleteBlockHeight(height int32) error {
	return c.db.Delete(MakeBlockHeightKey(height))
}

// BlockFailure is one persisted block-index failure flag.
type BlockFailure struct {
	Hash  wire.Hash256
	Flags byte
	// Header, when set, is written to the header store in the same batch,
	// so the flagged block can be rebuilt into the index at boot even when
	// its body was never stored (a block that failed ConnectBlock at the
	// tip). Core keeps the header in the same block-index record as nStatus.
	Header *wire.BlockHeader
}

// WriteBlockFailures persists failure flags (flags != 0 -> put, flags == 0 ->
// delete) in one synced batch. Mirrors Core's WriteBatchSync of the dirty
// block index after invalidateblock / reconsiderblock.
func (c *ChainDB) WriteBlockFailures(entries []BlockFailure) error {
	if len(entries) == 0 {
		return nil
	}
	batch := c.db.NewBatch()
	for _, e := range entries {
		if e.Flags == 0 {
			batch.Delete(MakeBlockFailedKey(e.Hash))
		} else {
			batch.Put(MakeBlockFailedKey(e.Hash), []byte{e.Flags})
		}
		if e.Header != nil {
			var buf bytes.Buffer
			if err := e.Header.Serialize(&buf); err != nil {
				batch.Reset()
				return err
			}
			batch.Put(MakeBlockHeaderKey(e.Hash), buf.Bytes())
		}
	}
	return batch.Write()
}

// ForEachPersistedBlockHash calls fn once per persisted key of every block
// that has a stored header (header store, "H") or a stored body (flat-file
// position index "P", legacy blob "B"). A block with both is reported more
// than once; callers dedupe. This is the on-disk set Core's
// LoadBlockIndexGuts reloads at boot (every DB_BLOCK_INDEX record).
func (c *ChainDB) ForEachPersistedBlockHash(fn func(wire.Hash256)) error {
	for _, prefix := range [][]byte{BlockHeaderPrefix, BlockPosPrefix, BlockDataPrefix} {
		it := c.db.NewIterator(prefix)
		for it.Next() {
			k := it.Key()
			if len(k) != 1+32 {
				continue
			}
			var h wire.Hash256
			copy(h[:], k[1:])
			fn(h)
		}
		err := it.Error()
		it.Release()
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadBlockFailures returns every persisted block-index failure flag.
func (c *ChainDB) ReadBlockFailures() ([]BlockFailure, error) {
	it := c.db.NewIterator(BlockFailedPrefix)
	defer it.Release()
	var out []BlockFailure
	for it.Next() {
		k, v := it.Key(), it.Value()
		if len(k) != 1+32 || len(v) != 1 || v[0] == 0 {
			continue
		}
		var h wire.Hash256
		copy(h[:], k[1:])
		out = append(out, BlockFailure{Hash: h, Flags: v[0]})
	}
	return out, it.Error()
}

// WriteBlockUndoBatch adds undo data to an existing batch (for atomic writes).
func (c *ChainDB) WriteBlockUndoBatch(batch Batch, hash wire.Hash256, undo *BlockUndo) {
	key := MakeUndoBlockKey(hash)
	batch.Put(key, undo.Serialize())
}

// DeleteBlockUndoBatch adds an undo-data deletion to an existing batch.
//
// Pattern D (multi-block reorg atomicity, 2026-05-05): used by ReorgTo so the
// disconnects + reconnects of a multi-block reorg ride a single Pebble batch.
// Without this, DisconnectBlock would have to issue an individual Delete per
// peeled block — half-committing them under crash on the way to the new tip.
func (c *ChainDB) DeleteBlockUndoBatch(batch Batch, hash wire.Hash256) {
	key := MakeUndoBlockKey(hash)
	batch.Delete(key)
}

// ErrSnapshotUnsupported is returned by NewSnapshot when the backing DB
// cannot take a point-in-time snapshot.
var ErrSnapshotUnsupported = errors.New("storage: backend does not support snapshots")

// NewSnapshot takes a point-in-time read view of the underlying database (see
// Snapshot). The caller MUST Close it.
func (c *ChainDB) NewSnapshot() (Snapshot, error) {
	if sn, ok := c.db.(Snapshotter); ok {
		return sn.NewSnapshot(), nil
	}
	return nil, ErrSnapshotUnsupported
}

// NewBatch creates a new write batch from the underlying database.
func (c *ChainDB) NewBatch() Batch {
	return c.db.NewBatch()
}

// NewIndexedBatch creates a write batch whose Get() observes the batch's own
// pending writes (see DB.NewIndexedBatch). Used by ChainManager.ReorgTo so the
// coinstatsindex connect hook can read undo data that earlier connects in the
// same reorg staged but have not yet committed (ReadBlockUndoFromBatch).
func (c *ChainDB) NewIndexedBatch() Batch {
	type indexedBatcher interface {
		NewIndexedBatch() Batch
	}
	if ib, ok := c.db.(indexedBatcher); ok {
		return ib.NewIndexedBatch()
	}
	// Fallback: a write-only batch. Get falls through to the committed DB, so
	// ReadBlockUndoFromBatch degrades to a plain disk read (the pre-fix
	// behavior) rather than failing. Only reachable with a DB backend that
	// does not implement NewIndexedBatch.
	return c.db.NewBatch()
}

// NewBatchNoSync creates a batch that skips fsync on commit.
// Safe during IBD where chain-state checkpoints handle crash recovery.
func (c *ChainDB) NewBatchNoSync() Batch {
	type noSyncer interface {
		NewBatchNoSync() Batch
	}
	if ns, ok := c.db.(noSyncer); ok {
		return ns.NewBatchNoSync()
	}
	// Fallback to regular batch if backend doesn't support NoSync
	return c.db.NewBatch()
}

// Close closes the underlying database.
func (c *ChainDB) Close() error {
	return c.db.Close()
}

// WriteBlockUndo persists undo data for a block.
// The undo data is keyed by block hash since heights can change during reorgs.
func (c *ChainDB) WriteBlockUndo(hash wire.Hash256, undo *BlockUndo) error {
	key := MakeUndoBlockKey(hash)
	return c.db.Put(key, undo.Serialize())
}

// ReadBlockUndo retrieves undo data for a block.
// Returns ErrNotFound if no undo data exists for the block.
func (c *ChainDB) ReadBlockUndo(hash wire.Hash256) (*BlockUndo, error) {
	key := MakeUndoBlockKey(hash)

	data, err := c.db.Get(key)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}

	return DeserializeBlockUndo(data)
}

// ReadBlockUndoFromBatch retrieves undo data for a block, reading through an
// in-flight batch first. With an indexed batch (DB.NewIndexedBatch) this sees
// undo that was staged earlier in the SAME batch but not yet committed to disk
// — required during a multi-block reorg, where ConnectBlock stages each
// reconnected block's undo into the shared reorg batch (cm.reorgBatch) and the
// coinstatsindex connect hook needs that undo to subtract spent coins from its
// running MuHash. A plain disk read (ReadBlockUndo) returns ErrNotFound for
// those blocks because their undo only lives in the uncommitted batch, which is
// exactly the reorg-reconnect desync this fixes.
//
// If batch is nil, this is identical to ReadBlockUndo (disk read). Returns
// ErrNotFound if no undo data exists for the block in the batch or on disk.
func (c *ChainDB) ReadBlockUndoFromBatch(batch Batch, hash wire.Hash256) (*BlockUndo, error) {
	if batch == nil {
		return c.ReadBlockUndo(hash)
	}
	key := MakeUndoBlockKey(hash)
	data, err := batch.Get(key)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}
	return DeserializeBlockUndo(data)
}

// HasBlockUndo reports whether undo data is stored for a block, without
// deserialising it. ConnectBlock writes undo keyed by hash and disconnect
// leaves it in place, so a block with undo is a block that connected once.
func (c *ChainDB) HasBlockUndo(hash wire.Hash256) bool {
	if has, _ := c.db.Has(MakeUndoBlockKey(hash)); has {
		return true
	}
	return c.blockStore != nil && c.blockStore.HasUndo(hash)
}

// DeleteBlockUndo removes undo data for a block.
func (c *ChainDB) DeleteBlockUndo(hash wire.Hash256) error {
	key := MakeUndoBlockKey(hash)
	return c.db.Delete(key)
}

// TxIndexEntry stores the block location for a transaction.
type TxIndexEntry struct {
	BlockHash wire.Hash256 // Hash of the block containing the transaction
}

// WriteTxIndex stores a mapping from txid to block hash.
func (c *ChainDB) WriteTxIndex(txid wire.Hash256, blockHash wire.Hash256) error {
	key := MakeTxIndexKey(txid)
	return c.db.Put(key, blockHash[:])
}

// GetTxIndex retrieves the block hash for a transaction.
// Returns ErrNotFound if the txid is not in the index.
func (c *ChainDB) GetTxIndex(txid wire.Hash256) (*TxIndexEntry, error) {
	key := MakeTxIndexKey(txid)

	data, err := c.db.Get(key)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ErrNotFound
	}

	if len(data) < 32 {
		return nil, errors.New("invalid txindex entry")
	}

	entry := &TxIndexEntry{}
	copy(entry.BlockHash[:], data[:32])
	return entry, nil
}

// DeleteTxIndex removes a txid from the index.
func (c *ChainDB) DeleteTxIndex(txid wire.Hash256) error {
	key := MakeTxIndexKey(txid)
	return c.db.Delete(key)
}

// GetChainTxCount returns the persisted cumulative transaction count from
// genesis up to and including the given main-chain height (Bitcoin Core's
// CBlockIndex::m_chain_tx_count analogue), and a bool reporting whether a
// value was present. This is a pure read; the getchaintxstats handler is
// responsible for lazily populating + self-healing the map.
func (c *ChainDB) GetChainTxCount(height int32) (uint64, bool, error) {
	if height < 0 {
		return 0, false, nil
	}
	key := MakeChainTxCountKey(height)
	data, err := c.db.Get(key)
	if err != nil {
		return 0, false, err
	}
	if data == nil {
		return 0, false, nil
	}
	if len(data) < 8 {
		return 0, false, errors.New("invalid chain-tx-count entry")
	}
	return binary.BigEndian.Uint64(data[:8]), true, nil
}

// PutChainTxCount persists the cumulative transaction count for a height.
func (c *ChainDB) PutChainTxCount(height int32, count uint64) error {
	if height < 0 {
		return nil
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], count)
	return c.db.Put(MakeChainTxCountKey(height), buf[:])
}
