package mempool

import (
	"testing"

	"github.com/hashhog/blockbrew/internal/wire"
)

// TestGetTxByWTxidUsesIndexNotLinearScan verifies that Mempool.GetTxByWTxid
// resolves witness txids via an O(1) index rather than linearly scanning every
// entry in mp.pool and re-serializing/hashing each transaction on every lookup.
// Under BIP-339 wtxidrelay, HandleInv calls GetTxByWTxid for every announced
// MSG_WTX; an O(N) serialize+DoubleSHA256 scan per inv stalls peer handling,
// block sync, and RPCs on a populated mainnet mempool (Cells 1b(a) + 3b).
func TestGetTxByWTxidUsesIndexNotLinearScan(t *testing.T) {
	utxoSet := newTestUTXOSet()
	mp := newTestMempool(utxoSet)

	const poolSize = 300
	var targetTx *wire.MsgTx
	var targetWtxid wire.Hash256
	var targetTxid wire.Hash256

	for i := 0; i < poolSize; i++ {
		var prevHash wire.Hash256
		prevHash[0] = byte(i & 0xff)
		prevHash[1] = byte((i >> 8) & 0xff)
		prevHash[2] = 0x5a
		tx := createTestTransaction([]wire.OutPoint{{Hash: prevHash, Index: uint32(i)}}, 10000, 1)
		tx.TxIn[0].Witness = [][]byte{{byte(i), 0x01, 0x02}}
		txid := tx.TxHash()
		entry := &TxEntry{
			Tx:      tx,
			TxHash:  txid,
			Fee:     1000,
			Size:    200,
			FeeRate: 5.0,
			Height:  100,
		}
		InjectTestEntry(mp, entry)
		if i == poolSize/2 {
			targetTx = tx
			targetTxid = txid
			targetWtxid = tx.WTxHash()
		}
	}

	if got := mp.GetTxByWTxid(targetWtxid); got != targetTx {
		t.Fatalf("GetTxByWTxid(target) = %v, want target tx", got)
	}

	var miss wire.Hash256
	miss[0] = 0xde
	miss[31] = 0xad
	if got := mp.GetTxByWTxid(miss); got != nil {
		t.Fatalf("GetTxByWTxid(miss) = %v, want nil", got)
	}

	// A linear scan calling entry.Tx.WTxHash() allocates a serialization slice
	// per mempool entry (~300+ allocs per lookup). An O(1) wtxid map lookup
	// performs zero heap allocations.
	allocs := testing.AllocsPerRun(5, func() {
		if mp.GetTxByWTxid(miss) != nil {
			t.Fatal("unexpected hit for miss wtxid")
		}
	})
	if allocs > 0 {
		t.Fatalf("GetTxByWTxid performed %.0f allocations per miss over %d entries, want 0 (O(1) wtxid index, not O(N) WTxHash scan)",
			allocs, poolSize)
	}

	// Removing the entry must also remove it from the wtxid index.
	mp.RemoveTransaction(targetTxid)
	if got := mp.GetTxByWTxid(targetWtxid); got != nil {
		t.Fatalf("GetTxByWTxid returned removed tx %v, want nil", got)
	}
}
