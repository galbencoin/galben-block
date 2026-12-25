package block

import (
	"math/big"

	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/poas/pow"
	"galben.org/node/internal/transaction"
)

// CheckPreliminaryPoW checks a received ordinary header before body reconstruction.
func (b *Block) CheckPreliminaryPoW(params pow.Parameters) error {
	if err := b.CheckHash(); err != nil {
		return err
	}
	maximum, err := monetary.FromUnits(big.NewInt(MaximumBlockFees))
	if err != nil {
		return err
	}
	low, high, err := params.Bounds(b.Header.Height, maximum)
	if err != nil {
		return err
	}
	return pow.CheckRange(b.Hash, b.Header.PowTarget, low, high)
}

// VerifyProofs checks ordinary PoW with actual fees before hashing the ASR window.
// Deposit balances and other state-dependent checks belong to chain validation.
func (b *Block) VerifyProofs(id ChainID, params pow.Parameters, branch []asr.Ancestor) error {
	if err := b.CheckPreliminaryPoW(params); err != nil {
		return err
	}
	h := &b.Header
	if err := asr.CheckWindow(h.Height, h.PreviousBlockHash, branch); err != nil {
		return err
	}
	if h.FirstBlockHash != branch[0].Hash {
		return asr.ErrWindow
	}
	if err := b.CheckBody(); err != nil {
		return err
	}
	fees, err := transaction.TotalFees(b.Body)
	if err != nil {
		return err
	}
	if err := params.Verify(h.Height, fees, b.Hash, h.PowTarget); err != nil {
		return err
	}
	proof := asr.Proof{FirstBlockHash: h.FirstBlockHash, ActivityProof: h.ActivityProof}
	return proof.Verify(id, h.PublicKey, h.Height, h.PreviousBlockHash, branch)
}
