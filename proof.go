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
	// The fees are not known yet, so accept any target that some valid fee
	// total could produce at this height.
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
	return b.VerifyProofsWithRules(id, params, branch, DefaultRules())
}

// VerifyProofsWithRules checks ordinary proofs using the network's validated rules.
func (b *Block) VerifyProofsWithRules(id ChainID, params pow.Parameters, branch []asr.Ancestor, r Rules) error {
	if err := b.CheckPreliminaryPoW(params); err != nil {
		return err
	}
	h := &b.Header
	window := asr.WindowSize(r.ASRWindow)
	if err := window.CheckWindow(h.Height, h.PreviousBlockHash, branch); err != nil {
		return err
	}
	if h.FirstBlockHash != branch[0].Hash {
		return asr.ErrWindow
	}
	// From here on the body is available, so the exact target can be checked.
	if err := b.CheckBodyWithRules(r); err != nil {
		return err
	}
	fees, err := transaction.TotalFees(b.Body)
	if err != nil {
		return err
	}
	if err := params.Verify(h.Height, fees, b.Hash, h.PowTarget); err != nil {
		return err
	}
	// Hashing the ancestors is the last step because it is the most expensive
	// one.
	proof := asr.Proof{FirstBlockHash: h.FirstBlockHash, ActivityProof: h.ActivityProof}
	return proof.VerifyWindow(window, id, h.PublicKey, h.Height, h.PreviousBlockHash, branch)
}
