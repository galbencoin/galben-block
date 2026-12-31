package block

import (
	"math/big"

	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/pow"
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
