// Ranges of the configurable rules and their effect on ordinary blocks.

package block

import (
	"math"
	"testing"

	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

func TestOrdinaryBlockRules(t *testing.T) {
	r := DefaultRules()
	r.MaxBlockSize = MinOrdinaryBlockSize + transaction.StakeDepositSize
	r.MaxTransactionsPerBlock = 3
	r.MaxRecipientsPerTransaction = 2
	r.StakeActivationHeight = 12
	if err := ValidateRules(r); err != nil {
		t.Fatal(err)
	}
	h := Header{Height: 11, TransactionCount: 2}
	if !h.ValidCount(r) || h.ValidCount(DefaultRules()) {
		t.Fatal("delayed stake requirement ignored")
	}
	h.Height++
	if h.ValidCount(r) {
		t.Fatal("missing mandatory deposit")
	}
	h.TransactionCount++
	if !h.ValidCount(r) {
		t.Fatal("exact transaction limit rejected")
	}
	h.TransactionCount++
	if h.ValidCount(r) {
		t.Fatal("too many transactions")
	}
	batch := &transaction.BatchTransfer{Recipients: make([]transaction.Recipient, 2)}
	if TransactionSize(batch, r) != transaction.BatchTransferBaseSize+2*transaction.RecipientSize {
		t.Fatal("wrong batch size")
	}
	batch.Recipients = append(batch.Recipients, transaction.Recipient{})
	if TransactionSize(batch, r) <= r.MaxBlockSize {
		t.Fatal("recipient limit ignored")
	}
	r.MaxBlockSize--
	if ValidateRules(r) == nil {
		t.Fatal("limit leaves no room for mandatory stake")
	}
}

func TestRuleLimits(t *testing.T) {
	defaults := DefaultRules()
	if RulesFor(protocol.NetworkConfig{}) != defaults {
		t.Fatal("missing defaults")
	}
	low := Rules{
		MinimumBlockInterval: 1, ASRWindow: 1,
		StakeActivationHeight: 2, StakeLockBlocks: 1,
		MaxBlockSize:                MinOrdinaryBlockSize + transaction.StakeDepositSize,
		MaxTransactionsPerBlock:     RewardPaymentCount + 1,
		MaxRecipientsPerTransaction: transaction.MinBatchRecipients,
	}
	if RulesFor(protocol.NetworkConfig{Rules: low}) != low {
		t.Fatal("network rules lost")
	}
	high := defaults
	high.MinimumBlockInterval = math.MaxUint64 / 2
	high.StakeLockBlocks = math.MaxUint64 - high.StakeActivationHeight
	for _, r := range []Rules{low, high, defaults} {
		if err := ValidateRules(r); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []func(*Rules){
		func(r *Rules) { r.MinimumBlockInterval = 0 },
		func(r *Rules) { r.MinimumBlockInterval++ },
		func(r *Rules) { r.ASRWindow = 0 },
		func(r *Rules) { r.ASRWindow++ },
		func(r *Rules) { r.StakeActivationHeight = 1 },
		func(r *Rules) { r.StakeLockBlocks = 0 },
		func(r *Rules) { r.StakeLockBlocks++ },
		func(r *Rules) { r.MaxBlockSize = low.MaxBlockSize - 1 },
		func(r *Rules) { r.MaxBlockSize++ },
		func(r *Rules) { r.MaxTransactionsPerBlock = low.MaxTransactionsPerBlock - 1 },
		func(r *Rules) { r.MaxTransactionsPerBlock++ },
		func(r *Rules) { r.MaxRecipientsPerTransaction = low.MaxRecipientsPerTransaction - 1 },
		func(r *Rules) { r.MaxRecipientsPerTransaction++ },
	} {
		r := high
		change(&r)
		if ValidateRules(r) == nil {
			t.Fatalf("invalid rules accepted: %+v", r)
		}
	}
	h := Header{Height: 1, TransactionCount: RewardPaymentCount}
	low.MaxTransactionsPerBlock = -1
	if h.ValidCount(low) {
		t.Fatal("negative transaction limit")
	}
	if TransactionSize((*transaction.BatchTransfer)(nil), defaults) <= defaults.MaxBlockSize {
		t.Fatal("nil batch fits")
	}
}
