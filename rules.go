package block

import (
	"errors"
	"math"

	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/poas/pos"
	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

// Rules are the adjustable limits of a network. See protocol.BlockRules.
type Rules = protocol.BlockRules

// DefaultRules returns the rules compiled into this build profile.
func DefaultRules() Rules {
	return Rules{
		MinimumBlockInterval: MinimumBlockInterval, ASRWindow: asr.N,
		StakeActivationHeight: pos.StakeActivationHeight, StakeLockBlocks: pos.StakeLockBlocks,
		MaxBlockSize: MaxBlockSize, MaxTransactionsPerBlock: MaxTransactionsPerBlock,
		MaxRecipientsPerTransaction: transaction.MaxRecipientsPerTransaction,
	}
}

// RulesFor returns the rules of a network. An empty set selects the defaults.
func RulesFor(cfg protocol.NetworkConfig) Rules {
	if cfg.Rules == (Rules{}) {
		return DefaultRules()
	}
	return cfg.Rules
}

// ValidateRules checks each value against its absolute limits. A test network
// can reduce the compiled sizes and counts but cannot exceed them.
func ValidateRules(r Rules) error {
	switch {
	case r.MinimumBlockInterval == 0 || r.MinimumBlockInterval > math.MaxUint64/2:
		return errors.New("invalid minimum block interval")
	case r.ASRWindow == 0 || r.ASRWindow > asr.N:
		return errors.New("invalid ASR window")
	case r.StakeActivationHeight < 2:
		return errors.New("invalid stake activation height")
	case r.StakeLockBlocks == 0 || r.StakeLockBlocks > math.MaxUint64-r.StakeActivationHeight:
		return errors.New("invalid stake lock duration")
	case r.MaxBlockSize < MinOrdinaryBlockSize+transaction.StakeDepositSize || r.MaxBlockSize > MaxBlockSize:
		return errors.New("invalid maximum block size")
	case r.MaxTransactionsPerBlock < RewardPaymentCount+1 || r.MaxTransactionsPerBlock > MaxTransactionsPerBlock:
		return errors.New("invalid maximum transactions per block")
	case r.MaxRecipientsPerTransaction < transaction.MinBatchRecipients || r.MaxRecipientsPerTransaction > transaction.MaxRecipientsPerTransaction:
		return errors.New("invalid maximum recipients per transaction")
	}
	return nil
}

// TransactionSize returns the encoded size or a value above the budget
// for a transaction that cannot be included under these rules.
func TransactionSize(tx transaction.Transaction, r Rules) int {
	switch t := tx.(type) {
	case *transaction.BlockSubsidy, *transaction.FeePayment:
		return transaction.RewardPaymentSize
	case *transaction.StakeDeposit:
		return transaction.StakeDepositSize
	case *transaction.Transfer:
		return transaction.TransferSize
	case *transaction.GenesisWithdrawal:
		return transaction.GenesisWithdrawalSize
	case *transaction.BatchTransfer:
		if t != nil && len(t.Recipients) <= r.MaxRecipientsPerTransaction {
			return transaction.BatchTransferBaseSize + len(t.Recipients)*transaction.RecipientSize
		}
	}
	return MaxBlockSize + 1
}
