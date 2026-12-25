package block

import (
	"galben.org/node/internal/identity"
	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/poas/pow"
	"galben.org/node/internal/transaction"
)

const (
	// Header version and minimum activation interval in seconds.
	Version              = 0x01
	MinimumBlockInterval = 300

	// Limits for the complete serialized block.
	MaxTransactionsPerBlock = 20_000
	MaxBlockSize            = 272 * 1_024 * 1_024

	// Mandatory payments and upper bound on fees in minimum units.
	RewardPaymentCount = 2
	MaximumBlockFees   = (MaxTransactionsPerBlock - RewardPaymentCount) * transaction.MaximumFee

	// Merkle tree domain prefixes.
	MerkleLeafPrefix   = 0x00
	MerkleParentPrefix = 0x01

	// Fixed header field sizes in bytes.
	HashSize             = 64
	HeightSize           = 8
	TimestampSize        = 8
	MerkleRootSize       = 64
	TransactionCountSize = 4
	TargetSize           = pow.HashSize
	NonceSize            = 16

	// Header includes the version byte, parent hash and both timestamps.
	HeaderSize = 1 + HeightSize + HashSize + 2 * TimestampSize + identity.PublicKeySize + asr.HeaderSize + MerkleRootSize + TransactionCountSize + TargetSize + NonceSize

	// Serialized sizes in bytes before optional transactions and stake deposits.
	FixedSize            = HashSize + HeaderSize + identity.SignatureSize
	MinOrdinaryBlockSize = FixedSize + RewardPaymentCount * transaction.RewardPaymentSize
)
