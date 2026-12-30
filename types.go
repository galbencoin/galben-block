package block

import (
	"galben.org/node/internal/identity"
	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/transaction"
)

// Header lists the fields in protocol order. Go struct padding is not serialized.
type Header struct {
	Version             uint8
	Height              uint64
	PreviousBlockHash   [HashSize]byte
	Timestamp           uint64
	ActivationTimestamp uint64
	PublicKey           [identity.PublicKeySize]byte
	FirstBlockHash      [asr.FirstBlockHashSize]byte
	ActivityProof       [asr.ActivityProofSize]byte
	MerkleRoot          [MerkleRootSize]byte
	TransactionCount    uint32
	PowTarget           [TargetSize]byte
	Nonce               [NonceSize]byte
}

// Body preserves inclusion order, including the mandatory payments.
type Body []transaction.Transaction

// Block is a complete block. Hash is part of the encoding and must match the
// header, which CheckHash verifies.
type Block struct {
	Hash      [HashSize]byte
	Header    Header
	Body      Body
	Signature [identity.SignatureSize]byte
}
