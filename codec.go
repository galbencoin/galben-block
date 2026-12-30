package block

import (
	"encoding/binary"
	"errors"
	"fmt"

	"galben.org/node/internal/crypto"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

// Errors for blocks whose structure or commitments are wrong.
var (
	ErrFormat     = errors.New("invalid block format")
	ErrMerkleRoot = errors.New("Merkle root mismatch")
	ErrHash       = errors.New("block hash mismatch")
)

// MarshalBinary encodes the header in its fixed 2,941-byte layout.
func (h *Header) MarshalBinary() ([]byte, error) {
	if h == nil || h.Version != Version {
		return nil, ErrFormat
	}
	return binary.Append(nil, binary.BigEndian, h)
}

// UnmarshalBinary decodes a header of the exact size. It does not verify any
// commitment.
func (h *Header) UnmarshalBinary(data []byte) error {
	if h == nil || len(data) != HeaderSize || data[0] != Version {
		return ErrFormat
	}
	_, err := binary.Decode(data, binary.BigEndian, h)
	return err
}

// Hash returns the SHA3-512 digest of the encoded header. It is both the
// block identifier and the proof-of-work value.
func (h *Header) Hash() ([HashSize]byte, error) {
	data, err := h.MarshalBinary()
	if err != nil {
		return [HashSize]byte{}, err
	}
	return crypto.SHA3Sum512(data), nil
}

// CheckHash compares the declared hash with the encoded header.
func (b *Block) CheckHash() error {
	hash, err := b.Header.Hash()
	if err != nil {
		return err
	}
	if hash != b.Hash {
		return ErrHash
	}
	return nil
}

// ValidCount checks the declared transaction count before the body is read.
// From the stake activation height, at least one deposit is required too.
func (h *Header) ValidCount(r Rules) bool {
	if h.Height == 0 {
		return h.TransactionCount == monetary.GenesisTransactionCount
	}
	minimum := uint32(RewardPaymentCount)
	if h.Height >= r.StakeActivationHeight {
		minimum++
	}
	return h.TransactionCount >= minimum && h.TransactionCount <= MaxTransactionsPerBlock && int(h.TransactionCount) <= r.MaxTransactionsPerBlock
}

// CheckBody checks the body with the compiled rules.
func (b *Block) CheckBody() error {
	return b.CheckBodyWithRules(DefaultRules())
}

// CheckBodyWithRules checks the order, types and size of the body.
func (b *Block) CheckBodyWithRules(r Rules) error {
	_, err := b.checkedSize(r)
	return err
}

// checkedSize validates the body and returns the complete encoded block size.
func (b *Block) checkedSize(r Rules) (int, error) {
	h := &b.Header
	if !h.ValidCount(r) || len(b.Body) != int(h.TransactionCount) {
		return 0, fmt.Errorf("%w: invalid transaction count", ErrFormat)
	}
	// All deposits in a block must come from this address.
	var owner identity.Address
	deposits := 0
	salts := make(map[[transaction.GenesisSaltSize]byte]bool)
	size := FixedSize
	for i, tx := range b.Body {
		if err := transaction.ValidateInBlock(tx, h.Timestamp, h.Height); err != nil {
			return 0, fmt.Errorf("transaction %d: %w", i, err)
		}
		// A genesis body contains only issuances with distinct salts.
		if h.Height == 0 {
			t, ok := tx.(*transaction.GenesisIssuance)
			if !ok {
				return 0, fmt.Errorf("%w: expected genesis issuance at %d", ErrFormat, i)
			}
			if salts[t.GenesisSalt] {
				return 0, fmt.Errorf("%w: duplicate genesis salt", ErrFormat)
			}
			salts[t.GenesisSalt] = true
			size += transaction.GenesisIssuanceSize
			continue
		}
		size += TransactionSize(tx, r)
		if size > r.MaxBlockSize || size > MaxBlockSize {
			return 0, fmt.Errorf("%w: block size or recipient limit exceeded", ErrFormat)
		}
		// The first two positions are reserved for the subsidy and the fee
		// payment.
		switch i {
		case 0:
			if tx.TypeCode() != transaction.TypeBlockSubsidy {
				return 0, fmt.Errorf("%w: expected subsidy first", ErrFormat)
			}
		case 1:
			if tx.TypeCode() != transaction.TypeFeePayment {
				return 0, fmt.Errorf("%w: expected fee payment second", ErrFormat)
			}
		default:
			switch t := tx.(type) {
			case *transaction.StakeDeposit:
				a := identity.DeriveAddress(t.SenderPublicKey)
				if deposits > 0 && a != owner {
					return 0, fmt.Errorf("%w: multiple stake owners", ErrFormat)
				}
				owner = a
				deposits++
			case *transaction.FeePayment, *transaction.BlockSubsidy, *transaction.GenesisIssuance:
				return 0, fmt.Errorf("%w: misplaced mandatory payment or genesis issuance", ErrFormat)
			}
		}
	}
	if h.Height >= r.StakeActivationHeight && deposits == 0 {
		return 0, fmt.Errorf("%w: missing stake deposit", ErrFormat)
	}
	return size, nil
}

// MarshalBinary encodes a complete block with the compiled rules.
func (b *Block) MarshalBinary() ([]byte, error) {
	return b.MarshalWithRules(DefaultRules())
}

// MarshalWithRules encodes hash, header, transactions and signature in order.
// It validates the body first but does not check the hash or the signature.
func (b *Block) MarshalWithRules(r Rules) ([]byte, error) {
	size, err := b.checkedSize(r)
	if err != nil {
		return nil, err
	}
	header, err := b.Header.MarshalBinary()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, size)
	out = append(out, b.Hash[:]...)
	out = append(out, header...)
	for _, tx := range b.Body {
		raw, err := transaction.Marshal(tx)
		if err != nil {
			return nil, err
		}
		if len(raw) > MaxBlockSize-identity.SignatureSize-len(out) {
			return nil, ErrFormat
		}
		out = append(out, raw...)
	}
	return append(out, b.Signature[:]...), nil
}

// minimumSize assumes every optional slot holds the smallest ordinary
// transaction, a genesis withdrawal. ValidCount must succeed first.
func (h *Header) minimumSize(r Rules) int {
	if h.Height == 0 {
		return FixedSize + monetary.GenesisTransactionCount*transaction.GenesisIssuanceSize
	}
	size := MinOrdinaryBlockSize
	slots := int(h.TransactionCount) - RewardPaymentCount
	if h.Height >= r.StakeActivationHeight {
		size += transaction.StakeDepositSize
		slots--
	}
	return size + slots*transaction.GenesisWithdrawalSize
}

// UnmarshalBinary reads a complete frame. Commitment and signature checks
// require network context and are performed separately by Verify.
func (b *Block) UnmarshalBinary(data []byte) error {
	return b.UnmarshalWithRules(data, DefaultRules())
}

// UnmarshalWithRules decodes a complete frame. It works on a separate value,
// so b does not change if any step fails.
func (b *Block) UnmarshalWithRules(data []byte, r Rules) error {
	if len(data) < FixedSize || len(data) > MaxBlockSize {
		return ErrFormat
	}
	var candidate Block
	copy(candidate.Hash[:], data)
	if err := candidate.Header.UnmarshalBinary(data[HashSize : HashSize+HeaderSize]); err != nil {
		return err
	}
	if !candidate.Header.ValidCount(r) || candidate.Header.Height != 0 && len(data) > r.MaxBlockSize {
		return ErrFormat
	}
	// Require enough bytes for the declared count before allocating the body.
	if len(data) < candidate.Header.minimumSize(r) {
		return ErrFormat
	}
	end := len(data) - identity.SignatureSize
	copy(candidate.Signature[:], data[end:])
	body := data[HashSize+HeaderSize : end]
	candidate.Body = make(Body, candidate.Header.TransactionCount)
	// Transactions have no length prefix. Each one gives the offset of the
	// next.
	for i := range candidate.Body {
		tx, n, err := transaction.DecodePrefix(body)
		if err != nil {
			return fmt.Errorf("transaction %d: %w", i, err)
		}
		candidate.Body[i] = tx
		body = body[n:]
	}
	if len(body) != 0 {
		return protocol.ErrTrailingData
	}
	if err := candidate.CheckBodyWithRules(r); err != nil {
		return err
	}
	*b = candidate
	return nil
}
