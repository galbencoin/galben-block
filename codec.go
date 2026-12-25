package block

import (
	"encoding/binary"
	"errors"
	"fmt"

	"galben.org/node/internal/crypto"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/pos"
	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

var (
	ErrFormat = errors.New("invalid block format")
	ErrHash   = errors.New("block hash mismatch")
)

func (h *Header) MarshalBinary() ([]byte, error) {
	if h == nil || h.Version != Version {
		return nil, ErrFormat
	}
	return binary.Append(nil, binary.BigEndian, h)
}

func (h *Header) UnmarshalBinary(data []byte) error {
	if len(data) != HeaderSize || data[0] != Version {
		return ErrFormat
	}
	_, err := binary.Decode(data, binary.BigEndian, h)
	return err
}

func (h *Header) Hash() ([HashSize]byte, error) {
	data, err := h.MarshalBinary()
	if err != nil {
		return [HashSize]byte{}, err
	}
	return crypto.SHA3Sum512(data), nil
}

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

func (h *Header) validCount() bool {
	if h.Height == 0 {
		return h.TransactionCount == monetary.GenesisTransactionCount
	}
	minimum := uint32(RewardPaymentCount)
	if h.Height >= pos.StakeActivationHeight {
		minimum++
	}
	return h.TransactionCount >= minimum && h.TransactionCount <= MaxTransactionsPerBlock
}

func (b *Block) CheckBody() error {
	h := &b.Header
	if !h.validCount() || len(b.Body) != int(h.TransactionCount) {
		return ErrFormat
	}
	var owner identity.Address
	deposits := 0
	salts := make(map[[transaction.GenesisSaltSize]byte]bool)
	for i, tx := range b.Body {
		if err := transaction.ValidateInBlock(tx, h.Timestamp, h.Height); err != nil {
			return fmt.Errorf("transaction %d: %w", i, err)
		}
		if h.Height == 0 {
			t, ok := tx.(*transaction.GenesisIssuance)
			if !ok || salts[t.GenesisSalt] {
				return ErrFormat
			}
			salts[t.GenesisSalt] = true
			continue
		}
		switch i {
		case 0:
			if tx.TypeCode() != transaction.TypeBlockSubsidy {
				return ErrFormat
			}
		case 1:
			if tx.TypeCode() != transaction.TypeFeePayment {
				return ErrFormat
			}
		default:
			switch t := tx.(type) {
			case *transaction.StakeDeposit:
				a := identity.DeriveAddress(t.SenderPublicKey)
				if deposits > 0 && a != owner {
					return ErrFormat
				}
				owner = a
				deposits++
			case *transaction.FeePayment, *transaction.BlockSubsidy, *transaction.GenesisIssuance:
				return ErrFormat
			}
		}
	}
	if h.Height >= pos.StakeActivationHeight && deposits == 0 {
		return ErrFormat
	}
	return nil
}

func (b *Block) MarshalBinary() ([]byte, error) {
	if err := b.CheckBody(); err != nil {
		return nil, err
	}
	header, err := b.Header.MarshalBinary()
	if err != nil {
		return nil, err
	}
	out := append(b.Hash[:], header...)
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

// UnmarshalBinary reads a complete frame. Commitment and signature checks
// require network context and are performed separately by Verify.
func (b *Block) UnmarshalBinary(data []byte) error {
	if len(data) < FixedSize || len(data) > MaxBlockSize {
		return ErrFormat
	}
	var candidate Block
	copy(candidate.Hash[:], data)
	if err := candidate.Header.UnmarshalBinary(data[HashSize : HashSize+HeaderSize]); err != nil {
		return err
	}
	if !candidate.Header.validCount() {
		return ErrFormat
	}
	end := len(data) - identity.SignatureSize
	copy(candidate.Signature[:], data[end:])
	body := data[HashSize+HeaderSize : end]
	candidate.Body = make(Body, candidate.Header.TransactionCount)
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
	if err := candidate.CheckBody(); err != nil {
		return err
	}
	*b = candidate
	return nil
}
