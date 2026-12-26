package block

import (
	"errors"

	"galben.org/node/internal/crypto"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

type ChainID = [protocol.ChainIDSize]byte

func (h *Header) Context(id ChainID) transaction.Context {
	return transaction.Context{ChainID: id, PreviousBlockHash: h.PreviousBlockHash, PublicKey: h.PublicKey, ActivationTimestamp: h.ActivationTimestamp}
}

func (body Body) MerkleRoot(ctx *transaction.Context) ([MerkleRootSize]byte, error) {
	if len(body) == 0 || len(body) > MaxTransactionsPerBlock || ctx == nil {
		return [MerkleRootSize]byte{}, ErrFormat
	}
	level := make([][MerkleRootSize]byte, len(body))
	for i, tx := range body {
		data, err := ctx.MerkleData(tx)
		if err != nil {
			return [MerkleRootSize]byte{}, err
		}
		level[i] = crypto.SHA3Sum512(append([]byte{MerkleLeafPrefix}, data...))
	}
	var pair [1 + 2*MerkleRootSize]byte
	pair[0] = MerkleParentPrefix
	for len(level) > 1 {
		for i := 0; i < len(level); i += 2 {
			copy(pair[1:], level[i][:])
			copy(pair[1+MerkleRootSize:], level[min(i+1, len(level)-1)][:])
			level[i/2] = crypto.SHA3Sum512(pair[:])
		}
		level = level[:(len(level)+1)/2]
	}
	return level[0], nil
}

// Signer is implemented by a local private key or an external signing service.
type Signer interface {
	PublicKey() identity.PublicKey
	Sign([]byte, string) (identity.Signature, error)
}

// Sign refuses to change a mined header. Prepare the root and count before mining.
func (b *Block) Sign(id ChainID, key Signer) error {
	return b.SignWithRules(id, key, DefaultRules())
}

func (b *Block) SignWithRules(id ChainID, key Signer, r Rules) error {
	if sk, ok := key.(*identity.PrivateKey); key == nil || ok && !sk.Valid() {
		return identity.ErrSignature
	}
	if err := b.checkRoot(id, r); err != nil {
		return err
	}
	hash, err := b.Header.Hash()
	if err != nil {
		return err
	}
	sig, err := key.Sign(append(id[:], hash[:]...), identity.BlockContext)
	if err != nil {
		return err
	}
	if key.PublicKey() != b.Header.PublicKey {
		return identity.ErrSignature
	}
	b.Hash, b.Signature = hash, sig
	return nil
}

func (b *Block) checkRoot(id ChainID, r Rules) error {
	if err := b.CheckBodyWithRules(r); err != nil {
		return err
	}
	ctx := b.Header.Context(id)
	root, err := b.Body.MerkleRoot(&ctx)
	if err != nil {
		return err
	}
	if root != b.Header.MerkleRoot {
		return errors.New("Merkle root mismatch")
	}
	return nil
}

// Verify checks the producer and body commitments, independently of chain state and PoAS.
func (b *Block) Verify(id ChainID) error {
	return b.VerifyWithRules(id, DefaultRules())
}

func (b *Block) VerifyWithRules(id ChainID, r Rules) error {
	if err := b.CheckHash(); err != nil {
		return err
	}
	if err := identity.Verify(b.Header.PublicKey, append(id[:], b.Hash[:]...), identity.BlockContext, b.Signature); err != nil {
		return err
	}
	return b.checkRoot(id, r)
}
