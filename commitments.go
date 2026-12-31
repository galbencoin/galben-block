package block

import (
	"galben.org/node/internal/crypto"
	"galben.org/node/internal/identity"
	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

// ChainID identifies the network that a block or signature belongs to.
type ChainID = [protocol.ChainIDSize]byte

// Context returns the header fields that transaction hashes and signatures
// depend on.
func (h *Header) Context(id ChainID) transaction.Context {
	return transaction.Context{ChainID: id, PreviousBlockHash: h.PreviousBlockHash, PublicKey: h.PublicKey, ActivationTimestamp: h.ActivationTimestamp}
}

// MerkleRoot commits to the complete body in order. Different prefixes for
// leaves and parents prevent an inner node from being presented as a leaf.
func (body Body) MerkleRoot(ctx *transaction.Context) ([MerkleRootSize]byte, error) {
	if len(body) == 0 || len(body) > MaxTransactionsPerBlock || ctx == nil {
		return [MerkleRootSize]byte{}, ErrFormat
	}
	level := make([][MerkleRootSize]byte, len(body))
	leaf := []byte{MerkleLeafPrefix}
	for i, tx := range body {
		data, err := ctx.MerkleData(tx)
		if err != nil {
			return [MerkleRootSize]byte{}, err
		}
		// Reuse the buffer and keep only the prefix byte from the previous
		// leaf.
		leaf = append(leaf[:1], data...)
		level[i] = crypto.SHA3Sum512(leaf)
	}
	var pair [1 + 2*MerkleRootSize]byte
	pair[0] = MerkleParentPrefix
	for len(level) > 1 {
		for i := 0; i < len(level); i += 2 {
			copy(pair[1:], level[i][:])
			// An odd last node is paired with itself.
			copy(pair[1+MerkleRootSize:], level[min(i+1, len(level)-1)][:])
			// Writing at i/2 is safe because both children have already been
			// read.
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

// SignWithRules checks the body against the header and then signs the block
// hash. It sets Hash and Signature only if every step succeeds.
func (b *Block) SignWithRules(id ChainID, key Signer, r Rules) error {
	// A nil *PrivateKey inside the interface is not equal to nil, so check it
	// separately.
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
	if key.PublicKey() != b.Header.PublicKey {
		return identity.ErrSignature
	}
	sig, err := key.Sign(append(id[:], hash[:]...), identity.BlockContext)
	if err != nil {
		return err
	}
	b.Hash, b.Signature = hash, sig
	return nil
}

// checkRoot validates the body and compares its Merkle root with the header.
func (b *Block) checkRoot(id ChainID, r Rules) error {
	c, err := b.Check(r)
	if err != nil {
		return err
	}
	return c.checkRoot(id)
}

// checkRoot compares the Merkle root of the body with the header.
func (c Checked) checkRoot(id ChainID) error {
	b := c.block
	ctx := b.Header.Context(id)
	root, err := b.Body.MerkleRoot(&ctx)
	if err != nil {
		return err
	}
	if root != b.Header.MerkleRoot {
		return ErrMerkleRoot
	}
	return nil
}

// Verify checks the producer and body commitments, independently of chain state and PoAS.
func (b *Block) Verify(id ChainID) error {
	return b.VerifyWithRules(id, DefaultRules())
}

// VerifyWithRules checks the hash, the signature and the body commitment,
// from the cheapest check to the most expensive one.
func (b *Block) VerifyWithRules(id ChainID, r Rules) error {
	if err := b.checkProducer(id); err != nil {
		return err
	}
	return b.checkRoot(id, r)
}

// checkProducer checks the hash and the signature of the header.
func (b *Block) checkProducer(id ChainID) error {
	if err := b.CheckHash(); err != nil {
		return err
	}
	return identity.Verify(b.Header.PublicKey, append(id[:], b.Hash[:]...), identity.BlockContext, b.Signature)
}

// Checked is a block whose body has passed CheckBodyWithRules. The steps of a
// validation share it so that only the first one checks the body. Neither the
// block nor its transactions can change while it is in use.
type Checked struct {
	block *Block
	rules Rules
}

// Check checks the body and returns the evidence.
func (b *Block) Check(r Rules) (Checked, error) {
	if err := b.CheckBodyWithRules(r); err != nil {
		return Checked{}, err
	}
	return Checked{b, r}, nil
}

// Decode reads a complete frame like UnmarshalWithRules, which already checks
// the body.
func Decode(data []byte, r Rules) (Checked, error) {
	b := new(Block)
	if err := b.UnmarshalWithRules(data, r); err != nil {
		return Checked{}, err
	}
	return Checked{b, r}, nil
}

// Block returns the block, or nil for the zero value. Rules returns the rules
// that its body follows.
func (c Checked) Block() *Block { return c.block }
func (c Checked) Rules() Rules  { return c.rules }

// Verify is VerifyWithRules without checking the body again.
func (c Checked) Verify(id ChainID) error {
	if err := c.block.checkProducer(id); err != nil {
		return err
	}
	return c.checkRoot(id)
}
