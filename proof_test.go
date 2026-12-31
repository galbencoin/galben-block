// Preliminary check of the proof of work and body limits of custom rules.

package block

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/pow"
	"galben.org/node/internal/transaction"
)

func setProofHash(t *testing.T, b *Block, valid bool) {
	t.Helper()
	for i := uint64(0); i < 256; i++ {
		binary.BigEndian.PutUint64(b.Header.Nonce[8:], i)
		b.Hash = require(b.Header.Hash())
		if (bytes.Compare(b.Hash[:], b.Header.PowTarget[:]) < 0) == valid {
			return
		}
	}
	t.Fatal("no suitable nonce")
}

func TestBodyRules(t *testing.T) {
	r := DefaultRules()
	r.StakeActivationHeight = 20
	r.MaxTransactionsPerBlock = 3
	if err := ValidateRules(r); err != nil {
		t.Fatal(err)
	}
	withdrawal := require(transaction.NewGenesisWithdrawal(0, 20, [transaction.HashSize]byte{1}, transaction.Recipient{RecipientAddress: identity.Address{1}, Amount: require(monetary.ParseGLB("0.0001"))}))
	for _, height := range []uint64{3, 11} {
		b := ordinaryBlock(height)
		if err := b.CheckBodyWithRules(r); err != nil {
			t.Fatal(height, err)
		}
		b.Body = append(b.Body, withdrawal, withdrawal)
		b.Header.TransactionCount = uint32(len(b.Body))
		if err := b.CheckBodyWithRules(r); !errors.Is(err, ErrFormat) {
			t.Fatal("transaction limit", err)
		}
	}
}

// Verify must report the same error as VerifyWithRules, because it replaces
// only the check of the body.
func TestChecked(t *testing.T) {
	id := ChainID{1}
	key := require(identity.GenerateKey())
	sealed := func() Block {
		b := ordinaryBlock(1)
		b.Header.PublicKey = key.PublicKey()
		ctx := b.Header.Context(id)
		b.Header.MerkleRoot = require(b.Body.MerkleRoot(&ctx))
		b.Hash = require(b.Header.Hash())
		b.Signature = require(key.Sign(append(id[:], b.Hash[:]...), identity.BlockContext))
		return b
	}
	good := sealed()
	raw := require(good.MarshalBinary())
	c, err := Decode(raw, DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	if c.Rules() != DefaultRules() || !bytes.Equal(require(c.Block().MarshalBinary()), raw) {
		t.Fatal("decoded block")
	}
	if _, err := Decode(raw[:len(raw)-1], DefaultRules()); !errors.Is(err, ErrFormat) {
		t.Fatal("truncated frame", err)
	}
	for i, tc := range []struct {
		change func(*Block)
		want   error
	}{
		{func(*Block) {}, nil},
		{func(b *Block) { b.Hash[0] ^= 1 }, ErrHash},
		{func(b *Block) { b.Signature[0] ^= 1 }, identity.ErrSignature},
		{func(b *Block) {
			b.Body[0] = require(transaction.NewBlockSubsidy(transaction.Recipient{RecipientAddress: identity.Address{9}, Amount: monetary.Amount{15: 1}}))
		}, ErrMerkleRoot},
	} {
		b := sealed()
		tc.change(&b)
		c, err := b.Check(DefaultRules())
		if err != nil || c.Block() != &b {
			t.Fatal(i, err)
		}
		if err := c.Verify(id); !errors.Is(err, tc.want) {
			t.Fatal(i, err)
		}
		if err := b.VerifyWithRules(id, DefaultRules()); !errors.Is(err, tc.want) {
			t.Fatal(i, err)
		}
	}
	good.Body[0], good.Body[1] = good.Body[1], good.Body[0]
	if c, err := good.Check(DefaultRules()); !errors.Is(err, ErrFormat) || c.Block() != nil {
		t.Fatal("reward order", err)
	}
}

func TestProofRejections(t *testing.T) {
	params := pow.Parameters{BaseDifficulty: 2, DifficultyGrowthInterval: pow.DifficultyGrowthInterval}
	b := ordinaryBlock(1)
	h := &b.Header
	target := require(params.Target(1, monetary.Amount{}))
	for _, invalid := range [][TargetSize]byte{{64}, {255}} {
		h.PowTarget = invalid
		setProofHash(t, &b, true)
		if !errors.Is(b.CheckPreliminaryPoW(params), pow.ErrTarget) {
			t.Fatal("out-of-range target")
		}
	}
	h.PowTarget = target
	setProofHash(t, &b, false)
	if !errors.Is(b.CheckPreliminaryPoW(params), pow.ErrTarget) {
		t.Fatal("insufficient work")
	}
	h.PowTarget = require(params.Target(1, monetary.Amount{15: 1}))
	setProofHash(t, &b, true)
	if err := b.CheckPreliminaryPoW(params); err != nil {
		t.Fatal(err)
	}
}
