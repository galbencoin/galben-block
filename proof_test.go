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
