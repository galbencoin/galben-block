// Preliminary and final checks of the proof of work and the activity proof.

package block

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/asr"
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

func TestProofRules(t *testing.T) {
	id := ChainID{1}
	params := pow.Parameters{BaseDifficulty: 2, DifficultyGrowthInterval: pow.DifficultyGrowthInterval}
	r := DefaultRules()
	r.ASRWindow = 2
	r.StakeActivationHeight = 20
	r.MaxTransactionsPerBlock = 3
	if err := ValidateRules(r); err != nil {
		t.Fatal(err)
	}
	withdrawal := require(transaction.NewGenesisWithdrawal(0, 20, [transaction.HashSize]byte{1}, transaction.Recipient{RecipientAddress: identity.Address{1}, Amount: require(monetary.ParseGLB("0.0001"))}))
	for _, height := range []uint64{3, 11} {
		b := ordinaryBlock(height)
		branch := []asr.Ancestor{{Height: height - 2, Hash: [HashSize]byte{1}}, {Height: height - 1, Hash: [HashSize]byte{2}, PreviousBlockHash: [HashSize]byte{1}}}
		h := &b.Header
		h.PreviousBlockHash = branch[1].Hash
		proof := require(asr.WindowSize(r.ASRWindow).Generate(id, h.PublicKey, height, h.PreviousBlockHash, branch))
		h.FirstBlockHash, h.ActivityProof = proof.FirstBlockHash, proof.ActivityProof
		h.PowTarget = require(params.Target(height, monetary.Amount{}))
		setProofHash(t, &b, true)
		if err := b.VerifyProofsWithRules(id, params, branch, r); err != nil {
			t.Fatal(height, err)
		}
		if err := b.VerifyProofs(id, params, branch); !errors.Is(err, asr.ErrWindow) {
			t.Fatal("unexpected default window", err)
		}
		b.Body = append(b.Body, withdrawal, withdrawal)
		h.TransactionCount = uint32(len(b.Body))
		setProofHash(t, &b, true)
		if err := b.VerifyProofsWithRules(id, params, branch, r); !errors.Is(err, ErrFormat) {
			t.Fatal("transaction limit", err)
		}
	}
}

func TestProofRejections(t *testing.T) {
	id := ChainID{1}
	params := pow.Parameters{BaseDifficulty: 2, DifficultyGrowthInterval: pow.DifficultyGrowthInterval}
	b := ordinaryBlock(1)
	h := &b.Header
	h.PreviousBlockHash = [HashSize]byte{1}
	branch := []asr.Ancestor{{Hash: h.PreviousBlockHash}}
	proof := require(asr.Generate(id, h.PublicKey, 1, h.PreviousBlockHash, branch))
	h.FirstBlockHash, h.ActivityProof = proof.FirstBlockHash, proof.ActivityProof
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
	if !errors.Is(b.VerifyProofs(id, params, branch), pow.ErrTarget) {
		t.Fatal("incorrect fee target")
	}
	h.PowTarget = target
	setProofHash(t, &b, true)
	if err := b.VerifyProofs(id, params, branch); err != nil {
		t.Fatal(err)
	}
	h.ActivityProof[0] ^= 1
	setProofHash(t, &b, true)
	if err := b.CheckPreliminaryPoW(params); err != nil {
		t.Fatal(err)
	}
	if b.VerifyProofs(id, params, branch) == nil {
		t.Fatal("invalid activity proof")
	}
}
