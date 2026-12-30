// Consensus rules of the block body: constants, reward positions, Merkle
// inputs and signing.

package block

import (
	"errors"
	"reflect"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/poas/pow"
	"galben.org/node/internal/protocol"
	"galben.org/node/internal/transaction"
)

// Literal values, so that no change of a constant goes unnoticed.
func TestConsensusConstants(t *testing.T) {
	interval := uint64(300)
	if protocol.CompiledNetworkMode == protocol.TestNetwork {
		interval = 10
	}
	for _, x := range []struct {
		name      string
		got, want uint64
	}{
		{"version", Version, 1},
		{"transactions", MaxTransactionsPerBlock, 20000},
		{"size", MaxBlockSize, 285212672},
		{"fees", MaximumBlockFees, 199980000},
		{"leaf prefix", MerkleLeafPrefix, 0},
		{"parent prefix", MerkleParentPrefix, 1},
		{"header", HeaderSize, 2941},
		{"fixed data", FixedSize, 7632},
		{"smallest block", MinOrdinaryBlockSize, 7764},
		{"interval", MinimumBlockInterval, interval},
	} {
		if x.got != x.want {
			t.Error(x.name, x.got, x.want)
		}
	}
	h := Header{Height: 1, TransactionCount: 20000}
	if !h.ValidCount(DefaultRules()) {
		t.Fatal("full block rejected")
	}
	h.TransactionCount++
	if h.ValidCount(DefaultRules()) {
		t.Fatal("oversized count accepted")
	}
}

// State validation relies on the type of both payments.
func TestRewardPositions(t *testing.T) {
	withdrawal := require(transaction.NewGenesisWithdrawal(0, 20, [transaction.HashSize]byte{1}, transaction.Recipient{RecipientAddress: identity.Address{1}, Amount: require(monetary.ParseGLB("0.0001"))}))
	b := ordinaryBlock(5)
	subsidy, fee := b.Body[0], b.Body[1]
	for i, body := range []Body{{fee, fee}, {subsidy, subsidy}, {fee, subsidy}, {withdrawal, fee}, {subsidy, withdrawal}} {
		b.Body = body
		if err := b.CheckBody(); !errors.Is(err, ErrFormat) {
			t.Fatal(i, err)
		}
		if raw, err := b.MarshalBinary(); raw != nil || !errors.Is(err, ErrFormat) {
			t.Fatal(i, err)
		}
	}
	b = ordinaryBlock(5)
	raw := require(b.MarshalBinary())
	const body = HashSize + HeaderSize
	for _, x := range []struct {
		name   string
		offset int
		value  byte
		want   error
	}{
		{"fee first", body + 1, transaction.TypeFeePayment, ErrFormat},
		{"empty subsidy second", body + transaction.RewardPaymentSize + 1, transaction.TypeBlockSubsidy, transaction.ErrPayment},
		{"unknown type", body + 1, 0, transaction.ErrFormat},
		{"transaction version", body, 2, transaction.ErrFormat},
		{"block version", HashSize, 2, ErrFormat},
	} {
		frame := append([]byte(nil), raw...)
		frame[x.offset] = x.value
		decoded := b
		if err := decoded.UnmarshalBinary(frame); !errors.Is(err, x.want) || !reflect.DeepEqual(decoded, b) {
			t.Fatal(x.name, err)
		}
	}
	for _, n := range []int{0, 1, HashSize, HashSize + HeaderSize - 1} {
		if err := new(Block).UnmarshalBinary(raw[:n:n]); !errors.Is(err, ErrFormat) {
			t.Fatal(n, err)
		}
	}
}

func TestGenesisBody(t *testing.T) {
	b := Block{Header: Header{Version: Version, TransactionCount: monetary.GenesisTransactionCount}}
	for range monetary.GenesisTransactionCount {
		b.Body = append(b.Body, require(transaction.NewGenesisIssuance()))
	}
	if err := b.CheckBody(); err != nil {
		t.Fatal(err)
	}
	last := len(b.Body) - 1
	issuance := b.Body[last]
	b.Body[last] = ordinaryBlock(1).Body[0]
	if err := b.CheckBody(); !errors.Is(err, ErrFormat) {
		t.Fatal("ordinary payment", err)
	}
	b.Body[last] = issuance
	for _, body := range []Body{b.Body[:last], append(b.Body[:last:last], issuance, require(transaction.NewGenesisIssuance()))} {
		b.Body, b.Header.TransactionCount = body, uint32(len(body))
		if err := b.CheckBody(); !errors.Is(err, ErrFormat) {
			t.Fatal("issuance count", len(body), err)
		}
	}
}

func TestMerkleInputs(t *testing.T) {
	b := ordinaryBlock(1)
	ctx := b.Header.Context(ChainID{1})
	full := make(Body, MaxTransactionsPerBlock+1)
	for i := range full {
		full[i] = b.Body[0]
	}
	for i, x := range []struct {
		body Body
		ctx  *transaction.Context
	}{{nil, &ctx}, {b.Body, nil}, {full, &ctx}} {
		if _, err := x.body.MerkleRoot(x.ctx); !errors.Is(err, ErrFormat) {
			t.Fatal(i, err)
		}
	}
	if _, err := full[1:].MerkleRoot(&ctx); err != nil {
		t.Fatal("full block", err)
	}
	if _, err := (Body{b.Body[0], nil}).MerkleRoot(&ctx); !errors.Is(err, transaction.ErrFormat) {
		t.Fatal("nil transaction", err)
	}
}

var errSigner = errors.New("signer unavailable")

type failingSigner struct{ countingSigner }

func (s *failingSigner) Sign([]byte, string) (identity.Signature, error) {
	return identity.Signature{3}, errSigner
}

func TestSignRejections(t *testing.T) {
	id := ChainID{1}
	key := require(identity.GenerateKey())
	valid := func(body Body, pk identity.PublicKey) Block {
		b := ordinaryBlock(1)
		b.Body, b.Header.PublicKey, b.Header.TransactionCount = body, pk, uint32(len(body))
		ctx := b.Header.Context(id)
		b.Header.MerkleRoot = require(b.Body.MerkleRoot(&ctx))
		return b
	}
	body := ordinaryBlock(1).Body
	for _, x := range []struct {
		name   string
		signer Signer
		block  Block
		change func(*Block)
		want   error
	}{
		{"root", key, valid(body, key.PublicKey()), func(b *Block) { b.Header.MerkleRoot[0] ^= 1 }, ErrMerkleRoot},
		{"version", key, valid(body, key.PublicKey()), func(b *Block) { b.Header.Version++ }, ErrFormat},
		{"body", key, valid(Body{body[1], body[0]}, key.PublicKey()), func(*Block) {}, ErrFormat},
		{"signer", new(failingSigner), valid(body, identity.PublicKey{1}), func(*Block) {}, errSigner},
	} {
		x.change(&x.block)
		before := x.block
		if err := x.block.Sign(id, x.signer); !errors.Is(err, x.want) || !reflect.DeepEqual(x.block, before) {
			t.Fatal(x.name, err)
		}
	}
	b := valid(body, key.PublicKey())
	b.Header.Version++
	if _, err := b.MarshalBinary(); !errors.Is(err, ErrFormat) {
		t.Fatal("encoded version", err)
	}
	if err := b.CheckHash(); !errors.Is(err, ErrFormat) {
		t.Fatal("hashed version", err)
	}
	// A producer can commit to any body, so the signature alone proves nothing.
	b = valid(Body{body[1], body[0]}, key.PublicKey())
	b.Hash = require(b.Header.Hash())
	b.Signature = require(key.Sign(append(id[:], b.Hash[:]...), identity.BlockContext))
	if err := b.Verify(id); !errors.Is(err, ErrFormat) {
		t.Fatal("signed invalid body", err)
	}
}

// A declared hash that satisfies the target must still match the header.
func TestForgedProofHash(t *testing.T) {
	id := ChainID{1}
	params := pow.Parameters{BaseDifficulty: 2, DifficultyGrowthInterval: pow.DifficultyGrowthInterval}
	b := ordinaryBlock(1)
	h := &b.Header
	h.PreviousBlockHash = [HashSize]byte{1}
	branch := []asr.Ancestor{{Hash: h.PreviousBlockHash}}
	proof := require(asr.Generate(id, h.PublicKey, 1, h.PreviousBlockHash, branch))
	h.FirstBlockHash, h.ActivityProof = proof.FirstBlockHash, proof.ActivityProof
	h.PowTarget = require(params.Target(1, monetary.Amount{}))
	setProofHash(t, &b, false)
	b.Hash = [HashSize]byte{}
	if err := b.CheckPreliminaryPoW(params); !errors.Is(err, ErrHash) {
		t.Fatal(err)
	}
	if err := b.VerifyProofs(id, params, branch); !errors.Is(err, ErrHash) {
		t.Fatal(err)
	}
	h.FirstBlockHash[0] ^= 1
	setProofHash(t, &b, true)
	if err := b.VerifyProofs(id, params, branch); !errors.Is(err, asr.ErrWindow) {
		t.Fatal("first challenge", err)
	}
}
