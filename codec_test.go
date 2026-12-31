// Block encoding: commitments, structural limits and rejection of malformed
// frames.

package block

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/poas/asr"
	"galben.org/node/internal/poas/pow"
	"galben.org/node/internal/transaction"
)

func require[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestBlockCommitments(t *testing.T) {
	id := ChainID{1}
	key := require(identity.GenerateKey())
	pk := key.PublicKey()
	first := [64]byte{2}
	branch := []asr.Ancestor{{Hash: first}}
	proof := require(asr.WindowSize(asr.N).Generate(id, pk, 1, first, branch))
	params := pow.Parameters{BaseDifficulty: 2, DifficultyGrowthInterval: 105120}
	r := transaction.Recipient{RecipientAddress: identity.Address{3}, Amount: require(monetary.ParseGLB("10"))}
	one := monetary.Amount{15: 1}
	h := Header{Version: Version, Height: 1, PreviousBlockHash: first, Timestamp: 300, ActivationTimestamp: 600, PublicKey: pk, FirstBlockHash: first, ActivityProof: proof.ActivityProof, TransactionCount: 3, PowTarget: require(params.Target(1, one))}
	ctx := h.Context(id)
	tx := require(transaction.NewTransfer(300, 10, pk, r, one))
	if err := ctx.Sign(tx, key); err != nil {
		t.Fatal(err)
	}
	body := Body{require(transaction.NewBlockSubsidy(r)), require(transaction.NewFeePayment(transaction.Recipient{RecipientAddress: r.RecipientAddress, Amount: one})), tx}
	h.MerkleRoot = require(body.MerkleRoot(&ctx))
	var leaves [3][64]byte
	for i, v := range body {
		leaves[i] = sha3.Sum512(append([]byte{0}, require(ctx.MerkleData(v))...))
	}
	parent := func(a, b [64]byte) [64]byte { return sha3.Sum512(bytes.Join([][]byte{{1}, a[:], b[:]}, nil)) }
	if parent(parent(leaves[0], leaves[1]), parent(leaves[2], leaves[2])) != h.MerkleRoot {
		t.Fatal("odd Merkle level")
	}
	if require(body[:1].MerkleRoot(&ctx)) != leaves[0] {
		t.Fatal("single leaf")
	}
	b := Block{Header: h, Body: body}
	setProofHash(t, &b, true)
	if err := b.Sign(id, key); err != nil {
		t.Fatal(err)
	}
	if err := b.CheckPreliminaryPoW(params); err != nil {
		t.Fatal(err)
	}
	raw := require(b.MarshalBinary())
	if cap(raw) != len(raw) || len(raw) != 7764+7317 || sha3.Sum512(raw[64:3005]) != b.Hash {
		t.Fatal("block layout")
	}
	if binary.BigEndian.Uint64(raw[65:]) != 1 || binary.BigEndian.Uint32(raw[64+2857:]) != 3 {
		t.Fatal("header offsets")
	}
	var decoded Block
	if err := decoded.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Verify(id); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(require(decoded.MarshalBinary()), raw) {
		t.Fatal("block round trip")
	}
	if decoded.Verify(ChainID{2}) == nil {
		t.Fatal("wrong network")
	}
	decoded.Body[2].(*transaction.Transfer).Signature[0] ^= 1
	if !errors.Is(decoded.Verify(id), ErrMerkleRoot) {
		t.Fatal("signature not committed")
	}
	decoded.Body[2].(*transaction.Transfer).Signature[0] ^= 1
	decoded.Signature[0] ^= 1
	if decoded.Verify(id) == nil {
		t.Fatal("producer signature")
	}
	decoded.Signature[0] ^= 1
	decoded.Header.Nonce[0] ^= 1
	if decoded.Verify(id) == nil {
		t.Fatal("altered header")
	}
	decoded.Header.Nonce[0] ^= 1
	for _, frame := range [][]byte{raw[:FixedSize-1], raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		if decoded.UnmarshalBinary(frame) == nil {
			t.Fatal("invalid length")
		}
		if !reflect.DeepEqual(decoded, b) {
			t.Fatal("failed decode changed receiver")
		}
	}
	binary.BigEndian.PutUint32(raw[64+2857:], MaxTransactionsPerBlock+1)
	if decoded.UnmarshalBinary(raw) == nil || !reflect.DeepEqual(decoded, b) {
		t.Fatal("excessive transaction count")
	}
	b.Body[0], b.Body[1] = b.Body[1], b.Body[0]
	if b.CheckBodyWithRules(DefaultRules()) == nil {
		t.Fatal("reward order")
	}
}

func TestGenesisFormat(t *testing.T) {
	key := require(identity.GenerateKey())
	id := ChainID{3}
	b := Block{Header: Header{Version: 1, PublicKey: key.PublicKey(), TransactionCount: monetary.GenesisTransactionCount}}
	for i := 0; i < monetary.GenesisTransactionCount; i++ {
		b.Body = append(b.Body, require(transaction.NewGenesisIssuance()))
	}
	ctx := b.Header.Context(id)
	b.Header.MerkleRoot = require(b.Body.MerkleRoot(&ctx))
	if err := b.Sign(id, key); err != nil {
		t.Fatal(err)
	}
	raw := require(b.MarshalBinary())
	if n := len(raw); cap(raw) != n || n != FixedSize+monetary.GenesisTransactionCount*transaction.GenesisIssuanceSize {
		t.Fatal(n)
	}
	if err := b.Verify(id); err != nil {
		t.Fatal(err)
	}
	var decoded Block
	if err := decoded.UnmarshalBinary(raw); err != nil || !reflect.DeepEqual(decoded, b) {
		t.Fatal("genesis round trip", err)
	}
	if err := decoded.UnmarshalBinary(raw[:len(raw)-1]); !errors.Is(err, ErrFormat) || !reflect.DeepEqual(decoded, b) {
		t.Fatal("truncated genesis", err)
	}
	b.Body[1] = b.Body[0]
	if !errors.Is(b.CheckBodyWithRules(DefaultRules()), ErrFormat) {
		t.Fatal("duplicate salt")
	}
}

func TestMinimumCountBeforeDecoding(t *testing.T) {
	h := Header{Height: 10, TransactionCount: 2}
	if !h.ValidCount(DefaultRules()) {
		t.Fatal("optional stake")
	}
	h.Height++
	if h.ValidCount(DefaultRules()) {
		t.Fatal("missing mandatory stake")
	}
	h.TransactionCount++
	if !h.ValidCount(DefaultRules()) {
		t.Fatal("invalid minimum")
	}
}

func ordinaryBlock(height uint64, extra ...transaction.Transaction) Block {
	r := transaction.Recipient{RecipientAddress: identity.Address{1}, Amount: monetary.Amount{15: 1}}
	body := Body{require(transaction.NewBlockSubsidy(r)), require(transaction.NewFeePayment(transaction.Recipient{RecipientAddress: r.RecipientAddress}))}
	body = append(body, extra...)
	return Block{Header: Header{Version: Version, Height: height, TransactionCount: uint32(len(body))}, Body: body}
}

func TestBodyConstraints(t *testing.T) {
	one := monetary.Amount{15: 1}
	stake := require(transaction.NewStakeDeposit(identity.PublicKey{1}, one, one))
	other := require(transaction.NewStakeDeposit(identity.PublicKey{2}, one, one))
	withdrawal := require(transaction.NewGenesisWithdrawal(0, 20, [transaction.HashSize]byte{1}, transaction.Recipient{RecipientAddress: identity.Address{1}, Amount: require(monetary.ParseGLB("0.0001"))}))
	payments := ordinaryBlock(5).Body
	for _, tc := range []struct {
		name string
		b    Block
		want error
	}{
		{"one deposit", ordinaryBlock(11, stake), nil},
		{"same owner", ordinaryBlock(11, stake, stake), nil},
		{"multiple owners", ordinaryBlock(11, stake, other), ErrFormat},
		{"missing deposit", ordinaryBlock(11, withdrawal), ErrFormat},
		{"extra fee", ordinaryBlock(5, payments[1]), ErrFormat},
		{"extra subsidy", ordinaryBlock(5, payments[0]), ErrFormat},
		{"issuance", ordinaryBlock(5, require(transaction.NewGenesisIssuance())), ErrFormat},
		{"nil", ordinaryBlock(5, nil), transaction.ErrFormat},
		{"nil batch", ordinaryBlock(5, (*transaction.BatchTransfer)(nil)), transaction.ErrFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.b.CheckBodyWithRules(DefaultRules()); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	b := ordinaryBlock(5, stake, withdrawal, withdrawal, withdrawal)
	r := DefaultRules()
	r.MaxBlockSize = MinOrdinaryBlockSize + transaction.StakeDepositSize + 3*transaction.GenesisWithdrawalSize
	if err := ValidateRules(r); err != nil {
		t.Fatal(err)
	}
	raw := require(b.MarshalWithRules(r))
	var decoded Block
	if len(raw) != r.MaxBlockSize || cap(raw) != len(raw) || decoded.UnmarshalWithRules(raw, r) != nil {
		t.Fatal("exact size limit")
	}
	r.MaxBlockSize--
	if !errors.Is(b.CheckBodyWithRules(r), ErrFormat) || !errors.Is(decoded.UnmarshalWithRules(raw, r), ErrFormat) {
		t.Fatal("size limit ignored")
	}
	b = ordinaryBlock(11, stake)
	raw = require(b.MarshalBinary())
	if err := decoded.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	if err := decoded.UnmarshalBinary(raw[:len(raw)-1]); !errors.Is(err, ErrFormat) || !reflect.DeepEqual(decoded, b) {
		t.Fatal("truncated stake", err)
	}
}

func TestHeaderAndFrameBounds(t *testing.T) {
	b := ordinaryBlock(1)
	raw := require(b.MarshalBinary())
	b.Header.TransactionCount = MaxTransactionsPerBlock
	copy(raw[HashSize:], require(b.Header.MarshalBinary()))
	var decoded Block
	if err := decoded.UnmarshalBinary(raw); !errors.Is(err, ErrFormat) {
		t.Fatal("impossible transaction count", err)
	}
	h := b.Header
	header := require(h.MarshalBinary())
	if err := (*Header)(nil).UnmarshalBinary(header); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
	header[0]++
	if err := h.UnmarshalBinary(header); !errors.Is(err, ErrFormat) || h != b.Header {
		t.Fatal("invalid header version", err)
	}
	h.Version++
	if _, err := h.MarshalBinary(); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
}

type countingSigner struct{ calls int }

func (s *countingSigner) PublicKey() identity.PublicKey { return identity.PublicKey{1} }
func (s *countingSigner) Sign([]byte, string) (identity.Signature, error) {
	s.calls++
	return identity.Signature{}, nil
}

func TestRejectedSigner(t *testing.T) {
	b := ordinaryBlock(1)
	id := ChainID{1}
	ctx := b.Header.Context(id)
	b.Header.MerkleRoot = require(b.Body.MerkleRoot(&ctx))
	b.Hash[0], b.Signature[0] = 1, 2
	before := b
	spy := new(countingSigner)
	for _, key := range []Signer{nil, (*identity.PrivateKey)(nil), &identity.PrivateKey{}, spy} {
		if err := b.Sign(id, key); !errors.Is(err, identity.ErrSignature) || b.Hash != before.Hash || b.Signature != before.Signature || spy.calls != 0 {
			t.Fatal("unexpected signing result", err, spy.calls)
		}
	}
}

func FuzzBlockDecode(f *testing.F) {
	b := ordinaryBlock(1)
	raw := require(b.MarshalBinary())
	f.Add(raw)
	f.Add(raw[:FixedSize])
	f.Add(append(bytes.Clone(raw), 0))
	f.Fuzz(func(t *testing.T, data []byte) {
		var decoded Block
		decoded.Header.Height = 42
		before := decoded
		if err := decoded.UnmarshalBinary(data); err != nil {
			if !reflect.DeepEqual(decoded, before) {
				t.Fatal("failed decode changed receiver")
			}
			return
		}
		encoded, err := decoded.MarshalBinary()
		if err != nil || !bytes.Equal(encoded, data) {
			t.Fatal("block round trip", err)
		}
	})
}
