package block

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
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
	proof := require(asr.Generate(id, pk, 1, first, branch))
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
	for i := uint64(0); i < 256; i++ {
		binary.BigEndian.PutUint64(h.Nonce[8:], i)
		hash := require(h.Hash())
		if bytes.Compare(hash[:], h.PowTarget[:]) < 0 {
			break
		}
	}
	b := Block{Header: h, Body: body}
	if err := b.Sign(id, key); err != nil {
		t.Fatal(err)
	}
	if err := b.VerifyProofs(id, params, branch); err != nil {
		t.Fatal(err)
	}
	raw := require(b.MarshalBinary())
	if len(raw) != 7764+7317 || sha3.Sum512(raw[64:3005]) != b.Hash {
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
	if decoded.Verify(id) == nil {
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
	for _, frame := range [][]byte{raw[:FixedSize-1], raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		if decoded.UnmarshalBinary(frame) == nil {
			t.Fatal("invalid length")
		}
	}
	binary.BigEndian.PutUint32(raw[64+2857:], MaxTransactionsPerBlock+1)
	if decoded.UnmarshalBinary(raw) == nil {
		t.Fatal("excessive transaction count")
	}
	b.Body[0], b.Body[1] = b.Body[1], b.Body[0]
	if b.CheckBody() == nil {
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
	if n := len(require(b.MarshalBinary())); n != FixedSize+monetary.GenesisTransactionCount*transaction.GenesisIssuanceSize {
		t.Fatal(n)
	}
	if err := b.Verify(id); err != nil {
		t.Fatal(err)
	}
	b.Body[1] = b.Body[0]
	if b.CheckBody() == nil {
		t.Fatal("duplicate salt")
	}
}

func TestMinimumCountBeforeDecoding(t *testing.T) {
	h := Header{Height: 10, TransactionCount: 2}
	if !h.validCount() {
		t.Fatal("optional stake")
	}
	h.Height++
	if h.validCount() {
		t.Fatal("missing mandatory stake")
	}
	h.TransactionCount++
	if !h.validCount() {
		t.Fatal("invalid minimum")
	}
}
