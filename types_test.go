// Size and field order of the header.

package block

import (
	"encoding/binary"
	"testing"

	"galben.org/node/internal/transaction"
)

func TestBlockLayout(t *testing.T) {
	b := Block{Body: Body{
		&transaction.Transfer{}, &transaction.FeePayment{}, &transaction.BlockSubsidy{},
		&transaction.StakeDeposit{}, &transaction.GenesisIssuance{}, &transaction.GenesisWithdrawal{},
		&transaction.BatchTransfer{},
	}}
	if n := binary.Size(b.Header); n != HeaderSize {
		t.Fatal(n)
	}
	if len(b.Hash)+HeaderSize+len(b.Signature) != FixedSize {
		t.Fatal("invalid fixed size")
	}
	for i, tx := range b.Body {
		if tx.TypeCode() != ([]uint8{1, 2, 3, 4, 5, 6, 8})[i] {
			t.Fatalf("position %d: type %d", i, tx.TypeCode())
		}
	}
}
