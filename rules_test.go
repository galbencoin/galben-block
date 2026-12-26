package block

import (
	"testing"

	"galben.org/node/internal/transaction"
)

func TestOrdinaryBlockRules(t *testing.T) {
	r := DefaultRules()
	r.MaxBlockSize = MinOrdinaryBlockSize + transaction.StakeDepositSize
	r.MaxTransactionsPerBlock = 3
	r.MaxRecipientsPerTransaction = 2
	r.StakeActivationHeight = 12
	if err := ValidateRules(r); err != nil {
		t.Fatal(err)
	}
	h := Header{Height: 11, TransactionCount: 2}
	if !h.ValidCount(r) || h.validCount() {
		t.Fatal("delayed stake requirement ignored")
	}
	h.Height++
	if h.ValidCount(r) {
		t.Fatal("missing mandatory deposit")
	}
	h.TransactionCount++
	if !h.ValidCount(r) {
		t.Fatal("exact transaction limit rejected")
	}
	h.TransactionCount++
	if h.ValidCount(r) {
		t.Fatal("too many transactions")
	}
	batch := &transaction.BatchTransfer{Recipients: make([]transaction.Recipient, 2)}
	if TransactionSize(batch, r) != transaction.BatchTransferBaseSize+2*transaction.RecipientSize {
		t.Fatal("wrong batch size")
	}
	batch.Recipients = append(batch.Recipients, transaction.Recipient{})
	if TransactionSize(batch, r) <= r.MaxBlockSize {
		t.Fatal("recipient limit ignored")
	}
	r.MaxBlockSize--
	if ValidateRules(r) == nil {
		t.Fatal("limit leaves no room for mandatory stake")
	}
}
