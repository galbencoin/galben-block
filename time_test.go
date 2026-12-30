// Activation interval of the compiled profile.

package block_test

import (
	"math"
	"testing"

	"galben.org/node/internal/block"
	"galben.org/node/internal/protocol"
)

func TestBlockTiming(t *testing.T) {
	const interval protocol.BlockInterval = block.MinimumBlockInterval
	const step = uint64(block.MinimumBlockInterval)
	const timestamp = (protocol.MaxFutureTimestamp/step + 1) * step
	const activation = timestamp + step
	for _, tc := range []struct {
		timestamp, activation, parent, now uint64
		status                             protocol.TimeStatus
		err                                error
	}{
		{step - 1, step, 0, step, protocol.TimeReady, nil},
		{timestamp, activation, timestamp, timestamp - protocol.MaxFutureTimestamp - 1, protocol.PendingValidation, nil},
		{timestamp, activation, timestamp, timestamp - protocol.MaxFutureTimestamp, protocol.PendingActivation, nil},
		{timestamp, activation, timestamp, activation - 1, protocol.PendingActivation, nil},
		{timestamp, activation, timestamp, activation, protocol.TimeReady, nil},
		{timestamp, activation, timestamp, activation + 100, protocol.TimeReady, nil},
		{step - 1, step, step, step + 1, protocol.TimeInvalid, protocol.ErrBeforeParent},
		{step, step, 0, 2 * step, protocol.TimeInvalid, protocol.ErrInvalidActivation},
		{math.MaxUint64, 0, 0, math.MaxUint64, protocol.TimeInvalid, protocol.ErrTimeOverflow},
	} {
		got, err := interval.CheckBlock(tc.timestamp, tc.activation, tc.parent, tc.now)
		if got != tc.status || err != tc.err {
			t.Errorf("%+v: %v %v", tc, got, err)
		}
	}
	if !protocol.WithinClockLimit(math.MaxUint64, math.MaxUint64-1) {
		t.Fatal("clock limit overflow")
	}
	if _, err := protocol.BlockInterval(0).Activation(1); err != protocol.ErrInvalidInterval {
		t.Fatal(err)
	}
	if err := interval.CheckGenesis(step, step); err != nil {
		t.Fatal(err)
	}
	if err := interval.CheckGenesis(step+1, step+1); err != protocol.ErrInvalidGenesisTime {
		t.Fatal(err)
	}
	if err := interval.CheckGenesis(step, 2*step); err != protocol.ErrInvalidActivation {
		t.Fatal(err)
	}
	if err := protocol.BlockInterval(0).CheckGenesis(0, 0); err != protocol.ErrInvalidInterval {
		t.Fatal(err)
	}
}
