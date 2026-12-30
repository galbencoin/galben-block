//go:build !testnet

package block

// Production interval between activation times, in seconds.
const (
	MinimumBlockInterval = 300
)
