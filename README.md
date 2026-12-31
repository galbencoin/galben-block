# galben-block

Defines Galben block headers, bodies and their consensus commitments.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/block`).

## Features

- Block encoding, decoding and hashing
- Transaction Merkle roots and block signatures
- Block rules and structural body checks
- Preliminary proof-of-work checks

## Layout and limits

| Item | Value |
| --- | ---: |
| Header | 2,941 bytes |
| Fixed data (hash, header and signature) | 7,632 bytes |
| Smallest ordinary block | 7,764 bytes |
| Maximum complete block | 285,212,672 bytes (272 MiB) |
| Maximum transactions | 20,000 |
| Minimum block interval, production | 300 s |
| Minimum block interval, testnet | 10 s |

The interval is selected at compile time with the `testnet` build tag.

A serialized block contains the hash, header, transactions and signature in that order. The hash is SHA3-512 of the header. An ordinary body starts with the subsidy and the fee payment. Stake deposits must share one source address, and at least one is required from height 11. A genesis body contains only genesis issuances.

## Functions

| Function | Purpose |
| --- | --- |
| `Block.MarshalBinary`, `Block.UnmarshalBinary` | Encode or decode a complete block |
| `Block.CheckBodyWithRules` | Checks transaction count, order, types and size |
| `Block.CheckHash` | Compares the declared hash with the header |
| `Body.MerkleRoot` | Calculates the Merkle root for a transaction context |
| `Block.Sign` | Signs a mined block without changing its header |
| `Block.Verify` | Checks the hash, producer signature, body and Merkle root |
| `Block.Check`, `Decode` | Check the body of a block, or of a complete frame while decoding it, and return a `Checked` |
| `Checked.Verify` | Like `Block.Verify`, without checking the body again |
| `Block.CheckPreliminaryPoW` | Checks the declared target against the bounds for the height, before the body is available |

Prepare the transaction count and Merkle root before mining. `Sign` fails if they do not match the body. Decoding does not verify the hash, signature or Merkle root. Call `Verify` for that.

A `Checked` proves that a body follows some rules, so the later steps of a validation do not repeat that check. Do not modify the block or its transactions while it is in use.

Balances, stake amounts, rewards and other state-dependent checks belong to `galben-state` and `galben-validation`. The second one also checks the final proof of work and the activity proof.

A failed block decode leaves the receiver unchanged. The decoder checks that the frame can hold the declared transaction count before allocating the body. Use `errors.Is(err, block.ErrFormat)` to match structural errors with additional context. A Merkle root mismatch returns `block.ErrMerkleRoot`.

## Experimental rules

`DefaultRules` returns the compiled rules. `RulesFor` selects the rules of a network configuration and `ValidateRules` checks their ranges. Functions ending in `WithRules` accept explicit rules for experimental testnets. The limits in the table above remain absolute maximums for size and transaction count.

## Flow

```text
producer:  body -> MerkleRoot -> header -> mining sets Nonce -> Sign -> MarshalBinary
receiver:  Decode -> CheckPreliminaryPoW -> Checked.Verify
```

With compact blocks, the receiver has the header before the body and runs `CheckPreliminaryPoW` first. Checks go from cheap to expensive, so an invalid block costs as little as possible.

## Ports and adapters

| Port | Direction | Adapters |
| --- | --- | --- |
| `Signer` (`PublicKey`, `Sign`) | Outbound | `*identity.PrivateKey`, or a client for an external signing service |

| Module | Relation |
| --- | --- |
| `galben-transaction` | Encodes the body and provides the leaf data |
| `galben-poas-pow`, `galben-poas-asr`, `galben-poas-pos` | Work, activity proof and default stake rules |
| `galben-mining` | Builds templates and signs mined blocks |
| `galben-validation` | Decodes and verifies received blocks |
| `galben-p2p`, `galben-p2p-compact`, `galben-p2p-sync` | Header and block sizes, compact blocks and header chains |
| `galben-storage-disk`, `galben-ledger` | Store and reload complete frames |

## Example

This function authenticates a complete frame without the chain state. It uses the rules of the network configuration:

```go
package block_test

import (
	"galben.org/node/internal/block"
	"galben.org/node/internal/protocol"
)

func authenticate(raw []byte, cfg protocol.NetworkConfig) (*block.Block, error) {
	rules := block.RulesFor(cfg)
	b := new(block.Block)
	if err := b.UnmarshalWithRules(raw, rules); err != nil {
		return nil, err
	}
	if err := b.CheckPreliminaryPoW(cfg.Consensus); err != nil {
		return nil, err
	}
	if err := b.VerifyWithRules(cfg.ChainID, rules); err != nil {
		return nil, err
	}
	return b, nil
}
```

It does not apply to genesis, which has no proof of work.

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The Galben module versions pinned in `go.mod`, from the module cache or a configured proxy. To work on several modules together, add their sibling checkouts to a local Go workspace.

For local development, run these commands from the common parent of the nine checkouts. Skip `go work init` if a workspace already exists.

```sh
go work init
go work use ./galben-block ./galben-crypto ./galben-identity ./galben-monetary \
    ./galben-poas-asr ./galben-poas-pos ./galben-poas-pow ./galben-protocol ./galben-transaction
cd galben-block
```

Keep `go.work` and `go.work.sum` local. These checkouts supply the internal packages. External dependencies must be cached or available through the configured proxy. Without the local checkouts, Go also needs access to the pinned Galben modules.

## Build

This is a library, so `go build` only checks that it compiles. Build it once for each profile:

```sh
go build ./...
go build -tags=testnet ./...
```

## Testing

Run both build profiles from this repository directory:

```sh
go test ./...
go test -tags=testnet ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
