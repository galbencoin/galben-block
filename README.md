# galben-block

Defines Galben block headers, bodies and their consensus commitments.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/block`).

## Features

- Block encoding, decoding and hashing
- Transaction Merkle roots and block signatures
- Block rules and structural body checks
- Preliminary proof-of-work checks and consensus proof verification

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
| `Block.CheckBody` | Checks transaction count, order, types and size |
| `Block.CheckHash` | Compares the declared hash with the header |
| `Body.MerkleRoot` | Calculates the Merkle root for a transaction context |
| `Block.Sign` | Signs a mined block without changing its header |
| `Block.Verify` | Checks the hash, producer signature, body and Merkle root |
| `Block.CheckPreliminaryPoW` | Checks the declared target against the bounds for the height, before the body is available |
| `Block.VerifyProofs` | Checks the final proof of work and the activity proof with the compiled rules |
| `Block.VerifyProofsWithRules` | Checks both proofs using the configured ASR window and body limits |

Prepare the transaction count and Merkle root before mining. `Sign` fails if they do not match the body. Decoding does not verify the hash, signature or Merkle root. Call `Verify` for that.

Balances, stake amounts, rewards and other state-dependent checks belong to `galben-state` and `galben-validation`.

A failed block decode leaves the receiver unchanged. The decoder checks that the frame can hold the declared transaction count before allocating the body. Use `errors.Is(err, block.ErrFormat)` to match structural errors with additional context. A Merkle root mismatch returns `block.ErrMerkleRoot`.

## Experimental rules

`DefaultRules` returns the compiled rules. `RulesFor` selects the rules of a network configuration and `ValidateRules` checks their ranges. Functions ending in `WithRules` accept explicit rules for experimental testnets. The limits in the table above remain absolute maximums for size and transaction count.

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

## Testing

Run both build profiles from this repository directory:

```sh
go test ./...
go test -tags=testnet ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
