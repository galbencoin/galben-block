# galben-block

Defines Galben block headers, bodies and their consensus commitments.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/block`).

## Features

- Block encoding, decoding and hashing
- Transaction Merkle roots and block signatures
- Preliminary proof-of-work checks and consensus proof verification

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The related Galben modules in sibling directories, using the shared Go workspace.

## Testing

Run from this repository directory:

```sh
go test ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.
