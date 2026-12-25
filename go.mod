module galben.org/node/internal/block

go 1.27.4

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

require (
	galben.org/node/internal/crypto v0.0.0
	galben.org/node/internal/identity v0.0.0
	galben.org/node/internal/monetary v0.0.0
	galben.org/node/internal/poas/asr v0.0.0
	galben.org/node/internal/poas/pos v0.0.0
	galben.org/node/internal/poas/pow v0.0.0
	galben.org/node/internal/protocol v0.0.0
	galben.org/node/internal/transaction v0.0.0
)

replace (
	galben.org/node/internal/chain v0.0.0 => ../galben-chain
	galben.org/node/internal/config v0.0.0 => ../galben-config
	galben.org/node/internal/crypto v0.0.0 => ../galben-crypto
	galben.org/node/internal/genesis v0.0.0 => ../galben-genesis
	galben.org/node/internal/identity v0.0.0 => ../galben-identity
	galben.org/node/internal/ledger v0.0.0 => ../galben-ledger
	galben.org/node/internal/mempool v0.0.0 => ../galben-mempool
	galben.org/node/internal/mining v0.0.0 => ../galben-mining
	galben.org/node/internal/monetary v0.0.0 => ../galben-monetary
	galben.org/node/internal/p2p v0.0.0 => ../galben-p2p
	galben.org/node/internal/p2p/compact v0.0.0 => ../galben-p2p-compact
	galben.org/node/internal/p2p/discovery v0.0.0 => ../galben-p2p-discovery
	galben.org/node/internal/p2p/gossip v0.0.0 => ../galben-p2p-gossip
	galben.org/node/internal/p2p/peers v0.0.0 => ../galben-p2p-peers
	galben.org/node/internal/p2p/service v0.0.0 => ../galben-p2p-service
	galben.org/node/internal/p2p/sync v0.0.0 => ../galben-p2p-sync
	galben.org/node/internal/p2p/transport v0.0.0 => ../galben-p2p-transport
	galben.org/node/internal/poas/asr v0.0.0 => ../galben-poas-asr
	galben.org/node/internal/poas/pos v0.0.0 => ../galben-poas-pos
	galben.org/node/internal/poas/pow v0.0.0 => ../galben-poas-pow
	galben.org/node/internal/protocol v0.0.0 => ../galben-protocol
	galben.org/node/internal/state v0.0.0 => ../galben-state
	galben.org/node/internal/storage v0.0.0 => ../galben-storage
	galben.org/node/internal/storage/blockfile v0.0.0 => ../galben-storage-blockfile
	galben.org/node/internal/storage/disk v0.0.0 => ../galben-storage-disk
	galben.org/node/internal/storage/memory v0.0.0 => ../galben-storage-memory
	galben.org/node/internal/transaction v0.0.0 => ../galben-transaction
	galben.org/node/internal/validation v0.0.0 => ../galben-validation
)
