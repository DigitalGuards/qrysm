package interop

import (
	"bytes"
	"context"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/theQRL/go-qrl/accounts/abi/bind"
	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/node"
	"github.com/theQRL/go-qrl/qrl/qrlconfig"
	"github.com/theQRL/go-qrl/qrlclient/gqrlclient"
	"github.com/theQRL/go-qrl/qrlclient/simulated"
	"github.com/theQRL/go-qrl/rpc"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/container/trie"
	contracts "github.com/theQRL/qrysm/contracts/deposit"
	depositmock "github.com/theQRL/qrysm/contracts/deposit/mock"
	"github.com/theQRL/qrysm/testing/require"
)

// A genesis allocation does not run the deposit contract's constructor: GqrlTestnetGenesis
// installs runtime code derived from the creation bytecode and the storage listed in
// DefaultDepositContractStorage. Both depend on the compiler's output, so this test compares
// them with a contract created by its constructor.
func TestGqrlTestnetGenesis_DepositContractMatchesConstructor(t *testing.T) {
	ctx := context.Background()
	cfg := params.BeaconConfig()

	deployedIPC, genesisIPC := ipcPath(t), ipcPath(t)
	deployed, err := depositmock.Setup(withIPC(deployedIPC))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, deployed.Backend.Close())
	})

	addr, err := common.NewAddressFromString(cfg.DepositContractAddress)
	require.NoError(t, err)
	alloc := GqrlTestnetGenesis(0, cfg).Alloc
	account, ok := alloc[addr]
	require.Equal(t, true, ok, "Deposit contract is missing from the genesis allocation")

	deployedCode, err := deployed.Backend.Client().CodeAt(ctx, deployed.ContractAddr, nil)
	require.NoError(t, err)
	require.Equal(t, true, bytes.Equal(deployedCode, account.Code),
		"Genesis code (%d bytes) is not the runtime code the constructor installs (%d bytes)", len(account.Code), len(deployedCode))

	// branch, deposit_count and zero_hashes take slots 0x00 to 0x20. The range also covers the
	// slots of the Ethereum layout, up to 0x40, so that values left there are reported as well.
	// This scan only names the slot that differs; the storage roots compared below cover every
	// slot.
	const lastSlot = 0x40
	for slot := int64(0); slot <= lastSlot; slot++ {
		key := common.BigToHash512(big.NewInt(slot))
		want, err := deployed.Backend.Client().StorageAt(ctx, deployed.ContractAddr, key, nil)
		require.NoError(t, err)
		require.Equal(t, common.BytesToStorageValue64(want), account.Storage[key],
			"Genesis storage differs from the constructor's at slot %#x", slot)
	}

	backend := simulated.NewBackend(alloc, simulated.WithBlockGasLimit(20000000), withIPC(genesisIPC))
	t.Cleanup(func() {
		require.NoError(t, backend.Close())
	})

	// The storage trie root covers all of the contract's storage, whichever slots it uses.
	deployedRoot := storageRoot(t, deployedIPC, deployed.ContractAddr)
	genesisRoot := storageRoot(t, genesisIPC, addr)
	require.NotEqual(t, common.Hash512{}, deployedRoot, "No storage root for the contract the constructor created")
	require.Equal(t, deployedRoot, genesisRoot,
		"Genesis storage is not the storage the constructor leaves, in a slot above %#x", lastSlot)

	// The root of the empty tree depends on every zero hash and on the deposit count.
	contract, err := contracts.NewDepositContract(addr, backend.Client())
	require.NoError(t, err)
	root, err := contract.GetDepositRoot(&bind.CallOpts{})
	require.NoError(t, err)

	localTrie, err := trie.NewTrie(cfg.DepositContractTreeDepth)
	require.NoError(t, err)
	localRoot, err := localTrie.HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, localRoot, root, "Deposit root of the genesis contract and of the empty local deposit trie are not equal")
}

// ipcPath returns a path for the RPC socket of a simulated backend. It is not under t.TempDir(),
// whose path holds the name of the test: the path of a socket is limited to about 100 bytes.
func ipcPath(t *testing.T) string {
	dir, err := os.MkdirTemp("", "sim")
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, os.RemoveAll(dir))
	})
	return filepath.Join(dir, "sim.ipc")
}

// withIPC makes a simulated backend serve its RPC API on a socket at path. The client that a
// simulated backend gives has no call for the storage root of an account, the RPC API has.
func withIPC(path string) func(nodeConf *node.Config, qrlConf *qrlconfig.Config) {
	return func(nodeConf *node.Config, _ *qrlconfig.Config) {
		nodeConf.IPCPath = path
	}
}

// storageRoot returns the root of the storage trie of an account at the head of the chain of
// the simulated backend that serves its RPC API at ipcPath.
func storageRoot(t *testing.T, ipcPath string, addr common.Address) common.Hash512 {
	client, err := rpc.Dial(ipcPath)
	require.NoError(t, err)
	defer client.Close()
	account, err := gqrlclient.New(client).GetProof(context.Background(), addr, nil, nil)
	require.NoError(t, err)
	return account.StorageHash
}
