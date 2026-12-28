package genesis_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/core"
	elparams "github.com/theQRL/go-qrl/params"
	"github.com/theQRL/qrysm/beacon-chain/state/genesis"
	"github.com/theQRL/qrysm/config/params"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/runtime/interop"
	"github.com/theQRL/qrysm/testing/require"
)

func TestGenesisState(t *testing.T) {
	tests := []struct {
		name string
	}{
		{
			name: params.MainnetName,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := genesis.State(tt.name)
			if err != nil {
				t.Fatal(err)
			}
			if st == nil {
				t.Fatal("nil state")
			}
			if st.NumValidators() <= 0 {
				t.Error("No validators present in state")
			}
			if got, want := len(st.Slashings()), int(params.MainnetConfig().EpochsPerSlashingsVector); got != want {
				t.Errorf("embedded genesis slashings length = %d, want %d", got, want)
			}
			for i, amount := range st.Slashings() {
				if amount != 0 {
					t.Errorf("embedded genesis slashings[%d] = %d, want zero", i, amount)
				}
			}
			if _, err := st.MarshalSSZ(); err != nil {
				t.Fatalf("embedded genesis does not serialize with the compiled layout: %v", err)
			}
		})
	}
}

// The embedded fixture retains the original 128 validators and genesis time.
// Its synthetic execution counterpart contains only the unfunded deposit
// contract. It is independent of a production network's final allocation.
func TestEmbeddedGenesisSupply(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MainnetConfig().Copy()
	params.OverrideBeaconConfig(cfg)
	gen := interop.GqrlTestnetGenesis(1606824000, cfg)
	gen.Config = elparams.MainnetChainConfig
	gen.GasLimit = elparams.GenesisGasLimit
	deposit, err := common.NewAddressFromString(cfg.DepositContractAddress)
	require.NoError(t, err)
	gen.Alloc = core.GenesisAlloc{deposit: gen.Alloc[deposit]}
	raw, err := json.Marshal(gen)
	require.NoError(t, err)
	execution := new(core.Genesis)
	require.NoError(t, json.Unmarshal(raw, execution))
	st, err := genesis.State(params.MainnetName)
	require.NoError(t, err)
	require.NoError(t, interop.VerifyPreminedGenesis(st, execution))
	require.Equal(t, 128, st.NumValidators())
	require.Equal(t, uint64(99_880_000_000_000_000), st.EmissionRemaining())
	require.Equal(t, uint64(0), st.EmissionRemainder())
	require.Equal(t, uint64(126154), st.EpochRewardCap())
	root, err := st.HashTreeRoot(context.Background())
	require.NoError(t, err)
	fresh, err := st.ToProto().(*qrysmpb.BeaconStateZond).HashTreeRoot()
	require.NoError(t, err)
	require.Equal(t, fresh, root)
	require.Equal(t, "0x8313083d5e9e22d2b4433c08f1a1fc3442802dc3d843696fc19ad34a707526e46d8c5a9ab8091aa86f85f0244a0421d29723d650a8756994c6c632d4dcde6fe8", fmt.Sprintf("%#x", root))
}
