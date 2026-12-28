package testnet

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/core"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/crypto/ml_dsa_87"
	"github.com/theQRL/qrysm/runtime/interop"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

func TestGenerateGenesis_RejectsActiveValidatorOverflow(t *testing.T) {
	saved := generateGenesisStateFlags
	t.Cleanup(func() { generateGenesisStateFlags = saved })
	capacity, err := params.BeaconConfig().MaxActiveValidators()
	require.NoError(t, err)
	generateGenesisStateFlags.NumValidators = capacity + 1
	generateGenesisStateFlags.GenesisTime = 1
	generateGenesisStateFlags.GenesisTimeDelay = 0
	generateGenesisStateFlags.DepositJsonFile = ""
	generateGenesisStateFlags.GqrlGenesisJsonIn = ""
	generateGenesisStateFlags.GqrlGenesisJsonOut = ""
	generateGenesisStateFlags.OverrideExecutionData = false

	st, err := generateGenesis(context.Background())
	require.ErrorContains(t, fmt.Sprintf("genesis active validator count %d exceeds committee capacity %d", capacity+1, capacity), err)
	require.Equal(t, true, st == nil)
}

func Test_genesisStateFromJSONValidators(t *testing.T) {
	numKeys := 5
	jsonData, err := createGenesisDepositData(t, numKeys)
	require.NoError(t, err)
	jsonInput, err := json.Marshal(jsonData)
	require.NoError(t, err)
	_, dds, err := depositEntriesFromJSON(jsonInput)
	require.NoError(t, err)
	for i := range dds {
		assert.DeepEqual(t, fmt.Sprintf("%#x", dds[i].PublicKey), jsonData[i].PubKey)
	}
}

func TestGenerateGenesis_MissingBaseFeeRejected(t *testing.T) {
	// Write a gqrl genesis.json that has every field core.Genesis flags as
	// required (gasLimit, alloc) but deliberately omits baseFeePerGas, so the
	// nil-baseFee guard is what trips.
	dir := t.TempDir()
	genesisPath := filepath.Join(dir, "genesis.json")
	require.NoError(t, os.WriteFile(genesisPath, []byte(`{"config":{},"gasLimit":"0x1c9c380","alloc":{}}`), 0o600))

	saved := generateGenesisStateFlags
	t.Cleanup(func() { generateGenesisStateFlags = saved })

	generateGenesisStateFlags.GqrlGenesisJsonIn = genesisPath
	generateGenesisStateFlags.NumValidators = 1
	generateGenesisStateFlags.GenesisTime = 1

	_, err := generateGenesis(context.Background())
	require.ErrorContains(t, "baseFeePerGas must be set", err)
}

func TestGenerateGenesis_TimestampResolution(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		recorded, requested, delay uint64
		wantErr                    string
	}{
		{"zero timestamp in existing file", 0, 0, 0, "timestamp must be nonzero"},
		{"explicit time cannot repair existing file", 0, 1, 0, "timestamp must be nonzero"},
		{"explicit time conflicts", 1700000000, 1600000000, 0, "must match"},
		{"delay would change file", 1700000000, 0, 100, "must match"},
		{"delay overflow without file", 0, math.MaxUint64, 1, "overflows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := generateGenesisStateFlags
			t.Cleanup(func() { generateGenesisStateFlags = saved })
			f := &generateGenesisStateFlags
			f.NumValidators = 1
			f.GenesisTime, f.GenesisTimeDelay = tc.requested, tc.delay
			if tc.requested != math.MaxUint64 {
				f.GqrlGenesisJsonIn = filepath.Join(t.TempDir(), "genesis.json")
				body := fmt.Sprintf(`{"config":{},"gasLimit":"0x1c9c380","alloc":{},"baseFeePerGas":"0x3b9aca00","timestamp":"0x%x"}`, tc.recorded)
				require.NoError(t, os.WriteFile(f.GqrlGenesisJsonIn, []byte(body), 0600))
			}
			_, err := generateGenesis(context.Background())
			require.ErrorContains(t, tc.wantErr, err)
		})
	}
}

func TestVerifyGenesisPair(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MainnetConfig().Copy()
	if fieldparams.Preset == "minimal" {
		cfg = params.MinimalSpecConfig().Copy()
	}
	cfg.GenesisSupplyPlanck, cfg.ExecutionGenesisHash, cfg.BeaconGenesisRoot = "", "", ""
	params.OverrideBeaconConfig(cfg)
	saved := generateGenesisStateFlags
	t.Cleanup(func() { generateGenesisStateFlags = saved })
	ctx := context.Background()
	dir := t.TempDir()
	f := &generateGenesisStateFlags
	f.GqrlGenesisJsonIn = filepath.Join(dir, "genesis.json")
	beacon := filepath.Join(dir, "genesis.ssz")
	commitments := filepath.Join(dir, "commitments.yaml")
	f.NumValidators = 1
	f.GenesisTime = 0
	gen := interop.GqrlTestnetGenesis(1700000000, cfg)
	// Sub-shor precompile balances must not be rounded away.
	gen.Alloc[common.Address{}] = core.GenesisAccount{Balance: big.NewInt(1)}
	saveExecution := func() {
		data, err := json.Marshal(gen)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(f.GqrlGenesisJsonIn, data, 0600))
	}
	saveExecution()
	supply := new(big.Int).Mul(big.NewInt(80_000_000), big.NewInt(1e18))
	supply.Add(supply, new(big.Int).Mul(new(big.Int).SetUint64(cfg.MaxEffectiveBalance), big.NewInt(1e9)))
	supply.Add(supply, big.NewInt(1))
	f.ExpectedOpeningSupply = supply.String()
	st, err := generateGenesis(ctx)
	require.NoError(t, err)
	require.Equal(t, gen.Timestamp, st.GenesisTime())
	require.Equal(t, uint64(999_999_999), st.EmissionRemainder())
	saveBeacon := func() {
		data, err := st.MarshalSSZ()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(beacon, data, 0600))
	}
	saveBeacon()
	verify := func() error {
		return verifyGenesisFiles(ctx, f.GqrlGenesisJsonIn, beacon, f.ExpectedOpeningSupply, commitments)
	}
	require.NoError(t, verify())
	trusted, err := params.UnmarshalConfigFile(commitments, cfg)
	require.NoError(t, err)
	require.Equal(t, supply.String(), trusted.GenesisSupplyPlanck)
	require.Equal(t, gen.ToBlock().Hash().Hex(), trusted.ExecutionGenesisHash)
	root, err := st.HashTreeRoot(ctx)
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("%#x", root), trusted.BeaconGenesisRoot)
	params.OverrideBeaconConfig(trusted)
	require.NoError(t, verify())
	trusted.BeaconGenesisRoot = trusted.ExecutionGenesisHash
	require.ErrorContains(t, "BEACON_GENESIS_ROOT", verify())
	params.OverrideBeaconConfig(cfg)
	f.ExpectedOpeningSupply = "1"
	require.ErrorContains(t, "expected opening supply", verify())
	_, err = generateGenesis(ctx)
	require.ErrorContains(t, "expected opening supply", err)
	f.ExpectedOpeningSupply = supply.String()
	gen.GasLimit--
	saveExecution()
	require.ErrorContains(t, "genesis hash", verify())
	gen.GasLimit++
	gen.Timestamp++
	saveExecution()
	require.ErrorContains(t, "timestamps do not match", verify())
	gen.Timestamp--
	saveExecution()
	rewardCap := st.EpochRewardCap()
	st.SetEpochRewardCap(rewardCap + 1)
	saveBeacon()
	require.ErrorContains(t, "genesis reward cap", verify())
	st.SetEpochRewardCap(rewardCap)
	st.SetEmissionPool(st.EmissionRemaining(), st.EmissionRemainder()-1)
	saveBeacon()
	require.ErrorContains(t, "do not sum", verify())
	// Both layers pass separately, but this allocation exceeds the combined cap by one planck.
	more := new(big.Int).Mul(big.NewInt(105_000_000-80_000_000), big.NewInt(1e18))
	more.Sub(more, new(big.Int).Mul(new(big.Int).SetUint64(cfg.MaxEffectiveBalance), big.NewInt(1e9)))
	more.Add(more, big.NewInt(1))
	gen.Alloc[common.Address{}] = core.GenesisAccount{Balance: more}
	saveExecution()
	_, err = generateGenesis(ctx)
	require.ErrorContains(t, "combined genesis supply exceeds", err)
}

func createGenesisDepositData(t *testing.T, numKeys int) ([]*depositDataJSON, error) {
	pubKeys := make([]ml_dsa_87.PublicKey, numKeys)
	privKeys := make([]ml_dsa_87.MLDSA87Key, numKeys)
	for i := range numKeys {
		randKey, err := ml_dsa_87.RandKey()
		require.NoError(t, err)
		privKeys[i] = randKey
		pubKeys[i] = randKey.PublicKey()
	}
	dataList, _, err := interop.DepositDataFromKeys(privKeys, pubKeys)
	require.NoError(t, err)
	jsonData := make([]*depositDataJSON, numKeys)
	for i := range numKeys {
		dataRoot, err := dataList[i].HashTreeRoot()
		require.NoError(t, err)
		jsonData[i] = &depositDataJSON{
			PubKey:              fmt.Sprintf("%#x", dataList[i].PublicKey),
			Amount:              dataList[i].Amount,
			WithdrawalRecipient: fmt.Sprintf("%#x", dataList[i].WithdrawalRecipient),
			DepositDataRoot:     fmt.Sprintf("%#x", dataRoot),
			Signature:           fmt.Sprintf("%#x", dataList[i].Signature),
		}
	}
	return jsonData, nil
}

func TestGenerateFreshGenesis(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MainnetConfig().Copy()
	if fieldparams.Preset == "minimal" {
		cfg = params.MinimalSpecConfig().Copy()
	}
	cfg.GenesisSupplyPlanck, cfg.ExecutionGenesisHash, cfg.BeaconGenesisRoot = "", "", ""
	params.OverrideBeaconConfig(cfg)
	saved := generateGenesisStateFlags
	t.Cleanup(func() { generateGenesisStateFlags = saved })
	ctx := context.Background()
	for _, timestamp := range []uint64{0, 1700000000} {
		dir := t.TempDir()
		f := &generateGenesisStateFlags
		f.GenesisTime = timestamp
		f.NumValidators = 1
		f.GqrlGenesisJsonIn = ""
		f.GqrlGenesisJsonOut = filepath.Join(dir, "genesis.json")
		st, err := generateGenesis(ctx)
		require.NoError(t, err)
		gen, err := readExecutionGenesis(f.GqrlGenesisJsonOut)
		require.NoError(t, err)
		if timestamp != 0 {
			require.Equal(t, timestamp, gen.Timestamp)
		}
		require.NoError(t, interop.VerifyPreminedGenesis(st, gen))
		// Reusing the generated timestamp and allocation gives the same root.
		f.GqrlGenesisJsonIn = f.GqrlGenesisJsonOut
		f.GqrlGenesisJsonOut = ""
		f.GenesisTime = gen.Timestamp
		reused, err := generateGenesis(ctx)
		require.NoError(t, err)
		want, err := st.HashTreeRoot(ctx)
		require.NoError(t, err)
		got, err := reused.HashTreeRoot(ctx)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}
