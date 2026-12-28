package state_native_test

import (
	"math"
	"testing"

	statenative "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/config/params"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func TestEmissionStateRoundTrip(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MainnetConfig()
	if fieldparams.Preset == params.MinimalName {
		cfg = params.MinimalSpecConfig()
	}
	params.OverrideBeaconConfig(cfg)
	st, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	const remaining uint64 = 25_000_000_000_000_000
	const remainder uint64 = 999_999_999
	st.SetEmissionPool(remaining, remainder)
	st.SetEpochRewardCap(4_041)
	root, err := st.HashTreeRoot(t.Context())
	require.NoError(t, err)

	// Mutate one field at a time after populating the native Merkle cache.
	for _, tt := range []struct {
		name              string
		shor, planck, cap uint64
	}{
		{"remaining", remaining - 1, remainder, 4_041},
		{"remainder", remaining, 0, 4_041},
		{"cap", remaining, remainder, math.MaxUint64},
	} {
		t.Run(tt.name, func(t *testing.T) {
			branch := st.Copy()
			require.Equal(t, remaining, branch.EmissionRemaining())
			require.Equal(t, remainder, branch.EmissionRemainder())
			require.Equal(t, uint64(4_041), branch.EpochRewardCap())
			if tt.name == "cap" {
				branch.SetEpochRewardCap(tt.cap)
			} else {
				branch.SetEmissionPool(tt.shor, tt.planck)
			}
			updated, err := branch.HashTreeRoot(t.Context())
			require.NoError(t, err)
			require.NotEqual(t, root, updated)
			encoded, err := branch.MarshalSSZ()
			require.NoError(t, err)
			decoded := new(qrysmpb.BeaconStateZond)
			require.NoError(t, decoded.UnmarshalSSZ(encoded))
			fullRoot, err := decoded.HashTreeRoot()
			require.NoError(t, err)
			require.Equal(t, fullRoot, updated)
			restored, err := statenative.InitializeFromProtoZond(decoded)
			require.NoError(t, err)
			require.Equal(t, tt.shor, restored.EmissionRemaining())
			require.Equal(t, tt.planck, restored.EmissionRemainder())
			require.Equal(t, tt.cap, restored.EpochRewardCap())
			shor, planck := restored.EmissionPool()
			require.Equal(t, tt.shor, shor)
			require.Equal(t, tt.planck, planck)
			restoredRoot, err := restored.HashTreeRoot(t.Context())
			require.NoError(t, err)
			require.Equal(t, updated, restoredRoot)
		})
	}
	original, err := st.HashTreeRoot(t.Context())
	require.NoError(t, err)
	require.Equal(t, root, original)
}
