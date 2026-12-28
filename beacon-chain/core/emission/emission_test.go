package emission_test

import (
	"encoding/binary"
	"math"
	"math/big"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func TestRewardCap(t *testing.T) {
	cfg := params.MainnetConfig().Copy()
	const stake = 40_000_000
	const opening = uint64(25_000_000 * 1e9)
	budget := opening / cfg.EmissionDecayQuotient
	require.Equal(t, uint64(181_159_420_289), budget)
	for _, tc := range []struct{ budget, p, active, want uint64 }{
		{budget, stake, stake, 4041},
		{opening / 138001, stake, stake, 4041},
		{24_995_200_000_000_000 / 138000, stake, stake, 4041},
		{24_995_200_000_000_000 / 138001, stake, stake, 4040},
		{50_000_000, 80000, 40000, 331},
		{budget, stake, 0, 0},
		{0, stake, stake, 0},
		{1, stake, stake, 0},
	} {
		got, err := emission.RewardCap(cfg, tc.budget, tc.p, tc.active)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
	}
	cfg.SyncRewardWeight, cfg.ProposerWeight = 1, 9
	got, err := emission.RewardCap(cfg, 50_000_000, 80_000, 40_000)
	require.NoError(t, err)
	require.Equal(t, uint64(328), got)
	cfg.WeightDenominator, cfg.ProposerWeight = 40_000_000, 1
	cfg.TimelySourceWeight, cfg.TimelyTargetWeight, cfg.TimelyHeadWeight = 39_999_998, 0, 0
	got, err = emission.RewardCap(cfg, 1e17, 0, 40_000)
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), got)
	if _, err := emission.Product(math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, 2); err == nil {
		t.Fatal("accepted overflowing reward product")
	}
}

// Compare the generic formula to an independent exact expression, including
// values whose products do not fit in a uint64.
func TestCapSimplification(t *testing.T) {
	for _, p := range []int64{0, 40_000, 80_000, 40_000_000, 105_000_000} {
		for _, active := range []int64{1, 40_000, 40_000_000, 105_000_000} {
			const budget = 760_869_565_217
			num := new(big.Int).Mul(big.NewInt(budget), big.NewInt(448*active))
			den := big.NewInt(378*p*p + 54*p*active + 70*active*active)
			got, err := emission.RewardCap(params.BeaconConfig(), budget, uint64(p), uint64(active))
			require.NoError(t, err)
			require.Equal(t, num.Div(num, den).Uint64(), got)
		}
	}
}

func TestPoolExactLimits(t *testing.T) {
	st, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	const limit = uint64(105_000_000_000_000_000)
	st.SetEmissionPool(limit-1, 999_999_999)
	p, err := emission.NewPool(st)
	require.NoError(t, err)
	one := make([]byte, 32)
	one[0] = 1
	require.NoError(t, p.CreditBurn(1, one))
	require.Equal(t, "0", p.AccountedSupply().String())
	if p.CreditBurn(1, one) == nil {
		t.Fatal("accepted one planck above cap")
	}
	for i := range one {
		one[i] = 255
	}
	if p.CreditBurn(2, one) == nil || p.CreditBurn(1, one) == nil {
		t.Fatal("accepted burn overflow")
	}
	if _, err := p.Pay(math.MaxUint64, 1); err == nil {
		t.Fatal("accepted balance overflow")
	}
	require.Equal(t, uint64(999_999_999), st.EmissionRemainder())
	p.Commit(st)
	require.Equal(t, limit, st.EmissionRemaining())
	require.Equal(t, uint64(0), st.EmissionRemainder())
	st.SetEmissionPool(19, 123)
	st.SetEpochRewardCap(7)
	p, err = emission.NewPool(st)
	require.NoError(t, err)
	bal, err := p.Pay(100, math.MaxUint64)
	require.NoError(t, err)
	require.Equal(t, uint64(119), bal)
	bal, err = p.Pay(bal, 42)
	require.NoError(t, err)
	require.Equal(t, uint64(119), bal)
	require.Equal(t, "123", p.Planck().String())
	bal, err = p.Penalize(bal, math.MaxUint64)
	require.NoError(t, err)
	require.Equal(t, uint64(0), bal)
	p.Commit(st)
	require.Equal(t, uint64(119), st.EmissionRemaining())
	require.Equal(t, uint64(123), st.EmissionRemainder())
	require.Equal(t, uint64(7), st.EpochRewardCap())
}

func TestOpeningPool(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 2)
	exec := big.NewInt(1)
	require.NoError(t, emission.Initialize(st, exec))
	require.NoError(t, emission.VerifyGenesis(st, exec))
	require.Equal(t, uint64(999_999_999), st.EmissionRemainder())
	require.Equal(t, uint64(104_919_999_999_999_999), st.EmissionRemaining())
	p, err := emission.NewPool(st)
	require.NoError(t, err)
	// Both allocations alone fit. Together they exceed the limit by one planck.
	over := new(big.Int).Add(p.Planck(), big.NewInt(2))
	before, err := st.HashTreeRoot(t.Context())
	require.NoError(t, err)
	if emission.Initialize(st, over) == nil {
		t.Fatal("accepted an excessive opening supply")
	}
	after, err := st.HashTreeRoot(t.Context())
	require.NoError(t, err)
	require.Equal(t, before, after)
	st.SetEpochRewardCap(st.EpochRewardCap() + 1)
	if emission.VerifyGenesis(st, exec) == nil {
		t.Fatal("accepted incorrect initial cap")
	}
	fee := make([]byte, 32)
	binary.LittleEndian.PutUint64(fee, 1)
	require.NoError(t, p.CreditBurn(1, fee))
	p.Commit(st)
	require.Equal(t, uint64(0), st.EmissionRemainder())
}
