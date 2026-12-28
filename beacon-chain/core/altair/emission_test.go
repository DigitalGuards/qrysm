package altair_test

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/core/altair"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/core/epoch/precompute"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/state"
	state_native "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func settlementInputs(t *testing.T, st state.BeaconState) ([]*precompute.Validator, *precompute.Balance) {
	t.Helper()
	vals, bal, err := altair.InitializePrecomputeValidators(context.Background(), st)
	require.NoError(t, err)
	vals, bal, err = altair.ProcessEpochParticipation(context.Background(), st, bal, vals)
	require.NoError(t, err)
	return vals, bal
}

func TestEmissionWeightedSettlement(t *testing.T) {
	const count = 1000
	const total = 40_000_000
	for _, tc := range []struct {
		quanta, cap, base, debit uint64
	}{
		{25_000_000, 11_155, 10_240, 345_600_000_000},
		{20_000_000, 8_924, 8_924, 301_185_000_000},
	} {
		for _, scale := range []uint64{1, 64} {
			t.Run(fmt.Sprintf("pool_%d_scale_%d", tc.quanta, scale), func(t *testing.T) {
				params.SetupTestConfigCleanup(t)
				cfg := params.BeaconConfig().Copy()
				cfg.TimelySourceWeight *= scale
				cfg.TimelyTargetWeight *= scale
				cfg.TimelyHeadWeight *= scale
				cfg.SyncRewardWeight *= scale
				cfg.ProposerWeight *= scale
				cfg.WeightDenominator *= scale
				params.OverrideBeaconConfig(cfg)

				opening := tc.quanta * 1_000_000_000
				// Isolate both sides of the cap without changing the network quotient.
				rewardCap, err := emission.RewardCap(cfg, opening/50_000, total, total)
				require.NoError(t, err)
				require.Equal(t, tc.cap, rewardCap)
				vals := make([]*qrysmpb.Validator, count)
				flags := make([]byte, count)
				balances := make([]uint64, count)
				for i := range vals {
					vals[i] = &qrysmpb.Validator{EffectiveBalance: cfg.MaxEffectiveBalance, ExitEpoch: cfg.FarFutureEpoch}
					flags[i] = 7
					balances[i] = cfg.MaxEffectiveBalance
				}
				st, err := state_native.InitializeFromProtoZond(&qrysmpb.BeaconStateZond{
					Slot: cfg.SlotsPerEpoch, Validators: vals, Balances: balances,
					InactivityScores: make([]uint64, count), PreviousEpochParticipation: flags,
					CurrentEpochParticipation: flags, EmissionRemaining: opening, EpochRewardCap: rewardCap,
				})
				require.NoError(t, err)
				vp, bp := settlementInputs(t, st)
				deltas, err := altair.AttestationsDelta(st, bp, vp)
				require.NoError(t, err)
				// For scaled weights the uncapped target numerator is
				// 27,262,976,000,000,000,000, too large for uint64.
				want := func(w uint64) uint64 {
					n := new(big.Int).SetUint64(40_000 * tc.base * w)
					n.Mul(n, big.NewInt(total))
					return n.Quo(n, new(big.Int).SetUint64(total*cfg.WeightDenominator)).Uint64()
				}
				expected := altair.AttDelta{SourceReward: want(cfg.TimelySourceWeight), TargetReward: want(cfg.TimelyTargetWeight), HeadReward: want(cfg.TimelyHeadWeight)}
				for _, d := range deltas {
					require.Equal(t, expected, *d)
				}
				_, err = altair.ProcessRewardsAndPenaltiesPrecompute(st, bp, vp)
				require.NoError(t, err)
				require.Equal(t, tc.debit, opening-st.EmissionRemaining())
				for _, balance := range st.Balances() {
					require.Equal(t, cfg.MaxEffectiveBalance+tc.debit/count, balance)
				}
			})
		}
	}
}

func TestEmissionZeroActiveStake(t *testing.T) {
	cfg := params.BeaconConfig()
	const opening = uint64(1_000_000_000_000_000)
	for _, tc := range []struct {
		name    string
		flags   byte
		balance uint64
	}{
		{"voted", 7, 100}, {"missed", 0, cfg.MaxEffectiveBalance}, {"exhausted", 0, 100}, {"empty", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := state_native.InitializeFromProtoZond(&qrysmpb.BeaconStateZond{
				Slot:       cfg.SlotsPerEpoch - 1,
				Validators: []*qrysmpb.Validator{{EffectiveBalance: cfg.MaxEffectiveBalance, ExitEpoch: 1}},
				Balances:   []uint64{tc.balance}, InactivityScores: []uint64{0},
				PreviousEpochParticipation: []byte{tc.flags}, CurrentEpochParticipation: []byte{0},
				EmissionRemaining: opening, EmissionRemainder: 123, EpochRewardCap: 99,
			})
			require.NoError(t, err)
			require.NoError(t, emission.ResetCap(st))
			require.Equal(t, uint64(0), st.EpochRewardCap())
			require.NoError(t, st.SetSlot(cfg.SlotsPerEpoch))
			vp, bp := settlementInputs(t, st)
			require.Equal(t, cfg.EffectiveBalanceIncrement, bp.ActiveCurrentEpoch)
			_, err = altair.ProcessRewardsAndPenaltiesPrecompute(st, bp, vp)
			require.NoError(t, err)
			var deduction uint64
			if tc.flags == 0 {
				const base = 40_000 * 64_765_036
				deduction = min(tc.balance, base*14/64+base*26/64)
			}
			require.Equal(t, tc.balance-deduction, st.Balances()[0])
			require.Equal(t, opening+deduction, st.EmissionRemaining())
			require.Equal(t, uint64(123), st.EmissionRemainder())
			require.Equal(t, uint64(0), st.EpochRewardCap())
		})
	}
}

func TestEmissionShrinkingValidatorSet(t *testing.T) {
	ctx := context.Background()
	helpers.ClearCache()
	t.Cleanup(helpers.ClearCache)
	cfg := params.BeaconConfig()
	st, _ := util.DeterministicGenesisStateZond(t, 2)
	exiting, err := st.ValidatorAtIndex(1)
	require.NoError(t, err)
	exiting.ExitEpoch = 1
	require.NoError(t, st.UpdateValidatorAtIndex(1, exiting))
	require.NoError(t, st.SetSlot(cfg.SlotsPerEpoch-1))
	const budget = uint64(50_000_000)
	opening := budget * cfg.EmissionDecayQuotient
	st.SetEmissionPool(opening, 777)
	require.NoError(t, emission.ResetCap(st))
	require.Equal(t, uint64(331), st.EpochRewardCap())
	require.NoError(t, st.SetSlot(cfg.SlotsPerEpoch))

	// Credit a delayed attestation for the previous set and one for the
	// remaining validator. Including either twice earns nothing extra.
	flags := map[uint8]bool{cfg.TimelySourceFlagIndex: true, cfg.TimelyTargetFlagIndex: true, cfg.TimelyHeadFlagIndex: true}
	for epoch, indices := range [][]uint64{{0, 1}, {0}} {
		for range 2 {
			_, err = altair.SetParticipationAndRewardProposer(ctx, st, primitives.Epoch(epoch), indices, flags, cfg.MaxEffectiveBalance)
			require.NoError(t, err)
		}
	}
	const proposerPayments = 3_191_785 + 1_595_892
	require.Equal(t, opening-proposerPayments, st.EmissionRemaining())

	committee := &qrysmpb.SyncCommittee{Pubkeys: make([][]byte, cfg.SyncCommitteeSize)}
	key := st.PubkeyAtIndex(0)
	for i := range committee.Pubkeys {
		committee.Pubkeys[i] = key[:]
	}
	require.NoError(t, st.SetCurrentSyncCommittee(committee))
	bits := make([]byte, cfg.SyncCommitteeSize/8)
	for i := range bits {
		bits[i] = 0xff
	}
	for slot := cfg.SlotsPerEpoch; slot < 2*cfg.SlotsPerEpoch; slot++ {
		require.NoError(t, st.SetSlot(slot))
		_, earned, err := altair.ProcessSyncAggregateNoVerifySig(ctx, st, &qrysmpb.SyncAggregate{SyncCommitteeBits: bits})
		require.NoError(t, err)
		require.Equal(t, cfg.SyncCommitteeSize*3, earned)
	}
	vp, bp := settlementInputs(t, st)
	_, err = altair.ProcessRewardsAndPenaltiesPrecompute(st, bp, vp)
	require.NoError(t, err)
	issued := opening - st.EmissionRemaining()
	require.Equal(t, uint64(49_931_429), issued)
	require.Equal(t, true, issued <= 49_945_535 && issued <= budget)
	balances := st.Balances()
	require.Equal(t, issued, balances[0]+balances[1]-2*cfg.MaxEffectiveBalance)
	require.Equal(t, uint64(777), st.EmissionRemainder())
	require.Equal(t, uint64(331), st.EpochRewardCap())
}

func TestEmissionSyncPoolAndPenalty(t *testing.T) {
	cfg := params.BeaconConfig()
	ctx := context.Background()
	helpers.ClearCache()
	t.Cleanup(helpers.ClearCache)
	base, _ := util.DeterministicGenesisStateZond(t, 2)
	require.NoError(t, base.SetSlot(1))
	proposer, err := helpers.BeaconProposerIndex(ctx, base)
	require.NoError(t, err)
	missed := 1 - proposer
	require.NoError(t, base.UpdateBalancesAtIndex(missed, 100))
	committee := &qrysmpb.SyncCommittee{Pubkeys: make([][]byte, cfg.SyncCommitteeSize)}
	participatingKey, missedKey := base.PubkeyAtIndex(proposer), base.PubkeyAtIndex(missed)
	bits := make([]byte, cfg.SyncCommitteeSize/8)
	for i := range committee.Pubkeys {
		committee.Pubkeys[i] = participatingKey[:]
		bits[i/8] |= 1 << (i % 8)
	}
	committee.Pubkeys[0] = missedKey[:]
	bits[0] &^= 1
	require.NoError(t, base.SetCurrentSyncCommittee(committee))
	for _, cap := range []uint64{0, 64} {
		st := base.Copy()
		st.SetEmissionPool(0, 12)
		st.SetEpochRewardCap(cap)
		_, earned, err := altair.ProcessSyncAggregateNoVerifySig(ctx, st, &qrysmpb.SyncAggregate{SyncCommitteeBits: bits})
		require.NoError(t, err)
		require.Equal(t, uint64(0), st.Balances()[missed])
		// The first penalty credits just 100 shor. At cap 64 each vote
		// pays 9 to the participant and 1 to the proposer until exhausted.
		var paid uint64
		if cap > 0 {
			paid = 100
		}
		require.Equal(t, paid/10, earned)
		require.Equal(t, cfg.MaxEffectiveBalance+paid, st.Balances()[proposer])
		require.Equal(t, 100-paid, st.EmissionRemaining())
		require.Equal(t, uint64(12), st.EmissionRemainder())
		require.Equal(t, cap, st.EpochRewardCap())
	}
}

func TestEmissionWideBlockRewards(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.BeaconConfig().Copy()
	cfg.WeightDenominator = 1_500_000_001
	cfg.ProposerWeight = 1
	cfg.TimelySourceWeight = 1_500_000_000
	cfg.TimelyTargetWeight, cfg.TimelyHeadWeight, cfg.SyncRewardWeight = 0, 0, 0
	params.OverrideBeaconConfig(cfg)
	st, _ := util.DeterministicGenesisStateZond(t, 2)
	require.NoError(t, st.SetSlot(1))
	active := 2 * cfg.MaxEffectiveBalance
	flags := map[uint8]bool{cfg.TimelySourceFlagIndex: true}
	numerator, _, err := altair.EpochParticipation(st, []uint64{0, 1}, make([]byte, 2), flags, active)
	require.NoError(t, err)
	base, err := altair.BaseRewardPerIncrement(active)
	require.NoError(t, err)
	expected := new(big.Int).Mul(new(big.Int).SetUint64(base*80_000), big.NewInt(1_500_000_000))
	require.Equal(t, false, expected.IsUint64())
	require.Equal(t, expected.String(), numerator.ToBig().String())
	before := st.EmissionRemaining()
	require.NoError(t, altair.RewardProposer(context.Background(), st, numerator))
	require.Equal(t, expected.Div(expected, big.NewInt(1_500_000_001*1_500_000_000)).Uint64(), before-st.EmissionRemaining())

	cfg = cfg.Copy()
	cfg.SyncRewardWeight, cfg.TimelySourceWeight = cfg.TimelySourceWeight, 0
	params.OverrideBeaconConfig(cfg)
	_, reward, penalty, err := altair.SyncRewards(st, active)
	require.NoError(t, err)
	expected = numerator.ToBig()
	expected.Div(expected, big.NewInt(1_500_000_001))
	expected.Div(expected, big.NewInt(128*128))
	require.Equal(t, expected.Uint64(), reward)
	require.Equal(t, reward, penalty)
}

func TestEmissionRejectsBalanceOverflow(t *testing.T) {
	ctx := context.Background()
	helpers.ClearCache()
	t.Cleanup(helpers.ClearCache)
	cfg := params.BeaconConfig()
	st, _ := util.DeterministicGenesisStateZond(t, 2)
	require.NoError(t, st.SetSlot(cfg.SlotsPerEpoch))
	require.NoError(t, st.SetPreviousParticipationBits([]byte{7, 7}))
	proposer, err := helpers.BeaconProposerIndex(ctx, st)
	require.NoError(t, err)
	require.NoError(t, st.UpdateBalancesAtIndex(proposer, math.MaxUint64))
	before := st.Balances()
	opening := st.EmissionRemaining()
	vp, bp := settlementInputs(t, st)
	_, err = altair.ProcessRewardsAndPenaltiesPrecompute(st, bp, vp)
	require.ErrorContains(t, "overflow", err)
	require.DeepEqual(t, before, st.Balances())
	require.Equal(t, opening, st.EmissionRemaining())

	flags := map[uint8]bool{cfg.TimelySourceFlagIndex: true}
	_, err = altair.SetParticipationAndRewardProposer(ctx, st, 1, []uint64{0, 1}, flags, bp.ActiveCurrentEpoch)
	require.ErrorContains(t, "overflow", err)
	require.DeepEqual(t, before, st.Balances())
	require.Equal(t, opening, st.EmissionRemaining())
	current, err := st.CurrentEpochParticipation()
	require.NoError(t, err)
	require.DeepEqual(t, []byte{0, 0}, current)
}

func TestEmissionInactivityLeak(t *testing.T) {
	cfg := params.BeaconConfig()
	const opening = uint64(2_000_000_000_000_000)
	st, err := state_native.InitializeFromProtoZond(&qrysmpb.BeaconStateZond{
		Slot: 1_000 * cfg.SlotsPerEpoch,
		Validators: []*qrysmpb.Validator{
			{EffectiveBalance: cfg.MaxEffectiveBalance, ExitEpoch: cfg.FarFutureEpoch},
			{EffectiveBalance: cfg.MaxEffectiveBalance, ExitEpoch: cfg.FarFutureEpoch},
			{EffectiveBalance: cfg.MaxEffectiveBalance, ExitEpoch: cfg.FarFutureEpoch},
		},
		Balances:                   []uint64{cfg.MaxEffectiveBalance, cfg.MaxEffectiveBalance, 100},
		InactivityScores:           []uint64{0, 4_000, 1_000_000},
		PreviousEpochParticipation: []byte{7, 0, 0}, CurrentEpochParticipation: []byte{7, 0, 0},
		EmissionRemaining: opening, EpochRewardCap: 100,
	})
	require.NoError(t, err)
	vp, bp := settlementInputs(t, st)
	_, err = altair.ProcessRewardsAndPenaltiesPrecompute(st, bp, vp)
	require.NoError(t, err)
	base, err := altair.BaseRewardPerIncrement(3 * cfg.MaxEffectiveBalance)
	require.NoError(t, err)
	// The last validator's inactivity numerator exceeds uint64. Its
	// actual deduction is limited to its remaining 100 shor.
	inactivity := cfg.MaxEffectiveBalance * 4_000 / (cfg.InactivityScoreBias * cfg.InactivityPenaltyQuotient)
	deduction := base*40_000*14/64 + base*40_000*26/64 + inactivity
	require.DeepEqual(t, []uint64{cfg.MaxEffectiveBalance, cfg.MaxEffectiveBalance - deduction, 0}, st.Balances())
	require.Equal(t, opening+deduction+100, st.EmissionRemaining())
}
