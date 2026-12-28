package emission

import (
	"errors"
	"math"
	"math/bits"

	"github.com/holiman/uint256"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/time/slots"
)

// ResetCap runs after effective balance updates, before the outgoing slot advances.
func ResetCap(st state.BeaconState) error {
	if err := Validate(st); err != nil {
		return err
	}
	prev := slots.ToEpoch(st.Slot())
	next, err := prev.SafeAdd(1)
	if err != nil {
		return err
	}
	rewardCap, err := epochCap(st, st.EmissionRemaining(), prev, next)
	if err != nil {
		return err
	}
	st.SetEpochRewardCap(rewardCap)
	return nil
}

func epochCap(st state.ReadOnlyBeaconState, remaining uint64, prev, next primitives.Epoch) (uint64, error) {
	cfg := params.BeaconConfig()
	if st.NumValidators() == 0 {
		return 0, nil
	}
	var p, t uint64
	err := st.ReadFromEveryValidator(func(_ int, v state.ReadOnlyValidator) error {
		increments := v.EffectiveBalance() / cfg.EffectiveBalanceIncrement
		if v.ActivationEpoch() <= prev && prev < v.ExitEpoch() {
			if increments > math.MaxUint64-p {
				return errOverflow
			}
			p += increments
		}
		if v.ActivationEpoch() <= next && next < v.ExitEpoch() {
			if increments > math.MaxUint64-t {
				return errOverflow
			}
			t += increments
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return RewardCap(cfg, remaining/cfg.EmissionDecayQuotient, p, t)
}

// Product multiplies reward factors without narrowing intermediate results.
func Product(factors ...uint64) (uint256.Int, error) {
	var result uint256.Int
	result.SetOne()
	for _, f := range factors {
		if _, overflow := result.MulOverflow(&result, uint256.NewInt(f)); overflow {
			return uint256.Int{}, errOverflow
		}
	}
	return result, nil
}

// ProposerDenominator uses the same rounding for the bound and for payments.
func ProposerDenominator(cfg *params.BeaconChainConfig) (uint64, error) {
	d, w := cfg.WeightDenominator, cfg.ProposerWeight
	if w == 0 || w >= d {
		return 0, errors.New("invalid proposer weight")
	}
	hi, lo := bits.Mul64(d, d-w)
	if hi != 0 {
		return 0, errOverflow
	}
	return lo / w, nil
}

// RewardCap bounds settlement for the previous validator set, delayed
// attestations from both epochs, and sync rewards for the current set.
func RewardCap(cfg *params.BeaconChainConfig, budget, p, t uint64) (uint64, error) {
	if t == 0 || budget == 0 {
		return 0, nil
	}
	h, err := ProposerDenominator(cfg)
	if err != nil {
		return 0, err
	}
	d, s := cfg.WeightDenominator, cfg.SyncRewardWeight
	r := d - cfg.ProposerWeight
	if s > r {
		return 0, errors.New("invalid sync weight")
	}
	// Config validation enforces source + target + head = D - W - S.
	a := r - s
	num, err := Product(budget, d, h, r, t)
	if err != nil {
		return 0, err
	}
	den, err := Product(a, h, r, p, p)
	if err != nil {
		return 0, err
	}
	// Expand (P+T)*T so the sum need not fit in a uint64.
	for _, factors := range [][5]uint64{{a, d, r, p, t}, {a, d, r, t, t}, {s, d, h, t, t}} {
		term, err := Product(factors[:]...)
		if err != nil {
			return 0, err
		}
		if _, overflow := den.AddOverflow(&den, &term); overflow {
			return 0, errOverflow
		}
	}
	if den.IsZero() {
		return 0, nil
	}
	num.Div(&num, &den)
	if !num.IsUint64() {
		return math.MaxUint64, nil
	}
	return num.Uint64(), nil
}
