package altair

import (
	"github.com/holiman/uint256"
	"github.com/pkg/errors"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/math"
)

// BaseReward takes state and validator index and calculate
// individual validator's base reward.
//
// Spec code:
//
//	def get_base_reward(state: BeaconState, index: ValidatorIndex) -> Shor:
//	  """
//	  Return the base reward for the validator defined by ``index`` with respect to the current ``state``.
//
//	  Note: An optimally performing validator can earn one base reward per epoch over a long time horizon.
//	  This takes into account both per-epoch (e.g. attestation) and intermittent duties (e.g. block proposal
//	  and sync committees).
//	  """
//	  increments = state.validators[index].effective_balance // EFFECTIVE_BALANCE_INCREMENT
//	  return Shor(increments * get_base_reward_per_increment(state))
func BaseReward(s state.ReadOnlyBeaconState, index primitives.ValidatorIndex) (uint64, error) {
	totalBalance, err := helpers.TotalActiveBalance(s)
	if err != nil {
		return 0, errors.Wrap(err, "could not calculate active balance")
	}
	return BaseRewardWithTotalBalance(s, index, totalBalance)
}

// BaseRewardWithTotalBalance calculates the base reward with the provided total balance.
func BaseRewardWithTotalBalance(s state.ReadOnlyBeaconState, index primitives.ValidatorIndex, totalBalance uint64) (uint64, error) {
	val, err := s.ValidatorAtIndexReadOnly(index)
	if err != nil {
		return 0, err
	}
	cfg := params.BeaconConfig()
	increments := val.EffectiveBalance() / cfg.EffectiveBalanceIncrement
	baseRewardPerInc, err := BaseRewardPerIncrement(totalBalance)
	if err != nil {
		return 0, err
	}
	return math.Mul64(increments, emission.Base(s, baseRewardPerInc))
}

// BaseRewardPerIncrement returns the uncapped base. Penalties always use this
// value. Ordinary rewards apply the fixed epoch cap before weighting it.
//
// Spec code:
// def get_base_reward_per_increment(state: BeaconState) -> Shor:
//
//	return Shor(EFFECTIVE_BALANCE_INCREMENT * BASE_REWARD_FACTOR // integer_squareroot(get_total_active_balance(state)))
func BaseRewardPerIncrement(activeBalance uint64) (uint64, error) {
	if activeBalance == 0 {
		return 0, errors.New("active balance can't be 0")
	}
	cfg := params.BeaconConfig()
	return weightedReward(math.CachedSquareRoot(activeBalance), cfg.EffectiveBalanceIncrement, cfg.BaseRewardFactor)
}

// Apply the protocol's integer divisions in order, narrowing to shor only
// once the final payout or penalty has been checked.
func rewardQuotient(numerator uint256.Int, divisors ...uint64) (uint64, error) {
	for _, divisor := range divisors {
		if divisor == 0 {
			return 0, errors.New("reward divisor must be non-zero")
		}
		numerator.Div(&numerator, uint256.NewInt(divisor))
	}
	if !numerator.IsUint64() {
		return 0, errors.New("reward or penalty overflows uint64")
	}
	return numerator.Uint64(), nil
}

func weightedReward(divisor uint64, factors ...uint64) (uint64, error) {
	numerator, err := emission.Product(factors...)
	if err != nil {
		return 0, err
	}
	return rewardQuotient(numerator, divisor)
}
