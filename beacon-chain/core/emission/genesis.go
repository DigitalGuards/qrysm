package emission

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/holiman/uint256"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
)

// Initialize subtracts both layers' allocations before the first state root.
func Initialize(st state.BeaconState, execPlanck *big.Int) error {
	p, rewardCap, err := opening(st, execPlanck)
	if err != nil {
		return err
	}
	p.Commit(st)
	st.SetEpochRewardCap(rewardCap)
	return nil
}

func opening(st state.ReadOnlyBeaconState, execPlanck *big.Int) (Pool, uint64, error) {
	if err := params.BeaconConfig().ValidateEmission(); err != nil {
		return Pool{}, 0, err
	}
	if execPlanck == nil || execPlanck.Sign() < 0 || execPlanck.Cmp(limit.ToBig()) > 0 {
		return Pool{}, 0, errors.New("invalid execution genesis supply")
	}
	if st.Slot() != 0 {
		return Pool{}, 0, errors.New("genesis slot must be zero")
	}
	if st.NumValidators() != st.BalancesLength() {
		return Pool{}, 0, errors.New("genesis validator and balance counts differ")
	}
	var p Pool
	p.planck.Sub(limit, uint256.MustFromBig(execPlanck))
	for _, b := range st.Balances() {
		amount := new(uint256.Int).Mul(uint256.NewInt(b), shor)
		if amount.Gt(&p.planck) {
			return Pool{}, 0, errors.New("combined genesis supply exceeds MAX_SUPPLY")
		}
		p.planck.Sub(&p.planck, amount)
	}
	whole, _ := p.parts()
	rewardCap, err := epochCap(st, whole, 0, 0)
	return p, rewardCap, err
}

// VerifyGenesis checks the state against an independently summed execution allocation.
func VerifyGenesis(st state.ReadOnlyBeaconState, execPlanck *big.Int) error {
	expected, rewardCap, err := opening(st, execPlanck)
	if err != nil {
		return err
	}
	p, err := NewPool(st)
	if err != nil {
		return err
	}
	if p != expected {
		return errors.New("genesis balances and emission pool do not sum to MAX_SUPPLY")
	}
	if rewardCap != st.EpochRewardCap() {
		return fmt.Errorf("incorrect genesis reward cap: want %d, got %d", rewardCap, st.EpochRewardCap())
	}
	return nil
}

// VerifyCommitments binds an imported state to the independently verified
// genesis pair. The trusted chain config is the source of all three values.
func VerifyCommitments(ctx context.Context, st state.BeaconState) error {
	cfg := params.BeaconConfig()
	p, err := NewPool(st)
	if err != nil {
		return err
	}
	if st.Slot() != 0 || p.AccountedSupply().String() != cfg.GenesisSupplyPlanck {
		return errors.New("missing or mismatched GENESIS_SUPPLY_PLANCK")
	}
	header, err := st.LatestExecutionPayloadHeader()
	if err != nil {
		return err
	}
	if header == nil || header.IsNil() || fmt.Sprintf("%#x", header.BlockHash()) != cfg.ExecutionGenesisHash {
		return errors.New("missing or mismatched EXECUTION_GENESIS_HASH")
	}
	rewardCap, err := epochCap(st, st.EmissionRemaining(), 0, 0)
	if err != nil {
		return err
	}
	if st.EpochRewardCap() != rewardCap {
		return errors.New("incorrect genesis reward cap")
	}
	root, err := st.HashTreeRoot(ctx)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%#x", root) != cfg.BeaconGenesisRoot {
		return errors.New("missing or mismatched BEACON_GENESIS_ROOT")
	}
	return nil
}
