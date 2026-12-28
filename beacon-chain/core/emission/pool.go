// Package emission accounts for consensus issuance and burns in the beacon state.
package emission

import (
	"errors"
	"math"
	"math/big"

	"github.com/holiman/uint256"
	qrlparams "github.com/theQRL/go-qrl/params"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/encoding/bytesutil"
)

var (
	shor        = uint256.NewInt(qrlparams.Shor)
	limit       = new(uint256.Int).Mul(uint256.NewInt(params.NetworkMaxSupply), uint256.NewInt(qrlparams.Quanta))
	errOverflow = errors.New("emission arithmetic overflow")
	errSupply   = errors.New("emission pool exceeds maximum supply")
)

// Pool stages changes in planck alongside balance updates. Commit only after
// all arithmetic and the corresponding validator balance updates succeed.
type Pool struct {
	planck uint256.Int
}

// NewPool decodes the exact pool from the selected branch.
func NewPool(st state.ReadOnlyBeaconState) (Pool, error) {
	if err := params.BeaconConfig().ValidateEmission(); err != nil {
		return Pool{}, err
	}
	remaining, remainder := st.EmissionPool()
	if remainder >= qrlparams.Shor {
		return Pool{}, errors.New("emission remainder must be less than one shor")
	}
	var p Pool
	// A uint64 shor balance occupies at most 94 bits in planck.
	p.planck.Mul(uint256.NewInt(remaining), shor)
	p.planck.AddUint64(&p.planck, remainder)
	if p.planck.Gt(limit) {
		return Pool{}, errSupply
	}
	return p, nil
}

// Validate checks a checkpoint without changing the cap fixed at its epoch boundary.
func Validate(st state.ReadOnlyBeaconState) error {
	_, err := NewPool(st)
	return err
}

// AccountedSupply returns an upper bound on outstanding supply in planck.
func (p *Pool) AccountedSupply() *big.Int {
	return new(uint256.Int).Sub(limit, &p.planck).ToBig()
}

// Planck returns a copy of the exact pool for reporting.
func (p *Pool) Planck() *big.Int { return p.planck.ToBig() }

func (p *Pool) parts() (uint64, uint64) {
	var whole, remainder uint256.Int
	whole.DivMod(&p.planck, shor, &remainder)
	// The pool is bounded by 105,000,000 * 10^9 whole shor.
	return whole.Uint64(), remainder.Uint64()
}

// Commit atomically replaces both pool fields. The epoch cap is independent.
func (p *Pool) Commit(st state.BeaconState) {
	st.SetEmissionPool(p.parts())
}

func (p *Pool) credit(amount *uint256.Int) error {
	var next uint256.Int
	if _, overflow := next.AddOverflow(&p.planck, amount); overflow {
		return errOverflow
	}
	if next.Gt(limit) {
		return errSupply
	}
	p.planck = next
	return nil
}

// CreditBurn uses gas actually charged after refunds. The proposer tip is excluded.
func (p *Pool) CreditBurn(gas uint64, baseFee []byte) error {
	if len(baseFee) != 32 {
		return errors.New("base_fee_per_gas must be 32 bytes")
	}
	fee, overflow := uint256.FromBig(bytesutil.LittleEndianBytesToBigInt(baseFee))
	if overflow {
		return errOverflow
	}
	if _, overflow := fee.MulOverflow(fee, uint256.NewInt(gas)); overflow {
		return errOverflow
	}
	return p.credit(fee)
}

// Pay is the only ordinary issuance path. Fractional shor cannot be paid out.
func (p *Pool) Pay(balance, amount uint64) (uint64, error) {
	var debit uint256.Int
	debit.Mul(uint256.NewInt(amount), shor)
	if debit.Gt(&p.planck) {
		amount, _ = p.parts()
		debit.Mul(uint256.NewInt(amount), shor)
	}
	if amount > math.MaxUint64-balance {
		return 0, errOverflow
	}
	p.planck.Sub(&p.planck, &debit)
	return balance + amount, nil
}

// Penalize credits only the actual (saturating) deduction in shor.
func (p *Pool) Penalize(balance, amount uint64) (uint64, error) {
	deduction := min(balance, amount)
	if err := p.CreditPenalty(deduction); err != nil {
		return 0, err
	}
	return balance - deduction, nil
}

// CreditPenalty returns a net deduction to the pool after any funded transfer.
func (p *Pool) CreditPenalty(deduction uint64) error {
	return p.credit(new(uint256.Int).Mul(uint256.NewInt(deduction), shor))
}

// Pay credits one validator and debits the pool by the same amount.
func Pay(st state.BeaconState, idx primitives.ValidatorIndex, amount uint64) error {
	p, err := NewPool(st)
	if err != nil {
		return err
	}
	balance, err := st.BalanceAtIndex(idx)
	if err != nil {
		return err
	}
	next, err := p.Pay(balance, amount)
	if err != nil {
		return err
	}
	if err := st.UpdateBalancesAtIndex(idx, next); err != nil {
		return err
	}
	p.Commit(st)
	return nil
}

// Base limits ordinary issuance. Penalties always use the uncapped base.
func Base(st state.ReadOnlyBeaconState, uncapped uint64) uint64 {
	return min(uncapped, st.EpochRewardCap())
}
