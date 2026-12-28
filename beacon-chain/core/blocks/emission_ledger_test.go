package blocks_test

import (
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/core/blocks"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	consensusblocks "github.com/theQRL/qrysm/consensus-types/blocks"
	enginev1 "github.com/theQRL/qrysm/proto/engine/v1"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
	"google.golang.org/protobuf/proto"
)

// The execution fixture starts with no genesis deposits. Its canonical log
// and funded amounts are independent of the deposits included on the beacon
// chain. Recompute pending entries from the selected branch on every read.
type depositEvent struct {
	index, fundedShor uint64
	data              *qrysmpb.Deposit_Data
}

type supplyLedger struct {
	execution, contract *big.Int
	events              []depositEvent
}

type supplySnapshot struct {
	supply, pool *big.Int
}

func shorInPlanck(shor uint64) *big.Int {
	return new(big.Int).Mul(new(big.Int).SetUint64(shor), big.NewInt(1_000_000_000))
}

func (l supplyLedger) measure(st state.ReadOnlyBeaconState, included []*qrysmpb.Deposit) (supplySnapshot, error) {
	if uint64(len(included)) != st.ExecutionDepositIndex() || len(included) > len(l.events) {
		return supplySnapshot{}, errors.New("missing or repeated deposit event")
	}
	supply := new(big.Int).Sub(l.execution, l.contract)
	for _, balance := range st.Balances() {
		supply.Add(supply, shorInPlanck(balance))
	}
	for i, event := range l.events {
		if event.index != uint64(i) || event.fundedShor != event.data.Amount {
			return supplySnapshot{}, errors.New("deposit index or amount mismatch")
		}
		if i < len(included) {
			if !proto.Equal(event.data, included[i].Data) {
				return supplySnapshot{}, errors.New("deposit data mismatch")
			}
		} else {
			supply.Add(supply, shorInPlanck(event.fundedShor))
		}
	}
	remaining, remainder := st.EmissionPool()
	pool := shorInPlanck(remaining)
	pool.Add(pool, new(big.Int).SetUint64(remainder))
	return supplySnapshot{supply, pool}, nil
}

// Only explicitly identified losses enter the supply equation. A shortfall in
// either signed delta must be detected even when the total stays below 105M.
type supplyFlow struct {
	rewards, netPenalties, otherLoss uint64 // shor
	burn                             uint64 // planck for these test payloads
}

func (before supplySnapshot) check(after supplySnapshot, flow supplyFlow) error {
	wantPool := new(big.Int).Sub(shorInPlanck(flow.netPenalties), shorInPlanck(flow.rewards))
	wantPool.Add(wantPool, new(big.Int).SetUint64(flow.burn))
	if new(big.Int).Sub(after.pool, before.pool).Cmp(wantPool) != 0 {
		return errors.New("pool delta mismatch")
	}
	wantSupply := new(big.Int).Neg(wantPool)
	wantSupply.Sub(wantSupply, shorInPlanck(flow.otherLoss))
	if new(big.Int).Sub(after.supply, before.supply).Cmp(wantSupply) != 0 {
		return errors.New("supply delta mismatch")
	}
	if new(big.Int).Add(after.supply, after.pool).Cmp(shorInPlanck(105_000_000*1_000_000_000)) > 0 {
		return errors.New("maximum supply exceeded")
	}
	return nil
}

func TestEmissionLedger(t *testing.T) {
	const deposit = uint64(40_000 * 1_000_000_000)
	st, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	require.NoError(t, st.SetSlot(1))
	st.SetEmissionPool(104_000_000*1_000_000_000, 0)
	st.SetEpochRewardCap(250)
	l := supplyLedger{execution: shorInPlanck(1_000_000 * 1_000_000_000), contract: new(big.Int)}
	var included []*qrysmpb.Deposit
	read := func() supplySnapshot {
		t.Helper()
		s, err := l.measure(st, included)
		require.NoError(t, err)
		return s
	}
	prior := read()
	over := supplySnapshot{new(big.Int).Add(prior.supply, big.NewInt(1)), prior.pool}
	require.ErrorContains(t, "maximum supply", over.check(over, supplyFlow{}))
	check := func(flow supplyFlow) {
		t.Helper()
		after := read()
		require.NoError(t, prior.check(after, flow))
		prior = after
	}

	// A bare contract transfer produces no event and no pending balance.
	l.contract.Add(l.contract, shorInPlanck(9))
	require.ErrorContains(t, "supply delta", prior.check(read(), supplyFlow{}))
	check(supplyFlow{otherLoss: 9})

	deps, _, err := util.DeterministicDepositsAndKeys(2)
	require.NoError(t, err)
	// Keep a second branch with the same first deposit but a different
	// second event. On the original branch its new key has a bad signature.
	alternate := proto.Clone(deps[1]).(*qrysmpb.Deposit)
	deps[1].Data.Amount = deposit - 1
	clear(deps[1].Data.Signature)
	for i, d := range deps {
		funded := deposit - uint64(i)
		l.contract.Add(l.contract, shorInPlanck(funded))
		l.events = append(l.events, depositEvent{uint64(i), funded, proto.Clone(d.Data).(*qrysmpb.Deposit_Data)})
		check(supplyFlow{})
	}
	installProofs := func(ds []*qrysmpb.Deposit) {
		t.Helper()
		tree, _, err := util.DepositTrieFromDeposits(ds)
		require.NoError(t, err)
		root, err := tree.HashTreeRoot()
		require.NoError(t, err)
		require.NoError(t, st.SetExecutionData(&qrysmpb.ExecutionData{DepositRoot: root[:], DepositCount: uint64(len(ds))}))
		for i, d := range ds {
			d.Proof, err = tree.MerkleProof(i)
			require.NoError(t, err)
		}
	}
	installProofs(deps)
	_, added, err := blocks.ProcessDeposit(st, deps[0], true)
	require.NoError(t, err)
	require.Equal(t, true, added)
	included = append(included, deps[0])
	check(supplyFlow{})

	// Exercise errors independently of the beacon proof verifier.
	_, err = (supplyLedger{}).measure(st, included)
	require.ErrorContains(t, "missing", err)
	_, err = l.measure(st, []*qrysmpb.Deposit{deps[1]})
	require.ErrorContains(t, "data mismatch", err)
	l.events[1].fundedShor++
	_, err = l.measure(st, included)
	require.ErrorContains(t, "amount mismatch", err)
	l.events[1].fundedShor--
	l.events[1].index = 0
	_, err = l.measure(st, included)
	require.ErrorContains(t, "index", err)
	l.events[1].index = 1
	duplicate := st.Copy()
	require.NoError(t, duplicate.UpdateBalancesAtIndex(0, 2*deposit))
	bad, err := l.measure(duplicate, included)
	require.NoError(t, err)
	require.ErrorContains(t, "supply delta", prior.check(bad, supplyFlow{}))

	ancestor, atFork := st.Copy(), prior
	_, added, err = blocks.ProcessDeposit(st, deps[1], true)
	require.NoError(t, err)
	require.Equal(t, false, added)
	included = append(included, deps[1])
	check(supplyFlow{otherLoss: deposit - 1})
	// Replay from the ancestor with the alternate canonical event. The
	// orphan's loss and consumed index must not carry over.
	st, prior = ancestor, atFork
	included = included[:1]
	l.contract.Add(l.contract, shorInPlanck(1))
	l.events[1] = depositEvent{1, deposit, proto.Clone(alternate.Data).(*qrysmpb.Deposit_Data)}
	installProofs([]*qrysmpb.Deposit{deps[0], alternate})
	check(supplyFlow{})
	_, added, err = blocks.ProcessDeposit(st, alternate, true)
	require.NoError(t, err)
	require.Equal(t, true, added)
	included = append(included, alternate)
	check(supplyFlow{})

	require.NoError(t, emission.Pay(st, 0, 250))
	check(supplyFlow{rewards: 250})
	pool, err := emission.NewPool(st)
	require.NoError(t, err)
	next, err := pool.Penalize(st.Balances()[0], 50)
	require.NoError(t, err)
	require.NoError(t, st.UpdateBalancesAtIndex(0, next))
	require.ErrorContains(t, "pool delta", prior.check(read(), supplyFlow{netPenalties: 50}))
	pool.Commit(st)
	check(supplyFlow{netPenalties: 50})

	// Withdrawing the remaining excess moves it to the execution layer.
	// The payer's gas charge and proposer's tip cancel except for the burn.
	payload := emptyPayloadZond()
	payload.Withdrawals = []*enginev1.Withdrawal{{Amount: 200, Address: deps[0].Data.WithdrawalRecipient}}
	const baseFee, tip, gas = 1_000_000_001, 37, 100_000
	binary.LittleEndian.PutUint64(payload.BaseFeePerGas, baseFee)
	payload.Timestamp = params.BeaconConfig().SecondsPerSlot
	payload.GasUsed = gas
	execution, err := consensusblocks.WrappedExecutionPayloadZond(payload, 0)
	require.NoError(t, err)
	_, err = blocks.ProcessPayload(st, execution)
	require.NoError(t, err)
	l.execution.Add(l.execution, shorInPlanck(200))
	l.execution.Sub(l.execution, big.NewInt((baseFee+tip)*gas))
	l.execution.Add(l.execution, big.NewInt(tip*gas))
	check(supplyFlow{burn: baseFee * gas})

	st.SetEmissionPool(st.EmissionRemaining()-1, st.EmissionRemainder())
	require.ErrorContains(t, "pool delta", prior.check(read(), supplyFlow{}))
}
