package altair

import (
	"context"
	"fmt"
	"runtime"

	"github.com/pkg/errors"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/core/signing"
	p2pType "github.com/theQRL/qrysm/beacon-chain/p2p/types"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/crypto/ml_dsa_87"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	"github.com/theQRL/qrysm/math"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/time/slots"
	"golang.org/x/sync/errgroup"
)

// ProcessSyncAggregate verifies sync committee aggregate signature signing over the previous slot block root.
//
// Spec code:
// def process_sync_aggregate(state: BeaconState, sync_aggregate: SyncAggregate) -> None:
//
//	# Verify sync committee aggregate signature signing over the previous slot block root
//	committee_pubkeys = state.current_sync_committee.pubkeys
//	participant_pubkeys = [pubkey for pubkey, bit in zip(committee_pubkeys, sync_aggregate.sync_committee_bits) if bit]
//	previous_slot = max(state.slot, Slot(1)) - Slot(1)
//	domain = get_domain(state, DOMAIN_SYNC_COMMITTEE, compute_epoch_at_slot(previous_slot))
//	signing_root = compute_signing_root(get_block_root_at_slot(state, previous_slot), domain)
//	assert eth2_fast_aggregate_verify(participant_pubkeys, signing_root, sync_aggregate.sync_committee_signature)
//
//	# Compute participant and proposer rewards
//	total_active_increments = get_total_active_balance(state) // EFFECTIVE_BALANCE_INCREMENT
//	total_base_rewards = Shor(get_base_reward_per_increment(state) * total_active_increments)
//	max_participant_rewards = Shor(total_base_rewards * SYNC_REWARD_WEIGHT // WEIGHT_DENOMINATOR // SLOTS_PER_EPOCH)
//	participant_reward = Shor(max_participant_rewards // SYNC_COMMITTEE_SIZE)
//	proposer_reward = Shor(participant_reward * PROPOSER_WEIGHT // (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT))
//
//	# Apply participant and proposer rewards
//	all_pubkeys = [v.pubkey for v in state.validators]
//	committee_indices = [ValidatorIndex(all_pubkeys.index(pubkey)) for pubkey in state.current_sync_committee.pubkeys]
//	for participant_index, participation_bit in zip(committee_indices, sync_aggregate.sync_committee_bits):
//	    if participation_bit:
//	        increase_balance(state, participant_index, participant_reward)
//	        increase_balance(state, get_beacon_proposer_index(state), proposer_reward)
//	    else:
//	        decrease_balance(state, participant_index, uncapped_participant_reward)
func ProcessSyncAggregate(ctx context.Context, s state.BeaconState, sync *qrysmpb.SyncAggregate) (state.BeaconState, uint64, error) {
	s, _, reward, err := processSyncAggregate(ctx, s, sync, true)
	if err != nil {
		return nil, 0, errors.Wrap(err, "could not filter sync committee votes")
	}

	return s, reward, nil
}

// ProcessSyncAggregateNoVerifySig processes the sync aggregate without verifying the sync committee signatures.
// This is useful in scenarios such as block reward calculation, where we can assume the data in the block is valid.
func ProcessSyncAggregateNoVerifySig(ctx context.Context, s state.BeaconState, sync *qrysmpb.SyncAggregate) (state.BeaconState, uint64, error) {
	s, _, reward, err := processSyncAggregate(ctx, s, sync, false)
	if err != nil {
		return nil, 0, errors.Wrap(err, "could not filter sync committee votes")
	}
	return s, reward, nil
}

// processSyncAggregate stages balance and pool changes in committee order.
// A validator can occupy multiple positions and may also be the proposer.
func processSyncAggregate(ctx context.Context, s state.BeaconState, sync *qrysmpb.SyncAggregate, verify bool) (
	state.BeaconState,
	[]ml_dsa_87.PublicKey,
	uint64,
	error) {
	currentSyncCommittee, err := s.CurrentSyncCommittee()
	if err != nil {
		return nil, nil, 0, err
	}
	if currentSyncCommittee == nil {
		return nil, nil, 0, errors.New("nil current sync committee in state")
	}
	committeeKeys := currentSyncCommittee.Pubkeys
	if sync.SyncCommitteeBits.Len() > uint64(len(committeeKeys)) {
		return nil, nil, 0, errors.New("bits length exceeds committee length")
	}
	votedKeys := make([]ml_dsa_87.PublicKey, 0, len(committeeKeys))

	activeBalance, err := helpers.TotalActiveBalance(s)
	if err != nil {
		return nil, nil, 0, err
	}
	proposerReward, participantReward, participantPenalty, err := SyncRewards(s, activeBalance)
	if err != nil {
		return nil, nil, 0, err
	}
	proposerIndex, err := helpers.BeaconProposerIndex(ctx, s)
	if err != nil {
		return nil, nil, 0, err
	}

	pool, err := emission.NewPool(s)
	if err != nil {
		return nil, nil, 0, err
	}
	balances := make(map[primitives.ValidatorIndex]uint64, len(committeeKeys)+1)
	indices := make([]primitives.ValidatorIndex, 1, len(committeeKeys)+1)
	indices[0] = proposerIndex
	balances[proposerIndex], err = s.BalanceAtIndex(proposerIndex)
	if err != nil {
		return nil, nil, 0, err
	}
	earnedProposerReward := uint64(0)
	for i := uint64(0); i < sync.SyncCommitteeBits.Len(); i++ {
		vIdx, exists := s.ValidatorIndexByPubkey(bytesutil.ToBytes2592(committeeKeys[i]))
		// Impossible scenario.
		if !exists {
			return nil, nil, 0, errors.New("validator public key does not exist in state")
		}

		if _, ok := balances[vIdx]; !ok {
			indices = append(indices, vIdx)
			balances[vIdx], err = s.BalanceAtIndex(vIdx)
			if err != nil {
				return nil, nil, 0, err
			}
		}
		if sync.SyncCommitteeBits.BitAt(i) {
			pubKey, err := ml_dsa_87.PublicKeyFromBytes(committeeKeys[i])
			if err != nil {
				return nil, nil, 0, err
			}
			votedKeys = append(votedKeys, pubKey)
			balances[vIdx], err = pool.Pay(balances[vIdx], participantReward)
			if err != nil {
				return nil, nil, 0, err
			}
			before := balances[proposerIndex]
			balances[proposerIndex], err = pool.Pay(before, proposerReward)
			if err != nil {
				return nil, nil, 0, err
			}
			// Report only the amount the pool could actually pay.
			earnedProposerReward, err = math.Add64(earnedProposerReward, balances[proposerIndex]-before)
			if err != nil {
				return nil, nil, 0, err
			}
		} else {
			balances[vIdx], err = pool.Penalize(balances[vIdx], participantPenalty)
			if err != nil {
				return nil, nil, 0, err
			}
		}
	}
	if verify {
		if err := VerifySyncCommitteeSigs(s, votedKeys, sync.SyncCommitteeSignatures); err != nil {
			return nil, nil, 0, errors.Wrap(err, "could not verify sync committee signature")
		}
	}
	for _, idx := range indices {
		if err := s.UpdateBalancesAtIndex(idx, balances[idx]); err != nil {
			return nil, nil, 0, err
		}
	}
	pool.Commit(s)
	return s, votedKeys, earnedProposerReward, nil
}

// VerifySyncCommitteeSigs verifies sync committee signatures `syncSigs` is valid with respect to public keys `syncKeys`.
func VerifySyncCommitteeSigs(s state.BeaconState, syncKeys []ml_dsa_87.PublicKey, syncSigs [][]byte) error {
	if len(syncSigs) != len(syncKeys) {
		return fmt.Errorf("provided signatures and pubkeys have differing lengths. S: %d, P: %d",
			len(syncSigs), len(syncKeys))
	}

	ps := slots.PrevSlot(s.Slot())
	d, err := signing.Domain(s.Fork(), slots.ToEpoch(ps), params.BeaconConfig().DomainSyncCommittee, s.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	pbr, err := helpers.BlockRootAtSlot(s, ps)
	if err != nil {
		return err
	}
	sszBytes := p2pType.SSZBytes(pbr)
	r, err := signing.ComputeSigningRoot(&sszBytes, d)
	if err != nil {
		return err
	}

	maxProcs := max(runtime.GOMAXPROCS(0)-1, 1)
	grp := errgroup.Group{}
	grp.SetLimit(maxProcs)

	for i := range syncSigs {
		index := i
		grp.Go(func() error {
			sig, err := ml_dsa_87.SignatureFromBytes(syncSigs[index])
			if err != nil {
				return err
			}

			if !sig.Verify(syncKeys[index], r[:]) {
				return fmt.Errorf("invalid sync committee signature[%d]", index)
			}

			return nil
		})
	}

	if err := grp.Wait(); err != nil {
		return err
	}

	return nil
}

// SyncRewards returns capped proposer and participant rewards per vote and
// the uncapped penalty per missed vote.
func SyncRewards(s state.ReadOnlyBeaconState, activeBalance uint64) (proposerReward, participantReward, participantPenalty uint64, err error) {
	cfg := params.BeaconConfig()
	uncapped, err := BaseRewardPerIncrement(activeBalance)
	if err != nil {
		return 0, 0, 0, err
	}
	participantAmount := func(base uint64) (uint64, error) {
		product, err := emission.Product(base, activeBalance/cfg.EffectiveBalanceIncrement, cfg.SyncRewardWeight)
		if err != nil {
			return 0, err
		}
		return rewardQuotient(product, cfg.WeightDenominator, uint64(cfg.SlotsPerEpoch), cfg.SyncCommitteeSize)
	}
	participantReward, err = participantAmount(emission.Base(s, uncapped))
	if err != nil {
		return 0, 0, 0, err
	}
	participantPenalty, err = participantAmount(uncapped)
	if err != nil {
		return 0, 0, 0, err
	}
	proposerReward, err = weightedReward(cfg.WeightDenominator-cfg.ProposerWeight, participantReward, cfg.ProposerWeight)
	if err != nil {
		return 0, 0, 0, err
	}
	return proposerReward, participantReward, participantPenalty, nil
}
