package transition_test

import (
	"encoding/binary"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/cache"
	"github.com/theQRL/qrysm/beacon-chain/core/blocks"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/core/transition"
	forkchoice "github.com/theQRL/qrysm/beacon-chain/forkchoice/doubly-linked-tree"
	"github.com/theQRL/qrysm/beacon-chain/state"
	statenative "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	"github.com/theQRL/qrysm/config/params"
	consensusblocks "github.com/theQRL/qrysm/consensus-types/blocks"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func TestEmissionReplayAfterPayloadInvalidation(t *testing.T) {
	ctx := t.Context()
	oldCache := transition.SkipSlotCache
	transition.SkipSlotCache = cache.NewSkipSlotCache()
	transition.SkipSlotCache.Disable()
	helpers.ClearCache()
	t.Cleanup(func() {
		helpers.ClearCache()
		transition.SkipSlotCache = oldCache
	})
	epoch := params.BeaconConfig().SlotsPerEpoch
	ancestor, keys := util.DeterministicGenesisStateZond(t, 4)
	// Model an exhausted pool. A burn can only fund rewards after a boundary.
	ancestor.SetEmissionPool(0, 0)
	ancestor.SetEpochRewardCap(0)
	genesis, err := blocks.NewGenesisBlockForState(ctx, ancestor)
	require.NoError(t, err)
	origin, err := consensusblocks.NewROBlock(genesis)
	require.NoError(t, err)

	type step struct {
		block consensusblocks.ROBlock
		post  state.BeaconState
	}
	build := func(parent state.BeaconState, slot primitives.Slot, fee uint64, votes bool, marker byte) step {
		t.Helper()
		pb, err := util.GenerateFullBlockZond(parent, keys, &util.BlockGenConfig{FullSyncAggregate: votes}, slot)
		require.NoError(t, err)
		payload := pb.Block.Body.ExecutionPayload
		payload.BlockHash[0] = marker
		payload.GasUsed = 1_000_000
		payload.GasLimit = 30_000_000
		binary.LittleEndian.PutUint64(payload.BaseFeePerGas, fee)
		signature, err := util.BlockSignature(parent, pb.Block, keys)
		require.NoError(t, err)
		pb.Signature = signature.Marshal()
		signed, err := consensusblocks.NewSignedBeaconBlock(pb)
		require.NoError(t, err)
		block, err := consensusblocks.NewROBlock(signed)
		require.NoError(t, err)
		post, err := transition.ExecuteStateTransition(ctx, parent, block)
		require.NoError(t, err)
		return step{block, post}
	}
	compare := func(want, got state.BeaconState) {
		t.Helper()
		require.Equal(t, want.EmissionRemaining(), got.EmissionRemaining())
		require.Equal(t, want.EmissionRemainder(), got.EmissionRemainder())
		require.Equal(t, want.EpochRewardCap(), got.EpochRewardCap())
		require.DeepEqual(t, want.Balances(), got.Balances())
		expected, err := want.HashTreeRoot(ctx)
		require.NoError(t, err)
		actual, err := got.HashTreeRoot(ctx)
		require.NoError(t, err)
		require.Equal(t, expected, actual)
	}
	restore := func(st state.BeaconState) state.BeaconState {
		t.Helper()
		encoded, err := st.MarshalSSZ()
		require.NoError(t, err)
		pb := new(qrysmpb.BeaconStateZond)
		require.NoError(t, pb.UnmarshalSSZ(encoded))
		result, err := statenative.InitializeFromProtoUnsafeZond(pb)
		require.NoError(t, err)
		compare(st, result)
		return result
	}

	// Process the winning branch alone first. Its first block incurs sync
	// penalties. Even the second block's large burn cannot change the cap yet.
	a := build(ancestor, 1, 1_000_000_001, false, 1)
	require.Equal(t, true, a.post.EmissionRemaining() > 1_000_000)
	b := build(a.post, epoch+1, 2_000_000_000_000_009, true, 2)
	require.Equal(t, uint64(0), b.post.EpochRewardCap())
	require.Equal(t, a.post.EmissionRemaining()+2_000_000_000_000, b.post.EmissionRemaining())
	require.Equal(t, uint64(10_000_000), b.post.EmissionRemainder())
	c := build(b.post, 2*epoch+1, 0, true, 3)
	require.Equal(t, true, c.post.EpochRewardCap() > 0)

	// On the optimistic branch the first burn funds the next block's sync
	// rewards. No other credit or debit occurs between those two blocks.
	transition.SkipSlotCache.Enable()
	x := build(ancestor, 1, 1_000_000_000_000_037, true, 4)
	require.Equal(t, uint64(1_000_000_000_000), x.post.EmissionRemaining())
	require.Equal(t, uint64(37_000_000), x.post.EmissionRemainder())
	require.Equal(t, uint64(0), x.post.EpochRewardCap())
	// Retrying the same transition must never debit or credit the parent.
	retry, err := transition.ExecuteStateTransition(ctx, ancestor, x.block)
	require.NoError(t, err)
	compare(x.post, retry)
	require.Equal(t, uint64(0), ancestor.EmissionRemaining())
	require.Equal(t, uint64(0), ancestor.EmissionRemainder())
	y := build(x.post, epoch+1, 0, true, 5)
	require.Equal(t, true, y.post.EpochRewardCap() > 0)
	require.Equal(t, true, y.post.EmissionRemaining() < x.post.EmissionRemaining())
	z := build(y.post, 2*epoch+1, 0, false, 6)
	require.NotEqual(t, c.post.EpochRewardCap(), z.post.EpochRewardCap())
	require.NotEqual(t, c.post.EmissionRemainder(), z.post.EmissionRemainder())

	fc := forkchoice.New()
	require.NoError(t, fc.InsertNode(ctx, ancestor, origin))
	require.NoError(t, fc.SetOptimisticToValid(ctx, origin.Root()))
	for _, s := range []step{x, y, z} {
		require.NoError(t, fc.InsertNode(ctx, s.post, s.block))
	}
	head, err := fc.Head(ctx)
	require.NoError(t, err)
	require.Equal(t, z.block.Root(), head)

	// Replay the winning blocks from the common ancestor while the other
	// branch's skipped-slot entries are still cached.
	replay := func(parent state.BeaconState, s step) state.BeaconState {
		t.Helper()
		pre, err := transition.ProcessSlots(ctx, parent, s.block.Block().Slot())
		require.NoError(t, err)
		post, err := transition.ProcessBlockForReplay(ctx, pre, s.block)
		require.NoError(t, err)
		compare(s.post, post)
		return post
	}
	selected := restore(ancestor)
	for _, s := range []step{a, b, c} {
		selected = replay(selected, s)
		require.NoError(t, fc.InsertNode(ctx, selected, s.block))
	}
	require.NoError(t, fc.SetOptimisticToValid(ctx, c.block.Root()))
	removed, err := fc.SetOptimisticToInvalid(ctx, x.block.Root(), origin.Root(), [64]byte{})
	require.NoError(t, err)
	require.Equal(t, 3, len(removed))
	head, err = fc.Head(ctx)
	require.NoError(t, err)
	require.Equal(t, c.block.Root(), head)
	compare(c.post, selected)

	// Restart in the middle of the epoch after the burn and skipped slots.
	// The saved zero cap must persist until the next boundary.
	transition.SkipSlotCache = cache.NewSkipSlotCache()
	helpers.ClearCache()
	checkpoint, err := transition.ProcessSlots(ctx, b.post.Copy(), epoch+5)
	require.NoError(t, err)
	require.Equal(t, uint64(0), checkpoint.EpochRewardCap())
	replay(restore(checkpoint), c)
}
