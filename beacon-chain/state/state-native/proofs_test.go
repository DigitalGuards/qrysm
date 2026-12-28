package state_native_test

import (
	"context"
	"testing"

	"github.com/theQRL/go-qrl/common/hexutil"
	statenative "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	"github.com/theQRL/qrysm/container/trie"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func TestBeaconStateMerkleProofs_zond(t *testing.T) {
	ctx := context.Background()
	zond, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	htr, err := zond.HashTreeRoot(ctx)
	require.NoError(t, err)
	results := []string{
		"0x541d280fbf6ff956f8a741517773c1a69246712f28c3ac2bbca3794ee851c943c4d95151de6397441e006eca89ce19287e883a45f2616b5b134f67479c61d937",
		"0xdc275a55d4a7386f186508acaad2de830d60fa3b27285271ac8d4fddceb8b84ed6f1dfa5607681d3bfc31571adb5dda710a74895a8ecd6e5e588398f770ca91d",
		"0x0d3591893b887c9099e6626848a502e69be17e371b7e67e91eb678a14e74104b26a9f7a6a24a3985f7723ba2daf24f2056db8063107c0fdc5a7507b5cebfdfd9",
		"0x9aad65fa8c7338891a16d5389179c0388348300828660c2a51df5d0f8e0637b224e6a9f25e40e990f456ccf7a4475ff561ca9a92e58fb8996e4c9fee8f59cc0d",
		"0x59518ff55e3353fa5ea8face8fd49c145f0fb6b0558b62e694c3b153da7395efea7d284d2fb55b45be632b60ca94f612fd0040d6adbb0c24f9fb118f4ac8f136",
	}
	t.Run("current sync committee", func(t *testing.T) {
		cscp, err := zond.CurrentSyncCommitteeProof(ctx)
		require.NoError(t, err)
		require.Equal(t, len(cscp), 5)
		for i, bytes := range cscp {
			require.Equal(t, results[i], hexutil.Encode(bytes))
		}
		committee, err := zond.CurrentSyncCommittee()
		require.NoError(t, err)
		position, err := zond.(*statenative.BeaconState).CurrentSyncCommitteeGeneralizedIndex()
		require.NoError(t, err)
		requireProofVerifies(t, htr[:], committee, position, cscp)
	})
	t.Run("next sync committee", func(t *testing.T) {
		nscp, err := zond.NextSyncCommitteeProof(ctx)
		require.NoError(t, err)
		require.Equal(t, len(nscp), 5)
		for i, bytes := range nscp {
			require.Equal(t, results[i], hexutil.Encode(bytes))
		}
		committee, err := zond.NextSyncCommittee()
		require.NoError(t, err)
		position, err := zond.(*statenative.BeaconState).NextSyncCommitteeGeneralizedIndex()
		require.NoError(t, err)
		requireProofVerifies(t, htr[:], committee, position, nscp)
	})
	t.Run("finalized root", func(t *testing.T) {
		finalizedRoot := zond.FinalizedCheckpoint().Root
		proof, err := zond.FinalizedRootProof(ctx)
		require.NoError(t, err)
		gIndex := statenative.FinalizedRootGeneralizedIndex()
		valid := trie.VerifyMerkleProof(htr[:], finalizedRoot, gIndex, proof)
		require.Equal(t, true, valid)
	})
	t.Run("emission fields change proofs on the selected branch", func(t *testing.T) {
		branch := zond.Copy()
		branch.SetEmissionPool(123, 456)
		branch.SetEpochRewardCap(789)
		proof, err := branch.FinalizedRootProof(ctx)
		require.NoError(t, err)
		root, err := branch.HashTreeRoot(ctx)
		require.NoError(t, err)
		leaf := branch.FinalizedCheckpoint().Root
		idx := statenative.FinalizedRootGeneralizedIndex()
		require.Equal(t, true, trie.VerifyMerkleProof(root[:], leaf, idx, proof))
		require.Equal(t, false, trie.VerifyMerkleProof(htr[:], leaf, idx, proof))
	})
	t.Run("recomputes root on dirty fields", func(t *testing.T) {
		currentRoot, err := zond.HashTreeRoot(ctx)
		require.NoError(t, err)
		cpt := zond.FinalizedCheckpoint()
		require.NoError(t, err)

		// Edit the checkpoint.
		cpt.Epoch = 100
		require.NoError(t, zond.SetFinalizedCheckpoint(cpt))

		// Produce a proof for the finalized root.
		proof, err := zond.FinalizedRootProof(ctx)
		require.NoError(t, err)

		// We expect the previous step to have triggered
		// a recomputation of dirty fields in the beacon state, resulting
		// in a new hash tree root as the finalized checkpoint had previously
		// changed and should have been marked as a dirty state field.
		// The proof validity should be false for the old root, but true for the new.
		finalizedRoot := zond.FinalizedCheckpoint().Root
		gIndex := statenative.FinalizedRootGeneralizedIndex()
		valid := trie.VerifyMerkleProof(currentRoot[:], finalizedRoot, gIndex, proof)
		require.Equal(t, false, valid)

		newRoot, err := zond.HashTreeRoot(ctx)
		require.NoError(t, err)

		valid = trie.VerifyMerkleProof(newRoot[:], finalizedRoot, gIndex, proof)
		require.Equal(t, true, valid)
	})
}

// requireProofVerifies checks a top-level state field proof against the state
// root, so the expected branch values above are anchored to the root rather
// than only to a previous run. The state tree has depth 5 (len(proof)), so the
// generalized index of the field at position p is 2^5 + p.
func requireProofVerifies(t *testing.T, stateRoot []byte, field interface {
	HashTreeRoot() ([64]byte, error)
}, position uint64, proof [][]byte) {
	leaf, err := field.HashTreeRoot()
	require.NoError(t, err)
	gIndex := uint64(1)<<uint64(len(proof)) + position
	require.Equal(t, true, trie.VerifyMerkleProof(stateRoot, leaf[:], gIndex, proof))
}
