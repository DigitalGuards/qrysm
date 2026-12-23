package doublylinkedtree

import (
	"context"
	"testing"

	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/testing/require"
)

func TestLastRoot(t *testing.T) {
	f := setup(0, 0)
	ctx := context.Background()

	st, root, err := prepareForkchoiceState(ctx, 1, [64]byte{'1'}, params.BeaconConfig().ZeroHash, [64]byte{'1'}, 0, 0)
	require.NoError(t, err)
	require.NoError(t, f.InsertNode(ctx, st, root))
	st, root, err = prepareForkchoiceState(ctx, 2, [64]byte{'2'}, [64]byte{'1'}, [64]byte{'2'}, 0, 0)
	require.NoError(t, err)
	require.NoError(t, f.InsertNode(ctx, st, root))
	st, root, err = prepareForkchoiceState(ctx, 3, [64]byte{'3'}, [64]byte{'1'}, [64]byte{'3'}, 0, 0)
	require.NoError(t, err)
	require.NoError(t, f.InsertNode(ctx, st, root))
	st, root, err = prepareForkchoiceState(ctx, 128, [64]byte{'4'}, [64]byte{'3'}, [64]byte{'4'}, 0, 0)
	require.NoError(t, err)
	require.NoError(t, f.InsertNode(ctx, st, root))
	st, root, err = prepareForkchoiceState(ctx, 129, [64]byte{'5'}, [64]byte{'2'}, [64]byte{'5'}, 0, 0)
	require.NoError(t, err)
	require.NoError(t, f.InsertNode(ctx, st, root))
	st, root, err = prepareForkchoiceState(ctx, 130, [64]byte{'6'}, [64]byte{'5'}, [64]byte{'6'}, 0, 0)
	require.NoError(t, err)
	require.NoError(t, f.InsertNode(ctx, st, root))
	headNode := f.store.nodeByRoot[[64]byte{'6'}]
	f.store.headNode = headNode
	require.Equal(t, [64]byte{'6'}, f.store.headNode.root)
	require.Equal(t, [64]byte{'2'}, f.LastRoot(0))
	require.Equal(t, [64]byte{'6'}, f.LastRoot(1))
	require.Equal(t, [64]byte{'6'}, f.LastRoot(2))
}
