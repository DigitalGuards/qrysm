package helpers

import (
	"bytes"
	"context"
	"fmt"

	"github.com/pkg/errors"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
)

// BlockRootFromState returns the root of the block that produced the given state.
//
// Unlike st.LatestBlockHeader().HashTreeRoot(), a zeroed header state_root is replaced with
// st.HashTreeRoot(ctx) before hashing.
func BlockRootFromState(ctx context.Context, st state.BeaconState) ([64]byte, error) {
	header := st.LatestBlockHeader()
	if header == nil {
		return [64]byte{}, errors.New("state has a nil latest block header")
	}

	zeroHash := params.BeaconConfig().ZeroHash
	if len(header.StateRoot) == 0 || bytes.Equal(header.StateRoot, zeroHash[:]) {
		stateRoot, err := st.HashTreeRoot(ctx)
		if err != nil {
			return [64]byte{}, fmt.Errorf("hash tree root: %w", err)
		}

		header.StateRoot = stateRoot[:]
	}

	root, err := header.HashTreeRoot()
	if err != nil {
		return [64]byte{}, fmt.Errorf("hash tree root: %w", err)
	}

	return root, nil
}
