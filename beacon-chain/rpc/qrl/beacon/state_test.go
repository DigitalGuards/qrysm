package beacon

import (
	"context"
	"errors"
	"testing"

	chainMock "github.com/theQRL/qrysm/beacon-chain/blockchain/testing"
	dbTest "github.com/theQRL/qrysm/beacon-chain/db/testing"
	"github.com/theQRL/qrysm/beacon-chain/rpc/lookup"
	"github.com/theQRL/qrysm/beacon-chain/rpc/qrl/helpers"
	"github.com/theQRL/qrysm/beacon-chain/rpc/testutil"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrlpb "github.com/theQRL/qrysm/proto/qrl/v1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGetStateRoot(t *testing.T) {
	ctx := context.Background()
	fakeState, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	stateRoot, err := fakeState.HashTreeRoot(ctx)
	require.NoError(t, err)
	db := dbTest.SetupDB(t)

	chainService := &chainMock.ChainService{}
	server := &Server{
		Stater: &testutil.MockStater{
			BeaconStateRoot: stateRoot[:],
			BeaconState:     fakeState,
		},
		HeadFetcher:           chainService,
		OptimisticModeFetcher: chainService,
		FinalizationFetcher:   chainService,
		BeaconDB:              db,
	}

	resp, err := server.GetStateRoot(context.Background(), &qrlpb.StateRequest{
		StateId: []byte("head"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
	assert.DeepEqual(t, stateRoot[:], resp.Data.Root)

	// A state ID that resolves to no state is "not found", not an internal error.
	t.Run("lookup errors", func(t *testing.T) {
		stateNotFoundErr := lookup.NewStateNotFoundError(8192)
		rootNotFoundErr := lookup.NewStateRootNotFoundError(8192)
		parseErr := lookup.NewStateIdParseError(errors.New("foo"))
		for _, tt := range []struct {
			name string
			err  error
			code codes.Code
		}{
			{name: "state not found", err: &stateNotFoundErr, code: codes.NotFound},
			{name: "state root not found", err: &rootNotFoundErr, code: codes.NotFound},
			{name: "invalid state ID", err: &parseErr, code: codes.InvalidArgument},
		} {
			t.Run(tt.name, func(t *testing.T) {
				server := &Server{
					Stater:                &testutil.MockStater{CustomError: tt.err},
					HeadFetcher:           chainService,
					OptimisticModeFetcher: chainService,
					FinalizationFetcher:   chainService,
					BeaconDB:              db,
				}
				_, err := server.GetStateRoot(ctx, &qrlpb.StateRequest{StateId: []byte("1506150")})
				require.Equal(t, tt.code, status.Code(err))
			})
		}
	})
	// The state root resolves, the state behind it does not.
	t.Run("state not found after the root", func(t *testing.T) {
		stateNotFoundErr := lookup.NewStateNotFoundError(8192)
		server := &Server{
			Stater: &testutil.MockStater{
				BeaconStateRoot: stateRoot[:],
				StateProviderFunc: func(context.Context, []byte) (state.BeaconState, error) {
					return nil, &stateNotFoundErr
				},
			},
			HeadFetcher:           chainService,
			OptimisticModeFetcher: chainService,
			FinalizationFetcher:   chainService,
			BeaconDB:              db,
		}
		_, err := server.GetStateRoot(ctx, &qrlpb.StateRequest{StateId: []byte("head")})
		require.Equal(t, codes.NotFound, status.Code(err))
	})

	t.Run("execution optimistic", func(t *testing.T) {
		parentRoot := [64]byte{'a'}
		blk := util.NewBeaconBlockZond()
		blk.Block.ParentRoot = parentRoot[:]
		root, err := blk.Block.HashTreeRoot()
		require.NoError(t, err)
		util.SaveBlock(t, ctx, db, blk)
		require.NoError(t, db.SaveGenesisBlockRoot(ctx, root))

		chainService := &chainMock.ChainService{Optimistic: true}
		server := &Server{
			Stater: &testutil.MockStater{
				BeaconStateRoot: stateRoot[:],
				BeaconState:     fakeState,
			},
			HeadFetcher:           chainService,
			OptimisticModeFetcher: chainService,
			FinalizationFetcher:   chainService,
			BeaconDB:              db,
		}
		resp, err := server.GetStateRoot(context.Background(), &qrlpb.StateRequest{
			StateId: []byte("head"),
		})
		require.NoError(t, err)
		assert.NotNil(t, resp)
		assert.DeepEqual(t, true, resp.ExecutionOptimistic)
	})

	t.Run("finalized", func(t *testing.T) {
		parentRoot := [64]byte{'a'}
		blk := util.NewBeaconBlockZond()
		blk.Block.ParentRoot = parentRoot[:]
		root, err := blk.Block.HashTreeRoot()
		require.NoError(t, err)
		util.SaveBlock(t, ctx, db, blk)
		require.NoError(t, db.SaveGenesisBlockRoot(ctx, root))

		headerRoot, err := helpers.BlockRootFromState(context.Background(), fakeState)
		require.NoError(t, err)
		chainService := &chainMock.ChainService{
			FinalizedRoots: map[[64]byte]bool{
				headerRoot: true,
			},
		}
		server := &Server{
			Stater: &testutil.MockStater{
				BeaconStateRoot: stateRoot[:],
				BeaconState:     fakeState,
			},
			HeadFetcher:           chainService,
			OptimisticModeFetcher: chainService,
			FinalizationFetcher:   chainService,
			BeaconDB:              db,
		}
		resp, err := server.GetStateRoot(context.Background(), &qrlpb.StateRequest{
			StateId: []byte("head"),
		})
		require.NoError(t, err)
		assert.NotNil(t, resp)
		assert.DeepEqual(t, true, resp.Finalized)
	})
}

func TestGetRandao(t *testing.T) {
	mixCurrent := bytesutil.ToBytes64([]byte("current"))
	mixOld := bytesutil.ToBytes64([]byte("old"))
	epochCurrent := primitives.Epoch(100000)
	epochOld := 100000 - params.BeaconConfig().EpochsPerHistoricalVector + 1

	ctx := context.Background()
	st, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	// Set slot to epoch 100000
	require.NoError(t, st.SetSlot(params.BeaconConfig().SlotsPerEpoch*100000))
	require.NoError(t, st.UpdateRandaoMixesAtIndex(uint64(epochCurrent%params.BeaconConfig().EpochsPerHistoricalVector), mixCurrent))
	require.NoError(t, st.UpdateRandaoMixesAtIndex(uint64(epochOld%params.BeaconConfig().EpochsPerHistoricalVector), mixOld))

	headEpoch := primitives.Epoch(1)
	headSt, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	require.NoError(t, headSt.SetSlot(params.BeaconConfig().SlotsPerEpoch))
	headRandao := bytesutil.ToBytes64([]byte("head"))
	require.NoError(t, headSt.UpdateRandaoMixesAtIndex(uint64(headEpoch), headRandao))

	db := dbTest.SetupDB(t)
	chainService := &chainMock.ChainService{}
	server := &Server{
		Stater: &testutil.MockStater{
			BeaconState: st,
		},
		HeadFetcher:           chainService,
		OptimisticModeFetcher: chainService,
		FinalizationFetcher:   chainService,
		BeaconDB:              db,
	}

	t.Run("no epoch requested", func(t *testing.T) {
		resp, err := server.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: []byte("head")})
		require.NoError(t, err)
		assert.DeepEqual(t, mixCurrent[:], resp.Data.Randao)
	})
	t.Run("current epoch requested", func(t *testing.T) {
		resp, err := server.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: []byte("head"), Epoch: &epochCurrent})
		require.NoError(t, err)
		assert.DeepEqual(t, mixCurrent[:], resp.Data.Randao)
	})
	t.Run("old epoch requested", func(t *testing.T) {
		resp, err := server.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: []byte("head"), Epoch: &epochOld})
		require.NoError(t, err)
		assert.DeepEqual(t, mixOld[:], resp.Data.Randao)
	})
	t.Run("head state below `EpochsPerHistoricalVector`", func(t *testing.T) {
		server.Stater = &testutil.MockStater{
			BeaconState: headSt,
		}
		resp, err := server.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: []byte("head")})
		require.NoError(t, err)
		assert.DeepEqual(t, headRandao[:], resp.Data.Randao)
	})
	t.Run("epoch too old", func(t *testing.T) {
		epochTooOld := primitives.Epoch(100000 - st.RandaoMixesLength())
		_, err := server.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: make([]byte, 0), Epoch: &epochTooOld})
		require.ErrorContains(t, "Epoch is out of range for the randao mixes of the state", err)
	})
	t.Run("epoch in the future", func(t *testing.T) {
		futureEpoch := primitives.Epoch(100000 + 1)
		_, err := server.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: make([]byte, 0), Epoch: &futureEpoch})
		require.ErrorContains(t, "Epoch is out of range for the randao mixes of the state", err)
	})
	t.Run("execution optimistic", func(t *testing.T) {
		parentRoot := [64]byte{'a'}
		blk := util.NewBeaconBlockZond()
		blk.Block.ParentRoot = parentRoot[:]
		root, err := blk.Block.HashTreeRoot()
		require.NoError(t, err)
		util.SaveBlock(t, ctx, db, blk)
		require.NoError(t, db.SaveGenesisBlockRoot(ctx, root))

		chainService := &chainMock.ChainService{Optimistic: true}
		server := &Server{
			Stater: &testutil.MockStater{
				BeaconState: st,
			},
			HeadFetcher:           chainService,
			OptimisticModeFetcher: chainService,
			FinalizationFetcher:   chainService,
			BeaconDB:              db,
		}
		resp, err := server.GetRandao(context.Background(), &qrlpb.RandaoRequest{
			StateId: []byte("head"),
		})
		require.NoError(t, err)
		assert.NotNil(t, resp)
		assert.DeepEqual(t, true, resp.ExecutionOptimistic)
	})
	t.Run("early epoch scenario - epoch 0 from state at epoch (EpochsPerHistoricalVector - 1)", func(t *testing.T) {
		earlyEpochState, err := util.NewBeaconStateZond()
		require.NoError(t, err)
		earlyEpoch := params.BeaconConfig().EpochsPerHistoricalVector - 1
		require.NoError(t, earlyEpochState.SetSlot(params.BeaconConfig().SlotsPerEpoch*primitives.Slot(earlyEpoch)))
		epoch0Randao := bytesutil.ToBytes64([]byte("epoch0"))
		require.NoError(t, earlyEpochState.UpdateRandaoMixesAtIndex(0, epoch0Randao))

		earlyServer := &Server{
			Stater: &testutil.MockStater{
				BeaconState: earlyEpochState,
			},
			HeadFetcher:           &chainMock.ChainService{},
			OptimisticModeFetcher: &chainMock.ChainService{},
			FinalizationFetcher:   &chainMock.ChainService{},
			BeaconDB:              db,
		}

		queryEpoch := primitives.Epoch(0)
		resp, err := earlyServer.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: []byte("head"), Epoch: &queryEpoch})
		require.NoError(t, err)
		assert.DeepEqual(t, epoch0Randao[:], resp.Data.Randao)
	})
	t.Run("early epoch scenario - epoch 0 from state at epoch EpochsPerHistoricalVector", func(t *testing.T) {
		earlyEpochState, err := util.NewBeaconStateZond()
		require.NoError(t, err)
		earlyEpoch := params.BeaconConfig().EpochsPerHistoricalVector
		require.NoError(t, earlyEpochState.SetSlot(params.BeaconConfig().SlotsPerEpoch*primitives.Slot(earlyEpoch)))
		epoch0Randao := bytesutil.ToBytes64([]byte("epoch0"))
		require.NoError(t, earlyEpochState.UpdateRandaoMixesAtIndex(0, epoch0Randao))

		earlyServer := &Server{
			Stater: &testutil.MockStater{
				BeaconState: earlyEpochState,
			},
			HeadFetcher:           &chainMock.ChainService{},
			OptimisticModeFetcher: &chainMock.ChainService{},
			FinalizationFetcher:   &chainMock.ChainService{},
			BeaconDB:              db,
		}

		queryEpoch := primitives.Epoch(0)
		_, err = earlyServer.GetRandao(ctx, &qrlpb.RandaoRequest{StateId: []byte("head"), Epoch: &queryEpoch})
		require.ErrorContains(t, "Epoch is out of range for the randao mixes of the state", err)
	})
	t.Run("finalized", func(t *testing.T) {
		parentRoot := [64]byte{'a'}
		blk := util.NewBeaconBlockZond()
		blk.Block.ParentRoot = parentRoot[:]
		root, err := blk.Block.HashTreeRoot()
		require.NoError(t, err)
		util.SaveBlock(t, ctx, db, blk)
		require.NoError(t, db.SaveGenesisBlockRoot(ctx, root))

		// The root of the block behind the state the server answers from.
		headerRoot, err := helpers.BlockRootFromState(context.Background(), st)
		require.NoError(t, err)
		chainService := &chainMock.ChainService{
			FinalizedRoots: map[[64]byte]bool{
				headerRoot: true,
			},
		}
		server := &Server{
			Stater: &testutil.MockStater{
				BeaconState: st,
			},
			HeadFetcher:           chainService,
			OptimisticModeFetcher: chainService,
			FinalizationFetcher:   chainService,
			BeaconDB:              db,
		}
		resp, err := server.GetRandao(context.Background(), &qrlpb.RandaoRequest{
			StateId: []byte("head"),
		})
		require.NoError(t, err)
		assert.NotNil(t, resp)
		assert.DeepEqual(t, true, resp.Finalized)
	})
}
