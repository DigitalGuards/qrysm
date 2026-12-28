package interopcoldstart

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/db"
	statenative "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	"github.com/theQRL/qrysm/config/params"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/require"
)

func TestPreloadedGenesisRequiresCommitments(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.BeaconConfig().Copy()
	cfg.GenesisSupplyPlanck = ""
	params.OverrideBeaconConfig(cfg)
	st, err := statenative.InitializeFromProtoZond(&qrysmpb.BeaconStateZond{})
	require.NoError(t, err)
	// A nil DB makes any attempt to save before verification fail the test.
	svc := &Service{cfg: &Config{GenesisPath: "genesis.ssz"}}
	require.ErrorContains(t, "GENESIS_SUPPLY_PLANCK", svc.loadPreloadedGenesis(context.Background(), st, nil))
}

func TestGeneratedGenesisPreservesHeadOnRestart(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	params.OverrideBeaconConfig(params.InteropConfig().Copy())
	ctx := t.Context()
	store, err := db.NewDB(ctx, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	svc := NewService(ctx, &Config{BeaconDB: store, NumValidators: 1, GenesisTime: 1700000000})
	require.NoError(t, svc.Initialize())
	genesis, err := store.GenesisBlockRoot(ctx)
	require.NoError(t, err)

	// Model a later head. Neither registry startup nor a new instance
	// with an unspecified genesis timestamp should write genesis again.
	head := [64]byte{1}
	require.NoError(t, store.SaveStateSummary(ctx, &qrysmpb.StateSummary{Slot: 1, Root: head[:]}))
	require.NoError(t, store.SaveHeadBlockRoot(ctx, head))
	svc.Start()
	restarted := NewService(ctx, &Config{BeaconDB: store, NumValidators: 1})
	require.NoError(t, restarted.Initialize())
	require.Equal(t, svc.cfg.GenesisTime, restarted.cfg.GenesisTime)
	stored, err := store.GenesisBlockRoot(ctx)
	require.NoError(t, err)
	require.Equal(t, genesis, stored)
	got, err := store.HeadBlockRoot()
	require.NoError(t, err)
	require.Equal(t, head, got)

	mismatch := NewService(ctx, &Config{BeaconDB: store, NumValidators: 2})
	require.ErrorContains(t, "does not match interop", mismatch.Initialize())
}

func TestPreloadedGenesisPreservesHeadOnRestart(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.InteropConfig().Copy()
	params.OverrideBeaconConfig(cfg)
	ctx := t.Context()
	store, err := db.NewDB(ctx, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	svc := NewService(ctx, &Config{BeaconDB: store, NumValidators: 1, GenesisTime: 1700000000})
	require.NoError(t, svc.Initialize())
	st, err := store.GenesisState(ctx)
	require.NoError(t, err)
	pool, err := emission.NewPool(st)
	require.NoError(t, err)
	root, err := st.HashTreeRoot(ctx)
	require.NoError(t, err)
	header, err := st.LatestExecutionPayloadHeader()
	require.NoError(t, err)
	cfg.GenesisSupplyPlanck = pool.AccountedSupply().String()
	cfg.BeaconGenesisRoot = fmt.Sprintf("%#x", root)
	cfg.ExecutionGenesisHash = fmt.Sprintf("%#x", header.BlockHash())
	data, err := st.MarshalSSZ()
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "genesis.ssz")
	require.NoError(t, os.WriteFile(path, data, 0600))

	head := [64]byte{2}
	require.NoError(t, store.SaveStateSummary(ctx, &qrysmpb.StateSummary{Slot: 2, Root: head[:]}))
	require.NoError(t, store.SaveHeadBlockRoot(ctx, head))
	reloaded := NewService(ctx, &Config{BeaconDB: store, GenesisPath: path})
	require.NoError(t, reloaded.Initialize())
	got, err := store.HeadBlockRoot()
	require.NoError(t, err)
	require.Equal(t, head, got)
}
