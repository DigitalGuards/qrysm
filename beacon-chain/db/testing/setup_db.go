// Package testing allows for spinning up a real bolt-db
// instance for unit tests throughout the Qrysm repo.
package testing

import (
	"context"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/core/blocks"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/db"
	"github.com/theQRL/qrysm/beacon-chain/db/iface"
	"github.com/theQRL/qrysm/beacon-chain/db/kv"
	"github.com/theQRL/qrysm/beacon-chain/db/slasherkv"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
)

// SetupDB instantiates and returns database backed by key value store.
func SetupDB(t testing.TB) db.Database {
	s, err := kv.NewKVStore(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Fatalf("failed to close database: %v", err)
		}
	})
	return &fixtureStore{Store: s}
}

// Synthetic states can start at arbitrary slots and have no verified genesis
// pair. Keep this fixture setup outside the node's genesis acceptance path.
type fixtureStore struct {
	*kv.Store
}

func (s *fixtureStore) SaveGenesisData(ctx context.Context, st state.BeaconState) error {
	if err := helpers.ValidateGenesisActiveValidatorCount(st); err != nil {
		return err
	}
	cfg := params.BeaconConfig()
	header, err := st.LatestExecutionPayloadHeader()
	if err != nil {
		return err
	}
	if cfg.GenesisSupplyPlanck != "" || cfg.ExecutionGenesisHash != "" || cfg.BeaconGenesisRoot != "" ||
		header == nil || header.IsNil() || !bytesutil.ZeroRoot(header.BlockHash()) || !bytesutil.ZeroRoot(header.StateRoot()) {
		return s.Store.SaveGenesisData(ctx, st)
	}
	if err := emission.Validate(st); err != nil {
		return err
	}
	block, err := blocks.NewGenesisBlockForState(ctx, st)
	if err != nil {
		return err
	}
	root, err := block.Block().HashTreeRoot()
	if err != nil {
		return err
	}
	if err := s.SaveBlock(ctx, block); err != nil {
		return err
	}
	if err := s.SaveState(ctx, st, root); err != nil {
		return err
	}
	if err := s.SaveStateSummary(ctx, &qrysmpb.StateSummary{Root: root[:]}); err != nil {
		return err
	}
	if err := s.SaveHeadBlockRoot(ctx, root); err != nil {
		return err
	}
	return s.SaveGenesisBlockRoot(ctx, root)
}

// SetupSlasherDB --
func SetupSlasherDB(t testing.TB) iface.SlasherDatabase {
	s, err := slasherkv.NewKVStore(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Fatalf("failed to close database: %v", err)
		}
	})
	return s
}
