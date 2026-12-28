// Package interopcoldstart allows for spinning up a deterministic-genesis
// local chain without the need for execution deposits useful for
// local client development and interoperability testing.
package interopcoldstart

import (
	"context"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/theQRL/qrysm/beacon-chain/cache"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/db"
	"github.com/theQRL/qrysm/beacon-chain/execution"
	"github.com/theQRL/qrysm/beacon-chain/state"
	state_native "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/consensus-types/primitives"
	enginev1 "github.com/theQRL/qrysm/proto/engine/v1"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/runtime"
	"github.com/theQRL/qrysm/runtime/interop"
	"github.com/theQRL/qrysm/time/slots"
)

var _ runtime.Service = (*Service)(nil)
var _ cache.FinalizedFetcher = (*Service)(nil)
var _ execution.ChainStartFetcher = (*Service)(nil)

// Service spins up an client interoperability service that handles responsibilities such
// as kickstarting a genesis state for the beacon node from cli flags or a genesis.ssz file.
type Service struct {
	cfg                *Config
	ctx                context.Context
	cancel             context.CancelFunc
	chainStartDeposits []*qrysmpb.Deposit
}

// All of these methods are stubs as they are not used by a node running with deterministic-genesis.

func (s *Service) AllDepositContainers(ctx context.Context) []*qrysmpb.DepositContainer {
	log.Errorf("AllDepositContainers should not be called")
	return nil
}

func (s *Service) InsertPendingDeposit(ctx context.Context, d *qrysmpb.Deposit, blockNum uint64, index int64, depositRoot [64]byte) {
	log.Errorf("InsertPendingDeposit should not be called")
}

func (s *Service) PendingDeposits(ctx context.Context, untilBlk *big.Int) []*qrysmpb.Deposit {
	log.Errorf("PendingDeposits should not be called")
	return nil
}

func (s *Service) PendingContainers(ctx context.Context, untilBlk *big.Int) []*qrysmpb.DepositContainer {
	log.Errorf("PendingContainers should not be called")
	return nil
}

func (s *Service) PrunePendingDeposits(ctx context.Context, merkleTreeIndex int64) {
	log.Errorf("PrunePendingDeposits should not be called")
}

func (s *Service) PruneProofs(ctx context.Context, untilDepositIndex int64) error {
	log.Errorf("PruneProofs should not be called")
	return nil
}

// Config options for the interop service.
type Config struct {
	GenesisTime   uint64
	NumValidators uint64
	BeaconDB      db.HeadAccessDatabase
	DepositCache  cache.DepositCache
	GenesisPath   string
}

// NewService is an interoperability testing service to inject a deterministically generated genesis state
// into the beacon chain database and running services at start up. This service should not be used in production
// as it does not have any value other than ease of use for testing purposes.
func NewService(ctx context.Context, cfg *Config) *Service {
	ctx, cancel := context.WithCancel(ctx)

	return &Service{
		cfg:    cfg,
		ctx:    ctx,
		cancel: cancel,
	}
}

// Start implements runtime.Service. The node initializes genesis before
// starting state generation, so registry startup must not save it again.
func (s *Service) Start() {
	if err := s.Initialize(); err != nil {
		log.WithError(err).Fatal("Could not initialize interop genesis")
	}
}

// Initialize loads the verified genesis on restart or creates it once.
func (s *Service) Initialize() error {
	if s.chainStartDeposits != nil {
		return nil
	}
	if s.cfg.GenesisPath != "" {
		data, err := os.ReadFile(s.cfg.GenesisPath)
		if err != nil {
			return fmt.Errorf("could not read pre-loaded state: %w", err)
		}
		genesisState := &qrysmpb.BeaconStateZond{}
		if err := genesisState.UnmarshalSSZ(data); err != nil {
			return fmt.Errorf("could not unmarshal pre-loaded state: %w", err)
		}
		genesisTrie, err := state_native.InitializeFromProtoZond(genesisState)
		if err != nil {
			return fmt.Errorf("could not get state trie: %w", err)
		}
		return s.loadPreloadedGenesis(s.ctx, genesisTrie, data)
	}

	// Recreating genesis here could change its timestamp and reset the head.
	stored, err := s.cfg.BeaconDB.GenesisState(s.ctx)
	if err != nil {
		return err
	}
	if stored != nil && !stored.IsNil() {
		if err := s.cfg.BeaconDB.EnsureEmbeddedGenesis(s.ctx); err != nil {
			return err
		}
		if uint64(stored.NumValidators()) != s.cfg.NumValidators ||
			(s.cfg.GenesisTime != 0 && stored.GenesisTime() != s.cfg.GenesisTime) {
			return fmt.Errorf("stored genesis does not match interop validator count or genesis time")
		}
		s.cfg.GenesisTime = stored.GenesisTime()
		s.setChainStartDeposits(stored)
		return nil
	}

	// The interop store accepts only a zero execution placeholder and
	// independently checks the validator balances, pool and initial cap.
	ee := &enginev1.ExecutionPayloadZond{
		ParentHash:    make([]byte, fieldparams.ExecutionBlockHashLength),
		FeeRecipient:  make([]byte, fieldparams.FeeRecipientLength),
		StateRoot:     make([]byte, fieldparams.ExecutionRootLength),
		ReceiptsRoot:  make([]byte, fieldparams.ExecutionRootLength),
		LogsBloom:     make([]byte, 256),
		PrevRandao:    make([]byte, fieldparams.RandaoMixLength),
		BaseFeePerGas: make([]byte, 32),
		BlockHash:     make([]byte, fieldparams.ExecutionBlockHashLength),
	}
	genesisState, _, err := interop.GenerateGenesisStateZond(s.ctx, s.cfg.GenesisTime, s.cfg.NumValidators, ee, &qrysmpb.ExecutionData{BlockHash: make([]byte, fieldparams.ExecutionBlockHashLength)})
	if err != nil {
		return fmt.Errorf("could not generate interop genesis state: %w", err)
	}
	genesisTrie, err := state_native.InitializeFromProtoZond(genesisState)
	if err != nil {
		return fmt.Errorf("could not get state trie: %w", err)
	}
	if s.cfg.GenesisTime == 0 {
		// Generated genesis time; fetch it
		s.cfg.GenesisTime = genesisTrie.GenesisTime()
	}
	gRoot, err := genesisTrie.HashTreeRoot(s.ctx)
	if err != nil {
		return fmt.Errorf("could not hash tree root genesis state: %w", err)
	}
	if err := s.cfg.BeaconDB.SaveGenesisData(s.ctx, genesisTrie); err != nil {
		return err
	}
	s.setChainStartDeposits(genesisTrie)
	go slots.CountdownToGenesis(s.ctx, time.Unix(int64(s.cfg.GenesisTime), 0), s.cfg.NumValidators, gRoot)
	return nil
}

// Stop does nothing.
func (_ *Service) Stop() error {
	return nil
}

// Status always returns nil.
func (_ *Service) Status() error {
	return nil
}

// AllDeposits mocks out the deposit cache functionality for interop.
func (_ *Service) AllDeposits(_ context.Context, _ *big.Int) []*qrysmpb.Deposit {
	return []*qrysmpb.Deposit{}
}

// ChainStartExecutionData mocks out the execution chain functionality for interop.
func (_ *Service) ChainStartExecutionData() *qrysmpb.ExecutionData {
	return &qrysmpb.ExecutionData{}
}

// DepositByPubkey mocks out the deposit cache functionality for interop.
func (_ *Service) DepositByPubkey(_ context.Context, _ []byte) (*qrysmpb.Deposit, *big.Int) {
	return &qrysmpb.Deposit{}, nil
}

// DepositsNumberAndRootAtHeight mocks out the deposit cache functionality for interop.
func (_ *Service) DepositsNumberAndRootAtHeight(_ context.Context, _ *big.Int) (uint64, [64]byte) {
	return 0, [64]byte{}
}

// FinalizedDeposits mocks out the deposit cache functionality for interop.
func (_ *Service) FinalizedDeposits(ctx context.Context) (cache.FinalizedDeposits, error) {
	return nil, nil
}

// NonFinalizedDeposits mocks out the deposit cache functionality for interop.
func (_ *Service) NonFinalizedDeposits(_ context.Context, _ int64, _ *big.Int) []*qrysmpb.Deposit {
	return []*qrysmpb.Deposit{}
}

func (s *Service) loadPreloadedGenesis(ctx context.Context, genesisState state.BeaconState, data []byte) error {
	// Always require commitments for a supplied file. LoadGenesis compares
	// existing roots and preserves the head on an identical reimport.
	if err := emission.VerifyCommitments(ctx, genesisState); err != nil {
		return err
	}
	if err := s.cfg.BeaconDB.LoadGenesis(ctx, data); err != nil {
		return err
	}
	s.setChainStartDeposits(genesisState)
	return nil
}

func (s *Service) setChainStartDeposits(genesisState state.BeaconState) {
	s.chainStartDeposits = make([]*qrysmpb.Deposit, genesisState.NumValidators())

	for i := primitives.ValidatorIndex(0); uint64(i) < uint64(genesisState.NumValidators()); i++ {
		pk := genesisState.PubkeyAtIndex(i)
		s.chainStartDeposits[i] = &qrysmpb.Deposit{
			Data: &qrysmpb.Deposit_Data{
				PublicKey: pk[:],
			},
		}
	}
}
