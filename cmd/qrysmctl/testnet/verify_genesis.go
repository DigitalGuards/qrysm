package testnet

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	"github.com/theQRL/go-qrl/core"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/state"
	statenative "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/io/file"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/runtime/interop"
	"github.com/urfave/cli/v2"
)

var verifyGenesisCmd = &cli.Command{
	Name:  "verify-genesis",
	Usage: "Verify the execution and beacon genesis files and their combined supply",
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "chain-config-file", Usage: "Path to chain configuration YAML"},
		&cli.StringFlag{Name: "gqrl-genesis-json-in", Required: true, Usage: "Path to execution genesis JSON"},
		&cli.StringFlag{Name: "genesis-ssz", Required: true, Usage: "Path to beacon genesis SSZ"},
		&cli.StringFlag{Name: "expected-opening-supply", Usage: "Expected combined supply in planck (decimal)"},
		&cli.StringFlag{Name: "output-commitments", Usage: "Write the verified chain configuration fields to this YAML file"},
	},
	Action: func(c *cli.Context) error {
		if path := c.String("chain-config-file"); path != "" {
			if err := params.LoadChainConfigFile(path, nil); err != nil {
				return err
			}
		}
		return verifyGenesisFiles(c.Context, c.String("gqrl-genesis-json-in"), c.String("genesis-ssz"), c.String("expected-opening-supply"), c.String("output-commitments"))
	},
}

func readExecutionGenesis(path string) (*core.Genesis, error) {
	data, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, err
	}
	gen := new(core.Genesis)
	if err := json.Unmarshal(data, gen); err != nil {
		return nil, err
	}
	if gen.BaseFee == nil {
		return nil, fmt.Errorf("baseFeePerGas must be set in %s", path)
	}
	if gen.Timestamp == 0 {
		return nil, fmt.Errorf("execution genesis timestamp must be nonzero in %s", path)
	}
	return gen, nil
}

// Check the exact opening supply only after initializing or verifying the
// pool from both allocations. Existing commitments may never be overwritten
// by verifying a different pair.
func checkOpeningSupply(ctx context.Context, st state.BeaconState, expected string) (*big.Int, error) {
	pool, err := emission.NewPool(st)
	if err != nil {
		return nil, err
	}
	opening := pool.AccountedSupply()
	if expected != "" {
		want, ok := new(big.Int).SetString(expected, 10)
		if !ok || want.Cmp(opening) != 0 {
			return nil, fmt.Errorf("expected opening supply %q, got %s planck", expected, opening)
		}
	}
	cfg := params.BeaconConfig()
	if cfg.GenesisSupplyPlanck != "" || cfg.ExecutionGenesisHash != "" || cfg.BeaconGenesisRoot != "" {
		if err := emission.VerifyCommitments(ctx, st); err != nil {
			return nil, err
		}
	}
	return opening, nil
}

func verifyGenesisFiles(ctx context.Context, executionPath, beaconPath, expected, output string) error {
	gen, err := readExecutionGenesis(executionPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(beaconPath) // #nosec G304
	if err != nil {
		return err
	}
	pb := new(qrysmpb.BeaconStateZond)
	if err := pb.UnmarshalSSZ(data); err != nil {
		return err
	}
	st, err := statenative.InitializeFromProtoUnsafeZond(pb)
	if err != nil {
		return err
	}
	if err := interop.VerifyPreminedGenesis(st, gen); err != nil {
		return err
	}
	supply, err := checkOpeningSupply(ctx, st, expected)
	if err != nil {
		return err
	}
	root, err := st.HashTreeRoot(ctx)
	if err != nil {
		return err
	}
	hash := pb.LatestExecutionPayloadHeader.BlockHash
	commitments := fmt.Sprintf("GENESIS_SUPPLY_PLANCK: %q\nEXECUTION_GENESIS_HASH: \"%#x\"\nBEACON_GENESIS_ROOT: \"%#x\"\n", supply.String(), hash, root)
	if output != "" {
		if err := file.WriteFile(output, []byte(commitments)); err != nil {
			return err
		}
	}
	log.Infof("Verified genesis pair\n%s", commitments)
	return nil
}
