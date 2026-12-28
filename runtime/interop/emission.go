package interop

import (
	"bytes"
	"fmt"
	"math/big"

	"github.com/theQRL/go-qrl/common"
	"github.com/theQRL/go-qrl/core"
	qrlparams "github.com/theQRL/go-qrl/params"
	"github.com/theQRL/qrysm/beacon-chain/core/emission"
	"github.com/theQRL/qrysm/beacon-chain/state"
	"github.com/theQRL/qrysm/config/params"
)

// executionAllocation counts each final allocation once, including sub-shor
// balances. A block header alone cannot supply this information.
func executionAllocation(gen *core.Genesis) (*big.Int, error) {
	if gen == nil || gen.Alloc == nil {
		return nil, fmt.Errorf("missing execution genesis allocation")
	}
	if gen.Timestamp == 0 || gen.Number != 0 {
		return nil, fmt.Errorf("expected execution genesis block zero with a nonzero timestamp")
	}
	if gen.BaseFee == nil || gen.BaseFee.Sign() < 0 || gen.BaseFee.BitLen() > 256 {
		return nil, fmt.Errorf("invalid execution genesis base fee")
	}
	cfg := params.BeaconConfig()
	if err := cfg.ValidateEmission(); err != nil {
		return nil, err
	}
	deposit, err := common.NewAddressFromString(cfg.DepositContractAddress)
	if err != nil {
		return nil, fmt.Errorf("invalid deposit contract address: %w", err)
	}
	contract, ok := gen.Alloc[deposit]
	if !ok || contract.Balance == nil || contract.Balance.Sign() != 0 {
		return nil, fmt.Errorf("expected a zero-balance genesis deposit contract")
	}
	// The storage layout in contracts/deposit/deposit_contract.hyp puts
	// deposit_count immediately after the 32 branch entries.
	if contract.Storage[common.HexToHash512("0x20")] != (common.StorageValue64{}) {
		return nil, fmt.Errorf("premined genesis has pending execution deposits")
	}
	total := new(big.Int)
	for address, account := range gen.Alloc {
		if account.Balance == nil || account.Balance.Sign() < 0 {
			return nil, fmt.Errorf("invalid execution allocation for %s", address)
		}
		total.Add(total, account.Balance)
	}
	limit := new(big.Int).Mul(new(big.Int).SetUint64(cfg.MaxSupply), big.NewInt(qrlparams.Quanta))
	if total.Cmp(limit) > 0 {
		return nil, fmt.Errorf("execution genesis allocation exceeds maximum supply")
	}
	return total, nil
}

// VerifyPreminedGenesis verifies a decoded pair, including any files reused
// by the generator. The execution allocation is checked before ToBlock.
func VerifyPreminedGenesis(st state.ReadOnlyBeaconState, gen *core.Genesis) error {
	allocation, err := executionAllocation(gen)
	if err != nil {
		return err
	}
	if st == nil || st.IsNil() {
		return fmt.Errorf("missing beacon genesis")
	}
	fork := st.Fork()
	if st.Slot() != 0 || fork == nil || !bytes.Equal(fork.CurrentVersion, params.BeaconConfig().GenesisForkVersion) {
		return fmt.Errorf("expected a slot-zero state with the configured genesis fork version")
	}
	header, err := st.LatestExecutionPayloadHeader()
	if err != nil {
		return err
	}
	if header == nil || header.IsNil() {
		return fmt.Errorf("missing genesis execution payload header")
	}
	if st.GenesisTime() != gen.Timestamp || header.Timestamp() != gen.Timestamp {
		return fmt.Errorf("genesis timestamps do not match")
	}
	execution := st.ExecutionData()
	hash := gen.ToBlock().Hash()
	if header.BlockNumber() != 0 || !bytes.Equal(header.BlockHash(), hash[:]) || execution == nil || !bytes.Equal(execution.BlockHash, hash[:]) {
		return fmt.Errorf("execution genesis hash does not match beacon genesis")
	}
	empty, err := emptyDepositRoot()
	if err != nil {
		return err
	}
	if st.ExecutionDepositIndex() != 0 || execution.DepositCount != 0 || !bytes.Equal(execution.DepositRoot, empty[:]) {
		return fmt.Errorf("expected empty deposit tree at premined genesis")
	}
	return emission.VerifyGenesis(st, allocation)
}
