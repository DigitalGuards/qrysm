package node

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	logTest "github.com/sirupsen/logrus/hooks/test"
	"github.com/theQRL/qrysm/beacon-chain/blockchain"
	"github.com/theQRL/qrysm/beacon-chain/builder"
	statefeed "github.com/theQRL/qrysm/beacon-chain/core/feed/state"
	"github.com/theQRL/qrysm/beacon-chain/db"
	"github.com/theQRL/qrysm/beacon-chain/db/kv"
	"github.com/theQRL/qrysm/beacon-chain/execution"
	mockExecution "github.com/theQRL/qrysm/beacon-chain/execution/testing"
	"github.com/theQRL/qrysm/beacon-chain/monitor"
	"github.com/theQRL/qrysm/cmd"
	"github.com/theQRL/qrysm/cmd/beacon-chain/flags"
	"github.com/theQRL/qrysm/config/features"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/runtime"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/urfave/cli/v2"
)

// Ensure BeaconNode implements interfaces.
var _ statefeed.Notifier = (*BeaconNode)(nil)

// Test that beacon chain node can close.
func TestNodeClose_OK(t *testing.T) {
	hook := logTest.NewGlobal()
	tmp := fmt.Sprintf("%s/datadirtest2", t.TempDir())

	app := cli.App{}
	set := flag.NewFlagSet("test", 0)
	set.Bool("test-skip-execution", true, "skip execution dial")
	set.String("datadir", tmp, "node data directory")
	set.String("p2p-encoding", "ssz", "p2p encoding scheme")
	set.Bool("demo-config", true, "demo configuration")
	set.String("deposit-contract", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "deposit contract address")
	set.String("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A", "fee recipient")
	require.NoError(t, set.Set("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A"))
	cmd.ValidatorMonitorIndicesFlag.Value = &cli.IntSlice{}
	cmd.ValidatorMonitorIndicesFlag.Value.SetInt(1)
	ctx := cli.NewContext(&app, set, nil)

	node, err := New(ctx, nil)
	require.NoError(t, err)

	node.Close()

	require.LogsContain(t, hook, "Stopping beacon node")
}

func TestNodeStart_Ok(t *testing.T) {
	hook := logTest.NewGlobal()
	app := cli.App{}
	tmp := fmt.Sprintf("%s/datadirtest2", t.TempDir())
	set := flag.NewFlagSet("test", 0)
	set.String("datadir", tmp, "node data directory")
	set.String("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A", "fee recipient")
	require.NoError(t, set.Set("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A"))

	ctx := cli.NewContext(&app, set, nil)
	node, err := New(ctx, nil, WithBlockchainFlagOptions([]blockchain.Option{}),
		WithBuilderFlagOptions([]builder.Option{}),
		WithExecutionChainOptions([]execution.Option{}))
	require.NoError(t, err)
	node.services = &runtime.ServiceRegistry{}
	go func() {
		node.Start()
	}()
	time.Sleep(3 * time.Second)
	node.Close()
	require.LogsContain(t, hook, "Starting beacon node")

}

func TestNodeStart_Ok_registerDeterministicGenesisService(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	hook := logTest.NewGlobal()
	app := cli.App{}
	tmp := fmt.Sprintf("%s/datadirtest2", t.TempDir())
	set := flag.NewFlagSet("test", 0)
	set.String("datadir", tmp, "node data directory")
	set.Uint64(flags.InteropNumValidatorsFlag.Name, 0, "")
	require.NoError(t, set.Set(flags.InteropNumValidatorsFlag.Name, "1"))
	set.String("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A", "fee recipient")
	require.NoError(t, set.Set("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A"))
	ctx := cli.NewContext(&app, set, nil)
	node, err := New(ctx, nil, WithBlockchainFlagOptions([]blockchain.Option{}),
		WithBuilderFlagOptions([]builder.Option{}),
		WithExecutionChainOptions([]execution.Option{}))
	require.NoError(t, err)
	require.Equal(t, params.InteropName, params.BeaconConfig().ConfigName)
	st, err := node.db.GenesisState(t.Context())
	require.NoError(t, err)
	require.NotNil(t, st)
	require.Equal(t, 1, st.NumValidators())
	require.NoError(t, node.db.EnsureEmbeddedGenesis(t.Context()))
	node.services = &runtime.ServiceRegistry{}
	go func() {
		node.Start()
	}()
	time.Sleep(3 * time.Second)
	node.Close()
	require.LogsContain(t, hook, "Starting beacon node")
}

// TestClearDB tests clearing the database
func TestClearDB(t *testing.T) {
	hook := logTest.NewGlobal()
	srv, endpoint, err := mockExecution.SetupRPCServer()
	require.NoError(t, err)
	t.Cleanup(func() {
		srv.Stop()
	})

	tmp := filepath.Join(t.TempDir(), "datadirtest")

	app := cli.App{}
	set := flag.NewFlagSet("test", 0)
	set.String("datadir", tmp, "node data directory")
	set.Bool(cmd.ForceClearDB.Name, true, "force clear db")
	set.String("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A", "fee recipient")
	require.NoError(t, set.Set("suggested-fee-recipient", "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A"))
	cliCtx := cli.NewContext(&app, set, nil)
	node, err := New(cliCtx, nil, WithExecutionChainOptions([]execution.Option{
		execution.WithHttpEndpoint(endpoint),
	}))
	require.NoError(t, err)
	// Release the database: bolt registers a process-wide metrics collector
	// per open store, so a leaked handle breaks later tests that open one.
	t.Cleanup(func() {
		require.NoError(t, node.db.Close())
	})

	require.LogsContain(t, hook, "Removing database")
}

func TestMonitor_RegisteredCorrectly(t *testing.T) {
	app := cli.App{}
	set := flag.NewFlagSet("test", 0)
	require.NoError(t, cmd.ValidatorMonitorIndicesFlag.Apply(set))
	cliCtx := cli.NewContext(&app, set, nil)
	require.NoError(t, cliCtx.Set(cmd.ValidatorMonitorIndicesFlag.Name, "1,2"))
	n := &BeaconNode{ctx: context.Background(), cliCtx: cliCtx, services: runtime.NewServiceRegistry()}
	require.NoError(t, n.services.RegisterService(&blockchain.Service{}))
	require.NoError(t, n.registerValidatorMonitorService(make(chan struct{})))

	var mService *monitor.Service
	require.NoError(t, n.services.FetchService(&mService))
	require.Equal(t, true, mService.TrackedValidators[1])
	require.Equal(t, true, mService.TrackedValidators[2])
	require.Equal(t, false, mService.TrackedValidators[100])
}

func Test_hasNetworkFlag(t *testing.T) {
	tests := []struct {
		name         string
		networkName  string
		networkValue string
		want         bool
	}{
		{
			name:         "Mainnet",
			networkName:  features.Mainnet.Name,
			networkValue: "mainnet",
			want:         true,
		},
		{
			name:         "No network flag",
			networkName:  "",
			networkValue: "",
			want:         false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := flag.NewFlagSet("test", 0)
			set.String(tt.networkName, tt.networkValue, tt.name)

			cliCtx := cli.NewContext(&cli.App{}, set, nil)
			err := cliCtx.Set(tt.networkName, tt.networkValue)
			require.NoError(t, err)

			if got := hasNetworkFlag(cliCtx); got != tt.want {
				t.Errorf("hasNetworkFlag() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseIPNetStrings(t *testing.T) {
	tests := []struct {
		name      string
		whitelist []string
		wantCount int
		wantError string
	}{
		{name: "empty whitelist", whitelist: []string{}, wantCount: 0},
		{name: "single IP whitelist", whitelist: []string{"192.168.1.1/32"}, wantCount: 1},
		{name: "multiple ranges", whitelist: []string{"192.168.1.0/24", "10.0.0.0/8", "34.42.19.170/32"}, wantCount: 3},
		{name: "invalid CIDR returns error", whitelist: []string{"192.168.1.0/24", "invalid-cidr", "10.0.0.0/8"}, wantCount: 0, wantError: "invalid CIDR address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := parseIPNetStrings(tt.whitelist)
			require.Equal(t, tt.wantCount, len(result))
			if len(tt.wantError) == 0 {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, tt.wantError, err)
			}
		})
	}
}

// TestStartDB_ClosesDatabaseOnFailure checks that a database opened by
// startDB is closed again when startup fails after the open: otherwise the
// bolt file stays locked (and the handle leaks) until the process exits, and
// a subsequent open of the same data directory times out on the lock.
func TestStartDB_ClosesDatabaseOnFailure(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	app := cli.App{}
	set := flag.NewFlagSet("test", 0)
	set.String(cmd.DataDirFlag.Name, tmp, "node data directory")
	cliCtx := cli.NewContext(&app, set, nil)

	const contractA = "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89A"
	const contractB = "Q00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006e35733c5af9B61374A128e6F85f553aF09ff89B"

	// A first start records contract A in the database.
	first := &BeaconNode{ctx: ctx, cliCtx: cliCtx}
	require.NoError(t, first.startDB(cliCtx, contractA))
	require.NoError(t, first.db.Close())

	// Starting again with a different contract fails after the database was
	// opened; the handle must not be kept.
	second := &BeaconNode{ctx: ctx, cliCtx: cliCtx}
	err := second.startDB(cliCtx, contractB)
	require.ErrorContains(t, "database contract is", err)
	require.Equal(t, true, second.db == nil, "failed startDB left a database handle on the node")

	// The data directory can be opened again without waiting on the bolt lock.
	d, err := db.NewDB(ctx, filepath.Join(tmp, kv.BeaconNodeDbDirName))
	require.NoError(t, err, "database was still locked after a failed startDB")
	require.NoError(t, d.Close())
}

func TestStartDB_ClosesDatabaseOnInteropMismatch(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	params.OverrideBeaconConfig(params.InteropConfig().Copy())
	dir := t.TempDir()
	open := func(validators uint64) (*BeaconNode, error) {
		set := flag.NewFlagSet("test", flag.ContinueOnError)
		set.String(cmd.DataDirFlag.Name, dir, "")
		set.Uint64(flags.InteropNumValidatorsFlag.Name, validators, "")
		cliCtx := cli.NewContext(&cli.App{}, set, nil)
		n := &BeaconNode{ctx: t.Context(), cliCtx: cliCtx, services: runtime.NewServiceRegistry()}
		return n, n.startDB(cliCtx, params.BeaconConfig().DepositContractAddress)
	}
	first, err := open(1)
	require.NoError(t, err)
	require.NoError(t, first.db.Close())
	failed, err := open(2)
	require.ErrorContains(t, "does not match interop", err)
	require.Equal(t, true, failed.db == nil)
	reopened, err := open(1)
	require.NoError(t, err)
	require.NoError(t, reopened.db.Close())
}
