package blocks_test

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/theQRL/qrysm/beacon-chain/core/blocks"
	"github.com/theQRL/qrysm/beacon-chain/core/helpers"
	"github.com/theQRL/qrysm/beacon-chain/core/time"
	"github.com/theQRL/qrysm/beacon-chain/state"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	consensusblocks "github.com/theQRL/qrysm/consensus-types/blocks"
	"github.com/theQRL/qrysm/consensus-types/interfaces"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	"github.com/theQRL/qrysm/encoding/ssz"
	enginev1 "github.com/theQRL/qrysm/proto/engine/v1"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
	"github.com/theQRL/qrysm/time/slots"
)

func Test_IsExecutionBlock(t *testing.T) {
	tests := []struct {
		name    string
		payload *enginev1.ExecutionPayloadZond
		want    bool
	}{
		{
			name:    "empty payload",
			payload: emptyPayloadZond(),
			want:    false,
		},
		{
			name: "non-empty payload",
			payload: func() *enginev1.ExecutionPayloadZond {
				p := emptyPayloadZond()
				p.ParentHash = bytesutil.PadTo([]byte{'a'}, fieldparams.ExecutionBlockHashLength)
				return p
			}(),
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blk := util.NewBeaconBlockZond()
			blk.Block.Body.ExecutionPayload = tt.payload
			wrappedBlock, err := consensusblocks.NewBeaconBlock(blk.Block)
			require.NoError(t, err)
			got, err := blocks.IsExecutionBlock(wrappedBlock.Body())
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func Test_IsExecutionBlockZond(t *testing.T) {
	blk := util.NewBeaconBlockZond()
	blk.Block.Body.ExecutionPayload = emptyPayloadZond()
	wrappedBlock, err := consensusblocks.NewBeaconBlock(blk.Block)
	require.NoError(t, err)
	got, err := blocks.IsExecutionBlock(wrappedBlock.Body())
	require.NoError(t, err)
	require.Equal(t, false, got)
}

func Test_IsExecutionEnabled(t *testing.T) {
	tests := []struct {
		name        string
		payload     *enginev1.ExecutionPayloadZond
		header      interfaces.ExecutionData
		useAltairSt bool
		want        bool
	}{
		{
			name:    "use older than bellatrix state",
			payload: emptyPayloadZond(),
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				return h
			}(),
			useAltairSt: true,
			want:        false,
		},
		{
			name:    "empty header, empty payload",
			payload: emptyPayloadZond(),
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				return h
			}(),
			want: false,
		},
		{
			name:    "non-empty header, empty payload",
			payload: emptyPayloadZond(),
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = bytesutil.PadTo([]byte{'a'}, fieldparams.ExecutionBlockHashLength)
				return h
			}(),
			want: true,
		},
		{
			name: "empty header, non-empty payload",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				return h
			}(),
			payload: func() *enginev1.ExecutionPayloadZond {
				p := emptyPayloadZond()
				p.Timestamp = 1
				return p
			}(),
			want: true,
		},
		{
			name: "non-empty header, non-empty payload",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = bytesutil.PadTo([]byte{'a'}, fieldparams.ExecutionBlockHashLength)
				return h
			}(),
			payload: func() *enginev1.ExecutionPayloadZond {
				p := emptyPayloadZond()
				p.Timestamp = 1
				return p
			}(),
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, _ := util.DeterministicGenesisStateZond(t, 1)
			require.NoError(t, st.SetLatestExecutionPayloadHeader(tt.header))
			blk := util.NewBeaconBlockZond()
			blk.Block.Body.ExecutionPayload = tt.payload
			body, err := consensusblocks.NewBeaconBlockBody(blk.Block.Body)
			require.NoError(t, err)
			if tt.useAltairSt {
				st, _ = util.DeterministicGenesisStateZond(t, 1)
			}
			got, err := blocks.IsExecutionEnabled(st, body)
			require.NoError(t, err)
			if got != tt.want {
				t.Errorf("IsExecutionEnabled() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_IsExecutionEnabledUsingHeader(t *testing.T) {
	tests := []struct {
		name    string
		payload *enginev1.ExecutionPayloadZond
		header  interfaces.ExecutionData
		want    bool
	}{
		{
			name:    "empty header, empty payload",
			payload: emptyPayloadZond(),
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				return h
			}(),
			want: false,
		},
		{
			name:    "non-empty header, empty payload",
			payload: emptyPayloadZond(),
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = bytesutil.PadTo([]byte{'a'}, fieldparams.ExecutionBlockHashLength)
				return h
			}(),
			want: true,
		},
		{
			name: "empty header, non-empty payload",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				return h
			}(),
			payload: func() *enginev1.ExecutionPayloadZond {
				p := emptyPayloadZond()
				p.Timestamp = 1
				return p
			}(),
			want: true,
		},
		{
			name: "non-empty header, non-empty payload",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = bytesutil.PadTo([]byte{'a'}, fieldparams.ExecutionBlockHashLength)
				return h
			}(),
			payload: func() *enginev1.ExecutionPayloadZond {
				p := emptyPayloadZond()
				p.Timestamp = 1
				return p
			}(),
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blk := util.NewBeaconBlockZond()
			blk.Block.Body.ExecutionPayload = tt.payload
			body, err := consensusblocks.NewBeaconBlockBody(blk.Block.Body)
			require.NoError(t, err)
			got, err := blocks.IsExecutionEnabledUsingHeader(tt.header, body)
			require.NoError(t, err)
			if got != tt.want {
				t.Errorf("IsExecutionEnabled() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_ValidatePayload(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 1)
	random, err := helpers.RandaoMix(st, time.CurrentEpoch(st))
	require.NoError(t, err)
	ts, err := slots.ToTime(st.GenesisTime(), st.Slot())
	require.NoError(t, err)
	tests := []struct {
		name    string
		payload *enginev1.ExecutionPayloadZond
		err     error
	}{
		{
			name: "validate passes",
			payload: func() *enginev1.ExecutionPayloadZond {
				h := emptyPayloadZond()
				h.PrevRandao = random
				h.Timestamp = uint64(ts.Unix())
				return h
			}(), err: nil,
		},
		{
			name:    "incorrect prev randao",
			payload: emptyPayloadZond(),
			err:     blocks.ErrInvalidPayloadPrevRandao,
		},
		{
			name: "incorrect timestamp",
			payload: func() *enginev1.ExecutionPayloadZond {
				h := emptyPayloadZond()
				h.PrevRandao = random
				h.Timestamp = 1
				return h
			}(),
			err: blocks.ErrInvalidPayloadTimeStamp,
		},
		{
			name: "incorrect parent hash",
			payload: func() *enginev1.ExecutionPayloadZond {
				h := emptyPayloadZond()
				h.ParentHash = bytesutil.PadTo([]byte{'b'}, fieldparams.ExecutionBlockHashLength)
				h.PrevRandao = random
				h.Timestamp = uint64(ts.Unix())
				return h
			}(),
			err: blocks.ErrInvalidPayloadBlockHash,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrappedPayload, err := consensusblocks.WrappedExecutionPayloadZond(tt.payload, 0)
			require.NoError(t, err)
			err = blocks.ValidatePayload(st, wrappedPayload)
			if err != nil {
				require.Equal(t, tt.err.Error(), err.Error())
			} else {
				require.Equal(t, tt.err, err)
			}
		})
	}
}

func Test_ProcessPayload(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 1)
	random, err := helpers.RandaoMix(st, time.CurrentEpoch(st))
	require.NoError(t, err)
	ts, err := slots.ToTime(st.GenesisTime(), st.Slot())
	require.NoError(t, err)
	tests := []struct {
		name    string
		payload *enginev1.ExecutionPayloadZond
		err     error
	}{
		{
			name: "process passes",
			payload: func() *enginev1.ExecutionPayloadZond {
				h := emptyPayloadZond()
				h.PrevRandao = random
				h.Timestamp = uint64(ts.Unix())
				return h
			}(), err: nil,
		},
		{
			name:    "incorrect prev randao",
			payload: emptyPayloadZond(),
			err:     blocks.ErrInvalidPayloadPrevRandao,
		},
		{
			name: "incorrect timestamp",
			payload: func() *enginev1.ExecutionPayloadZond {
				h := emptyPayloadZond()
				h.PrevRandao = random
				h.Timestamp = 1
				return h
			}(),
			err: blocks.ErrInvalidPayloadTimeStamp,
		},
		{
			name: "incorrect parent hash",
			payload: func() *enginev1.ExecutionPayloadZond {
				h := emptyPayloadZond()
				h.ParentHash = bytesutil.PadTo([]byte{'b'}, fieldparams.ExecutionBlockHashLength)
				h.PrevRandao = random
				h.Timestamp = uint64(ts.Unix())
				return h
			}(),
			err: blocks.ErrInvalidPayloadBlockHash,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrappedPayload, err := consensusblocks.WrappedExecutionPayloadZond(tt.payload, 0)
			require.NoError(t, err)
			st, err := blocks.ProcessPayload(st, wrappedPayload)
			if err != nil {
				require.Equal(t, tt.err.Error(), err.Error())
			} else {
				require.Equal(t, tt.err, err)
				want, err := consensusblocks.PayloadToHeaderZond(wrappedPayload)
				require.Equal(t, tt.err, err)
				h, err := st.LatestExecutionPayloadHeader()
				require.NoError(t, err)
				got, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				require.DeepSSZEqual(t, want, got)
			}
		})
	}
}

func Test_ProcessPayloadZond(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 1)
	header, err := emptyPayloadHeaderZond()
	require.NoError(t, err)
	require.NoError(t, st.SetLatestExecutionPayloadHeader(header))
	payload := emptyPayloadZond()
	random, err := helpers.RandaoMix(st, time.CurrentEpoch(st))
	require.NoError(t, err)
	payload.PrevRandao = random
	wrapped, err := consensusblocks.WrappedExecutionPayloadZond(payload, 0)
	require.NoError(t, err)
	_, err = blocks.ProcessPayload(st, wrapped)
	require.NoError(t, err)
}

func Test_ProcessPayloadHeader(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 1)
	random, err := helpers.RandaoMix(st, time.CurrentEpoch(st))
	require.NoError(t, err)
	ts, err := slots.ToTime(st.GenesisTime(), st.Slot())
	require.NoError(t, err)
	wrappedHeader, err := consensusblocks.WrappedExecutionPayloadHeaderZond(&enginev1.ExecutionPayloadHeaderZond{BlockHash: []byte{'a'}}, 0)
	require.NoError(t, err)
	require.NoError(t, st.SetLatestExecutionPayloadHeader(wrappedHeader))
	wdRoot, err := hex.DecodeString("fc124936a43fa36863c46ceecf4442ad9e26b53e71e8f13f7ed9c0f04e411a93520f2a26cbf2cbfb01371b9b0ca4b94d755f5c7d7594c52b49bebaef43d08da5")
	require.NoError(t, err)
	tests := []struct {
		name   string
		header interfaces.ExecutionData
		err    error
	}{
		{
			name: "process passes",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = []byte{'a'}
				p.PrevRandao = random
				p.Timestamp = uint64(ts.Unix())
				p.WithdrawalsRoot = wdRoot
				return h
			}(), err: nil,
		},
		{
			name: "incorrect prev randao",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.WithdrawalsRoot = wdRoot
				return h
			}(),
			err: blocks.ErrInvalidPayloadPrevRandao,
		},
		{
			name: "incorrect timestamp",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.PrevRandao = random
				p.Timestamp = 1
				p.WithdrawalsRoot = wdRoot
				return h
			}(),
			err: blocks.ErrInvalidPayloadTimeStamp,
		},
		{
			name: "incorrect parent hash",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = bytesutil.PadTo([]byte{'b'}, fieldparams.ExecutionBlockHashLength)
				p.PrevRandao = random
				p.Timestamp = uint64(ts.Unix())
				p.WithdrawalsRoot = wdRoot
				return h
			}(),
			err: blocks.ErrInvalidPayloadBlockHash,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := blocks.ProcessPayloadHeader(st, tt.header)
			if err != nil {
				require.Equal(t, tt.err.Error(), err.Error())
			} else {
				require.Equal(t, tt.err, err)
				want, ok := tt.header.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				h, err := st.LatestExecutionPayloadHeader()
				require.NoError(t, err)
				got, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				require.DeepSSZEqual(t, want, got)
			}
		})
	}
}

func Test_ValidatePayloadHeader(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 1)
	random, err := helpers.RandaoMix(st, time.CurrentEpoch(st))
	require.NoError(t, err)
	ts, err := slots.ToTime(st.GenesisTime(), st.Slot())
	require.NoError(t, err)
	tests := []struct {
		name   string
		header interfaces.ExecutionData
		err    error
	}{
		{
			name: "process passes",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.PrevRandao = random
				p.Timestamp = uint64(ts.Unix())
				return h
			}(), err: nil,
		},
		{
			name: "incorrect prev randao",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				return h
			}(),
			err: blocks.ErrInvalidPayloadPrevRandao,
		},
		{
			name: "incorrect timestamp",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.PrevRandao = random
				p.Timestamp = 1
				return h
			}(),
			err: blocks.ErrInvalidPayloadTimeStamp,
		},
		{
			name: "incorrect parent hash",
			header: func() interfaces.ExecutionData {
				h, err := emptyPayloadHeaderZond()
				require.NoError(t, err)
				p, ok := h.Proto().(*enginev1.ExecutionPayloadHeaderZond)
				require.Equal(t, true, ok)
				p.ParentHash = bytesutil.PadTo([]byte{'b'}, fieldparams.ExecutionBlockHashLength)
				p.PrevRandao = random
				p.Timestamp = uint64(ts.Unix())
				return h
			}(),
			err: blocks.ErrInvalidPayloadBlockHash,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err = blocks.ValidatePayloadHeader(st, tt.header)
			require.Equal(t, tt.err, err)
		})
	}
}

func Test_PayloadToHeader(t *testing.T) {
	p := emptyPayloadZond()
	wrappedPayload, err := consensusblocks.WrappedExecutionPayloadZond(p, 0)
	require.NoError(t, err)
	h, err := consensusblocks.PayloadToHeaderZond(wrappedPayload)
	require.NoError(t, err)
	txRoot, err := ssz.TransactionsRoot(p.Transactions)
	require.NoError(t, err)
	require.DeepSSZEqual(t, txRoot, bytesutil.ToBytes64(h.TransactionsRoot))

	// Verify copy works
	b := []byte{'a'}
	p.ParentHash = b
	p.FeeRecipient = b
	p.StateRoot = b
	p.ReceiptsRoot = b
	p.LogsBloom = b
	p.PrevRandao = b
	p.ExtraData = b
	p.BaseFeePerGas = b
	p.BlockHash = b
	p.BlockNumber = 1
	p.GasUsed = 1
	p.GasLimit = 1
	p.Timestamp = 1

	require.DeepSSZEqual(t, h.ParentHash, make([]byte, fieldparams.ExecutionBlockHashLength))
	require.DeepSSZEqual(t, h.FeeRecipient, make([]byte, fieldparams.FeeRecipientLength))
	require.DeepSSZEqual(t, h.StateRoot, make([]byte, fieldparams.ExecutionRootLength))
	require.DeepSSZEqual(t, h.ReceiptsRoot, make([]byte, fieldparams.ExecutionRootLength))
	require.DeepSSZEqual(t, h.LogsBloom, make([]byte, fieldparams.LogsBloomLength))
	require.DeepSSZEqual(t, h.PrevRandao, make([]byte, fieldparams.RandaoMixLength))
	require.DeepSSZEqual(t, h.ExtraData, make([]byte, 0))
	require.DeepSSZEqual(t, h.BaseFeePerGas, make([]byte, fieldparams.Uint256Length))
	require.DeepSSZEqual(t, h.BlockHash, make([]byte, fieldparams.ExecutionBlockHashLength))
	require.Equal(t, h.BlockNumber, uint64(0))
	require.Equal(t, h.GasUsed, uint64(0))
	require.Equal(t, h.GasLimit, uint64(0))
	require.Equal(t, h.Timestamp, uint64(0))
}

func emptyPayloadHeaderZond() (interfaces.ExecutionData, error) {
	return consensusblocks.WrappedExecutionPayloadHeaderZond(&enginev1.ExecutionPayloadHeaderZond{
		ParentHash:       make([]byte, fieldparams.ExecutionBlockHashLength),
		FeeRecipient:     make([]byte, fieldparams.FeeRecipientLength),
		StateRoot:        make([]byte, fieldparams.ExecutionRootLength),
		ReceiptsRoot:     make([]byte, fieldparams.ExecutionRootLength),
		LogsBloom:        make([]byte, fieldparams.LogsBloomLength),
		PrevRandao:       make([]byte, fieldparams.RandaoMixLength),
		BaseFeePerGas:    make([]byte, fieldparams.Uint256Length),
		BlockHash:        make([]byte, fieldparams.ExecutionBlockHashLength),
		TransactionsRoot: make([]byte, fieldparams.RootLength),
		WithdrawalsRoot:  make([]byte, fieldparams.RootLength),
		ExtraData:        make([]byte, 0),
	}, 0)
}

func emptyPayloadZond() *enginev1.ExecutionPayloadZond {
	return &enginev1.ExecutionPayloadZond{
		ParentHash:    make([]byte, fieldparams.ExecutionBlockHashLength),
		FeeRecipient:  make([]byte, fieldparams.FeeRecipientLength),
		StateRoot:     make([]byte, fieldparams.ExecutionRootLength),
		ReceiptsRoot:  make([]byte, fieldparams.ExecutionRootLength),
		LogsBloom:     make([]byte, fieldparams.LogsBloomLength),
		PrevRandao:    make([]byte, fieldparams.RandaoMixLength),
		BaseFeePerGas: make([]byte, fieldparams.Uint256Length),
		BlockHash:     make([]byte, fieldparams.ExecutionBlockHashLength),
		Transactions:  make([][]byte, 0),
		Withdrawals:   make([]*enginev1.Withdrawal, 0),
		ExtraData:     make([]byte, 0),
	}
}

func TestPayloadBurn(t *testing.T) {
	st, _ := util.DeterministicGenesisStateZond(t, 1)
	st.SetEmissionPool(0, 999950000)
	payload := emptyPayloadZond()
	var err error
	payload.PrevRandao, err = helpers.RandaoMix(st, time.CurrentEpoch(st))
	require.NoError(t, err)
	payload.Timestamp = st.GenesisTime()
	payload.GasUsed = 100000
	binary.LittleEndian.PutUint64(payload.BaseFeePerGas, 1000000001)
	full, err := consensusblocks.WrappedExecutionPayloadZond(payload, 0)
	require.NoError(t, err)
	header, err := consensusblocks.PayloadToHeaderZond(full)
	require.NoError(t, err)
	blinded, err := consensusblocks.WrappedExecutionPayloadHeaderZond(header, 0)
	require.NoError(t, err)
	a, err := blocks.ProcessPayload(st.Copy(), full)
	require.NoError(t, err)
	b, err := blocks.ProcessPayloadHeader(st.Copy(), blinded)
	require.NoError(t, err)
	for _, result := range []state.BeaconState{a, b} {
		require.Equal(t, uint64(100001), result.EmissionRemaining())
		require.Equal(t, uint64(50000), result.EmissionRemainder())
		require.Equal(t, st.EpochRewardCap(), result.EpochRewardCap())
	}
	require.Equal(t, uint64(0), st.EmissionRemaining())
	st.SetEmissionPool(105_000_000_000_000_000, 0)
	before, err := st.HashTreeRoot(t.Context())
	require.NoError(t, err)
	_, err = blocks.ProcessPayload(st, full)
	require.ErrorContains(t, "exceeds maximum supply", err)
	after, err := st.HashTreeRoot(t.Context())
	require.NoError(t, err)
	require.Equal(t, before, after)
}
