package state_native_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/theQRL/go-bitfield"
	statenative "github.com/theQRL/qrysm/beacon-chain/state/state-native"
	"github.com/theQRL/qrysm/config/features"
	fieldparams "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/blocks"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	enginev1 "github.com/theQRL/qrysm/proto/engine/v1"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	"github.com/theQRL/qrysm/testing/util"
)

func TestSlashingsVectorSSZRoundTrip(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MainnetConfig()
	if fieldparams.Preset == "minimal" {
		cfg = params.MinimalSpecConfig()
	}
	params.OverrideBeaconConfig(cfg)
	require.NoError(t, cfg.ValidateStateLayout())
	st, err := util.NewBeaconStateZond()
	require.NoError(t, err)
	ctx := context.Background()
	before, err := st.HashTreeRoot(ctx)
	require.NoError(t, err)
	slashings := make([]uint64, fieldparams.SlashingsLength)
	slashings[0] = 11
	slashings[len(slashings)/2] = 22
	slashings[len(slashings)-1] = cfg.MaxEffectiveBalance
	require.NoError(t, st.SetSlashings(slashings))

	checkRootsAndEncoding := func() [64]byte {
		t.Helper()
		pb, err := statenative.ProtobufBeaconStateZond(st.ToProto())
		require.NoError(t, err)
		nativeRoot, err := st.HashTreeRoot(ctx)
		require.NoError(t, err)
		generatedRoot, err := pb.HashTreeRoot()
		require.NoError(t, err)
		require.Equal(t, generatedRoot, nativeRoot)
		encoded, err := st.MarshalSSZ()
		require.NoError(t, err)
		generatedEncoding, err := pb.MarshalSSZ()
		require.NoError(t, err)
		require.DeepEqual(t, generatedEncoding, encoded)
		decoded := new(qrysmpb.BeaconStateZond)
		require.NoError(t, decoded.UnmarshalSSZ(encoded))
		require.DeepEqual(t, st.Slashings(), decoded.Slashings)
		decodedRoot, err := decoded.HashTreeRoot()
		require.NoError(t, err)
		require.Equal(t, nativeRoot, decodedRoot)
		return nativeRoot
	}
	after := checkRootsAndEncoding()
	if before == after {
		t.Fatal("updating the slashings vector did not change the cached state root")
	}
	require.NoError(t, st.UpdateSlashingsAtIndex(uint64(len(slashings)-1), cfg.MaxEffectiveBalance+1))
	if checkRootsAndEncoding() == after {
		t.Fatal("updating the last slashings entry did not change the cached state root")
	}

	// Includes the former mainnet length (1024), which the generated encoder
	// and hasher must reject with the new layout.
	for _, size := range []int{0, len(slashings) - 1, len(slashings) + 1, 2 * len(slashings)} {
		t.Run(fmt.Sprintf("reject_length_%d", size), func(t *testing.T) {
			pb, err := statenative.ProtobufBeaconStateZond(st.ToProto())
			require.NoError(t, err)
			pb.Slashings = make([]uint64, size)
			if _, err := pb.MarshalSSZ(); err == nil {
				t.Fatalf("serialized a slashings vector with incorrect length %d", size)
			}
			if _, err := pb.HashTreeRoot(); err == nil {
				t.Fatalf("hashed a slashings vector with incorrect length %d", size)
			}
		})
	}
}

func TestParticipationBitsSSZRoot(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MainnetConfig()
	if fieldparams.Preset == "minimal" {
		cfg = params.MinimalSpecConfig()
	}
	params.OverrideBeaconConfig(cfg)
	ctx := context.Background()

	for _, experimental := range []bool{false, true} {
		t.Run(fmt.Sprintf("experimental=%t", experimental), func(t *testing.T) {
			reset := features.InitWithReset(&features.Flags{EnableExperimentalState: experimental})
			t.Cleanup(reset)
			for _, field := range []string{"previous", "current"} {
				t.Run(field, func(t *testing.T) {
					// Byte lists must keep their packed chunks until merkleization
					// with the list limit, including when they exceed one chunk.
					for _, size := range []int{0, 1, 31, 32, 33, 63, 64, 65, 128, 129} {
						t.Run(fmt.Sprintf("length=%d", size), func(t *testing.T) {
							st, err := util.NewBeaconStateZond()
							require.NoError(t, err)
							// Populate the native cache before updating participation.
							_, err = st.HashTreeRoot(ctx)
							require.NoError(t, err)
							bits := make([]byte, size)
							for i := range bits {
								bits[i] = byte(i%7 + 1)
							}
							if field == "previous" {
								require.NoError(t, st.SetPreviousParticipationBits(bits))
							} else {
								require.NoError(t, st.SetCurrentParticipationBits(bits))
							}
							pb, err := statenative.ProtobufBeaconStateZond(st.ToProto())
							require.NoError(t, err)
							nativeRoot, err := st.HashTreeRoot(ctx)
							require.NoError(t, err)
							generatedRoot, err := pb.HashTreeRoot()
							require.NoError(t, err)
							require.Equal(t, nativeRoot, generatedRoot)
						})
					}
				})
			}
		})
	}
}

func TestComputeFieldRootsWithHasher_Zond(t *testing.T) {
	beaconState, err := util.NewBeaconStateZond(util.FillRootsNaturalOptZond)
	require.NoError(t, err)
	require.NoError(t, beaconState.SetGenesisTime(123))
	require.NoError(t, beaconState.SetGenesisValidatorsRoot(genesisValidatorsRoot()))
	require.NoError(t, beaconState.SetSlot(123))
	require.NoError(t, beaconState.SetFork(fork()))
	require.NoError(t, beaconState.SetLatestBlockHeader(latestBlockHeader()))
	historicalRoots, err := util.PrepareRoots(int(params.BeaconConfig().SlotsPerHistoricalRoot))
	require.NoError(t, err)
	require.NoError(t, beaconState.SetHistoricalRoots(historicalRoots))
	require.NoError(t, beaconState.SetExecutionData(executionData()))
	require.NoError(t, beaconState.SetExecutionDataVotes([]*qrysmpb.ExecutionData{executionData()}))
	require.NoError(t, beaconState.SetExecutionDepositIndex(123))
	require.NoError(t, beaconState.SetValidators([]*qrysmpb.Validator{validator()}))
	require.NoError(t, beaconState.SetBalances([]uint64{1, 2, 3}))
	randaoMixes, err := util.PrepareRoots(int(params.BeaconConfig().EpochsPerHistoricalVector))
	require.NoError(t, err)
	require.NoError(t, beaconState.SetRandaoMixes(randaoMixes))
	require.NoError(t, beaconState.SetSlashings([]uint64{1, 2, 3}))
	require.NoError(t, beaconState.SetPreviousParticipationBits([]byte{1, 2, 3}))
	require.NoError(t, beaconState.SetCurrentParticipationBits([]byte{1, 2, 3}))
	require.NoError(t, beaconState.SetJustificationBits(justificationBits()))
	require.NoError(t, beaconState.SetPreviousJustifiedCheckpoint(checkpoint("previous")))
	require.NoError(t, beaconState.SetCurrentJustifiedCheckpoint(checkpoint("current")))
	require.NoError(t, beaconState.SetFinalizedCheckpoint(checkpoint("finalized")))
	require.NoError(t, beaconState.SetInactivityScores([]uint64{1, 2, 3}))
	require.NoError(t, beaconState.SetCurrentSyncCommittee(syncCommittee("current")))
	require.NoError(t, beaconState.SetNextSyncCommittee(syncCommittee("next")))
	wrappedHeader, err := blocks.WrappedExecutionPayloadHeaderZond(executionPayloadHeaderZond(), 0)
	require.NoError(t, err)
	require.NoError(t, beaconState.SetLatestExecutionPayloadHeader(wrappedHeader))
	beaconState.SetEmissionPool(123, 456)
	beaconState.SetEpochRewardCap(789)
	require.NoError(t, beaconState.SetNextWithdrawalIndex(123))
	require.NoError(t, beaconState.SetNextWithdrawalValidatorIndex(123))
	require.NoError(t, beaconState.AppendHistoricalSummaries(&qrysmpb.HistoricalSummary{
		BlockSummaryRoot: bytesutil.PadTo([]byte("block summary root"), 64),
		StateSummaryRoot: bytesutil.PadTo([]byte("state summary root"), 64),
	}))

	nativeState, ok := beaconState.(*statenative.BeaconState)
	require.Equal(t, true, ok)
	protoState, ok := nativeState.ToProtoUnsafe().(*qrysmpb.BeaconStateZond)
	require.Equal(t, true, ok)
	initState, err := statenative.InitializeFromProtoZond(protoState)
	require.NoError(t, err)
	s, ok := initState.(*statenative.BeaconState)
	require.Equal(t, true, ok)

	root, err := statenative.ComputeFieldRootsWithHasher(context.Background(), s)
	require.NoError(t, err)
	// The expected roots were computed independently of this code, from the
	// SSZ specification with SHA-512 and 64-byte chunks.
	expectedHex := []string{
		"7b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // genesis_time
		"67767200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // genesis_validators_root
		"7b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // slot
		"b7a2c365ac9a891253d063afa516724dbe295d793b1be28427c1d849c8287bf5c334faaa0f703277b044a7e01575ede6d93da2cc530fd3c78ac1d35d6ac423e1", // fork
		"f6ba5805a55b65c0864a7b85347546bb87f73ee9df234caa0ab1d1aabf4adf13c9e5b7c52dc950ebf1200edc8f6c9b1a3e72976105d7f7ec166161d6173c8d82", // latest_block_header
		"dd9e2897d21d42f76e39058979d08f84260be8f7ea30d6903f8d0a91dcdb09b8810f73e5a4e932d1cb63fba2aede1407678cc04d6a183f8274894a6560e26e2f", // block_roots
		"dd9e2897d21d42f76e39058979d08f84260be8f7ea30d6903f8d0a91dcdb09b8810f73e5a4e932d1cb63fba2aede1407678cc04d6a183f8274894a6560e26e2f", // state_roots
		"02fee51b9bea18ca77a28be3ad8c92669dc925d0787852fb51fbd4d4dd7a0a83273ab2db72521722a823602b9c9c1f1b5080410820e9481a29ede8fdda9c2b32", // historical_roots
		"6266918c7e5797807c9b920df98536e96a22fadf07f47b4e5048f3f73358e426e69ed605447442bee3a1c45751a0f63c38b7655befd1462ee0bbd8dc355d29b1", // execution_data
		"dba08bda5f0f1eec086456456d8e28175f170eb3ec75563e46506aa8293c3a10e83aa42f4dddcbe572b025b32860074dfd4f0d9e5cd72875b92ebb2cae26c669", // execution_data_votes
		"7b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // execution_deposit_index
		"b277cffd1dc00d38528e920bcb57fd5efc14b97d86d583ed7e72a1e3b5f32c5ec2e7d0d05d7161bc5bc2cb840a336dfc598c1bc630c714a548d6b95de6eb4fb8", // validators
		"a2334196a9791f6f0e88ad637da9f723733d446b08873e644490147c5dfc800fe69bd5bec917639046fe87f38f4ea51157577830bc3284f9568ed7587cac94e5", // balances
		"51d5c26d8c569d0245dbf9b783b464f0dc0ad77fdb7aa019eae4fe3f3107c2eba792641116baeb5eb2a7d1189877cf228ea5ee9f8e5e56fe2232cd99f196f1cb", // randao_mixes
		"01000000000000000200000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // slashings: the one chunk of the 3 entries set above
		"b27c0e2ca7cf2da1173902eea3d21a8bff25703d1427d5b64409073030344b8284896ca881fe55161620cd24ed47bacfb2d1ea54061e8b45e2ef513ee48c2efe", // previous_epoch_participation
		"b27c0e2ca7cf2da1173902eea3d21a8bff25703d1427d5b64409073030344b8284896ca881fe55161620cd24ed47bacfb2d1ea54061e8b45e2ef513ee48c2efe", // current_epoch_participation
		"02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // justification_bits
		"3d6bb0a4892450f725c0b9dd247b4ebc8d647b1d2c640fe35575b5cae1ddc1226a88f0001cf91f4e966bfebd5ccf7c2d6f975740960a9af05fabdf44d311e8da", // previous_justified_checkpoint
		"394283eab36b5c22e13b22d75653de2958ba2152e3f0c3de80f390af9b9a3c389a24c859b585bf23ccc74b7f4413535f6ad2fcfcd6a6ffa74f182ba1eda56ef2", // current_justified_checkpoint
		"7d980801ae1309474bbc210a99ed51cbf35c627084b3f5dad662d7ba26347a07da80e287cf0db5c2f10449df1d279925dc368a522d4e6d6aa484861d0d44d366", // finalized_checkpoint
		"a2334196a9791f6f0e88ad637da9f723733d446b08873e644490147c5dfc800fe69bd5bec917639046fe87f38f4ea51157577830bc3284f9568ed7587cac94e5", // inactivity_scores
		"3f1c3b62c570b66ee63d733b9bae4f93b042230cb031a83c819679bf3838d215f0b3b321939d0ae6bf28734457de906d1828c13d6dcd8c4c7f9127330c6af9ed", // current_sync_committee
		"14931ec6cd3fc1cc89f81307e1ba8c537d61386845527ef816fad1687e757fd0b5333831edcef76cc421be79a11e8fd375820293867598a7b8b902f4011342ff", // next_sync_committee
		"7b987d7c671cc125de729f8642a80035ac52f484e2892bf6feef665718ade2b0ace6ccf22ec90845e431cb063e16a1f77e60f566aad7d82620ac43a9af40c31c", // latest_execution_payload_header
		"7b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // next_withdrawal_index
		"7b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // next_withdrawal_validator_index
		"0ee5c22dc125d707873b154700715fd1df719292610de917d86b868cb599efdf085d8d1313870cc0366567eefc4c4b7fd9e3296d5a0b0a28934ccfb9f2092a7c", // historical_summaries
		"7b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // emission_remaining
		"c8010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // emission_remainder
		"15030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", // epoch_reward_cap
	}
	expected := make([][]byte, len(expectedHex))
	for i, h := range expectedHex {
		b, err := hex.DecodeString(h)
		require.NoError(t, err)
		expected[i] = b
	}
	assert.DeepEqual(t, expected, root)
}

func genesisValidatorsRoot() []byte {
	gvr := bytesutil.ToBytes64([]byte("gvr"))
	return gvr[:]
}

func fork() *qrysmpb.Fork {
	prev := bytesutil.ToBytes4([]byte("prev"))
	curr := bytesutil.ToBytes4([]byte("curr"))
	return &qrysmpb.Fork{
		PreviousVersion: prev[:],
		CurrentVersion:  curr[:],
		Epoch:           123,
	}
}

func latestBlockHeader() *qrysmpb.BeaconBlockHeader {
	pr := bytesutil.ToBytes64([]byte("parent"))
	sr := bytesutil.ToBytes64([]byte("state"))
	br := bytesutil.ToBytes64([]byte("body"))
	return &qrysmpb.BeaconBlockHeader{
		Slot:          123,
		ProposerIndex: 123,
		ParentRoot:    pr[:],
		StateRoot:     sr[:],
		BodyRoot:      br[:],
	}
}

func executionData() *qrysmpb.ExecutionData {
	dr := bytesutil.ToBytes64([]byte("deposit"))
	bh := bytesutil.ToBytes64([]byte("block"))
	return &qrysmpb.ExecutionData{
		DepositRoot:  dr[:],
		DepositCount: 123,
		BlockHash:    bh[:],
	}
}

func validator() *qrysmpb.Validator {
	pk := bytesutil.ToBytes48([]byte("public"))
	wc := bytesutil.ToBytes64([]byte("withdrawal"))
	return &qrysmpb.Validator{
		PublicKey:                  pk[:],
		WithdrawalRecipient:        wc[:],
		EffectiveBalance:           123,
		Slashed:                    true,
		ActivationEligibilityEpoch: 123,
		ActivationEpoch:            123,
		ExitEpoch:                  123,
		WithdrawableEpoch:          123,
	}
}

func pendingAttestation(prefix string) *qrysmpb.PendingAttestation {
	bbr := bytesutil.ToBytes64([]byte(prefix + "beacon"))
	r := bytesutil.ToBytes64([]byte(prefix + "root"))
	return &qrysmpb.PendingAttestation{
		AggregationBits: bitfield.Bitlist{0x00, 0xFF, 0xFF, 0xFF},
		Data: &qrysmpb.AttestationData{
			Slot:            123,
			CommitteeIndex:  123,
			BeaconBlockRoot: bbr[:],
			Source: &qrysmpb.Checkpoint{
				Epoch: 123,
				Root:  r[:],
			},
			Target: &qrysmpb.Checkpoint{
				Epoch: 123,
				Root:  r[:],
			},
		},
		InclusionDelay: 123,
		ProposerIndex:  123,
	}
}

func justificationBits() bitfield.Bitvector4 {
	v := bitfield.NewBitvector4()
	v.SetBitAt(1, true)
	return v
}

func checkpoint(prefix string) *qrysmpb.Checkpoint {
	r := bytesutil.ToBytes64([]byte(prefix + "root"))
	return &qrysmpb.Checkpoint{
		Epoch: 123,
		Root:  r[:],
	}
}

func syncCommittee(prefix string) *qrysmpb.SyncCommittee {
	pubkeys := make([][]byte, params.BeaconConfig().SyncCommitteeSize)
	for i := range pubkeys {
		key := bytesutil.ToBytes48([]byte(prefix + "pubkey"))
		pubkeys[i] = key[:]
	}
	return &qrysmpb.SyncCommittee{
		Pubkeys: pubkeys,
	}
}

func executionPayloadHeaderZond() *enginev1.ExecutionPayloadHeaderZond {
	ph := bytesutil.ToBytes64([]byte("parent"))
	fr := bytesutil.PadTo([]byte("fee"), fieldparams.FeeRecipientLength)
	sr := bytesutil.PadTo([]byte("state"), fieldparams.ExecutionRootLength)
	rr := bytesutil.PadTo([]byte("receipts"), fieldparams.ExecutionRootLength)
	lb := bytesutil.PadTo([]byte("logs"), 256)
	pr := bytesutil.ToBytes64([]byte("prev"))
	ed := bytesutil.ToBytes32([]byte("extra"))
	bf := bytesutil.ToBytes32([]byte("base"))
	bh := bytesutil.ToBytes64([]byte("block"))
	tr := bytesutil.ToBytes64([]byte("transactions"))
	wr := bytesutil.ToBytes64([]byte("withdrawals"))
	return &enginev1.ExecutionPayloadHeaderZond{
		ParentHash:       ph[:],
		FeeRecipient:     fr,
		StateRoot:        sr,
		ReceiptsRoot:     rr,
		LogsBloom:        lb,
		PrevRandao:       pr[:],
		BlockNumber:      0,
		GasLimit:         0,
		GasUsed:          0,
		Timestamp:        0,
		ExtraData:        ed[:],
		BaseFeePerGas:    bf[:],
		BlockHash:        bh[:],
		TransactionsRoot: tr[:],
		WithdrawalsRoot:  wr[:],
	}
}
