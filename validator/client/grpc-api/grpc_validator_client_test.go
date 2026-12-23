package grpc_api

import (
	"context"
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/theQRL/qrysm/beacon-chain/core/signing"
	field_params "github.com/theQRL/qrysm/config/fieldparams"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/testing/assert"
	mock2 "github.com/theQRL/qrysm/testing/mock"
	"github.com/theQRL/qrysm/testing/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestWaitForChainStart_StreamSetupFails(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	beaconNodeValidatorClient := mock2.NewMockBeaconNodeValidatorClient(ctrl)
	beaconNodeValidatorClient.EXPECT().WaitForChainStart(
		gomock.Any(),
		gomock.Any(),
	).Return(nil, errors.New("failed stream"))

	validatorClient := &grpcValidatorClient{beaconNodeValidatorClient: beaconNodeValidatorClient}
	_, err := validatorClient.WaitForChainStart(context.Background(), &emptypb.Empty{})
	want := "could not setup beacon chain ChainStart streaming client"
	assert.ErrorContains(t, want, err)
}

func TestDomainData(t *testing.T) {
	cfg := params.BeaconConfig()
	gvr := bytesutil.PadTo([]byte("genesis-validators-root"), field_params.RootLength)

	newClient := func(t *testing.T, nodeClient qrysmpb.NodeClient) *grpcValidatorClient {
		// No expectation is set on the beacon node validator client: any call to the
		// DomainData RPC fails the test.
		return &grpcValidatorClient{
			beaconNodeValidatorClient: mock2.NewMockBeaconNodeValidatorClient(gomock.NewController(t)),
			nodeClient:                nodeClient,
		}
	}

	t.Run("computes the domain locally and caches genesis", func(t *testing.T) {
		nodeClient := mock2.NewMockNodeClient(gomock.NewController(t))
		nodeClient.EXPECT().GetGenesis(gomock.Any(), gomock.Any()).Return(&qrysmpb.Genesis{
			GenesisValidatorsRoot: gvr,
		}, nil).Times(1)
		client := newClient(t, nodeClient)

		for _, domainType := range [][4]byte{cfg.DomainSyncCommittee, cfg.DomainBeaconProposer} {
			resp, err := client.DomainData(context.Background(), &qrysmpb.DomainRequest{Epoch: 3, Domain: domainType[:]})
			require.NoError(t, err)

			want, err := signing.ComputeDomain(domainType, cfg.GenesisForkVersion, gvr)
			require.NoError(t, err)
			require.DeepEqual(t, want, resp.SignatureDomain)
		}
	})

	t.Run("invalid domain type length", func(t *testing.T) {
		client := newClient(t, mock2.NewMockNodeClient(gomock.NewController(t)))
		_, err := client.DomainData(context.Background(), &qrysmpb.DomainRequest{Domain: []byte{1, 2, 3}})
		require.ErrorContains(t, "invalid domain type length", err)
	})

	t.Run("invalid genesis validators root", func(t *testing.T) {
		nodeClient := mock2.NewMockNodeClient(gomock.NewController(t))
		nodeClient.EXPECT().GetGenesis(gomock.Any(), gomock.Any()).Return(&qrysmpb.Genesis{
			GenesisValidatorsRoot: gvr[:32],
		}, nil)
		client := newClient(t, nodeClient)
		_, err := client.DomainData(context.Background(), &qrysmpb.DomainRequest{Domain: cfg.DomainSyncCommittee[:]})
		require.ErrorContains(t, "invalid genesis validators root length", err)
	})

	t.Run("genesis error is not cached", func(t *testing.T) {
		nodeClient := mock2.NewMockNodeClient(gomock.NewController(t))
		gomock.InOrder(
			nodeClient.EXPECT().GetGenesis(gomock.Any(), gomock.Any()).Return(nil, errors.New("foo error")),
			nodeClient.EXPECT().GetGenesis(gomock.Any(), gomock.Any()).Return(&qrysmpb.Genesis{
				GenesisValidatorsRoot: gvr,
			}, nil),
		)
		client := newClient(t, nodeClient)
		req := &qrysmpb.DomainRequest{Domain: cfg.DomainSyncCommittee[:]}

		_, err := client.DomainData(context.Background(), req)
		require.ErrorContains(t, "foo error", err)

		_, err = client.DomainData(context.Background(), req)
		require.NoError(t, err)
	})
}
