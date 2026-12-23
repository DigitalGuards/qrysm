package beacon_api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gwmiddleware "github.com/theQRL/qrysm/api/gateway/apimiddleware"
	"github.com/theQRL/qrysm/beacon-chain/rpc/apimiddleware"
	"github.com/theQRL/qrysm/beacon-chain/rpc/qrl/shared"
	"github.com/theQRL/qrysm/proto/migration"
	qrlpb "github.com/theQRL/qrysm/proto/qrl/v1"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
	test_helpers "github.com/theQRL/qrysm/validator/client/beacon-api/test-helpers"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The beacon node renders and parses block JSON with the structs in
// beacon-chain/rpc/qrl/shared, while the REST validator client uses its own
// apimiddleware structs and hexutil helpers. The unit tests of each side only
// exercise that side against itself, so these tests push blocks through both:
// a field the node writes with one prefix (e.g. Q-prefixed execution
// addresses) and the client reads with another fails here instead of at
// proposal time.

// Produce-block direction: node proto -> node JSON -> client proto.
func TestBeaconBlockZond_RoundTrip_NodeJsonToClientProto(t *testing.T) {
	expected := test_helpers.GenerateProtoZondBeaconBlock()

	nodeJson, err := shared.BeaconBlockZondFromConsensus(expected)
	require.NoError(t, err)
	encoded, err := json.Marshal(nodeJson)
	require.NoError(t, err)

	clientJson := &apimiddleware.BeaconBlockZondJson{}
	require.NoError(t, json.Unmarshal(encoded, clientJson))

	actual, err := beaconApiBeaconBlockConverter{}.ConvertRESTZondBlockToProto(clientJson)
	require.NoError(t, err)
	assert.DeepEqual(t, expected, actual)
}

// Publish-block direction: client proto -> client JSON -> node proto.
func TestSignedBeaconBlockZond_RoundTrip_ClientJsonToNodeProto(t *testing.T) {
	expected := generateSignedZondBlock().Zond

	encoded, err := marshallBeaconBlockZond(expected)
	require.NoError(t, err)

	nodeJson := &shared.SignedBeaconBlockZond{}
	require.NoError(t, json.Unmarshal(encoded, nodeJson))

	generic, err := nodeJson.ToGeneric()
	require.NoError(t, err)
	assert.DeepEqual(t, expected, generic.GetZond())
}

func TestSignedBlindedBeaconBlockZond_RoundTrip_ClientJsonToNodeProto(t *testing.T) {
	expected := generateSignedBlindedZondBlock().BlindedZond

	encoded, err := marshallBeaconBlockBlindedZond(expected)
	require.NoError(t, err)

	nodeJson := &shared.SignedBlindedBeaconBlockZond{}
	require.NoError(t, json.Unmarshal(encoded, nodeJson))

	generic, err := nodeJson.ToGeneric()
	require.NoError(t, err)
	assert.DeepEqual(t, expected, generic.GetBlindedZond())
}

// The client reads the head block and the block to sign from paths which the
// node serves with the gRPC gateway behind the API middleware. The middleware
// converts every field by its tag and prints an execution address as 0x hex.
func TestBeaconBlockZond_RoundTrip_MiddlewareToClientProto(t *testing.T) {
	ctx := context.Background()
	expected := generateSignedZondBlock().Zond
	v1Block, err := migration.V1Alpha1BeaconBlockZondToV1(expected.Block)
	require.NoError(t, err)

	t.Run("head block", func(t *testing.T) {
		client := clientOfMiddleware(t, "/qrl/v1/beacon/blocks/{block_id}", &qrlpb.BlockResponse{
			Version: qrlpb.Version_ZOND,
			Data: &qrlpb.SignedBeaconBlockContainer{
				Message:   &qrlpb.SignedBeaconBlockContainer_ZondBlock{ZondBlock: v1Block},
				Signature: expected.Signature,
			},
		})
		head, err := client.getHeadSignedBeaconBlock(ctx)
		require.NoError(t, err)
		assert.DeepEqual(t, expected, head.streamBlocksResponse.GetZondBlock())
	})

	t.Run("block to sign", func(t *testing.T) {
		client := clientOfMiddleware(t, "/qrl/v1/validator/blocks/{slot}", &qrlpb.ProduceBlockResponse{
			Version: qrlpb.Version_ZOND,
			Data:    &qrlpb.BeaconBlockContainer{Block: &qrlpb.BeaconBlockContainer_ZondBlock{ZondBlock: v1Block}},
		})
		block, err := client.getBeaconBlock(ctx, expected.Block.Slot, expected.Block.Body.RandaoReveal, nil)
		require.NoError(t, err)
		assert.DeepEqual(t, expected.Block, block.GetZond())
	})
}

// clientOfMiddleware returns a client of a node whose gRPC service gives this
// response for the path.
func clientOfMiddleware(t *testing.T, path string, grpcResponse proto.Message) *beaconApiValidatorClient {
	// The same options as in beacon-chain/gateway.
	gatewayJson, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(grpcResponse)
	require.NoError(t, err)

	endpoint, err := (&apimiddleware.BeaconEndpointFactory{}).Create(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(gatewayJson, endpoint.GetResponse))
	if errJson := gwmiddleware.ProcessMiddlewareResponseFields(endpoint.GetResponse); errJson != nil {
		t.Fatal(errJson.Msg())
	}
	_, body, errJson := endpoint.Hooks.OnPreSerializeMiddlewareResponseIntoJson(endpoint.GetResponse)
	if errJson != nil {
		t.Fatal(errJson.Msg())
	}

	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write(body)
		assert.NoError(t, err)
	}))
	t.Cleanup(node.Close)
	client, ok := NewBeaconApiValidatorClient(node.URL, 10*time.Second).(*beaconApiValidatorClient)
	require.Equal(t, true, ok)
	return client
}
