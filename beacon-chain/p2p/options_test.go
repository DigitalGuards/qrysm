package p2p

import (
	"encoding/hex"
	"net"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/go-qrl/p2p/qnode"
	"github.com/theQRL/go-qrl/p2p/qnr"
	mock "github.com/theQRL/qrysm/beacon-chain/blockchain/testing"
	"github.com/theQRL/qrysm/beacon-chain/p2p/pqsec"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
	"github.com/theQRL/qrysm/network"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

func TestNodeKeyLoading(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	tempDir := t.TempDir()
	defaultFile := path.Join(tempDir, nodeKeyPath)

	// Without a key file and without the static ID option, a new key is made for
	// each start and nothing is saved.
	key1, err := nodeKey(&Config{DataDir: tempDir})
	require.NoError(t, err)
	key2, err := nodeKey(&Config{DataDir: tempDir})
	require.NoError(t, err)
	assert.Equal(t, false, key1.Public().Equal(key2.Public()), "Node keys of two starts are the same")
	_, err = os.Stat(defaultFile)
	assert.Equal(t, true, os.IsNotExist(err), "Node key was saved without the static ID option")

	// With the static ID option the generated key is saved, as 96 hex characters, and
	// used from then on.
	staticKey, err := nodeKey(&Config{StaticPeerID: true, DataDir: tempDir})
	require.NoError(t, err)
	content, err := os.ReadFile(defaultFile)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(staticKey.Seed()), string(content))
	retrievedKey, err := nodeKey(&Config{DataDir: tempDir})
	require.NoError(t, err)
	assert.Equal(t, true, staticKey.Public().Equal(retrievedKey.Public()), "Node keys do not match")

	// A key file given in the configuration takes precedence over the default file.
	givenKey, err := nodekey.GenerateKey()
	require.NoError(t, err)
	givenFile := path.Join(t.TempDir(), "key")
	require.NoError(t, nodekey.SaveKey(givenFile, givenKey))
	retrievedKey, err = nodeKey(&Config{NodeKey: givenFile, DataDir: tempDir})
	require.NoError(t, err)
	assert.Equal(t, true, givenKey.Public().Equal(retrievedKey.Public()), "Node keys do not match")

	// A file that does not hold a node key is an error, whether it is given or the
	// default file. The file is left as it is: 64 hex characters are a key of an
	// older version, which kept a secp256k1 key for libp2p.
	libp2pKey := []byte(strings.Repeat("ab", 32))
	badDir := t.TempDir()
	badFile := path.Join(badDir, nodeKeyPath)
	require.NoError(t, os.WriteFile(badFile, libp2pKey, params.BeaconIoConfig().ReadWritePermissions))
	_, err = nodeKey(&Config{NodeKey: badFile})
	assert.ErrorContains(t, "could not load node key", err)
	_, err = nodeKey(&Config{StaticPeerID: true, DataDir: badDir})
	assert.ErrorContains(t, "could not load node key", err)
	content, err = os.ReadFile(badFile)
	require.NoError(t, err)
	assert.DeepEqual(t, libp2pKey, content, "Invalid node key file was changed")
}

func TestIPV6Support(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	_, key := createLoopbackAddrAndPrivKey(t)
	db, err := qnode.OpenDB("")
	if err != nil {
		log.Error("could not open node's peer database")
	}
	lNode := qnode.NewLocalNode(db, key)
	mockIPV6 := net.IP{0xff, 0x02, 0xAA, 0, 0x1F, 0, 0x2E, 0, 0, 0x36, 0x45, 0, 0, 0, 0, 0x02}
	lNode.Set(qnr.IP(mockIPV6))
	lNode.Set(qnr.TCP(13000))
	ma, err := convertToSingleMultiAddr(lNode.Node())
	if err != nil {
		t.Fatal(err)
	}
	ipv6Exists := false
	for _, p := range ma.Protocols() {
		if p.Name == "ip4" {
			t.Error("Got ip4 address instead of ip6")
		}
		if p.Name == "ip6" {
			ipv6Exists = true
		}
	}
	if !ipv6Exists {
		t.Error("Multiaddress did not have ipv6 protocol")
	}
}

func TestDefaultMultiplexers(t *testing.T) {
	var cfg libp2p.Config
	_ = cfg
	p2pCfg := &Config{
		TCPPort:       2000,
		UDPPort:       2000,
		StateNotifier: &mock.MockStateNotifier{},
	}
	svc := &Service{cfg: p2pCfg}
	var err error
	svc.nodeKey, err = nodeKey(svc.cfg)
	assert.NoError(t, err)
	ipAddr := network.IPAddr()
	opts := svc.buildOptions(ipAddr, svc.nodeKey)
	err = cfg.Apply(append(opts, libp2p.FallbackDefaults)...)
	assert.NoError(t, err)

	assert.Equal(t, protocol.ID("/yamux/1.0.0"), cfg.Muxers[0].ID)
	assert.Equal(t, protocol.ID("/mplex/6.7.0"), cfg.Muxers[1].ID)

}

// The host of a beacon node has the node key as its identity, and secures its
// connections with the post-quantum transport only: the defaults of libp2p, Noise and
// TLS, are not offered.
func TestBuildOptions_IdentityAndSecurity(t *testing.T) {
	var cfg libp2p.Config
	svc := &Service{cfg: &Config{TCPPort: 2000, UDPPort: 2000, StateNotifier: &mock.MockStateNotifier{}}}
	key, err := nodeKey(svc.cfg)
	require.NoError(t, err)
	opts := svc.buildOptions(network.IPAddr(), key)
	require.NoError(t, cfg.Apply(append(opts, libp2p.FallbackDefaults)...))

	require.Equal(t, 1, len(cfg.SecurityTransports))
	assert.Equal(t, protocol.ID(pqsec.ID), cfg.SecurityTransports[0].ID)

	require.NotNil(t, cfg.PeerKey)
	assert.Equal(t, libp2pkey.KeyType, cfg.PeerKey.Type())
	gotKey, err := libp2pkey.ToNodeKey(cfg.PeerKey)
	require.NoError(t, err)
	assert.Equal(t, true, key.Public().Equal(gotKey.Public()), "Host key is not the node key")
}

func TestSetConnManagerOption(t *testing.T) {
	cases := []struct {
		name      string
		maxPeers  uint
		highWater int
	}{
		{
			name:      "MaxPeers lower than default high water mark",
			maxPeers:  defaultConnManagerPruneAbove - 1,
			highWater: defaultConnManagerPruneAbove,
		},
		{
			name:      "MaxPeers equal to default high water mark",
			maxPeers:  defaultConnManagerPruneAbove,
			highWater: defaultConnManagerPruneAbove,
		},
		{
			name:      "MaxPeers higher than default high water mark",
			maxPeers:  defaultConnManagerPruneAbove + 1,
			highWater: defaultConnManagerPruneAbove + 1 + connManagerPruneAmount,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{MaxPeers: tt.maxPeers}
			_, high := cfg.connManagerLowHigh()
			require.Equal(t, true, high > int(cfg.MaxPeers))

			var libCfg libp2p.Config
			require.NoError(t, libCfg.Apply(setConnManagerOption(cfg), libp2p.FallbackDefaults))
			checkConnLimit(t, libCfg.ConnManager, high)
		})
	}
}

type connLimitGetter int

func (m connLimitGetter) GetConnLimit() int {
	return int(m)
}

// checkConnLimit verifies the conn manager's high-water mark by probing CheckLimit at the
// expected value (must succeed) and one below (must fail).
func checkConnLimit(t *testing.T, cm connmgr.ConnManager, expected int) {
	require.NoError(t, cm.CheckLimit(connLimitGetter(expected)), "Connection manager limit check failed")
	if err := cm.CheckLimit(connLimitGetter(expected - 1)); err == nil {
		t.Errorf("connection manager limit is below the expected value of %d", expected)
	}
}
