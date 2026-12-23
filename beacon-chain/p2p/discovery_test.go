package p2p

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	logTest "github.com/sirupsen/logrus/hooks/test"
	"github.com/theQRL/go-bitfield"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/go-qrl/p2p/discover"
	"github.com/theQRL/go-qrl/p2p/qnode"
	"github.com/theQRL/go-qrl/p2p/qnr"
	"github.com/theQRL/go-qrl/rlp"
	mock "github.com/theQRL/qrysm/beacon-chain/blockchain/testing"
	"github.com/theQRL/qrysm/beacon-chain/cache"
	"github.com/theQRL/qrysm/beacon-chain/p2p/peers"
	"github.com/theQRL/qrysm/beacon-chain/p2p/peers/peerdata"
	"github.com/theQRL/qrysm/beacon-chain/p2p/peers/scorers"
	"github.com/theQRL/qrysm/beacon-chain/p2p/pqsec"
	testp2p "github.com/theQRL/qrysm/beacon-chain/p2p/testing"
	"github.com/theQRL/qrysm/beacon-chain/startup"
	"github.com/theQRL/qrysm/cmd/beacon-chain/flags"
	"github.com/theQRL/qrysm/config/params"
	"github.com/theQRL/qrysm/consensus-types/wrapper"
	leakybucket "github.com/theQRL/qrysm/container/leaky-bucket"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
	"github.com/theQRL/qrysm/encoding/bytesutil"
	qrysmNetwork "github.com/theQRL/qrysm/network"
	qrysmpb "github.com/theQRL/qrysm/proto/qrysm/v1alpha1"
	"github.com/theQRL/qrysm/runtime/version"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

var discoveryWaitTime = 1 * time.Second

// testPingInterval speeds up discv5 table revalidation in tests. Together with
// DisableLivenessCheck it lets a bootnode hand out peers it has only just met;
// by default go-qrl relays a node only after pinging it, which takes several
// seconds per node.
const testPingInterval = 100 * time.Millisecond

func init() {
	rand.Seed(time.Now().Unix())
}

func createAddrAndPrivKey(t *testing.T) (net.IP, *nodekey.PrivateKey) {
	ip, err := qrysmNetwork.ExternalIPv4()
	require.NoError(t, err, "Could not get ip")
	ipAddr := net.ParseIP(ip)
	return createPrivKeyForIP(t, ipAddr)
}

func createLoopbackAddrAndPrivKey(t *testing.T) (net.IP, *nodekey.PrivateKey) {
	return createPrivKeyForIP(t, net.ParseIP("127.0.0.1"))
}

func createPrivKeyForIP(t *testing.T, ipAddr net.IP) (net.IP, *nodekey.PrivateKey) {
	temp := t.TempDir()
	randNum := rand.Int()
	tempPath := path.Join(temp, strconv.Itoa(randNum))
	require.NoError(t, os.Mkdir(tempPath, 0700))
	pkey, err := nodeKey(&Config{DataDir: tempPath})
	require.NoError(t, err, "Could not get private key")
	return ipAddr, pkey
}

// createNodeKey returns a new node key.
func createNodeKey(t *testing.T) *nodekey.PrivateKey {
	key, err := nodekey.GenerateKey()
	require.NoError(t, err, "Could not generate node key")
	return key
}

func TestCreateListener(t *testing.T) {
	port := 1024
	ipAddr, pkey := createAddrAndPrivKey(t)
	s := &Service{
		genesisTime:           time.Now(),
		genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
		cfg:                   &Config{UDPPort: uint(port)},
	}
	listener, err := s.createListener(ipAddr, pkey)
	require.NoError(t, err)
	defer listener.Close()

	assert.Equal(t, true, listener.Self().IP().Equal(ipAddr), "IP address is not the expected type")
	assert.Equal(t, port, listener.Self().UDP(), "Incorrect port number")

	// The node key is the identity of the node in discovery.
	if !listener.Self().Pubkey().Equal(pkey.Public()) {
		t.Error("Pubkey is different from what was used to create the listener")
	}
	assert.Equal(t, qnode.PubkeyToID(pkey.Public()), listener.Self().ID(), "Unexpected node ID")

	// It is the libp2p identity of the node as well: the peer ID which peers derive
	// from the record is the ID of a libp2p host with that key.
	h, err := libp2p.New(privKeyOption(pkey), libp2p.NoListenAddrs, libp2p.Security(pqsec.ID, pqsec.New))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, h.Close())
	}()
	gotID, err := peerIDFromNode(listener.Self())
	require.NoError(t, err)
	assert.Equal(t, h.ID(), gotID, "Peer ID is different from that of the libp2p host")
}

// A node that is known by its ID and endpoint only has no peer ID and is not turned
// into a multiaddr. A node with a record has the peer ID of the key of that record.
func TestPeerIDFromNode(t *testing.T) {
	key := createNodeKey(t)
	id := qnode.PubkeyToID(key.Public())

	// A node given as a node URL has no record, and so no public key.
	urlNode := qnode.NewUnsigned(id, net.IP{127, 0, 0, 1}, 13000, 12000)
	parsed, err := qnode.Parse(qnode.ValidSchemes, urlNode.String())
	require.NoError(t, err)
	_, err = peerIDFromNode(parsed)
	require.ErrorIs(t, err, errNoPublicKey)
	_, err = convertToSingleMultiAddr(parsed)
	require.ErrorIs(t, err, errNoPublicKey)
	_, err = convertToUdpMultiAddr(parsed)
	require.ErrorIs(t, err, errNoPublicKey)
	assert.Equal(t, 0, len(convertToMultiAddr([]*qnode.Node{parsed})))

	signed := func(key *nodekey.PrivateKey) *qnode.Node {
		r := new(qnr.Record)
		r.Set(qnr.IP{127, 0, 0, 1})
		r.Set(qnr.TCP(13000))
		require.NoError(t, qnode.Sign(r, key))
		n, err := qnode.New(qnode.ValidSchemes, r)
		require.NoError(t, err)
		return n
	}
	libp2pKey, err := libp2pkey.FromNodeKey(key)
	require.NoError(t, err)
	wantID, err := peer.IDFromPublicKey(libp2pKey.GetPublic())
	require.NoError(t, err)
	gotID, err := peerIDFromNode(signed(key))
	require.NoError(t, err)
	assert.Equal(t, wantID, gotID)

	// The multiaddr of the node names that peer ID.
	addr, err := convertToSingleMultiAddr(signed(key))
	require.NoError(t, err)
	info, err := peer.AddrInfoFromP2pAddr(addr)
	require.NoError(t, err)
	assert.Equal(t, wantID, info.ID)

	// The record of a node with another key gives another peer ID. A record is signed
	// with the key it holds, so a node cannot take the peer ID of another node.
	otherID, err := peerIDFromNode(signed(createNodeKey(t)))
	require.NoError(t, err)
	assert.NotEqual(t, wantID, otherID)
}

// The record of a beacon node must fit the size limit of records with every entry the
// node can set and with the largest signature the node key can make. A record that is
// too large makes the local node panic when it signs.
func TestCreateLocalNode_RecordFitsSizeLimit(t *testing.T) {
	_, pkey := createLoopbackAddrAndPrivKey(t)
	s := &Service{
		genesisTime:           time.Now(),
		genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
	}
	localNode, err := s.createLocalNode(pkey, net.IP{127, 0, 0, 1}, 65535, 65535)
	require.NoError(t, err)
	// Fill the entries with their largest values.
	localNode.Set(qnr.IPv6{0x20, 0x01, 0x48, 0x60, 0, 0, 0x20, 0x01, 0, 0, 0, 0, 0, 0, 0x00, 0x68})
	localNode.Set(qnr.TCP6(65535))
	localNode.Set(qnr.UDP6(65535))
	bitV := bitfield.NewBitvector64()
	for i := uint64(0); i < bitV.Len(); i++ {
		bitV.SetBitAt(i, true)
	}
	bitS := bitfield.Bitvector4{byte(0x0f)}
	localNode.Set(qnr.WithEntry(attSubnetQnrKey, &bitV))
	localNode.Set(qnr.WithEntry(syncCommsSubnetQnrKey, &bitS))

	record := localNode.Node().Record()
	enc, err := rlp.EncodeToBytes(record)
	require.NoError(t, err)
	// The signature in this record has some length up to the maximum. The sequence
	// number is a timestamp in milliseconds, which takes up to 9 bytes when encoded.
	worst := len(enc) + (nodekey.MaxSignatureSize - len(record.Signature())) + (9 - rlp.IntSize(record.Seq()))
	if worst > qnr.SizeLimit {
		t.Fatalf("record can have %d bytes, the limit is %d", worst, qnr.SizeLimit)
	}
	t.Logf("record has %d bytes, at most %d, limit %d", len(enc), worst, qnr.SizeLimit)
}

func TestStartDiscV5_DiscoverAllPeers(t *testing.T) {
	port := 2000
	ipAddr, pkey := createAddrAndPrivKey(t)
	genesisTime := time.Now()
	genesisValidatorsRoot := make([]byte, 64)
	s := &Service{
		cfg:                   &Config{UDPPort: uint(port), PingInterval: testPingInterval, DisableLivenessCheck: true},
		genesisTime:           genesisTime,
		genesisValidatorsRoot: genesisValidatorsRoot,
	}
	bootListener, err := s.createListener(ipAddr, pkey)
	require.NoError(t, err)
	defer bootListener.Close()

	bootNode := bootListener.Self()

	var listeners []*discover.UDPv5
	for i := 1; i <= 5; i++ {
		port = 3000 + i
		cfg := &Config{
			Discv5BootStrapAddr:  []string{bootNode.String()},
			UDPPort:              uint(port),
			PingInterval:         testPingInterval,
			DisableLivenessCheck: true,
		}
		ipAddr, pkey := createAddrAndPrivKey(t)
		s = &Service{
			cfg:                   cfg,
			genesisTime:           genesisTime,
			genesisValidatorsRoot: genesisValidatorsRoot,
		}
		listener, err := s.startDiscoveryV5(ipAddr, pkey)
		assert.NoError(t, err, "Could not start discovery for node")
		listeners = append(listeners, listener)
	}
	defer func() {
		// Close down all peers.
		for _, listener := range listeners {
			listener.Close()
		}
	}()

	// Wait for the nodes to have their local routing tables populated with
	// the other nodes. discV5 exposes no event hooks, so we poll up to 10s
	// rather than relying on a fixed sleep. (upstream PR #16395)
	lastListener := listeners[len(listeners)-1]
	var nodes []*qnode.Node
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		nodes = lastListener.Lookup(bootNode.ID())
		if len(nodes) >= 4 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(nodes) < 4 {
		t.Errorf("The node's local table doesn't have the expected number of nodes. "+
			"Expected more than or equal to %d but got %d", 4, len(nodes))
	}
}

func TestPeersFromStringAddrs_SkipsUnusablePeer(t *testing.T) {
	const validAddr = "/ip4/127.0.0.1/tcp/13000"

	db, err := qnode.OpenDB("")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	// A record with a port and no IP address cannot be dialed.
	localNode := qnode.NewLocalNode(db, createNodeKey(t))
	localNode.Set(qnr.TCP(13001))

	addrs, err := PeersFromStringAddrs([]string{validAddr, localNode.Node().String()})
	require.NoError(t, err)
	require.Equal(t, 1, len(addrs))
	assert.Equal(t, validAddr, addrs[0].String())
}

func TestConvertToSingleMultiAddr_ZeroTCPPort(t *testing.T) {
	db, err := qnode.OpenDB("")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	localNode := qnode.NewLocalNode(db, createNodeKey(t))
	localNode.SetStaticIP(net.ParseIP("127.0.0.1"))
	localNode.Set(qnr.TCP(0))

	_, err = convertToSingleMultiAddr(localNode.Node())
	require.ErrorIs(t, err, errNoTCPPort)
	_, _, err = convertToAddrInfo(localNode.Node())
	require.ErrorIs(t, err, errNoTCPPort)

	localNode.Set(qnr.TCP(13000))
	addr, err := convertToSingleMultiAddr(localNode.Node())
	require.NoError(t, err)
	assert.Equal(t, true, strings.HasPrefix(addr.String(), "/ip4/127.0.0.1/tcp/13000/p2p/"), "unexpected address %s", addr)
}

func TestMultiAddrsConversion_InvalidIPAddr(t *testing.T) {
	addr := net.ParseIP("invalidIP")
	_, pkey := createAddrAndPrivKey(t)
	s := &Service{
		genesisTime:           time.Now(),
		genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
	}
	node, err := s.createLocalNode(pkey, addr, 0, 0)
	require.NoError(t, err)
	multiAddr := convertToMultiAddr([]*qnode.Node{node.Node()})
	assert.Equal(t, 0, len(multiAddr), "Invalid ip address converted successfully")
}

func TestMultiAddrConversion_OK(t *testing.T) {
	hook := logTest.NewGlobal()
	ipAddr, pkey := createAddrAndPrivKey(t)
	s := &Service{
		cfg: &Config{
			TCPPort: 0,
			UDPPort: 0,
		},
		genesisTime:           time.Now(),
		genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
	}
	listener, err := s.createListener(ipAddr, pkey)
	require.NoError(t, err)
	defer listener.Close()

	_ = convertToMultiAddr([]*qnode.Node{listener.Self()})
	require.LogsDoNotContain(t, hook, "Node doesn't have an ip4 address")
	require.LogsDoNotContain(t, hook, "Invalid port, the tcp port of the node is a reserved port")
	require.LogsDoNotContain(t, hook, "Could not get multiaddr")
}

func TestStaticPeering_PeersAreAdded(t *testing.T) {
	cs := startup.NewClockSynchronizer()
	cfg := &Config{
		MaxPeers:    30,
		ClockWaiter: cs,
	}
	port := 6000
	var staticPeers []string
	var hosts []host.Host
	// setup other nodes
	for i := 1; i <= 5; i++ {
		h, _, ipaddr := createHost(t, port+i)
		staticPeers = append(staticPeers, fmt.Sprintf("/ip4/%s/tcp/%d/p2p/%s", ipaddr, port+i, h.ID()))
		hosts = append(hosts, h)
	}

	defer func() {
		for _, h := range hosts {
			if err := h.Close(); err != nil {
				t.Log(err)
			}
		}
	}()

	cfg.TCPPort = 14500
	cfg.UDPPort = 14501
	cfg.StaticPeers = staticPeers
	cfg.StateNotifier = &mock.MockStateNotifier{}
	cfg.NoDiscovery = true
	s, err := NewService(context.Background(), cfg)
	require.NoError(t, err)

	exitRoutine := make(chan bool)
	go func() {
		s.Start()
		<-exitRoutine
	}()
	time.Sleep(50 * time.Millisecond)
	var vr [64]byte
	require.NoError(t, cs.SetClock(startup.NewClock(time.Now(), vr)))
	time.Sleep(4 * time.Second)
	ps := s.host.Network().Peers()
	assert.Equal(t, 5, len(ps), "Not all peers added to peerstore")
	require.NoError(t, s.Stop())
	exitRoutine <- true
}

func TestHostIsResolved(t *testing.T) {
	host := "dns.google"
	ips := map[string]bool{
		"8.8.8.8":              true,
		"8.8.4.4":              true,
		"2001:4860:4860::8888": true,
		"2001:4860:4860::8844": true,
	}

	s := &Service{
		cfg: &Config{
			HostDNS: host,
		},
		genesisTime:           time.Now(),
		genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
	}
	ip, key := createAddrAndPrivKey(t)
	list, err := s.createListener(ip, key)
	require.NoError(t, err)

	newIP := list.Self().IP()
	assert.Equal(t, true, ips[newIP.String()], "Did not resolve to expected IP")
}

func TestInboundPeerLimit(t *testing.T) {
	fakePeer := testp2p.NewTestP2P(t)
	s := &Service{
		cfg:       &Config{MaxPeers: 30},
		ipLimiter: leakybucket.NewCollector(ipLimit, ipBurst, 1*time.Second, false),
		peers: peers.NewStatus(context.Background(), &peers.StatusConfig{
			PeerLimit:    30,
			ScorerParams: &scorers.Config{},
		}),
		host: fakePeer.BHost,
	}

	for range 30 {
		_ = addPeer(t, s.peers, peerdata.PeerConnectionState(qrysmpb.ConnectionState_CONNECTED))
	}

	require.Equal(t, true, s.isPeerAtLimit(false), "not at limit for outbound peers")
	require.Equal(t, false, s.isPeerAtLimit(true), "at limit for inbound peers")

	for range highWatermarkBuffer {
		_ = addPeer(t, s.peers, peerdata.PeerConnectionState(qrysmpb.ConnectionState_CONNECTED))
	}

	require.Equal(t, true, s.isPeerAtLimit(true), "not at limit for inbound peers")
}

func TestUDPMultiAddress(t *testing.T) {
	port := 6500
	ipAddr, pkey := createAddrAndPrivKey(t)
	genesisTime := time.Now()
	genesisValidatorsRoot := make([]byte, 64)
	s := &Service{
		cfg:                   &Config{UDPPort: uint(port)},
		genesisTime:           genesisTime,
		genesisValidatorsRoot: genesisValidatorsRoot,
	}
	listener, err := s.createListener(ipAddr, pkey)
	require.NoError(t, err)
	defer listener.Close()
	s.dv5Listener = listener

	multiAddresses, err := s.DiscoveryAddresses()
	require.NoError(t, err)
	require.Equal(t, true, len(multiAddresses) > 0)
	assert.Equal(t, true, strings.Contains(multiAddresses[0].String(), fmt.Sprintf("%d", port)))
	assert.Equal(t, true, strings.Contains(multiAddresses[0].String(), "udp"))
}

func TestMultipleDiscoveryAddresses(t *testing.T) {
	db, err := qnode.OpenDB(t.TempDir())
	require.NoError(t, err)
	_, key := createAddrAndPrivKey(t)
	node := qnode.NewLocalNode(db, key)
	node.Set(qnr.IPv4{127, 0, 0, 1})
	node.Set(qnr.IPv6{0x20, 0x01, 0x48, 0x60, 0, 0, 0x20, 0x01, 0, 0, 0, 0, 0, 0, 0x00, 0x68})
	s := &Service{dv5Listener: mockListener{localNode: node}}

	multiAddresses, err := s.DiscoveryAddresses()
	require.NoError(t, err)
	require.Equal(t, 2, len(multiAddresses))
	ipv4Found, ipv6Found := false, false
	for _, address := range multiAddresses {
		s := address.String()
		if strings.Contains(s, "ip4") {
			ipv4Found = true
		} else if strings.Contains(s, "ip6") {
			ipv6Found = true
		}
	}
	assert.Equal(t, true, ipv4Found, "IPv4 discovery address not found")
	assert.Equal(t, true, ipv6Found, "IPv6 discovery address not found")
}

func TestCorrectUDPVersion(t *testing.T) {
	assert.Equal(t, "udp4", udpVersionFromIP(net.IPv4zero), "incorrect network version")
	assert.Equal(t, "udp6", udpVersionFromIP(net.IPv6zero), "incorrect network version")
	assert.Equal(t, "udp4", udpVersionFromIP(net.IP{200, 20, 12, 255}), "incorrect network version")
	assert.Equal(t, "udp6", udpVersionFromIP(net.IP{22, 23, 24, 251, 17, 18, 0, 0, 0, 0, 12, 14, 212, 213, 16, 22}), "incorrect network version")
	// v4 in v6
	assert.Equal(t, "udp4", udpVersionFromIP(net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 212, 213, 16, 22}), "incorrect network version")
}

// addPeer is a helper to add a peer with a given connection state)
func addPeer(t *testing.T, p *peers.Status, state peerdata.PeerConnectionState) peer.ID {
	// Set up some peers with different states
	mhBytes := []byte{0x11, 0x04}
	idBytes := make([]byte, 4)
	_, err := rand.Read(idBytes)
	require.NoError(t, err)
	mhBytes = append(mhBytes, idBytes...)
	id, err := peer.IDFromBytes(mhBytes)
	require.NoError(t, err)
	p.Add(new(qnr.Record), id, nil, network.DirInbound)
	p.SetConnectionState(id, state)
	p.SetMetadata(id, wrapper.WrappedMetadataV1(&qrysmpb.MetaDataV1{
		SeqNumber: 0,
		Attnets:   bitfield.NewBitvector64(),
	}))
	return id
}

func TestRefreshQNR_ForkBoundaries(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	// Clean up caches after usage.
	defer cache.SubnetIDs.EmptyAllCaches()

	tests := []struct {
		name           string
		svcBuilder     func(t *testing.T) *Service
		postValidation func(t *testing.T, s *Service)
	}{
		{
			name: "metadata no change",
			svcBuilder: func(t *testing.T) *Service {
				port := 2000
				ipAddr, pkey := createAddrAndPrivKey(t)
				s := &Service{
					genesisTime:           time.Now(),
					genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
					cfg:                   &Config{UDPPort: uint(port)},
				}
				listener, err := s.createListener(ipAddr, pkey)
				assert.NoError(t, err)
				s.dv5Listener = listener
				s.metaData = wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1))
				require.NoError(t, s.updateSubnetRecordWithMetadata([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, []byte{}))
				return s
			},
			postValidation: func(t *testing.T, s *Service) {
				assert.DeepEqual(t, bitfield.NewBitvector64(), s.metaData.AttnetsBitfield())
			},
		},
		{
			name: "metadata updated",
			svcBuilder: func(t *testing.T) *Service {
				port := 2000
				ipAddr, pkey := createAddrAndPrivKey(t)
				s := &Service{
					genesisTime:           time.Now(),
					genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
					cfg:                   &Config{UDPPort: uint(port)},
				}
				listener, err := s.createListener(ipAddr, pkey)
				assert.NoError(t, err)
				s.dv5Listener = listener
				s.metaData = wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1))
				require.NoError(t, s.updateSubnetRecordWithMetadata([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, []byte{}))
				cache.SubnetIDs.AddPersistentCommittee([]byte{'A'}, []uint64{1, 2, 3, 23}, 0)
				return s
			},
			postValidation: func(t *testing.T, s *Service) {
				assert.DeepEqual(t, bitfield.Bitvector64{0xe, 0x0, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0}, s.metaData.AttnetsBitfield())
			},
		},
		{
			name: "metadata updated at fork epoch",
			svcBuilder: func(t *testing.T) *Service {
				port := 2000
				ipAddr, pkey := createAddrAndPrivKey(t)
				s := &Service{
					genesisTime:           time.Now().Add(-5 * oneEpochDuration()),
					genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
					cfg:                   &Config{UDPPort: uint(port)},
				}
				listener, err := s.createListener(ipAddr, pkey)
				assert.NoError(t, err)

				// Update params
				params.BeaconConfig().InitializeForkSchedule()

				s.dv5Listener = listener
				s.metaData = wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1))
				require.NoError(t, s.updateSubnetRecordWithMetadata([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, []byte{}))
				cache.SubnetIDs.AddPersistentCommittee([]byte{'A'}, []uint64{1, 2, 3, 23}, 0)
				return s
			},
			postValidation: func(t *testing.T, s *Service) {
				assert.Equal(t, version.Zond, s.metaData.Version())
				assert.DeepEqual(t, bitfield.Bitvector4{0x00}, s.metaData.MetadataObjV1().Syncnets)
				assert.DeepEqual(t, bitfield.Bitvector64{0xe, 0x0, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0}, s.metaData.AttnetsBitfield())
			},
		},
		{
			name: "metadata updated at fork epoch with no bitfield",
			svcBuilder: func(t *testing.T) *Service {
				port := 2000
				ipAddr, pkey := createAddrAndPrivKey(t)
				s := &Service{
					genesisTime:           time.Now().Add(-5 * oneEpochDuration()),
					genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
					cfg:                   &Config{UDPPort: uint(port)},
				}
				listener, err := s.createListener(ipAddr, pkey)
				assert.NoError(t, err)

				// Update params
				params.BeaconConfig().InitializeForkSchedule()

				s.dv5Listener = listener
				s.metaData = wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1))
				require.NoError(t, s.updateSubnetRecordWithMetadata([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, []byte{}))
				return s
			},
			postValidation: func(t *testing.T, s *Service) {
				assert.Equal(t, version.Zond, s.metaData.Version())
				assert.DeepEqual(t, bitfield.Bitvector4{0x00}, s.metaData.MetadataObjV1().Syncnets)
				assert.DeepEqual(t, bitfield.Bitvector64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}, s.metaData.AttnetsBitfield())
			},
		},
		{
			name: "metadata updated past fork epoch with bitfields",
			svcBuilder: func(t *testing.T) *Service {
				port := 2000
				ipAddr, pkey := createAddrAndPrivKey(t)
				s := &Service{
					genesisTime:           time.Now().Add(-6 * oneEpochDuration()),
					genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
					cfg:                   &Config{UDPPort: uint(port)},
				}
				listener, err := s.createListener(ipAddr, pkey)
				assert.NoError(t, err)

				// Update params
				params.BeaconConfig().InitializeForkSchedule()

				s.dv5Listener = listener
				s.metaData = wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1))
				require.NoError(t, s.updateSubnetRecordWithMetadata([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, []byte{}))
				cache.SubnetIDs.AddPersistentCommittee([]byte{'A'}, []uint64{1, 2, 3, 23}, 0)
				cache.SyncSubnetIDs.AddSyncCommitteeSubnets([]byte{'A'}, 0, []uint64{0, 1}, 0)
				return s
			},
			postValidation: func(t *testing.T, s *Service) {
				assert.Equal(t, version.Zond, s.metaData.Version())
				assert.DeepEqual(t, bitfield.Bitvector4{0x03}, s.metaData.MetadataObjV1().Syncnets)
				assert.DeepEqual(t, bitfield.Bitvector64{0xe, 0x0, 0x80, 0x0, 0x0, 0x0, 0x0, 0x0}, s.metaData.AttnetsBitfield())
			},
		},
		{
			name: "subscribe all subnets advertises all bitfields",
			svcBuilder: func(t *testing.T) *Service {
				flags.Init(&flags.GlobalFlags{SubscribeToAllSubnets: true})
				t.Cleanup(func() {
					flags.Init(new(flags.GlobalFlags))
				})

				port := 2000
				ipAddr, pkey := createLoopbackAddrAndPrivKey(t)
				s := &Service{
					genesisTime:           time.Now().Add(-6 * oneEpochDuration()),
					genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
					cfg:                   &Config{UDPPort: uint(port)},
				}
				localNode, err := s.createLocalNode(pkey, ipAddr, port, port)
				assert.NoError(t, err)

				s.dv5Listener = mockListener{localNode: localNode}
				s.metaData = wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1))
				return s
			},
			postValidation: func(t *testing.T, s *Service) {
				assert.DeepEqual(t, allAttestationSubnetsBitfield(), s.metaData.AttnetsBitfield())
				assert.DeepEqual(t, allSyncCommitteeSubnetsBitfield(), s.metaData.MetadataObjV1().Syncnets)

				recordAttnets, err := attBitvector(s.dv5Listener.Self().Record())
				require.NoError(t, err)
				recordSyncnets, err := syncBitvector(s.dv5Listener.Self().Record())
				require.NoError(t, err)
				assert.DeepEqual(t, allAttestationSubnetsBitfield(), recordAttnets)
				assert.DeepEqual(t, allSyncCommitteeSubnetsBitfield(), recordSyncnets)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.svcBuilder(t)
			s.RefreshQNR()
			tt.postValidation(t, s)
			if s.dv5Listener != nil {
				s.dv5Listener.Close()
			}
			cache.SubnetIDs.EmptyAllCaches()
			cache.SyncSubnetIDs.EmptyAllCaches()
		})
	}
}

func TestRefreshQNR_NoDiscoveryUpdatesMetadataWhenSubscribingAllSubnets(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	flags.Init(&flags.GlobalFlags{SubscribeToAllSubnets: true})
	t.Cleanup(func() {
		flags.Init(new(flags.GlobalFlags))
	})

	s := &Service{
		genesisTime:           time.Now(),
		genesisValidatorsRoot: bytesutil.PadTo([]byte{'A'}, 64),
		metaData:              wrapper.WrappedMetadataV1(new(qrysmpb.MetaDataV1)),
	}

	s.RefreshQNR()

	assert.DeepEqual(t, allAttestationSubnetsBitfield(), s.metaData.AttnetsBitfield())
	assert.DeepEqual(t, allSyncCommitteeSubnetsBitfield(), s.metaData.MetadataObjV1().Syncnets)
}
