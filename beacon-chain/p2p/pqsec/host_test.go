package pqsec_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/qrysm/beacon-chain/p2p/pqsec"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

const echoProtocol = protocol.ID("/test/echo/1")

// newHost returns a libp2p host on the loopback interface whose identity is a new node
// key, with the given security transport.
func newHost(t *testing.T, security libp2p.Option) host.Host {
	t.Helper()
	nodeKey, err := nodekey.GenerateKey()
	require.NoError(t, err)
	key, err := libp2pkey.FromNodeKey(nodeKey)
	require.NoError(t, err)
	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Transport(tcp.NewTCPTransport),
		security,
		libp2p.DisableRelay(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })

	id, err := libp2pkey.PeerID(nodeKey.Public())
	require.NoError(t, err)
	require.Equal(t, id, h.ID())
	h.SetStreamHandler(echoProtocol, func(s network.Stream) {
		_, _ = io.Copy(s, s)
		_ = s.Close()
	})
	// A beacon node has a few dozen protocols with long names. A host tells its
	// peers all of them in the same message as its public key.
	for i := range 40 {
		h.SetStreamHandler(protocol.ID(fmt.Sprintf("/consensus/beacon_chain/req/some_request_of_the_beacon_chain_%d/1/ssz_snappy", i)), func(s network.Stream) {
			_ = s.Reset()
		})
	}
	return h
}

// identified returns a function which waits until h has identified the peer id, and
// returns what h learned of it.
func identified(t *testing.T, h host.Host, id func() peer.ID) func() event.EvtPeerIdentificationCompleted {
	t.Helper()
	sub, err := h.EventBus().Subscribe(new(event.EvtPeerIdentificationCompleted))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sub.Close() })
	return func() event.EvtPeerIdentificationCompleted {
		t.Helper()
		timeout := time.After(20 * time.Second)
		for {
			select {
			case e := <-sub.Out():
				if evt := e.(event.EvtPeerIdentificationCompleted); evt.Peer == id() {
					return evt
				}
			case <-timeout:
				t.Fatal("peer was not identified")
			}
		}
	}
}

// Two libp2p hosts whose identities are node keys connect with the transport of this
// package, exchange data on a stream, and learn each other's key and addresses.
func TestHosts_ConnectAndStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	security := libp2p.Security(pqsec.ID, pqsec.New)
	h1, h2 := newHost(t, security), newHost(t, security)
	identified1 := identified(t, h1, h2.ID)
	identified2 := identified(t, h2, h1.ID)

	require.NoError(t, h1.Connect(ctx, peer.AddrInfo{ID: h2.ID(), Addrs: h2.Addrs()}))
	conns := h1.Network().ConnsToPeer(h2.ID())
	require.Equal(t, 1, len(conns))
	assert.Equal(t, protocol.ID(pqsec.ID), conns[0].ConnState().Security)
	assert.Equal(t, h2.ID(), conns[0].RemotePeer())
	assert.Equal(t, true, h2.ID().MatchesPublicKey(conns[0].RemotePublicKey()))

	s, err := h1.NewStream(ctx, h2.ID(), echoProtocol)
	require.NoError(t, err)
	data := bytes.Repeat([]byte("post-quantum "), 20_000)
	go func() {
		_, _ = s.Write(data)
		_ = s.CloseWrite()
	}()
	got, err := io.ReadAll(s)
	require.NoError(t, err)
	assert.Equal(t, true, bytes.Equal(data, got), "echo differs from the %d bytes sent", len(data))

	// Each side has identified the other: it has its key, its protocols, and the
	// record with its addresses which the other has signed with that key.
	for _, side := range []struct {
		local, remote host.Host
		identified    func() event.EvtPeerIdentificationCompleted
	}{{h1, h2, identified1}, {h2, h1, identified2}} {
		evt := side.identified()
		assert.Equal(t, true, len(evt.Protocols) >= 40, "peer has told %d protocols", len(evt.Protocols))
		require.NotNil(t, evt.SignedPeerRecord, "no signed record of the peer")
		assert.Equal(t, libp2pkey.KeyType, evt.SignedPeerRecord.PublicKey.Type())
		assert.Equal(t, true, side.remote.ID().MatchesPublicKey(evt.SignedPeerRecord.PublicKey))
		key := side.local.Peerstore().PubKey(side.remote.ID())
		require.NotNil(t, key)
		assert.Equal(t, libp2pkey.KeyType, key.Type())
		assert.Equal(t, true, side.remote.ID().MatchesPublicKey(key))
	}
}

// A dial to the address of one peer with the ID of another fails.
func TestHosts_WrongPeerID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	security := libp2p.Security(pqsec.ID, pqsec.New)
	h1, h2, h3 := newHost(t, security), newHost(t, security), newHost(t, security)

	err := h1.Connect(ctx, peer.AddrInfo{ID: h3.ID(), Addrs: h2.Addrs()})
	assert.ErrorContains(t, "peer id mismatch", err)
	assert.Equal(t, 0, len(h1.Network().ConnsToPeer(h3.ID())))
	assert.Equal(t, 0, len(h1.Network().ConnsToPeer(h2.ID())))
	assert.Equal(t, 0, len(h2.Network().ConnsToPeer(h1.ID())))
}

// A host which speaks Noise only and a host with the transport of this package have no
// security protocol in common.
func TestHosts_NoiseOnlyPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h1 := newHost(t, libp2p.Security(pqsec.ID, pqsec.New))
	h2 := newHost(t, libp2p.Security(noise.ID, noise.New))

	assert.NotNil(t, h1.Connect(ctx, peer.AddrInfo{ID: h2.ID(), Addrs: h2.Addrs()}))
	assert.NotNil(t, h2.Connect(ctx, peer.AddrInfo{ID: h1.ID(), Addrs: h1.Addrs()}))
	assert.Equal(t, 0, len(h1.Network().ConnsToPeer(h2.ID())))
}
