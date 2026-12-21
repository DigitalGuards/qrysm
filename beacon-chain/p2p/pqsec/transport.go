// Package pqsec is the security transport of the libp2p connections of a node. It
// authenticates the two peers of a connection and encrypts what they send, with
// post-quantum cryptography only: ML-KEM-1024 for the key agreement, Falcon-1024 for
// the identities, HKDF-SHA-512 and AES-256-GCM. It takes the place of the Noise
// transport of libp2p, which uses X25519 and the classical identity key of a peer.
//
// # Handshake
//
// A peer is identified by its node key, a Falcon-1024 key; its peer ID is a hash of the
// public key. The handshake consists of four messages, each sent with a two-byte
// big-endian length in front:
//
//	initiator -> recipient   hello     nonce, ephemeral ML-KEM-1024 key
//	recipient -> initiator   ack       nonce, ML-KEM-1024 ciphertext
//	recipient -> initiator   identity  sealed: public key, signature
//	initiator -> recipient   identity  sealed: public key, signature
//
// The ML-KEM exchange gives both sides a shared secret that only they know. The key it
// is made with is used for this one connection only, so a node key that leaks later does
// not reveal the content of earlier connections.
//
// Each side then proves its identity with a signature of a SHA-512 hash of everything
// exchanged so far, together with its own public key. The initiator's signature also
// covers the recipient's public key. A signature made in one handshake is therefore of
// no use in any other, and a party in the middle that replaces the ML-KEM key or the
// ciphertext invalidates both signatures.
//
// The two identity messages are encrypted with AES-256-GCM under keys derived from the
// shared secret, one key per direction, each used for that one message. A valid identity
// message thus also shows that its sender knows the shared secret. The initiator checks
// the recipient's key against the peer ID it dialed and verifies the signature before it
// sends its own identity, so the initiator's identity is only revealed to the peer it
// meant to reach.
//
// All keys are derived with HKDF-SHA-512 from the shared secret, salted with a hash of
// the handshake messages. The session keys depend on all four messages.
//
// The handshake is the one of the RLPx transport of go-qrl, with labels of its own, a
// fixed layout of the messages, and the peer ID in place of the node ID.
//
// # Framing
//
// After the handshake the data of the connection is sent in frames. A frame is a
// two-byte big-endian length and an AES-256-GCM ciphertext of that length, which holds
// up to 65519 bytes of data. Each direction of the connection has its own key. Nonces
// are a counter that starts at zero and is incremented for every frame, so a frame that
// is dropped, repeated, reordered or modified makes authentication fail on the receiving
// side. After 65536 frames the key of a direction is replaced by a key derived from it
// with HKDF-SHA-512, and the counter starts again.
package pqsec

import (
	"context"
	"net"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/qrysm/crypto/libp2pkey"
)

// ID is the protocol ID of the security transport.
const ID = "/qrl/pqsec/1"

// Transport secures connections with the handshake and the framing of this package.
type Transport struct {
	protocolID protocol.ID
	localID    peer.ID
	key        *nodekey.PrivateKey
}

var _ sec.SecureTransport = (*Transport)(nil)

// New creates a transport which uses the given key as the identity of the local peer.
// The key has to be a node key, see package libp2pkey. New has the form libp2p expects
// of the constructor of a security transport:
//
//	libp2p.Security(pqsec.ID, pqsec.New)
func New(id protocol.ID, key crypto.PrivKey) (*Transport, error) {
	nodeKey, err := libp2pkey.ToNodeKey(key)
	if err != nil {
		return nil, err
	}
	localID, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Transport{protocolID: id, localID: localID, key: nodeKey}, nil
}

// SecureInbound runs the handshake as the recipient. If p is empty, connections from
// any peer are accepted.
func (t *Transport) SecureInbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	s, err := newSession(ctx, insecure, t.key, t.localID, p, false)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// SecureOutbound runs the handshake as the initiator. It only succeeds if the remote
// side proves to be the peer p.
func (t *Transport) SecureOutbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	s, err := newSession(ctx, insecure, t.key, t.localID, p, true)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// ID returns the protocol ID of the transport.
func (t *Transport) ID() protocol.ID {
	return t.protocolID
}
