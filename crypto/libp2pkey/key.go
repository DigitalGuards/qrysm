// Package libp2pkey makes the node key of go-qrl, a Falcon-1024 key, usable as the
// identity key of a libp2p host.
//
// libp2p knows a fixed set of key types, all of them classical. This package registers
// one more. With it a node key can be given to libp2p as its identity, the peer ID of a
// node is derived from its Falcon-1024 public key, and the keys which peers send are
// decoded. A node therefore has one key: it signs the node record, identifies the node
// in discovery, and is the libp2p identity of the node.
//
// # Peer IDs
//
// The peer ID of a node is the SHA-512 hash of its public key. libp2p as it is published
// derives a peer ID with SHA-256, and go-multiaddr accepts no other hash in an address.
// Qrysm changes both with patches, which are in third_party/: Bazel applies them through
// MODULE.bazel, and for the go command hack/go-patched.sh does. A program that was built
// without the patches would derive other peer IDs than the rest of the network and
// could not connect to it. CheckPeerIDs tells such a program apart, and this package
// makes no libp2p key in one.
package libp2pkey

import (
	"crypto/subtle"
	"sync"

	"github.com/libp2p/go-libp2p/core/crypto"
	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/pkg/errors"
	"github.com/theQRL/go-qrl/crypto/nodekey"
)

// KeyType is the libp2p key type of a Falcon-1024 node key. The types which libp2p
// defines are small numbers; this one is chosen far away from them.
const KeyType pb.KeyType = 1024

// sigDomain separates the signatures libp2p asks for, such as the one of a signed peer
// record, from every other signature of a node key.
const sigDomain = "qrysm libp2p key v1"

// The multihash code and the digest size of SHA-512, with which a peer ID starts.
const (
	sha512Code = 0x13
	sha512Size = 64
)

// How a program gets the patches, for the errors of CheckPeerIDs.
const (
	libp2pPatch    = "third_party/com_github_libp2p_go_libp2p-peer-id-sha512.patch"
	multiaddrPatch = "third_party/com_github_multiformats_go_multiaddr-peer-id-sha512.patch"
	howToPatch     = "build with Bazel, or run the go command through hack/go-patched.sh"
)

func init() {
	crypto.PubKeyUnmarshallers[KeyType] = UnmarshalPublicKey
	crypto.PrivKeyUnmarshallers[KeyType] = UnmarshalPrivateKey
}

var (
	checkOnce sync.Once
	errCheck  error
)

// CheckPeerIDs reports whether the libp2p and multiaddr packages of this program work
// with 512-bit peer IDs, which they do if they were built with the patches of Qrysm.
// The error says which patch is missing. A node must not start if there is one.
func CheckPeerIDs() error {
	checkOnce.Do(func() {
		errCheck = checkPeerIDs()
	})
	return errCheck
}

func checkPeerIDs() error {
	// The peer ID of a key which is too long to be put into the ID as it is.
	id, err := peer.IDFromPublicKey(probeKey{})
	if err != nil {
		return errors.Wrap(err, "could not derive a peer ID")
	}
	if err := checkPeerIDHash(id); err != nil {
		return err
	}
	// The text form of the ID is read back, as an ID and as part of an address.
	if decoded, err := peer.Decode(id.String()); err != nil || decoded != id {
		return errors.Errorf("libp2p does not read a 512-bit peer ID: the patch %s was not applied, %s", libp2pPatch, howToPatch)
	}
	if _, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/13000/p2p/" + id.String()); err != nil {
		return errors.Errorf("go-multiaddr does not accept a 512-bit peer ID: the patch %s was not applied, %s", multiaddrPatch, howToPatch)
	}
	return nil
}

// checkPeerIDHash reports whether id is a SHA-512 hash.
func checkPeerIDHash(id peer.ID) error {
	if len(id) != 2+sha512Size || id[0] != sha512Code || id[1] != sha512Size {
		return errors.Errorf("libp2p does not derive 512-bit peer IDs: the patch %s was not applied, %s", libp2pPatch, howToPatch)
	}
	return nil
}

// probeKey is a public key of the size of a hash, for CheckPeerIDs.
type probeKey struct{}

func (probeKey) Type() pb.KeyType                    { return KeyType }
func (probeKey) Raw() ([]byte, error)                { return make([]byte, sha512Size), nil }
func (probeKey) Equals(crypto.Key) bool              { return false }
func (probeKey) Verify([]byte, []byte) (bool, error) { return false, nil }

// PrivateKey is a node key as a libp2p private key.
type PrivateKey struct {
	key *nodekey.PrivateKey
}

// PublicKey is the public half of a node key as a libp2p public key.
type PublicKey struct {
	key *nodekey.PublicKey
}

var (
	_ crypto.PrivKey = (*PrivateKey)(nil)
	_ crypto.PubKey  = (*PublicKey)(nil)
)

// FromNodeKey returns the libp2p form of a node key.
func FromNodeKey(key *nodekey.PrivateKey) (*PrivateKey, error) {
	if key == nil {
		return nil, errors.New("nil node key")
	}
	if err := CheckPeerIDs(); err != nil {
		return nil, err
	}
	return &PrivateKey{key: key}, nil
}

// FromNodePublicKey returns the libp2p form of the public half of a node key.
func FromNodePublicKey(key *nodekey.PublicKey) (*PublicKey, error) {
	if key == nil {
		return nil, errors.New("nil public key")
	}
	if err := CheckPeerIDs(); err != nil {
		return nil, err
	}
	return &PublicKey{key: key}, nil
}

// ToNodeKey returns the node key behind a libp2p private key. It fails for a key of
// another type.
func ToNodeKey(key crypto.PrivKey) (*nodekey.PrivateKey, error) {
	k, ok := key.(*PrivateKey)
	if !ok || k == nil {
		return nil, errors.Errorf("libp2p key is not a Falcon-1024 node key, it has type %T", key)
	}
	return k.key, nil
}

// ToNodePublicKey returns the public node key behind a libp2p public key. It fails for
// a key of another type.
func ToNodePublicKey(key crypto.PubKey) (*nodekey.PublicKey, error) {
	k, ok := key.(*PublicKey)
	if !ok || k == nil {
		return nil, errors.Errorf("libp2p key is not a Falcon-1024 node key, it has type %T", key)
	}
	return k.key, nil
}

// PeerID returns the libp2p peer ID of the node with the given public key.
func PeerID(key *nodekey.PublicKey) (peer.ID, error) {
	pub, err := FromNodePublicKey(key)
	if err != nil {
		return "", err
	}
	return peer.IDFromPublicKey(pub)
}

// UnmarshalPrivateKey decodes a private key from the seed of the node key.
func UnmarshalPrivateKey(data []byte) (crypto.PrivKey, error) {
	key, err := nodekey.FromSeed(data)
	if err != nil {
		return nil, errors.Wrap(err, "invalid node key")
	}
	return FromNodeKey(key)
}

// UnmarshalPublicKey decodes a public key from its Falcon-1024 encoding.
func UnmarshalPublicKey(data []byte) (crypto.PubKey, error) {
	key, err := nodekey.ParsePublicKey(data)
	if err != nil {
		return nil, errors.Wrap(err, "invalid public node key")
	}
	return FromNodePublicKey(key)
}

// Type returns the libp2p key type.
func (k *PrivateKey) Type() pb.KeyType {
	return KeyType
}

// Raw returns the seed of the node key.
func (k *PrivateKey) Raw() ([]byte, error) {
	return k.key.Seed(), nil
}

// Equals reports whether o is the same node key.
func (k *PrivateKey) Equals(o crypto.Key) bool {
	other, ok := o.(*PrivateKey)
	if !ok || other == nil {
		return false
	}
	return subtle.ConstantTimeCompare(k.key.Seed(), other.key.Seed()) == 1
}

// Sign signs data for libp2p.
func (k *PrivateKey) Sign(data []byte) ([]byte, error) {
	return k.key.Sign(sigDomain, data)
}

// GetPublic returns the public half of the key.
func (k *PrivateKey) GetPublic() crypto.PubKey {
	return &PublicKey{key: k.key.Public()}
}

// Type returns the libp2p key type.
func (k *PublicKey) Type() pb.KeyType {
	return KeyType
}

// Raw returns the Falcon-1024 encoding of the public key.
func (k *PublicKey) Raw() ([]byte, error) {
	return append([]byte(nil), k.key.Bytes()...), nil
}

// Equals reports whether o is the same public key.
func (k *PublicKey) Equals(o crypto.Key) bool {
	other, ok := o.(*PublicKey)
	if !ok || other == nil {
		return false
	}
	return k.key.Equal(other.key)
}

// Verify reports whether sig is a signature of data which Sign made with the private
// half of the key.
func (k *PublicKey) Verify(data, sig []byte) (bool, error) {
	return k.key.Verify(sigDomain, data, sig), nil
}
