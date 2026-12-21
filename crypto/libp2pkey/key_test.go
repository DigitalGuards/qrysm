package libp2pkey

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/record"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/theQRL/go-qrl/crypto/nodekey"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

// The seed of the key which the tests with fixed values use, and its peer ID.
var testSeed = bytes.Repeat([]byte{0x5a}, nodekey.SeedSize)

const pinnedPeerID = "8Vv39wxfHYvESprjM8E7FkR4mNDTmAKVAaUFFS8tDBfGtTD4mps3pcNVqowf1hkJLy7kyNvhji4HJK8vMaFdn2ddqP"

func testKey(t *testing.T) (*nodekey.PrivateKey, *PrivateKey) {
	t.Helper()
	nodeKey, err := nodekey.GenerateKey()
	require.NoError(t, err)
	key, err := FromNodeKey(nodeKey)
	require.NoError(t, err)
	return nodeKey, key
}

func TestKeys_MarshalRoundTrip(t *testing.T) {
	nodeKey, key := testKey(t)

	// The public key, in the form in which libp2p sends it to peers.
	enc, err := crypto.MarshalPublicKey(key.GetPublic())
	require.NoError(t, err)
	pub, err := crypto.UnmarshalPublicKey(enc)
	require.NoError(t, err)
	assert.Equal(t, KeyType, pub.Type())
	assert.Equal(t, true, pub.Equals(key.GetPublic()), "decoded public key differs")
	assert.Equal(t, true, key.GetPublic().Equals(pub), "decoded public key differs")
	got, err := ToNodePublicKey(pub)
	require.NoError(t, err)
	assert.Equal(t, true, got.Equal(nodeKey.Public()), "node key behind the decoded key differs")
	raw, err := pub.Raw()
	require.NoError(t, err)
	assert.DeepEqual(t, nodeKey.Public().Bytes(), raw)

	// The private key.
	enc, err = crypto.MarshalPrivateKey(key)
	require.NoError(t, err)
	priv, err := crypto.UnmarshalPrivateKey(enc)
	require.NoError(t, err)
	assert.Equal(t, KeyType, priv.Type())
	assert.Equal(t, true, priv.Equals(key), "decoded private key differs")
	gotKey, err := ToNodeKey(priv)
	require.NoError(t, err)
	assert.DeepEqual(t, nodeKey.Seed(), gotKey.Seed())
	raw, err = priv.Raw()
	require.NoError(t, err)
	assert.DeepEqual(t, nodeKey.Seed(), raw)
}

func TestKeys_PeerID(t *testing.T) {
	nodeKey, key := testKey(t)

	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	fromPub, err := PeerID(nodeKey.Public())
	require.NoError(t, err)
	assert.Equal(t, id, fromPub)
	assert.Equal(t, true, id.MatchesPublicKey(key.GetPublic()), "peer ID does not match the public key")
	assert.Equal(t, true, id.MatchesPrivateKey(key), "peer ID does not match the private key")

	// The key is too large to be part of the peer ID, which is the SHA-512 hash of
	// it: a multihash with the code 0x13 and 64 bytes of digest.
	_, err = id.ExtractPublicKey()
	assert.Equal(t, peer.ErrNoPublicKey, err)
	enc, err := crypto.MarshalPublicKey(key.GetPublic())
	require.NoError(t, err)
	digest := sha512.Sum512(enc)
	assert.DeepEqual(t, append([]byte{0x13, 0x40}, digest[:]...), []byte(id))
	assert.Equal(t, 90, len(id.String()))
	assert.Equal(t, "8V", id.String()[:2])

	// Another key has another ID.
	otherKey, _ := testKey(t)
	otherID, err := PeerID(otherKey.Public())
	require.NoError(t, err)
	assert.NotEqual(t, id, otherID)
	assert.Equal(t, false, otherID.MatchesPublicKey(key.GetPublic()), "peer ID matches the key of another node")

	// The ID survives its text form, alone and in an address.
	decoded, err := peer.Decode(id.String())
	require.NoError(t, err)
	assert.Equal(t, id, decoded)
	addr, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/13000/p2p/" + id.String())
	require.NoError(t, err)
	info, err := peer.AddrInfoFromP2pAddr(addr)
	require.NoError(t, err)
	assert.Equal(t, id, info.ID)
	fromBytes, err := ma.NewMultiaddrBytes(addr.Bytes())
	require.NoError(t, err)
	assert.Equal(t, addr.String(), fromBytes.String())
}

// The tests of this package run in a program with the patches of third_party/. If this
// test fails, the error says which patch is missing and how to build with it.
func TestCheckPeerIDs(t *testing.T) {
	require.NoError(t, CheckPeerIDs())
}

// A peer ID which libp2p derives without the patch is a SHA-256 hash. It is told apart.
func TestCheckPeerIDHash(t *testing.T) {
	sha512ID := peer.ID(append([]byte{0x13, 0x40}, make([]byte, 64)...))
	require.NoError(t, checkPeerIDHash(sha512ID))

	sha256ID, err := peer.Decode("QmSoMnqxGaHjJztQcLzEirMmbso4T2J1mPX8Rj1JUJgHTm")
	require.NoError(t, err)
	for name, id := range map[string]peer.ID{
		"SHA-256":              sha256ID,
		"SHA-512, cut short":   sha512ID[:len(sha512ID)-1],
		"SHA-512, wrong size":  peer.ID(append([]byte{0x13, 0x20}, make([]byte, 64)...)),
		"key inside of the ID": peer.ID(append([]byte{0x00, 0x24}, make([]byte, 36)...)),
		"empty":                "",
	} {
		err := checkPeerIDHash(id)
		assert.ErrorContains(t, "com_github_libp2p_go_libp2p-peer-id-sha512.patch was not applied", err, name)
		assert.ErrorContains(t, "hack/go-patched.sh", err, name)
	}
}

// The peer ID of a node key must not change with the Go version, the platform or a
// later version of a library, or every node would get a new identity. The expected
// values were computed outside of libp2p from the public key: the encoded key is the
// protobuf message of libp2p with key type 1024, and the ID is the SHA-512 multihash
// of it.
func TestKeys_PeerIDIsPinned(t *testing.T) {
	nodeKey, err := nodekey.FromSeed(testSeed)
	require.NoError(t, err)
	key, err := FromNodeKey(nodeKey)
	require.NoError(t, err)

	enc, err := crypto.MarshalPublicKey(key.GetPublic())
	require.NoError(t, err)
	// Field 1, the key type 1024 as a varint, and field 2, the 1793 bytes of the key.
	prefix := []byte{0x08, 0x80, 0x08, 0x12, 0x81, 0x0e}
	assert.DeepEqual(t, append(prefix, nodeKey.Public().Bytes()...), enc)

	id, err := PeerID(nodeKey.Public())
	require.NoError(t, err)
	assert.Equal(t, pinnedPeerID, id.String())
}

func TestKeys_SignVerify(t *testing.T) {
	nodeKey, key := testKey(t)
	msg := []byte("message")

	sig, err := key.Sign(msg)
	require.NoError(t, err)
	ok, err := key.GetPublic().Verify(msg, sig)
	require.NoError(t, err)
	assert.Equal(t, true, ok, "signature does not verify")

	ok, err = key.GetPublic().Verify([]byte("another message"), sig)
	require.NoError(t, err)
	assert.Equal(t, false, ok, "signature verifies for another message")

	_, other := testKey(t)
	ok, err = other.GetPublic().Verify(msg, sig)
	require.NoError(t, err)
	assert.Equal(t, false, ok, "signature verifies for another key")

	ok, err = key.GetPublic().Verify(msg, nil)
	require.NoError(t, err)
	assert.Equal(t, false, ok, "empty signature verifies")

	// A signature which the node key made for another purpose is not a signature
	// for libp2p, and the other way around.
	sig, err = nodeKey.Sign("another domain", msg)
	require.NoError(t, err)
	ok, err = key.GetPublic().Verify(msg, sig)
	require.NoError(t, err)
	assert.Equal(t, false, ok, "signature of another domain verifies")
	sig, err = key.Sign(msg)
	require.NoError(t, err)
	assert.Equal(t, false, nodeKey.Public().Verify("another domain", msg, sig), "libp2p signature verifies in another domain")
}

func TestKeys_OtherKeyTypes(t *testing.T) {
	_, key := testKey(t)
	edPriv, edPub, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)

	assert.Equal(t, false, key.Equals(edPriv))
	assert.Equal(t, false, key.GetPublic().Equals(edPub))
	assert.Equal(t, false, crypto.KeyEqual(key, edPriv))
	assert.Equal(t, false, key.Equals(key.GetPublic()))

	_, err = ToNodeKey(edPriv)
	assert.ErrorContains(t, "not a Falcon-1024 node key", err)
	_, err = ToNodePublicKey(edPub)
	assert.ErrorContains(t, "not a Falcon-1024 node key", err)
	_, err = ToNodeKey(nil)
	assert.NotNil(t, err)
	_, err = ToNodePublicKey(nil)
	assert.NotNil(t, err)
	_, err = FromNodeKey(nil)
	assert.NotNil(t, err)
	_, err = FromNodePublicKey(nil)
	assert.NotNil(t, err)
	_, err = PeerID(nil)
	assert.NotNil(t, err)
}

func TestKeys_UnmarshalInvalid(t *testing.T) {
	nodeKey, _ := testKey(t)

	_, err := UnmarshalPrivateKey(nodeKey.Seed()[1:])
	assert.NotNil(t, err)
	_, err = UnmarshalPrivateKey(nil)
	assert.NotNil(t, err)
	_, err = UnmarshalPublicKey(nodeKey.Public().Bytes()[1:])
	assert.NotNil(t, err)
	_, err = UnmarshalPublicKey(nil)
	assert.NotNil(t, err)
	// A key of all zeros has the right length and is not a Falcon-1024 key.
	_, err = UnmarshalPublicKey(make([]byte, nodekey.PublicKeySize))
	assert.NotNil(t, err)
}

// A libp2p host sends its addresses to peers in a record which it signs with its key,
// and a peer checks the signature and that the key belongs to the peer ID.
func TestKeys_SignedPeerRecord(t *testing.T) {
	_, key := testKey(t)
	id, err := peer.IDFromPrivateKey(key)
	require.NoError(t, err)
	addr, err := ma.NewMultiaddr("/ip4/203.0.113.7/tcp/13000")
	require.NoError(t, err)

	rec := peer.NewPeerRecord()
	rec.PeerID = id
	rec.Addrs = []ma.Multiaddr{addr}
	envelope, err := record.Seal(rec, key)
	require.NoError(t, err)
	enc, err := envelope.Marshal()
	require.NoError(t, err)

	gotEnvelope, got, err := record.ConsumeEnvelope(enc, peer.PeerRecordEnvelopeDomain)
	require.NoError(t, err)
	gotRec, ok := got.(*peer.PeerRecord)
	require.Equal(t, true, ok)
	assert.Equal(t, id, gotRec.PeerID)
	assert.Equal(t, true, gotEnvelope.PublicKey.Equals(key.GetPublic()), "envelope has another key")
	assert.Equal(t, true, id.MatchesPublicKey(gotEnvelope.PublicKey))

	// A modified envelope is refused.
	enc[len(enc)-1] ^= 1
	_, _, err = record.ConsumeEnvelope(enc, peer.PeerRecordEnvelopeDomain)
	assert.NotNil(t, err)
}
