package ecdsa

import (
	"crypto/ecdsa"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/libp2p/go-libp2p/core/crypto"
	gcrypto "github.com/theQRL/go-qrl/crypto"
	"github.com/theQRL/qrysm/testing/assert"
	"github.com/theQRL/qrysm/testing/require"
)

func TestConvertToInterfacePubkey(t *testing.T) {
	privKey, err := gcrypto.GenerateKey()
	require.NoError(t, err)

	pubkey, ok := privKey.Public().(*ecdsa.PublicKey)
	require.NotEqual(t, false, ok)

	altPubkey, err := ConvertToInterfacePubkey(pubkey)
	require.NoError(t, err)

	nKey := *(altPubkey.(*crypto.Secp256k1PublicKey))
	rawKey := btcec.PublicKey(nKey).SerializeUncompressed()
	origRawKey := gcrypto.FromECDSAPub(pubkey)
	assert.DeepEqual(t, origRawKey, rawKey)
}

func TestConvertToInterfacePrivkey_HandlesShorterKeys(t *testing.T) {
	priv, _, err := crypto.GenerateSecp256k1Key(rand.Reader)
	assert.NoError(t, err)
	rawBytes, err := priv.Raw()
	assert.NoError(t, err)
	// Zero-out most significant byte so that the big int normalizes
	// it by removing it.
	rawBytes[0] = 0
	privKey := new(ecdsa.PrivateKey)
	k := new(big.Int).SetBytes(rawBytes)
	privKey.D = k
	privKey.Curve = gcrypto.S256()
	privKey.X, privKey.Y = gcrypto.S256().ScalarBaseMult(rawBytes)
	_, err = ConvertToInterfacePrivkey(privKey)
	assert.NoError(t, err)
}

func TestSignRecoverable(t *testing.T) {
	priv, pub, err := crypto.GenerateSecp256k1Key(rand.Reader)
	require.NoError(t, err)
	hash := make([]byte, 32)
	_, err = rand.Read(hash)
	require.NoError(t, err)

	sig, err := SignRecoverable(priv, hash)
	require.NoError(t, err)
	assert.Equal(t, RecoverableSignatureSize, len(sig))
	recovered, err := RecoverPubkey(sig, hash)
	require.NoError(t, err)
	assert.Equal(t, true, recovered.Equals(pub), "Recovered key is not the key that signed")

	// Over another hash the signature gives another key, or none.
	other := make([]byte, 32)
	copy(other, hash)
	other[0] ^= 1
	if recovered, err = RecoverPubkey(sig, other); err == nil {
		assert.Equal(t, false, recovered.Equals(pub), "Recovered the signing key from another hash")
	}

	_, err = RecoverPubkey(sig[:64], hash)
	assert.ErrorContains(t, "signature has 64 bytes", err)
	_, err = RecoverPubkey(sig, hash[:31])
	assert.ErrorContains(t, "hash has 31 bytes", err)
	_, err = RecoverPubkey(make([]byte, RecoverableSignatureSize), hash)
	assert.ErrorContains(t, "could not recover public key", err)
	_, err = SignRecoverable(priv, hash[:31])
	assert.ErrorContains(t, "hash has 31 bytes", err)

	edPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	_, err = SignRecoverable(edPriv, hash)
	assert.ErrorContains(t, "could not cast to Secp256k1PrivateKey", err)
}
