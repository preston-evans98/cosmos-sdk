package leansphincs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"
	"github.com/stretchr/testify/require"
)

func walletFixture(t testing.TB) (*PubKey, []byte, []byte) {
	t.Helper()
	sk, err := pq.GenerateKey(bytes.Repeat([]byte{7}, pq.SeedSize), pq.Standard)
	require.NoError(t, err)
	pk := &PubKey{Key: sk.PublicKey()}
	digest := ProofDigest("celestiadev", "test", []byte("proof"))
	account := bytes.Repeat([]byte{3}, 20)
	signature, err := sk.Sign(WalletMessage(digest, 1337, account))
	require.NoError(t, err)
	envelope := binary.BigEndian.AppendUint32(nil, 1337)
	envelope = append(envelope, account...)
	envelope = append(envelope, 1)
	envelope = append(envelope, verifier...)
	envelope = append(envelope, crypto.Keccak256(pk.Key)...)
	envelope = append(envelope, pk.Key...)
	return pk, digest, append(envelope, signature...)
}

func TestWalletEnvelope(t *testing.T) {
	pk, digest, signature := walletFixture(t)
	h := sha256.Sum256(pk.Key)
	require.Equal(t, h[:20], []byte(pk.Address()))
	require.Nil(t, (&PubKey{Key: []byte{1}}).Address())
	require.True(t, pk.VerifyWallet(digest, signature))
	for _, i := range []int{0, 4, prefixSize, prefixSize + 1, keyOffset - 32, keyOffset, WalletSignatureSize - 1} {
		signature[i] ^= 1
		require.False(t, pk.VerifyWallet(digest, signature), "offset %d", i)
		signature[i] ^= 1
	}
	require.False(t, pk.VerifyWallet(digest[:31], signature))
	require.False(t, pk.VerifyWallet(digest, signature[:len(signature)-1]))
	require.False(t, pk.VerifyWallet(digest, append(signature, 0)))
	require.False(t, pk.VerifyWallet(ProofDigest("test-app", "test", []byte("proof")), signature))
	require.False(t, pk.VerifyWallet(ProofDigest("celestiadev", "other", []byte("proof")), signature))
	require.False(t, pk.VerifyWallet(ProofDigest("celestiadev", "test", []byte("other")), signature))
	pk.Key[0] ^= 1
	require.False(t, pk.VerifyWallet(digest, signature))
}

func BenchmarkWalletVerification(b *testing.B) {
	pk, digest, sig := walletFixture(b)
	for b.Loop() {
		if !pk.VerifyWallet(digest, sig) {
			b.Fatal("verification failed")
		}
	}
}
