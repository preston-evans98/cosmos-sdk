package leansphincs

import (
	"bytes"
	"crypto/sha256"

	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"
)

var _ cryptotypes.PubKey = (*PubKey)(nil)

const (
	TypeURL    = "/cosmos.crypto.leansphincs.PubKey"
	PubKeySize = pq.PublicKeySize
	// VerifyGas is a conservative devnet charge per verification, including
	// proofs of possession. Transaction byte costs are charged separately.
	VerifyGas uint64 = 25_000
)

// Address uses the demo's 20-byte Cosmos account format. ADR-034 rotations
// keep the account's existing address independently of this derivation.
func (pk *PubKey) Address() cryptotypes.Address {
	if len(pk.GetKey()) != PubKeySize {
		return nil
	}
	h := sha256.Sum256(pk.Key)
	return h[:20]
}

func (pk *PubKey) Type() string  { return "leansphincs" }
func (pk *PubKey) Bytes() []byte { return pk.GetKey() }
func (pk *PubKey) Equals(other cryptotypes.PubKey) bool {
	k, ok := other.(*PubKey)
	return ok && pk != nil && k != nil && bytes.Equal(pk.Key, k.Key)
}

// VerifySignature accepts the fixed-width message of the underlying primitive.
// The application is responsible for domain separation and wallet framing.
func (pk *PubKey) VerifySignature(msg, sig []byte) bool {
	return len(pk.GetKey()) == PubKeySize && len(msg) == pq.MessageSize && len(sig) == pq.SignatureSize && pq.Verify(pk.Key, msg, sig)
}
