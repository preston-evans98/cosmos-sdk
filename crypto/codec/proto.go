package codec

import (
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/crypto/keys/ed25519"
	"github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	"github.com/cosmos/cosmos-sdk/crypto/keys/multisig"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256r1"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
)

// RegisterInterfaces registers the sdk.Tx interface.
func RegisterInterfaces(registry codectypes.InterfaceRegistry) {
	var pk *cryptotypes.PubKey
	registry.RegisterInterface("cosmos.crypto.PubKey", pk)
	registry.RegisterImplementations(pk, &ed25519.PubKey{})
	registry.RegisterImplementations((*accountKey)(nil), &leansphincs.PubKey{})
	registry.RegisterImplementations(pk, &secp256k1.PubKey{})
	registry.RegisterImplementations(pk, &multisig.LegacyAminoPubKey{})

	var priv *cryptotypes.PrivKey
	registry.RegisterInterface("cosmos.crypto.PrivKey", priv)
	registry.RegisterImplementations(priv, &secp256k1.PrivKey{})
	registry.RegisterImplementations(priv, &ed25519.PrivKey{})
	secp256r1.RegisterInterfaces(registry)
}

// A separate registry interface keeps leanSPHINCS out of validator keys,
// multisig members and other users of the general crypto.PubKey interface.
type accountKey interface{ cryptotypes.PubKey }

func UnpackAccountPubKey(unpacker codectypes.AnyUnpacker, key *codectypes.Any) error {
	if key.GetTypeUrl() == leansphincs.TypeURL {
		return unpacker.UnpackAny(key, new(accountKey))
	}
	return unpacker.UnpackAny(key, new(cryptotypes.PubKey))
}
