package codec_test

import (
	"testing"

	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	cryptocodec "github.com/cosmos/cosmos-sdk/crypto/codec"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	"github.com/cosmos/cosmos-sdk/crypto/keys/multisig"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	"github.com/cosmos/cosmos-sdk/types/tx"
	auth "github.com/cosmos/cosmos-sdk/x/auth/types"
	staking "github.com/cosmos/cosmos-sdk/x/staking/types"
	"github.com/stretchr/testify/require"
)

func TestLeanAccountKeyScope(t *testing.T) {
	reg := codectypes.NewInterfaceRegistry()
	cryptocodec.RegisterInterfaces(reg)
	key := &lean.PubKey{Key: make([]byte, lean.PubKeySize)}
	// Use an uncached Any each time, as the decoder would on the wire.
	wire := func() *codectypes.Any {
		a, err := codectypes.NewAnyWithValue(key)
		require.NoError(t, err)
		return &codectypes.Any{TypeUrl: a.TypeUrl, Value: a.Value}
	}
	require.NoError(t, (&tx.SignerInfo{PublicKey: wire()}).UnpackInterfaces(reg))
	require.NoError(t, (&auth.MsgChangePubKey{PubKey: wire()}).UnpackInterfaces(reg))
	require.NoError(t, (&auth.BaseAccount{PubKey: wire()}).UnpackInterfaces(reg))
	require.Error(t, reg.UnpackAny(wire(), new(cryptotypes.PubKey)))
	require.Error(t, (&staking.MsgCreateValidator{Pubkey: wire()}).UnpackInterfaces(reg))
	require.Error(t, (&multisig.LegacyAminoPubKey{Threshold: 1, PubKeys: []*codectypes.Any{wire()}}).UnpackInterfaces(reg))
}
