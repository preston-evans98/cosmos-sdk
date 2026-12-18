package keeper_test

import (
	"bytes"
	"encoding/binary"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"

	storetypes "cosmossdk.io/store/types"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	"github.com/cosmos/cosmos-sdk/x/auth/types"
)

func (suite *KeeperTestSuite) TestChangePubKeyLeanSPHINCS() {
	require := suite.Require()
	suite.ctx = suite.ctx.WithChainID("test-app").WithConsensusParams(cmtproto.ConsensusParams{Version: &cmtproto.VersionParams{App: 13}})
	require.NoError(suite.accountKeeper.Params.Set(suite.ctx, types.DefaultParams()))
	acc, _ := suite.newAccountWithPubKey()
	addr := acc.GetAddress()
	sk, err := pq.GenerateKey(bytes.Repeat([]byte{1}, pq.SeedSize), pq.Standard)
	require.NoError(err)
	pk := &lean.PubKey{Key: sk.PublicKey()}
	proof := types.ChangePubKeySignBytes("test-app", acc.GetAccountNumber(), addr, pk)
	sig, err := sk.Sign(lean.WalletMessage(lean.ProofDigest("test-app", addr.String(), proof), 1337, addr))
	require.NoError(err)
	env := binary.BigEndian.AppendUint32(nil, 1337)
	env = append(env, addr...)
	env = append(env, 1)
	env = append(env, common.FromHex("0x67c3c9cd3bcebe23660b1cff2899e2b4557b6d87")...)
	env = append(env, crypto.Keccak256(pk.Key)...)
	env = append(env, pk.Key...)
	msg, err := types.NewMsgChangePubKey(addr.String(), pk, append(env, sig...))
	require.NoError(err)
	bz, err := suite.encCfg.Codec.Marshal(msg)
	require.NoError(err)
	var decoded types.MsgChangePubKey
	require.NoError(suite.encCfg.Codec.Unmarshal(bz, &decoded))
	_, err = suite.msgServer.ChangePubKey(suite.ctx.WithChainID("celestia"), &decoded)
	require.ErrorIs(err, sdkerrors.ErrNotSupported)
	_, err = suite.msgServer.ChangePubKey(suite.ctx.WithConsensusParams(cmtproto.ConsensusParams{}), &decoded)
	require.ErrorIs(err, sdkerrors.ErrNotSupported)
	decoded.PubKeySignature[4] ^= 1
	_, err = suite.msgServer.ChangePubKey(suite.ctx, &decoded)
	require.ErrorIs(err, sdkerrors.ErrUnauthorized)
	require.True(acc.GetPubKey().Equals(suite.accountKeeper.GetAccount(suite.ctx, addr).GetPubKey()))
	decoded.PubKeySignature[4] ^= 1
	ctx := suite.ctx.WithGasMeter(storetypes.NewInfiniteGasMeter())
	_, err = suite.msgServer.ChangePubKey(ctx, &decoded)
	require.NoError(err)
	require.GreaterOrEqual(ctx.GasMeter().GasConsumed(), lean.VerifyGas)
	got := suite.accountKeeper.GetAccount(ctx, addr)
	require.True(pk.Equals(got.GetPubKey()))
	require.Equal(addr, got.GetAddress())
}
