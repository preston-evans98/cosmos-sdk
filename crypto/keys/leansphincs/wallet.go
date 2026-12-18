package leansphincs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	"github.com/ethereum/go-ethereum/crypto"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"
)

const (
	// Wire format: big-endian uint32 EVM chain ID, 20-byte account,
	// then MetaMask's v1 verifier, key commitment, key and signature.
	prefixSize          = 4 + 20
	keyOffset           = prefixSize + 1 + 20 + 32
	WalletSignatureSize = keyOffset + PubKeySize + pq.SignatureSize
	verifier            = "\x67\xc3\xc9\xcd\x3b\xce\xbe\x23\x66\x0b\x1c\xff\x28\x99\xe2\xb4\x55\x7b\x6d\x87"
)

func hash(text string) []byte { return crypto.Keccak256([]byte(text)) }

// WalletMessage implements the experimental LeanAccount v1 EIP-712 wrapper.
// The EVM account and chain identify the wallet domain only. Authorization
// comes from the Cosmos account key. There is no Ethereum state lookup.
func WalletMessage(digest []byte, chain uint32, account []byte) []byte {
	if len(digest) != 32 || len(account) != 20 || (chain != 1337 && chain != 0x2a0f1895) {
		return nil
	}
	var chainWord, addressWord [32]byte
	binary.BigEndian.PutUint32(chainWord[28:], chain)
	copy(addressWord[12:], account)
	domain := crypto.Keccak256(hash("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"), hash("LeanAccount"), hash("1"), chainWord[:], addressWord[:])
	body := crypto.Keccak256(hash("AccountMessage(bytes32 hash)"), digest)
	msg := make([]byte, pq.MessageSize)
	copy(msg, crypto.Keccak256([]byte{0x19, 0x01}, domain, body))
	return msg
}

// VerifyWallet checks every byte of the envelope against this authorized key.
func (pk *PubKey) VerifyWallet(digest, envelope []byte) bool {
	if len(pk.GetKey()) != PubKeySize || len(envelope) != WalletSignatureSize {
		return false
	}
	if envelope[prefixSize] != 1 || !bytes.Equal(envelope[prefixSize+1:keyOffset-32], []byte(verifier)) ||
		!bytes.Equal(envelope[keyOffset-32:keyOffset], crypto.Keccak256(pk.Key)) ||
		!bytes.Equal(envelope[keyOffset:keyOffset+PubKeySize], pk.Key) {
		return false
	}
	msg := WalletMessage(digest, binary.BigEndian.Uint32(envelope[:4]), envelope[4:prefixSize])
	return pk.VerifySignature(msg, envelope[keyOffset+PubKeySize:])
}

// ProofDigest is a separate typed approval by the new key. The final field
// commits to the SDK's complete ADR-034 ChangePubKeySignBytes.
func ProofDigest(chainID, address string, signBytes []byte) []byte {
	domain := crypto.Keccak256(hash("EIP712Domain(string name,string version)"), hash("Celestia"), hash("1"))
	commitment := sha256.Sum256(signBytes)
	body := crypto.Keccak256(hash("AcceptCelestiaKey(string network,string action,string account,bytes32 proofHash)"),
		hash(chainID), hash("Accept account key"), hash(address), commitment[:])
	return crypto.Keccak256([]byte{0x19, 0x01}, domain, body)
}
