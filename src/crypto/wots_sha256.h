// Copyright (c) 2026 The WOTS-39 Authors
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_WOTS_SHA256_H
#define BITCOIN_CRYPTO_WOTS_SHA256_H

#include <array>
#include <cstdint>
#include <vector>

#include <uint256.h>

namespace WOTS39 {

// ── WOTS+ parameters (w=256, recommended) ────────────────────────────────────
static constexpr int WOTS_N        = 32;    // SHA-256 output bytes
static constexpr int WOTS_W        = 256;   // Winternitz parameter
static constexpr int WOTS_L1       = 32;    // message chains (one per byte of hash)
static constexpr int WOTS_L2       = 2;     // checksum chains
static constexpr int WOTS_L        = 34;    // total chains (L1 + L2)
static constexpr int WOTS_SIG_SIZE = 34 * 32; // 1088 bytes

// ── Merkle Key Tree parameters (N=64 slots per address) ──────────────────────
// Each P2WOTS address commits to a Merkle root of WOTS_TREE_SLOTS independent
// one-time WOTS keys.  Any unused slot key may authorise a spend.  This allows:
//   - Safe address reuse: each UTXO sent to the same address is spent with a
//     fresh, independent slot key — the one-time property is never violated.
//   - Safe RBF: each replacement transaction uses a fresh slot key, so two
//     signed attempts for the same UTXO never share key material.
static constexpr int WOTS_TREE_HEIGHT = 6;   // log2(WOTS_TREE_SLOTS)
static constexpr int WOTS_TREE_SLOTS  = 64;  // 2^WOTS_TREE_HEIGHT

// Total witness items: WOTS_L sig elements + slot_nonce + key_index + auth path
static constexpr int WOTS_WITNESS_ITEMS = WOTS_L + 1 + 1 + WOTS_TREE_HEIGHT; // 42

// ── Multi-sig policy parameters ───────────────────────────────────────────────
//
// k-of-n P2WOTS multi-sig uses the same 34-byte scriptPubKey (OP_3 || PUSH32)
// but the 32-byte program is a multi-sig commitment rather than a single Merkle root:
//   multisig_commitment = SHA256("wots39-multisig-v1" || k || n || root[0] || ... || root[n-1])
//
// Spending witness (1 + n + k * WOTS_MULTISIG_ITEMS_PER_SIGNER items):
//   stack[0]                 header {k, n} (2 bytes)
//   stack[1..n]              merkle_root[0..n-1] (n × 32 bytes)
//   Per signer p in [0, k):  43 items each:
//     stack[1+n + p*43 + 0]       signer_index (1 byte, selects one of the n roots)
//     stack[1+n + p*43 + 1..34]   WOTS+ sig elements (34 × 32 bytes)
//     stack[1+n + p*43 + 35]      slot_nonce (32 bytes)
//     stack[1+n + p*43 + 36]      key_index (1 byte, 0-63)
//     stack[1+n + p*43 + 37..42]  auth_path (6 × 32 bytes)
//
// Interpreter detects multi-sig when stack.size() != WOTS_WITNESS_ITEMS (42) and
// stack[0].size() == 2 (the {k,n} header).
//
// Size examples:
//   1-of-1  → 45 items  (single signer with explicit header; prefer plain P2WOTS)
//   2-of-2  → 89 items  (Lightning channel funding)
//   2-of-3  → 90 items  (~730 vbytes)
//   3-of-5  → 140 items (~1060 vbytes)
static constexpr int WOTS_MULTISIG_ITEMS_PER_SIGNER = 1 + WOTS_L + 1 + 1 + WOTS_TREE_HEIGHT; // 43
static constexpr int WOTS_MULTISIG_MAX_N = 20; // maximum signers in a P2WOTS policy

// ── Domain separators — byte counts are LOAD-BEARING ─────────────────────────
//   "wots-bm-v1--"      12 bytes  bitmask for WOTS+ chain step
//   "wots-key-v1"       11 bytes  key for WOTS+ chain step
//   "wots-sk-v1"        10 bytes  secret key element derivation
//   "wots39-addr-v1"    14 bytes  per-address nonce from mskWOTS + address_index
//   "wots39-slot-v1"    14 bytes  per-slot nonce within a Merkle key tree
//   "wots39-msg-v1"     13 bytes  message hash with domain separation
//   "wots39-leaf-v1"    14 bytes  Merkle tree leaf hash
//   "wots39-node-v1"    14 bytes  Merkle tree internal node hash

// ── Merkle Key Tree Address Derivation ───────────────────────────────────────
//
//   address_nonce  = ComputeAddressNonce(mskWOTS, address_index)
//   slot_nonce[i]  = ComputeSlotNonce(mskWOTS, address_nonce, i)
//   wots_pk[i]     = GenerateWOTSPK(mskWOTS, slot_nonce[i])
//   leaf[i]        = WotsMerkleLeaf(wots_pk[i])
//   address_commitment = MerkleRoot over leaf[0..63]
//
//   scriptPubKey = OP_3 (0x53) || PUSH32 (0x20) || address_commitment
//
//   Spending witness (42 items):
//     sig[0..33]      — WOTS+ signature elements under slot_nonce[key_index]
//     slot_nonce      — domain separator for the chosen slot (witness item 34)
//     key_index       — which of the 64 slots is being used (witness item 35)
//     auth_path[0..5] — 6 Merkle sibling nodes proving slot membership (items 36-41)
//
// Double-spend prevention: the UTXO set ensures each output is spent at most once.
// Address reuse and RBF are safe because each signing operation uses a distinct
// slot key; no two signatures ever share the same WOTS key material.

// ── Address nonce derivation ──────────────────────────────────────────────────

// Derive the per-address nonce.  Increment address_index for each new address.
// address_nonce = SHA256("wots39-addr-v1" || mskWOTS || uint64_be(address_index))
uint256 ComputeAddressNonce(const uint256& mskWOTS, uint64_t address_index);

// Derive the per-slot nonce — domain separator for one WOTS key within the tree.
// slot_nonce = SHA256("wots39-slot-v1" || mskWOTS || address_nonce || uint64_be(slot_index))
uint256 ComputeSlotNonce(const uint256& mskWOTS, const uint256& address_nonce, uint64_t slot_index);

// ── Merkle Key Tree ───────────────────────────────────────────────────────────

// Hash a WOTS public key into a Merkle tree leaf.
// leaf = SHA256("wots39-leaf-v1" || wots_pk)
uint256 WotsMerkleLeaf(const uint256& wots_pk);

// Hash two child nodes into a Merkle tree internal node.
// node = SHA256("wots39-node-v1" || left || right)
uint256 WotsMerkleNode(const uint256& left, const uint256& right);

// Compute the Merkle root for all WOTS_TREE_SLOTS slot keys derived from
// mskWOTS and address_nonce.  This is the 32-byte address commitment.
uint256 ComputeMerkleRoot(const uint256& mskWOTS, const uint256& address_nonce);

// Generate the authentication path (WOTS_TREE_HEIGHT sibling nodes) that proves
// slot key slot_index is a member of the Merkle tree.
std::array<uint256, WOTS_TREE_HEIGHT> GenerateAuthPath(
    const uint256& mskWOTS,
    const uint256& address_nonce,
    uint64_t slot_index);

// Verify that wots_pk at position slot_index belongs to the Merkle tree with the
// given root.  Returns true iff the authentication path is valid.
bool VerifyAuthPath(
    const uint256& wots_pk,
    uint64_t slot_index,
    const std::array<uint256, WOTS_TREE_HEIGHT>& auth_path,
    const uint256& merkle_root);

// Compute the k-of-n P2WOTS multi-sig policy commitment.
// multisig_commitment = SHA256("wots39-multisig-v1" || k || n || root[0] || ... || root[n-1])
// merkle_roots must have exactly n elements, where 1 ≤ k ≤ n ≤ WOTS_MULTISIG_MAX_N.
uint256 ComputeMultiSigCommitment(uint8_t k, uint8_t n, const std::vector<uint256>& merkle_roots);

// ── Core WOTS+ primitives ─────────────────────────────────────────────────────

// Compute the message hash from the P2WOTS sighash.
// msgHash = SHA256("wots39-msg-v1" || sighash)
uint256 ComputeMsgHash(const uint256& sighash);

// Derive secret key element i using slot_nonce as domain separator.
// sk[i] = SHA256(mskWOTS || "wots-sk-v1" || slot_nonce || uint64_be(i))
uint256 DeriveSK(const uint256& mskWOTS, const uint256& nonce, uint64_t i);

// Apply one WOTS+ chain step at position j.
// bitmask = SHA256("wots-bm-v1--" || nonce || chainIdx_be8 || j_be8)
// key     = SHA256("wots-key-v1"  || nonce || chainIdx_be8 || j_be8)
// result  = SHA256(key || (x XOR bitmask))
uint256 ChainStep(const uint256& x, uint64_t j,
                  const uint256& nonce, uint64_t chainIdx);

// Apply chain from step `from` (inclusive) to `to` (exclusive).
uint256 ChainUp(const uint256& x, uint64_t from, uint64_t to,
                const uint256& nonce, uint64_t chainIdx);

// Encode 32-byte message hash into 34 base-256 digits with checksum (w=256).
// digits[0..31] = bytes of msgHash; digits[32..33] = 2-byte checksum.
std::array<uint8_t, WOTS_L> BaseWEncode(const uint256& msgHash);

// Generate WOTS public key commitment using slot_nonce as domain separator.
// Returns: SHA256(pk[0] || ... || pk[33])  where pk[i] = ChainUp(sk[i], 0, 255, nonce, i)
uint256 GenerateWOTSPK(const uint256& mskWOTS, const uint256& nonce);

// Produce a WOTS+ signature (1088 bytes = 34 x 32).
// sig[i] = ChainUp(sk[i], 0, digits[i], nonce, i)
std::vector<uint8_t> Sign(const uint256& mskWOTS,
                           const uint256& nonce,
                           const uint256& msgHash);

// Verify a WOTS+ signature (sig must be exactly 1088 bytes).
// Returns true iff SHA256(reconstructed_tips) == wotsPK.
bool Verify(const uint256& wotsPK,
            const uint256& nonce,
            const uint256& msgHash,
            const std::vector<uint8_t>& sig);

// Verify from WOTS_L separate 32-byte stack elements (witness stack form).
bool VerifyFromStackElements(
    const uint256& wotsPK,
    const uint256& nonce,
    const uint256& msgHash,
    const std::vector<std::vector<uint8_t>>& sigElements);

// Legacy helper retained for test compatibility — same as ComputeAddressNonce
// but named to match prior per-UTXO nonce interface.
inline uint256 ComputeWotsNonce(const uint256& mskWOTS, uint64_t index) {
    return ComputeAddressNonce(mskWOTS, index);
}

} // namespace WOTS39

#endif // BITCOIN_CRYPTO_WOTS_SHA256_H
