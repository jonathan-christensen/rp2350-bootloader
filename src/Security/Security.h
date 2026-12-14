#pragma once
// Public-key security for SecurityAccess (UDS/UDS.cpp), firmware downloads
// (Download.cpp) and re-keying. Scope: the CAN bus. Nothing secret is sent and
// nothing on the bus can be replayed. Must match canflash.py.
//
// Two key pairs:
//   signing key  Ed25519. The tester has the private half; the node has the
//                public half (BootloaderSettings::getSigningKey). It signs
//                unlocks, images and re-keys.
//   node key     X25519. The node has the private half
//                (BootloaderSettings::getNodeKey); the tester encrypts to the
//                public half.
#include <cstddef>
#include <cstdint>
#include <AES.h>
#include <CTR.h>

namespace Security {

constexpr size_t KEY_LEN = 32;        // Ed25519 public key, X25519 private or public key
constexpr size_t SIGNATURE_LEN = 64;  // Ed25519
constexpr size_t CHALLENGE_LEN = 16;
constexpr size_t IV_LEN = 16;

// Sealed data (encrypted to a node key):
//   ephemeral X25519 public key (32) | IV (16) | AES-256-CTR ciphertext
// AES key = HMAC-SHA256(X25519(node key, ephemeral key), LABEL_ENCRYPTION | ephemeral key)
constexpr size_t SEAL_HEADER_LEN = KEY_LEN + IV_LEN;

// Every signed message starts with one of these, so a signature for one
// purpose is never valid for another.
constexpr char LABEL_UNLOCK[]        = "rp2350-bootloader unlock";
constexpr char LABEL_INTEGRITY[]     = "rp2350-bootloader integrity";
constexpr char LABEL_REKEY_SIGNING[] = "rp2350-bootloader rekey signing";
constexpr char LABEL_REKEY_NODE[]    = "rp2350-bootloader rekey node";
constexpr char LABEL_ENCRYPTION[]    = "rp2350-bootloader encryption";

// True when sig is publicKey's Ed25519 signature over label | a | b.
bool verify(const uint8_t publicKey[KEY_LEN], const char *label,
            const uint8_t *a, size_t aLen, const uint8_t *b, size_t bLen,
            const uint8_t sig[SIGNATURE_LEN]);

// Keys ctr to decrypt the ciphertext after header, sealed to the node key
// whose private half is privateKey. False if the header is unusable.
bool openSeal(CTR<AES256> &ctr, const uint8_t privateKey[KEY_LEN], const uint8_t header[SEAL_HEADER_LEN]);

// The X25519 public key that belongs to privateKey.
void nodePublicKey(uint8_t out[KEY_LEN], const uint8_t privateKey[KEY_LEN]);

// Random bytes for a challenge or seed (RP2350 TRNG).
void newChallenge(uint8_t out[CHALLENGE_LEN]);

} // namespace Security
