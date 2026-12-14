#include "Security.h"
#include <cstring>
#include <Crypto.h>
#include <Curve25519.h>
#include <Ed25519.h>
#include <SHA256.h>
#include <pico/rand.h>

namespace Security {

bool verify(const uint8_t publicKey[KEY_LEN], const char *label,
            const uint8_t *a, size_t aLen, const uint8_t *b, size_t bLen,
            const uint8_t sig[SIGNATURE_LEN]) {
    uint8_t msg[192];
    const size_t labelLen = strlen(label);
    if (labelLen + aLen + bLen > sizeof(msg)) {
        return false;
    }
    memcpy(msg, label, labelLen);
    if (aLen > 0) {
        memcpy(msg + labelLen, a, aLen);
    }
    if (bLen > 0) {
        memcpy(msg + labelLen + aLen, b, bLen);
    }
    return Ed25519::verify(sig, publicKey, msg, labelLen + aLen + bLen);
}

// X25519 (RFC 7748). Curve25519::eval() does not clamp the scalar; Python's
// X25519 does, so clamp here.
static bool x25519(uint8_t out[KEY_LEN], const uint8_t privateKey[KEY_LEN], const uint8_t *point) {
    uint8_t s[KEY_LEN];
    memcpy(s, privateKey, KEY_LEN);
    s[0] &= 0xF8;
    s[31] &= 0x7F;
    s[31] |= 0x40;
    bool ok = Curve25519::eval(out, s, point);
    clean(s, sizeof(s));
    return ok;
}

bool openSeal(CTR<AES256> &ctr, const uint8_t privateKey[KEY_LEN], const uint8_t header[SEAL_HEADER_LEN]) {
    const uint8_t *ephemeral = header;
    const uint8_t *iv = header + KEY_LEN;

    uint8_t shared[KEY_LEN];
    bool ok = x25519(shared, privateKey, ephemeral);
    uint8_t any = 0;
    for (uint8_t v : shared) {
        any |= v;
    }
    ok = ok && any != 0;          // a low-order ephemeral key gives all zeros

    uint8_t key[KEY_LEN];
    SHA256 hmac;
    hmac.resetHMAC(shared, sizeof(shared));
    hmac.update(LABEL_ENCRYPTION, sizeof(LABEL_ENCRYPTION) - 1);
    hmac.update(ephemeral, KEY_LEN);
    hmac.finalizeHMAC(shared, sizeof(shared), key, sizeof(key));

    ok = ok && ctr.setKey(key, sizeof(key)) && ctr.setIV(iv, IV_LEN);
    clean(shared, sizeof(shared));
    clean(key, sizeof(key));
    return ok;
}

void nodePublicKey(uint8_t out[KEY_LEN], const uint8_t privateKey[KEY_LEN]) {
    x25519(out, privateKey, nullptr);   // nullptr: the base point 9
}

void newChallenge(uint8_t out[CHALLENGE_LEN]) {
    static_assert(sizeof(rng_128_t) == CHALLENGE_LEN, "a challenge is one get_rand_128()");
    rng_128_t r;
    get_rand_128(&r);
    memcpy(out, &r, CHALLENGE_LEN);
}

} // namespace Security
