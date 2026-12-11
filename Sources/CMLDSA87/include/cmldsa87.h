#ifndef CMLDSA87_H
#define CMLDSA87_H

#include <stddef.h>
#include <stdint.h>

// Byte-oriented bridge to the ML-DSA-87 (FIPS 204) implementation compiled
// inside swift-crypto's vendored BoringSSL, on the same pattern as CMLDSA44:
// the prefixed symbols are declared in cmldsa87.c and resolved at link time.

#define CMLDSA87_PUBLIC_KEY_BYTES 2592
#define CMLDSA87_SIGNATURE_BYTES 4627
#define CMLDSA87_SEED_BYTES 32

// All functions return 1 on success, 0 on failure (BoringSSL convention).

// Generates a fresh key pair, writing the encoded public key and the 32-byte
// seed the private key can be re-derived from.
int cmldsa87_generate_key(uint8_t out_public_key[CMLDSA87_PUBLIC_KEY_BYTES],
                          uint8_t out_seed[CMLDSA87_SEED_BYTES]);

// Re-derives the encoded public key from a seed.
int cmldsa87_public_from_seed(uint8_t out_public_key[CMLDSA87_PUBLIC_KEY_BYTES],
                              const uint8_t seed[CMLDSA87_SEED_BYTES]);

// Pure ML-DSA.Sign (hedged/randomized) over |msg| with |context|; the private
// key is expanded from |seed| for the duration of the call only.
int cmldsa87_sign(uint8_t out_signature[CMLDSA87_SIGNATURE_BYTES],
                  const uint8_t seed[CMLDSA87_SEED_BYTES],
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *context, size_t context_len);

// Pure ML-DSA.Verify over |msg| with |context|.
int cmldsa87_verify(const uint8_t public_key[CMLDSA87_PUBLIC_KEY_BYTES],
                    const uint8_t *signature, size_t signature_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *context, size_t context_len);

#endif
