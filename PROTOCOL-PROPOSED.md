# Proposed Protocol Notes

Open items to consider as later layers are designed; settled decisions live in [PROTOCOL.md](PROTOCOL.md).

## Encryption

- **Key-committing AEAD (preventing forkless equivocation).** Standard `ChaCha20-Poly1305` and `AES-GCM` are not key-committing: because the Poly1305 / GHASH authentication tag is polynomial algebra over key-derived values, a malicious author who chooses two symmetric keys `K_a` and `K_b` can craft a single `SignedAction` ciphertext that decrypts cleanly to two different valid plaintexts for two different recipients—equivocating without forking their chain. When payload encryption is added, consider using the full 32-byte `blake3::derive_key` commitment of the symmetric key as the envelope's `key_id` (and binding it in AAD), so readers verify the key commitment before decrypting (`2^128` collision resistance, avoiding the `2^64` offline birthday bound of a 16-byte tag).
