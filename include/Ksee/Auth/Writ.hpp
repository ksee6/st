/**
 * @file Writ.hpp
 * @brief Trust token and capability delegation tree (Writ) for Ksee.
 */

#ifndef KSEE_AUTH_WRIT_HPP
#define KSEE_AUTH_WRIT_HPP

#include "../Ksee.hpp"
#include "../String.hpp"
#include "../Array.hpp"
#include "../Bough.hpp"
#include "../Algorithm/ECC.hpp"
#include "../Algorithm/Hash.hpp"

namespace Ksee {

class Writ {
public:
    /**
     * @brief Computes a deterministic 16-byte BLAKE3 hash of the writ.
     * Strips any 'vouch' and 'hash' fields and deterministically sorts all keys.
     * If a secret is provided, it is appended before hashing.
     */
    static String canonicalHash(const Bough &writ, const String &secret = "");

    /**
     * @brief Adds a vouch (8B public key prefix + 64B Ed25519 signature) to the writ.
     * Signs the deterministic canonical bytes of the tree without vouches.
     */
    static void vouch(const EdKeypair &us, Bough &writ);

    /**
     * @brief Removes vouches signed by 'us' from the writ.
     */
    static void unvouch(const EdKeypair &us, Bough &writ);

    /**
     * @brief Removes all vouches from the writ.
     */
    static void unvouch(Bough &writ);

    /**
     * @brief Computes and adds a 16-byte BLAKE3 symmetric hash using the private key.
     */
    static void hash(const EdKeypair &us, Bough &writ);
    static void hash(const String &secret, Bough &writ);

    /**
     * @brief Removes the hash field from the writ.
     */
    static void unhash(const EdKeypair &us, Bough &writ);
    static void unhash(const String &secret, Bough &writ);
    static void unhash(Bough &writ);

    /**
     * @brief Validates writs and builds all possible chains of trust.
     * @param leafPublicHints Optional public keys / hints identifying leaf writs.
     * @param allWrits Pool of all writs.
     * @param roots Trusted roots (can be 32B public keys, private keys, or secrets).
     * @param now Current epoch ms. If 0, 'starts' and 'expires' are ignored.
     * @return Array of chains of trust (each chain is an Array<Bough> ordered root to leaf).
     */
    static Array<Array<Bough>> validate(
        const Array<String> &leafPublicHints,
        const Array<Bough> &allWrits,
        const Array<String> &roots,
        u64 now = 0
    );

    /**
     * @brief Merges and masks permission rules across a chain of trust.
     * Parents mask first; children cannot elevate permissions beyond parent constraints.
     * Returns an effective permission Tree that can be queried with query("path").
     */
    static Bough mask(const Array<Bough> &chain);
};

} // namespace Ksee

#endif // KSEE_AUTH_WRIT_HPP
