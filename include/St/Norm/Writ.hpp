/**
 * @file Writ.hpp
 * @brief Trust token and capability delegation tree (Writ) for Ksee.
 */

#ifndef ST_AUTH_WRIT_HPP
#define ST_AUTH_WRIT_HPP

#include "../St.hpp"
#include "../Record/String.hpp"
#include "../Record/Array.hpp"
#include "../Record/Bough.hpp"
#include "../Record/Elliptic.hpp"
#include "../Record/Hash.hpp"

namespace Norm {

class Writ {
public:
    /**
     * @brief Computes a deterministic 16-byte BLAKE3 hash of the writ.
     * Strips any 'vouch' and 'hash' fields and deterministically sorts all keys.
     * If a secret is provided, it is appended before hashing.
     */
    static Record::String canonicalHash(const Record::Bough &writ, const Record::String &secret = "");

    /**
     * @brief Adds a vouch (8B public key prefix + 64B Ed25519 signature) to the writ.
     * Signs the deterministic canonical bytes of the tree without vouches.
     */
    static void vouch(const Record::Keypair &us, Record::Bough &writ);

    /**
     * @brief Removes vouches signed by 'us' from the writ.
     */
    static void unvouch(const Record::Keypair &us, Record::Bough &writ);

    /**
     * @brief Removes all vouches from the writ.
     */
    static void unvouch(Record::Bough &writ);

    /**
     * @brief Computes and adds a 16-byte BLAKE3 symmetric hash using the private key.
     */
    static void hash(const Record::Keypair &us, Record::Bough &writ);
    static void hash(const Record::String &secret, Record::Bough &writ);

    /**
     * @brief Removes the hash field from the writ.
     */
    static void unhash(const Record::Keypair &us, Record::Bough &writ);
    static void unhash(const Record::String &secret, Record::Bough &writ);
    static void unhash(Record::Bough &writ);

    /**
     * @brief Validates writs and builds all possible chains of trust.
     * @param leafPublicHints Optional public keys / hints identifying leaf writs.
     * @param allWrits Pool of all writs.
     * @param roots Trusted roots (can be 32B public keys, private keys, or secrets).
     * @param now Current epoch ms. If 0, 'starts' and 'expires' are ignored.
     * @return Record::Array of chains of trust (each chain is an Record::Array<Record::Bough> ordered root to leaf).
     */
    static Record::Array<Record::Array<Record::Bough>> validate(
        const Record::Array<Record::String> &leafPublicHints,
        const Record::Array<Record::Bough> &allWrits,
        const Record::Array<Record::String> &roots,
        u64 now = 0
    );

    /**
     * @brief Merges and masks permission rules across a chain of trust.
     * Parents mask first; children cannot elevate permissions beyond parent constraints.
     * Returns an effective permission Tree that can be queried with query("path").
     */
    static Record::Bough mask(const Record::Array<Record::Bough> &chain);
};

} // namespace Norm

#endif // ST_AUTH_WRIT_HPP
