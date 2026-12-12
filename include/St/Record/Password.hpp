/**
 * @file Password.hpp
 * @brief Standalone Argon2id password-based key derivation function (PBKDF) for Ksee.
 */

#ifndef ST_ALGORITHM_PASSWORD_HPP
#define ST_ALGORITHM_PASSWORD_HPP

#include "../St.hpp"
#include "String.hpp"

namespace Record {

String pbkdf(const String &input, u64 salt, const String &domain,
                         usz outputLength = 32, u32 kilobytes = 19, u32 time = 2);

} // namespace Record

#endif // ST_ALGORITHM_PASSWORD_HPP

