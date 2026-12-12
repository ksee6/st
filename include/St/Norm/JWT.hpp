/**
 * @file JWT.hpp
 * @brief JSON Web Token (JWT) HS256 sealing and verification for Ksee.
 */

#ifndef ST_FORMAT_JWT_HPP
#define ST_FORMAT_JWT_HPP

#include "../St.hpp"
#include "../Record/String.hpp"
#include "../Record/Bough.hpp"

namespace Norm {

class JWT {
public:
    static Record::String seal(const Record::Bough &bough, const Record::String &key = "");
    static Record::String seal(const Record::Bough *bough, const Record::String &key = "");
    static Record::String seal(const Record::String &jsonPayload, const Record::String &key = "");

    static Record::Bough open(const Record::String &token, const Record::String &key = "");
    static bool verify(const Record::String &token, const Record::String &key = "");
};

} // namespace Norm

#endif // ST_FORMAT_JWT_HPP

