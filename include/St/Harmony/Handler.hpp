/**
 * @file Handler.hpp
 * @brief Unified Packet Handler primitive for Harmony, Bough, and Petrify.
 */

#ifndef ST_HARMONY_HANDLER_HPP
#define ST_HARMONY_HANDLER_HPP

#include "Packet.hpp"
#include "../Record/Func.hpp"

namespace Record {
struct Handle;
class Bough;
} // namespace Record
namespace Harmony {

using Handler = Record::Func<bool(Record::Handle &, const Packet &)>;

} // namespace Harmony

#endif // ST_HARMONY_HANDLER_HPP
