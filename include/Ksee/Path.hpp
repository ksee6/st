/**
 * @file Path.hpp
 * @brief Pure hierarchical Path extending directly and only Array<String>.
 */

#ifndef KSEE_PATH_HPP
#define KSEE_PATH_HPP

#include "Ksee.hpp"
#include "Array.hpp"
#include "String.hpp"

namespace Ksee {

class Path : public Array<String> {
public:
    // Inherit constructors from Array<String>
    using Array<String>::Array;

    // Constructors
    Path();
    Path(const Path &other) = default;
    Path(Path &&other) noexcept = default;
    Path(const String &str);
    Path(const char *str);
    Path(const Array<String> &other);
    Path(Array<String> &&other) noexcept;
    Path(const Array<u32> &parts);

    Path &operator=(const Path &other) = default;
    Path &operator=(Path &&other) noexcept = default;
    Path &operator=(const String &str);
    Path &operator=(const char *str);

    // Static constants
    static const Path Back;
    static const Path Self;

    // Type / Mode checks
    bool isBack() const;
    bool isSelf() const;
    bool isRoot() const;

    // Common path computation with wildcard support (* and **)
    Path common(const Path &other) const;

    // Wildcard capture matching (* and ** in this path against other)
    Array<String> match(const Path &other) const;

    // Inline predicate / query-op helpers on the last segment (e.g. "node?k=v&k2>3")
    String get(const String &key) const;
    bool has(const String &key) const;
    String op(const String &key) const;
    void set(const String &key, const String &value, const String &opStr = "=");

    // Range & index helpers on the last segment (e.g. "...[from:to]", "...[x:]", "...[:x]", "...[x]", "...[]")
    bool hasRangeFrom() const;
    usz rangeFrom() const;
    bool hasRangeTo() const;
    usz rangeTo() const;
    bool hasPos() const;
    usz pos() const;
    bool hasPosAppend() const;
    bool hasRange() const { return hasRangeFrom() || hasRangeTo() || hasPos() || hasPosAppend(); }
    Path stripRange() const;
    String name() const;

    // Serialization
    String toString() const;
};

} // namespace Ksee

#endif // KSEE_PATH_HPP
