/**
 * @file Tensor.hpp
 * @brief Tensor, statistical operations, trigonometry, and random math utilities for ::Reason.
 */

#ifndef ST_REASON_TENSOR_HPP
#define ST_REASON_TENSOR_HPP

#include "../St.hpp"
#include "../Record/Array.hpp"
#include "../Record/String.hpp"
#include <cmath>

namespace Reason {

// -----------------------------------------------------------------------------
// Trigonometry & Math Constants
// -----------------------------------------------------------------------------

static constexpr f32 TWO_PI = 6.28318530717958647692f;
static constexpr f32 HALF_PI = 1.57079632679489661923f;

inline f32 degToRad(f32 deg) { return deg * (PI / 180.0f); }
inline f32 radToDeg(f32 rad) { return rad * (180.0f / PI); }

#if defined(_MSC_VER) && !defined(__clang__)
#include <math.h>
inline f32 sin(f32 x) { return ::sinf(x); }
inline f32 cos(f32 x) { return ::cosf(x); }
inline f32 tan(f32 x) { return ::tanf(x); }
inline f32 asin(f32 x) { return ::asinf(x); }
inline f32 acos(f32 x) { return ::acosf(x); }
inline f32 atan(f32 x) { return ::atanf(x); }
inline f32 atan2(f32 y, f32 x) { return ::atan2f(y, x); }
inline f32 sinh(f32 x) { return ::sinhf(x); }
inline f32 cosh(f32 x) { return ::coshf(x); }
inline f32 tanh(f32 x) { return ::tanhf(x); }
inline f32 asinh(f32 x) { return ::asinhf(x); }
inline f32 acosh(f32 x) { return ::acoshf(x); }
inline f32 atanh(f32 x) { return ::atanhf(x); }
#else
inline f32 sin(f32 x) { return __builtin_sinf(x); }
inline f32 cos(f32 x) { return __builtin_cosf(x); }
inline f32 tan(f32 x) { return __builtin_tanf(x); }
inline f32 asin(f32 x) { return __builtin_asinf(x); }
inline f32 acos(f32 x) { return __builtin_acosf(x); }
inline f32 atan(f32 x) { return __builtin_atanf(x); }
inline f32 atan2(f32 y, f32 x) { return __builtin_atan2f(y, x); }
inline f32 sinh(f32 x) { return __builtin_sinhf(x); }
inline f32 cosh(f32 x) { return __builtin_coshf(x); }
inline f32 tanh(f32 x) { return __builtin_tanhf(x); }
inline f32 asinh(f32 x) { return __builtin_asinhf(x); }
inline f32 acosh(f32 x) { return __builtin_acoshf(x); }
inline f32 atanh(f32 x) { return __builtin_atanhf(x); }
#endif

// -----------------------------------------------------------------------------
// Random Number Generation
// -----------------------------------------------------------------------------

inline f32 randomFloat() {
    return (f32)random(0xFFFFFFFFU) / 4294967295.0f;
}

inline f64 randomDouble() {
    u64 r = ((u64)random(0xFFFFFFFFU) << 32) | (u64)random(0xFFFFFFFFU);
    return (f64)r / 18446744073709551615.0;
}

template <typename T>
inline T randomNumber() {
    if constexpr (IsSame<T, f32>::Value) {
        return randomFloat();
    } else if constexpr (IsSame<T, f64>::Value) {
        return randomDouble();
    } else if constexpr (sizeof(T) <= 4) {
        return (T)random32();
    } else if constexpr (sizeof(T) == 8) {
        return (T)(((u64)random32() << 32) | (u64)random32());
    } else if constexpr (sizeof(T) == 16) {
        u64 low = ((u64)random32() << 32) | (u64)random32();
        u64 high = ((u64)random32() << 32) | (u64)random32();
        if constexpr (IsSame<T, u128>::Value) {
            return u128(high, low);
        } else {
#if defined(__SIZEOF_INT128__)
            return (T)(((unsigned __int128)high << 64) | (unsigned __int128)low);
#else
            return (T)low;
#endif
        }
    } else {
        return (T)random32();
    }
}

template <typename T>
inline T randomNumber(T minVal, T maxVal) {
    if (minVal >= maxVal) return minVal;
    if constexpr (IsSame<T, f32>::Value) {
        return minVal + (maxVal - minVal) * randomFloat();
    } else if constexpr (IsSame<T, f64>::Value) {
        return minVal + (maxVal - minVal) * randomDouble();
    } else {
        u64 range = (u64)(maxVal - minVal);
        return minVal + (T)(randomNumber<u64>() % (range + 1));
    }
}

// -----------------------------------------------------------------------------
// Statistical Utilities
// -----------------------------------------------------------------------------

template <typename T> inline f32 sum(const Record::Array<T> &a) {
    f32 s = 0;
    usz n = a.size();
    const T *d = a.data();
    for (usz i = 0; i < n; ++i) s += (f32)d[i];
    return s;
}

template <typename T> inline f32 mean(const Record::Array<T> &a) {
    usz n = a.size();
    return (n == 0) ? 0.0f : sum(a) / (f32)n;
}

template <typename T> inline f32 variance(const Record::Array<T> &a) {
    usz n = a.size();
    if (n == 0) return 0.0f;
    f32 m = mean(a);
    f32 v = 0;
    const T *d = a.data();
    for (usz i = 0; i < n; ++i) {
        f32 diff = (f32)d[i] - m;
        v += diff * diff;
    }
    return v / (f32)n;
}

template <typename T> inline f32 stddev(const Record::Array<T> &a) {
    return __builtin_sqrtf(variance(a));
}

// -----------------------------------------------------------------------------
// Tensor Class
// -----------------------------------------------------------------------------

class Tensor : public Record::Array<f32> {
public:
    using Record::Array<f32>::Array;

    Tensor() : Record::Array<f32>() {}
    Tensor(const Record::Array<f32> &other) : Record::Array<f32>(other) {}
    Tensor(Record::Array<f32> &&other) noexcept : Record::Array<f32>(::Move(other)) {}
#if defined(KSEE_HAS_STD_INITIALIZER_LIST)
    Tensor(std::initializer_list<f32> list) : Record::Array<f32>() {
        for (f32 v : list) push(v);
    }
#endif

    Tensor &operator=(const Record::Array<f32> &other) {
        Record::Array<f32>::operator=(other);
        return *this;
    }

    Tensor &operator=(Record::Array<f32> &&other) noexcept {
        Record::Array<f32>::operator=(::Move(other));
        return *this;
    }

    f32 dot(const Tensor &other) const {
        usz n = size() < other.size() ? size() : other.size();
        f32 acc = 0.0f;
        for (usz i = 0; i < n; ++i) {
            acc += (*this)[i] * other[i];
        }
        return acc;
    }

    f32 norm() const {
        f32 acc = 0.0f;
        for (usz i = 0; i < size(); ++i) {
            f32 v = (*this)[i];
            acc += v * v;
        }
        return std::sqrt(acc);
    }

    f32 sum() const { return Reason::sum(*static_cast<const Record::Array<f32>*>(this)); }
    f32 mean() const { return Reason::mean(*static_cast<const Record::Array<f32>*>(this)); }
    f32 variance() const { return Reason::variance(*static_cast<const Record::Array<f32>*>(this)); }
    f32 stddev() const { return Reason::stddev(*static_cast<const Record::Array<f32>*>(this)); }

    f32 cosineDistance(const Tensor &other) const {
        usz n = size() < other.size() ? size() : other.size();
        if (n == 0) return 1.0f;
        f32 d = 0.0f, m1 = 0.0f, m2 = 0.0f;
        for (usz i = 0; i < n; ++i) {
            f32 a = (*this)[i];
            f32 b = other[i];
            d += a * b;
            m1 += a * a;
            m2 += b * b;
        }
        if (m1 == 0.0f || m2 == 0.0f) return 1.0f;
        f32 sim = d / (std::sqrt(m1) * std::sqrt(m2));
        return 1.0f - sim;
    }

    Record::String toBinary() const {
        Record::String out;
        usz n = size();
        out.allocate(n * sizeof(f32));
        for (usz i = 0; i < n; ++i) {
            f32 v = (*this)[i];
            const u8 *b = reinterpret_cast<const u8*>(&v);
            for (usz k = 0; k < sizeof(f32); ++k) {
                out.push(b[k]);
            }
        }
        return out;
    }

    static Tensor fromBinary(const Record::String &bin) {
        Tensor t;
        usz n = bin.size() / sizeof(f32);
        t.allocate(n);
        for (usz i = 0; i < n; ++i) {
            f32 v = 0.0f;
            u8 *dst = reinterpret_cast<u8*>(&v);
            for (usz k = 0; k < sizeof(f32); ++k) {
                dst[k] = bin[i * sizeof(f32) + k];
            }
            t.push(v);
        }
        return t;
    }
};

} // namespace Reason

#endif // ST_REASON_TENSOR_HPP
