/**
 * @file Tensor.hpp
 * @brief Lightweight 1D/N-D float32 Tensor extending Array<f32> for Ksee.
 */

#ifndef KSEE_TENSOR_HPP
#define KSEE_TENSOR_HPP

#include "Array.hpp"
#include "String.hpp"
#include <cmath>

namespace Ksee {

class Tensor : public Array<f32> {
public:
    using Array<f32>::Array;

    Tensor() : Array<f32>() {}
    Tensor(const Array<f32> &other) : Array<f32>(other) {}
    Tensor(Array<f32> &&other) noexcept : Array<f32>(Ksee::Move(other)) {}
#if defined(KSEE_HAS_STD_INITIALIZER_LIST)
    Tensor(std::initializer_list<f32> list) : Array<f32>() {
        for (f32 v : list) push(v);
    }
#endif

    Tensor &operator=(const Array<f32> &other) {
        Array<f32>::operator=(other);
        return *this;
    }

    Tensor &operator=(Array<f32> &&other) noexcept {
        Array<f32>::operator=(Ksee::Move(other));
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

    String toBinary() const {
        String out;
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

    static Tensor fromBinary(const String &bin) {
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

} // namespace Ksee

#endif // KSEE_TENSOR_HPP
