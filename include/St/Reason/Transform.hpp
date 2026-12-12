/**
 * @file Transform.hpp
 * @brief Self-contained 3D math primitives (Vec3, Quaternion, Transform3) for ::Reason.
 */

#ifndef ST_REASON_TRANSFORM_HPP
#define ST_REASON_TRANSFORM_HPP

#include "../St.hpp"

namespace Reason {

struct Vec3 {
    f32 x = 0.0f;
    f32 y = 0.0f;
    f32 z = 0.0f;

    Vec3() = default;
    Vec3(f32 x_, f32 y_, f32 z_) : x(x_), y(y_), z(z_) {}

    Vec3 operator+(const Vec3 &o) const { return Vec3(x + o.x, y + o.y, z + o.z); }
    Vec3 operator-(const Vec3 &o) const { return Vec3(x - o.x, y - o.y, z - o.z); }
    Vec3 operator*(f32 s) const { return Vec3(x * s, y * s, z * s); }
    Vec3 operator/(f32 s) const { return (s != 0.0f) ? Vec3(x / s, y / s, z / s) : Vec3(); }
    Vec3 &operator+=(const Vec3 &o) { x += o.x; y += o.y; z += o.z; return *this; }
    Vec3 &operator-=(const Vec3 &o) { x -= o.x; y -= o.y; z -= o.z; return *this; }
    Vec3 &operator*=(f32 s) { x *= s; y *= s; z *= s; return *this; }
    bool operator==(const Vec3 &o) const { return x == o.x && y == o.y && z == o.z; }
    bool operator!=(const Vec3 &o) const { return !(*this == o); }

    f32 dot(const Vec3 &o) const { return x * o.x + y * o.y + z * o.z; }
    Vec3 cross(const Vec3 &o) const {
        return Vec3(y * o.z - z * o.y, z * o.x - x * o.z, x * o.y - y * o.x);
    }
    f32 lengthSquared() const { return x * x + y * y + z * z; }
    f32 length() const;
    Vec3 normalized() const;
    static Vec3 lerp(const Vec3 &a, const Vec3 &b, f32 t) {
        return a + (b - a) * t;
    }
};

struct Quaternion {
    f32 x = 0.0f;
    f32 y = 0.0f;
    f32 z = 0.0f;
    f32 w = 1.0f;

    Quaternion() = default;
    Quaternion(f32 x_, f32 y_, f32 z_, f32 w_) : x(x_), y(y_), z(z_), w(w_) {}

    static Quaternion identity() { return Quaternion(0.0f, 0.0f, 0.0f, 1.0f); }
    static Quaternion fromEuler(const Vec3 &euler);
    static Quaternion fromAxisAngle(const Vec3 &axis, f32 angle);

    Vec3 toEuler() const;
    Quaternion normalized() const;
    Quaternion conjugate() const { return Quaternion(-x, -y, -z, w); }
    Quaternion operator*(const Quaternion &o) const;
    Vec3 rotateVector(const Vec3 &v) const;
    static Quaternion slerp(const Quaternion &a, const Quaternion &b, f32 t);
};

class Transform3 {
private:
    Vec3 _position{0.0f, 0.0f, 0.0f};
    Vec3 _euler{0.0f, 0.0f, 0.0f};
    Quaternion _rotation{0.0f, 0.0f, 0.0f, 1.0f};
    Vec3 _scale{1.0f, 1.0f, 1.0f};

    void rebuildMatrix();

public:
    f32 matrix[16] = {
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 1.0f
    };
    u64 time = 0;
    bool isModified = false;

    Transform3();
    Transform3(const Vec3 &pos, const Quaternion &rot, const Vec3 &scl);

    static Transform3 identity() { return Transform3(); }

    f32 &at(int row, int col) { return matrix[col * 4 + row]; }
    f32 at(int row, int col) const { return matrix[col * 4 + row]; }

    // Rotation
    void rotateX(f32 x);
    void rotateY(f32 y);
    void rotateZ(f32 z);
    void setRotation(const Vec3 &euler);
    void setRotation(const Quaternion &q);
    f32 getRotationX() const { return _euler.x; }
    f32 getRotationY() const { return _euler.y; }
    f32 getRotationZ() const { return _euler.z; }
    Vec3 getRotation() const { return _euler; }
    Quaternion getRotationQuaternion() const { return _rotation; }

    // Position
    void translateX(f32 x);
    void translateY(f32 y);
    void translateZ(f32 z);
    void setPosition(const Vec3 &pos);
    void setPosition(f32 x, f32 y, f32 z);
    f32 getPositionX() const { return _position.x; }
    f32 getPositionY() const { return _position.y; }
    f32 getPositionZ() const { return _position.z; }
    Vec3 getPosition() const { return _position; }

    // Scale
    void scaleX(f32 x);
    void scaleY(f32 y);
    void scaleZ(f32 z);
    void setScale(const Vec3 &s);
    void setScale(f32 x, f32 y, f32 z);
    f32 getScaleX() const { return _scale.x; }
    f32 getScaleY() const { return _scale.y; }
    f32 getScaleZ() const { return _scale.z; }
    Vec3 getScale() const { return _scale; }

    // Matrix & spatial utilities
    Transform3 operator*(const Transform3 &o) const;
    Vec3 transformPoint(const Vec3 &p) const;
    Vec3 transformDirection(const Vec3 &d) const;
    void lookAt(const Vec3 &target, const Vec3 &up = Vec3(0.0f, 1.0f, 0.0f));
    static Transform3 lerp(const Transform3 &a, const Transform3 &b, f32 t);
};

} // namespace Reason

#endif // ST_REASON_TRANSFORM_HPP
