/**
 * @file Transform.cpp
 * @brief Self-contained 3D math primitives (Vec3, Quaternion, Transform3) for ::Reason.
 */

#include "../../../include/St/Reason/Transform.hpp"
#include <math.h>

namespace Reason {

// --- Vec3 ---

f32 Vec3::length() const {
    return sqrtf(x * x + y * y + z * z);
}

Vec3 Vec3::normalized() const {
    f32 l = length();
    return (l > 1e-6f) ? Vec3(x / l, y / l, z / l) : Vec3();
}

// --- Quaternion ---

Quaternion Quaternion::fromEuler(const Vec3 &euler) {
    f32 hx = euler.x * 0.5f;
    f32 hy = euler.y * 0.5f;
    f32 hz = euler.z * 0.5f;
    f32 cx = cosf(hx), sx = sinf(hx);
    f32 cy = cosf(hy), sy = sinf(hy);
    f32 cz = cosf(hz), sz = sinf(hz);

    return Quaternion(
        sx * cy * cz - cx * sy * sz,
        cx * sy * cz + sx * cy * sz,
        cx * cy * sz - sx * sy * cz,
        cx * cy * cz + sx * sy * sz
    ).normalized();
}

Quaternion Quaternion::fromAxisAngle(const Vec3 &axis, f32 angle) {
    Vec3 a = axis.normalized();
    f32 h = angle * 0.5f;
    f32 s = sinf(h);
    return Quaternion(a.x * s, a.y * s, a.z * s, cosf(h)).normalized();
}

Vec3 Quaternion::toEuler() const {
    f32 sinr = 2.0f * (w * x + y * z);
    f32 cosr = 1.0f - 2.0f * (x * x + y * y);
    f32 rx = atan2f(sinr, cosr);

    f32 sinp = 2.0f * (w * y - z * x);
    f32 ry = (fabsf(sinp) >= 1.0f) ? copysignf(1.57079632679f, sinp) : asinf(sinp);

    f32 siny = 2.0f * (w * z + x * y);
    f32 cosy = 1.0f - 2.0f * (y * y + z * z);
    f32 rz = atan2f(siny, cosy);

    return Vec3(rx, ry, rz);
}

Quaternion Quaternion::normalized() const {
    f32 l = sqrtf(x * x + y * y + z * z + w * w);
    if (l < 1e-6f) return Quaternion::identity();
    return Quaternion(x / l, y / l, z / l, w / l);
}

Quaternion Quaternion::operator*(const Quaternion &o) const {
    return Quaternion(
        w * o.x + x * o.w + y * o.z - z * o.y,
        w * o.y - x * o.z + y * o.w + z * o.x,
        w * o.z + x * o.y - y * o.x + z * o.w,
        w * o.w - x * o.x - y * o.y - z * o.z
    );
}

Vec3 Quaternion::rotateVector(const Vec3 &v) const {
    Vec3 u(x, y, z);
    f32 s = w;
    return u * (2.0f * u.dot(v)) + v * (s * s - u.dot(u)) + u.cross(v) * (2.0f * s);
}

Quaternion Quaternion::slerp(const Quaternion &a, const Quaternion &b, f32 t) {
    f32 dot = a.x * b.x + a.y * b.y + a.z * b.z + a.w * b.w;
    Quaternion b2 = b;
    if (dot < 0.0f) {
        dot = -dot;
        b2 = Quaternion(-b.x, -b.y, -b.z, -b.w);
    }
    if (dot > 0.9995f) {
        return Quaternion(
            a.x + t * (b2.x - a.x),
            a.y + t * (b2.y - a.y),
            a.z + t * (b2.z - a.z),
            a.w + t * (b2.w - a.w)
        ).normalized();
    }
    f32 theta0 = acosf(dot);
    f32 theta = theta0 * t;
    f32 sinTheta = sinf(theta);
    f32 sinTheta0 = sinf(theta0);
    f32 s0 = cosf(theta) - dot * sinTheta / sinTheta0;
    f32 s1 = sinTheta / sinTheta0;
    return Quaternion(
        s0 * a.x + s1 * b2.x,
        s0 * a.y + s1 * b2.y,
        s0 * a.z + s1 * b2.z,
        s0 * a.w + s1 * b2.w
    ).normalized();
}

// --- Transform3 ---

Transform3::Transform3() {
    rebuildMatrix();
    isModified = false;
}

Transform3::Transform3(const Vec3 &pos, const Quaternion &rot, const Vec3 &scl)
    : _position(pos), _euler(rot.toEuler()), _rotation(rot.normalized()), _scale(scl) {
    rebuildMatrix();
    isModified = true;
}

void Transform3::rebuildMatrix() {
    f32 xx = _rotation.x * _rotation.x;
    f32 yy = _rotation.y * _rotation.y;
    f32 zz = _rotation.z * _rotation.z;
    f32 xy = _rotation.x * _rotation.y;
    f32 xz = _rotation.x * _rotation.z;
    f32 yz = _rotation.y * _rotation.z;
    f32 wx = _rotation.w * _rotation.x;
    f32 wy = _rotation.w * _rotation.y;
    f32 wz = _rotation.w * _rotation.z;

    matrix[0]  = (1.0f - 2.0f * (yy + zz)) * _scale.x;
    matrix[1]  = (2.0f * (xy + wz)) * _scale.x;
    matrix[2]  = (2.0f * (xz - wy)) * _scale.x;
    matrix[3]  = 0.0f;

    matrix[4]  = (2.0f * (xy - wz)) * _scale.y;
    matrix[5]  = (1.0f - 2.0f * (xx + zz)) * _scale.y;
    matrix[6]  = (2.0f * (yz + wx)) * _scale.y;
    matrix[7]  = 0.0f;

    matrix[8]  = (2.0f * (xz + wy)) * _scale.z;
    matrix[9]  = (2.0f * (yz - wx)) * _scale.z;
    matrix[10] = (1.0f - 2.0f * (xx + yy)) * _scale.z;
    matrix[11] = 0.0f;

    matrix[12] = _position.x;
    matrix[13] = _position.y;
    matrix[14] = _position.z;
    matrix[15] = 1.0f;

    isModified = true;
}

void Transform3::rotateX(f32 x) {
    _euler.x += x;
    _rotation = Quaternion::fromEuler(_euler);
    rebuildMatrix();
}

void Transform3::rotateY(f32 y) {
    _euler.y += y;
    _rotation = Quaternion::fromEuler(_euler);
    rebuildMatrix();
}

void Transform3::rotateZ(f32 z) {
    _euler.z += z;
    _rotation = Quaternion::fromEuler(_euler);
    rebuildMatrix();
}

void Transform3::setRotation(const Vec3 &euler) {
    _euler = euler;
    _rotation = Quaternion::fromEuler(euler);
    rebuildMatrix();
}

void Transform3::setRotation(const Quaternion &q) {
    _rotation = q.normalized();
    _euler = _rotation.toEuler();
    rebuildMatrix();
}

void Transform3::translateX(f32 x) {
    _position.x += x;
    rebuildMatrix();
}

void Transform3::translateY(f32 y) {
    _position.y += y;
    rebuildMatrix();
}

void Transform3::translateZ(f32 z) {
    _position.z += z;
    rebuildMatrix();
}

void Transform3::setPosition(const Vec3 &pos) {
    _position = pos;
    rebuildMatrix();
}

void Transform3::setPosition(f32 x, f32 y, f32 z) {
    _position = Vec3(x, y, z);
    rebuildMatrix();
}

void Transform3::scaleX(f32 x) {
    _scale.x *= x;
    rebuildMatrix();
}

void Transform3::scaleY(f32 y) {
    _scale.y *= y;
    rebuildMatrix();
}

void Transform3::scaleZ(f32 z) {
    _scale.z *= z;
    rebuildMatrix();
}

void Transform3::setScale(const Vec3 &s) {
    _scale = s;
    rebuildMatrix();
}

void Transform3::setScale(f32 x, f32 y, f32 z) {
    _scale = Vec3(x, y, z);
    rebuildMatrix();
}

Transform3 Transform3::operator*(const Transform3 &o) const {
    Transform3 res;
    for (int col = 0; col < 4; ++col) {
        for (int row = 0; row < 4; ++row) {
            f32 acc = 0.0f;
            for (int k = 0; k < 4; ++k) {
                acc += at(row, k) * o.at(k, col);
            }
            res.at(row, col) = acc;
        }
    }
    res._position = Vec3(res.matrix[12], res.matrix[13], res.matrix[14]);
    res._scale = Vec3(
        Vec3(res.matrix[0], res.matrix[1], res.matrix[2]).length(),
        Vec3(res.matrix[4], res.matrix[5], res.matrix[6]).length(),
        Vec3(res.matrix[8], res.matrix[9], res.matrix[10]).length()
    );
    res._rotation = (_rotation * o._rotation).normalized();
    res._euler = res._rotation.toEuler();
    res.isModified = true;
    return res;
}

Vec3 Transform3::transformPoint(const Vec3 &p) const {
    return Vec3(
        matrix[0] * p.x + matrix[4] * p.y + matrix[8]  * p.z + matrix[12],
        matrix[1] * p.x + matrix[5] * p.y + matrix[9]  * p.z + matrix[13],
        matrix[2] * p.x + matrix[6] * p.y + matrix[10] * p.z + matrix[14]
    );
}

Vec3 Transform3::transformDirection(const Vec3 &d) const {
    return Vec3(
        matrix[0] * d.x + matrix[4] * d.y + matrix[8]  * d.z,
        matrix[1] * d.x + matrix[5] * d.y + matrix[9]  * d.z,
        matrix[2] * d.x + matrix[6] * d.y + matrix[10] * d.z
    );
}

void Transform3::lookAt(const Vec3 &target, const Vec3 &up) {
    Vec3 f = (target - _position).normalized();
    Vec3 r = f.cross(up).normalized();
    Vec3 u = r.cross(f);
    f32 tr = r.x + u.y - f.z;
    Quaternion q;
    if (tr > 0.0f) {
        f32 s = sqrtf(tr + 1.0f) * 2.0f;
        q = Quaternion((u.z - (-f.y)) / s, ((-f.x) - r.z) / s, (r.y - u.x) / s, 0.25f * s);
    } else {
        q = Quaternion::identity();
    }
    setRotation(q);
}

Transform3 Transform3::lerp(const Transform3 &a, const Transform3 &b, f32 t) {
    return Transform3(
        Vec3::lerp(a._position, b._position, t),
        Quaternion::slerp(a._rotation, b._rotation, t),
        Vec3::lerp(a._scale, b._scale, t)
    );
}

} // namespace Reason
