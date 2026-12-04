/**
 * @file Petrify.cpp
 * @brief Genuine bitpacked Bough serialization (petrify/hydrate/replaceTypes) and
 *        persistent, wear-leveled, diff-backed, encrypted, HNSW-indexed, MVCC tree engine.
 */

#include "../../include/Ksee/Petrify.hpp"
#include "../../include/Ksee/Algorithm/Chacha.hpp"
#include "../../include/Ksee/Algorithm/Hash.hpp"
#include "../../include/Ksee/Math/Random.hpp"
#include <string.h>

namespace Ksee {

static f64 kseeLog(f64 x) {
    if (x <= 0.0) return -1e9;
    // IEEE-754 bit extraction: x = m * 2^e, m in [1, 2)
    u64 bits = 0;
    memcpy(&bits, &x, 8);
    i64 exp = (i64)((bits >> 52) & 0x7FFULL) - 1023;
    bits = (bits & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
    f64 m = 1.0;
    memcpy(&m, &bits, 8);
    f64 y = (m - 1.0) / (m + 1.0);
    f64 y2 = y * y;
    f64 term = y;
    f64 sum = 0.0;
    for (int k = 1; k <= 13; k += 2) {
        sum += term / (f64)k;
        term *= y2;
    }
    return 2.0 * sum + (f64)exp * 0.693147180559945309417;
}

// -----------------------------------------------------------------------------
// Low-level Binary, CRC32 & Crypto Helpers
// -----------------------------------------------------------------------------

static u32 crc32Petrify(const u8* data, usz len) {
    u32 crc = 0xFFFFFFFFu;
    for (usz i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int j = 0; j < 8; ++j) {
            crc = (crc >> 1) ^ (0xEDB88320u & (-(i32)(crc & 1)));
        }
    }
    return ~crc;
}

static u64 readU64LE(const u8* p) {
    u64 v = 0;
    for (int i = 0; i < 8; ++i) v |= ((u64)p[i]) << (i * 8);
    return v;
}

static void writeU64LE(u8* p, u64 v) {
    for (int i = 0; i < 8; ++i) p[i] = (u8)((v >> (i * 8)) & 0xFF);
}

static u32 readU32LE(const u8* p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void writeU32LE(u8* p, u32 v) {
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)((v >> 8) & 0xFF);
    p[2] = (u8)((v >> 16) & 0xFF);
    p[3] = (u8)((v >> 24) & 0xFF);
}

static void pushU32LE(String &out, u32 v) {
    u8 b[4];
    writeU32LE(b, v);
    for (int i = 0; i < 4; ++i) out.push(b[i]);
}

static void pushU64LE(String &out, u64 v) {
    u8 b[8];
    writeU64LE(b, v);
    for (int i = 0; i < 8; ++i) out.push(b[i]);
}

static u64 zigzagEncode(i64 n) {
    return (u64)((n << 1) ^ (n >> 63));
}

static i64 zigzagDecode(u64 n) {
    return (i64)((n >> 1) ^ -(i64)(n & 1));
}

static u256 deriveEncKey(const String &userKey, u64 salt) {
    String d = Ksee::kdf(userKey, salt, "Ksee::Petrify::Enc::v1", 32);
    u256 key;
    for (usz i = 0; i < 32 && i < d.size(); ++i) key.data[i] = d[i];
    return key;
}

static String computeMac8(const String &userKey, u64 salt, u64 nonce, const String &cipher) {
    String macKey = Ksee::kdf(userKey, salt, "Ksee::Petrify::Mac::v1", 32);
    String msg;
    msg.allocate(32 + 8 + cipher.size());
    for (usz i = 0; i < 32 + 8 + cipher.size(); ++i) msg.push(0);
    for (usz i = 0; i < 32; ++i) msg[i] = (i < macKey.size()) ? macKey[i] : 0;
    writeU64LE(msg.data() + 32, nonce);
    for (usz i = 0; i < cipher.size(); ++i) msg[40 + i] = cipher[i];
    return Ksee::hash(msg, 8);
}

static String sealEncryptedSubtree(const String &plaintext, const String &userKey) {
    u64 salt = randomNumber<u64>();
    if (salt == 0) salt = 0x9E3779B97F4A7C15ULL;
    u64 nonce = randomNumber<u64>();
    if (nonce == 0) nonce = 1;

    u256 encKey = deriveEncKey(userKey, salt);
    String cipher = Ksee::crypt(plaintext, encKey, nonce, 12);
    String hmac8 = computeMac8(userKey, salt, nonce, cipher);

    String out;
    out.allocate(28 + cipher.size());
    for (usz i = 0; i < 28 + cipher.size(); ++i) out.push(0);
    writeU64LE(out.data(), salt);
    writeU64LE(out.data() + 8, nonce);
    for (usz i = 0; i < 8; ++i) out[16 + i] = (i < hmac8.size()) ? hmac8[i] : 0;
    writeU32LE(out.data() + 24, (u32)cipher.size());
    for (usz i = 0; i < cipher.size(); ++i) out[28 + i] = cipher[i];
    return out;
}

static bool openEncryptedSubtree(const String &envelope,
                                 const Array<String> &keyring,
                                 String &plaintextOut,
                                 String &matchedKeyOut) {
    if (envelope.size() < 28) return false;
    u64 salt = readU64LE(envelope.data());
    u64 nonce = readU64LE(envelope.data() + 8);
    u32 cipherLen = readU32LE(envelope.data() + 24);
    if (28 + (usz)cipherLen > envelope.size()) return false;

    String cipher = envelope.substring(28, 28 + cipherLen);

    for (usz k = 0; k < keyring.size(); ++k) {
        if (keyring[k].isEmpty()) continue;
        String expected = computeMac8(keyring[k], salt, nonce, cipher);
        u8 diff = 0;
        for (usz i = 0; i < 8; ++i) {
            diff |= (u8)(expected[i] ^ envelope[16 + i]);
        }
        if (diff == 0) {
            u256 encKey = deriveEncKey(keyring[k], salt);
            plaintextOut = Ksee::crypt(cipher, encKey, nonce, 12);
            matchedKeyOut = keyring[k];
            return true;
        }
    }
    return false;
}

// -----------------------------------------------------------------------------
// Bitpacked Serialization (petrify / hydrateOnly / replaceTypes / hydrate)
// -----------------------------------------------------------------------------

static bool hasCustomTypeField(const Bough* node) {
    return node && !node->type.isEmpty() && node->type != Bough::builtinTypeName(node->builtinType);
}

static void gatherLiveChildren(const Bough* node, Array<Bough*> &out) {
    for (usz i = 0; i < node->children.size(); ++i) {
        if (node->children[i] && node->children[i]->deleted == 0) {
            out.push(node->children[i]);
        }
    }
}

static void collectSymbols(const Bough* node, Array<String> &dict, Map<String, usz> &dictMap) {
    if (!node || node->deleted != 0) return;

    if (!node->encryptionKey.isEmpty()) {
        if (!node->path.isEmpty() && node->path.toString().length() > 0) {
            String p = node->path.toString();
            if (!dictMap.has(p)) {
                dictMap.put(p, dict.size());
                dict.push(p);
            }
        }
        return;
    }

    if (!node->path.isEmpty() && node->path.toString().length() > 0) {
        String p = node->path.toString();
        if (!dictMap.has(p)) {
            dictMap.put(p, dict.size());
            dict.push(p);
        }
    }

    if (hasCustomTypeField(node)) {
        if (!dictMap.has(node->type)) {
            dictMap.put(node->type, dict.size());
            dict.push(node->type);
        }
    }
    if (node->builtinType == (u8)Bough::BuiltinType::String) {
        String s = node->asString();
        if (s.length() > 0 && !dictMap.has(s)) {
            dictMap.put(s, dict.size());
            dict.push(s);
        }
    }

    for (usz i = 0; i < node->children.size(); ++i) {
        collectSymbols(node->children[i], dict, dictMap);
    }
}

static void writeNodeTag(const Bough* node, const Map<String, usz> &dictMap, u8 kind, u8 payload, String &out) {
    u8 customBit = hasCustomTypeField(node) ? 0x80 : 0x00;
    out.push(customBit | ((kind & 0x07) << 4) | (payload & 0x0F));
    if (customBit) {
        const usz* tidx = dictMap.get(node->type);
        out.pushVarLong((long long)(tidx ? *tidx : 0));
    }
}

static void petrifyNode(const Bough* node, const Map<String, usz> &dictMap, String &out, bool ignoreOwnEncryption = false) {
    if (!node || node->deleted != 0) {
        out.push(0x00);
        return;
    }

    if (!ignoreOwnEncryption && !node->encryptionKey.isEmpty()) {
        Bough* copy = node->clone();
        copy->encryptionKey = "";
        copy->parent = nullptr;
        String plainBlob = petrify(*copy);
        delete copy;

        String env = sealEncryptedSubtree(plainBlob, node->encryptionKey);
        out.push((0 << 4) | 4);
        out.pushVarLong((long long)env.size());
        out += env;
        return;
    }

    u8 bt = node->builtinType;

    if (bt == (u8)Bough::BuiltinType::Array) {
        Array<Bough*> items;
        gatherLiveChildren(node, items);
        usz count = items.size();
        u8 payload = count < 15 ? (u8)count : 15;
        writeNodeTag(node, dictMap, 6, payload, out);
        if (count >= 15) out.pushVarLong((long long)count);
        for (usz i = 0; i < count; ++i) {
            petrifyNode(items[i], dictMap, out);
        }
        return;
    }

    if (bt == (u8)Bough::BuiltinType::Comment) {
        Array<Bough*> kids;
        gatherLiveChildren(node, kids);
        usz count = kids.size();
        writeNodeTag(node, dictMap, 5, 2, out);
        out.pushVarLong((long long)count);
        for (usz i = 0; i < count; ++i) {
            Bough* child = kids[i];
            String k = child->path.toString();
            const usz* kidx = dictMap.get(k);
            out.pushVarLong((long long)(kidx ? *kidx : 0));
            petrifyNode(child, dictMap, out);
        }
        return;
    }

    if (bt == (u8)Bough::BuiltinType::Object || !node->children.isEmpty()) {
        Array<Bough*> kids;
        gatherLiveChildren(node, kids);
        usz count = kids.size();
        u8 payload = count < 15 ? (u8)count : 15;
        writeNodeTag(node, dictMap, 7, payload, out);
        if (count >= 15) out.pushVarLong((long long)count);

        Ksee::sort(kids.data(), kids.size(), [](const Bough* a, const Bough* b) {
            return a->path.toString() < b->path.toString();
        });

        for (usz i = 0; i < count; ++i) {
            Bough* child = kids[i];
            String k = child->path.toString();
            const usz* kidx = dictMap.get(k);
            out.pushVarLong((long long)(kidx ? *kidx : 0));
            petrifyNode(child, dictMap, out);
        }
        return;
    }

    switch (bt) {
        case (u8)Bough::BuiltinType::Null:
            writeNodeTag(node, dictMap, 0, 0, out);
            break;
        case (u8)Bough::BuiltinType::Bit:
            writeNodeTag(node, dictMap, 0, node->asBool() ? 2 : 1, out);
            break;
        case (u8)Bough::BuiltinType::Number: {
            Number v = node->asNumber();
            if (v >= 0.0 && v <= 14.0 && v == (Number)(u8)v) {
                writeNodeTag(node, dictMap, 1, (u8)v, out);
            } else if (v >= -9007199254740992.0 && v <= 9007199254740992.0 && v == (Number)(i64)v) {
                writeNodeTag(node, dictMap, 1, 15, out);
                out.pushVarLong((long long)zigzagEncode((i64)v));
            } else if ((Number)(f32)v == v) {
                writeNodeTag(node, dictMap, 2, 0, out);
                f32 fv = (f32)v;
                u8 bytes[4];
                memcpy(bytes, &fv, 4);
                for (int k = 0; k < 4; ++k) out.push(bytes[k]);
            } else {
                writeNodeTag(node, dictMap, 2, 1, out);
                u8 bytes[8];
                memcpy(bytes, &v, 8);
                for (int k = 0; k < 8; ++k) out.push(bytes[k]);
            }
            break;
        }
        case (u8)Bough::BuiltinType::Tensor: {
            Tensor t = node->asTensor();
            writeNodeTag(node, dictMap, 0, 3, out);
            out.pushVarLong((long long)t.size());
            out += t.toBinary();
            break;
        }
        case (u8)Bough::BuiltinType::Link:
        case (u8)Bough::BuiltinType::Commit: {
            String s = node->asString();
            u8 subKind = (bt == (u8)Bough::BuiltinType::Link) ? 0 : 1;
            writeNodeTag(node, dictMap, 5, subKind, out);
            out.pushVarLong((long long)s.length());
            out += s;
            break;
        }
        case (u8)Bough::BuiltinType::String: {
            String s = node->asString();
            if (node->type == "DiffRef") {
                writeNodeTag(node, dictMap, 5, 3, out);
                out.pushVarLong((long long)s.length());
                out += s;
            } else {
                const usz* didx = dictMap.get(s);
                if (didx) {
                    usz idx = *didx;
                    u8 payload = idx < 15 ? (u8)idx : 15;
                    writeNodeTag(node, dictMap, 4, payload, out);
                    if (idx >= 15) out.pushVarLong((long long)idx);
                } else {
                    usz len = s.length();
                    u8 payload = len < 15 ? (u8)len : 15;
                    writeNodeTag(node, dictMap, 3, payload, out);
                    if (len >= 15) out.pushVarLong((long long)len);
                    out += s;
                }
            }
            break;
        }
        default:
            writeNodeTag(node, dictMap, 0, 0, out);
            break;
    }
}

String petrify(const Bough &bough) {
    Array<String> dict;
    Map<String, usz> dictMap;
    collectSymbols(&bough, dict, dictMap);

    Ksee::sort(dict.data(), dict.size(), [](const String &a, const String &b) {
        return a < b;
    });
    dictMap.clear();
    for (usz i = 0; i < dict.size(); ++i) {
        dictMap.put(dict[i], i);
    }

    String out;
    out.pushVarLong((long long)dict.size());
    for (usz i = 0; i < dict.size(); ++i) {
        usz common = 0;
        if (i > 0) {
            usz minLen = (dict[i - 1].length() < dict[i].length()) ? dict[i - 1].length() : dict[i].length();
            while (common < minLen && dict[i - 1][common] == dict[i][common]) common++;
        }
        usz sufLen = dict[i].length() - common;
        out.pushVarLong((long long)common);
        out.pushVarLong((long long)sufLen);
        out += dict[i].substring(common);
    }

    petrifyNode(&bough, dictMap, out);
    return out;
}

static Bough* hydrateNode(const String &petrified,
                          usz &offset,
                          const Array<String> &dict,
                          const Array<String> &keyring) {
    if (offset >= petrified.size()) return nullptr;

    u8 tag = (u8)petrified[offset++];
    bool hasCustomType = (tag & 0x80) != 0;
    u8 kind = (tag >> 4) & 0x07;
    u8 payload = tag & 0x0F;

    String customTypeName;
    if (hasCustomType) {
        auto tr = petrified.peekVarLong(offset);
        if (tr.error) return nullptr;
        offset += tr.bytes;
        usz typIdx = (usz)tr.value;
        if (typIdx >= dict.size()) return nullptr;
        customTypeName = dict[typIdx];
    }

    Bough* res = nullptr;
    switch (kind) {
        case 0: {
            if (payload == 0) {
                res = new Bough();
            } else if (payload == 1) {
                res = new BoughBit(false);
            } else if (payload == 2) {
                res = new BoughBit(true);
            } else if (payload == 3) {
                auto cntRes = petrified.peekVarLong(offset);
                if (cntRes.error) return nullptr;
                offset += cntRes.bytes;
                usz count = (usz)cntRes.value;
                usz byteLen = count * sizeof(f32);
                if (offset + byteLen > petrified.size()) return nullptr;
                Tensor t = Tensor::fromBinary(petrified.substring(offset, offset + byteLen));
                offset += byteLen;
                res = new BoughTensor(t);
            } else if (payload == 4) {
                auto lenRes = petrified.peekVarLong(offset);
                if (lenRes.error) return nullptr;
                offset += lenRes.bytes;
                usz envLen = (usz)lenRes.value;
                if (offset + envLen > petrified.size()) return nullptr;
                String env = petrified.substring(offset, offset + envLen);
                offset += envLen;

                String plain, matchedKey;
                if (openEncryptedSubtree(env, keyring, plain, matchedKey)) {
                    Bough* inner = new Bough();
                    if (hydrateOnly(plain, *inner, keyring)) {
                        inner->encryptionKey = matchedKey;
                        return inner;
                    }
                    delete inner;
                }
                BoughString* sealed = new BoughString(env);
                sealed->type = "Sealed";
                return sealed;
            }
            break;
        }
        case 1: {
            if (payload <= 14) {
                res = new BoughNumber((Number)payload);
            } else {
                auto vr = petrified.peekVarLong(offset);
                if (vr.error) return nullptr;
                offset += vr.bytes;
                res = new BoughNumber((Number)zigzagDecode((u64)vr.value));
            }
            break;
        }
        case 2: {
            if (payload == 0) {
                if (offset + 4 > petrified.size()) return nullptr;
                f32 fv;
                memcpy(&fv, petrified.data() + offset, 4);
                offset += 4;
                res = new BoughNumber((Number)fv);
            } else {
                if (offset + 8 > petrified.size()) return nullptr;
                Number dv;
                memcpy(&dv, petrified.data() + offset, 8);
                offset += 8;
                res = new BoughNumber(dv);
            }
            break;
        }
        case 3: {
            usz len = payload;
            if (payload == 15) {
                auto vr = petrified.peekVarLong(offset);
                if (vr.error) return nullptr;
                offset += vr.bytes;
                len = (usz)vr.value;
            }
            if (offset + len > petrified.size()) return nullptr;
            String s = petrified.substring(offset, offset + len);
            offset += len;
            res = new BoughString(s);
            break;
        }
        case 4: {
            usz idx = payload;
            if (payload == 15) {
                auto vr = petrified.peekVarLong(offset);
                if (vr.error) return nullptr;
                offset += vr.bytes;
                idx = (usz)vr.value;
            }
            if (idx >= dict.size()) return nullptr;
            res = new BoughString(dict[idx]);
            break;
        }
        case 5: {
            if (payload == 2) {
                auto cntRes = petrified.peekVarLong(offset);
                if (cntRes.error) return nullptr;
                offset += cntRes.bytes;
                usz count = (usz)cntRes.value;
                Bough* cNode = new Bough();
                cNode->builtinType = (u8)Bough::BuiltinType::Comment;
                for (usz i = 0; i < count; ++i) {
                    auto kr = petrified.peekVarLong(offset);
                    if (kr.error) { delete cNode; return nullptr; }
                    offset += kr.bytes;
                    usz keyIdx = (usz)kr.value;
                    if (keyIdx >= dict.size()) { delete cNode; return nullptr; }
                    Bough* c = hydrateNode(petrified, offset, dict, keyring);
                    if (!c) { delete cNode; return nullptr; }
                    c->path = dict[keyIdx];
                    cNode->addChild(c);
                }
                res = cNode;
            } else {
                auto lenRes = petrified.peekVarLong(offset);
                if (lenRes.error) return nullptr;
                offset += lenRes.bytes;
                usz len = (usz)lenRes.value;
                if (offset + len > petrified.size()) return nullptr;
                String s = petrified.substring(offset, offset + len);
                offset += len;
                BoughString* node = new BoughString(s);
                if (payload == 0) node->builtinType = (u8)Bough::BuiltinType::Link;
                else if (payload == 1) node->builtinType = (u8)Bough::BuiltinType::Commit;
                else if (payload == 3) node->type = "DiffRef";
                res = node;
            }
            break;
        }
        case 6: {
            usz count = payload;
            if (payload == 15) {
                auto vr = petrified.peekVarLong(offset);
                if (vr.error) return nullptr;
                offset += vr.bytes;
                count = (usz)vr.value;
            }
            Bough* arr = new Bough();
            arr->builtinType = (u8)Bough::BuiltinType::Array;
            for (usz i = 0; i < count; ++i) {
                Bough* c = hydrateNode(petrified, offset, dict, keyring);
                if (!c) { delete arr; return nullptr; }
                arr->addChild(c);
            }
            res = arr;
            break;
        }
        case 7: {
            usz count = payload;
            if (payload == 15) {
                auto vr = petrified.peekVarLong(offset);
                if (vr.error) return nullptr;
                offset += vr.bytes;
                count = (usz)vr.value;
            }
            Bough* obj = new Bough();
            obj->builtinType = (u8)Bough::BuiltinType::Object;
            for (usz i = 0; i < count; ++i) {
                auto kr = petrified.peekVarLong(offset);
                if (kr.error) { delete obj; return nullptr; }
                offset += kr.bytes;
                usz keyIdx = (usz)kr.value;
                if (keyIdx >= dict.size()) { delete obj; return nullptr; }
                Bough* c = hydrateNode(petrified, offset, dict, keyring);
                if (!c) { delete obj; return nullptr; }
                c->path = dict[keyIdx];
                obj->addChild(c);
            }
            res = obj;
            break;
        }
        default:
            return nullptr;
    }

    if (res && hasCustomType) {
        res->type = customTypeName;
    }
    return res;
}

static bool readPetrifyDict(const String &data, usz &offset, Array<String> &dict) {
    auto dictCountRes = data.peekVarLong(offset);
    if (dictCountRes.error) return false;
    offset += dictCountRes.bytes;
    usz dictCount = (usz)dictCountRes.value;

    for (usz i = 0; i < dictCount; ++i) {
        auto prefRes = data.peekVarLong(offset);
        if (prefRes.error) return false;
        offset += prefRes.bytes;
        usz common = (usz)prefRes.value;

        auto sufRes = data.peekVarLong(offset);
        if (sufRes.error) return false;
        offset += sufRes.bytes;
        usz sufLen = (usz)sufRes.value;

        if (offset + sufLen > data.size()) return false;
        String entry;
        if (common > 0 && i > 0 && common <= dict[i - 1].size()) {
            entry = dict[i - 1].substring(0, common) + data.substring(offset, offset + sufLen);
        } else {
            entry = data.substring(offset, offset + sufLen);
        }
        dict.push(entry);
        offset += sufLen;
    }
    return true;
}

bool hydrateOnly(const String &petrified, Bough &bough, const Array<String> &keyring) {
    if (petrified.isEmpty()) return false;
    usz offset = 0;

    Array<String> dict;
    if (!readPetrifyDict(petrified, offset, dict)) return false;

    Bough* root = hydrateNode(petrified, offset, dict, keyring);
    if (!root) return false;

    bough.clear();
    bough.path = root->path;
    bough.builtinType = root->builtinType;
    bough.type = root->type;
    bough.rawValue = root->rawValue;
    bough.encryptionKey = root->encryptionKey;

    if (root->children.size() > 0) {
        for (usz i = 0; i < root->children.size(); ++i) {
            bough.addChild(root->children[i]->clone());
        }
    } else if (root->hasValue() && bough.rawValue.isEmpty()) {
        bough.rawValue = root->asString();
    }
    delete root;
    return true;
}

static void replaceTypesRec(Bough* node, const Map<String, Func<Bough*(const Bough&)>> &typeReplacement) {
    if (!node) return;
    for (usz i = 0; i < node->children.size(); ++i) {
        replaceTypesRec(node->children[i], typeReplacement);
        Bough* ch = node->children[i];
        if (ch && !ch->type.isEmpty()) {
            const auto* fn = typeReplacement.get(ch->type);
            if (fn && *fn) {
                Bough* replaced = (*fn)(*ch);
                if (replaced) {
                    replaced->path = ch->path;
                    replaced->parent = node;
                    delete ch;
                    node->children[i] = replaced;
                }
            }
        }
    }
}

void replaceTypes(Bough &bough, const Map<String, Func<Bough*(const Bough&)>> &typeReplacement) {
    replaceTypesRec(&bough, typeReplacement);
}

static void replaceTypesArrRec(Bough* node, const Array<Typ> &th) {
    if (!node) return;
    for (usz i = 0; i < node->children.size(); ++i) {
        replaceTypesArrRec(node->children[i], th);
        Bough* ch = node->children[i];
        if (ch && !ch->type.isEmpty()) {
            for (usz k = 0; k < th.size(); ++k) {
                if (th[k].name == ch->type && th[k].instantiate) {
                    Bough* replaced = th[k].instantiate(*ch);
                    if (replaced) {
                        replaced->path = ch->path;
                        replaced->parent = node;
                        delete ch;
                        node->children[i] = replaced;
                    }
                    break;
                }
            }
        }
    }
}

void replaceTypes(Bough &bough, const Array<Typ> &th) {
    replaceTypesArrRec(&bough, th);
}

bool hydrate(const String &petrified, Bough &bough, const Array<String> &keyring) {
    return hydrateOnly(petrified, bough, keyring);
}

bool hydrate(const String &petrified,
             Bough &bough,
             const Map<String, Func<Bough*(const Bough&)>> &typeReplacement,
             const Array<String> &keyring) {
    if (!hydrateOnly(petrified, bough, keyring)) return false;
    replaceTypes(bough, typeReplacement);
    return true;
}

Array<Bough> parseManyPetrified(const String &data) {
    Array<Bough> list;
    if (data.isEmpty()) return list;

    usz offset = 0;
    Array<String> emptyKeyring;
    while (offset < data.size()) {
        usz currentStart = offset;
        Array<String> dict;
        if (!readPetrifyDict(data, offset, dict)) break;

        Bough* root = hydrateNode(data, offset, dict, emptyKeyring);
        if (!root) break;

        Bough item;
        item.path = root->path;
        item.builtinType = root->builtinType;
        item.type = root->type;
        if (!root->hasValue()) {
            for (usz i = 0; i < root->children.size(); ++i) {
                item.addChild(root->children[i]->clone());
            }
            delete root;
        } else {
            item.addChild(root);
        }
        list.push(Ksee::Move(item));
        if (offset <= currentStart) break;
    }
    return list;
}

// -----------------------------------------------------------------------------
// Hybrid Disk + RAM Multi-Layer HNSW Graph Index
// -----------------------------------------------------------------------------

void Petrify::HnswGraph::clear() {
    nodes.clear();
    lruOrder.clear();
    pathToId.clear();
    nodeExtents.clear();
    dirtyNodes.clear();
    retiredExtents.clear();
    entryPoint = 0;
    maxLevel = -1;
    nextId = 1;
    dirty = false;
}

const Petrify::HnswNode* Petrify::HnswGraph::findNode(u64 id) const {
    if (const HnswNode* n = nodes.get(id)) return n;
    const DirExtent* ext = nodeExtents.get(id);
    if (!ext || !onLoadNode) return nullptr;
    HnswNode loaded;
    if (!onLoadNode(*ext, loaded)) return nullptr;
    nodes.put(id, loaded);
    lruOrder.push(id);
    if (nodes.size() > maxResidentNodes * 2) {
        evictColdNodes(maxResidentNodes);
    }
    return nodes.get(id);
}

Petrify::HnswNode* Petrify::HnswGraph::getNodeMut(u64 id) {
    if (!nodes.has(id)) {
        if (!findNode(id)) return nullptr;
    }
    dirtyNodes.put(id, true);
    return nodes.get(id);
}

void Petrify::HnswGraph::evictColdNodes(usz maxKeep) const {
    if (nodes.size() <= maxKeep) return;
    usz toEvict = nodes.size() - maxKeep;
    usz evicted = 0;
    for (usz i = 0; i < lruOrder.size() && evicted < toEvict; ++i) {
        u64 cid = lruOrder[i];
        if (cid == entryPoint) continue;
        if (dirtyNodes.has(cid)) continue;
        if (!nodeExtents.has(cid)) continue;
        if (nodes.has(cid)) {
            nodes.remove(cid);
            evicted++;
        }
    }
    if (lruOrder.size() > maxKeep * 4) {
        Array<u64> compact;
        for (usz i = 0; i < lruOrder.size(); ++i) {
            if (nodes.has(lruOrder[i])) compact.push(lruOrder[i]);
        }
        lruOrder = Ksee::Move(compact);
    }
}

void Petrify::HnswGraph::removePath(const String &path) {
    const u64* idPtr = pathToId.get(path);
    if (!idPtr) return;
    u64 id = *idPtr;
    pathToId.remove(path);
    const HnswNode* node = findNode(id);
    if (node) {
        Array<Array<u64>> nbsCopy = node->neighbors;
        for (usz l = 0; l < nbsCopy.size(); ++l) {
            for (usz j = 0; j < nbsCopy[l].size(); ++j) {
                HnswNode* nb = getNodeMut(nbsCopy[l][j]);
                if (nb && l < nb->neighbors.size()) {
                    for (long long k = (long long)nb->neighbors[l].size() - 1; k >= 0; --k) {
                        if (nb->neighbors[l][(usz)k] == id) nb->neighbors[l].remove((usz)k);
                    }
                }
            }
        }
    }
    nodes.remove(id);
    dirtyNodes.remove(id);
    if (const DirExtent* ext = nodeExtents.get(id)) {
        retiredExtents.push(*ext);
        nodeExtents.remove(id);
    }
    if (entryPoint == id) {
        entryPoint = 0;
        maxLevel = -1;
        for (auto it = pathToId.begin(); it != pathToId.end(); ++it) {
            const HnswNode* n = findNode(it->value);
            if (!n) continue;
            i32 lvl = (i32)n->neighbors.size() - 1;
            if (lvl > maxLevel) {
                maxLevel = lvl;
                entryPoint = n->id;
            }
        }
    }
    dirty = true;
}

struct HnswCand {
    u64 id = 0;
    f32 dist = 0.0f;
};

u64 Petrify::HnswGraph::insertOrUpdate(const String &path, const Tensor &vec) {
    if (vec.isEmpty()) return 0;
    if (pathToId.has(path)) {
        u64 existingId = *pathToId.get(path);
        const HnswNode* n = findNode(existingId);
        if (n && n->vec.size() == vec.size()) {
            bool same = true;
            for (usz i = 0; i < vec.size(); ++i) {
                if (n->vec[i] != vec[i]) { same = false; break; }
            }
            if (same) return existingId;
        }
        removePath(path);
    }

    u64 id = nextId++;
    f64 r = randomDouble();
    if (r < 1e-9) r = 1e-9;
    f64 mL = 1.0 / kseeLog((f64)M);
    i32 level = (i32)(-kseeLog(r) * mL);
    if (level > 16) level = 16;

    HnswNode node;
    node.id = id;
    node.path = path;
    node.vec = vec;
    for (i32 l = 0; l <= level; ++l) node.neighbors.push(Array<u64>());
    nodes.put(id, node);
    lruOrder.push(id);
    dirtyNodes.put(id, true);
    pathToId.put(path, id);
    dirty = true;

    if (entryPoint == 0) {
        entryPoint = id;
        maxLevel = level;
        return id;
    }

    u64 curr = entryPoint;
    const HnswNode* epNode = findNode(curr);
    f32 currDist = epNode ? vec.cosineDistance(epNode->vec) : 2.0f;

    // Greedy descent from maxLevel down to level + 1
    for (i32 l = maxLevel; l > level; --l) {
        bool changed = true;
        while (changed) {
            changed = false;
            const HnswNode* cn = findNode(curr);
            if (!cn || (usz)l >= cn->neighbors.size()) break;
            for (usz i = 0; i < cn->neighbors[(usz)l].size(); ++i) {
                u64 nbId = cn->neighbors[(usz)l][i];
                const HnswNode* nb = findNode(nbId);
                if (!nb) continue;
                f32 d = vec.cosineDistance(nb->vec);
                if (d < currDist) {
                    currDist = d;
                    curr = nbId;
                    changed = true;
                }
            }
        }
    }

    // Beam search + bidirectional connect on layers min(level, maxLevel)..0
    i32 topConnect = (level < maxLevel) ? level : maxLevel;
    for (i32 l = topConnect; l >= 0; --l) {
        Array<HnswCand> cands;
        Map<u64, bool> visited;
        cands.push({curr, currDist});
        visited.put(curr, true);

        usz idx = 0;
        while (idx < cands.size() && visited.size() < efConstruction * 2) {
            u64 cId = cands[idx++].id;
            const HnswNode* cn = findNode(cId);
            if (!cn || (usz)l >= cn->neighbors.size()) continue;
            for (usz i = 0; i < cn->neighbors[(usz)l].size(); ++i) {
                u64 nbId = cn->neighbors[(usz)l][i];
                if (visited.has(nbId)) continue;
                visited.put(nbId, true);
                const HnswNode* nb = findNode(nbId);
                if (!nb) continue;
                cands.push({nbId, vec.cosineDistance(nb->vec)});
            }
        }

        Ksee::sort(cands.data(), cands.size(), [](const HnswCand &a, const HnswCand &b) {
            return a.dist < b.dist;
        });

        u32 maxConn = (l == 0) ? M0 : M;
        usz limit = cands.size() < maxConn ? cands.size() : maxConn;
        HnswNode* selfNode = getNodeMut(id);
        for (usz i = 0; i < limit; ++i) {
            u64 nbId = cands[i].id;
            if (selfNode) selfNode->neighbors[(usz)l].push(nbId);
            HnswNode* nb = getNodeMut(nbId);
            if (nb && (usz)l < nb->neighbors.size()) {
                nb->neighbors[(usz)l].push(id);
                if (nb->neighbors[(usz)l].size() > maxConn) {
                    usz worstIdx = 0;
                    f32 worstD = -1.0f;
                    for (usz w = 0; w < nb->neighbors[(usz)l].size(); ++w) {
                        const HnswNode* wn = findNode(nb->neighbors[(usz)l][w]);
                        f32 wd = wn ? nb->vec.cosineDistance(wn->vec) : 2.0f;
                        if (wd > worstD) { worstD = wd; worstIdx = w; }
                    }
                    nb->neighbors[(usz)l].remove(worstIdx);
                }
            }
        }
        if (!cands.isEmpty()) {
            curr = cands[0].id;
            currDist = cands[0].dist;
        }
    }

    if (level > maxLevel) {
        maxLevel = level;
        entryPoint = id;
    }
    return id;
}

Array<u64> Petrify::HnswGraph::search(const Tensor &queryVec, usz k, const Map<u64, bool> *allowedIds) const {
    Array<u64> out;
    if (entryPoint == 0 || (nodes.isEmpty() && nodeExtents.isEmpty())) return out;

    u64 curr = entryPoint;
    const HnswNode* epNode = findNode(curr);
    if (!epNode) return out;
    f32 currDist = queryVec.cosineDistance(epNode->vec);

    for (i32 l = maxLevel; l > 0; --l) {
        bool changed = true;
        while (changed) {
            changed = false;
            const HnswNode* cn = findNode(curr);
            if (!cn || (usz)l >= cn->neighbors.size()) break;
            for (usz i = 0; i < cn->neighbors[(usz)l].size(); ++i) {
                u64 nbId = cn->neighbors[(usz)l][i];
                const HnswNode* nb = findNode(nbId);
                if (!nb) continue;
                f32 d = queryVec.cosineDistance(nb->vec);
                if (d < currDist) {
                    currDist = d;
                    curr = nbId;
                    changed = true;
                }
            }
        }
    }

    // Layer 0 beam search
    Array<HnswCand> cands;
    Map<u64, bool> visited;
    cands.push({curr, currDist});
    visited.put(curr, true);

    usz ef = efSearch > k ? efSearch : k;
    usz idx = 0;
    while (idx < cands.size() && visited.size() < ef * 4) {
        u64 cId = cands[idx++].id;
        const HnswNode* cn = findNode(cId);
        if (!cn || cn->neighbors.isEmpty()) continue;
        for (usz i = 0; i < cn->neighbors[0].size(); ++i) {
            u64 nbId = cn->neighbors[0][i];
            if (visited.has(nbId)) continue;
            visited.put(nbId, true);
            const HnswNode* nb = findNode(nbId);
            if (!nb) continue;
            cands.push({nbId, queryVec.cosineDistance(nb->vec)});
        }
    }

    Array<HnswCand> res;
    for (usz i = 0; i < cands.size(); ++i) {
        if (!allowedIds || allowedIds->has(cands[i].id)) {
            res.push(cands[i]);
        }
    }

    if (allowedIds) {
        for (auto it = allowedIds->begin(); it != allowedIds->end(); ++it) {
            if (!visited.has(it->key)) {
                const HnswNode* n = findNode(it->key);
                if (n) {
                    res.push({it->key, queryVec.cosineDistance(n->vec)});
                }
            }
        }
    }

    Ksee::sort(res.data(), res.size(), [](const HnswCand &a, const HnswCand &b) {
        return a.dist < b.dist;
    });

    usz lim = (k > 0 && k < res.size()) ? k : res.size();
    for (usz i = 0; i < lim; ++i) out.push(res[i].id);
    return out;
}

String Petrify::HnswGraph::serializeSingleNode(const HnswNode &n) {
    String out;
    pushU64LE(out, n.id);
    out.pushVarLong((long long)n.path.length());
    out += n.path;
    String vecBin = n.vec.toBinary();
    out.pushVarLong((long long)n.vec.size());
    out += vecBin;
    out.pushVarLong((long long)n.neighbors.size());
    for (usz l = 0; l < n.neighbors.size(); ++l) {
        out.pushVarLong((long long)n.neighbors[l].size());
        for (usz j = 0; j < n.neighbors[l].size(); ++j) {
            pushU64LE(out, n.neighbors[l][j]);
        }
    }
    return out;
}

bool Petrify::HnswGraph::deserializeSingleNode(const String &bin, HnswNode &n) {
    usz off = 0;
    if (off + 8 > bin.size()) return false;
    n.id = readU64LE(bin.data() + off); off += 8;
    auto pLen = bin.peekVarLong(off);
    if (pLen.error) return false;
    off += pLen.bytes;
    if (off + (usz)pLen.value > bin.size()) return false;
    n.path = bin.substring(off, off + (usz)pLen.value);
    off += (usz)pLen.value;

    auto vLen = bin.peekVarLong(off);
    if (vLen.error) return false;
    off += vLen.bytes;
    usz vBytes = (usz)vLen.value * sizeof(f32);
    if (off + vBytes > bin.size()) return false;
    n.vec = Tensor::fromBinary(bin.substring(off, off + vBytes));
    off += vBytes;

    auto lCnt = bin.peekVarLong(off);
    if (lCnt.error) return false;
    off += lCnt.bytes;
    n.neighbors.clear();
    for (usz l = 0; l < (usz)lCnt.value; ++l) {
        auto nbCnt = bin.peekVarLong(off);
        if (nbCnt.error) return false;
        off += nbCnt.bytes;
        Array<u64> layerNbs;
        for (usz j = 0; j < (usz)nbCnt.value; ++j) {
            if (off + 8 > bin.size()) return false;
            layerNbs.push(readU64LE(bin.data() + off));
            off += 8;
        }
        n.neighbors.push(layerNbs);
    }
    return true;
}

String Petrify::HnswGraph::serializeDirectory() const {
    String out;
    out.push('H');
    out.push('D');
    pushU64LE(out, entryPoint);
    pushU32LE(out, (u32)(maxLevel + 1));
    pushU64LE(out, nextId);
    out.pushVarLong((long long)pathToId.size());
    for (auto it = pathToId.begin(); it != pathToId.end(); ++it) {
        out.pushVarLong((long long)it->key.length());
        out += it->key;
        pushU64LE(out, it->value);
        const DirExtent* ext = nodeExtents.get(it->value);
        pushU64LE(out, ext ? ext->regionPos : 0);
        pushU64LE(out, ext ? ext->regionLen : 0);
    }
    return out;
}

bool Petrify::HnswGraph::deserializeDirectory(const String &bin) {
    if (bin.size() < 22 || bin[0] != 'H' || bin[1] != 'D') return false;
    clear();
    usz off = 2;
    entryPoint = readU64LE(bin.data() + off); off += 8;
    maxLevel = (i32)readU32LE(bin.data() + off) - 1; off += 4;
    nextId = readU64LE(bin.data() + off); off += 8;

    auto cntRes = bin.peekVarLong(off);
    if (cntRes.error) return false;
    off += cntRes.bytes;
    usz count = (usz)cntRes.value;
    for (usz i = 0; i < count; ++i) {
        auto pLen = bin.peekVarLong(off);
        if (pLen.error) return false;
        off += pLen.bytes;
        if (off + (usz)pLen.value + 24 > bin.size()) return false;
        String p = bin.substring(off, off + (usz)pLen.value);
        off += (usz)pLen.value;
        u64 id = readU64LE(bin.data() + off); off += 8;
        DirExtent ext;
        ext.regionPos = readU64LE(bin.data() + off); off += 8;
        ext.regionLen = readU64LE(bin.data() + off); off += 8;
        pathToId.put(p, id);
        if (ext.regionLen > 0) nodeExtents.put(id, ext);
    }
    dirty = false;
    return true;
}

String Petrify::HnswGraph::serialize() const {
    return serializeDirectory();
}

bool Petrify::HnswGraph::deserialize(const String &bin) {
    return deserializeDirectory(bin);
}

// -----------------------------------------------------------------------------
// Live Petrify Database Engine
// -----------------------------------------------------------------------------

static constexpr usz SB_WIRE_BYTES = 128; // Max wire span for reading/reserving bitpacked superblock
static constexpr u8 PETRIFY_MAGIC = 0x50u; // 'P'

Petrify::Petrify() {
    currentSuperblock.magic = PETRIFY_MAGIC;
    currentSuperblock.generation = 0;
    currentSuperblock.pos = 0;
    hnsw.onLoadNode = [this](const DirExtent &ext, HnswNode &out) -> bool {
        String bin;
        if (!readChunkedBlobLocked(ext.regionPos, ext.regionLen, bin)) return false;
        return HnswGraph::deserializeSingleNode(bin, out);
    };
}

Petrify::~Petrify() {}

void Petrify::clear() {
    WriteGuard lock(rwMutex);
    rootTree.clear();
    memoryTree.clear();
    regions.clear();
    freeExtents.clear();
    highWaterMark = 0;
    regionPosIndex.clear();
    dedupIndex.clear();
    blockEraseCounts.clear();
    diffChains.clear();
    offloadedDiffs.clear();
    dirExtents.clear();
    regionPageExtents.clear();
    dirtyRegionPages.clear();
    metaLogBuffer = "";
    metaLogOps = 0;
    allocLogBuffer = "";
    allocLogOps = 0;
    usedSbSlots.clear();
    hnsw.clear();
    fieldIndexes.clear();
    usedBytes = 0;
    allocCursor = 0;
    memBacking = "";
    currentSuperblock = Superblock();
    mounted = false;
}

static String wrapCrcFrame(const String &payload) {
    String out = payload;
    u32 crc = crc32Petrify(payload.data(), payload.size());
    pushU32LE(out, crc);
    return out;
}

static bool unwrapCrcFrame(const String &framed, String &payloadOut) {
    if (framed.size() < 4) return false;
    usz pLen = framed.size() - 4;
    u32 expected = readU32LE(framed.data() + pLen);
    u32 actual = crc32Petrify(framed.data(), pLen);
    if (expected != actual) return false;
    payloadOut = framed.substring(0, pLen);
    return true;
}

void Petrify::rawWrite(u64 pos, const String &data) {
    if (onWrite) {
        onWrite(pos, data);
    }
    if (!onRead || !onWrite) {
        usz endPos = (usz)pos + data.size();
        while (memBacking.size() < endPos) {
            memBacking.push('\0');
        }
        for (usz i = 0; i < data.size(); ++i) {
            memBacking[(usz)pos + i] = data[i];
        }
    }
}

String Petrify::rawRead(u64 pos, u64 length) const {
    if (onRead) {
        return onRead(pos, length);
    }
    if (pos >= memBacking.size()) return "";
    usz avail = memBacking.size() - (usz)pos;
    usz toRead = (length < avail) ? (usz)length : avail;
    return memBacking.substring((usz)pos, (usz)pos + toRead);
}

static String serializeSuperblockWithCrc(const Petrify::Superblock &sb) {
    String out;
    out.push(PETRIFY_MAGIC);
    u8 flags = 0;
    if (sb.pos > 0) flags |= 0x01u;
    if (sb.rootLength > 0) flags |= 0x02u;
    if (sb.allocLength > 0) flags |= 0x04u;
    if (sb.hnswLength > 0) flags |= 0x08u;
    if (sb.metaLogLength > 0) flags |= 0x10u;
    if (sb.allocLogLength > 0) flags |= 0x20u;
    out.push(flags);

    out.pushVarLong((long long)sb.generation);
    if (flags & 0x01u) out.pushVarLong((long long)sb.pos);
    if (flags & 0x02u) {
        out.pushVarLong((long long)sb.rootOffset);
        out.pushVarLong((long long)sb.rootLength);
    }
    if (flags & 0x04u) {
        out.pushVarLong((long long)sb.allocOffset);
        out.pushVarLong((long long)sb.allocLength);
    }
    if (flags & 0x08u) {
        out.pushVarLong((long long)sb.hnswOffset);
        out.pushVarLong((long long)sb.hnswLength);
    }
    if (flags & 0x10u) {
        out.pushVarLong((long long)sb.metaLogOffset);
        out.pushVarLong((long long)sb.metaLogLength);
    }
    if (flags & 0x20u) {
        out.pushVarLong((long long)sb.allocLogOffset);
        out.pushVarLong((long long)sb.allocLogLength);
    }
    u32 crc = crc32Petrify(out.data(), out.size());
    pushU32LE(out, crc);
    return out;
}

static bool deserializeSuperblock(const String &raw, Petrify::Superblock &sb) {
    if (raw.size() < 7) return false;
    if ((u8)raw[0] != PETRIFY_MAGIC) return false;

    u8 flags = (u8)raw[1];
    usz off = 2;
    auto readVar = [&](u64 &valOut) -> bool {
        auto r = raw.peekVarLong(off);
        if (r.error) return false;
        valOut = (u64)r.value;
        off += r.bytes;
        return true;
    };
    sb = Petrify::Superblock();
    sb.magic = PETRIFY_MAGIC;
    if (!readVar(sb.generation)) return false;
    if (flags & 0x01u) { if (!readVar(sb.pos)) return false; }
    if (flags & 0x02u) { if (!readVar(sb.rootOffset) || !readVar(sb.rootLength)) return false; }
    if (flags & 0x04u) { if (!readVar(sb.allocOffset) || !readVar(sb.allocLength)) return false; }
    if (flags & 0x08u) { if (!readVar(sb.hnswOffset) || !readVar(sb.hnswLength)) return false; }
    if (flags & 0x10u) { if (!readVar(sb.metaLogOffset) || !readVar(sb.metaLogLength)) return false; }
    if (flags & 0x20u) { if (!readVar(sb.allocLogOffset) || !readVar(sb.allocLogLength)) return false; }

    if (off + 4 > raw.size()) return false;
    u32 expectedCrc = readU32LE(raw.data() + off);
    u32 actualCrc = crc32Petrify(raw.data(), off);
    if (expectedCrc != actualCrc) return false;
    sb.checksum = expectedCrc;
    return true;
}

void Petrify::recomputeUsedBytesLocked() {
    u64 sum = 0;
    for (usz i = 0; i < regions.size(); ++i) {
        if (regions[i].useCount > 0 || regions[i].pinned) {
            sum += regions[i].length;
        }
    }
    usedBytes = sum;
}

static void insertExtentAt(Array<Petrify::FreeExtent> &arr, usz idx, const Petrify::FreeExtent &val) {
    arr.push(val);
    for (usz k = arr.size() - 1; k > idx; --k) {
        arr[k] = arr[k - 1];
    }
    arr[idx] = val;
}

void Petrify::insertFreeExtentLocked(u64 pos, u64 length) {
    if (length == 0) return;
    u64 end = pos + length;
    // Binary search insertion point
    usz lo = 0, hi = freeExtents.size();
    while (lo < hi) {
        usz mid = lo + (hi - lo) / 2;
        if (freeExtents[mid].pos < pos) lo = mid + 1;
        else hi = mid;
    }
    // Coalesce with left neighbor
    if (lo > 0 && freeExtents[lo - 1].pos + freeExtents[lo - 1].length >= pos) {
        u64 leftEnd = freeExtents[lo - 1].pos + freeExtents[lo - 1].length;
        if (end > leftEnd) freeExtents[lo - 1].length = end - freeExtents[lo - 1].pos;
        lo--;
    } else {
        insertExtentAt(freeExtents, lo, {pos, length});
    }
    // Coalesce with right neighbor(s)
    while (lo + 1 < freeExtents.size() &&
           freeExtents[lo].pos + freeExtents[lo].length >= freeExtents[lo + 1].pos) {
        u64 rightEnd = freeExtents[lo + 1].pos + freeExtents[lo + 1].length;
        u64 curEnd = freeExtents[lo].pos + freeExtents[lo].length;
        if (rightEnd > curEnd) freeExtents[lo].length = rightEnd - freeExtents[lo].pos;
        freeExtents.remove(lo + 1);
    }
}

void Petrify::consumeFreeExtentLocked(u64 pos, u64 length) {
    if (length == 0) return;
    u64 end = pos + length;
    if (end > highWaterMark) highWaterMark = end;
    for (usz i = 0; i < freeExtents.size(); ++i) {
        FreeExtent &e = freeExtents[i];
        u64 eEnd = e.pos + e.length;
        if (eEnd <= pos) continue;
        if (e.pos >= end) break;
        if (pos <= e.pos && end >= eEnd) {
            freeExtents.remove(i);
            i--;
        } else if (pos <= e.pos && end < eEnd) {
            e.length = eEnd - end;
            e.pos = end;
        } else if (pos > e.pos && end >= eEnd) {
            e.length = pos - e.pos;
        } else {
            // Split extent into [e.pos, pos) and [end, eEnd)
            u64 remLen = eEnd - end;
            e.length = pos - e.pos;
            insertExtentAt(freeExtents, i + 1, {end, remLen});
            break;
        }
    }
}

void Petrify::rebuildFreeExtentsLocked() {
    freeExtents.clear();
    highWaterMark = 0;

    Array<FreeExtent> used;
    used.push({currentSuperblock.pos, SB_WIRE_BYTES});
    for (usz i = 0; i < regions.size(); ++i) {
        if (regions[i].useCount > 0 || regions[i].pinned) {
            used.push({regions[i].pos, regions[i].length > 0 ? regions[i].length : 1});
        }
    }
    Ksee::sort(used.data(), used.size(), [](const FreeExtent &a, const FreeExtent &b) {
        return a.pos < b.pos;
    });
    u64 cursor = 0;
    for (usz i = 0; i < used.size(); ++i) {
        if (used[i].pos > cursor) {
            insertFreeExtentLocked(cursor, used[i].pos - cursor);
        }
        u64 uEnd = used[i].pos + used[i].length;
        if (uEnd > cursor) cursor = uEnd;
    }
    highWaterMark = cursor;
}

enum class AllocOpKind : u8 {
    ALLOC_ADD_PINNED = 1,
    ALLOC_ADD        = 2,
    ALLOC_INC_USE    = 3,
    ALLOC_DEC_USE    = 4,
    ALLOC_FREE       = 5,
    ALLOC_REMOVE     = 6,
    ALLOC_ERASE_SET  = 7,
    DIFF_APPEND      = 8,
    DIFF_CLEAR       = 9,
    DIR_EXTENT_PUT   = 10,
    DIR_EXTENT_REM   = 11,
    DIFF_TRUNCATE    = 12,
    DIFF_EXTENT_PUT  = 13,
    DIFF_EXTENT_REM  = 14
};

void Petrify::eraseSpanLocked(u64 pos, u64 length) {
    if (erasePrecision == 0 || !onErase) return;
    u64 startBlock = (pos / erasePrecision) * erasePrecision;
    u64 endPos = pos + (length > 0 ? length : 1);
    for (u64 b = startBlock; b < endPos; b += erasePrecision) {
        onErase(b);
        u32 prev = blockEraseCounts.has(b) ? *blockEraseCounts.get(b) : 0;
        u32 nextEc = prev + 1;
        blockEraseCounts.put(b, nextEc);
        appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_ERASE_SET, b, 0, nextEc);
    }
}

void Petrify::appendAllocDeltaLocked(u8 kind, u64 pos, u64 len, u32 val, const String &str) {
    allocLogBuffer.push(kind);
    pushU64LE(allocLogBuffer, pos);
    pushU64LE(allocLogBuffer, len);
    pushU32LE(allocLogBuffer, val);
    allocLogBuffer.pushVarLong((long long)str.size());
    allocLogBuffer += str;
    allocLogOps++;
}

bool Petrify::replayAllocLogLocked(const String &bin) {
    usz off = 0;
    while (off < bin.size()) {
        if (off + 21 > bin.size()) return false;
        u8 kind = (u8)bin[off++];
        u64 pos = readU64LE(bin.data() + off); off += 8;
        u64 len = readU64LE(bin.data() + off); off += 8;
        u32 val = readU32LE(bin.data() + off); off += 4;
        auto sLen = bin.peekVarLong(off);
        if (sLen.error) return false;
        off += sLen.bytes;
        if (off + (usz)sLen.value > bin.size()) return false;
        String str = bin.substring(off, off + (usz)sLen.value);
        off += (usz)sLen.value;

        switch ((AllocOpKind)kind) {
            case AllocOpKind::ALLOC_ADD_PINNED:
            case AllocOpKind::ALLOC_ADD: {
                bool isPinned = (kind == (u8)AllocOpKind::ALLOC_ADD_PINNED);
                const usz* idxPtr = regionPosIndex.get(pos);
                if (idxPtr && *idxPtr < regions.size()) {
                    AllocRegion &r = regions[*idxPtr];
                    r.length = len;
                    r.useCount = val;
                    r.pinned = isPinned;
                    if (!str.isEmpty()) r.contentHash = str;
                } else {
                    AllocRegion r;
                    r.pos = pos;
                    r.length = len;
                    r.useCount = val;
                    r.pinned = isPinned;
                    r.contentHash = str;
                    const u32* ec = blockEraseCounts.get(pos);
                    if (ec) r.eraseCount = *ec;
                    usz idx = regions.size();
                    regionPosIndex.put(pos, idx);
                    if (!str.isEmpty() && val > 0) dedupIndex.put(str, idx);
                    regions.push(r);
                }
                if (pos + len > allocCursor) allocCursor = pos + len;
                break;
            }
            case AllocOpKind::ALLOC_INC_USE: {
                const usz* idxPtr = regionPosIndex.get(pos);
                if (idxPtr && *idxPtr < regions.size()) {
                    regions[*idxPtr].useCount++;
                    if (!regions[*idxPtr].contentHash.isEmpty()) {
                        dedupIndex.put(regions[*idxPtr].contentHash, *idxPtr);
                    }
                }
                break;
            }
            case AllocOpKind::ALLOC_DEC_USE: {
                const usz* idxPtr = regionPosIndex.get(pos);
                if (idxPtr && *idxPtr < regions.size()) {
                    AllocRegion &r = regions[*idxPtr];
                    if (!r.pinned && r.useCount > 0) r.useCount--;
                }
                break;
            }
            case AllocOpKind::ALLOC_FREE: {
                const usz* idxPtr = regionPosIndex.get(pos);
                if (idxPtr && *idxPtr < regions.size()) {
                    regions[*idxPtr].useCount = 0;
                    regions[*idxPtr].pinned = false;
                }
                break;
            }
            case AllocOpKind::ALLOC_REMOVE: {
                const usz* idxPtr = regionPosIndex.get(pos);
                if (idxPtr && *idxPtr < regions.size()) {
                    usz idx = *idxPtr;
                    if (!regions[idx].contentHash.isEmpty()) {
                        dedupIndex.remove(regions[idx].contentHash);
                    }
                    regionPosIndex.remove(pos);
                    usz lastIdx = regions.size() - 1;
                    if (idx != lastIdx) {
                        regions[idx] = Ksee::Move(regions[lastIdx]);
                        regionPosIndex.put(regions[idx].pos, idx);
                        if (!regions[idx].contentHash.isEmpty() && regions[idx].useCount > 0) {
                            dedupIndex.put(regions[idx].contentHash, idx);
                        }
                    }
                    regions.pop();
                }
                break;
            }
            case AllocOpKind::ALLOC_ERASE_SET: {
                blockEraseCounts.put(pos, val);
                break;
            }
            case AllocOpKind::DIFF_APPEND: {
                auto pLen = str.peekVarLong(0);
                if (pLen.error) return false;
                usz pOff = pLen.bytes;
                if (pOff + (usz)pLen.value + 16 > str.size()) return false;
                String dPath = str.substring(pOff, pOff + (usz)pLen.value);
                pOff += (usz)pLen.value;
                StorageDiff d;
                d.offset = pos;
                d.intendedLength = len;
                d.encrypted = (val != 0);
                d.regionPos = readU64LE(str.data() + pOff); pOff += 8;
                d.regionLen = readU64LE(str.data() + pOff);
                Array<StorageDiff>* chain = diffChains.get(dPath);
                if (!chain) {
                    Array<StorageDiff> arr;
                    arr.push(d);
                    diffChains.put(dPath, arr);
                } else {
                    chain->push(d);
                }
                break;
            }
            case AllocOpKind::DIFF_CLEAR: {
                diffChains.remove(str);
                break;
            }
            case AllocOpKind::DIR_EXTENT_PUT: {
                dirExtents.put(str, {pos, len});
                break;
            }
            case AllocOpKind::DIR_EXTENT_REM: {
                dirExtents.remove(str);
                break;
            }
            case AllocOpKind::DIFF_TRUNCATE: {
                if (Array<StorageDiff>* chain = diffChains.get(str)) {
                    for (long long i = (long long)chain->size() - 1; i >= 0; --i) {
                        StorageDiff &d = (*chain)[(usz)i];
                        if (d.offset >= pos) {
                            chain->remove((usz)i);
                        } else if (d.offset + d.intendedLength > pos) {
                            d.intendedLength = pos - d.offset;
                        }
                    }
                }
                break;
            }
            case AllocOpKind::DIFF_EXTENT_PUT: {
                offloadedDiffs.put(str, {pos, len});
                diffChains.remove(str);
                break;
            }
            case AllocOpKind::DIFF_EXTENT_REM: {
                offloadedDiffs.remove(str);
                break;
            }
            default:
                return false;
        }
    }
    rebuildFreeExtentsLocked();
    recomputeUsedBytesLocked();
    return true;
}

static constexpr usz META_CHUNK_SIZE = 64 * 1024;
static constexpr usz REGION_PAGE_SIZE = 1024;

void Petrify::markRegionDirtyLocked(usz regionIdx) {
    dirtyRegionPages.put(regionIdx / REGION_PAGE_SIZE, true);
}

bool Petrify::isSpanFreeLocked(u64 pos, u64 len) const {
    if (len == 0) len = 1;
    if (pos >= highWaterMark) return true;
    // Binary search sorted, coalesced freeExtents in O(log F)
    usz lo = 0, hi = freeExtents.size();
    while (lo < hi) {
        usz mid = lo + (hi - lo) / 2;
        if (freeExtents[mid].pos <= pos) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return false;
    const FreeExtent &e = freeExtents[lo - 1];
    return e.pos <= pos && (e.pos + e.length) >= (pos + len);
}

u64 Petrify::writeChunkedBlobLocked(const String &rawPayload, u64 &storedLenOut) {
    if (rawPayload.size() + 5 <= META_CHUNK_SIZE) {
        String inner;
        inner.allocate(1 + rawPayload.size());
        inner.push(0x00); // inline
        inner += rawPayload;
        String framed = wrapCrcFrame(inner);
        storedLenOut = framed.size();
        return writeDedupBlockLocked(framed);
    }
    String manifest;
    manifest.push(0x01); // chunked
    usz numChunks = (rawPayload.size() + META_CHUNK_SIZE - 1) / META_CHUNK_SIZE;
    manifest.pushVarLong((long long)numChunks);
    for (usz off = 0; off < rawPayload.size(); off += META_CHUNK_SIZE) {
        usz end = (off + META_CHUNK_SIZE < rawPayload.size()) ? (off + META_CHUNK_SIZE) : rawPayload.size();
        String chunk = rawPayload.substring(off, end);
        String innerChunk;
        innerChunk.allocate(1 + chunk.size());
        innerChunk.push(0x00);
        innerChunk += chunk;
        String framedChunk = wrapCrcFrame(innerChunk);
        u64 cPos = writeDedupBlockLocked(framedChunk);
        pushU64LE(manifest, cPos);
        pushU64LE(manifest, (u64)framedChunk.size());
    }
    if (manifest.size() + 4 <= META_CHUNK_SIZE) {
        String framed = wrapCrcFrame(manifest);
        storedLenOut = framed.size();
        return writeDedupBlockLocked(framed);
    }
    return writeChunkedBlobLocked(manifest, storedLenOut);
}

bool Petrify::readChunkedBlobLocked(u64 pos, u64 len, String &out) const {
    if (pos == 0 && len == 0) return false;
    String framed = rawRead(pos, len);
    String inner;
    if (!unwrapCrcFrame(framed, inner) || inner.isEmpty()) return false;
    if (inner[0] == 0x01) {
        usz off = 1;
        auto cnt = inner.peekVarLong(off);
        if (cnt.error || cnt.value < 0) return false;
        off += cnt.bytes;
        out = "";
        for (usz i = 0; i < (usz)cnt.value; ++i) {
            if (off + 16 > inner.size()) return false;
            u64 cPos = readU64LE(inner.data() + off); off += 8;
            u64 cLen = readU64LE(inner.data() + off); off += 8;
            String chunk;
            if (!readChunkedBlobLocked(cPos, cLen, chunk)) return false;
            out += chunk;
        }
        return true;
    }
    out = inner.substring(1);
    return true;
}

void Petrify::releaseChunkedBlobLocked(u64 pos, u64 len) {
    if (pos == 0 || len == 0) return;
    String framed = rawRead(pos, len);
    String inner;
    if (unwrapCrcFrame(framed, inner) && !inner.isEmpty() && inner[0] == 0x01) {
        usz off = 1;
        auto cnt = inner.peekVarLong(off);
        if (!cnt.error && cnt.value >= 0) {
            off += cnt.bytes;
            for (usz i = 0; i < (usz)cnt.value; ++i) {
                if (off + 16 > inner.size()) break;
                u64 cPos = readU64LE(inner.data() + off); off += 8;
                u64 cLen = readU64LE(inner.data() + off); off += 8;
                releaseChunkedBlobLocked(cPos, cLen);
            }
        }
    }
    releaseRegionAtLocked(pos);
}

u64 Petrify::findFreeRegion(u64 length, u64 align) {
    if (length == 0) length = 1;
    u64 step = (align > 0) ? align : 1;
    u64 sbStart = currentSuperblock.pos;
    u64 sbReserve = (erasePrecision > 0) ? SB_WIRE_BYTES : 24;
    u64 sbEnd = sbStart + sbReserve;
    bool wormMode = (erasePrecision > 0 && !onErase);

    // 1. Check sorted freeExtents (skipped on WORM/CD media where blocks cannot be erased)
    if (!wormMode) {
        u64 bestPos = (u64)-1;
        u32 bestErase = 0xFFFFFFFFu;
        usz checkedFit = 0;

        for (usz i = 0; i < freeExtents.size(); ++i) {
            const FreeExtent &e = freeExtents[i];
            u64 aligned = ((e.pos + step - 1) / step) * step;
            if (aligned + length > e.pos + e.length) continue;
            // Ensure no overlap with superblock
            if (aligned < sbEnd && aligned + length > sbStart) {
                aligned = ((sbEnd + step - 1) / step) * step;
                if (aligned + length > e.pos + e.length) continue;
            }
            const u32 *ec = blockEraseCounts.get(aligned);
            u32 eraseVal = ec ? *ec : 0;
            if (eraseVal < bestErase) {
                bestErase = eraseVal;
                bestPos = aligned;
                if (bestErase == 0) break;
            }
            if (++checkedFit >= 64) break;
        }

        if (bestPos != (u64)-1) {
            consumeFreeExtentLocked(bestPos, length);
            allocCursor = bestPos + length;
            return bestPos;
        }
    }

    // 2. Allocate at highWaterMark (O(1) append at end of used space)
    u64 candidate = ((highWaterMark + step - 1) / step) * step;
    if (candidate < sbEnd && candidate + length > sbStart) {
        candidate = ((sbEnd + step - 1) / step) * step;
    }
    highWaterMark = candidate + length;
    allocCursor = highWaterMark;
    return candidate;
}

void Petrify::relocateSuperblockIfOverlaps(u64 pos, u64 len) {
    u64 sbStart = currentSuperblock.pos;
    u64 sbEnd = sbStart + SB_WIRE_BYTES;
    if (pos < sbEnd && pos + len > sbStart) {
        u64 step = (erasePrecision > 0) ? erasePrecision : 4096;
        u64 slot = step;
        while (true) {
            bool overlaps = (slot < pos + len && slot + SB_WIRE_BYTES > pos);
            if (!overlaps) {
                for (usz i = 0; i < regions.size(); ++i) {
                    const AllocRegion &r = regions[i];
                    if ((r.useCount > 0 || r.pinned) && slot < r.pos + r.length && slot + SB_WIRE_BYTES > r.pos) {
                        overlaps = true;
                        break;
                    }
                }
            }
            if (!overlaps) break;
            if (maxSize > 0 && slot > maxSize / 2) break;
            slot *= 2;
        }
        currentSuperblock.pos = slot;
        currentSuperblock.generation++;
        rawWrite(currentSuperblock.pos, serializeSuperblockWithCrc(currentSuperblock));
    }
}

u64 Petrify::alloc(u64 pos, u64 byteLength) {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    relocateSuperblockIfOverlaps(pos, byteLength > 0 ? byteLength : 1);

    const usz* idxPtr = regionPosIndex.get(pos);
    if (idxPtr && *idxPtr < regions.size()) {
        AllocRegion &r = regions[*idxPtr];
        r.length = byteLength;
        r.useCount = 1;
        r.pinned = true;
        markRegionDirtyLocked(*idxPtr);
        appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_ADD_PINNED, pos, byteLength, 1, r.contentHash);
        recomputeUsedBytesLocked();
        return pos;
    }
    AllocRegion r;
    r.pos = pos;
    r.length = byteLength;
    r.useCount = 1;
    r.age = currentSuperblock.generation;
    r.pinned = true;
    markRegionDirtyLocked(regions.size());
    regionPosIndex.put(pos, regions.size());
    regions.push(r);
    consumeFreeExtentLocked(pos, byteLength > 0 ? byteLength : 1);
    appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_ADD_PINNED, pos, byteLength, 1);
    recomputeUsedBytesLocked();
    return pos;
}

u64 Petrify::alloc(u64 length) {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    u64 align = (erasePrecision > 0) ? erasePrecision : 1;
    u64 pos = findFreeRegion(length, align);
    AllocRegion r;
    r.pos = pos;
    r.length = length;
    r.useCount = 1;
    r.age = currentSuperblock.generation;
    r.pinned = false;
    markRegionDirtyLocked(regions.size());
    regionPosIndex.put(pos, regions.size());
    regions.push(r);
    appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_ADD, pos, length, 1);
    recomputeUsedBytesLocked();
    return pos;
}

bool Petrify::free(u64 pos) {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    const usz* idxPtr = regionPosIndex.get(pos);
    if (idxPtr && *idxPtr < regions.size()) {
        AllocRegion &r = regions[*idxPtr];
        r.useCount = 0;
        r.pinned = false;
        markRegionDirtyLocked(*idxPtr);
        insertFreeExtentLocked(r.pos, r.length);
        appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_FREE, pos);
        recomputeUsedBytesLocked();
        return true;
    }
    return false;
}

u64 Petrify::writeDedupBlockLocked(const String &data, bool isPinned) {
    String cHash = Ksee::hash(data, 16);
    const usz* existingIdx = dedupIndex.get(cHash);
    if (existingIdx && *existingIdx < regions.size() && regions[*existingIdx].useCount > 0) {
        regions[*existingIdx].useCount++;
        markRegionDirtyLocked(*existingIdx);
        appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_INC_USE, regions[*existingIdx].pos);
        return regions[*existingIdx].pos;
    }
    u64 align = (erasePrecision > 0) ? erasePrecision : 1;
    u64 off = findFreeRegion(data.size(), align);
    rawWrite(off, data);

    AllocRegion r;
    r.pos = off;
    r.length = data.size();
    r.useCount = 1;
    r.age = currentSuperblock.generation;
    r.pinned = isPinned;
    r.contentHash = cHash;
    const u32* ec = blockEraseCounts.get(off);
    if (ec) r.eraseCount = *ec;
    markRegionDirtyLocked(regions.size());
    dedupIndex.put(cHash, regions.size());
    regionPosIndex.put(off, regions.size());
    regions.push(r);
    appendAllocDeltaLocked((u8)(isPinned ? AllocOpKind::ALLOC_ADD_PINNED : AllocOpKind::ALLOC_ADD),
                           off, data.size(), 1, cHash);
    recomputeUsedBytesLocked();
    return off;
}

void Petrify::releaseRegionAtLocked(u64 pos) {
    if (pos == 0) return;
    const usz* idxPtr = regionPosIndex.get(pos);
    if (idxPtr && *idxPtr < regions.size()) {
        AllocRegion &r = regions[*idxPtr];
        if (!r.pinned && r.useCount > 0) {
            r.useCount--;
            markRegionDirtyLocked(*idxPtr);
            appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_DEC_USE, pos);
        }
    }
    recomputeUsedBytesLocked();
}

static void encodeAllocRegion(String &out, const Petrify::AllocRegion &r) {
    u8 flags = 0;
    if (r.pinned) flags |= 0x01u;
    if (!r.contentHash.isEmpty()) flags |= 0x02u;
    if (r.eraseCount > 0) flags |= 0x04u;
    if (r.useCount == 1) flags |= 0x08u;
    if (r.age > 0) flags |= 0x10u;
    out.push(flags);
    out.pushVarLong((long long)r.pos);
    out.pushVarLong((long long)r.length);
    if (r.useCount != 1) out.pushVarLong((long long)r.useCount);
    if (r.eraseCount > 0) out.pushVarLong((long long)r.eraseCount);
    if (r.age > 0) out.pushVarLong((long long)r.age);
    if (!r.contentHash.isEmpty()) {
        out.pushVarLong((long long)r.contentHash.size());
        out += r.contentHash;
    }
}

static bool decodeAllocRegion(const String &bin, usz &off, Petrify::AllocRegion &r) {
    if (off >= bin.size()) return false;
    u8 flags = (u8)bin[off++];
    auto readVar = [&](u64 &valOut) -> bool {
        auto v = bin.peekVarLong(off);
        if (v.error) return false;
        valOut = (u64)v.value;
        off += v.bytes;
        return true;
    };
    u64 tmp = 0;
    r.pinned = (flags & 0x01u) != 0;
    if (!readVar(r.pos)) return false;
    if (!readVar(r.length)) return false;
    if (flags & 0x08u) {
        r.useCount = 1;
    } else {
        if (!readVar(tmp)) return false;
        r.useCount = (u32)tmp;
    }
    if (flags & 0x04u) {
        if (!readVar(tmp)) return false;
        r.eraseCount = (u32)tmp;
    } else {
        r.eraseCount = 0;
    }
    if (flags & 0x10u) {
        if (!readVar(r.age)) return false;
    } else {
        r.age = 0;
    }
    if (flags & 0x02u) {
        auto hLen = bin.peekVarLong(off);
        if (hLen.error) return false;
        off += hLen.bytes;
        if (off + (usz)hLen.value > bin.size()) return false;
        r.contentHash = bin.substring(off, off + (usz)hLen.value);
        off += (usz)hLen.value;
    } else {
        r.contentHash = "";
    }
    return true;
}

static void encodeDiffArray(String &out, const Array<Petrify::StorageDiff> &arr) {
    out.pushVarLong((long long)arr.size());
    for (usz j = 0; j < arr.size(); ++j) {
        const Petrify::StorageDiff &d = arr[j];
        out.push(d.encrypted ? 1 : 0);
        out.pushVarLong((long long)d.offset);
        out.pushVarLong((long long)d.intendedLength);
        out.pushVarLong((long long)d.regionPos);
        out.pushVarLong((long long)d.regionLen);
    }
}

static bool decodeDiffArray(const String &bin, usz &off, Array<Petrify::StorageDiff> &arr) {
    auto arrCnt = bin.peekVarLong(off);
    if (arrCnt.error || arrCnt.value < 0) return false;
    off += arrCnt.bytes;
    auto readVar = [&](u64 &valOut) -> bool {
        auto v = bin.peekVarLong(off);
        if (v.error) return false;
        valOut = (u64)v.value;
        off += v.bytes;
        return true;
    };
    for (usz j = 0; j < (usz)arrCnt.value; ++j) {
        if (off >= bin.size()) return false;
        Petrify::StorageDiff d;
        d.encrypted = (bin[off++] != 0);
        if (!readVar(d.offset)) return false;
        if (!readVar(d.intendedLength)) return false;
        if (!readVar(d.regionPos)) return false;
        if (!readVar(d.regionLen)) return false;
        arr.push(d);
    }
    return true;
}

String Petrify::serializeAllocatorState() const {
    String out;
    bool isPaged = (!regionPageExtents.isEmpty() || !offloadedDiffs.isEmpty());
    out.push(isPaged ? 0x01 : 0x00);
    out.pushVarLong((long long)allocCursor);

    // Block erase counts (varLong packed)
    out.pushVarLong((long long)blockEraseCounts.size());
    for (auto it = blockEraseCounts.begin(); it != blockEraseCounts.end(); ++it) {
        out.pushVarLong((long long)it->key);
        out.pushVarLong((long long)it->value);
    }

    if (!regionPageExtents.isEmpty() || !offloadedDiffs.isEmpty()) {
        out.pushVarLong((long long)regionPageExtents.size());
        for (usz i = 0; i < regionPageExtents.size(); ++i) {
            pushU64LE(out, regionPageExtents[i].regionPos);
            pushU64LE(out, regionPageExtents[i].regionLen);
        }
    } else {
        out.pushVarLong((long long)regions.size());
        for (usz i = 0; i < regions.size(); ++i) {
            encodeAllocRegion(out, regions[i]);
        }
    }

    // Diff chains (resident)
    out.pushVarLong((long long)diffChains.size());
    for (auto it = diffChains.begin(); it != diffChains.end(); ++it) {
        out.pushVarLong((long long)it->key.length());
        out += it->key;
        encodeDiffArray(out, it->value);
    }

    // Offloaded Directory Extents (DirRef)
    out.pushVarLong((long long)dirExtents.size());
    for (auto it = dirExtents.begin(); it != dirExtents.end(); ++it) {
        out.pushVarLong((long long)it->key.length());
        out += it->key;
        pushU64LE(out, it->value.regionPos);
        pushU64LE(out, it->value.regionLen);
    }

    if (!regionPageExtents.isEmpty() || !offloadedDiffs.isEmpty()) {
        out.pushVarLong((long long)offloadedDiffs.size());
        for (auto it = offloadedDiffs.begin(); it != offloadedDiffs.end(); ++it) {
            out.pushVarLong((long long)it->key.length());
            out += it->key;
            pushU64LE(out, it->value.regionPos);
            pushU64LE(out, it->value.regionLen);
        }
    }
    return out;
}

bool Petrify::deserializeAllocatorState(const String &bin) {
    if (bin.size() < 2) return false;
    usz off = 0;
    bool isPaged = (bin[off++] != 0);
    auto curRes = bin.peekVarLong(off);
    if (curRes.error) return false;
    allocCursor = (u64)curRes.value;
    off += curRes.bytes;

    blockEraseCounts.clear();
    auto ecCnt = bin.peekVarLong(off);
    if (ecCnt.error) return false;
    off += ecCnt.bytes;
    for (usz i = 0; i < (usz)ecCnt.value; ++i) {
        auto bpRes = bin.peekVarLong(off);
        if (bpRes.error) return false;
        off += bpRes.bytes;
        auto bcRes = bin.peekVarLong(off);
        if (bcRes.error) return false;
        off += bcRes.bytes;
        blockEraseCounts.put((u64)bpRes.value, (u32)bcRes.value);
    }

    regions.clear();
    regionPosIndex.clear();
    dedupIndex.clear();
    regionPageExtents.clear();
    dirtyRegionPages.clear();

    if (isPaged) {
        auto pCnt = bin.peekVarLong(off);
        if (pCnt.error || pCnt.value < 0) return false;
        off += pCnt.bytes;
        for (usz p = 0; p < (usz)pCnt.value; ++p) {
            if (off + 16 > bin.size()) return false;
            DirExtent pe;
            pe.regionPos = readU64LE(bin.data() + off); off += 8;
            pe.regionLen = readU64LE(bin.data() + off); off += 8;
            regionPageExtents.push(pe);
            String pageBin;
            if (!readChunkedBlobLocked(pe.regionPos, pe.regionLen, pageBin)) return false;
            usz pOff = 0;
            auto rCnt = pageBin.peekVarLong(pOff);
            if (rCnt.error || rCnt.value < 0) return false;
            pOff += rCnt.bytes;
            for (usz i = 0; i < (usz)rCnt.value; ++i) {
                AllocRegion r;
                if (!decodeAllocRegion(pageBin, pOff, r)) return false;
                if (!r.contentHash.isEmpty() && r.useCount > 0) {
                    dedupIndex.put(r.contentHash, regions.size());
                }
                regionPosIndex.put(r.pos, regions.size());
                regions.push(r);
            }
        }
    } else {
        auto rCnt = bin.peekVarLong(off);
        if (rCnt.error) return false;
        off += rCnt.bytes;
        for (usz i = 0; i < (usz)rCnt.value; ++i) {
            AllocRegion r;
            if (!decodeAllocRegion(bin, off, r)) return false;
            if (!r.contentHash.isEmpty() && r.useCount > 0) {
                dedupIndex.put(r.contentHash, regions.size());
            }
            regionPosIndex.put(r.pos, regions.size());
            regions.push(r);
        }
    }

    diffChains.clear();
    if (off < bin.size()) {
        auto dCnt = bin.peekVarLong(off);
        if (!dCnt.error) {
            off += dCnt.bytes;
            for (usz i = 0; i < (usz)dCnt.value; ++i) {
                auto pLen = bin.peekVarLong(off);
                if (pLen.error) break;
                off += pLen.bytes;
                if (off + (usz)pLen.value > bin.size()) break;
                String p = bin.substring(off, off + (usz)pLen.value);
                off += (usz)pLen.value;
                Array<StorageDiff> arr;
                if (!decodeDiffArray(bin, off, arr)) break;
                diffChains.put(p, arr);
            }
        }
    }

    dirExtents.clear();
    if (off < bin.size()) {
        auto deCnt = bin.peekVarLong(off);
        if (!deCnt.error) {
            off += deCnt.bytes;
            for (usz i = 0; i < (usz)deCnt.value; ++i) {
                auto pLen = bin.peekVarLong(off);
                if (pLen.error) break;
                off += pLen.bytes;
                if (off + (usz)pLen.value + 16 > bin.size()) break;
                String p = bin.substring(off, off + (usz)pLen.value);
                off += (usz)pLen.value;
                DirExtent de;
                de.regionPos = readU64LE(bin.data() + off); off += 8;
                de.regionLen = readU64LE(bin.data() + off); off += 8;
                dirExtents.put(p, de);
            }
        }
    }

    offloadedDiffs.clear();
    if (isPaged && off < bin.size()) {
        auto odCnt = bin.peekVarLong(off);
        if (!odCnt.error) {
            off += odCnt.bytes;
            for (usz i = 0; i < (usz)odCnt.value; ++i) {
                auto pLen = bin.peekVarLong(off);
                if (pLen.error) break;
                off += pLen.bytes;
                if (off + (usz)pLen.value + 16 > bin.size()) break;
                String p = bin.substring(off, off + (usz)pLen.value);
                off += (usz)pLen.value;
                DirExtent de;
                de.regionPos = readU64LE(bin.data() + off); off += 8;
                de.regionLen = readU64LE(bin.data() + off); off += 8;
                offloadedDiffs.put(p, de);
            }
        }
    }
    rebuildFreeExtentsLocked();
    recomputeUsedBytesLocked();
    return true;
}

void Petrify::ensureDiffHydratedLocked(const String &path) {
    const DirExtent* de = offloadedDiffs.get(path);
    if (!de) return;
    String bin;
    if (readChunkedBlobLocked(de->regionPos, de->regionLen, bin)) {
        usz off = 0;
        Array<StorageDiff> arr;
        if (decodeDiffArray(bin, off, arr)) {
            diffChains.put(path, arr);
        }
    }
    releaseChunkedBlobLocked(de->regionPos, de->regionLen);
    offloadedDiffs.remove(path);
    appendAllocDeltaLocked((u8)AllocOpKind::DIFF_EXTENT_REM, 0, 0, 0, path);
}

void Petrify::offloadColdDiffsLocked(usz maxResidentDiffs) {
    if (diffChains.size() <= maxResidentDiffs) return;
    usz toEvict = diffChains.size() - maxResidentDiffs;
    Array<String> keys;
    for (auto it = diffChains.begin(); it != diffChains.end() && keys.size() < toEvict; ++it) {
        keys.push(it->key);
    }
    for (usz i = 0; i < keys.size(); ++i) {
        const Array<StorageDiff>* arr = diffChains.get(keys[i]);
        if (!arr) continue;
        String bin;
        encodeDiffArray(bin, *arr);
        u64 storedLen = 0;
        u64 pos = writeChunkedBlobLocked(bin, storedLen);
        offloadedDiffs.put(keys[i], {pos, storedLen});
        diffChains.remove(keys[i]);
        appendAllocDeltaLocked((u8)AllocOpKind::DIFF_EXTENT_PUT, pos, storedLen, 0, keys[i]);
    }
}

void Petrify::truncateDiffLocked(const String &path, usz newLen) {
    ensureDiffHydratedLocked(path);
    Array<StorageDiff>* chain = diffChains.get(path);
    if (!chain) return;
    for (long long i = (long long)chain->size() - 1; i >= 0; --i) {
        StorageDiff &d = (*chain)[(usz)i];
        if (d.offset >= newLen) {
            releaseRegionAtLocked(d.regionPos);
            chain->remove((usz)i);
        } else if (d.offset + d.intendedLength > newLen) {
            d.intendedLength = newLen - d.offset;
        }
    }
    appendAllocDeltaLocked((u8)AllocOpKind::DIFF_TRUNCATE, newLen, 0, 0, path);
}

String Petrify::effectiveEncryptionKeyLocked(const String &path, const String &explicitKey) const {
    if (!explicitKey.isEmpty()) return explicitKey;
    Path p(path);
    const Bough* curr = &rootTree;
    String foundKey = curr->encryptionKey;
    usz startIdx = p.isRoot() ? 1 : 0;
    for (usz i = startIdx; i < p.size(); ++i) {
        curr = curr->findNode(Path(p[i]));
        if (!curr) break;
        if (!curr->encryptionKey.isEmpty()) foundKey = curr->encryptionKey;
    }
    return foundKey;
}

String Petrify::reconstructFromDiffsLocked(const String &path,
                                           usz reqOffset,
                                           usz reqLength,
                                           const Array<String> &kr,
                                           bool fullRange) const {
    const Array<StorageDiff>* chain = diffChains.get(path);
    if (!chain || chain->isEmpty()) return "";

    usz totalLen = 0;
    for (usz i = 0; i < chain->size(); ++i) {
        const StorageDiff &d = (*chain)[i];
        usz endPos = (usz)d.offset + (usz)d.intendedLength;
        if (endPos > totalLen) totalLen = endPos;
    }

    usz start = fullRange ? 0 : reqOffset;
    if (start >= totalLen) return "";
    usz wantLen = (fullRange || reqLength == 0 || start + reqLength > totalLen) ? (totalLen - start) : reqLength;
    usz end = start + wantLen;

    String out;
    out.allocate(wantLen);
    for (usz i = 0; i < wantLen; ++i) out.push('\0');

    for (usz i = 0; i < chain->size(); ++i) {
        const StorageDiff &d = (*chain)[i];
        usz dStart = (usz)d.offset;
        usz dEnd = dStart + (usz)d.intendedLength;
        if (dEnd <= start || dStart >= end) continue;

        usz overlapStart = (dStart > start) ? dStart : start;
        usz overlapEnd = (dEnd < end) ? dEnd : end;
        usz overlapLen = overlapEnd - overlapStart;
        usz inChunkOffset = overlapStart - dStart;

        if (!d.encrypted) {
            String slice = rawRead(d.regionPos + inChunkOffset, overlapLen);
            for (usz k = 0; k < overlapLen && k < slice.size(); ++k) {
                out[(overlapStart - start) + k] = slice[k];
            }
        } else {
            String env = rawRead(d.regionPos, d.regionLen);
            String plain, matchedKey;
            if (!openEncryptedSubtree(env, kr, plain, matchedKey)) {
                return "";
            }
            for (usz k = 0; k < overlapLen && (inChunkOffset + k) < plain.size(); ++k) {
                out[(overlapStart - start) + k] = plain[inChunkOffset + k];
            }
        }
    }
    return out;
}

static String encodeDiffAppendPayload(const String &path, u64 regionPos, u64 regionLen) {
    String out;
    out.pushVarLong((long long)path.size());
    out += path;
    pushU64LE(out, regionPos);
    pushU64LE(out, regionLen);
    return out;
}

void Petrify::recordDiffLocked(const String &path, const String &chunk, usz offset, usz intendedLen, const String &encKey) {
    String effectiveKey = effectiveEncryptionKeyLocked(path, encKey);
    bool isEnc = !effectiveKey.isEmpty();
    String stored = isEnc ? sealEncryptedSubtree(chunk, effectiveKey) : chunk;

    u64 regPos = writeDedupBlockLocked(stored);
    StorageDiff d;
    d.offset = offset;
    d.intendedLength = (intendedLen == 0) ? chunk.size() : intendedLen;
    d.regionPos = regPos;
    d.regionLen = stored.size();
    d.encrypted = isEnc;

    Array<StorageDiff>* chain = diffChains.get(path);
    if (!chain) {
        Array<StorageDiff> arr;
        arr.push(d);
        diffChains.put(path, arr);
    } else {
        chain->push(d);
    }
    appendAllocDeltaLocked((u8)AllocOpKind::DIFF_APPEND, d.offset, d.intendedLength, d.encrypted ? 1 : 0,
                           encodeDiffAppendPayload(path, d.regionPos, d.regionLen));

    const Array<String> &kr = keyring;
    compactDiffsIfNeededLocked(path, effectiveKey, kr);
}

void Petrify::compactDiffsIfNeededLocked(const String &path, const String &encKey, const Array<String> &kr) {
    Array<StorageDiff>* chain = diffChains.get(path);
    if (!chain || chain->size() < 8) return;

    Array<String> effectiveKr = kr;
    if (!encKey.isEmpty()) effectiveKr.push(encKey);

    // Determine total logical file size from diff metadata
    usz totalLen = 0;
    for (usz i = 0; i < chain->size(); ++i) {
        usz endPos = (usz)(*chain)[i].offset + (usz)(*chain)[i].intendedLength;
        if (endPos > totalLen) totalLen = endPos;
    }

    // Stream-compact in fixed 64KB pages so peak RAM never exceeds 64KB even for multi-GB files!
    static constexpr usz COMPACT_PAGE_SIZE = 64 * 1024;
    Array<StorageDiff> newChain;
    bool isEnc = !encKey.isEmpty();

    for (usz pageStart = 0; pageStart < totalLen; pageStart += COMPACT_PAGE_SIZE) {
        usz pageLen = (pageStart + COMPACT_PAGE_SIZE <= totalLen) ? COMPACT_PAGE_SIZE : (totalLen - pageStart);
        String pageData = reconstructFromDiffsLocked(path, pageStart, pageLen, effectiveKr, false);
        if (pageData.isEmpty() && isEnc) {
            return; // Cannot compact encrypted diffs without valid key
        }
        String stored = isEnc ? sealEncryptedSubtree(pageData, encKey) : pageData;
        u64 regPos = writeDedupBlockLocked(stored);
        StorageDiff compacted;
        compacted.offset = pageStart;
        compacted.intendedLength = pageData.size();
        compacted.regionPos = regPos;
        compacted.regionLen = stored.size();
        compacted.encrypted = isEnc;
        newChain.push(compacted);
    }

    for (usz i = 0; i < chain->size(); ++i) {
        releaseRegionAtLocked((*chain)[i].regionPos);
    }
    appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, path);
    for (usz i = 0; i < newChain.size(); ++i) {
        const StorageDiff &d = newChain[i];
        appendAllocDeltaLocked((u8)AllocOpKind::DIFF_APPEND, d.offset, d.intendedLength, d.encrypted ? 1 : 0,
                               encodeDiffAppendPayload(path, d.regionPos, d.regionLen));
    }
    *chain = Ksee::Move(newChain);
}

void Petrify::appendMetaDeltaLocked(u8 opKind, const String &path, const Bough* node) {
    metaLogBuffer.push(opKind);
    metaLogBuffer.pushVarLong((long long)path.length());
    metaLogBuffer += path;
    if (node && opKind != (u8)MetaOpKind::REMOVE_PATH) {
        String nBin = petrify(*node);
        metaLogBuffer.pushVarLong((long long)nBin.length());
        metaLogBuffer += nBin;
    } else {
        metaLogBuffer.pushVarLong(0);
    }
    metaLogOps++;
}

static void stripDiffBackedValues(Bough* node,
                                  const Map<String, Array<Petrify::StorageDiff>> &diffChains,
                                  const Map<String, Petrify::DirExtent> &offloadedDiffs,
                                  const String &prefix = "") {
    if (!node) return;
    for (usz i = 0; i < node->children.size(); ++i) {
        Bough* ch = node->children[i];
        if (!ch || ch->deleted != 0) continue;
        String fp = prefix.isEmpty() ? ch->path.toString() : (prefix + "/" + ch->path.toString());
        if ((diffChains.has(fp) || offloadedDiffs.has(fp)) && ch->isString()) {
            // Replace payload in serialized snapshot with a tiny DiffRef marker so data isn't duplicated
            BoughString* marker = new BoughString(ch->path, String());
            marker->type = "DiffRef";
            marker->parent = node;
            delete ch;
            node->children[i] = marker;
        } else {
            stripDiffBackedValues(ch, diffChains, offloadedDiffs, fp);
        }
    }
}

void Petrify::persistLocked(bool treeStructureChanged, bool forceCheckpoint) {
    bool doCheckpoint = forceCheckpoint || currentSuperblock.generation == 0 ||
                        currentSuperblock.rootOffset == 0 || metaLogOps >= 16;
    bool doAllocCheckpoint = forceCheckpoint || currentSuperblock.generation == 0 ||
                             currentSuperblock.allocOffset == 0 || allocLogOps >= 32;

    // 1. Release old non-pinned metadata regions
    if (currentSuperblock.generation > 0) {
        if (doCheckpoint) {
            releaseChunkedBlobLocked(currentSuperblock.rootOffset, currentSuperblock.rootLength);
            if (currentSuperblock.metaLogOffset > 0) {
                releaseChunkedBlobLocked(currentSuperblock.metaLogOffset, currentSuperblock.metaLogLength);
            }
        } else if (treeStructureChanged && currentSuperblock.metaLogOffset > 0) {
            releaseChunkedBlobLocked(currentSuperblock.metaLogOffset, currentSuperblock.metaLogLength);
        }
        if (doAllocCheckpoint) {
            releaseChunkedBlobLocked(currentSuperblock.allocOffset, currentSuperblock.allocLength);
        }
        if (currentSuperblock.allocLogOffset > 0) {
            releaseChunkedBlobLocked(currentSuperblock.allocLogOffset, currentSuperblock.allocLogLength);
        }
        if (hnsw.dirty && currentSuperblock.hnswOffset > 0) {
            releaseChunkedBlobLocked(currentSuperblock.hnswOffset, currentSuperblock.hnswLength);
        }
    }

    // 2. Checkpoint rootTree OR write incremental MetaLog delta
    u64 rootOff = currentSuperblock.rootOffset;
    u64 rootLen = currentSuperblock.rootLength;
    u64 metaOff = currentSuperblock.metaLogOffset;
    u64 metaLen = currentSuperblock.metaLogLength;

    if (doCheckpoint) {
        Bough* snapshot = &rootTree;
        Bough* stripped = nullptr;
        if (!diffChains.isEmpty() || !offloadedDiffs.isEmpty()) {
            stripped = rootTree.clone();
            stripDiffBackedValues(stripped, diffChains, offloadedDiffs);
            snapshot = stripped;
        }
        rootOff = writeChunkedBlobLocked(petrify(*snapshot), rootLen);
        delete stripped;
        metaLogBuffer = "";
        metaLogOps = 0;
        metaOff = 0;
        metaLen = 0;
    } else if (treeStructureChanged && !metaLogBuffer.isEmpty()) {
        metaOff = writeChunkedBlobLocked(metaLogBuffer, metaLen);
    }

    // 3. Write dirty HNSW nodes incrementally & compact directory if dirty
    u64 hnswOff = currentSuperblock.hnswOffset;
    u64 hnswLen = currentSuperblock.hnswLength;
    if (hnsw.dirty || !hnsw.dirtyNodes.isEmpty() || !hnsw.retiredExtents.isEmpty() ||
        (hnswOff == 0 && (!hnsw.nodes.isEmpty() || !hnsw.pathToId.isEmpty()))) {
        for (usz i = 0; i < hnsw.retiredExtents.size(); ++i) {
            releaseChunkedBlobLocked(hnsw.retiredExtents[i].regionPos, hnsw.retiredExtents[i].regionLen);
        }
        hnsw.retiredExtents.clear();
        for (auto it = hnsw.dirtyNodes.begin(); it != hnsw.dirtyNodes.end(); ++it) {
            u64 nid = it->key;
            if (const DirExtent* oldExt = hnsw.nodeExtents.get(nid)) {
                releaseChunkedBlobLocked(oldExt->regionPos, oldExt->regionLen);
            }
            if (const HnswNode* n = hnsw.nodes.get(nid)) {
                u64 nLen = 0;
                u64 nPos = writeChunkedBlobLocked(HnswGraph::serializeSingleNode(*n), nLen);
                hnsw.nodeExtents.put(nid, {nPos, nLen});
            }
        }
        hnsw.dirtyNodes.clear();
        hnsw.evictColdNodes(hnsw.maxResidentNodes);
        hnswOff = writeChunkedBlobLocked(hnsw.serializeDirectory(), hnswLen);
        hnsw.dirty = false;
    }

    // 4. Write full Allocator checkpoint (dirty-paged) OR incremental AllocLog WAL delta
    u64 allocOff = currentSuperblock.allocOffset;
    u64 allocLen = currentSuperblock.allocLength;
    u64 allocLogOff = 0;
    u64 allocLogLen = 0;
    u64 align = (erasePrecision > 0) ? erasePrecision : 1;

    if (doAllocCheckpoint) {
        offloadColdDiffsLocked(256);
        bool usePaged = (regions.size() > REGION_PAGE_SIZE || !regionPageExtents.isEmpty() || !offloadedDiffs.isEmpty());
        if (usePaged) {
            usz numPages = (regions.size() + REGION_PAGE_SIZE - 1) / REGION_PAGE_SIZE;
            while (regionPageExtents.size() > numPages) {
                DirExtent oldPe = regionPageExtents.pop();
                releaseChunkedBlobLocked(oldPe.regionPos, oldPe.regionLen);
            }
            while (regionPageExtents.size() < numPages) {
                dirtyRegionPages.put(regionPageExtents.size(), true);
                regionPageExtents.push({0, 0});
            }
            for (usz p = 0; p < numPages; ++p) {
                if (!dirtyRegionPages.has(p)) continue;
                dirtyRegionPages.remove(p);
                if (regionPageExtents[p].regionLen > 0) {
                    releaseChunkedBlobLocked(regionPageExtents[p].regionPos, regionPageExtents[p].regionLen);
                }
                usz rStart = p * REGION_PAGE_SIZE;
                usz rEnd = (rStart + REGION_PAGE_SIZE < regions.size()) ? (rStart + REGION_PAGE_SIZE) : regions.size();
                String pageBin;
                pageBin.pushVarLong((long long)(rEnd - rStart));
                for (usz i = rStart; i < rEnd; ++i) encodeAllocRegion(pageBin, regions[i]);
                u64 pLen = 0;
                u64 pPos = writeChunkedBlobLocked(pageBin, pLen);
                regionPageExtents[p] = {pPos, pLen};
                numPages = (regions.size() + REGION_PAGE_SIZE - 1) / REGION_PAGE_SIZE;
                while (regionPageExtents.size() < numPages) {
                    dirtyRegionPages.put(regionPageExtents.size(), true);
                    regionPageExtents.push({0, 0});
                }
            }
        }
        allocOff = writeChunkedBlobLocked(serializeAllocatorState(), allocLen);
        allocLogBuffer = "";
        allocLogOps = 0;
        recomputeUsedBytesLocked();
    } else if (!allocLogBuffer.isEmpty()) {
        if (allocLogBuffer.size() + 5 <= META_CHUNK_SIZE) {
            String innerLog;
            innerLog.allocate(1 + allocLogBuffer.size());
            innerLog.push(0x00);
            innerLog += allocLogBuffer;
            String framedAllocLog = wrapCrcFrame(innerLog);
            allocLogOff = findFreeRegion(framedAllocLog.size(), align);
            rawWrite(allocLogOff, framedAllocLog);
            AllocRegion logReg;
            logReg.pos = allocLogOff;
            logReg.length = framedAllocLog.size();
            logReg.useCount = 1;
            markRegionDirtyLocked(regions.size());
            regionPosIndex.put(allocLogOff, regions.size());
            regions.push(logReg);
            allocLogLen = framedAllocLog.size();
            recomputeUsedBytesLocked();
        } else {
            allocLogOff = writeChunkedBlobLocked(allocLogBuffer, allocLogLen);
        }
    }

    // 5. Exponentially wander superblock on flash (never overwrite currentSuperblock.pos in-place!)
    u64 nextSbPos = currentSuperblock.pos;
    if (erasePrecision > 0) {
        u64 step = erasePrecision;
        auto nextPow2Slot = [&](u64 cur) -> u64 {
            u64 c = (cur == 0) ? step : cur * 2;
            if (maxSize > SB_WIRE_BYTES && c + SB_WIRE_BYTES > maxSize) {
                c = 0;
            }
            return c;
        };
        u64 candidate = nextPow2Slot(nextSbPos);
        u64 fallbackSlot = (u64)-1;
        for (usz tries = 0; tries < 32; ++tries) {
            bool overlaps = (currentSuperblock.generation > 0 && candidate == currentSuperblock.pos) ||
                            !isSpanFreeLocked(candidate, SB_WIRE_BYTES);
            if (!overlaps) {
                if (fallbackSlot == (u64)-1) fallbackSlot = candidate;
                if (onErase || !usedSbSlots.has(candidate)) {
                    fallbackSlot = candidate;
                    break;
                }
            }
            candidate = nextPow2Slot(candidate);
        }
        nextSbPos = (fallbackSlot != (u64)-1) ? fallbackSlot : candidate;
        if (onErase && usedSbSlots.has(nextSbPos)) {
            eraseSpanLocked(nextSbPos, SB_WIRE_BYTES);
        }
        usedSbSlots.put(nextSbPos, true);
    } else if (nextSbPos == 0) {
        for (usz i = 0; i < regions.size(); ++i) {
            if (regions[i].pinned && regions[i].pos == 0) {
                nextSbPos = findFreeRegion(SB_WIRE_BYTES, 4096);
                break;
            }
        }
    }

    currentSuperblock.generation++;
    currentSuperblock.pos = nextSbPos;
    currentSuperblock.rootOffset = rootOff;
    currentSuperblock.rootLength = rootLen;
    currentSuperblock.allocOffset = allocOff;
    currentSuperblock.allocLength = allocLen;
    currentSuperblock.hnswOffset = hnswOff;
    currentSuperblock.hnswLength = hnswLen;
    currentSuperblock.metaLogOffset = metaOff;
    currentSuperblock.metaLogLength = metaLen;
    currentSuperblock.allocLogOffset = allocLogOff;
    currentSuperblock.allocLogLength = allocLogLen;
    String sbBytes = serializeSuperblockWithCrc(currentSuperblock);
    if (erasePrecision == 0 && sbBytes.size() > 24) {
        bool overlaps = false;
        for (usz i = 0; i < regions.size(); ++i) {
            const AllocRegion &r = regions[i];
            if ((r.useCount > 0 || r.pinned) && currentSuperblock.pos < r.pos + r.length &&
                currentSuperblock.pos + sbBytes.size() > r.pos) {
                overlaps = true;
                break;
            }
        }
        if (overlaps) {
            currentSuperblock.pos = findFreeRegion(sbBytes.size(), 4096);
            sbBytes = serializeSuperblockWithCrc(currentSuperblock);
        }
    }
    rawWrite(currentSuperblock.pos, sbBytes);
}

static void purgeSoftDeletedRec(Bough* node) {
    if (!node) return;
    for (long long i = (long long)node->children.size() - 1; i >= 0; --i) {
        Bough* ch = node->children[(usz)i];
        if (!ch || ch->deleted != 0) {
            delete ch;
            node->children.remove((usz)i);
        } else {
            purgeSoftDeletedRec(ch);
        }
    }
}

bool Petrify::relocateRegionLocked(usz regionIdx) {
    if (regionIdx >= regions.size()) return false;
    AllocRegion &r = regions[regionIdx];
    if (r.useCount == 0 || r.pinned || r.length == 0) return false;

    u64 oldPos = r.pos;
    u64 len = r.length;
    // Do not relocate active superblock-referenced metadata blobs directly
    if (oldPos == currentSuperblock.rootOffset || oldPos == currentSuperblock.allocOffset ||
        oldPos == currentSuperblock.hnswOffset || oldPos == currentSuperblock.metaLogOffset ||
        oldPos == currentSuperblock.allocLogOffset) {
        return false;
    }

    String data = rawRead(oldPos, len);
    if (data.size() != len) return false;

    u64 align = (erasePrecision > 0) ? erasePrecision : 1;
    u64 newPos = findFreeRegion(len, align);
    if (newPos == oldPos) return false;

    rawWrite(newPos, data);

    // Update all extent references pointing to oldPos -> newPos
    for (auto it = diffChains.begin(); it != diffChains.end(); ++it) {
        for (usz j = 0; j < it->value.size(); ++j) {
            if (it->value[j].regionPos == oldPos) it->value[j].regionPos = newPos;
        }
    }
    for (auto it = offloadedDiffs.begin(); it != offloadedDiffs.end(); ++it) {
        if (it->value.regionPos == oldPos) it->value.regionPos = newPos;
    }
    for (auto it = dirExtents.begin(); it != dirExtents.end(); ++it) {
        if (it->value.regionPos == oldPos) it->value.regionPos = newPos;
    }
    for (auto it = hnsw.nodeExtents.begin(); it != hnsw.nodeExtents.end(); ++it) {
        if (it->value.regionPos == oldPos) it->value.regionPos = newPos;
    }
    for (usz i = 0; i < regionPageExtents.size(); ++i) {
        if (regionPageExtents[i].regionPos == oldPos) regionPageExtents[i].regionPos = newPos;
    }

    regionPosIndex.remove(oldPos);
    r.pos = newPos;
    r.age = currentSuperblock.generation;
    const u32* ec = blockEraseCounts.get(newPos);
    r.eraseCount = ec ? *ec : 0;
    regionPosIndex.put(newPos, regionIdx);
    markRegionDirtyLocked(regionIdx);

    if (erasePrecision > 0 && onErase) {
        eraseSpanLocked(oldPos, len);
    }
    if (!(erasePrecision > 0 && !onErase)) {
        insertFreeExtentLocked(oldPos, len);
    }
    return true;
}

void Petrify::vaccumLocked(bool forcePurge) {
    bool pressure = forcePurge || (maxSize > 0 && usedBytes > (maxSize * 3 / 4));
    if (pressure) {
        purgeSoftDeletedRec(&rootTree);
    }

    // Reclaim dead regions (useCount == 0 && !pinned) using O(1) swap-remove
    usz limit = forcePurge ? regions.size() : (pressure ? 32 : 8);
    usz reclaimed = 0;
    for (long long i = (long long)regions.size() - 1; i >= 0 && reclaimed < limit; --i) {
        AllocRegion &r = regions[(usz)i];
        if (r.useCount == 0 && !r.pinned) {
            u64 deadPos = r.pos;
            u64 deadLen = r.length;
            if (erasePrecision > 0 && onErase) {
                eraseSpanLocked(deadPos, deadLen);
            }
            if (!r.contentHash.isEmpty()) {
                dedupIndex.remove(r.contentHash);
            }
            if (!(erasePrecision > 0 && !onErase)) {
                insertFreeExtentLocked(deadPos, deadLen);
            }
            regionPosIndex.remove(deadPos);
            usz idx = (usz)i;
            usz lastIdx = regions.size() - 1;
            if (idx != lastIdx) {
                regions[idx] = Ksee::Move(regions[lastIdx]);
                markRegionDirtyLocked(idx);
                regionPosIndex.put(regions[idx].pos, idx);
                if (!regions[idx].contentHash.isEmpty() && regions[idx].useCount > 0) {
                    dedupIndex.put(regions[idx].contentHash, idx);
                }
            }
            markRegionDirtyLocked(lastIdx);
            regions.pop();
            appendAllocDeltaLocked((u8)AllocOpKind::ALLOC_REMOVE, deadPos);
            reclaimed++;
        }
    }

    // Incremental age-aware static wear-leveling: move at most 1 cold block per normal call (up to 16 on forcePurge)
    if (erasePrecision > 0 && onErase && !regions.isEmpty()) {
        u32 minEc = 0xFFFFFFFFu, maxEc = 0;
        for (auto it = blockEraseCounts.begin(); it != blockEraseCounts.end(); ++it) {
            if (it->value < minEc) minEc = it->value;
            if (it->value > maxEc) maxEc = it->value;
        }
        if (minEc == 0xFFFFFFFFu) minEc = 0;
        if (forcePurge || (maxEc - minEc >= 4)) {
            usz moveBudget = forcePurge ? 16 : 1;
            for (usz m = 0; m < moveBudget; ++m) {
                long long bestIdx = -1;
                u64 bestScore = 0;
                usz scanLimit = (regions.size() < 64) ? regions.size() : 64;
                for (usz i = 0; i < scanLimit; ++i) {
                    const AllocRegion &r = regions[i];
                    if (r.useCount == 0 || r.pinned || r.length == 0) continue;
                    u64 age = (currentSuperblock.generation >= r.age) ? (currentSuperblock.generation - r.age) : 0;
                    const u32* ec = blockEraseCounts.get(r.pos);
                    u32 blkEc = ec ? *ec : 0;
                    if (blkEc <= minEc + 1) {
                        u64 score = age + 1;
                        if (score > bestScore) {
                            bestScore = score;
                            bestIdx = (long long)i;
                        }
                    }
                }
                if (bestIdx < 0 || !relocateRegionLocked((usz)bestIdx)) break;
            }
        }
    }

    recomputeUsedBytesLocked();
}

void Petrify::vaccum() {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    vaccumLocked(true);
}

void Petrify::ensureMountedLocked() {
    if (mounted) return;
    mounted = true;
    tryMountLocked();
}

bool Petrify::tryMountLocked() {
    u64 step = (erasePrecision > 0) ? erasePrecision : 4096;
    Array<Superblock> candidates;

    usedSbSlots.clear();
    auto trySlot = [&](u64 pos) {
        String raw = rawRead(pos, SB_WIRE_BYTES);
        Superblock cand;
        if (deserializeSuperblock(raw, cand)) {
            candidates.push(cand);
            usedSbSlots.put(pos, true);
        }
    };

    trySlot(0);
    for (u64 s = step; s <= maxSize; s *= 2) {
        trySlot(s);
        if (s > maxSize / 2) break;
    }

    if (candidates.isEmpty()) return false;

    Ksee::sort(candidates.data(), candidates.size(), [](const Superblock &a, const Superblock &b) {
        return a.generation > b.generation;
    });

    for (usz c = 0; c < candidates.size(); ++c) {
        const Superblock &sb = candidates[c];
        bool ok = true;

        if (sb.allocLength > 0) {
            String allocBin;
            if (!readChunkedBlobLocked(sb.allocOffset, sb.allocLength, allocBin) ||
                !deserializeAllocatorState(allocBin)) {
                ok = false;
            }
        }
        allocLogBuffer = "";
        allocLogOps = 0;
        if (ok && sb.allocLogLength > 0) {
            String aBin;
            if (!readChunkedBlobLocked(sb.allocLogOffset, sb.allocLogLength, aBin) ||
                !replayAllocLogLocked(aBin)) {
                ok = false;
            } else {
                allocLogBuffer = aBin;
                allocLogOps = 1;
                if (!regionPosIndex.has(sb.allocLogOffset)) {
                    AllocRegion logReg;
                    logReg.pos = sb.allocLogOffset;
                    logReg.length = sb.allocLogLength;
                    logReg.useCount = 1;
                    markRegionDirtyLocked(regions.size());
                    regionPosIndex.put(sb.allocLogOffset, regions.size());
                    regions.push(logReg);
                    rebuildFreeExtentsLocked();
                    recomputeUsedBytesLocked();
                }
            }
        }
        if (ok && sb.hnswLength > 0) {
            String hnswBin;
            if (!readChunkedBlobLocked(sb.hnswOffset, sb.hnswLength, hnswBin) ||
                !hnsw.deserialize(hnswBin)) {
                ok = false;
            }
        }
        if (ok && sb.rootLength > 0) {
            String rootBin;
            if (!readChunkedBlobLocked(sb.rootOffset, sb.rootLength, rootBin) ||
                !hydrateOnly(rootBin, rootTree, keyring)) {
                ok = false;
            }
        }
        if (ok && sb.metaLogLength > 0) {
            String mBin;
            if (!readChunkedBlobLocked(sb.metaLogOffset, sb.metaLogLength, mBin)) {
                ok = false;
            } else {
                metaLogBuffer = mBin;
                metaLogOps = 0;
                usz off = 0;
                while (off < mBin.size()) {
                    u8 opKind = (u8)mBin[off++];
                    auto pLen = mBin.peekVarLong(off);
                    if (pLen.error) break;
                    off += pLen.bytes;
                    if (off + (usz)pLen.value > mBin.size()) break;
                    String p = mBin.substring(off, off + (usz)pLen.value);
                    off += (usz)pLen.value;

                    auto nLen = mBin.peekVarLong(off);
                    if (nLen.error) break;
                    off += nLen.bytes;
                    if (off + (usz)nLen.value > mBin.size()) break;
                    String nBin = mBin.substring(off, off + (usz)nLen.value);
                    off += (usz)nLen.value;

                    if (opKind == (u8)MetaOpKind::REMOVE_PATH) {
                        Bough remEx;
                        remEx.addChild(new BoughBit(Path("soft"), true));
                        rootTree.remove(p, remEx);
                    } else if (!nBin.isEmpty()) {
                        Bough* node = new Bough();
                        if (hydrateOnly(nBin, *node, keyring)) {
                            rootTree.set(p, *node);
                        }
                        delete node;
                    }
                    metaLogOps++;
                }
            }
        }

        if (ok) {
            currentSuperblock = sb;
            offloadColdDirsLocked(32);
            offloadColdDiffsLocked(32);
            return true;
        }
        // Fallback to previous valid generation if this generation was torn/corrupted
        rootTree.clear();
        regions.clear();
        regionPosIndex.clear();
        dedupIndex.clear();
        hnsw.clear();
    fieldIndexes.clear();
        offloadedDiffs.clear();
        regionPageExtents.clear();
        dirtyRegionPages.clear();
        metaLogBuffer = "";
        metaLogOps = 0;
        allocLogBuffer = "";
        allocLogOps = 0;
    }
    return false;
}

bool Petrify::needsHydrationLocked(const String &path) const {
    if (dirExtents.isEmpty()) return false;
    Path p(path);
    String accum;
    usz startIdx = p.isRoot() ? 1 : 0;
    for (usz i = startIdx; i < p.size(); ++i) {
        if (!accum.isEmpty()) accum += "/";
        accum += p[i];
        if (dirExtents.has(accum)) return true;
    }
    return false;
}

void Petrify::ensurePathHydratedLocked(const String &path, const Array<String> &kr) {
    if (dirExtents.isEmpty()) return;
    Path p(path);
    String accum;
    usz startIdx = p.isRoot() ? 1 : 0;
    for (usz i = startIdx; i < p.size(); ++i) {
        if (!accum.isEmpty()) accum += "/";
        accum += p[i];
        const DirExtent* de = dirExtents.get(accum);
        if (de && de->regionLen > 0) {
            String bin;
            if (readChunkedBlobLocked(de->regionPos, de->regionLen, bin)) {
                Bough* hydrated = new Bough();
                if (hydrateOnly(bin, *hydrated, kr)) {
                    rootTree.set(accum, *hydrated);
                }
                delete hydrated;
            }
            releaseChunkedBlobLocked(de->regionPos, de->regionLen);
            dirExtents.remove(accum);
            appendAllocDeltaLocked((u8)AllocOpKind::DIR_EXTENT_REM, 0, 0, 0, accum);
        }
        Bough* cur = rootTree.findNode(Path(accum));
        if (cur && cur->isLink() && i + 1 < p.size()) {
            String target = cur->asString();
            String rem;
            for (usz j = i + 1; j < p.size(); ++j) {
                if (!rem.isEmpty()) rem += "/";
                rem += p[j];
            }
            if (!target.isEmpty() && target != accum) {
                ensurePathHydratedLocked(target + "/" + rem, kr);
            }
        }
    }
}

bool Petrify::offloadDir(const String &dirPath) {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Bough* node = rootTree.findNode(Path(dirPath));
    if (!node || node == &rootTree) return false;
    if (node->children.isEmpty()) return false;

    u64 storedLen = 0;
    u64 pos = writeChunkedBlobLocked(petrify(*node), storedLen);
    dirExtents.put(dirPath, {pos, storedLen});
    appendAllocDeltaLocked((u8)AllocOpKind::DIR_EXTENT_PUT, pos, storedLen, 0, dirPath);

    // Evict all child metadata nodes from RAM, leaving only a lightweight DirRef
    for (usz i = 0; i < node->children.size(); ++i) {
        delete node->children[i];
    }
    node->children.clear();
    node->type = "DirRef";
    persistLocked(true, true);
    return true;
}

static usz countNodesRec(const Bough* node) {
    if (!node) return 0;
    usz c = 1;
    for (usz i = 0; i < node->children.size(); ++i) c += countNodesRec(node->children[i]);
    return c;
}

void Petrify::offloadColdDirsLocked(usz maxResidentNodes) {
    usz total = countNodesRec(&rootTree);
    if (total <= maxResidentNodes) return;
    for (usz i = 0; i < rootTree.children.size() && total > maxResidentNodes; ++i) {
        Bough* ch = rootTree.children[i];
        if (!ch || ch->children.isEmpty() || ch->type == "DirRef" || ch->type == "DiffRef") continue;
        String dp = ch->path.toString();
        usz subCount = countNodesRec(ch) - 1;
        u64 storedLen = 0;
        u64 pos = writeChunkedBlobLocked(petrify(*ch), storedLen);
        dirExtents.put(dp, {pos, storedLen});
        appendAllocDeltaLocked((u8)AllocOpKind::DIR_EXTENT_PUT, pos, storedLen, 0, dp);
        for (usz k = 0; k < ch->children.size(); ++k) delete ch->children[k];
        ch->children.clear();
        ch->type = "DirRef";
        total -= subCount;
    }
}

void Petrify::flush() {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    offloadColdDirsLocked(64);
    offloadColdDiffsLocked(256);
    persistLocked(true, true);
    vaccumLocked(false);
}

void Petrify::onMutatedLocked(const String &path, bool treeStructureChanged) {
    invalidateFieldIndexLocked(path);
    persistLocked(treeStructureChanged, false);
    vaccumLocked(false);
    offloadColdDirsLocked(32);
    offloadColdDiffsLocked(32);
}

// -----------------------------------------------------------------------------
// Query & Read API (with Recursive Decryption + Real HNSW @)
// -----------------------------------------------------------------------------

struct SealedBackup {
    Bough* parent = nullptr;
    usz childIdx = 0;
    Bough* sealedNode = nullptr;
    Bough* decryptedNode = nullptr;
};

static void decryptSealedRec(Bough* node, const Array<String> &kr, Array<SealedBackup> &backups) {
    if (!node || node->deleted != 0) return;
    for (usz i = 0; i < node->children.size(); ++i) {
        Bough* ch = node->children[i];
        if (!ch) continue;
        if (ch->type == "Sealed" && !ch->rawValue.isEmpty()) {
            String plain, matchedKey;
            if (openEncryptedSubtree(ch->rawValue, kr, plain, matchedKey)) {
                Bough* dec = new Bough();
                if (hydrateOnly(plain, *dec, kr)) {
                    dec->path = ch->path;
                    dec->parent = node;
                    dec->encryptionKey = matchedKey;
                    backups.push({node, i, ch, dec});
                    node->children[i] = dec;
                    ch = dec;
                } else {
                    delete dec;
                }
            }
        }
        decryptSealedRec(ch, kr, backups);
    }
}

static Bough* findEquivalentInClone(Bough* origRoot, Bough* cloneRoot, Bough* target) {
    if (origRoot == target) return cloneRoot;
    for (usz i = 0; i < origRoot->children.size() && i < cloneRoot->children.size(); ++i) {
        if (origRoot->children[i] && cloneRoot->children[i]) {
            Bough* f = findEquivalentInClone(origRoot->children[i], cloneRoot->children[i], target);
            if (f) return f;
        }
    }
    return nullptr;
}

static void restoreSealedBackups(Bough &rootTree, Array<SealedBackup> &backups, Array<Bough*> &res) {
    if (backups.isEmpty()) return;
    // Clone top-level decrypted subtrees into rootTree._tempHandlerNodes so returned pointers remain valid
    // until next query, while restoring Sealed nodes in rootTree immediately.
    Array<Bough*> clonedRoots;
    clonedRoots.allocate(backups.size());
    for (usz b = 0; b < backups.size(); ++b) {
        Bough* dc = backups[b].decryptedNode->clone();
        dc->parent = backups[b].parent;
        rootTree._tempHandlerNodes.push(dc);
        clonedRoots.push(dc);
    }
    for (usz r = 0; r < res.size(); ++r) {
        if (!res[r]) continue;
        for (usz b = 0; b < backups.size(); ++b) {
            Bough* mapped = findEquivalentInClone(backups[b].decryptedNode, clonedRoots[b], res[r]);
            if (mapped) {
                res[r] = mapped;
                break;
            }
        }
    }
    for (long long b = (long long)backups.size() - 1; b >= 0; --b) {
        SealedBackup &sb = backups[(usz)b];
        if (sb.parent && sb.childIdx < sb.parent->children.size()) {
            sb.parent->children[sb.childIdx] = sb.sealedNode;
        }
        delete sb.decryptedNode;
    }
}

static String fullPathOf(const Bough* node) {
    Array<String> parts;
    const Bough* curr = node;
    while (curr && curr->parent) {
        if (!curr->path.isEmpty()) parts.push(curr->path.toString());
        curr = curr->parent;
    }
    String out;
    for (long long i = (long long)parts.size() - 1; i >= 0; --i) {
        if (!out.isEmpty()) out += "/";
        out += parts[(usz)i];
    }
    return out;
}

static void indexTensorsRec(Bough* node, Petrify::HnswGraph &hnsw) {
    if (!node || node->deleted != 0) return;
    if (node->isTensor()) {
        String fp = fullPathOf(node);
        if (!fp.isEmpty() && !hnsw.pathToId.has(fp)) {
            hnsw.insertOrUpdate(fp, node->asTensor());
        }
    }
    for (usz i = 0; i < node->children.size(); ++i) {
        indexTensorsRec(node->children[i], hnsw);
    }
}

static u32 bloomHash1(const String &s) {
    u32 h = 2166136261u;
    for (usz i = 0; i < s.size(); ++i) {
        h ^= (u8)s[i];
        h *= 16777619u;
    }
    return h;
}

static u32 bloomHash2(const String &s) {
    u32 h = 0x811C9DC5u ^ (u32)s.size();
    for (long long i = (long long)s.size() - 1; i >= 0; --i) {
        h ^= (u8)s[(usz)i];
        h *= 0x01000193u;
    }
    return h ^ (h >> 13);
}

static void fieldBloomAdd(u8 bloom[256], const String &val) {
    u32 h1 = bloomHash1(val) % 2048u;
    u32 h2 = bloomHash2(val) % 2048u;
    bloom[h1 >> 3] |= (u8)(1u << (h1 & 7u));
    bloom[h2 >> 3] |= (u8)(1u << (h2 & 7u));
}

static bool fieldBloomMayHave(const u8 bloom[256], const String &val) {
    u32 h1 = bloomHash1(val) % 2048u;
    if ((bloom[h1 >> 3] & (u8)(1u << (h1 & 7u))) == 0) return false;
    u32 h2 = bloomHash2(val) % 2048u;
    if ((bloom[h2 >> 3] & (u8)(1u << (h2 & 7u))) == 0) return false;
    return true;
}

void Petrify::invalidateFieldIndexLocked(const String &path) {
    if (fieldIndexes.isEmpty()) return;
    if (path.isEmpty()) {
        fieldIndexes.clear();
        return;
    }
    // Invalidate any index whose parentPath is an ancestor of path (or matches path)
    String norm = path;
    while (norm.startsWith("/")) norm = norm.substring(1);
    Array<String> toRemove;
    for (auto it = fieldIndexes.begin(); it != fieldIndexes.end(); ++it) {
        long long sep = it->key.find("|");
        String parentP = (sep >= 0) ? it->key.substring(0, (usz)sep) : it->key;
        if (parentP.isEmpty() || norm.startsWith(parentP + "/") || norm == parentP) {
            toRemove.push(it->key);
        }
    }
    for (usz i = 0; i < toRemove.size(); ++i) {
        fieldIndexes.remove(toRemove[i]);
    }
}

static bool parseFastClause(const String &c, String &fieldOut, String &opOut, String &valOut) {
    if (c.isEmpty() || c.find("/") >= 0 || c.find("[") >= 0 || c.find("(") >= 0 ||
        c.find(")") >= 0 || c.find("$") >= 0 || c.find("@") >= 0) {
        return false;
    }
    static const char* ops[] = {"<=", ">=", "=", "<", ">"};
    for (int k = 0; k < 5; ++k) {
        long long pos = c.find(ops[k]);
        if (pos > 0) {
            fieldOut = c.substring(0, (usz)pos).trim();
            opOut = ops[k];
            valOut = c.substring((usz)pos + (usz)strlen(ops[k])).trim();
            return !fieldOut.isEmpty();
        }
    }
    return false;
}

static bool isNumericString(const String &s) {
    if (s.isEmpty()) return false;
    usz i = 0;
    if (s[0] == '-' || s[0] == '+') i++;
    if (i >= s.size()) return false;
    bool hasDigit = false, hasDot = false;
    for (; i < s.size(); ++i) {
        char c = s[i];
        if (c >= '0' && c <= '9') { hasDigit = true; continue; }
        if (c == '.' && !hasDot) { hasDot = true; continue; }
        return false;
    }
    return hasDigit;
}

static bool matchesFastClauseOnNode(const Bough* ch, const String &field, const String &op, const String &val) {
    if (!ch || ch->deleted != 0) return false;
    const Bough* fn = ch->findNode(Path(field));
    if (!fn || fn->deleted != 0) return false;
    String fv = fn->asString();
    if (op == "=") return fv == val;
    bool numA = fn->isNumber() || isNumericString(fv);
    bool numB = isNumericString(val);
    if (numA && numB) {
        f64 a = fn->isNumber() ? fn->as<f64>() : fv.toDouble();
        f64 b = val.toDouble();
        if (op == "<") return a < b;
        if (op == "<=") return a <= b;
        if (op == ">") return a > b;
        if (op == ">=") return a >= b;
    }
    if (op == "<") return fv < val;
    if (op == "<=") return fv <= val;
    if (op == ">") return fv > val;
    if (op == ">=") return fv >= val;
    return false;
}

bool Petrify::tryFastIndexedQueryLocked(const String &selector,
                                        usz limit,
                                        const String &orderBy,
                                        bool orderAsc,
                                        usz offset,
                                        Array<Bough*> &out) {
    (void)orderAsc;
    if (!memoryTree.children.isEmpty() || !orderBy.isEmpty()) return false;
    if (selector.find("/**") >= 0 || selector.find("\\") >= 0 ||
        selector.find("@") >= 0 || selector.find("$") >= 0 || selector.find("(") >= 0) {
        return false;
    }
    long long qMark = selector.find("/*?");
    if (qMark < 0) return false;

    String parentPath = selector.substring(0, (usz)qMark);
    if (parentPath.find("*") >= 0) return false;
    while (parentPath.startsWith("/")) parentPath = parentPath.substring(1);

    String clauseStr = selector.substring((usz)qMark + 3);
    if (clauseStr.isEmpty()) return false;

    Bough* parentNode = parentPath.isEmpty() ? &rootTree : rootTree.findNode(Path(parentPath));
    if (!parentNode || parentNode->deleted != 0) return false;
    if (parentNode->children.size() < 4) return false;

    // Parse &-separated clauses
    Array<String> fields, ops, vals;
    usz start = 0;
    while (start <= clauseStr.size()) {
        long long amp = clauseStr.find("&", start);
        String part = (amp >= 0) ? clauseStr.substring(start, (usz)amp) : clauseStr.substring(start);
        String f, o, v;
        if (!parseFastClause(part, f, o, v)) return false;
        fields.push(f);
        ops.push(o);
        vals.push(v);
        if (amp < 0) break;
        start = (usz)amp + 1;
    }
    if (fields.isEmpty()) return false;

    // Prefer an '=' clause as the primary lookup (Bloom + O(1) hash), else first range clause
    usz primary = 0;
    for (usz i = 0; i < ops.size(); ++i) {
        if (ops[i] == "=") { primary = i; break; }
    }

    String idxKey = parentPath + "|" + fields[primary];
    FieldIndex &idx = fieldIndexes[idxKey];
    if (!idx.built) {
        for (usz i = 0; i < 256; ++i) idx.bloom[i] = 0;
        idx.hashBuckets.clear();
        idx.sorted.clear();
        for (usz i = 0; i < parentNode->children.size(); ++i) {
            Bough* ch = parentNode->children[i];
            if (!ch || ch->deleted != 0) continue;
            Bough* fn = ch->findNode(Path(fields[primary]));
            if (!fn || fn->deleted != 0) continue;
            String fv = fn->asString();
            fieldBloomAdd(idx.bloom, fv);
            Array<Bough*>* bucket = idx.hashBuckets.get(fv);
            if (!bucket) {
                Array<Bough*> arr;
                arr.push(ch);
                idx.hashBuckets.put(fv, arr);
            } else {
                bucket->push(ch);
            }
            FieldIndexEntry e;
            e.strVal = fv;
            e.isNum = fn->isNumber() || isNumericString(fv);
            if (e.isNum) e.numVal = fn->isNumber() ? fn->as<f64>() : fv.toDouble();
            e.node = ch;
            idx.sorted.push(e);
        }
        Ksee::sort(idx.sorted.data(), idx.sorted.size(),
                   [](const FieldIndexEntry &a, const FieldIndexEntry &b) {
                       if (a.isNum && b.isNum) return a.numVal < b.numVal;
                       return a.strVal < b.strVal;
                   });
        idx.built = true;
    }

    Array<Bough*> candidates;
    const String &pOp = ops[primary];
    const String &pVal = vals[primary];

    if (pOp == "=") {
        if (!fieldBloomMayHave(idx.bloom, pVal)) {
            out.clear();
            return true; // Bloom negative short-circuit in O(1)!
        }
        const Array<Bough*>* bucket = idx.hashBuckets.get(pVal);
        if (!bucket) {
            out.clear();
            return true;
        }
        candidates = *bucket;
    } else {
        // O(log N) binary search on sorted FieldIndex
        bool targetIsNum = isNumericString(pVal);
        f64 targetNum = targetIsNum ? pVal.toDouble() : 0.0;
        auto cmpLessVal = [&](const FieldIndexEntry &e) -> int {
            if (e.isNum && targetIsNum) {
                if (e.numVal < targetNum) return -1;
                if (e.numVal > targetNum) return 1;
                return 0;
            }
            if (e.strVal < pVal) return -1;
            if (e.strVal > pVal) return 1;
            return 0;
        };

        usz n = idx.sorted.size();
        // Find first index where e >= target (lower_bound)
        usz lo = 0, hi = n;
        while (lo < hi) {
            usz mid = lo + (hi - lo) / 2;
            if (cmpLessVal(idx.sorted[mid]) < 0) lo = mid + 1;
            else hi = mid;
        }
        usz lb = lo;
        // Find first index where e > target (upper_bound)
        lo = lb; hi = n;
        while (lo < hi) {
            usz mid = lo + (hi - lo) / 2;
            if (cmpLessVal(idx.sorted[mid]) <= 0) lo = mid + 1;
            else hi = mid;
        }
        usz ub = lo;

        usz rStart = 0, rEnd = 0;
        if (pOp == "<") { rStart = 0; rEnd = lb; }
        else if (pOp == "<=") { rStart = 0; rEnd = ub; }
        else if (pOp == ">") { rStart = ub; rEnd = n; }
        else if (pOp == ">=") { rStart = lb; rEnd = n; }
        for (usz i = rStart; i < rEnd; ++i) {
            candidates.push(idx.sorted[i].node);
        }
    }

    // Filter remaining &-clauses + apply offset & limit
    out.clear();
    usz matched = 0;
    for (usz i = 0; i < candidates.size(); ++i) {
        Bough* cand = candidates[i];
        bool ok = true;
        for (usz c = 0; c < fields.size(); ++c) {
            if (c == primary) continue;
            if (!matchesFastClauseOnNode(cand, fields[c], ops[c], vals[c])) {
                ok = false;
                break;
            }
        }
        if (!ok) continue;
        if (matched >= offset) {
            out.push(cand);
            if (limit > 0 && out.size() >= limit) break;
        }
        matched++;
    }
    return true;
}

Array<String> Petrify::mergeKeyringsLocked(const Array<String> &extraKeys) const {
    Array<String> out = extraKeys;
    for (usz i = 0; i < keyring.size(); ++i) {
        if (!keyring[i].isEmpty()) out.push(keyring[i]);
    }
    return out;
}

static String stripAtClauseFromSelector(const String &sel, String &vecFieldOut, String &vecRhsOut) {
    long long atPos = sel.find("@");
    if (atPos < 0) return sel;
    long long ampBefore = -1;
    for (long long k = atPos - 1; k >= 0; --k) {
        if (sel[(usz)k] == '&' || sel[(usz)k] == '?') { ampBefore = k; break; }
    }
    if (ampBefore < 0) return sel;
    vecFieldOut = sel.substring((usz)ampBefore + 1, (usz)atPos).trim();
    long long ampAfter = sel.find("&", (usz)atPos);
    if (ampAfter >= 0) {
        vecRhsOut = sel.substring((usz)atPos + 1, (usz)ampAfter).trim();
    } else {
        vecRhsOut = sel.substring((usz)atPos + 1).trim();
    }
    if (sel[(usz)ampBefore] == '?' && ampAfter < 0) {
        return sel.substring(0, (usz)ampBefore);
    } else if (sel[(usz)ampBefore] == '?') {
        return sel.substring(0, (usz)ampBefore + 1) + sel.substring((usz)ampAfter + 1);
    } else if (ampAfter >= 0) {
        return sel.substring(0, (usz)ampBefore) + sel.substring((usz)ampAfter);
    }
    return sel.substring(0, (usz)ampBefore);
}

static bool parseQueryTensorRhs(const String &rhs, const Array<const Bough*> &args, Tensor &out) {
    String s = rhs.trim();
    if (s.startsWith("$")) {
        usz idx = (usz)s.substring(1).toLong();
        if (idx < args.size() && args[idx] && args[idx]->isTensor()) {
            out = args[idx]->asTensor();
            return true;
        }
        return false;
    }
    if (s.startsWith("[") && s.endsWith("]")) {
        String inner = s.substring(1, s.size() - 1);
        usz start = 0;
        for (usz i = 0; i <= inner.size(); ++i) {
            if (i == inner.size() || inner[i] == ',') {
                String item = inner.substring(start, i).trim();
                if (!item.isEmpty()) out.push((f32)item.toDouble());
                start = i + 1;
            }
        }
        return !out.isEmpty();
    }
    return false;
}

Array<Bough*> Petrify::queryLocked(const String &rawSelector,
                                         const BoughExtra &ex,
                                         const Bough &extra,
                                         const Array<String> &kr) {
    usz cursor = 0;
    String sanSel = sanitizePathWithArgs(rawSelector, ex.args, cursor);

    if (!dirExtents.isEmpty()) {
        ensurePathHydratedLocked(sanSel, kr);
    }
    Bough* base = &rootTree;

    Array<SealedBackup> sealedBackups;
    if (!kr.isEmpty()) {
        decryptSealedRec(base, kr, sealedBackups);
    }

    // Check if selector uses '@' HNSW operator
    long long atPos = sanSel.find("@");
    if (atPos >= 0) {
        String vecField, vecRhs;
        String preFilterSan = stripAtClauseFromSelector(sanSel, vecField, vecRhs);
        Tensor queryVec;
        if (!vecField.isEmpty() && parseQueryTensorRhs(vecRhs, ex.args, queryVec)) {
            String dummyF, dummyR;
            String preFilterRaw = stripAtClauseFromSelector(rawSelector, dummyF, dummyR);
            Bough extraNoLimit;
            for (usz i = 0; i < extra.children.size(); ++i) {
                const Bough* ch = extra.children[i];
                if (!ch) continue;
                String k = ch->path.toString();
                if (k == "limit" || k == "paginate" || k == "order" || k == "orderAsc") continue;
                extraNoLimit.addChild(ch->clone());
            }
            Array<Bough*> candidates = base->queryAll(preFilterRaw, extraNoLimit);
            if (!candidates.isEmpty()) {
                bool wasDirty = hnsw.dirty;
                indexTensorsRec(base, hnsw);
                Map<u64, bool> allowedIds;
                Map<u64, Bough*> idToCandidate;
                for (usz i = 0; i < candidates.size(); ++i) {
                    Bough* vecNode = candidates[i]->findNode(Path(vecField));
                    if (!vecNode || !vecNode->isTensor()) continue;
                    String vp = fullPathOf(vecNode);
                    u64 hid = hnsw.pathToId.has(vp) ? *hnsw.pathToId.get(vp) : hnsw.insertOrUpdate(vp, vecNode->asTensor());
                    allowedIds.put(hid, true);
                    idToCandidate.put(hid, candidates[i]);
                }
                if (hnsw.dirty && !wasDirty) {
                    persistLocked(false, false);
                }
                usz kCount = ex.hasLimit ? (ex.offset + ex.limit) : candidates.size();
                Array<u64> ranked = hnsw.search(queryVec, kCount, &allowedIds);
                Array<Bough*> out;
                usz start = ex.offset < ranked.size() ? ex.offset : ranked.size();
                usz end = (!ex.hasLimit || start + ex.limit > ranked.size()) ? ranked.size() : (start + ex.limit);
                for (usz i = start; i < end; ++i) {
                    Bough** cand = idToCandidate.get(ranked[i]);
                    if (cand && *cand) {
                        if (ex.actor.isEmpty() || checkBoughPermission(&rootTree, *cand, ex.actor, PermAction::READ)) {
                            out.push(*cand);
                        }
                    }
                }
                return out;
            }
        }
    }

    if (kr.isEmpty() || !base->children.isEmpty()) {
        Array<Bough*> fastOut;
        usz effLimit = ex.hasLimit ? ex.limit : 0;
        if (tryFastIndexedQueryLocked(sanSel, effLimit, ex.orderBy, ex.orderAsc, ex.offset, fastOut)) {
            if (!ex.actor.isEmpty()) {
                for (long long i = (long long)fastOut.size() - 1; i >= 0; --i) {
                    if (!checkBoughPermission(&rootTree, fastOut[(usz)i], ex.actor, PermAction::READ)) {
                        fastOut.remove((usz)i);
                    }
                }
            }
            restoreSealedBackups(rootTree, sealedBackups, fastOut);
            return fastOut;
        }
    }

    Array<Bough*> res = base->queryAll(rawSelector, extra);
    restoreSealedBackups(rootTree, sealedBackups, res);
    if (!memoryTree.children.isEmpty()) {
        Array<Bough*> memRes = memoryTree.queryAll(rawSelector, extra);
        for (usz i = 0; i < memRes.size(); ++i) res.push(memRes[i]);
    }
    return res;
}

Array<Bough*> Petrify::queryAll(const String &selector, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    return queryLocked(selector, ex, extra, kr);
}

Bough Petrify::query(const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1));
    }
    BoughExtra exFirst = parseBoughExtra(extraFirst);

    if (mounted) {
        ReadGuard rlock(rwMutex);
        usz cursor = 0;
        String sanTarget = sanitizePathWithArgs(target, exFirst.args, cursor);
        String diffKey = sanTarget;
        while (diffKey.startsWith("/")) diffKey = diffKey.substring(1);
        Array<String> kr = mergeKeyringsLocked(exFirst.keyring);
        if (!needsHydrationLocked(sanTarget) && !offloadedDiffs.has(diffKey) && kr.isEmpty()) {
            Array<Bough*> res = rootTree.queryAll(target, extraFirst);
            if (!res.isEmpty() && res[0]) {
                Bough* node = res[0];
                if (node->type == "DiffRef") {
                    String fp = fullPathOf(node);
                    if (diffChains.has(fp)) {
                        String content = reconstructFromDiffsLocked(fp, 0, 0, kr, true);
                        BoughString out(node->path, content);
                        out.encryptionKey = node->encryptionKey;
                        return out;
                    }
                } else if (node->isCommit()) {
                    String fullBin = Bough::resolveCommitBinary(node);
                    BoughString out(node->path, fullBin);
                    out.type = "Commit";
                    out.encryptionKey = node->encryptionKey;
                    return out;
                } else {
                    Bough* cloned = node->clone();
                    Bough out = Ksee::Move(*cloned);
                    if (out.rawValue.isEmpty() && node->hasValue()) out.rawValue = node->asString();
                    delete cloned;
                    return out;
                }
            } else {
                return rootTree.query(target, extraFirst);
            }
        }
    }

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(exFirst.keyring);
    Array<Bough*> res = queryLocked(target, exFirst, extraFirst, kr);
    if (res.isEmpty() || !res[0]) return Bough();

    Bough* node = res[0];
    if (node->type == "DiffRef") {
        String fp = fullPathOf(node);
        ensureDiffHydratedLocked(fp);
        if (diffChains.has(fp)) {
            String content = reconstructFromDiffsLocked(fp, 0, 0, kr, true);
            BoughString out(node->path, content);
            out.encryptionKey = node->encryptionKey;
            return out;
        }
    }
    if (node->isCommit()) {
        String fullBin = Bough::resolveCommitBinary(node);
        BoughString out(node->path, fullBin);
        out.type = "Commit";
        out.encryptionKey = node->encryptionKey;
        return out;
    }
    Bough* cloned = node->clone();
    Bough out = Ksee::Move(*cloned);
    if (out.rawValue.isEmpty() && node->hasValue()) {
        out.rawValue = node->asString();
    }
    delete cloned;
    return out;
}

bool Petrify::has(const String &target, const Bough &extra) {
    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1));
    }
    BoughExtra exFirst = parseBoughExtra(extraFirst);
    if (mounted) {
        ReadGuard rlock(rwMutex);
        usz cursor = 0;
        String sanTarget = sanitizePathWithArgs(target, exFirst.args, cursor);
        Array<String> kr = mergeKeyringsLocked(exFirst.keyring);
        if (!needsHydrationLocked(sanTarget) && kr.isEmpty()) {
            return rootTree.has(target, extraFirst);
        }
    }
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(exFirst.keyring);
    Array<Bough*> res = queryLocked(target, exFirst, extraFirst, kr);
    return !res.isEmpty() && res[0] != nullptr;
}

static String normalizeDiffKey(const String &p) {
    String out = p;
    while (out.startsWith("/")) out = out.substring(1);
    return out;
}

String Petrify::readStringLocked(const String &sanTarget,
                                 const BoughExtra &ex,
                                 const Bough &extra,
                                 const Array<String> &kr) {
    Path fullRaw(sanTarget);
    bool hasRange = fullRaw.hasRange();
    Path baseP = hasRange ? fullRaw.stripRange() : fullRaw;
    if (!dirExtents.isEmpty()) ensurePathHydratedLocked(baseP.toString(), kr);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, baseP, ex.actor, PermAction::READ)) {
        return String();
    }
    String baseTarget = baseP.toString();

    if (!dirExtents.isEmpty()) ensurePathHydratedLocked(baseTarget, kr);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, baseP, ex.actor, PermAction::READ)) {
        return "";
    }
    String diffKey = normalizeDiffKey(baseTarget);
    ensureDiffHydratedLocked(diffKey);
    if (!diffChains.has(diffKey) && diffChains.has(baseTarget)) diffKey = baseTarget;

    auto sliceStr = [&](const String &val) -> String {
        if (!hasRange) return val;
        if (fullRaw.hasPos()) {
            usz p = fullRaw.pos();
            return (p < val.size()) ? val.substring(p, p + 1) : String();
        }
        usz from = fullRaw.hasRangeFrom() ? fullRaw.rangeFrom() : 0;
        if (from >= val.size()) return String();
        if (fullRaw.hasRangeTo()) {
            usz to = fullRaw.rangeTo();
            if (to <= from) return String();
            if (to > val.size()) to = val.size();
            return val.substring(from, to);
        }
        return val.substring(from);
    };

    if (diffChains.has(diffKey)) {
        if (!hasRange) return reconstructFromDiffsLocked(diffKey, 0, 0, kr, true);
        if (fullRaw.hasPos()) {
            return reconstructFromDiffsLocked(diffKey, fullRaw.pos(), 1, kr, false);
        }
        usz from = fullRaw.hasRangeFrom() ? fullRaw.rangeFrom() : 0;
        usz len = 0;
        if (fullRaw.hasRangeTo()) {
            usz to = fullRaw.rangeTo();
            if (to <= from) return String();
            len = to - from;
        }
        return reconstructFromDiffsLocked(diffKey, from, len, kr, false);
    }

    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1));
    }
    BoughExtra exFirst = parseBoughExtra(extraFirst);
    Array<Bough*> res = queryLocked(baseTarget, exFirst, extraFirst, kr);
    if (res.isEmpty() || !res[0] || res[0]->deleted != 0) return "";
    if (res[0]->type == "DiffRef") {
        String fp = fullPathOf(res[0]);
        ensureDiffHydratedLocked(fp);
        if (diffChains.has(fp)) {
            if (!hasRange) return reconstructFromDiffsLocked(fp, 0, 0, kr, true);
            if (fullRaw.hasPos()) return reconstructFromDiffsLocked(fp, fullRaw.pos(), 1, kr, false);
            usz from = fullRaw.hasRangeFrom() ? fullRaw.rangeFrom() : 0;
            usz len = fullRaw.hasRangeTo() ? (fullRaw.rangeTo() > from ? fullRaw.rangeTo() - from : 0) : 0;
            return reconstructFromDiffsLocked(fp, from, len, kr, false);
        }
    }
    return sliceStr(res[0]->asString());
}

Tensor Petrify::readTensorLocked(const String &sanTarget,
                                 const BoughExtra &ex,
                                 const Bough &extra,
                                 const Array<String> &kr) {
    Path fullRaw(sanTarget);
    bool hasRange = fullRaw.hasRange();
    Path baseP = hasRange ? fullRaw.stripRange() : fullRaw;
    if (!dirExtents.isEmpty()) ensurePathHydratedLocked(baseP.toString(), kr);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, baseP, ex.actor, PermAction::READ)) {
        return Tensor();
    }

    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1));
    }
    BoughExtra exFirst = parseBoughExtra(extraFirst);
    Array<Bough*> res = queryLocked(baseP.toString(), exFirst, extraFirst, kr);
    if (res.isEmpty() || !res[0] || res[0]->deleted != 0) return Tensor();

    Tensor val = res[0]->asTensor();
    if (!hasRange) return val;
    Tensor out;
    if (fullRaw.hasPos()) {
        usz p = fullRaw.pos();
        if (p < val.size()) out.push(val[p]);
        return out;
    }
    usz from = fullRaw.hasRangeFrom() ? fullRaw.rangeFrom() : 0;
    if (from >= val.size()) return out;
    usz to = fullRaw.hasRangeTo() ? fullRaw.rangeTo() : val.size();
    if (to > val.size()) to = val.size();
    for (usz i = from; i < to; ++i) out.push(val[i]);
    return out;
}

Bough* Petrify::readNodeLocked(const String &sanTarget,
                                     const BoughExtra &ex,
                                     const Bough &extra,
                                     const Array<String> &kr) {
    (void)ex;
    Path fullRaw(sanTarget);
    String baseTarget = fullRaw.hasRange() ? fullRaw.stripRange().toString() : sanTarget;

    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1));
    }
    BoughExtra exFirst = parseBoughExtra(extraFirst);
    Array<Bough*> res = queryLocked(baseTarget, exFirst, extraFirst, kr);
    return res.isEmpty() ? nullptr : res[0];
}

// -----------------------------------------------------------------------------
// Mutation API
// -----------------------------------------------------------------------------

static String resolveConcreteTarget(Bough &rootTree, const String &baseTarget, const Bough &extra) {
    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1));
    }
    Array<Bough*> matches = rootTree.queryAll(baseTarget, extraFirst);
    if (!matches.isEmpty() && matches[0]) {
        String fp = fullPathOf(matches[0]);
        if (!fp.isEmpty()) return fp;
    }
    return baseTarget;
}

bool Petrify::writeStringLocked(const String &sanTarget,
                                const String &content,
                                const BoughExtra &ex,
                                const Bough &extra) {
    Path fullRaw(sanTarget);
    bool hasRange = fullRaw.hasRange();
    Path baseP = hasRange ? fullRaw.stripRange() : fullRaw;
    String baseTarget = baseP.toString();

    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(baseTarget, kr);
    String resolvedTarget = resolveConcreteTarget(rootTree, baseTarget, extra);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(resolvedTarget), ex.actor, PermAction::WRITE)) {
        return false;
    }
    String diffKey = normalizeDiffKey(resolvedTarget);
    ensureDiffHydratedLocked(diffKey);

    bool isAppend = fullRaw.hasPosAppend();
    usz offset = 0;
    usz intendedLen = content.size();
    if (isAppend) {
        if (const Array<StorageDiff>* chain = diffChains.get(diffKey)) {
            for (usz i = 0; i < chain->size(); ++i) {
                usz endPos = (usz)(*chain)[i].offset + (usz)(*chain)[i].intendedLength;
                if (endPos > offset) offset = endPos;
            }
        } else if (Bough* existing = rootTree.findNode(Path(resolvedTarget))) {
            offset = existing->asString().size();
        }
    } else if (hasRange) {
        if (fullRaw.hasPos()) {
            offset = fullRaw.pos();
            intendedLen = 1;
        } else {
            offset = fullRaw.hasRangeFrom() ? fullRaw.rangeFrom() : 0;
            if (fullRaw.hasRangeTo()) {
                usz rTo = fullRaw.rangeTo();
                intendedLen = (rTo > offset) ? (rTo - offset) : 0;
            }
        }
    }

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);
    String encToUse = isNew ? ex.encryptKey : existing->encryptionKey;
    String effKey = effectiveEncryptionKeyLocked(resolvedTarget, encToUse);

    if (!hasRange) {
        Bough cleanExtra;
        if (isNew && !ex.encryptKey.isEmpty()) cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
        bool handled = false;
        Bough* res = rootTree.writeNode<String>(resolvedTarget, content, cleanExtra, &handled);
        if (handled) return true;
        if (!res) return false;
        if (Array<StorageDiff>* chain = diffChains.get(diffKey)) {
            for (usz i = 0; i < chain->size(); ++i) releaseRegionAtLocked((*chain)[i].regionPos);
            diffChains.remove(diffKey);
            appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, diffKey);
        }
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
        onMutatedLocked(resolvedTarget, true);
        return true;
    }

    // Ranged / append write via DiffRef
    bool wasDiffBacked = diffChains.has(diffKey);
    if (!wasDiffBacked && existing && !existing->asString().isEmpty() && !isAppend) {
        String oldVal = existing->asString();
        recordDiffLocked(diffKey, oldVal, 0, oldVal.size(), effKey);
        wasDiffBacked = true;
    }
    String chunk = (intendedLen == 0 || intendedLen >= content.size()) ? content : content.substring(0, intendedLen);
    if (chunk.isEmpty() && intendedLen == 0 && !isAppend) {
        truncateDiffLocked(diffKey, offset);
        Bough* res = rootTree.findNode(Path(resolvedTarget));
        onMutatedLocked(resolvedTarget, false);
        return res != nullptr;
    }

    if (!rootTree.boughSetHandlers.isEmpty()) {
        BoughString tmpStr(Path(baseP.name()), chunk);
        for (usz i = 0; i < rootTree.boughSetHandlers.size(); ++i) {
            if (rootTree.boughSetHandlers[i].fn &&
                (rootTree.boughSetHandlers[i].pattern == fullRaw || !rootTree.boughSetHandlers[i].pattern.match(fullRaw).isEmpty())) {
                Bough st = extra;
                if (rootTree.boughSetHandlers[i].fn(fullRaw, tmpStr, st)) return true;
            }
        }
    }

    recordDiffLocked(diffKey, chunk, offset, intendedLen, effKey);
    Bough cleanExtra;
    if (isNew && !ex.encryptKey.isEmpty()) cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
    bool handled = false;
    Bough* res = rootTree.writeNode<String>(resolvedTarget, String(), cleanExtra, &handled);
    if (handled) return true;
    if (res) res->type = "DiffRef";
    if (!wasDiffBacked) appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
    onMutatedLocked(resolvedTarget, !wasDiffBacked);
    return res != nullptr;
}

bool Petrify::writeTensorLocked(const String &sanTarget,
                                const Tensor &val,
                                const BoughExtra &ex,
                                const Bough &extra) {
    Path fullRaw(sanTarget);
    bool hasRange = fullRaw.hasRange();
    Path baseP = hasRange ? fullRaw.stripRange() : fullRaw;
    String baseTarget = baseP.toString();

    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(baseTarget, kr);
    String resolvedTarget = resolveConcreteTarget(rootTree, baseTarget, extra);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(resolvedTarget), ex.actor, PermAction::WRITE)) {
        return false;
    }

    Tensor finalVal = val;
    if (hasRange) {
        Bough* existing = rootTree.findNode(Path(resolvedTarget));
        Tensor buf = existing ? existing->asTensor() : Tensor();
        usz offset = 0;
        usz intendedLen = val.size();
        if (fullRaw.hasPosAppend()) {
            offset = buf.size();
        } else if (fullRaw.hasPos()) {
            offset = fullRaw.pos();
            intendedLen = 1;
        } else {
            offset = fullRaw.hasRangeFrom() ? fullRaw.rangeFrom() : 0;
            if (fullRaw.hasRangeTo()) {
                usz rTo = fullRaw.rangeTo();
                intendedLen = (rTo > offset) ? (rTo - offset) : 0;
            }
        }
        usz writeLen = (intendedLen < val.size()) ? intendedLen : val.size();
        usz needed = offset + writeLen;
        while (buf.size() < needed) buf.push(0.0f);
        for (usz i = 0; i < writeLen; ++i) buf[offset + i] = val[i];
        finalVal = buf;
    }

    Bough* node = new BoughTensor(Path(resolvedTarget), finalVal);
    return writeNodeLocked(resolvedTarget, node, ex, extra, true);
}

bool Petrify::writeNodeLocked(const String &sanTarget,
                              Bough* newNode,
                              const BoughExtra &ex,
                              const Bough &extra,
                              bool isTensorVal) {
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);
    String resolvedTarget = resolveConcreteTarget(rootTree, sanTarget, extra);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(resolvedTarget), ex.actor, PermAction::WRITE)) {
        delete newNode;
        return false;
    }

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);
    Bough cleanExtra;
    if (isNew && !ex.encryptKey.isEmpty()) {
        cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
    }
    bool handled = false;
    Bough* res = rootTree.setNode(resolvedTarget, *newNode, cleanExtra, &handled);
    delete newNode;
    if (handled) return true;
    if (!res) return false;
    if (isTensorVal) {
        hnsw.insertOrUpdate(normalizeDiffKey(resolvedTarget), res->asTensor());
    }
    appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
    onMutatedLocked(resolvedTarget);
    return true;
}

bool Petrify::set(const String &target, const Bough &bough, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);
    String resolvedTarget = resolveConcreteTarget(rootTree, sanTarget, extra);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(resolvedTarget), ex.actor, PermAction::WRITE)) {
        return false;
    }

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);
    Bough cleanExtra;
    if (isNew && !ex.encryptKey.isEmpty()) {
        cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
    }
    bool handled = false;
    Bough* res = rootTree.setNode(resolvedTarget, bough, cleanExtra, &handled);
    if (handled) return true;
    if (!res) return false;
    appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
    onMutatedLocked(resolvedTarget);
    return true;
}

Bough* Petrify::push(const String &target, const Bough &bough, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(sanTarget), ex.actor, PermAction::WRITE)) {
        return nullptr;
    }

    Bough cleanExtra;
    if (!ex.encryptKey.isEmpty()) {
        cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
    }
    Bough* res = rootTree.push(sanTarget, bough, cleanExtra);
    if (!res) return nullptr;
    appendMetaDeltaLocked((u8)MetaOpKind::PUSH_NODE, sanTarget, res);
    onMutatedLocked(sanTarget);
    return res;
}

bool Petrify::remove(const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    bool softDelete = ex.hasSoft ? ex.softDelete : true;
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(sanTarget), ex.actor, PermAction::WRITE)) {
        return false;
    }
    String diffKey = normalizeDiffKey(sanTarget);
    ensureDiffHydratedLocked(diffKey);

    Bough remExtra = extra;
    if (!ex.hasSoft) remExtra.addChild(new BoughBit(Path("soft"), softDelete));
    bool ok = rootTree.remove(target, remExtra);
    if (ok) {
        if (Array<StorageDiff>* chain = diffChains.get(diffKey)) {
            for (usz i = 0; i < chain->size(); ++i) {
                releaseRegionAtLocked((*chain)[i].regionPos);
            }
            diffChains.remove(diffKey);
            appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, diffKey);
        }
        hnsw.removePath(diffKey);
        appendMetaDeltaLocked((u8)MetaOpKind::REMOVE_PATH, sanTarget, nullptr);
        onMutatedLocked(sanTarget);
    }
    return ok;
}

BoughString* Petrify::link(const String &path, const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanPath = sanitizePathWithArgs(path, ex.args, cursor);
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanPath, kr);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(&rootTree, Path(sanPath), ex.actor, PermAction::WRITE)) {
        return nullptr;
    }

    Bough cleanExtra;
    if (!ex.encryptKey.isEmpty()) cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
    BoughString* res = rootTree.link(sanPath, sanTarget, cleanExtra);
    appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, sanPath, res);
    onMutatedLocked(sanPath);
    return res;
}

BoughString* Petrify::commit(const String &path, const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanPath = sanitizePathWithArgs(path, ex.args, cursor);
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);
    if (!ex.actor.isEmpty() &&
        (!checkBoughPathPermission(&rootTree, Path(sanPath), ex.actor, PermAction::WRITE) ||
         !checkBoughPathPermission(&rootTree, Path(sanTarget), ex.actor, PermAction::READ))) {
        return nullptr;
    }

    Bough cleanExtra;
    if (!ex.encryptKey.isEmpty()) cleanExtra.addChild(new BoughString(Path("encrypt"), ex.encryptKey));
    BoughString* res = rootTree.commit(sanPath, sanTarget, cleanExtra);
    appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, sanPath, res);
    onMutatedLocked(sanPath);
    return res;
}

// -----------------------------------------------------------------------------
// Volatile Writes & Dynamic Handlers
// -----------------------------------------------------------------------------

Bough* Petrify::memoryWrite(const String &target, const String &content, usz offset, usz intendedLength) {
    WriteGuard lock(rwMutex);
    String ranged = target + "[" + String::fromNumber((u64)offset) + ":";
    if (intendedLength > 0) ranged += String::fromNumber((u64)(offset + intendedLength));
    ranged += "]";
    return memoryTree.writeNode<String>(ranged, content);
}

void Petrify::handleBoughGet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state) {
    WriteGuard lock(rwMutex);
    rootTree.handleBoughGet(path, fn, state);
}

void Petrify::handleBoughSet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state) {
    WriteGuard lock(rwMutex);
    rootTree.handleBoughSet(path, fn, state);
}

} // namespace Ksee
