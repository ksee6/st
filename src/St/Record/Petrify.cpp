/**
 * @file Petrify.cpp
 * @brief Genuine bitpacked Bough serialization (petrify/hydrate/replaceTypes) and
 *        persistent, wear-leveled, diff-backed, encrypted, HNSW-indexed, MVCC tree engine.
 */

#include "../../../include/St/Record/Petrify.hpp"
#include "../../../include/St/Record/Crypt.hpp"
#include "../../../include/St/Record/Hash.hpp"
#include "../../../include/St/Reason/Tensor.hpp"
#include <string.h>

namespace Record {
using namespace Reason;
using namespace Harmony;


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
    String d = Record::kdf(userKey, salt, "::Petrify::Enc::v1", 32);
    u256 key;
    for (usz i = 0; i < 32 && i < d.size(); ++i) key.data[i] = d[i];
    return key;
}

static String computeMac8(const String &userKey, u64 salt, u64 nonce, const String &cipher) {
    String macKey = Record::kdf(userKey, salt, "::Petrify::Mac::v1", 32);
    String msg;
    msg.allocate(32 + 8 + cipher.size());
    for (usz i = 0; i < 32 + 8 + cipher.size(); ++i) msg.push(0);
    for (usz i = 0; i < 32; ++i) msg[i] = (i < macKey.size()) ? macKey[i] : 0;
    writeU64LE(msg.data() + 32, nonce);
    for (usz i = 0; i < cipher.size(); ++i) msg[40 + i] = cipher[i];
    return Record::hash(msg, 8);
}

static u64 deriveBlockNonce(u64 parentSalt, u64 modifyCounter, u64 pos) {
    u64 maskedPos = pos ^ parentSalt;
    u64 mixed = maskedPos ^ (modifyCounter * 0x9E3779B97F4A7C15ULL);
    mixed ^= (mixed >> 30);
    mixed *= 0xBF58476D1CE4E5B9ULL;
    mixed ^= (mixed >> 27);
    return mixed ? mixed : 1;
}

u64 Petrify::sealEncryptedAtPosLocked(const String &plain,
                                        const String &userKey,
                                        u64 parentSalt,
                                        u64 modifyCounter,
                                        u64 &lenOut) {
    u64 align = (erasePrecision > 0) ? erasePrecision : 1;
    u64 totalLen = 8 + plain.size();
    u64 pos = findFreeRegion(totalLen, align);
    u64 nonce = deriveBlockNonce(parentSalt, modifyCounter, pos);

    u256 encKey = deriveEncKey(userKey, parentSalt);
    String cipher = Record::crypt(plain, encKey, nonce, 12);
    String hmac8 = computeMac8(userKey, parentSalt, nonce, cipher);

    String env;
    env.allocate(8 + cipher.size());
    for (usz i = 0; i < 8; ++i) env.push((i < hmac8.size()) ? hmac8[i] : 0);
    env += cipher;

    rawWrite(pos, env);

    AllocRegion r;
    r.pos = pos;
    r.length = env.size();
    r.useCount = 1;
    r.age = currentAllocator.generation;
    r.encrypted = true;
    const u32* ec = blockEraseCounts.get(pos);
    if (ec) r.eraseCount = *ec;
    markRegionDirtyLocked(regions.size());
    regionPosIndex.put(pos, regions.size());
    regions.push(r);
    appendAllocDeltaLocked(15 /* ALLOC_ADD_ENC */, pos, env.size(), 1);
    recomputeUsedBytesLocked();

    lenOut = env.size();
    return pos;
}

bool Petrify::openEncryptedAtPosLocked(u64 pos,
                                       u64 len,
                                       u64 parentSalt,
                                       u64 modifyCounter,
                                       const Array<String> &kr,
                                       String &plainOut,
                                       String &matchedKeyOut) const {
    if (pos == 0 && len == 0) return false;
    String env = rawRead(pos, len);
    if (env.size() < 8) return false;

    u64 nonce = deriveBlockNonce(parentSalt, modifyCounter, pos);
    String cipher = env.substring(8);

    for (usz k = 0; k < kr.size(); ++k) {
        if (kr[k].isEmpty()) continue;
        String expected = computeMac8(kr[k], parentSalt, nonce, cipher);
        u8 diff = 0;
        for (usz i = 0; i < 8; ++i) {
            diff |= (u8)(expected[i] ^ env[i]);
        }
        if (diff == 0) {
            u256 encKey = deriveEncKey(kr[k], parentSalt);
            plainOut = Record::crypt(cipher, encKey, nonce, 12);
            matchedKeyOut = kr[k];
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

static void collectSymbols(const Bough* node, Array<String> &dict, Set<String, usz> &dictMap) {
    if (!node || node->deleted != 0) return;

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

static void writeNodeTag(const Bough* node, const Set<String, usz> &dictMap, u8 kind, u8 payload, String &out) {
    u8 customBit = hasCustomTypeField(node) ? 0x80 : 0x00;
    out.push(customBit | ((kind & 0x07) << 4) | (payload & 0x0F));
    if (customBit) {
        const usz* tidx = dictMap.get(node->type);
        out.pushVarLong((long long)(tidx ? *tidx : 0));
    }
}

static void petrifyNode(const Bough* node, const Set<String, usz> &dictMap, String &out) {
    if (!node || node->deleted != 0) {
        out.push(0x00);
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
            out.pushVarLong((long long)(kidx ? *kidx : dictMap.size()));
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

        ::sort(kids.data(), kids.size(), [](const Bough* a, const Bough* b) {
            return a->path.toString() < b->path.toString();
        });

        for (usz i = 0; i < count; ++i) {
            Bough* child = kids[i];
            String k = child->path.toString();
            const usz* kidx = dictMap.get(k);
            out.pushVarLong((long long)(kidx ? *kidx : dictMap.size()));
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
        case (u8)Bough::BuiltinType::Encrypted: {
            String s = node->asString();
            writeNodeTag(node, dictMap, 5, 4, out);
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
    Set<String, usz> dictMap;
    collectSymbols(&bough, dict, dictMap);

    ::sort(dict.data(), dict.size(), [](const String &a, const String &b) {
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
                          const Array<String> &keyring,
                          int depth = 0) {
    if (depth > 256 || offset >= petrified.size()) return nullptr;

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
                if (cntRes.error || cntRes.value < 0) return nullptr;
                offset += cntRes.bytes;
                usz count = (usz)cntRes.value;
                if (count > (petrified.size() - offset) / sizeof(f32)) return nullptr;
                usz byteLen = count * sizeof(f32);
                Tensor t = Tensor::fromBinary(petrified.substring(offset, offset + byteLen));
                offset += byteLen;
                res = new BoughTensor(t);
            } else {
                return nullptr;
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
                    Bough* c = hydrateNode(petrified, offset, dict, keyring, depth + 1);
                    if (!c) { delete cNode; return nullptr; }
                    c->path = dict[keyIdx];
                    cNode->addChild(c);
                }
                res = cNode;
            } else {
                auto lenRes = petrified.peekVarLong(offset);
                if (lenRes.error || lenRes.value < 0) return nullptr;
                offset += lenRes.bytes;
                usz len = (usz)lenRes.value;
                if (len > petrified.size() - offset) return nullptr;
                String s = petrified.substring(offset, offset + len);
                offset += len;
                if (payload == 4) {
                    BoughString* enc = new BoughString(s);
                    enc->builtinType = (u8)Bough::BuiltinType::Encrypted;
                    res = enc;
                } else {
                    BoughString* node = new BoughString(s);
                    if (payload == 0) node->builtinType = (u8)Bough::BuiltinType::Link;
                    else if (payload == 1) node->builtinType = (u8)Bough::BuiltinType::Commit;
                    else if (payload == 3) node->type = "DiffRef";
                    res = node;
                }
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
                Bough* c = hydrateNode(petrified, offset, dict, keyring, depth + 1);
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
                if (keyIdx > dict.size()) { delete obj; return nullptr; }
                Bough* c = hydrateNode(petrified, offset, dict, keyring, depth + 1);
                if (!c) { delete obj; return nullptr; }
                c->path = (keyIdx < dict.size()) ? Path(dict[keyIdx]) : Path();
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
    if (dictCountRes.error || dictCountRes.value < 0) return false;
    offset += dictCountRes.bytes;
    usz dictCount = (usz)dictCountRes.value;
    if (dictCount > data.size() - offset) return false;

    for (usz i = 0; i < dictCount; ++i) {
        auto prefRes = data.peekVarLong(offset);
        if (prefRes.error || prefRes.value < 0) return false;
        offset += prefRes.bytes;
        usz common = (usz)prefRes.value;

        auto sufRes = data.peekVarLong(offset);
        if (sufRes.error || sufRes.value < 0) return false;
        offset += sufRes.bytes;
        usz sufLen = (usz)sufRes.value;

        if (sufLen > data.size() - offset) return false;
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

static Bough* hydrateAlloc(const String &petrified, const Array<String> &keyring) {
    if (petrified.isEmpty()) return nullptr;
    usz offset = 0;
    Array<String> dict;
    if (!readPetrifyDict(petrified, offset, dict)) return nullptr;
    return hydrateNode(petrified, offset, dict, keyring);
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

    if (auto* bs = dynamic_cast<BoughString*>(&bough)) {
        bs->value = root->asString();
    } else if (auto* bn = dynamic_cast<BoughNumber*>(&bough)) {
        bn->value = root->asNumber();
    } else if (auto* bb = dynamic_cast<BoughBit*>(&bough)) {
        bb->value = root->asBool();
    } else if (auto* bt = dynamic_cast<BoughTensor*>(&bough)) {
        bt->value = root->asTensor();
    }

    if (root->children.size() > 0) {
        for (usz i = 0; i < root->children.size(); ++i) {
            if (root->children[i]) bough.addChild(root->children[i]->clone());
        }
    }
    delete root;
    return true;
}

static void replaceTypesRec(Bough* node, const Set<String, Func<Bough*(const Bough&)>> &typeReplacement) {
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

void replaceTypes(Bough &bough, const Set<String, Func<Bough*(const Bough&)>> &typeReplacement) {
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
             const Set<String, Func<Bough*(const Bough&)>> &typeReplacement,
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
        list.push(::Move(item));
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
        lruOrder = ::Move(compact);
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
        Set<u64, bool> visited;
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

        ::sort(cands.data(), cands.size(), [](const HnswCand &a, const HnswCand &b) {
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

Array<u64> Petrify::HnswGraph::search(const Tensor &queryVec, usz k, const Set<u64, bool> *allowedIds) const {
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
    Set<u64, bool> visited;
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
            u64 aid = *it;
            if (!visited.has(aid)) {
                const HnswNode* n = findNode(aid);
                if (n) {
                    res.push({aid, queryVec.cosineDistance(n->vec)});
                }
            }
        }
    }

    ::sort(res.data(), res.size(), [](const HnswCand &a, const HnswCand &b) {
        return a.dist < b.dist;
    });

    usz lim = (k > 0 && k < res.size()) ? k : res.size();
    for (usz i = 0; i < lim; ++i) out.push(res[i].id);
    return out;
}

String Petrify::HnswGraph::serializeSingleNode(const HnswNode &n) {
    String out;
    out.pushVarLong((long long)n.id);
    out.pushVarLong((long long)n.path.length());
    out += n.path;
    String vecBin = n.vec.toBinary();
    out.pushVarLong((long long)n.vec.size());
    out += vecBin;
    out.pushVarLong((long long)n.neighbors.size());
    for (usz l = 0; l < n.neighbors.size(); ++l) {
        Array<u64> sorted = n.neighbors[l];
        ::sort(sorted.data(), sorted.size(), [](u64 a, u64 b) { return a < b; });
        out.pushVarLong((long long)sorted.size());
        u64 prev = 0;
        for (usz j = 0; j < sorted.size(); ++j) {
            u64 delta = sorted[j] - prev;
            out.pushVarLong((long long)delta);
            prev = sorted[j];
        }
    }
    return out;
}

bool Petrify::HnswGraph::deserializeSingleNode(const String &bin, HnswNode &n) {
    usz off = 0;
    auto idRes = bin.peekVarLong(off);
    if (idRes.error || idRes.value < 0) return false;
    n.id = (u64)idRes.value;
    off += idRes.bytes;

    auto pLen = bin.peekVarLong(off);
    if (pLen.error || pLen.value < 0) return false;
    off += pLen.bytes;
    if ((usz)pLen.value > bin.size() - off) return false;
    n.path = bin.substring(off, off + (usz)pLen.value);
    off += (usz)pLen.value;

    auto vLen = bin.peekVarLong(off);
    if (vLen.error || vLen.value < 0) return false;
    off += vLen.bytes;
    if ((usz)vLen.value > (bin.size() - off) / sizeof(f32)) return false;
    usz vBytes = (usz)vLen.value * sizeof(f32);
    n.vec = Tensor::fromBinary(bin.substring(off, off + vBytes));
    off += vBytes;

    auto lCnt = bin.peekVarLong(off);
    if (lCnt.error || lCnt.value < 0) return false;
    off += lCnt.bytes;
    n.neighbors.clear();
    for (usz l = 0; l < (usz)lCnt.value; ++l) {
        auto nbCnt = bin.peekVarLong(off);
        if (nbCnt.error || nbCnt.value < 0) return false;
        off += nbCnt.bytes;
        Array<u64> layerNbs;
        u64 prev = 0;
        for (usz j = 0; j < (usz)nbCnt.value; ++j) {
            auto dRes = bin.peekVarLong(off);
            if (dRes.error || dRes.value < 0) return false;
            off += dRes.bytes;
            prev += (u64)dRes.value;
            layerNbs.push(prev);
        }
        n.neighbors.push(layerNbs);
    }
    return true;
}

String Petrify::HnswGraph::serializeDirectory() const {
    String out;
    out.push('H');
    out.push('B'); // Bitpacked HNSW directory
    out.pushVarLong((long long)entryPoint);
    out.pushVarLong((long long)zigzagEncode((i64)maxLevel));
    out.pushVarLong((long long)nextId);

    struct DirEntry { String path; u64 id; };
    Array<DirEntry> entries;
    entries.allocate(pathToId.size());
    for (auto it = pathToId.begin(); it != pathToId.end(); ++it) {
        entries.push({it->key, it->value});
    }
    ::sort(entries.data(), entries.size(), [](const DirEntry &a, const DirEntry &b) {
        return a.path < b.path;
    });

    out.pushVarLong((long long)entries.size());
    for (usz i = 0; i < entries.size(); ++i) {
        usz common = 0;
        if (i > 0) {
            usz minLen = (entries[i - 1].path.size() < entries[i].path.size()) ? entries[i - 1].path.size() : entries[i].path.size();
            while (common < minLen && entries[i - 1].path[common] == entries[i].path[common]) common++;
        }
        usz sufLen = entries[i].path.size() - common;
        out.pushVarLong((long long)common);
        out.pushVarLong((long long)sufLen);
        out += entries[i].path.substring(common);
        out.pushVarLong((long long)entries[i].id);
    }
    return out;
}

bool Petrify::HnswGraph::deserializeDirectory(const String &bin) {
    if (bin.size() < 5 || bin[0] != 'H' || bin[1] != 'B') return false;
    clear();
    usz off = 2;
    auto epRes = bin.peekVarLong(off); if (epRes.error) return false; off += epRes.bytes;
    auto mlRes = bin.peekVarLong(off); if (mlRes.error) return false; off += mlRes.bytes;
    auto niRes = bin.peekVarLong(off); if (niRes.error) return false; off += niRes.bytes;
    entryPoint = (u64)epRes.value;
    maxLevel = (i32)zigzagDecode((u64)mlRes.value);
    nextId = (u64)niRes.value;

    auto cntRes = bin.peekVarLong(off);
    if (cntRes.error || cntRes.value < 0) return false;
    off += cntRes.bytes;
    usz count = (usz)cntRes.value;
    String prevPath;
    for (usz i = 0; i < count; ++i) {
        auto cRes = bin.peekVarLong(off); if (cRes.error || cRes.value < 0) return false; off += cRes.bytes;
        auto sRes = bin.peekVarLong(off); if (sRes.error || sRes.value < 0) return false; off += sRes.bytes;
        usz common = (usz)cRes.value;
        usz sufLen = (usz)sRes.value;
        if (sufLen > bin.size() - off || common > prevPath.size()) return false;
        String p = (common > 0 ? prevPath.substring(0, common) : String()) + bin.substring(off, off + sufLen);
        off += sufLen;
        auto idRes = bin.peekVarLong(off); if (idRes.error || idRes.value < 0) return false; off += idRes.bytes;
        u64 id = (u64)idRes.value;
        pathToId.put(p, id);
        nodeExtents.put(id, {id, 1});
        prevPath = ::Move(p);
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

static constexpr usz ALLOC_WIRE_BYTES = 128; // Max wire span for reading/reserving bitpacked allocator header
static constexpr u8 PETRIFY_MAGIC[3] = {0x50u, 0x45u, 0x54u}; // "PET"

Petrify::Petrify() {
    currentAllocator.magic = PETRIFY_MAGIC[0];
    currentAllocator.generation = 0;
    currentAllocator.pos = 0;
    hnsw.onLoadNode = [this](const DirExtent &ext, HnswNode &out) -> bool {
        String p = String(".h/n/") + String::fromNumber(ext.regionPos);
        const_cast<Petrify*>(this)->ensureDiffHydratedLocked(p);
        String bin = reconstructFromDiffsLocked(p, 0, 0, keyring, true);
        if (bin.isEmpty()) return false;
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
    usedAllocSlots.clear();
    hnsw.clear();
    fieldIndexes.clear();
    usedBytes = 0;
    allocCursor = 0;
    memBacking = "";
    currentAllocator = Allocator();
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

static String serializeAllocatorHeaderWithCrc(const Petrify::Allocator &al, bool useMagic) {
    String out;
    if (useMagic) {
        out.push(PETRIFY_MAGIC[0]);
        out.push(PETRIFY_MAGIC[1]);
        out.push(PETRIFY_MAGIC[2]);
    }
    u8 flags = 0;
    if (al.pos > 0) flags |= 0x01u;
    if (al.rootLength > 0) flags |= 0x02u;
    if (al.allocLength > 0) flags |= 0x04u;
    if (al.metaLogLength > 0) flags |= 0x10u;
    if (al.allocLogLength > 0) flags |= 0x20u;
    out.push(flags);

    out.pushVarLong((long long)al.generation);
    if (flags & 0x01u) out.pushVarLong((long long)al.pos);
    if (flags & 0x02u) {
        out.pushVarLong((long long)al.rootOffset);
        out.pushVarLong((long long)al.rootLength);
    }
    if (flags & 0x04u) {
        out.pushVarLong((long long)al.allocOffset);
        out.pushVarLong((long long)al.allocLength);
    }
    if (flags & 0x10u) {
        out.pushVarLong((long long)al.metaLogOffset);
        out.pushVarLong((long long)al.metaLogLength);
    }
    if (flags & 0x20u) {
        out.pushVarLong((long long)al.allocLogOffset);
        out.pushVarLong((long long)al.allocLogLength);
    }
    u32 crc = crc32Petrify(out.data(), out.size());
    pushU32LE(out, crc);
    return out;
}

static bool deserializeAllocatorHeader(const String &raw, Petrify::Allocator &al, bool useMagic) {
    usz minSize = useMagic ? 9 : 6;
    if (raw.size() < minSize) return false;
    usz off = 0;
    if (useMagic) {
        if ((u8)raw[0] != PETRIFY_MAGIC[0] || (u8)raw[1] != PETRIFY_MAGIC[1] || (u8)raw[2] != PETRIFY_MAGIC[2]) {
            return false;
        }
        off = 3;
    }

    u8 flags = (u8)raw[off++];
    auto readVar = [&](u64 &valOut) -> bool {
        auto r = raw.peekVarLong(off);
        if (r.error) return false;
        valOut = (u64)r.value;
        off += r.bytes;
        return true;
    };
    al = Petrify::Allocator();
    al.magic = useMagic ? PETRIFY_MAGIC[0] : 0;
    if (!readVar(al.generation)) return false;
    if (flags & 0x01u) { if (!readVar(al.pos)) return false; }
    if (flags & 0x02u) { if (!readVar(al.rootOffset) || !readVar(al.rootLength)) return false; }
    if (flags & 0x04u) { if (!readVar(al.allocOffset) || !readVar(al.allocLength)) return false; }
    if (flags & 0x10u) { if (!readVar(al.metaLogOffset) || !readVar(al.metaLogLength)) return false; }
    if (flags & 0x20u) { if (!readVar(al.allocLogOffset) || !readVar(al.allocLogLength)) return false; }

    if (off + 4 > raw.size()) return false;
    u32 expectedCrc = readU32LE(raw.data() + off);
    u32 actualCrc = crc32Petrify(raw.data(), off);
    if (expectedCrc != actualCrc) return false;
    al.checksum = expectedCrc;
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
    used.push({currentAllocator.pos, ALLOC_WIRE_BYTES});
    for (usz i = 0; i < regions.size(); ++i) {
        if (regions[i].useCount > 0 || regions[i].pinned) {
            used.push({regions[i].pos, regions[i].length > 0 ? regions[i].length : 1});
        }
    }
    ::sort(used.data(), used.size(), [](const FreeExtent &a, const FreeExtent &b) {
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
    DIFF_EXTENT_REM  = 14,
    ALLOC_ADD_ENC    = 15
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
            case AllocOpKind::ALLOC_ADD_ENC:
            case AllocOpKind::ALLOC_ADD: {
                bool isPinned = (kind == (u8)AllocOpKind::ALLOC_ADD_PINNED);
                bool isEncReg = (kind == (u8)AllocOpKind::ALLOC_ADD_ENC);
                const usz* idxPtr = regionPosIndex.get(pos);
                if (idxPtr && *idxPtr < regions.size()) {
                    AllocRegion &r = regions[*idxPtr];
                    r.length = len;
                    r.useCount = val;
                    r.pinned = isPinned;
                    r.encrypted = isEncReg;
                    if (!str.isEmpty()) r.contentHash = str;
                } else {
                    AllocRegion r;
                    r.pos = pos;
                    r.length = len;
                    r.useCount = val;
                    r.pinned = isPinned;
                    r.encrypted = isEncReg;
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
                        regions[idx] = ::Move(regions[lastIdx]);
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
                if (pOff + (usz)pLen.value + 24 > str.size()) return false;
                String dPath = str.substring(pOff, pOff + (usz)pLen.value);
                pOff += (usz)pLen.value;
                StorageDiff d;
                d.offset = pos;
                d.intendedLength = len;
                d.encrypted = (val != 0);
                d.regionPos = readU64LE(str.data() + pOff); pOff += 8;
                d.regionLen = readU64LE(str.data() + pOff); pOff += 8;
                d.modifyCounter = readU64LE(str.data() + pOff);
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
    u64 allocStart = currentAllocator.pos;
    u64 allocReserve = (erasePrecision > 1) ? ALLOC_WIRE_BYTES : 32;
    u64 allocEnd = allocStart + allocReserve;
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
            // Ensure no overlap with allocator header
            if (aligned < allocEnd && aligned + length > allocStart) {
                aligned = ((allocEnd + step - 1) / step) * step;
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
    if (candidate < allocEnd && candidate + length > allocStart) {
        candidate = ((allocEnd + step - 1) / step) * step;
    }
    highWaterMark = candidate + length;
    allocCursor = highWaterMark;
    return candidate;
}

void Petrify::relocateAllocatorIfOverlaps(u64 pos, u64 len) {
    if (erasePrecision <= 1) return; // Random access mode: allocator is always on byte 0
    u64 allocStart = currentAllocator.pos;
    u64 allocEnd = allocStart + ALLOC_WIRE_BYTES;
    if (pos < allocEnd && pos + len > allocStart) {
        u64 step = (erasePrecision > 0) ? erasePrecision : 4096;
        u64 slot = step;
        while (true) {
            bool overlaps = (slot < pos + len && slot + ALLOC_WIRE_BYTES > pos);
            if (!overlaps) {
                for (usz i = 0; i < regions.size(); ++i) {
                    const AllocRegion &r = regions[i];
                    if ((r.useCount > 0 || r.pinned) && slot < r.pos + r.length && slot + ALLOC_WIRE_BYTES > r.pos) {
                        overlaps = true;
                        break;
                    }
                }
            }
            if (!overlaps) break;
            if (maxSize > 0 && slot > maxSize / 2) break;
            slot *= 2;
        }
        currentAllocator.pos = slot;
        currentAllocator.generation++;
        rawWrite(currentAllocator.pos, serializeAllocatorHeaderWithCrc(currentAllocator, true));
    }
}

u64 Petrify::alloc(u64 pos, u64 byteLength) {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    relocateAllocatorIfOverlaps(pos, byteLength > 0 ? byteLength : 1);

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
    r.age = currentAllocator.generation;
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
    r.age = currentAllocator.generation;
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
    String cHash = Record::hash(data, 16);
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
    r.age = currentAllocator.generation;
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
    if (r.encrypted) flags |= 0x20u;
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
    r.encrypted = (flags & 0x20u) != 0;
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
        out.pushVarLong((long long)d.modifyCounter);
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
        if (!readVar(d.modifyCounter)) return false;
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

String Petrify::reconstructFromDiffsLocked(const String &path,
                                           usz reqOffset,
                                           usz reqLength,
                                           const Array<String> &kr,
                                           bool fullRange,
                                           const Set<String, Array<StorageDiff>> *overrideDiffs,
                                           u64 overrideSalt) const {
    const Set<String, Array<StorageDiff>> *src = overrideDiffs ? overrideDiffs : &diffChains;
    const Array<StorageDiff>* chain = src->get(path);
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
            if (overrideSalt == 0) return "";
            String plain, matchedKey;
            if (!openEncryptedAtPosLocked(d.regionPos, d.regionLen, overrideSalt, d.modifyCounter, kr, plain, matchedKey)) {
                return "";
            }
            for (usz k = 0; k < overlapLen && (inChunkOffset + k) < plain.size(); ++k) {
                out[(overlapStart - start) + k] = plain[inChunkOffset + k];
            }
        }
    }
    return out;
}

static String encodeDiffAppendPayload(const String &path, u64 regionPos, u64 regionLen, u64 modifyCounter) {
    String out;
    out.pushVarLong((long long)path.size());
    out += path;
    pushU64LE(out, regionPos);
    pushU64LE(out, regionLen);
    pushU64LE(out, modifyCounter);
    return out;
}

void Petrify::recordDiffLocked(const String &path,
                               const String &chunk,
                               usz offset,
                               usz intendedLen,
                               const String &encKey,
                               u64 encSalt,
                               Set<String, Array<StorageDiff>> *targetDiffs) {
    Set<String, Array<StorageDiff>> *dst = targetDiffs ? targetDiffs : &diffChains;
    bool isEnc = (!encKey.isEmpty() && encSalt != 0);
    StorageDiff d;
    d.offset = offset;
    d.intendedLength = (intendedLen == 0) ? chunk.size() : intendedLen;
    d.encrypted = isEnc;

    Array<StorageDiff>* existingChain = dst->get(path);
    d.modifyCounter = existingChain ? (u64)existingChain->size() : 0;

    if (isEnc) {
        d.regionPos = sealEncryptedAtPosLocked(chunk, encKey, encSalt, d.modifyCounter, d.regionLen);
    } else {
        d.regionPos = writeDedupBlockLocked(chunk);
        d.regionLen = chunk.size();
    }

    if (!existingChain) {
        Array<StorageDiff> arr;
        arr.push(d);
        dst->put(path, arr);
    } else {
        existingChain->push(d);
    }
    if (dst == &diffChains && !isEnc) {
        appendAllocDeltaLocked((u8)AllocOpKind::DIFF_APPEND, d.offset, d.intendedLength, 0,
                               encodeDiffAppendPayload(path, d.regionPos, d.regionLen, d.modifyCounter));
    }

    const Array<String> &kr = keyring;
    compactDiffsIfNeededLocked(path, encKey, encSalt, kr, dst);
}

void Petrify::compactDiffsIfNeededLocked(const String &path,
                                         const String &encKey,
                                         u64 encSalt,
                                         const Array<String> &kr,
                                         Set<String, Array<StorageDiff>> *targetDiffs) {
    Set<String, Array<StorageDiff>> *dst = targetDiffs ? targetDiffs : &diffChains;
    Array<StorageDiff>* chain = dst->get(path);
    if (!chain || chain->size() < 8) return;

    Array<String> effectiveKr = kr;
    if (!encKey.isEmpty()) effectiveKr.push(encKey);

    usz totalLen = 0;
    for (usz i = 0; i < chain->size(); ++i) {
        usz endPos = (usz)(*chain)[i].offset + (usz)(*chain)[i].intendedLength;
        if (endPos > totalLen) totalLen = endPos;
    }

    static constexpr usz COMPACT_PAGE_SIZE = 64 * 1024;
    Array<StorageDiff> newChain;
    bool isEnc = (!encKey.isEmpty() && encSalt != 0);
    u64 pageCtr = 0;

    for (usz pageStart = 0; pageStart < totalLen; pageStart += COMPACT_PAGE_SIZE) {
        usz pageLen = (pageStart + COMPACT_PAGE_SIZE <= totalLen) ? COMPACT_PAGE_SIZE : (totalLen - pageStart);
        String pageData = reconstructFromDiffsLocked(path, pageStart, pageLen, effectiveKr, false, dst, encSalt);
        if (pageData.isEmpty() && isEnc) {
            return;
        }
        StorageDiff compacted;
        compacted.offset = pageStart;
        compacted.intendedLength = pageData.size();
        compacted.encrypted = isEnc;
        compacted.modifyCounter = pageCtr++;
        if (isEnc) {
            compacted.regionPos = sealEncryptedAtPosLocked(pageData, encKey, encSalt, compacted.modifyCounter, compacted.regionLen);
        } else {
            compacted.regionPos = writeDedupBlockLocked(pageData);
            compacted.regionLen = pageData.size();
        }
        newChain.push(compacted);
    }

    for (usz i = 0; i < chain->size(); ++i) {
        releaseRegionAtLocked((*chain)[i].regionPos);
    }
    if (dst == &diffChains && !isEnc) {
        appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, path);
        for (usz i = 0; i < newChain.size(); ++i) {
            const StorageDiff &d = newChain[i];
            appendAllocDeltaLocked((u8)AllocOpKind::DIFF_APPEND, d.offset, d.intendedLength, 0,
                                   encodeDiffAppendPayload(path, d.regionPos, d.regionLen, d.modifyCounter));
        }
    }
    *chain = ::Move(newChain);
}

String Petrify::sealBoughEncryptedValueLocked(const Bough* plainNode,
                                              const Set<String, Array<StorageDiff>> &localDiffs,
                                              const String &userKey,
                                              u64 salt,
                                              u64 modifyCounter) const {
    if (!plainNode || userKey.isEmpty()) return "";
    String treeBin = petrify(*plainNode);
    String payload;
    payload.pushVarLong((long long)treeBin.size());
    payload += treeBin;
    payload.pushVarLong((long long)localDiffs.size());
    for (auto it = localDiffs.begin(); it != localDiffs.end(); ++it) {
        payload.pushVarLong((long long)it->key.size());
        payload += it->key;
        encodeDiffArray(payload, it->value);
    }

    u64 nonce = deriveBlockNonce(salt, modifyCounter, 0);
    u256 encKey = deriveEncKey(userKey, salt);
    String cipher = Record::crypt(payload, encKey, nonce, 12);
    String hmac8 = computeMac8(userKey, salt, nonce, cipher);

    String out;
    out.allocate(24 + cipher.size());
    for (int i = 0; i < 8; ++i) out.push((u8)((salt >> (i * 8)) & 0xFF));
    for (int i = 0; i < 8; ++i) out.push((u8)((modifyCounter >> (i * 8)) & 0xFF));
    for (usz i = 0; i < 8; ++i) out.push((i < hmac8.size()) ? hmac8[i] : 0);
    out += cipher;
    return out;
}

bool Petrify::openBoughEncryptedValueLocked(const String &encValue,
                                            const Array<String> &kr,
                                            Bough* &plainOut,
                                            Set<String, Array<StorageDiff>> &localDiffsOut,
                                            String &matchedKeyOut,
                                            u64 &saltOut,
                                            u64 &modCtrOut) const {
    if (encValue.size() < 24) return false;
    saltOut = readU64LE(encValue.data());
    modCtrOut = readU64LE(encValue.data() + 8);
    u64 nonce = deriveBlockNonce(saltOut, modCtrOut, 0);
    String cipher = encValue.substring(24);

    String payload;
    bool ok = false;
    for (usz k = 0; k < kr.size(); ++k) {
        if (kr[k].isEmpty()) continue;
        String expected = computeMac8(kr[k], saltOut, nonce, cipher);
        u8 diff = 0;
        for (usz i = 0; i < 8; ++i) diff |= (u8)(expected[i] ^ encValue[16 + i]);
        if (diff == 0) {
            u256 encKey = deriveEncKey(kr[k], saltOut);
            payload = Record::crypt(cipher, encKey, nonce, 12);
            matchedKeyOut = kr[k];
            ok = true;
            break;
        }
    }
    if (!ok) return false;

    usz off = 0;
    auto tLen = payload.peekVarLong(off);
    if (tLen.error || tLen.value < 0) return false;
    off += tLen.bytes;
    if ((usz)tLen.value > payload.size() - off) return false;
    String treeBin = payload.substring(off, off + (usz)tLen.value);
    off += (usz)tLen.value;

    Bough* dec = new Bough();
    if (!hydrateOnly(treeBin, *dec, kr)) {
        delete dec;
        return false;
    }

    localDiffsOut.clear();
    if (off < payload.size()) {
        auto dCnt = payload.peekVarLong(off);
        if (!dCnt.error && dCnt.value >= 0) {
            off += dCnt.bytes;
            for (usz i = 0; i < (usz)dCnt.value; ++i) {
                auto pLen = payload.peekVarLong(off);
                if (pLen.error || pLen.value < 0) { delete dec; return false; }
                off += pLen.bytes;
                if ((usz)pLen.value > payload.size() - off) { delete dec; return false; }
                String dp = payload.substring(off, off + (usz)pLen.value);
                off += (usz)pLen.value;
                Array<StorageDiff> arr;
                if (!decodeDiffArray(payload, off, arr)) { delete dec; return false; }
                localDiffsOut.put(dp, arr);
            }
        }
    }
    plainOut = dec;
    return true;
}

void Petrify::persistHnswToBoughsLocked() {
    auto writeHnswDiff = [&](const String &p, const String &data) {
        if (Array<StorageDiff>* oldChain = diffChains.get(p)) {
            for (usz i = 0; i < oldChain->size(); ++i) releaseRegionAtLocked((*oldChain)[i].regionPos);
            diffChains.remove(p);
            appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, p);
        }
        recordDiffLocked(p, data, 0, data.size(), "", 0, &diffChains);
        Bough* node = rootTree.writeNode<String>(p, String());
        if (node) node->type = "DiffRef";
    };

    for (auto it = hnsw.dirtyNodes.begin(); it != hnsw.dirtyNodes.end(); ++it) {
        u64 nid = *it;
        if (const HnswNode* n = hnsw.nodes.get(nid)) {
            String np = String(".h/n/") + String::fromNumber(nid);
            writeHnswDiff(np, HnswGraph::serializeSingleNode(*n));
            hnsw.nodeExtents.put(nid, {nid, 1});
        }
    }
    hnsw.dirtyNodes.clear();
    hnsw.retiredExtents.clear();
    hnsw.evictColdNodes(hnsw.maxResidentNodes);
    writeHnswDiff(".h/d", hnsw.serializeDirectory());
    hnsw.dirty = false;
}

bool Petrify::loadHnswFromBoughsLocked() {
    ensureDiffHydratedLocked(".h/d");
    if (!diffChains.has(".h/d")) return false;
    String dirBin = reconstructFromDiffsLocked(".h/d", 0, 0, keyring, true);
    if (dirBin.isEmpty()) return false;
    return hnsw.deserializeDirectory(dirBin);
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
                                  const Set<String, Array<Petrify::StorageDiff>> &diffChains,
                                  const Set<String, Petrify::DirExtent> &offloadedDiffs,
                                  const String &prefix = "") {
    if (!node) return;
    for (usz i = 0; i < node->children.size(); ++i) {
        Bough* ch = node->children[i];
        if (!ch || ch->deleted != 0) continue;
        String fp = prefix.isEmpty() ? ch->path.toString() : (prefix + "/" + ch->path.toString());
        if ((diffChains.has(fp) || offloadedDiffs.has(fp)) && (ch->isString() || ch->isTensor())) {
            // Replace payload in serialized snapshot with a tiny DiffRef marker so data isn't duplicated
            BoughString* marker = new BoughString(ch->path, String());
            marker->builtinType = ch->builtinType;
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
    // 0. Persist dirty HNSW into /.h Boughs first so rootTree & diffChains capture it
    if (hnsw.dirty || !hnsw.dirtyNodes.isEmpty() || !hnsw.retiredExtents.isEmpty() ||
        (!rootTree.findNode(Path(".h/d")) && (!hnsw.nodes.isEmpty() || !hnsw.pathToId.isEmpty()))) {
        persistHnswToBoughsLocked();
        treeStructureChanged = true;
    }

    bool doCheckpoint = forceCheckpoint || currentAllocator.generation == 0 ||
                        currentAllocator.rootOffset == 0 || metaLogOps >= 16;
    bool doAllocCheckpoint = forceCheckpoint || currentAllocator.generation == 0 ||
                             currentAllocator.allocOffset == 0 || allocLogOps >= 32;

    // 1. Release old non-pinned metadata regions
    if (currentAllocator.generation > 0) {
        if (doCheckpoint) {
            releaseChunkedBlobLocked(currentAllocator.rootOffset, currentAllocator.rootLength);
            if (currentAllocator.metaLogOffset > 0) {
                releaseChunkedBlobLocked(currentAllocator.metaLogOffset, currentAllocator.metaLogLength);
            }
        } else if (treeStructureChanged && currentAllocator.metaLogOffset > 0) {
            releaseChunkedBlobLocked(currentAllocator.metaLogOffset, currentAllocator.metaLogLength);
        }
        if (doAllocCheckpoint) {
            releaseChunkedBlobLocked(currentAllocator.allocOffset, currentAllocator.allocLength);
        }
        if (currentAllocator.allocLogOffset > 0) {
            releaseChunkedBlobLocked(currentAllocator.allocLogOffset, currentAllocator.allocLogLength);
        }
    }

    // 2. Checkpoint rootTree OR write incremental MetaLog delta
    u64 rootOff = currentAllocator.rootOffset;
    u64 rootLen = currentAllocator.rootLength;
    u64 metaOff = currentAllocator.metaLogOffset;
    u64 metaLen = currentAllocator.metaLogLength;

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

    // 3. Write full Allocator checkpoint (dirty-paged) OR incremental AllocLog WAL delta
    u64 allocOff = currentAllocator.allocOffset;
    u64 allocLen = currentAllocator.allocLength;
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

    // 4. Exponentially wander allocator header on flash when erasePrecision > 1;
    //    when erasePrecision <= 1 (random access mode), allocator is always at byte 0.
    bool useMagic = (erasePrecision > 1);
    u64 nextAllocPos = 0;
    if (useMagic) {
        nextAllocPos = currentAllocator.pos;
        u64 step = erasePrecision;
        auto nextPow2Slot = [&](u64 cur) -> u64 {
            u64 c = (cur == 0) ? step : cur * 2;
            if (maxSize > ALLOC_WIRE_BYTES && c + ALLOC_WIRE_BYTES > maxSize) {
                c = 0;
            }
            return c;
        };
        u64 candidate = nextPow2Slot(nextAllocPos);
        u64 fallbackSlot = (u64)-1;
        for (usz tries = 0; tries < 32; ++tries) {
            bool overlaps = (currentAllocator.generation > 0 && candidate == currentAllocator.pos) ||
                            !isSpanFreeLocked(candidate, ALLOC_WIRE_BYTES);
            if (!overlaps) {
                if (fallbackSlot == (u64)-1) fallbackSlot = candidate;
                if (onErase || !usedAllocSlots.has(candidate)) {
                    fallbackSlot = candidate;
                    break;
                }
            }
            candidate = nextPow2Slot(candidate);
        }
        nextAllocPos = (fallbackSlot != (u64)-1) ? fallbackSlot : candidate;
        if (onErase && usedAllocSlots.has(nextAllocPos)) {
            eraseSpanLocked(nextAllocPos, ALLOC_WIRE_BYTES);
        }
        usedAllocSlots.put(nextAllocPos, true);
    }

    currentAllocator.generation++;
    currentAllocator.pos = nextAllocPos;
    currentAllocator.rootOffset = rootOff;
    currentAllocator.rootLength = rootLen;
    currentAllocator.allocOffset = allocOff;
    currentAllocator.allocLength = allocLen;
    currentAllocator.metaLogOffset = metaOff;
    currentAllocator.metaLogLength = metaLen;
    currentAllocator.allocLogOffset = allocLogOff;
    currentAllocator.allocLogLength = allocLogLen;
    String alBytes = serializeAllocatorHeaderWithCrc(currentAllocator, useMagic);
    rawWrite(currentAllocator.pos, alBytes);
}

static void purgeSoftDeletedRec(Bough* node, u64 nowMs) {
    if (!node) return;
    for (long long i = (long long)node->children.size() - 1; i >= 0; --i) {
        Bough* ch = node->children[(usz)i];
        if (!ch || (ch->deleted != 0 && ch->deleted <= nowMs)) {
            delete ch;
            node->children.remove((usz)i);
        } else if (ch->deleted == 0) {
            purgeSoftDeletedRec(ch, nowMs);
        }
    }
}

bool Petrify::relocateRegionLocked(usz regionIdx) {
    if (regionIdx >= regions.size()) return false;
    AllocRegion &r = regions[regionIdx];
    if (r.useCount == 0 || r.pinned || r.encrypted || r.length == 0) return false;

    u64 oldPos = r.pos;
    u64 len = r.length;
    // Do not relocate active allocator-referenced metadata blobs directly
    if (oldPos == currentAllocator.rootOffset || oldPos == currentAllocator.allocOffset ||
        oldPos == currentAllocator.metaLogOffset || oldPos == currentAllocator.allocLogOffset) {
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
    r.age = currentAllocator.generation;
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
        purgeSoftDeletedRec(&rootTree, epochMillis());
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
                regions[idx] = ::Move(regions[lastIdx]);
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
                    u64 age = (currentAllocator.generation >= r.age) ? (currentAllocator.generation - r.age) : 0;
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
    bool useMagic = (erasePrecision > 1);
    u64 step = (erasePrecision > 1) ? erasePrecision : 4096;
    Array<Allocator> candidates;

    usedAllocSlots.clear();
    auto trySlot = [&](u64 pos) {
        String raw = rawRead(pos, ALLOC_WIRE_BYTES);
        Allocator cand;
        if (deserializeAllocatorHeader(raw, cand, useMagic)) {
            candidates.push(cand);
            usedAllocSlots.put(pos, true);
        }
    };

    trySlot(0);
    if (useMagic) {
        for (u64 s = step; s <= maxSize; s *= 2) {
            trySlot(s);
            if (s > maxSize / 2) break;
        }
    }

    if (candidates.isEmpty()) return false;

    ::sort(candidates.data(), candidates.size(), [](const Allocator &a, const Allocator &b) {
        return a.generation > b.generation;
    });

    for (usz c = 0; c < candidates.size(); ++c) {
        const Allocator &al = candidates[c];
        bool ok = true;

        if (al.allocLength > 0) {
            String allocBin;
            if (!readChunkedBlobLocked(al.allocOffset, al.allocLength, allocBin) ||
                !deserializeAllocatorState(allocBin)) {
                ok = false;
            }
        }
        allocLogBuffer = "";
        allocLogOps = 0;
        if (ok && al.allocLogLength > 0) {
            String aBin;
            if (!readChunkedBlobLocked(al.allocLogOffset, al.allocLogLength, aBin) ||
                !replayAllocLogLocked(aBin)) {
                ok = false;
            } else {
                allocLogBuffer = aBin;
                allocLogOps = 1;
                if (!regionPosIndex.has(al.allocLogOffset)) {
                    AllocRegion logReg;
                    logReg.pos = al.allocLogOffset;
                    logReg.length = al.allocLogLength;
                    logReg.useCount = 1;
                    markRegionDirtyLocked(regions.size());
                    regionPosIndex.put(al.allocLogOffset, regions.size());
                    regions.push(logReg);
                    rebuildFreeExtentsLocked();
                    recomputeUsedBytesLocked();
                }
            }
        }
        if (ok && al.rootLength > 0) {
            String rootBin;
            if (!readChunkedBlobLocked(al.rootOffset, al.rootLength, rootBin) ||
                !hydrateOnly(rootBin, rootTree, keyring)) {
                ok = false;
            }
        }
        if (ok && al.metaLogLength > 0) {
            String mBin;
            if (!readChunkedBlobLocked(al.metaLogOffset, al.metaLogLength, mBin)) {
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
                        if (Bough* node = hydrateAlloc(nBin, keyring)) {
                            rootTree.set(p, *node);
                            delete node;
                        }
                    }
                    metaLogOps++;
                }
            }
        }

        if (ok) {
            currentAllocator = al;
            loadHnswFromBoughsLocked();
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

static String normalizeEncPath(const String &p) {
    String out = p;
    while (out.startsWith("/")) out = out.substring(1);
    return out;
}

struct UnlockedEncFrame {
    String normPath;
    String key;
    u64 salt = 0;
    u64 modifyCounter = 0;
    bool isNew = false;
};

struct EncBackup {
    Bough* parent = nullptr;
    usz childIdx = 0;
    Bough* sealedNode = nullptr;
    Bough* decryptedNode = nullptr;
    Array<String> injectedDiffKeys;
};

static void decryptBoughEncryptedRec(const Petrify* self,
                                     Bough* node,
                                     const Array<String> &kr,
                                     Set<String, Array<Petrify::StorageDiff>> &diffChains,
                                     Set<String, u64> &saltByPath,
                                     const String &normPath,
                                     Array<EncBackup> &backups) {
    if (!node || node->deleted != 0) return;
    for (usz i = 0; i < node->children.size(); ++i) {
        Bough* ch = node->children[i];
        if (!ch || ch->deleted != 0) continue;
        String chNorm = normPath.isEmpty() ? ch->path.toString() : (normPath + "/" + ch->path.toString());
        if (ch->isEncrypted()) {
            Bough* dec = nullptr;
            Set<String, Array<Petrify::StorageDiff>> localDiffs;
            String matchedKey;
            u64 salt = 0, modCtr = 0;
            if (self->openBoughEncryptedValueLocked(ch->asString(), kr, dec, localDiffs, matchedKey, salt, modCtr)) {
                dec->path = ch->path;
                dec->parent = node;
                Array<String> injected;
                for (auto it = localDiffs.begin(); it != localDiffs.end(); ++it) {
                    if (!diffChains.has(it->key)) {
                        diffChains.put(it->key, it->value);
                        injected.push(it->key);
                    }
                    saltByPath.put(it->key, salt);
                }
                saltByPath.put(chNorm, salt);
                backups.push({node, i, ch, dec, ::Move(injected)});
                node->children[i] = dec;
                ch = dec;
            } else {
                continue;
            }
        }
        decryptBoughEncryptedRec(self, ch, kr, diffChains, saltByPath, chNorm, backups);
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

static void restoreEncBackups(Bough &rootTree,
                              Set<String, Array<Petrify::StorageDiff>> &diffChains,
                              Array<EncBackup> &backups,
                              Array<Bough*> &res) {
    if (backups.isEmpty()) return;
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
        EncBackup &eb = backups[(usz)b];
        for (usz k = 0; k < eb.injectedDiffKeys.size(); ++k) {
            diffChains.remove(eb.injectedDiffKeys[k]);
        }
        if (eb.parent && eb.childIdx < eb.parent->children.size()) {
            eb.parent->children[eb.childIdx] = eb.sealedNode;
        }
        delete eb.decryptedNode;
    }
}

static bool unlockForWrite(const Petrify* self,
                           Bough &rootTree,
                           Set<String, Array<Petrify::StorageDiff>> &diffChains,
                           const String &normTarget,
                           const Array<String> &kr,
                           Array<UnlockedEncFrame> &framesOut) {
    framesOut.clear();
    String norm = normalizeEncPath(normTarget);
    if (norm.isEmpty()) return true;

    String accum;
    usz start = 0;
    while (start <= norm.size()) {
        long long slash = norm.find("/", start);
        String seg = (slash >= 0) ? norm.substring(start, (usz)slash) : norm.substring(start);
        if (!seg.isEmpty()) {
            accum = accum.isEmpty() ? seg : (accum + "/" + seg);
            Bough* cur = rootTree.findNode(Path(accum));
            if (cur && cur->isEncrypted() && cur->parent) {
                Bough* dec = nullptr;
                Set<String, Array<Petrify::StorageDiff>> localDiffs;
                String matchedKey;
                u64 salt = 0, modCtr = 0;
                if (!self->openBoughEncryptedValueLocked(cur->asString(), kr, dec, localDiffs, matchedKey, salt, modCtr)) {
                    // Re-seal any already unlocked outer frames
                    for (long long f = (long long)framesOut.size() - 1; f >= 0; --f) {
                        const UnlockedEncFrame &fr = framesOut[(usz)f];
                        Bough* n = rootTree.findNode(Path(fr.normPath));
                        if (!n || !n->parent) continue;
                        Set<String, Array<Petrify::StorageDiff>> ld;
                        Array<String> rem;
                        for (auto it = diffChains.begin(); it != diffChains.end(); ++it) {
                            if (it->key == fr.normPath || it->key.startsWith(fr.normPath + "/")) {
                                ld.put(it->key, it->value);
                                rem.push(it->key);
                            }
                        }
                        for (usz k = 0; k < rem.size(); ++k) diffChains.remove(rem[k]);
                        String ev = self->sealBoughEncryptedValueLocked(n, ld, fr.key, fr.salt, fr.modifyCounter);
                        BoughString* en = new BoughString(n->path, ev);
                        en->builtinType = (u8)Bough::BuiltinType::Encrypted;
                        en->parent = n->parent;
                        for (usz c = 0; c < n->parent->children.size(); ++c) {
                            if (n->parent->children[c] == n) { n->parent->children[c] = en; break; }
                        }
                        delete n;
                    }
                    framesOut.clear();
                    return false;
                }
                dec->path = cur->path;
                dec->parent = cur->parent;
                for (usz c = 0; c < cur->parent->children.size(); ++c) {
                    if (cur->parent->children[c] == cur) { cur->parent->children[c] = dec; break; }
                }
                delete cur;
                for (auto it = localDiffs.begin(); it != localDiffs.end(); ++it) {
                    diffChains.put(it->key, it->value);
                }
                framesOut.push({accum, matchedKey, salt, modCtr, false});
            }
        }
        if (slash < 0) break;
        start = (usz)slash + 1;
    }
    return true;
}

static void resealAfterWrite(const Petrify* self,
                             Bough &rootTree,
                             Set<String, Array<Petrify::StorageDiff>> &diffChains,
                             Array<UnlockedEncFrame> &frames) {
    for (long long f = (long long)frames.size() - 1; f >= 0; --f) {
        UnlockedEncFrame &fr = frames[(usz)f];
        Bough* node = rootTree.findNode(Path(fr.normPath));
        if (!node || !node->parent) continue;
        Set<String, Array<Petrify::StorageDiff>> localDiffs;
        Array<String> toRem;
        for (auto it = diffChains.begin(); it != diffChains.end(); ++it) {
            if (it->key == fr.normPath || it->key.startsWith(fr.normPath + "/")) {
                localDiffs.put(it->key, it->value);
                toRem.push(it->key);
            }
        }
        for (usz k = 0; k < toRem.size(); ++k) diffChains.remove(toRem[k]);
        if (!fr.isNew) fr.modifyCounter++;
        String ev = self->sealBoughEncryptedValueLocked(node, localDiffs, fr.key, fr.salt, fr.modifyCounter);
        BoughString* en = new BoughString(node->path, ev);
        en->builtinType = (u8)Bough::BuiltinType::Encrypted;
        en->parent = node->parent;
        for (usz c = 0; c < node->parent->children.size(); ++c) {
            if (node->parent->children[c] == node) { node->parent->children[c] = en; break; }
        }
        delete node;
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
                                        Array<Bough*> &out,
                                        const Array<String> &kr) {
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
            String fv;
            if (fn->type == "DiffRef") {
                String fp = fullPathOf(fn);
                ensureDiffHydratedLocked(fp);
                fv = reconstructFromDiffsLocked(fp, 0, 0, kr, true);
            } else {
                fv = fn->asString();
            }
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
        ::sort(idx.sorted.data(), idx.sorted.size(),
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
                                         usz length,
                                         const BoughExtra &ex,
                                         const Bough &request,
                                         u64 actor,
                                         const Array<String> &kr) {
    usz cursor = 0;
    String sanSel = sanitizePathWithArgs(rawSelector, ex.args, cursor);
    usz offset = (length > 0 && ex.hasPaginate) ? (length * ex.paginate) : 0;

    if (!dirExtents.isEmpty()) {
        ensurePathHydratedLocked(sanSel, kr);
    }
    Bough* base = &rootTree;

    Array<EncBackup> encBackups;
    Set<String, u64> saltByPath;
    if (!kr.isEmpty()) {
        decryptBoughEncryptedRec(this, base, kr, diffChains, saltByPath, "", encBackups);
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
            for (usz i = 0; i < request.children.size(); ++i) {
                const Bough* ch = request.children[i];
                if (!ch) continue;
                String k = ch->path.toString();
                if (k == "paginate" || k == "order" || k == "orderAsc") continue;
                extraNoLimit.addChild(ch->clone());
            }
            Array<Bough*> candidates;
            if (!tryFastIndexedQueryLocked(preFilterSan, 0, "", true, 0, candidates, kr)) {
                candidates = base->queryAll(preFilterRaw, 0, extraNoLimit, 0);
            }
            if (!candidates.isEmpty()) {
                bool wasDirty = hnsw.dirty;
                indexTensorsRec(base, hnsw);
                Set<u64, bool> allowedIds;
                Set<u64, Bough*> idToCandidate;
                for (usz i = 0; i < candidates.size(); ++i) {
                    Bough* vecNode = candidates[i]->findNode(Path(vecField));
                    if (!vecNode || !vecNode->isTensor()) continue;
                    String vp = fullPathOf(vecNode);
                    Tensor tVal = (vecNode->type == "DiffRef")
                        ? Tensor::fromBinary(reconstructFromDiffsLocked(vp, 0, 0, kr, true))
                        : vecNode->asTensor();
                    u64 hid = hnsw.pathToId.has(vp) ? *hnsw.pathToId.get(vp) : hnsw.insertOrUpdate(vp, tVal);
                    allowedIds.put(hid, true);
                    idToCandidate.put(hid, candidates[i]);
                }
                if (hnsw.dirty && !wasDirty) {
                    persistLocked(false, false);
                }
                usz kCount = (length > 0) ? (offset + length) : candidates.size();
                Array<u64> ranked = hnsw.search(queryVec, kCount, &allowedIds);
                Array<Bough*> out;
                usz start = offset < ranked.size() ? offset : ranked.size();
                usz end = (length == 0 || start + length > ranked.size()) ? ranked.size() : (start + length);
                for (usz i = start; i < end; ++i) {
                    Bough** cand = idToCandidate.get(ranked[i]);
                    if (cand && *cand) {
                        if (actor == 0 || checkBoughPermission(&rootTree, *cand, actor, PermAction::READ)) {
                            out.push(*cand);
                        }
                    }
                }
                restoreEncBackups(rootTree, diffChains, encBackups, out);
                return out;
            }
        }
    }

    if (kr.isEmpty() || !base->children.isEmpty()) {
        Array<Bough*> fastOut;
        if (tryFastIndexedQueryLocked(sanSel, length, ex.orderBy, ex.orderAsc, offset, fastOut, kr)) {
            if (actor > 0) {
                for (long long i = (long long)fastOut.size() - 1; i >= 0; --i) {
                    if (!checkBoughPermission(&rootTree, fastOut[(usz)i], actor, PermAction::READ)) {
                        fastOut.remove((usz)i);
                    }
                }
            }
            restoreEncBackups(rootTree, diffChains, encBackups, fastOut);
            return fastOut;
        }
    }

    Array<Bough*> res = base->queryAll(rawSelector, length, request, actor);
    restoreEncBackups(rootTree, diffChains, encBackups, res);
    if (!memoryTree.children.isEmpty()) {
        Array<Bough*> memRes = memoryTree.queryAll(rawSelector, length, request, actor);
        for (usz i = 0; i < memRes.size(); ++i) res.push(memRes[i]);
    }
    return res;
}

u64 Petrify::open(const String &target, const Bough &request, u64 actor) {
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    u64 hid = rootTree.open(target, request, actor);
    if (actor > 0) {
        Handle &h = rootTree.getHandle(hid);
        BoughExtra ex = parseBoughExtra(request);
        Array<String> kr = mergeKeyringsLocked(ex.keyring);
        if (!dirExtents.isEmpty()) ensurePathHydratedLocked(h.target.toString(), kr);
        if (!checkPetrifyPathPermLocked(h.target, actor, PermAction::READ, kr) &&
            !checkPetrifyPathPermLocked(h.target, actor, PermAction::WRITE, kr)) {
            rootTree.close(hid);
            return 0;
        }
    }
    return hid;
}

Array<Bough*> Petrify::queryAll(const String &selector, usz length, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    return queryLocked(selector, length, ex, request, actor, kr);
}

Array<Bough*> Petrify::queryAll(u64 handleId, usz length) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    const Bough &reqRef = h.request ? *h.request : emptyReq;
    BoughExtra ex = parseBoughExtra(reqRef);
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    return queryLocked(h.target.toString(), length, ex, reqRef, 0, kr);
}

Bough Petrify::query(const String &target, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);

    if (mounted) {
        ReadGuard rlock(rwMutex);
        usz cursor = 0;
        String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);
        String diffKey = sanTarget;
        while (diffKey.startsWith("/")) diffKey = diffKey.substring(1);
        Array<String> kr = mergeKeyringsLocked(ex.keyring);
        if (!needsHydrationLocked(sanTarget) && !offloadedDiffs.has(diffKey) && kr.isEmpty()) {
            Array<Bough*> res = rootTree.queryAll(target, 1, request, actor);
            if (!res.isEmpty() && res[0]) {
                Bough* node = res[0];
                if (node->type == "DiffRef") {
                    String fp = fullPathOf(node);
                    if (diffChains.has(fp)) {
                        String content = reconstructFromDiffsLocked(fp, 0, 0, kr, true);
                        BoughString out(node->path, content);
                        return out;
                    }
                } else if (node->isCommit()) {
                    String fullBin = Bough::resolveCommitBinary(node);
                    BoughString out(node->path, fullBin);
                    out.type = "Commit";
                    return out;
                } else {
                    Bough* cloned = node->clone();
                    Bough out = ::Move(*cloned);
                    delete cloned;
                    return out;
                }
            } else {
                return rootTree.query(target, request, actor);
            }
        }
    }

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    Array<Bough*> res = queryLocked(target, 1, ex, request, actor, kr);
    if (res.isEmpty() || !res[0]) return Bough();

    Bough* node = res[0];
    if (node->type == "DiffRef") {
        String fp = fullPathOf(node);
        ensureDiffHydratedLocked(fp);
        if (diffChains.has(fp)) {
            String content = reconstructFromDiffsLocked(fp, 0, 0, kr, true);
            if (node->isTensor()) {
                return BoughTensor(node->path, Tensor::fromBinary(content));
            }
            BoughString out(node->path, content);
            return out;
        }
    }
    if (node->isCommit()) {
        String fullBin = Bough::resolveCommitBinary(node);
        BoughString out(node->path, fullBin);
        out.type = "Commit";
        return out;
    }
    Bough* cloned = node->clone();
    Bough out = ::Move(*cloned);
    delete cloned;
    return out;
}

Bough Petrify::query(u64 handleId) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    return query(h.target.toString(), h.request ? *h.request : emptyReq, 0);
}

bool Petrify::has(const String &target, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    if (mounted) {
        ReadGuard rlock(rwMutex);
        usz cursor = 0;
        String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);
        Array<String> kr = mergeKeyringsLocked(ex.keyring);
        if (!needsHydrationLocked(sanTarget) && kr.isEmpty()) {
            return rootTree.has(target, request, actor);
        }
    }
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    Array<Bough*> res = queryLocked(target, 1, ex, request, actor, kr);
    return !res.isEmpty() && res[0] != nullptr;
}

bool Petrify::has(u64 handleId) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    return has(h.target.toString(), h.request ? *h.request : emptyReq, 0);
}

static String normalizeDiffKey(const String &p) {
    String out = p;
    while (out.startsWith("/")) out = out.substring(1);
    return out;
}

void Petrify::hydratePermNodesLocked(const Path &targetPath,
                                     const Array<String> &kr,
                                     Array<SavedPermNode> &savedOut) const {
    auto hydratePermsOn = [&](Bough* dir) {
        if (!dir) return;
        for (usz i = 0; i < dir->children.size(); ++i) {
            Bough* ch = dir->children[i];
            if (!ch || ch->deleted != 0) continue;
            if (ch->type == "DiffRef" && ch->path.toString().startsWith("::")) {
                String fp = fullPathOf(ch);
                const_cast<Petrify*>(this)->ensureDiffHydratedLocked(fp);
                String val = reconstructFromDiffsLocked(fp, 0, 0, kr, true);
                if (BoughString* bs = dynamic_cast<BoughString*>(ch)) {
                    savedOut.push({ch, bs->value});
                    bs->value = val;
                }
            }
        }
    };
    Bough* cur = const_cast<Bough*>(&rootTree);
    hydratePermsOn(cur);
    usz startIdx = targetPath.isRoot() ? 1 : 0;
    for (usz i = startIdx; i < targetPath.size() && cur; ++i) {
        cur = cur->findNode(Path(unescapePathSegment(targetPath[i])));
        hydratePermsOn(cur);
    }
}

void Petrify::restorePermNodesLocked(const Array<SavedPermNode> &saved) {
    for (usz i = 0; i < saved.size(); ++i) {
        if (BoughString* bs = dynamic_cast<BoughString*>(saved[i].node)) bs->value = saved[i].oldRaw;
    }
}

bool Petrify::checkPetrifyPathPermLocked(const Path &targetPath,
                                         u64 actor,
                                         PermAction action,
                                         const Array<String> &kr) const {
    if (actor == 0) return true;
    Array<SavedPermNode> saved;
    hydratePermNodesLocked(targetPath, kr, saved);
    bool ok = checkBoughPathPermission(&rootTree, targetPath, actor, action);
    restorePermNodesLocked(saved);
    return ok;
}

String Petrify::readStringLocked(u64 handleId,
                                 const String &sanTarget,
                                 u64 offset,
                                 u64 length,
                                 const BoughExtra &ex,
                                 const Bough &request,
                                 u64 actor,
                                 const Array<String> &kr) {
    (void)ex;
    Path baseP(sanTarget);
    if (handleId != 0) {
        Handle &h = rootTree.getHandle(handleId);
        if (!rootTree.handlers.isEmpty()) {
            Harmony::Packet pkt;
            pkt.handle = handleId;
            pkt.intent = Bough::Intents::READ;
            pkt.offset = offset;
            pkt.length = length;
            h.setOut(new BoughString());
            if (rootTree.dispatchHandlers(handleId, pkt)) {
                if (!h.out) return String();
                if (h.out->builtinType == (u8)Bough::BuiltinType::String) {
                    return ((BoughString*)h.out)->value;
                }
                return h.out->asString();
            }
        }
        if (!h.target.isEmpty()) baseP = h.target;
    }
    String baseTarget = baseP.toString();
    if (!dirExtents.isEmpty()) ensurePathHydratedLocked(baseTarget, kr);
    if (actor > 0 && !checkPetrifyPathPermLocked(baseP, actor, PermAction::READ, kr)) {
        return String();
    }
    String diffKey = normalizeDiffKey(baseTarget);
    ensureDiffHydratedLocked(diffKey);

    Array<EncBackup> encBackups;
    Set<String, u64> saltByPath;
    if (!kr.isEmpty()) {
        decryptBoughEncryptedRec(this, &rootTree, kr, diffChains, saltByPath, "", encBackups);
    }

    auto readDiffStr = [&](const String &dk) -> String {
        u64 s = saltByPath.has(dk) ? *saltByPath.get(dk) : 0;
        if (offset == 0 && length == 0) return reconstructFromDiffsLocked(dk, 0, 0, kr, true, nullptr, s);
        return reconstructFromDiffsLocked(dk, (usz)offset, (usz)length, kr, false, nullptr, s);
    };

    auto sliceStr = [&](const String &val) -> String {
        if (offset == 0 && length == 0) return val;
        usz from = (usz)offset;
        if (from >= val.size()) return String();
        if (length > 0) {
            usz to = from + (usz)length;
            if (to > val.size()) to = val.size();
            return val.substring(from, to);
        }
        return val.substring(from);
    };

    String outStr;
    if (diffChains.has(diffKey)) {
        outStr = readDiffStr(diffKey);
        Array<Bough*> dummy;
        restoreEncBackups(rootTree, diffChains, encBackups, dummy);
        return outStr;
    }

    Array<Bough*> res = rootTree.queryAll(baseTarget, 1, request, 0);
    if (res.isEmpty() && !memoryTree.children.isEmpty()) {
        res = memoryTree.queryAll(baseTarget, 1, request, 0);
    }
    if (!res.isEmpty() && res[0] && res[0]->deleted == 0) {
        if (res[0]->type == "DiffRef") {
            String fp = fullPathOf(res[0]);
            ensureDiffHydratedLocked(fp);
            if (diffChains.has(fp)) {
                outStr = readDiffStr(fp);
            }
        } else if (!res[0]->isEncrypted()) {
            outStr = sliceStr(res[0]->asString());
        }
    }
    Array<Bough*> dummy;
    restoreEncBackups(rootTree, diffChains, encBackups, dummy);
    return outStr;
}

Tensor Petrify::readTensorLocked(u64 handleId,
                                 const String &sanTarget,
                                 u64 offset,
                                 u64 length,
                                 const BoughExtra &ex,
                                 const Bough &request,
                                 u64 actor,
                                 const Array<String> &kr) {
    (void)ex;
    Path baseP(sanTarget);
    if (handleId != 0) {
        Handle &h = rootTree.getHandle(handleId);
        if (!rootTree.handlers.isEmpty()) {
            Harmony::Packet pkt;
            pkt.handle = handleId;
            pkt.intent = Bough::Intents::GET;
            pkt.offset = offset;
            pkt.length = length;
            h.setOut(nullptr);
            if (rootTree.dispatchHandlers(handleId, pkt)) {
                return h.out ? h.out->asTensor() : Tensor();
            }
        }
        if (!h.target.isEmpty()) baseP = h.target;
    }
    if (!dirExtents.isEmpty()) ensurePathHydratedLocked(baseP.toString(), kr);
    if (actor > 0 && !checkPetrifyPathPermLocked(baseP, actor, PermAction::READ, kr)) {
        return Tensor();
    }

    Array<EncBackup> encBackups;
    Set<String, u64> saltByPath;
    if (!kr.isEmpty()) {
        decryptBoughEncryptedRec(this, &rootTree, kr, diffChains, saltByPath, "", encBackups);
    }

    Array<Bough*> res = rootTree.queryAll(baseP.toString(), 1, request, 0);
    if (res.isEmpty() || !res[0] || res[0]->deleted != 0) {
        Array<Bough*> dummy;
        restoreEncBackups(rootTree, diffChains, encBackups, dummy);
        return Tensor();
    }

    Tensor val;
    if (res[0]->type == "DiffRef") {
        String fp = fullPathOf(res[0]);
        ensureDiffHydratedLocked(fp);
        u64 s = saltByPath.has(fp) ? *saltByPath.get(fp) : 0;
        val = Tensor::fromBinary(reconstructFromDiffsLocked(fp, 0, 0, kr, true, nullptr, s));
    } else {
        val = res[0]->asTensor();
    }
    Array<Bough*> dummy;
    restoreEncBackups(rootTree, diffChains, encBackups, dummy);

    if (offset == 0 && length == 0) return val;
    Tensor out;
    usz from = (usz)offset;
    if (from >= val.size()) return out;
    usz to = (length > 0) ? (from + (usz)length) : val.size();
    if (to > val.size()) to = val.size();
    for (usz i = from; i < to; ++i) out.push(val[i]);
    return out;
}

Bough* Petrify::readNodeLocked(u64 handleId,
                                     const String &sanTarget,
                                     const BoughExtra &ex,
                                     const Bough &request,
                                     u64 actor,
                                     const Array<String> &kr) {
    if (handleId != 0 && !rootTree.handlers.isEmpty()) {
        Handle &h = rootTree.getHandle(handleId);
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.intent = Bough::Intents::GET;
        h.setOut(nullptr);
        if (rootTree.dispatchHandlers(handleId, pkt)) {
            Bough* cloned = h.out ? h.out->clone() : new Bough();
            rootTree._tempHandlerNodes.push(cloned);
            return cloned;
        }
    }
    Array<Bough*> res = queryLocked(sanTarget, 1, ex, request, actor, kr);
    return res.isEmpty() ? nullptr : res[0];
}

// -----------------------------------------------------------------------------
// Mutation API
// -----------------------------------------------------------------------------

static String resolveConcreteTarget(Bough &rootTree, const String &baseTarget, const Bough &request) {
    Array<Bough*> matches = rootTree.queryAll(baseTarget, 1, request, 0);
    if (!matches.isEmpty() && matches[0]) {
        String fp = fullPathOf(matches[0]);
        if (!fp.isEmpty()) return fp;
    }
    return baseTarget;
}

bool Petrify::writeStringLocked(u64 handleId,
                                const String &sanTarget,
                                const String &contentIn,
                                u64 offsetIn,
                                u64 lengthIn,
                                const BoughExtra &ex,
                                const Bough &request,
                                u64 actor) {
    Handle &h = rootTree.getHandle(handleId);
    String content = contentIn;
    if (!rootTree.handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.intent = Bough::Intents::WRITE;
        pkt.offset = offsetIn;
        pkt.length = lengthIn;
        pkt.payload = content;
        h.setOut(nullptr);
        if (rootTree.dispatchHandlers(handleId, pkt)) {
            return true;
        }
        if (h.out && h.out->builtinType == (u8)Bough::BuiltinType::String) {
            content = ((BoughString*)h.out)->value;
        }
    }

    Path baseP = h.target.isEmpty() ? Path(sanTarget) : h.target;
    String baseTarget = baseP.toString();

    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(baseTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, baseTarget, kr, encFrames)) {
        return false;
    }

    String resolvedTarget = resolveConcreteTarget(rootTree, baseTarget, request);
    if (actor > 0 && !checkPetrifyPathPermLocked(Path(resolvedTarget), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }
    String diffKey = normalizeDiffKey(resolvedTarget);
    ensureDiffHydratedLocked(diffKey);

    bool isSliced = (offsetIn > 0 || lengthIn > 0);
    usz offset = (usz)offsetIn;
    usz intendedLen = (lengthIn > 0) ? (usz)lengthIn : content.size();

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);

    if ((isNew || !existing->isEncrypted()) && !ex.encryptKey.isEmpty()) {
        u64 newSalt = randomNumber<u64>();
        if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
        encFrames.push({diffKey, ex.encryptKey, newSalt, 0, true});
    }

    String effKey;
    u64 effSalt = 0;
    if (!encFrames.isEmpty()) {
        effKey = encFrames[encFrames.size() - 1].key;
        effSalt = encFrames[encFrames.size() - 1].salt;
    }

    if (!isSliced) {
        Bough cleanExtra;
        bool handled = false;
        Array<SavedPermNode> savedPerms;
        hydratePermNodesLocked(Path(resolvedTarget), kr, savedPerms);
        Bough* res = rootTree.writeNode<String>(resolvedTarget, String(), 0, 0, cleanExtra, 0, &handled, false);
        restorePermNodesLocked(savedPerms);
        if (handled) {
            resealAfterWrite(this, rootTree, diffChains, encFrames);
            return true;
        }
        if (!res) {
            resealAfterWrite(this, rootTree, diffChains, encFrames);
            return false;
        }
        if (Array<StorageDiff>* chain = diffChains.get(diffKey)) {
            for (usz i = 0; i < chain->size(); ++i) releaseRegionAtLocked((*chain)[i].regionPos);
            diffChains.remove(diffKey);
            if (encFrames.isEmpty()) appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, diffKey);
        }
        recordDiffLocked(diffKey, content, 0, content.size(), effKey, effSalt);
        res->type = "DiffRef";
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        if (encFrames.isEmpty()) {
            appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
        } else {
            appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
        }
        onMutatedLocked(resolvedTarget, true);
        return true;
    }

    // Sliced write via DiffRef
    bool wasDiffBacked = diffChains.has(diffKey);
    if (!wasDiffBacked && existing && !existing->asString().isEmpty()) {
        String oldVal = existing->asString();
        recordDiffLocked(diffKey, oldVal, 0, oldVal.size(), effKey, effSalt);
        wasDiffBacked = true;
    }
    String chunk = (intendedLen == 0 || intendedLen >= content.size()) ? content : content.substring(0, intendedLen);
    if (chunk.isEmpty() && intendedLen == 0) {
        truncateDiffLocked(diffKey, offset);
        Bough* res = rootTree.findNode(Path(resolvedTarget));
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        onMutatedLocked(resolvedTarget, false);
        return res != nullptr;
    }

    recordDiffLocked(diffKey, chunk, offset, intendedLen, effKey, effSalt);
    Bough cleanExtra;
    bool handled = false;
    Bough* res = rootTree.writeNode<String>(resolvedTarget, String(), 0, 0, cleanExtra, 0, &handled, false);
    if (handled) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return true;
    }
    if (res) res->type = "DiffRef";
    resealAfterWrite(this, rootTree, diffChains, encFrames);
    if (!wasDiffBacked || !encFrames.isEmpty()) {
        if (encFrames.isEmpty()) {
            appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
        } else {
            appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
        }
    }
    onMutatedLocked(resolvedTarget, !wasDiffBacked || !encFrames.isEmpty());
    return res != nullptr;
}

bool Petrify::writeTensorLocked(u64 handleId,
                                const String &sanTarget,
                                const Tensor &val,
                                u64 offsetIn,
                                u64 lengthIn,
                                const BoughExtra &ex,
                                const Bough &request,
                                u64 actor) {
    Path baseP(sanTarget);
    if (handleId != 0) {
        Handle &h = rootTree.getHandle(handleId);
        if (!rootTree.handlers.isEmpty()) {
            Harmony::Packet pkt;
            pkt.handle = handleId;
            pkt.intent = Bough::Intents::SET;
            pkt.offset = offsetIn;
            pkt.length = lengthIn;
            pkt.payload = val.toBinary();
            h.setOut(new BoughTensor(Path("result"), val));
            if (rootTree.dispatchHandlers(handleId, pkt)) {
                return true;
            }
        }
        if (!h.target.isEmpty()) baseP = h.target;
    }
    String baseTarget = baseP.toString();

    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(baseTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, baseTarget, kr, encFrames)) {
        return false;
    }

    String resolvedTarget = resolveConcreteTarget(rootTree, baseTarget, request);
    if (actor > 0 && !checkPetrifyPathPermLocked(Path(resolvedTarget), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }

    String diffKey = normalizeDiffKey(resolvedTarget);
    ensureDiffHydratedLocked(diffKey);

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);
    if ((isNew || !existing->isEncrypted()) && !ex.encryptKey.isEmpty()) {
        u64 newSalt = randomNumber<u64>();
        if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
        encFrames.push({diffKey, ex.encryptKey, newSalt, 0, true});
    }

    String effKey;
    u64 effSalt = 0;
    if (!encFrames.isEmpty()) {
        effKey = encFrames[encFrames.size() - 1].key;
        effSalt = encFrames[encFrames.size() - 1].salt;
    }

    Tensor finalVal = val;
    if (offsetIn > 0 || lengthIn > 0) {
        Tensor buf;
        if (existing && existing->type == "DiffRef") {
            buf = Tensor::fromBinary(reconstructFromDiffsLocked(diffKey, 0, 0, kr, true, nullptr, effSalt));
        } else if (existing) {
            buf = existing->asTensor();
        }
        usz offset = (usz)offsetIn;
        usz intendedLen = (lengthIn > 0) ? (usz)lengthIn : val.size();
        usz writeLen = (intendedLen < val.size()) ? intendedLen : val.size();
        usz needed = offset + writeLen;
        while (buf.size() < needed) buf.push(0.0f);
        for (usz i = 0; i < writeLen; ++i) buf[offset + i] = val[i];
        finalVal = buf;
    }

    if (Array<StorageDiff>* chain = diffChains.get(diffKey)) {
        for (usz i = 0; i < chain->size(); ++i) releaseRegionAtLocked((*chain)[i].regionPos);
        diffChains.remove(diffKey);
        if (encFrames.isEmpty()) appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, diffKey);
    }
    String tBin = finalVal.toBinary();
    recordDiffLocked(diffKey, tBin, 0, tBin.size(), effKey, effSalt);

    BoughString marker(Path(resolvedTarget), String(""));
    marker.builtinType = (u8)Bough::BuiltinType::Tensor;
    marker.type = "DiffRef";
    Bough cleanExtra;
    bool handled = false;
    Bough* res = rootTree.setNode(resolvedTarget, marker, cleanExtra, 0, &handled, false);
    if (handled) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return true;
    }
    if (!res) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }
    if (encFrames.isEmpty()) {
        hnsw.insertOrUpdate(diffKey, finalVal);
    }
    resealAfterWrite(this, rootTree, diffChains, encFrames);
    if (encFrames.isEmpty()) {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
    } else {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
    }
    onMutatedLocked(resolvedTarget);
    return true;
}

bool Petrify::writeNodeLocked(u64 handleId,
                              const String &sanTargetIn,
                              Bough* newNode,
                              const BoughExtra &ex,
                              const Bough &request,
                              u64 actor,
                              bool isTensorVal) {
    Handle &h = rootTree.getHandle(handleId);
    if (!rootTree.handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.intent = Bough::Intents::SET;
        pkt.payload = newNode ? newNode->toBinary() : String();
        h.setOut(newNode ? newNode->clone() : new Bough());
        if (rootTree.dispatchHandlers(handleId, pkt)) {
            delete newNode;
            return true;
        }
        if (h.out) {
            delete newNode;
            newNode = h.out->clone();
        }
    }
    String sanTarget = h.target.isEmpty() ? sanTargetIn : h.target.toString();

    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, sanTarget, kr, encFrames)) {
        delete newNode;
        return false;
    }

    String resolvedTarget = resolveConcreteTarget(rootTree, sanTarget, request);
    if (actor > 0 && !checkPetrifyPathPermLocked(Path(resolvedTarget), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        delete newNode;
        return false;
    }

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);
    String normTarget = normalizeEncPath(resolvedTarget);
    if ((isNew || !existing->isEncrypted()) && !ex.encryptKey.isEmpty()) {
        u64 newSalt = randomNumber<u64>();
        if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
        encFrames.push({normTarget, ex.encryptKey, newSalt, 0, true});
    }

    Bough cleanExtra;
    bool handled = false;
    Array<SavedPermNode> savedPerms;
    hydratePermNodesLocked(Path(resolvedTarget), kr, savedPerms);
    Bough* res = rootTree.setNode(resolvedTarget, *newNode, cleanExtra, 0, &handled, false);
    restorePermNodesLocked(savedPerms);
    delete newNode;
    if (handled) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return true;
    }
    if (!res) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }
    if (isTensorVal && encFrames.isEmpty()) {
        hnsw.insertOrUpdate(normalizeDiffKey(resolvedTarget), res->asTensor());
    }
    resealAfterWrite(this, rootTree, diffChains, encFrames);
    if (encFrames.isEmpty()) {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
    } else {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
    }
    onMutatedLocked(resolvedTarget);
    return true;
}

bool Petrify::set(const String &target, const Bough &bough, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Bough *handlerOutCopy = nullptr;
    struct OutGuard {
        Bough *p = nullptr;
        ~OutGuard() { delete p; }
    } outGuard;

    u64 hid = rootTree.open(sanTarget, request, actor);
    if (!rootTree.handlers.isEmpty()) {
        Handle &h = rootTree.getHandle(hid);
        Harmony::Packet pkt;
        pkt.handle = hid;
        pkt.intent = Bough::Intents::SET;
        pkt.payload = bough.toBinary();
        h.setOut(bough.clone());
        if (rootTree.dispatchHandlers(hid, pkt)) {
            rootTree.close(hid);
            return true;
        }
        if (h.out) {
            handlerOutCopy = h.out->clone();
            outGuard.p = handlerOutCopy;
        }
        sanTarget = h.target.toString();
    }
    rootTree.close(hid);
    const Bough &effectiveBough = handlerOutCopy ? *handlerOutCopy : bough;

    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, sanTarget, kr, encFrames)) {
        return false;
    }

    String resolvedTarget = resolveConcreteTarget(rootTree, sanTarget, request);
    if (actor > 0 && !checkPetrifyPathPermLocked(Path(resolvedTarget), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }

    Bough* existing = rootTree.findNode(Path(resolvedTarget));
    bool isNew = (existing == nullptr);
    String normTarget = normalizeEncPath(resolvedTarget);
    if ((isNew || !existing->isEncrypted()) && !ex.encryptKey.isEmpty()) {
        u64 newSalt = randomNumber<u64>();
        if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
        encFrames.push({normTarget, ex.encryptKey, newSalt, 0, true});
    }

    Bough cleanExtra;
    bool handled = false;
    Array<SavedPermNode> savedPerms;
    hydratePermNodesLocked(Path(resolvedTarget), kr, savedPerms);
    Bough* res = rootTree.setNode(resolvedTarget, effectiveBough, cleanExtra, 0, &handled, false);
    restorePermNodesLocked(savedPerms);
    if (handled) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return true;
    }
    if (!res) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }
    resealAfterWrite(this, rootTree, diffChains, encFrames);
    if (encFrames.isEmpty()) {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, resolvedTarget, res);
    } else {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
    }
    onMutatedLocked(resolvedTarget);
    return true;
}

bool Petrify::set(const String &target, Bough *bough, const Bough &request, u64 actor) {
    u64 hid = open(target, request, actor);
    Handle &h = rootTree.getHandle(hid);
    h.setOut(bough);
    bool ok = set(hid);
    close(hid);
    return ok;
}

bool Petrify::set(u64 handleId) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    const Bough &reqRef = h.request ? *h.request : emptyReq;
    if (!rootTree.handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.intent = Bough::Intents::SET;
        if (h.out) pkt.payload = h.out->toBinary();
        if (rootTree.dispatchHandlers(handleId, pkt)) {
            return true;
        }
    }
    if (!h.out) return false;
    Bough* cloned = h.out->clone();
    bool ok = set(h.target.toString(), *cloned, reqRef, h.actor);
    delete cloned;
    return ok;
}

bool Petrify::set(u64 handleId, Bough *bough) {
    Handle &h = rootTree.getHandle(handleId);
    h.setOut(bough);
    return set(handleId);
}

bool Petrify::set(u64 handleId, const Bough &bough) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    return set(h.target.toString(), bough, h.request ? *h.request : emptyReq, 0);
}

String Petrify::read(const String &target, u64 offset, u64 length, const Bough &request, u64 actor) {
    return read<String>(target, offset, length, request, actor);
}

String Petrify::read(u64 handleId, u64 offset, u64 length) {
    return read<String>(handleId, offset, length);
}

Bough* Petrify::get(const String &target, const Bough &request, u64 actor) {
    u64 hid = open(target, request, actor);
    Bough* res = get(hid);
    Handle &h = rootTree.getHandle(hid);
    if (res && res == h.out) {
        h.out = nullptr;
    }
    close(hid);
    return res;
}

Bough* Petrify::get(u64 handleId) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    const Bough &reqRef = h.request ? *h.request : emptyReq;
    BoughExtra ex = parseBoughExtra(reqRef);
    String sanTarget = h.target.toString();

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    Bough* node = readNodeLocked(handleId, sanTarget, ex, reqRef, h.actor, kr);
    h.setOut(node ? node->clone() : nullptr);
    return h.out;
}

bool Petrify::write(const String &target, const String &payload, u64 offset, u64 length, const Bough &request, u64 actor) {
    return write<String>(target, payload, offset, length, request, actor);
}

bool Petrify::write(u64 handleId, const String &payload, u64 offset, u64 length) {
    return write<String>(handleId, payload, offset, length);
}

bool Petrify::append(const String &target, const String &payload, const Bough &request, u64 actor) {
    u64 hid = open(target, request, actor);
    bool ok = append(hid, payload);
    close(hid);
    return ok;
}

bool Petrify::append(u64 handleId, const String &payload) {
    Handle &h = rootTree.getHandle(handleId);
    if (!rootTree.handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.intent = Bough::Intents::APPEND;
        pkt.payload = payload;
        h.setOut(nullptr);
        if (rootTree.dispatchHandlers(handleId, pkt)) {
            return true;
        }
    }
    String cur = read(handleId);
    cur += payload;
    return write(handleId, cur);
}

Bough* Petrify::push(const String &target, const Bough &bough, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, sanTarget, kr, encFrames)) {
        return nullptr;
    }

    if (actor > 0 && !checkPetrifyPathPermLocked(Path(sanTarget), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return nullptr;
    }

    Bough cleanExtra;
    Array<SavedPermNode> savedPerms;
    hydratePermNodesLocked(Path(sanTarget), kr, savedPerms);
    Bough* res = rootTree.push(sanTarget, bough, cleanExtra, 0);
    restorePermNodesLocked(savedPerms);
    if (!res) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return nullptr;
    }
    if (!ex.encryptKey.isEmpty()) {
        String pushedNorm = normalizeEncPath(fullPathOf(res));
        if (!pushedNorm.isEmpty()) {
            u64 newSalt = randomNumber<u64>();
            if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
            encFrames.push({pushedNorm, ex.encryptKey, newSalt, 0, true});
        }
    }
    Bough* retPtr = res;
    if (!encFrames.isEmpty()) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
        retPtr = rootTree.findNode(Path(encFrames[0].normPath));
    } else {
        appendMetaDeltaLocked((u8)MetaOpKind::PUSH_NODE, sanTarget, res);
    }
    onMutatedLocked(sanTarget);
    return retPtr;
}

Bough* Petrify::push(u64 handleId, const Bough &bough) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    return push(h.target.toString(), bough, h.request ? *h.request : emptyReq, 0);
}

bool Petrify::remove(const String &target, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    bool softDelete = ex.hasSoft ? ex.softDelete : true;
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, sanTarget, kr, encFrames)) {
        return false;
    }

    if (actor > 0 && !checkPetrifyPathPermLocked(Path(sanTarget), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return false;
    }
    String diffKey = normalizeDiffKey(sanTarget);
    ensureDiffHydratedLocked(diffKey);

    Bough remExtra = request;
    if (!ex.hasSoft) remExtra.addChild(new BoughBit(Path("soft"), softDelete));
    bool ok = rootTree.remove(target, remExtra, 0);
    if (ok) {
        if (Array<StorageDiff>* chain = diffChains.get(diffKey)) {
            for (usz i = 0; i < chain->size(); ++i) {
                releaseRegionAtLocked((*chain)[i].regionPos);
            }
            diffChains.remove(diffKey);
            if (encFrames.isEmpty()) appendAllocDeltaLocked((u8)AllocOpKind::DIFF_CLEAR, 0, 0, 0, diffKey);
        }
        hnsw.removePath(diffKey);
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        if (encFrames.isEmpty()) {
            appendMetaDeltaLocked((u8)MetaOpKind::REMOVE_PATH, sanTarget, nullptr);
        } else {
            appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
        }
        onMutatedLocked(sanTarget);
    } else {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
    }
    return ok;
}

bool Petrify::remove(u64 handleId) {
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    return remove(h.target.toString(), h.request ? *h.request : emptyReq, 0);
}

BoughString* Petrify::link(const String &path, const String &target, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanPath = sanitizePathWithArgs(path, ex.args, cursor);
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanPath, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, sanPath, kr, encFrames)) {
        return nullptr;
    }

    if (actor > 0 && !checkPetrifyPathPermLocked(Path(sanPath), actor, PermAction::WRITE, kr)) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return nullptr;
    }

    Bough cleanExtra;
    BoughString* res = rootTree.link(sanPath, sanTarget, cleanExtra, 0);
    if (!ex.encryptKey.isEmpty()) {
        String normP = normalizeEncPath(sanPath);
        u64 newSalt = randomNumber<u64>();
        if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
        encFrames.push({normP, ex.encryptKey, newSalt, 0, true});
    }
    resealAfterWrite(this, rootTree, diffChains, encFrames);
    if (encFrames.isEmpty()) {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, sanPath, res);
    } else {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
    }
    onMutatedLocked(sanPath);
    return res;
}

BoughString* Petrify::commit(const String &path, const String &target, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanPath = sanitizePathWithArgs(path, ex.args, cursor);
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ensurePathHydratedLocked(sanTarget, kr);

    Array<UnlockedEncFrame> encFrames;
    if (!unlockForWrite(this, rootTree, diffChains, sanPath, kr, encFrames)) {
        return nullptr;
    }

    if (actor > 0 &&
        (!checkPetrifyPathPermLocked(Path(sanPath), actor, PermAction::WRITE, kr) ||
         !checkPetrifyPathPermLocked(Path(sanTarget), actor, PermAction::READ, kr))) {
        resealAfterWrite(this, rootTree, diffChains, encFrames);
        return nullptr;
    }

    Bough cleanExtra;
    BoughString* res = rootTree.commit(sanPath, sanTarget, cleanExtra, 0);
    if (!ex.encryptKey.isEmpty()) {
        String normP = normalizeEncPath(sanPath);
        u64 newSalt = randomNumber<u64>();
        if (newSalt == 0) newSalt = 0x9E3779B97F4A7C15ULL;
        encFrames.push({normP, ex.encryptKey, newSalt, 0, true});
    }
    resealAfterWrite(this, rootTree, diffChains, encFrames);
    if (encFrames.isEmpty()) {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, sanPath, res);
    } else {
        appendMetaDeltaLocked((u8)MetaOpKind::SET_NODE, encFrames[0].normPath, rootTree.findNode(Path(encFrames[0].normPath)));
    }
    onMutatedLocked(sanPath);
    return res;
}

// -----------------------------------------------------------------------------
// Volatile Writes & Dynamic Handlers
// -----------------------------------------------------------------------------

Bough* Petrify::memoryWrite(const String &target, const String &content, usz offset, usz intendedLength) {
    WriteGuard lock(rwMutex);
    return memoryTree.writeNode<String>(target, content, offset, intendedLength);
}

void Petrify::handle(const String &path, Harmony::Handler fn, const Bough &request) {
    WriteGuard lock(rwMutex);
    rootTree.handle(path, fn, request);
}

} // namespace Record
