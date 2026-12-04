/**
 * @file Bough.hpp
 * @brief Hierarchical Bough tree data structure with BoughBit, BoughNumber,
 *        BoughString, BoughTensor value subclasses, selector queries, lazy HNSW,
 *        Link/Commit, and dynamic handlers.
 */

#ifndef KSEE_BOUGH_HPP
#define KSEE_BOUGH_HPP

#include "Ksee.hpp"
#include "Array.hpp"
#include "String.hpp"
#include "Path.hpp"
#include "Map.hpp"
#include "Func.hpp"
#include "Tensor.hpp"
#include <string.h>

namespace Ksee {

// -----------------------------------------------------------------------------
// Semantic String Subtypes (Link, Commit)
// -----------------------------------------------------------------------------

class Link : public String {
public:
    using String::String;
    Link() : String() {}
    Link(const String &s) : String(s) {}
    Link(String &&s) noexcept : String(Ksee::Move(s)) {}
    Link(const char *s) : String(s) {}
    Link& operator=(const String &s) { String::operator=(s); return *this; }
    Link& operator=(String &&s) noexcept { String::operator=(Ksee::Move(s)); return *this; }
    Link& operator=(const char *s) { String::operator=(s); return *this; }
    bool operator==(const char *other) const { return String::operator==(other); }
    bool operator==(const String &other) const { return String::operator==(other); }
};

class Commit : public String {
public:
    using String::String;
    Commit() : String() {}
    Commit(const String &s) : String(s) {}
    Commit(String &&s) noexcept : String(Ksee::Move(s)) {}
    Commit(const char *s) : String(s) {}
    Commit& operator=(const String &s) { String::operator=(s); return *this; }
    Commit& operator=(String &&s) noexcept { String::operator=(Ksee::Move(s)); return *this; }
    Commit& operator=(const char *s) { String::operator=(s); return *this; }
    bool operator==(const char *other) const { return String::operator==(other); }
    bool operator==(const String &other) const { return String::operator==(other); }
};

// -----------------------------------------------------------------------------
// Bough Base Class (Null, Array, Custom — children only, no scalar value)
// -----------------------------------------------------------------------------

class BoughBit;
class BoughNumber;
class BoughString;
class BoughTensor;
class BoughProxy;

class Bough {
public:
    enum class BuiltinType : u8 {
        Null = 0,
        Object = 1,
        Array = 2,
        Bit = 3,
        Number = 4,
        String = 5,
        Tensor = 6,
        Link = 7,
        Commit = 8,
        Comment = 9
    };

    Path path;
    u8 builtinType = (u8)BuiltinType::Null;
    String type;
    String rawValue;
    Bough* parent = nullptr;
    Array<Bough*> children;
    u64 deleted = 0; // epochMillis(); 0 = live, >0 = soft-deleted

    // Optional per-bough encryption key (empty = plaintext)
    String encryptionKey;

    // Dynamic read & set middleware handlers
    struct BoughGetHandler {
        Path pattern;
        Func<bool(Path&, Bough&, Bough&)> fn;
    };
    struct BoughSetHandler {
        Path pattern;
        Func<bool(Path&, Bough&, Bough&)> fn;
    };
    Array<BoughGetHandler> boughGetHandlers;
    Array<BoughSetHandler> boughSetHandlers;
    mutable Array<Bough*> _tempHandlerNodes;
    mutable Array<Bough*> _commitTreeNodes;
    mutable Map<const Bough*, Bough*> _commitTreeCache;

    void handleBoughGet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state = Bough());
    void handleBoughSet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state = Bough());

    Bough();
    explicit Bough(const Path &p);
    explicit Bough(const String &p);
    explicit Bough(const char *p);

    virtual ~Bough();

    Bough(const Bough &other);
    Bough(Bough &&other) noexcept;
    Bough& operator=(const Bough &other);
    Bough& operator=(Bough &&other) noexcept;

    virtual bool isNull() const;
    virtual bool hasValue() const;
    virtual Bough* clone() const;

    virtual String asString() const;
    virtual bool asBool() const;
    virtual Number asNumber() const;
    virtual i64 asInt() const;
    virtual u64 asUint() const;
    virtual Tensor asTensor() const;

    template <typename ValT>
    ValT as() const;

    // Builtin type checks (based strictly on builtinType, not user type string)
    bool isObject() const { return builtinType == (u8)BuiltinType::Object; }
    bool isArray() const { return builtinType == (u8)BuiltinType::Array; }
    bool isNumber() const { return builtinType == (u8)BuiltinType::Number; }
    bool isString() const {
        return builtinType == (u8)BuiltinType::String || builtinType == (u8)BuiltinType::Link ||
               builtinType == (u8)BuiltinType::Commit;
    }
    bool isBit() const { return builtinType == (u8)BuiltinType::Bit; }
    bool isBool() const { return isBit(); }
    bool isTensor() const { return builtinType == (u8)BuiltinType::Tensor; }
    bool isComment() const { return builtinType == (u8)BuiltinType::Comment; }
    bool isLink() const { return builtinType == (u8)BuiltinType::Link; }
    bool isCommit() const { return builtinType == (u8)BuiltinType::Commit; }

    static String builtinTypeName(u8 bt);

    void setArray(bool isArr) {
        if (isArr) builtinType = (u8)BuiltinType::Array;
        else if (builtinType == (u8)BuiltinType::Array) builtinType = (u8)BuiltinType::Null;
    }

    // Navigation & Hierarchy
    void clear();
    Bough* root();
    const Bough* root() const;
    usz size() const { return children.size(); }
    bool isEmpty() const { return children.isEmpty() && !hasValue(); }

    // Selector Queries & Indexing
    Array<Bough*> queryAll(const String &selector, const Bough &state = Bough()) const;
    Array<Bough*> queryAll(const char *selector, const Bough &state = Bough()) const {
        return queryAll(String(selector), state);
    }
    Array<Bough*> queryAll(const Path &target, const Bough &state = Bough()) const {
        return queryAll(target.toString(), state);
    }

    Bough query(const String &target, const Bough &state = Bough()) const;
    Bough query(const char *target, const Bough &state = Bough()) const { return query(String(target), state); }
    Bough query(const Path &target, const Bough &state = Bough()) const { return query(target.toString(), state); }

    Bough* addChild(Bough* c) {
        if (c) {
            c->parent = this;
            children.push(c);
        }
        return c;
    }

    bool has(const String &target, const Bough &state = Bough()) const;
    bool has(const char *target, const Bough &state = Bough()) const { return has(String(target), state); }
    bool has(const Path &target, const Bough &state = Bough()) const { return has(target.toString(), state); }

    bool remove(const String &target, const Bough &state = Bough());
    bool remove(const char *target, const Bough &state = Bough()) { return remove(String(target), state); }
    bool remove(const Path &target, const Bough &state = Bough()) { return remove(target.toString(), state); }

    bool deleteKey(const Path &target);
    bool deleteKey(const String &target) { return deleteKey(Path(target)); }
    bool deleteKey(const char *target) { return deleteKey(Path(target)); }

    Path generate(const Path &target = Path()) const;
    Path generate(const String &target) const { return generate(Path(target)); }
    Path generate(const char *target) const { return generate(Path(target)); }

    // Set / Push / Write<T> / Read<T> Operations
    Bough* push(const Path &target);
    Bough* push(Bough* child);
    Bough* push(const String &target, const Bough &bough, const Bough &state = Bough());
    bool set(const String &target, const Bough &bough, const Bough &state = Bough());

    template <typename ValT>
    Bough* push(const ValT &val);

    template <typename ValT>
    Bough* push(const Path &target, const ValT &val, const String &encKey = "");

    template <typename ValT>
    bool write(const String &target, const ValT &val, const Bough &state = Bough());

    template <typename ValT>
    ValT read(const String &target, const Bough &state = Bough()) const;

    // Link & Commit
    BoughString* link(const String &path, const String &target, const Bough &state = Bough());
    BoughString* commit(const String &path, const String &target, const Bough &state = Bough());
    static Bough* resolveLinkTarget(const Bough* linkNode, int maxHops = 16);
    static String resolveCommitBinary(const Bough* commitNode, int maxDepth = 32);
    Bough* resolveCommitTree(const Bough* commitNode) const;
    void materializeDependentCommits(const Bough* baseNode);

    // Direct indexed access
    BoughProxy operator[](const Path &target);
    BoughProxy operator[](const String &target);
    BoughProxy operator[](const char *target);
    Bough* operator[](usz idx) const {
        return (idx < children.size()) ? children[idx] : nullptr;
    }

    // Serialization bridges (implemented via Petrify / Yaml)
    String toString() const;
    String toBinary() const;
    bool readFromBinary(const u8 *data, usz length, usz &bytesRead);

    static Bough parse(const String &val);
    static Array<Bough> parseMany(const String &data);

    static Bough* fromString(const String &val);
    static Bough* fromNumber(Number val);
    static Bough* fromBool(bool val);

    template <typename ValT>
    static Bough* makeValue(const Path &p, const ValT &val);

protected:
    bool dispatchSetHandlers(Path &targetPath, Bough &val, Bough &state) const;
    bool tryResolveReadHandler(Path &targetPath, Bough &out, Bough &state) const;
public:
    Bough* findNode(const Path &target) const;
    Bough* findNode(const String &target, const Bough &state = Bough()) const;
    Bough* findNode(const char *target, const Bough &state = Bough()) const { return findNode(String(target), state); }
    Bough* setNode(const String &target, const Bough &bough, const Bough &state = Bough(), bool *handledOut = nullptr);
    template <typename ValT>
    Bough* writeNode(const String &target, const ValT &val, const Bough &state = Bough(), bool *handledOut = nullptr);
};

using BoughRoot = Bough;

// -----------------------------------------------------------------------------
// Value Subclasses: BoughBit, BoughNumber, BoughString, BoughTensor
// -----------------------------------------------------------------------------

class BoughBit : public Bough {
public:
    bool value = false;

    BoughBit() : Bough(), value(false) { initBit(); }
    explicit BoughBit(bool val) : Bough(), value(val) { initBit(); }
    BoughBit(const Path &p, bool val) : Bough(p), value(val) { initBit(); }
    BoughBit(const String &p, bool val) : Bough(p), value(val) { initBit(); }
    BoughBit(const char *p, bool val) : Bough(p), value(val) { initBit(); }

    BoughBit& operator=(bool val) {
        value = val;
        rawValue = value ? "true" : "false";
        builtinType = (u8)BuiltinType::Bit;
        return *this;
    }

    bool isNull() const override { return false; }
    bool hasValue() const override { return true; }

    String asString() const override { return value ? "true" : "false"; }
    bool asBool() const override { return value; }
    Number asNumber() const override { return value ? 1.0 : 0.0; }
    i64 asInt() const override { return value ? 1 : 0; }
    u64 asUint() const override { return value ? 1 : 0; }
    Tensor asTensor() const override { return Tensor{value ? 1.0f : 0.0f}; }

    Bough* clone() const override {
        BoughBit* n = new BoughBit(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        n->rawValue = rawValue;
        n->encryptionKey = encryptionKey;
        for (usz i = 0; i < children.size(); ++i) {
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initBit() {
        builtinType = (u8)BuiltinType::Bit;
        rawValue = value ? "true" : "false";
    }
};

class BoughNumber : public Bough {
public:
    Number value = 0.0;

    BoughNumber() : Bough(), value(0.0) { initNum(); }
    explicit BoughNumber(Number val) : Bough(), value(val) { initNum(); }
    BoughNumber(const Path &p, Number val) : Bough(p), value(val) { initNum(); }
    BoughNumber(const String &p, Number val) : Bough(p), value(val) { initNum(); }
    BoughNumber(const char *p, Number val) : Bough(p), value(val) { initNum(); }

    BoughNumber& operator=(Number val) {
        value = val;
        rawValue = asString();
        builtinType = (u8)BuiltinType::Number;
        return *this;
    }

    bool isNull() const override { return false; }
    bool hasValue() const override { return true; }

    String asString() const override {
        if (value == (Number)(i64)value) return String((i64)value);
        return String(value);
    }
    bool asBool() const override { return value != 0.0; }
    Number asNumber() const override { return value; }
    i64 asInt() const override { return (i64)value; }
    u64 asUint() const override { return value >= 0.0 ? (u64)value : 0; }
    Tensor asTensor() const override { return Tensor{(f32)value}; }

    Bough* clone() const override {
        BoughNumber* n = new BoughNumber(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        n->rawValue = rawValue;
        n->encryptionKey = encryptionKey;
        for (usz i = 0; i < children.size(); ++i) {
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initNum() {
        builtinType = (u8)BuiltinType::Number;
        rawValue = asString();
    }
};

class BoughString : public Bough {
public:
    String value;

    BoughString() : Bough(), value() { initStr(); }
    explicit BoughString(const String &val) : Bough(), value(val) { initStr(); }
    explicit BoughString(const char *val) : Bough(), value(val ? val : "") { initStr(); }
    BoughString(const Path &p, const String &val) : Bough(p), value(val) { initStr(); }
    BoughString(const String &p, const String &val) : Bough(p), value(val) { initStr(); }
    BoughString(const char *p, const String &val) : Bough(p), value(val) { initStr(); }

    BoughString& operator=(const String &val) {
        value = val;
        rawValue = value;
        if (builtinType == (u8)BuiltinType::Null) builtinType = (u8)BuiltinType::String;
        return *this;
    }

    bool isNull() const override { return false; }
    bool hasValue() const override { return true; }

    String asString() const override { return value; }
    bool asBool() const override { return value == "true" || value == "1"; }
    Number asNumber() const override { return value.toDouble(); }
    i64 asInt() const override { return value.toInt(); }
    u64 asUint() const override { return (u64)value.toLong(); }
    Tensor asTensor() const override { return Tensor::fromBinary(value); }

    Bough* clone() const override {
        BoughString* n = new BoughString(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        n->rawValue = rawValue;
        n->encryptionKey = encryptionKey;
        for (usz i = 0; i < children.size(); ++i) {
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initStr() {
        builtinType = (u8)BuiltinType::String;
        rawValue = value;
    }
};

class BoughTensor : public Bough {
public:
    Tensor value;

    BoughTensor() : Bough(), value() { initTen(); }
    explicit BoughTensor(const Tensor &val) : Bough(), value(val) { initTen(); }
    BoughTensor(const Path &p, const Tensor &val) : Bough(p), value(val) { initTen(); }
    BoughTensor(const String &p, const Tensor &val) : Bough(p), value(val) { initTen(); }
    BoughTensor(const char *p, const Tensor &val) : Bough(p), value(val) { initTen(); }

    BoughTensor& operator=(const Tensor &val) {
        value = val;
        rawValue = value.toBinary();
        builtinType = (u8)BuiltinType::Tensor;
        return *this;
    }

    bool isNull() const override { return false; }
    bool hasValue() const override { return true; }

    String asString() const override { return value.toBinary(); }
    bool asBool() const override { return value.size() > 0 && value[0] != 0.0f; }
    Number asNumber() const override { return value.size() > 0 ? (Number)value[0] : 0.0; }
    i64 asInt() const override { return value.size() > 0 ? (i64)value[0] : 0; }
    u64 asUint() const override { return (value.size() > 0 && value[0] >= 0.0f) ? (u64)value[0] : 0; }
    Tensor asTensor() const override { return value; }

    Bough* clone() const override {
        BoughTensor* n = new BoughTensor(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        n->rawValue = rawValue;
        n->encryptionKey = encryptionKey;
        for (usz i = 0; i < children.size(); ++i) {
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initTen() {
        builtinType = (u8)BuiltinType::Tensor;
        rawValue = value.toBinary();
    }
};

// -----------------------------------------------------------------------------
// Extra Options & Sanitization Helpers (shared by Bough and Petrify)
// -----------------------------------------------------------------------------

struct BoughExtra {
    Array<String> keyring;
    String encryptKey;
    String actor;
    usz limit = 0;
    bool hasLimit = false;
    usz paginate = 0;
    bool hasPaginate = false;
    usz offset = 0;
    String orderBy;
    bool orderAsc = true;
    bool hasSoft = false;
    bool softDelete = false;
    Array<const Bough*> args;
};

enum class PermAction : u8 { READ, WRITE };

BoughExtra parseBoughExtra(const Bough &extra);
String sanitizePathWithArgs(const String &rawPath, const Array<const Bough*> &args, usz &argCursor);
String unescapePathSegment(const String &seg);

bool checkBoughPermission(const Bough* rootNode,
                          const Bough* targetNode,
                          const String &actor,
                          PermAction action,
                          const String &targetLeafName = "");
bool checkBoughPathPermission(const Bough* startNode,
                              const Path &targetPath,
                              const String &actor,
                              PermAction action);
bool verifySubtreeSigns(const Bough* rootNode,
                        const Bough* node,
                        const Bough* contextParent = nullptr);

// -----------------------------------------------------------------------------
// Template helpers for Bough
// -----------------------------------------------------------------------------

template <typename T>
struct IsBoughNumber : FalseType {};
template <> struct IsBoughNumber<i8> : TrueType {};
template <> struct IsBoughNumber<u8> : TrueType {};
template <> struct IsBoughNumber<i16> : TrueType {};
template <> struct IsBoughNumber<u16> : TrueType {};
template <> struct IsBoughNumber<i32> : TrueType {};
template <> struct IsBoughNumber<u32> : TrueType {};
template <> struct IsBoughNumber<i64> : TrueType {};
template <> struct IsBoughNumber<u64> : TrueType {};
template <> struct IsBoughNumber<long> : TrueType {};
template <> struct IsBoughNumber<unsigned long> : TrueType {};
template <> struct IsBoughNumber<f32> : TrueType {};
template <> struct IsBoughNumber<f64> : TrueType {};

template <typename ValT>
Bough* Bough::makeValue(const Path &p, const ValT &val) {
    using D = typename Decay<ValT>::Type;
    if constexpr (IsSame<D, bool>::Value) {
        return new BoughBit(p, val);
    } else if constexpr (IsSame<D, Link>::Value) {
        BoughString* n = new BoughString(p, String(val));
        n->builtinType = (u8)BuiltinType::Link;
        return n;
    } else if constexpr (IsSame<D, Commit>::Value) {
        BoughString* n = new BoughString(p, String(val));
        n->builtinType = (u8)BuiltinType::Commit;
        return n;
    } else if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
        return new BoughString(p, String(val));
    } else if constexpr (IsSame<D, Tensor>::Value) {
        return new BoughTensor(p, val);
    } else if constexpr (IsBoughNumber<D>::Value) {
        return new BoughNumber(p, (Number)val);
    } else {
        return new Bough(p);
    }
}

template <typename ValT>
Bough* Bough::push(const Path &target, const ValT &val, const String &encKey) {
    deleteKey(target);
    Bough* node = makeValue(target, val);
    node->encryptionKey = encKey;
    node->parent = this;
    children.push(node);
    return node;
}

template <typename ValT>
Bough* Bough::push(const ValT &val) {
    builtinType = (u8)BuiltinType::Array;
    Bough* node = makeValue(Path(), val);
    node->parent = this;
    children.push(node);
    return node;
}

template <typename ValT>
Bough* Bough::writeNode(const String &target, const ValT &val, const Bough &state, bool *handledOut) {
    if (handledOut) *handledOut = false;
    using D = typename Decay<ValT>::Type;
    Bough curState = state;
    BoughExtra ex = parseBoughExtra(curState);
    usz argCursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);

    Path fullRaw(sanTarget);
    bool hasRange = fullRaw.hasRange();
    Path baseP = hasRange ? fullRaw.stripRange() : fullRaw;
    String baseTarget = baseP.toString();

    if (!ex.actor.isEmpty() && !checkBoughPathPermission(this, baseP, ex.actor, PermAction::WRITE)) {
        return nullptr;
    }

    if (!boughSetHandlers.isEmpty()) {
        Bough* tmp = makeValue(Path(baseP.name()), val);
        Path mutPath = fullRaw;
        bool handled = dispatchSetHandlers(mutPath, *tmp, curState);
        delete tmp;
        if (handled) {
            if (handledOut) *handledOut = true;
            return nullptr;
        }
        if (mutPath != fullRaw) {
            fullRaw = mutPath;
            hasRange = fullRaw.hasRange();
            baseP = hasRange ? fullRaw.stripRange() : fullRaw;
            baseTarget = baseP.toString();
            ex = parseBoughExtra(curState);
        }
    }

    Bough* existing = nullptr;
    {
        Bough qEx;
        for (usz i = 0; i < curState.children.size(); ++i) {
            if (curState.children[i] && curState.children[i]->path.toString() != "actor") {
                qEx.addChild(curState.children[i]->clone());
            }
        }
        if (!qEx.findNode(Path("limit"))) {
            qEx.push(Path("limit"), (Number)1);
        }
        Array<Bough*> matches = queryAll(baseTarget, qEx);
        if (!matches.isEmpty()) existing = matches[0];
    }

    if (baseP.name() == "::sign") {
        Bough* par = nullptr;
        if (existing) {
            par = existing->parent;
        } else {
            Bough* cur = baseP.isRoot() ? root() : this;
            usz startIdx = baseP.isRoot() ? 1 : 0;
            for (usz i = startIdx; i + 1 < baseP.size() && cur; ++i) {
                cur = cur->findNode(Path(unescapePathSegment(baseP[i])));
            }
            par = cur;
        }
        if (!par) return nullptr;
        if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
            BoughString tempSign(Path("::sign"), String(val));
            tempSign.parent = par;
            if (!verifySubtreeSigns(root(), &tempSign, par)) {
                return nullptr;
            }
        } else {
            return nullptr;
        }
    }

    auto createNewNode = [&](const auto &typedVal) -> Bough* {
        Bough* base = baseP.isRoot() ? root() : this;
        usz startIdx = baseP.isRoot() ? 1 : 0;
        for (usz i = startIdx; i + 1 < baseP.size(); ++i) {
            Path segP(unescapePathSegment(baseP[i]));
            Bough* next = base->findNode(segP);
            if (!next) next = base->push(segP);
            if (next && next->isLink()) {
                if (Bough* lt = resolveLinkTarget(next)) next = lt;
            }
            base = next;
        }
        Path leafName = (baseP.size() > startIdx) ? Path(unescapePathSegment(baseP[baseP.size() - 1])) : Path();
        return base->push(leafName, typedVal, ex.encryptKey);
    };

    if (hasRange) {
        if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
            String content(val);
            BoughString* strNode = existing ? dynamic_cast<BoughString*>(existing) : nullptr;
            if (!strNode) {
                if (existing) {
                    Bough* par = existing->parent ? existing->parent : this;
                    Path rel = existing->path;
                    par->deleteKey(rel);
                    strNode = dynamic_cast<BoughString*>(par->push(rel, String(), ex.encryptKey));
                } else {
                    strNode = dynamic_cast<BoughString*>(createNewNode(String()));
                }
            }
            if (!strNode) return nullptr;
            String &buf = strNode->value;
            usz offset = 0;
            usz intendedLen = content.size();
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
            usz writeLen = (intendedLen < content.size()) ? intendedLen : content.size();
            usz needed = offset + writeLen;
            while (buf.size() < needed) buf.push('\0');
            for (usz i = 0; i < writeLen; ++i) buf[offset + i] = content[i];
            strNode->rawValue = buf;
            return strNode;
        } else if constexpr (IsSame<D, Tensor>::Value) {
            BoughTensor* tenNode = existing ? dynamic_cast<BoughTensor*>(existing) : nullptr;
            if (!tenNode) {
                if (existing) {
                    Bough* par = existing->parent ? existing->parent : this;
                    Path rel = existing->path;
                    par->deleteKey(rel);
                    tenNode = dynamic_cast<BoughTensor*>(par->push(rel, Tensor(), ex.encryptKey));
                } else {
                    tenNode = dynamic_cast<BoughTensor*>(createNewNode(Tensor()));
                }
            }
            if (!tenNode) return nullptr;
            Tensor &buf = tenNode->value;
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
            tenNode->rawValue = buf.toBinary();
            return tenNode;
        }
    }

    if (existing) {
        if constexpr (IsSame<D, bool>::Value) {
            if (auto* b = dynamic_cast<BoughBit*>(existing)) {
                *b = val;
                return b;
            }
        } else if constexpr (IsSame<D, Link>::Value || IsSame<D, Commit>::Value || IsSame<D, String>::Value ||
                             IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
            if (auto* s = dynamic_cast<BoughString*>(existing)) {
                *s = String(val);
                if constexpr (IsSame<D, Link>::Value) s->builtinType = (u8)BuiltinType::Link;
                else if constexpr (IsSame<D, Commit>::Value) s->builtinType = (u8)BuiltinType::Commit;
                return s;
            }
        } else if constexpr (IsSame<D, Tensor>::Value) {
            if (auto* t = dynamic_cast<BoughTensor*>(existing)) {
                *t = val;
                return t;
            }
        } else if constexpr (IsBoughNumber<D>::Value) {
            if (auto* n = dynamic_cast<BoughNumber*>(existing)) {
                *n = (Number)val;
                return n;
            }
        }
        Bough* par = existing->parent ? existing->parent : this;
        Path rel = existing->path;
        String keepKey = existing->encryptionKey;
        par->deleteKey(rel);
        return par->push(rel, val, keepKey);
    }

    return createNewNode(val);
}

template <typename ValT>
bool Bough::write(const String &target, const ValT &val, const Bough &extra) {
    bool handled = false;
    Bough* res = writeNode<ValT>(target, val, extra, &handled);
    return handled || res != nullptr;
}

template <typename ValT>
ValT Bough::read(const String &target, const Bough &state) const {
    using D = typename Decay<ValT>::Type;
    Bough curState = state;
    BoughExtra ex = parseBoughExtra(curState);
    usz argCursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);

    Path fullRaw(sanTarget);
    bool hasRange = fullRaw.hasRange();
    Path baseP = hasRange ? fullRaw.stripRange() : fullRaw;

    Bough handlerVal;
    Bough* targetNode = nullptr;
    if (!boughGetHandlers.isEmpty()) {
        if (tryResolveReadHandler(baseP, handlerVal, curState)) {
            ex = parseBoughExtra(curState);
            if (ex.actor.isEmpty() || checkBoughPermission(root(), &handlerVal, ex.actor, PermAction::READ)) {
                targetNode = &handlerVal;
            }
        }
    }
    if (!targetNode) {
        Bough stateFirst = curState;
        if (!stateFirst.findNode(Path("limit"))) {
            stateFirst.push(Path("limit"), (Number)1);
        }
        Array<Bough*> res = queryAll(baseP.toString(), stateFirst);
        if (!res.isEmpty() && res[0]) targetNode = res[0];
    }
    if (!targetNode) return ValT{};

    if (hasRange) {
        if constexpr (IsSame<D, String>::Value) {
            String val = targetNode->asString();
            if (fullRaw.hasPos()) {
                usz p = fullRaw.pos();
                if (p >= val.size()) return String();
                return val.substring(p, p + 1);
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
        } else if constexpr (IsSame<D, Tensor>::Value) {
            Tensor val = targetNode->asTensor();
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
    }

    if (targetNode->isCommit()) {
        String fullBin = resolveCommitBinary(targetNode);
        if constexpr (IsSame<D, Commit>::Value) return Commit(fullBin);
        if constexpr (IsSame<D, String>::Value) return fullBin;
    }

    return targetNode->as<ValT>();
}

template <typename ValT>
ValT Bough::as() const {
    using D = typename Decay<ValT>::Type;
    if constexpr (IsSame<D, String>::Value) {
        return asString();
    } else if constexpr (IsSame<D, Link>::Value) {
        return Link(asString());
    } else if constexpr (IsSame<D, Commit>::Value) {
        return Commit(asString());
    } else if constexpr (IsSame<D, bool>::Value) {
        return asBool();
    } else if constexpr (IsSame<D, Tensor>::Value) {
        return asTensor();
    } else if constexpr (IsBoughNumber<D>::Value) {
        return static_cast<D>(asNumber());
    } else {
        return ValT{};
    }
}

// -----------------------------------------------------------------------------
// BoughProxy for chained assignment and access
// -----------------------------------------------------------------------------

class BoughProxy {
private:
    Bough* _parent;
    Path _path;

public:
    BoughProxy(Bough* parent, const Path &path) : _parent(parent), _path(path) {}

    operator Bough*() const {
        return _parent ? _parent->findNode(_path) : nullptr;
    }

    Bough* node() const {
        return _parent ? _parent->findNode(_path) : nullptr;
    }

    template <typename ValT, typename = typename EnableIf<!IsSame<typename Decay<ValT>::Type, BoughProxy>::Value && !IsSame<typename Decay<ValT>::Type, Bough*>::Value>::Type>
    operator ValT() const {
        Bough* n = node();
        return n ? n->as<ValT>() : ValT();
    }

    template <typename ValT>
    ValT as() const {
        Bough* n = node();
        return n ? n->as<ValT>() : ValT();
    }

    String asString() const { return as<String>(); }
    bool asBool() const { return as<bool>(); }
    Number asNumber() const { return as<Number>(); }
    i64 asInt() const { Bough* n = node(); return n ? n->asInt() : 0; }
    u64 asUint() const { Bough* n = node(); return n ? n->asUint() : 0; }
    Tensor asTensor() const { return as<Tensor>(); }
    usz size() const { Bough* n = node(); return n ? n->size() : 0; }

    template <typename ValT>
    Bough* push(const ValT &val) {
        Bough* n = node();
        if (!n) n = _parent->push(_path);
        return n->push(val);
    }

    Bough* push(Bough* child) {
        Bough* n = node();
        if (!n) n = _parent->push(_path);
        return n->push(child);
    }

    Bough* operator->() const {
        return node();
    }

    Bough* operator=(const char* val) {
        if (!_parent) return nullptr;
        return _parent->push(_path, String(val));
    }

    template <typename ValT>
    Bough* operator=(const ValT &val) {
        if (!_parent) return nullptr;
        return _parent->push(_path, val);
    }

    Bough* operator=(Bough* otherNode) {
        if (!_parent) return nullptr;
        _parent->deleteKey(_path);
        if (otherNode) {
            Bough* c = otherNode->clone();
            c->path = _path;
            c->parent = _parent;
            _parent->children.push(c);
            return c;
        }
        return nullptr;
    }

    Bough* at(usz idx) const {
        Bough* n = node();
        return (n && idx < n->children.size()) ? n->children[idx] : nullptr;
    }

    Bough* operator[](usz idx) const {
        Bough* n = node();
        return (n && idx < n->children.size()) ? n->children[idx] : nullptr;
    }

    BoughProxy operator[](const Path &target) {
        Bough* n = node();
        if (!n) {
            n = _parent->push(_path);
        }
        return BoughProxy(n, target);
    }

    BoughProxy operator[](const String &target) {
        return operator[](Path(target));
    }

    BoughProxy operator[](const char *target) {
        return operator[](Path(target));
    }
};

inline BoughProxy Bough::operator[](const Path &target) {
    return BoughProxy(this, target);
}

inline BoughProxy Bough::operator[](const String &target) {
    return BoughProxy(this, Path(target));
}

inline BoughProxy Bough::operator[](const char *target) {
    return BoughProxy(this, Path(target));
}

// -----------------------------------------------------------------------------
// Type Replacement Descriptor (Typ)
// -----------------------------------------------------------------------------

struct Typ {
    String name;
    Func<Bough*(const Bough &node)> instantiate;
};
using TypHandlers = Typ;

} // namespace Ksee

#endif // KSEE_BOUGH_HPP
