/**
 * @file Bough.hpp
 * @brief Hierarchical Bough tree data structure with BoughBit, BoughNumber,
 *        BoughString, BoughTensor value subclasses, selector queries, lazy HNSW,
 *        Link/Commit, and dynamic handlers.
 */

#ifndef ST_BOUGH_HPP
#define ST_BOUGH_HPP

#include "../St.hpp"
#include "Array.hpp"
#include "String.hpp"
#include "Set.hpp"
#include "Func.hpp"
#include "../Reason/Tensor.hpp"
#include "../Harmony/Handler.hpp"
#include <string.h>

namespace Record {

// -----------------------------------------------------------------------------
// Pure Hierarchical Path extending directly and only Array<String>
// -----------------------------------------------------------------------------

class Path : public Array<String> {
public:
    using Array<String>::Array;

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

    static const Path Back;
    static const Path Self;

    bool isBack() const;
    bool isSelf() const;
    bool isRoot() const;

    Path common(const Path &other) const;
    Array<String> match(const Path &other) const;

    String get(const String &key) const;
    bool has(const String &key) const;
    String op(const String &key) const;
    void set(const String &key, const String &value, const String &opStr = "=");

    String name() const;
    String toString() const;
};

struct Handle;

// -----------------------------------------------------------------------------
// Semantic String Subtypes (Link, Commit)
// -----------------------------------------------------------------------------

class Link : public String {
public:
    using String::String;
    Link() : String() {}
    Link(const String &s) : String(s) {}
    Link(String &&s) noexcept : String(::Move(s)) {}
    Link(const char *s) : String(s) {}
    Link& operator=(const String &s) { String::operator=(s); return *this; }
    Link& operator=(String &&s) noexcept { String::operator=(::Move(s)); return *this; }
    Link& operator=(const char *s) { String::operator=(s); return *this; }
    bool operator==(const char *other) const { return String::operator==(other); }
    bool operator==(const String &other) const { return String::operator==(other); }
};

class Commit : public String {
public:
    using String::String;
    Commit() : String() {}
    Commit(const String &s) : String(s) {}
    Commit(String &&s) noexcept : String(::Move(s)) {}
    Commit(const char *s) : String(s) {}
    Commit& operator=(const String &s) { String::operator=(s); return *this; }
    Commit& operator=(String &&s) noexcept { String::operator=(::Move(s)); return *this; }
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
        Comment = 9,
        Encrypted = 10
    };

    enum Intents : u64 {
        SET = 1,
        GET = 2,
        READ = 3,
        WRITE = 4,
        APPEND = 5,
        REMOVE = 6,
        Set = SET,
        Get = GET
    };

    Path path;
    u8 builtinType = (u8)BuiltinType::Null;
    String type;
    Bough* parent = nullptr;
    Array<Bough*> children;
    u64 deleted = 0; // 0 = live; >0 && <= epochMillis() = GC-eligible soft-deleted; > epochMillis() = retained soft-deleted

    // Dynamic middleware handlers & open handles
    struct BoughHandlerEntry {
        Path pattern;
        Harmony::Handler fn;
    };
    Array<BoughHandlerEntry> handlers;
    mutable Record::Set<u64, Handle*> _handles;
    mutable u64 _nextHandleId = 1;
    mutable Array<Bough*> _tempHandlerNodes;
    mutable Array<Bough*> _commitTreeNodes;
    mutable Record::Set<const Bough*, Bough*> _commitTreeCache;

    void handle(const String &path, Harmony::Handler fn, const Bough &request = Bough());
    u64 open(Handle *handle) const;
    u64 open(const String &target, const Bough &request = Bough(), u64 actor = 0) const;
    u64 open(const char *target, const Bough &request = Bough(), u64 actor = 0) const {
        return open(String(target), request, actor);
    }
    u64 open(const Path &target, const Bough &request = Bough(), u64 actor = 0) const {
        return open(target.toString(), request, actor);
    }
    Handle &getHandle(u64 handleId) const;
    void close(u64 handleId) const;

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
    virtual Reason::Tensor asTensor() const;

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
    bool isEncrypted() const { return builtinType == (u8)BuiltinType::Encrypted; }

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
    Array<Bough*> queryAll(const String &selector, usz length = 0, const Bough &request = Bough(), u64 actor = 0) const;
    Array<Bough*> queryAll(const char *selector, usz length = 0, const Bough &request = Bough(), u64 actor = 0) const {
        return queryAll(String(selector), length, request, actor);
    }
    Array<Bough*> queryAll(const Path &target, usz length = 0, const Bough &request = Bough(), u64 actor = 0) const {
        return queryAll(target.toString(), length, request, actor);
    }
    Array<Bough*> queryAll(u64 handleId, usz length = 0) const;

    Bough query(const String &target, const Bough &request = Bough(), u64 actor = 0) const;
    Bough query(const char *target, const Bough &request = Bough(), u64 actor = 0) const { return query(String(target), request, actor); }
    Bough query(const Path &target, const Bough &request = Bough(), u64 actor = 0) const { return query(target.toString(), request, actor); }
    Bough query(u64 handleId) const;

    Bough* addChild(Bough* c) {
        if (!c) return nullptr;
        for (const Bough* anc = this; anc != nullptr; anc = anc->parent) {
            if (anc == c) return nullptr;
        }
        if (c->parent) {
            Array<Bough*> &sibs = c->parent->children;
            for (usz i = 0; i < sibs.size(); ++i) {
                if (sibs[i] == c) {
                    sibs.remove(i);
                    break;
                }
            }
        }
        c->parent = this;
        children.push(c);
        return c;
    }

    bool has(const String &target, const Bough &request = Bough(), u64 actor = 0) const;
    bool has(const char *target, const Bough &request = Bough(), u64 actor = 0) const { return has(String(target), request, actor); }
    bool has(const Path &target, const Bough &request = Bough(), u64 actor = 0) const { return has(target.toString(), request, actor); }
    bool has(u64 handleId) const;

    bool remove(const String &target, const Bough &request = Bough(), u64 actor = 0);
    bool remove(const char *target, const Bough &request = Bough(), u64 actor = 0) { return remove(String(target), request, actor); }
    bool remove(const Path &target, const Bough &request = Bough(), u64 actor = 0) { return remove(target.toString(), request, actor); }
    bool remove(u64 handleId);

    bool deleteKey(const Path &target);
    bool deleteKey(const String &target) { return deleteKey(Path(target)); }
    bool deleteKey(const char *target) { return deleteKey(Path(target)); }

    Path generate(const Path &target = Path()) const;
    Path generate(const String &target) const { return generate(Path(target)); }
    Path generate(const char *target) const { return generate(Path(target)); }

    // Set / Push / Write<T> / Read<T> Operations
    Bough* push(const Path &target);
    Bough* push(Bough* child);
    Bough* push(const String &target, const Bough &bough, const Bough &request = Bough(), u64 actor = 0);
    Bough* push(u64 handleId, const Bough &bough);
    bool set(const String &target, Bough *bough, const Bough &request = Bough(), u64 actor = 0);
    bool set(const String &target, const Bough &bough, const Bough &request = Bough(), u64 actor = 0);
    bool set(u64 handleId);
    bool set(u64 handleId, Bough *bough);
    bool set(u64 handleId, const Bough &bough);

    Bough* get(const String &target, const Bough &request = Bough(), u64 actor = 0) const;
    Bough* get(u64 handleId) const;

    String read(const String &target, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0) const;
    String read(u64 handleId, u64 offset = 0, u64 length = 0) const;

    bool write(const String &target, const String &payload, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0);
    bool write(u64 handleId, const String &payload, u64 offset = 0, u64 length = 0);

    bool append(const String &target, const String &payload, const Bough &request = Bough(), u64 actor = 0);
    bool append(u64 handleId, const String &payload);

    template <typename ValT>
    Bough* push(const ValT &val);

    template <typename ValT>
    Bough* push(const Path &target, const ValT &val);

    template <typename ValT>
    bool write(const String &target, const ValT &val, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0);

    template <typename ValT>
    bool write(const String &target, const ValT &val, const Bough &request, u64 actor = 0) {
        return write<ValT>(target, val, 0, 0, request, actor);
    }

    template <typename ValT>
    bool write(u64 handleId, const ValT &val, u64 offset = 0, u64 length = 0);

    template <typename ValT>
    bool writeTemp(const String &target, const ValT &val, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0) {
        return write<ValT>(target, val, offset, length, request, actor);
    }
    template <typename ValT>
    bool writeTemp(const String &target, const ValT &val, const Bough &request, u64 actor = 0) {
        return write<ValT>(target, val, 0, 0, request, actor);
    }
    template <typename ValT>
    bool writeTemp(u64 handleId, const ValT &val, u64 offset = 0, u64 length = 0) {
        return write<ValT>(handleId, val, offset, length);
    }

    template <typename ValT>
    bool writeTrigger(const String &target, const ValT &val, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0);
    template <typename ValT>
    bool writeTrigger(const String &target, const ValT &val, const Bough &request, u64 actor = 0) {
        return writeTrigger<ValT>(target, val, 0, 0, request, actor);
    }
    template <typename ValT>
    bool writeTrigger(u64 handleId, const ValT &val, u64 offset = 0, u64 length = 0);

    template <typename ValT = Bough>
    ValT read(const String &target, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0) const;

    template <typename ValT = Bough>
    ValT read(const String &target, const Bough &request, u64 actor = 0) const {
        return read<ValT>(target, 0, 0, request, actor);
    }

    template <typename ValT = Bough>
    ValT read(u64 handleId, u64 offset = 0, u64 length = 0) const;

    // Link & Commit
    BoughString* link(const String &path, const String &target, const Bough &request = Bough(), u64 actor = 0);
    BoughString* commit(const String &path, const String &target, const Bough &request = Bough(), u64 actor = 0);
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

public:
    bool dispatchHandlers(u64 handleId, const Harmony::Packet &packet) const;
    Bough* findNode(const Path &target) const;
    Bough* findNode(const String &target, const Bough &request = Bough(), u64 actor = 0) const;
    Bough* findNode(const char *target, const Bough &request = Bough(), u64 actor = 0) const { return findNode(String(target), request, actor); }
    Bough* setNode(const String &target, const Bough &bough, const Bough &request = Bough(), u64 actor = 0, bool *handledOut = nullptr, bool runHandlers = true);
    Bough* setNode(u64 handleId, const Bough &bough, bool *handledOut = nullptr, bool runHandlers = true);
    template <typename ValT>
    Bough* writeNode(const String &target, const ValT &val, u64 offset = 0, u64 length = 0, const Bough &request = Bough(), u64 actor = 0, bool *handledOut = nullptr, bool runHandlers = true);
    template <typename ValT>
    Bough* writeNode(u64 handleId, const ValT &val, u64 offset = 0, u64 length = 0, bool *handledOut = nullptr, bool runHandlers = true);
};

struct Handle {
    Path source;
    Path target;
    Bough *request = nullptr;
    Bough *out = nullptr;
    u64 actor = 0;

    Handle() = default;
    Handle(const Path &src, const Path &tgt, Bough *req = nullptr, Bough *o = nullptr, u64 act = 0)
        : source(src), target(tgt), request(req), out(o), actor(act) {}
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    ~Handle() {
        delete request;
        delete out;
    }

    void setOut(Bough *o) {
        if (out != o) {
            delete out;
            out = o;
        }
    }
    void setRequest(Bough *r) {
        if (request != r) {
            delete request;
            request = r;
        }
    }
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
    Reason::Tensor asTensor() const override { return Reason::Tensor{value ? 1.0f : 0.0f}; }

    Bough* clone() const override {
        BoughBit* n = new BoughBit(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        for (usz i = 0; i < children.size(); ++i) {
            if (!children[i]) continue;
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initBit() {
        builtinType = (u8)BuiltinType::Bit;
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
    Reason::Tensor asTensor() const override { return Reason::Tensor{(f32)value}; }

    Bough* clone() const override {
        BoughNumber* n = new BoughNumber(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        for (usz i = 0; i < children.size(); ++i) {
            if (!children[i]) continue;
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initNum() {
        builtinType = (u8)BuiltinType::Number;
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
    Reason::Tensor asTensor() const override { return Reason::Tensor::fromBinary(value); }

    Bough* clone() const override {
        BoughString* n = new BoughString(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        for (usz i = 0; i < children.size(); ++i) {
            if (!children[i]) continue;
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initStr() {
        builtinType = (u8)BuiltinType::String;
    }
};

class BoughTensor : public Bough {
public:
    Reason::Tensor value;

    BoughTensor() : Bough(), value() { initTen(); }
    explicit BoughTensor(const Reason::Tensor &val) : Bough(), value(val) { initTen(); }
    BoughTensor(const Path &p, const Reason::Tensor &val) : Bough(p), value(val) { initTen(); }
    BoughTensor(const String &p, const Reason::Tensor &val) : Bough(p), value(val) { initTen(); }
    BoughTensor(const char *p, const Reason::Tensor &val) : Bough(p), value(val) { initTen(); }

    BoughTensor& operator=(const Reason::Tensor &val) {
        value = val;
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
    Reason::Tensor asTensor() const override { return value; }

    Bough* clone() const override {
        BoughTensor* n = new BoughTensor(path, value);
        n->builtinType = builtinType;
        n->type = type;
        n->deleted = deleted;
        for (usz i = 0; i < children.size(); ++i) {
            if (!children[i]) continue;
            Bough* c = children[i]->clone();
            c->parent = n;
            n->children.push(c);
        }
        return n;
    }

private:
    void initTen() {
        builtinType = (u8)BuiltinType::Tensor;
    }
};

// -----------------------------------------------------------------------------
// Extra Options & Sanitization Helpers (shared by Bough and Petrify)
// -----------------------------------------------------------------------------

struct BoughExtra {
    Array<String> keyring;
    String encryptKey;
    usz paginate = 0;
    bool hasPaginate = false;
    String orderBy;
    bool orderAsc = true;
    bool hasSoft = false;
    bool softDelete = false;
    u64 softUntil = 0;
    Array<const Bough*> args;
};

enum class PermAction : u8 { READ, WRITE };

BoughExtra parseBoughExtra(const Bough &extra);
String sanitizePathWithArgs(const String &rawPath, const Array<const Bough*> &args, usz &argCursor);
String unescapePathSegment(const String &seg);

bool checkBoughPermission(const Bough* rootNode,
                          const Bough* targetNode,
                          u64 actor,
                          PermAction action,
                          const String &targetLeafName = "");
bool checkBoughPathPermission(const Bough* startNode,
                              const Path &targetPath,
                              u64 actor,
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
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        return new BoughTensor(p, val);
    } else if constexpr (IsBoughNumber<D>::Value) {
        return new BoughNumber(p, (Number)val);
    } else {
        return new Bough(p);
    }
}

template <typename ValT>
Bough* Bough::push(const Path &target, const ValT &val) {
    deleteKey(target);
    Bough* node = makeValue(target, val);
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
Bough* Bough::writeNode(const String &target, const ValT &val, u64 offset, u64 length, const Bough &request, u64 actor, bool *handledOut, bool runHandlers) {
    if (handledOut) *handledOut = false;
    u64 hid = open(target, request, actor);
    Handle &h = getHandle(hid);
    if (actor > 0 && !checkBoughPathPermission(this, h.target, actor, PermAction::WRITE)) {
        close(hid);
        return nullptr;
    }
    Bough* res = writeNode<ValT>(hid, val, offset, length, handledOut, runHandlers);
    close(hid);
    return res;
}

template <typename ValT>
Bough* Bough::writeNode(u64 handleId, const ValT &val, u64 offset, u64 length, bool *handledOut, bool runHandlers) {
    if (handledOut) *handledOut = false;
    using D = typename Decay<ValT>::Type;
    Handle &h = getHandle(handleId);
    Path baseP = h.target;
    String baseTarget = baseP.toString();

    String payloadOverride;
    bool hasPayloadOverride = false;
    if (runHandlers && !handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.offset = offset;
        pkt.length = length;
        if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value) {
            pkt.intent = Intents::WRITE;
            pkt.payload = String(val);
            h.setOut(nullptr);
        } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
            pkt.intent = Intents::SET;
            h.setOut(new BoughTensor(Path("result"), val));
            pkt.payload = val.toBinary();
        } else {
            pkt.intent = Intents::SET;
            Bough *v = makeValue(Path("result"), val);
            h.setOut(v);
            pkt.payload = v->toBinary();
        }
        bool handled = dispatchHandlers(handleId, pkt);
        if (handled) {
            if (handledOut) *handledOut = true;
            return nullptr;
        }
        baseP = h.target;
        baseTarget = baseP.toString();
        if (h.out && h.out->builtinType == (u8)BuiltinType::String) {
            payloadOverride = ((BoughString*)h.out)->value;
            hasPayloadOverride = true;
        }
    }

    Bough* existing = nullptr;
    {
        Bough emptyReq;
        Array<Bough*> matches = queryAll(baseTarget, 1, h.request ? *h.request : emptyReq, 0);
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
        return base->push(leafName, typedVal);
    };

    if (offset > 0 || length > 0) {
        if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
            String content = hasPayloadOverride ? payloadOverride : String(val);
            BoughString* strNode = existing ? dynamic_cast<BoughString*>(existing) : nullptr;
            if (!strNode) {
                if (existing) {
                    Bough* par = existing->parent ? existing->parent : this;
                    Path rel = existing->path;
                    par->deleteKey(rel);
                    strNode = dynamic_cast<BoughString*>(par->push(rel, String()));
                } else {
                    strNode = dynamic_cast<BoughString*>(createNewNode(String()));
                }
            }
            if (!strNode) return nullptr;
            String &buf = strNode->value;
            usz off = (usz)offset;
            usz intendedLen = (length > 0) ? (usz)length : content.size();
            usz writeLen = (intendedLen < content.size()) ? intendedLen : content.size();
            usz needed = off + writeLen;
            while (buf.size() < needed) buf.push('\0');
            for (usz i = 0; i < writeLen; ++i) buf[off + i] = content[i];
            return strNode;
        } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
            BoughTensor* tenNode = existing ? dynamic_cast<BoughTensor*>(existing) : nullptr;
            if (!tenNode) {
                if (existing) {
                    Bough* par = existing->parent ? existing->parent : this;
                    Path rel = existing->path;
                    par->deleteKey(rel);
                    tenNode = dynamic_cast<BoughTensor*>(par->push(rel, Reason::Tensor()));
                } else {
                    tenNode = dynamic_cast<BoughTensor*>(createNewNode(Reason::Tensor()));
                }
            }
            if (!tenNode) return nullptr;
            Reason::Tensor &buf = tenNode->value;
            usz off = (usz)offset;
            usz intendedLen = (length > 0) ? (usz)length : val.size();
            usz writeLen = (intendedLen < val.size()) ? intendedLen : val.size();
            usz needed = off + writeLen;
            while (buf.size() < needed) buf.push(0.0f);
            for (usz i = 0; i < writeLen; ++i) buf[off + i] = val[i];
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
                *s = hasPayloadOverride ? payloadOverride : String(val);
                if constexpr (IsSame<D, Link>::Value) s->builtinType = (u8)BuiltinType::Link;
                else if constexpr (IsSame<D, Commit>::Value) s->builtinType = (u8)BuiltinType::Commit;
                return s;
            }
        } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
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
        par->deleteKey(rel);
        return par->push(rel, val);
    }

    return createNewNode(val);
}

template <typename ValT>
bool Bough::write(const String &target, const ValT &val, u64 offset, u64 length, const Bough &request, u64 actor) {
    bool handled = false;
    Bough* res = writeNode<ValT>(target, val, offset, length, request, actor, &handled);
    return handled || res != nullptr;
}

template <typename ValT>
bool Bough::write(u64 handleId, const ValT &val, u64 offset, u64 length) {
    bool handled = false;
    Bough* res = writeNode<ValT>(handleId, val, offset, length, &handled);
    return handled || res != nullptr;
}

template <typename ValT>
bool Bough::writeTrigger(const String &target, const ValT &val, u64 offset, u64 length, const Bough &request, u64 actor) {
    u64 hid = open(target, request, actor);
    bool handled = writeTrigger<ValT>(hid, val, offset, length);
    close(hid);
    return handled;
}

template <typename ValT>
bool Bough::writeTrigger(u64 handleId, const ValT &val, u64 offset, u64 length) {
    if (handlers.isEmpty()) return false;
    using D = typename Decay<ValT>::Type;
    Handle &h = getHandle(handleId);
    Harmony::Packet pkt;
    pkt.handle = handleId;
    pkt.offset = offset;
    pkt.length = length;
    if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value) {
        pkt.intent = Intents::WRITE;
        pkt.payload = String(val);
        h.setOut(nullptr);
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        pkt.intent = Intents::SET;
        h.setOut(new BoughTensor(Path("result"), val));
        pkt.payload = val.toBinary();
    } else {
        pkt.intent = Intents::SET;
        Bough *v = makeValue(Path("result"), val);
        h.setOut(v);
        pkt.payload = v->toBinary();
    }
    return dispatchHandlers(handleId, pkt);
}

template <typename ValT>
ValT Bough::read(const String &target, u64 offset, u64 length, const Bough &request, u64 actor) const {
    u64 hid = open(target, request, actor);
    ValT res = read<ValT>(hid, offset, length);
    close(hid);
    return res;
}

template <typename ValT>
ValT Bough::read(u64 handleId, u64 offset, u64 length) const {
    using D = typename Decay<ValT>::Type;
    Handle &h = getHandle(handleId);

    if (!handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.offset = offset;
        pkt.length = length;
        if constexpr (IsSame<D, String>::Value) {
            pkt.intent = Intents::READ;
            h.setOut(new BoughString());
        } else {
            pkt.intent = Intents::GET;
            h.setOut(nullptr);
        }
        if (dispatchHandlers(handleId, pkt)) {
            if (!h.out) return ValT{};
            if constexpr (IsSame<D, Bough>::Value) {
                Bough* cloned = h.out->clone();
                Bough resVal = ::Move(*cloned);
                delete cloned;
                return resVal;
            } else {
                return h.out->as<ValT>();
            }
        }
    }

    Bough emptyReq;
    Array<Bough*> res = queryAll(h.target.toString(), 1, h.request ? *h.request : emptyReq, h.actor);
    Bough* targetNode = (!res.isEmpty() && res[0]) ? res[0] : nullptr;
    if (!targetNode) {
        return ValT{};
    }

    if (offset > 0 || length > 0) {
        if constexpr (IsSame<D, String>::Value) {
            String val = targetNode->asString();
            usz from = (usz)offset;
            if (from >= val.size()) return String();
            if (length > 0) {
                usz to = from + (usz)length;
                if (to > val.size()) to = val.size();
                return val.substring(from, to);
            }
            return val.substring(from);
        } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
            Reason::Tensor val = targetNode->asTensor();
            Reason::Tensor out;
            usz from = (usz)offset;
            if (from >= val.size()) return out;
            usz to = (length > 0) ? (from + (usz)length) : val.size();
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
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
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
    Reason::Tensor asTensor() const { return as<Reason::Tensor>(); }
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

} // namespace Record

#endif // ST_BOUGH_HPP
