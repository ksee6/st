/**
 * @file Bough.cpp
 * @brief Implementation of Ksee::Bough: hierarchical tree, virtual parameters,
 *        selector query engine (*, **, :Type, #tag, ?predicates, @ HNSW),
 *        range write/append/read, Link/Commit, and serialization bridges.
 */

#include "../../include/Ksee/Bough.hpp"
#include "../../include/Ksee/Yaml.hpp"
#include "../../include/Ksee/Petrify.hpp"
#include "../../include/Ksee/Algorithm/ECC.hpp"
#include <stdio.h>
#include <string.h>

namespace Ksee {

// -----------------------------------------------------------------------------
// Construction, Destruction, Lifecycle
// -----------------------------------------------------------------------------

Bough::Bough() {}

Bough::Bough(const Path &p) : path(p) {}

Bough::Bough(const String &p) {
    if (p.size() > 0) {
        if (hydrate(p, *this)) {
            return;
        }
        clear();
    }
    path = Path(p);
}

Bough::Bough(const char *p) : path(Path(p)) {}

Bough::~Bough() {
    clear();
}

void Bough::clear() {
    for (usz i = 0; i < children.size(); ++i) {
        delete children[i];
    }
    children.clear();
    for (usz i = 0; i < _tempHandlerNodes.size(); ++i) {
        delete _tempHandlerNodes[i];
    }
    _tempHandlerNodes.clear();
    for (usz i = 0; i < _commitTreeNodes.size(); ++i) {
        delete _commitTreeNodes[i];
    }
    _commitTreeNodes.clear();
    _commitTreeCache.clear();
    type = "";
    rawValue = "";
    builtinType = (u8)BuiltinType::Null;
    deleted = 0;
    encryptionKey = "";
}

Bough::Bough(const Bough &other)
    : path(other.path),
      builtinType(other.builtinType),
      type(other.type),
      rawValue(other.rawValue),
      deleted(other.deleted),
      encryptionKey(other.encryptionKey),
      boughGetHandlers(other.boughGetHandlers),
      boughSetHandlers(other.boughSetHandlers) {
    for (usz i = 0; i < other.children.size(); ++i) {
        Bough* c = other.children[i]->clone();
        c->parent = this;
        children.push(c);
    }
}

Bough::Bough(Bough &&other) noexcept
    : path(Ksee::Move(other.path)),
      builtinType(other.builtinType),
      type(Ksee::Move(other.type)),
      rawValue(Ksee::Move(other.rawValue)),
      parent(other.parent),
      children(Ksee::Move(other.children)),
      deleted(other.deleted),
      encryptionKey(Ksee::Move(other.encryptionKey)),
      boughGetHandlers(Ksee::Move(other.boughGetHandlers)),
      boughSetHandlers(Ksee::Move(other.boughSetHandlers)) {
    other.parent = nullptr;
    for (usz i = 0; i < children.size(); ++i) {
        children[i]->parent = this;
    }
}

Bough& Bough::operator=(const Bough &other) {
    if (this != &other) {
        clear();
        path = other.path;
        builtinType = other.builtinType;
        type = other.type;
        rawValue = other.rawValue;
        deleted = other.deleted;
        encryptionKey = other.encryptionKey;
        boughGetHandlers = other.boughGetHandlers;
        boughSetHandlers = other.boughSetHandlers;
        for (usz i = 0; i < other.children.size(); ++i) {
            Bough* c = other.children[i]->clone();
            c->parent = this;
            children.push(c);
        }
    }
    return *this;
}

Bough& Bough::operator=(Bough &&other) noexcept {
    if (this != &other) {
        clear();
        children = Ksee::Move(other.children);
        parent = other.parent;
        path = Ksee::Move(other.path);
        builtinType = other.builtinType;
        type = Ksee::Move(other.type);
        rawValue = Ksee::Move(other.rawValue);
        deleted = other.deleted;
        encryptionKey = Ksee::Move(other.encryptionKey);
        boughGetHandlers = Ksee::Move(other.boughGetHandlers);
        boughSetHandlers = Ksee::Move(other.boughSetHandlers);
        other.parent = nullptr;
        for (usz i = 0; i < children.size(); ++i) {
            children[i]->parent = this;
        }
    }
    return *this;
}

Bough* Bough::clone() const {
    Bough* n = new Bough(path);
    n->builtinType = builtinType;
    n->type = type;
    n->rawValue = rawValue;
    n->deleted = deleted;
    n->encryptionKey = encryptionKey;
    n->boughGetHandlers = boughGetHandlers;
    n->boughSetHandlers = boughSetHandlers;
    for (usz i = 0; i < children.size(); ++i) {
        Bough* c = children[i]->clone();
        c->parent = n;
        n->children.push(c);
    }
    return n;
}

Bough* Bough::root() {
    Bough* curr = this;
    while (curr->parent) curr = curr->parent;
    return curr;
}

const Bough* Bough::root() const {
    const Bough* curr = this;
    while (curr->parent) curr = curr->parent;
    return curr;
}

String Bough::builtinTypeName(u8 bt) {
    switch (bt) {
        case (u8)BuiltinType::Null: return "Null";
        case (u8)BuiltinType::Object: return "Object";
        case (u8)BuiltinType::Array: return "Array";
        case (u8)BuiltinType::Bit: return "Bit";
        case (u8)BuiltinType::Number: return "Number";
        case (u8)BuiltinType::String: return "String";
        case (u8)BuiltinType::Tensor: return "Tensor";
        case (u8)BuiltinType::Link: return "Link";
        case (u8)BuiltinType::Commit: return "Commit";
        case (u8)BuiltinType::Comment: return "Comment";
        default: return "Null";
    }
}

bool Bough::isNull() const {
    return !hasValue() && children.isEmpty() && builtinType == (u8)BuiltinType::Null;
}

bool Bough::hasValue() const {
    return builtinType == (u8)BuiltinType::Bit || builtinType == (u8)BuiltinType::Number ||
           builtinType == (u8)BuiltinType::String || builtinType == (u8)BuiltinType::Tensor ||
           builtinType == (u8)BuiltinType::Link || builtinType == (u8)BuiltinType::Commit;
}

String Bough::asString() const {
    return hasValue() ? rawValue : String();
}

bool Bough::asBool() const {
    if (!hasValue()) return false;
    return rawValue == "true" || rawValue == "1";
}

Number Bough::asNumber() const {
    if (!hasValue()) return 0.0;
    return rawValue.toDouble();
}

i64 Bough::asInt() const {
    if (!hasValue()) return 0;
    return (i64)asNumber();
}

u64 Bough::asUint() const {
    if (!hasValue()) return 0;
    Number n = asNumber();
    return n >= 0.0 ? (u64)n : 0;
}

Tensor Bough::asTensor() const {
    if (!hasValue()) return Tensor();
    return Tensor::fromBinary(rawValue);
}

Bough* Bough::fromString(const String &val) {
    return new BoughString(val);
}

Bough* Bough::fromNumber(Number val) {
    return new BoughNumber(val);
}

Bough* Bough::fromBool(bool val) {
    return new BoughBit(val);
}

// -----------------------------------------------------------------------------
// Dynamic Handlers (handle / handleSet)
// -----------------------------------------------------------------------------

static bool handlerPatternMatches(const Path &pattern, const Path &actual) {
    if (pattern.isEmpty()) return false;
    if (pattern == actual) return true;
    if (pattern.toString() == "**" || pattern.toString() == "/**") return true;
    if (!pattern.match(actual).isEmpty()) return true;
    // Also match ignoring leading root "0" if one is relative and the other is rooted
    auto stripLeadingRoot = [](const Path &p) -> Path {
        if (p.isRoot() && p.size() > 1) {
            Path r;
            for (usz i = 1; i < p.size(); ++i) r.push(p[i]);
            return r;
        }
        return p;
    };
    Path pRel = stripLeadingRoot(pattern);
    Path aRel = stripLeadingRoot(actual);
    if (pRel == aRel) return true;
    return !pRel.match(aRel).isEmpty();
}

static u64 patternSpecificity(const Path &pat) {
    u64 score = 0;
    usz start = (pat.isRoot() && pat.size() > 1) ? 1 : 0;
    for (usz i = start; i < pat.size(); ++i) {
        if (pat[i] == "**") score += 0;
        else if (pat[i] == "*") score += 10;
        else score += 100;
    }
    return score;
}

void Bough::handleBoughGet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state) {
    BoughExtra ex = parseBoughExtra(state);
    usz cursor = 0;
    String san = sanitizePathWithArgs(path, ex.args, cursor);
    boughGetHandlers.push({Path(san), fn});
}

void Bough::handleBoughSet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state) {
    BoughExtra ex = parseBoughExtra(state);
    usz cursor = 0;
    String san = sanitizePathWithArgs(path, ex.args, cursor);
    boughSetHandlers.push({Path(san), fn});
}

bool Bough::dispatchSetHandlers(Path &targetPath, Bough &val, Bough &state) const {
    struct MatchItem {
        usz idx;
        u64 score;
    };
    for (int hop = 0; hop < 16; ++hop) {
        Array<MatchItem> matches;
        for (usz i = 0; i < boughSetHandlers.size(); ++i) {
            if (handlerPatternMatches(boughSetHandlers[i].pattern, targetPath) && boughSetHandlers[i].fn) {
                matches.push({i, patternSpecificity(boughSetHandlers[i].pattern)});
            }
        }
        Ksee::sort(matches.data(), matches.size(), [](const MatchItem &a, const MatchItem &b) {
            if (a.score != b.score) return a.score < b.score;
            return a.idx < b.idx;
        });
        bool redirected = false;
        for (usz m = 0; m < matches.size(); ++m) {
            Path before = targetPath;
            bool handled = boughSetHandlers[matches[m].idx].fn(targetPath, val, state);
            if (targetPath != before) {
                redirected = true;
                break;
            }
            if (handled) {
                return true;
            }
        }
        if (!redirected) break;
    }
    return false;
}

bool Bough::tryResolveReadHandler(Path &targetPath, Bough &out, Bough &state) const {
    struct MatchItem {
        usz idx;
        u64 score;
    };
    for (int hop = 0; hop < 16; ++hop) {
        Array<MatchItem> matches;
        for (usz i = 0; i < boughGetHandlers.size(); ++i) {
            if (handlerPatternMatches(boughGetHandlers[i].pattern, targetPath) && boughGetHandlers[i].fn) {
                matches.push({i, patternSpecificity(boughGetHandlers[i].pattern)});
            }
        }
        Ksee::sort(matches.data(), matches.size(), [](const MatchItem &a, const MatchItem &b) {
            if (a.score != b.score) return a.score < b.score;
            return a.idx < b.idx;
        });
        bool redirected = false;
        for (usz m = 0; m < matches.size(); ++m) {
            Path before = targetPath;
            bool handled = boughGetHandlers[matches[m].idx].fn(targetPath, out, state);
            if (targetPath != before) {
                redirected = true;
                break;
            }
            if (handled) {
                if (out.path.isEmpty()) {
                    String nm = targetPath.name();
                    if (!nm.isEmpty()) out.path = Path(nm);
                }
                Bough* realPar = const_cast<Bough*>(targetPath.isRoot() ? root() : this);
                usz startIdx = targetPath.isRoot() ? 1 : 0;
                for (usz k = startIdx; k + 1 < targetPath.size() && realPar; ++k) {
                    Bough* next = realPar->findNode(Path(unescapePathSegment(targetPath[k])));
                    if (!next) break;
                    realPar = next;
                }
                out.parent = realPar;
                return true;
            }
        }
        if (!redirected) break;
    }
    return false;
}

// -----------------------------------------------------------------------------
// Extra Options & Sanitization Helpers
// -----------------------------------------------------------------------------

BoughExtra parseBoughExtra(const Bough &extra) {
    BoughExtra ex;
    for (usz i = 0; i < extra.children.size(); ++i) {
        const Bough* ch = extra.children[i];
        if (!ch || ch->deleted != 0) continue;
        if (ch->path.isEmpty()) {
            ex.args.push(ch);
            continue;
        }
        String k = ch->path.toString();
        if (k == "key") {
            String v = ch->asString();
            if (!v.isEmpty()) ex.keyring.push(v);
        } else if (k == "encrypt") {
            ex.encryptKey = ch->asString();
        } else if (k == "actor") {
            ex.actor = ch->asString();
        } else if (k == "limit") {
            ex.limit = (usz)ch->asUint();
            ex.hasLimit = true;
        } else if (k == "paginate") {
            ex.paginate = (usz)ch->asUint();
            ex.hasPaginate = true;
        } else if (k == "order") {
            ex.orderBy = ch->asString();
        } else if (k == "orderAsc") {
            ex.orderAsc = ch->asBool();
        } else if (k == "soft") {
            ex.hasSoft = true;
            ex.softDelete = ch->asBool();
        }
    }
    if (ex.hasLimit && ex.hasPaginate) {
        ex.offset = ex.limit * ex.paginate;
    }
    return ex;
}

String unescapePathSegment(const String &s) {
    String out;
    for (usz i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] != '.') {
            i++;
            out.push(s[i]);
        } else {
            out.push(s[i]);
        }
    }
    return out;
}

static String escapeForSelector(const String &s) {
    String out;
    for (usz i = 0; i < s.size(); ++i) {
        char c = (char)s[i];
        if (c == '\\' || c == '/' || c == '*' || c == '?' ||
            c == ':' || c == '@' || c == '[' || c == ']' || c == '$' ||
            c == '(' || c == ')' || c == '&' || c == '=' || c == '<' || c == '>') {
            out.push('\\');
        }
        out.push((u8)c);
    }
    return out;
}

String sanitizePathWithArgs(const String &rawPath, const Array<const Bough*> &args, usz &argCursor) {
    String out;
    bool inPredicate = false;
    bool inPredRhs = false;
    int parenDepth = 0;

    for (usz i = 0; i < rawPath.size(); ++i) {
        char c = (char)rawPath[i];
        if (c == '\\' && i + 1 < rawPath.size()) {
            out.push((u8)c);
            out.push(rawPath[i + 1]);
            i++;
            continue;
        }
        if (c == '(') parenDepth++;
        else if (c == ')' && parenDepth > 0) parenDepth--;

        if (c == '/' && parenDepth == 0) {
            inPredicate = false;
            inPredRhs = false;
            out.push((u8)c);
            continue;
        }
        if (!inPredicate && c == '?' && parenDepth == 0) {
            inPredicate = true;
            inPredRhs = false;
            out.push((u8)c);
            continue;
        }
        if (inPredicate && parenDepth == 0) {
            if (c == '&') {
                inPredRhs = false;
                out.push((u8)c);
                continue;
            }
            if (c == '=' || c == '<' || c == '>' || c == '@') {
                inPredRhs = true;
                out.push((u8)c);
                continue;
            }
        }

        if (c == '$') {
            if (argCursor < args.size() && args[argCursor]) {
                if (inPredRhs) {
                    out.push('$');
                    out += String::fromNumber((u64)argCursor);
                } else {
                    out += escapeForSelector(args[argCursor]->asString());
                }
                argCursor++;
            } else {
                out.push('\\');
                out.push('$');
            }
            continue;
        }

        out.push((u8)c);
    }
    return out;
}

// -----------------------------------------------------------------------------
// Permissions, Ownership, Groups & ::sign Verification
// -----------------------------------------------------------------------------

static bool isAclMetaName(const String &name) {
    return name == "::owner" || name == "::write" || name == "::noWrite" ||
           name == "::read" || name == "::noRead" || name == "::group";
}

static bool actorInList(const String &val, const Array<String> &actors) {
    for (usz i = 0; i < actors.size(); ++i) {
        if (actors[i] == val) return true;
    }
    return false;
}

static bool ruleMatchesActors(const Bough* ruleNode, const Array<String> &actors) {
    if (!ruleNode || ruleNode->deleted != 0) return false;
    if (ruleNode->isArray()) {
        for (usz i = 0; i < ruleNode->children.size(); ++i) {
            const Bough* ch = ruleNode->children[i];
            if (!ch || ch->deleted != 0) continue;
            String v = ch->asString();
            if (v == "*" || actorInList(v, actors)) return true;
        }
        return false;
    }
    String v = ruleNode->asString();
    return v == "*" || actorInList(v, actors);
}

static void collectChainToRoot(const Bough* node, Array<const Bough*> &chainOut) {
    Array<const Bough*> rev;
    const Bough* cur = node;
    while (cur) {
        rev.push(cur);
        cur = cur->parent;
    }
    for (long long i = (long long)rev.size() - 1; i >= 0; --i) {
        chainOut.push(rev[(usz)i]);
    }
}

bool checkBoughPermission(const Bough* rootNode,
                          const Bough* targetNode,
                          const String &actor,
                          PermAction action,
                          const String &targetLeafName) {
    (void)rootNode;
    if (actor.isEmpty() || !targetNode) return true;

    Array<const Bough*> chain;
    collectChainToRoot(targetNode, chain);

    // 1. Collect ::group memberships along path from root down to targetNode
    Array<String> effectiveActors;
    effectiveActors.push(actor);
    for (usz i = 0; i < chain.size(); ++i) {
        const Bough* n = chain[i];
        for (usz c = 0; c < n->children.size(); ++c) {
            const Bough* ch = n->children[c];
            if (!ch || ch->deleted != 0) continue;
            if (ch->path.name() == "::group") {
                String gName = ch->asString();
                if (gName.isEmpty()) continue;
                for (usz m = 0; m < ch->children.size(); ++m) {
                    const Bough* mem = ch->children[m];
                    if (mem && mem->deleted == 0 && mem->asString() == actor) {
                        if (!actorInList(gName, effectiveActors)) {
                            effectiveActors.push(gName);
                        }
                        break;
                    }
                }
            }
        }
    }

    // 2. Find most specific ::owner(s) ("sun & shadow")
    const Bough* ownerHost = nullptr;
    for (long long i = (long long)chain.size() - 1; i >= 0; --i) {
        const Bough* n = chain[(usz)i];
        for (usz c = 0; c < n->children.size(); ++c) {
            const Bough* ch = n->children[c];
            if (ch && ch->deleted == 0 && ch->path.name() == "::owner") {
                ownerHost = n;
                break;
            }
        }
        if (ownerHost) break;
    }
    if (ownerHost) {
        for (usz c = 0; c < ownerHost->children.size(); ++c) {
            const Bough* ch = ownerHost->children[c];
            if (ch && ch->deleted == 0 && ch->path.name() == "::owner") {
                if (actorInList(ch->asString(), effectiveActors)) {
                    return true; // Owner can always read, write, remove, and manage ACLs
                }
            }
        }
        // Non-owners cannot modify ownership / ACL / group nodes once an owner exists
        if (action == PermAction::WRITE && isAclMetaName(targetLeafName)) {
            return false;
        }
    }

    // 3. Check ::write/::noWrite or ::read/::noRead from most specific to least specific
    const String allowKey = (action == PermAction::WRITE) ? "::write" : "::read";
    const String denyKey = (action == PermAction::WRITE) ? "::noWrite" : "::noRead";
    for (long long i = (long long)chain.size() - 1; i >= 0; --i) {
        const Bough* n = chain[(usz)i];
        bool allowMatched = false;
        bool denyMatched = false;
        for (usz c = 0; c < n->children.size(); ++c) {
            const Bough* ch = n->children[c];
            if (!ch || ch->deleted != 0) continue;
            String nm = ch->path.name();
            if (nm == allowKey && ruleMatchesActors(ch, effectiveActors)) {
                allowMatched = true;
                break;
            }
            if (nm == denyKey && ruleMatchesActors(ch, effectiveActors)) {
                denyMatched = true;
            }
        }
        if (allowMatched) return true;  // allow has priority over deny at same level
        if (denyMatched) return false;
    }

    return true; // Default: allow
}

bool checkBoughPathPermission(const Bough* startNode,
                              const Path &targetPath,
                              const String &actor,
                              PermAction action) {
    if (actor.isEmpty() || !startNode) return true;
    Path cleanP = targetPath.hasRange() ? targetPath.stripRange() : targetPath;
    const Bough* curr = cleanP.isRoot() ? startNode->root() : startNode;
    usz startIdx = cleanP.isRoot() ? 1 : 0;
    for (usz i = startIdx; i < cleanP.size(); ++i) {
        String segName = unescapePathSegment(cleanP[i]);
        const Bough* next = curr->findNode(Path(segName));
        if (!next) break;
        curr = next;
    }
    return checkBoughPermission(startNode->root(), curr, actor, action, cleanP.name());
}

static void stripAllSignsRec(Bough* node) {
    if (!node) return;
    for (long long i = (long long)node->children.size() - 1; i >= 0; --i) {
        Bough* ch = node->children[(usz)i];
        if (!ch || ch->path.name() == "::sign") {
            delete ch;
            node->children.remove((usz)i);
        } else {
            stripAllSignsRec(ch);
        }
    }
}

static Array<String> findNearestOwnerKeys(const Bough* node, const Bough* fallbackParent) {
    Array<String> keys;
    const Bough* cur = node;
    bool usedFallback = false;
    while (cur) {
        for (usz i = 0; i < cur->children.size(); ++i) {
            const Bough* ch = cur->children[i];
            if (ch && ch->deleted == 0 && ch->path.name() == "::owner") {
                keys.push(ch->asString());
            }
        }
        if (!keys.isEmpty()) return keys;
        if (cur->parent) {
            cur = cur->parent;
        } else if (!usedFallback && fallbackParent) {
            cur = fallbackParent;
            usedFallback = true;
        } else {
            break;
        }
    }
    return keys;
}

bool verifySubtreeSigns(const Bough* rootNode,
                        const Bough* node,
                        const Bough* contextParent) {
    (void)rootNode;
    if (!node) return true;
    if (node->path.name() == "::sign") {
        const Bough* par = node->parent ? node->parent : contextParent;
        if (!par) return false;
        Array<String> ownerKeys = findNearestOwnerKeys(par, (par == contextParent) ? nullptr : contextParent);
        if (ownerKeys.isEmpty()) return false;

        Bough* canonical = par->clone();
        stripAllSignsRec(canonical);
        String msg = petrify(*canonical);
        delete canonical;

        String sig = node->asString();
        for (usz i = 0; i < ownerKeys.size(); ++i) {
            if (ownerKeys[i].size() == 32 && Ksee::edVerify(ownerKeys[i], msg, sig)) {
                return true;
            }
        }
        return false;
    }

    for (usz i = 0; i < node->children.size(); ++i) {
        const Bough* ch = node->children[i];
        if (ch && ch->deleted == 0) {
            if (!verifySubtreeSigns(rootNode, ch, contextParent)) {
                return false;
            }
        }
    }
    return true;
}

// -----------------------------------------------------------------------------
// Direct Path Indexing (getNode, get, has, deleteKey, push, set, generate)
// -----------------------------------------------------------------------------

static bool isPrefixOf(const Path &prefix, const Path &full) {
    if (prefix.size() > full.size()) return false;
    for (usz i = 0; i < prefix.size(); ++i) {
        if (prefix[i] != full[i]) return false;
    }
    return true;
}

static Path slicePath(const Path &p, usz start) {
    Path out;
    for (usz i = start; i < p.size(); ++i) {
        out.push(p[i]);
    }
    return out;
}

Bough* Bough::findNode(const Path &target) const {
    if (target.isEmpty()) return const_cast<Bough*>(this);
    if (target.isRoot()) {
        Path sub = slicePath(target, 1);
        return root()->findNode(sub);
    }
    if (target[0] == ".") {
        return findNode(slicePath(target, 1));
    }
    if (target[0] == ".." || (target.size() >= 2 && target[0] == "1" && target[1] == "1")) {
        if (!parent) return nullptr;
        usz skip = (target[0] == "..") ? 1 : 2;
        return parent->findNode(slicePath(target, skip));
    }

    for (usz i = 0; i < children.size(); ++i) {
        Bough* ch = children[i];
        if (!ch || ch->deleted != 0) continue;
        if (ch->path == target) {
            return ch;
        }
        if (ch->path.size() == 1 && target.size() >= 1 && ch->path[0] == unescapePathSegment(target[0])) {
            if (target.size() == 1) return ch;
            Path remaining = slicePath(target, 1);
            Bough* eff = ch;
            if (ch->isLink()) {
                eff = resolveLinkTarget(ch);
            } else if (ch->isCommit()) {
                eff = const_cast<Bough*>(this)->root()->resolveCommitTree(ch);
            }
            if (!eff) return nullptr;
            Bough* res = eff->findNode(remaining);
            if (res) return res;
        } else if (isPrefixOf(ch->path, target) && !ch->path.isEmpty()) {
            Path remaining = slicePath(target, ch->path.size());
            Bough* eff = ch;
            if (ch->isLink()) {
                eff = resolveLinkTarget(ch);
            } else if (ch->isCommit()) {
                eff = const_cast<Bough*>(this)->root()->resolveCommitTree(ch);
            }
            if (!eff) return nullptr;
            Bough* res = eff->findNode(remaining);
            if (res) return res;
        }
    }
    return nullptr;
}

Bough* Bough::findNode(const String &target, const Bough &extra) const {
    BoughExtra ex = parseBoughExtra(extra);
    usz argCursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);

    bool hasSelectorSyntax = false;
    for (usz i = 0; i < sanTarget.size(); ++i) {
        char c = (char)sanTarget[i];
        if (c == '*' || c == '?' || c == ':' || c == '\\' || c == '@') {
            hasSelectorSyntax = true;
            break;
        }
    }
    if (!hasSelectorSyntax && ex.args.isEmpty()) {
        return findNode(Path(sanTarget));
    }
    Bough extraFirst = extra;
    if (!extraFirst.findNode(Path("limit"))) {
        extraFirst.addChild(new BoughNumber(Path("limit"), 1.0));
    }
    Array<Bough*> res = queryAll(target, extraFirst);
    return res.isEmpty() ? nullptr : res[0];
}

Bough Bough::query(const String &target, const Bough &state) const {
    Bough curState = state;
    BoughExtra ex = parseBoughExtra(curState);
    usz cursor = 0;
    String san = sanitizePathWithArgs(target, ex.args, cursor);
    Path curPath(san);

    if (!boughGetHandlers.isEmpty()) {
        Bough out;
        if (tryResolveReadHandler(curPath, out, curState)) {
            ex = parseBoughExtra(curState);
            if (ex.actor.isEmpty() || checkBoughPermission(root(), &out, ex.actor, PermAction::READ)) {
                out.parent = nullptr;
                return out;
            }
            return Bough();
        }
    }

    Bough* n = findNode(curPath.toString(), curState);
    if (!n) return Bough();
    if (n->isCommit()) {
        String fullBin = resolveCommitBinary(n);
        BoughString out(n->path, fullBin);
        out.builtinType = (u8)BuiltinType::Commit;
        out.type = n->type;
        out.encryptionKey = n->encryptionKey;
        return out;
    }
    Bough* cloned = n->clone();
    Bough out = Ksee::Move(*cloned);
    if (out.rawValue.isEmpty() && n->hasValue()) {
        out.rawValue = n->asString();
    }
    delete cloned;
    return out;
}

bool Bough::has(const String &target, const Bough &state) const {
    Bough curState = state;
    BoughExtra ex = parseBoughExtra(curState);
    usz cursor = 0;
    String san = sanitizePathWithArgs(target, ex.args, cursor);
    Path curPath(san);
    if (!boughGetHandlers.isEmpty()) {
        Bough out;
        if (tryResolveReadHandler(curPath, out, curState)) {
            ex = parseBoughExtra(curState);
            return ex.actor.isEmpty() || checkBoughPermission(root(), &out, ex.actor, PermAction::READ);
        }
    }
    return findNode(curPath.toString(), curState) != nullptr;
}

bool Bough::deleteKey(const Path &target) {
    if (target.isEmpty()) return false;
    bool removed = false;
    for (long long i = (long long)children.size() - 1; i >= 0; --i) {
        Bough* ch = children[(usz)i];
        if (ch->path == target) {
            if (ch->isCommit()) {
                materializeDependentCommits(ch);
                root()->_commitTreeCache.remove(ch);
            }
            delete ch;
            children.remove((usz)i);
            removed = true;
        } else if (isPrefixOf(ch->path, target) && !ch->path.isEmpty()) {
            Path remaining = slicePath(target, ch->path.size());
            if (ch->deleteKey(remaining)) {
                if (ch->children.isEmpty() && ch->isNull()) {
                    if (ch->isCommit()) {
                        materializeDependentCommits(ch);
                        root()->_commitTreeCache.remove(ch);
                    }
                    delete ch;
                    children.remove((usz)i);
                }
                removed = true;
            }
        }
    }
    return removed;
}

bool Bough::remove(const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);
    if (!boughSetHandlers.isEmpty()) {
        Path rp(sanTarget);
        Bough delMarker(Path(rp.name()));
        delMarker.deleted = 1;
        Bough curState = extra;
        if (dispatchSetHandlers(rp, delMarker, curState)) return true;
    }
    bool softDelete = ex.hasSoft ? ex.softDelete : false;
    Bough qEx;
    for (usz i = 0; i < extra.children.size(); ++i) {
        if (extra.children[i] && extra.children[i]->path.toString() != "actor") {
            qEx.addChild(extra.children[i]->clone());
        }
    }
    Array<Bough*> matches = queryAll(target, qEx);
    if (matches.isEmpty()) return false;
    if (!ex.actor.isEmpty()) {
        for (usz i = 0; i < matches.size(); ++i) {
            if (!checkBoughPermission(root(), matches[i], ex.actor, PermAction::WRITE, matches[i]->path.name())) {
                return false;
            }
        }
    }
    u64 ts = softDelete ? epochMillis() : 0;
    if (softDelete && ts == 0) ts = 1;

    bool anyRemoved = false;
    for (usz i = 0; i < matches.size(); ++i) {
        Bough* m = matches[i];
        if (!m || !m->parent) continue;
        if (softDelete) {
            m->deleted = ts;
            anyRemoved = true;
        } else {
            Bough* p = m->parent;
            for (long long k = (long long)p->children.size() - 1; k >= 0; --k) {
                if (p->children[(usz)k] == m) {
                    delete m;
                    p->children.remove((usz)k);
                    anyRemoved = true;
                    break;
                }
            }
        }
    }
    return anyRemoved;
}

Bough* Bough::push(const Path &target) {
    Bough* existing = findNode(target);
    if (existing) return existing;

    Bough* n = new Bough(target);
    n->parent = this;
    children.push(n);
    return n;
}

Bough* Bough::push(Bough* child) {
    return addChild(child);
}

Bough* Bough::push(const String &target, const Bough &bough, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz argCursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);

    Path full(sanTarget);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(this, full, ex.actor, PermAction::WRITE)) {
        return nullptr;
    }

    Bough* base = full.isRoot() ? root() : this;
    usz startIdx = full.isRoot() ? 1 : 0;
    const Bough* ctxPar = base;
    for (usz i = startIdx; i + 1 < full.size(); ++i) {
        Path segP(unescapePathSegment(full[i]));
        Bough* next = const_cast<Bough*>(ctxPar)->findNode(segP);
        if (!next) break;
        ctxPar = next;
    }

    Bough* child = bough.clone();
    if (full.size() > startIdx) {
        child->path = Path(unescapePathSegment(full[full.size() - 1]));
    }
    if (!verifySubtreeSigns(root(), child, ctxPar)) {
        delete child;
        return nullptr;
    }

    for (usz i = startIdx; i + 1 < full.size(); ++i) {
        Path segP(unescapePathSegment(full[i]));
        Bough* next = base->findNode(segP);
        if (!next) next = base->push(segP);
        if (next && next->isLink()) {
            if (Bough* lt = resolveLinkTarget(next)) next = lt;
        }
        base = next;
    }
    if (!ex.encryptKey.isEmpty()) child->encryptionKey = ex.encryptKey;
    return base->addChild(child);
}

Bough* Bough::setNode(const String &target, const Bough &bough, const Bough &extra, bool *handledOut) {
    if (handledOut) *handledOut = false;
    BoughExtra ex = parseBoughExtra(extra);
    usz argCursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);

    Path full(sanTarget);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(this, full, ex.actor, PermAction::WRITE)) {
        return nullptr;
    }

    Bough valCopy = bough;
    Bough curState = extra;
    if (!boughSetHandlers.isEmpty() && dispatchSetHandlers(full, valCopy, curState)) {
        if (handledOut) *handledOut = true;
        return nullptr;
    }

    // If pattern matches an existing node, replace the first found
    Bough qEx;
    for (usz i = 0; i < extra.children.size(); ++i) {
        if (extra.children[i] && extra.children[i]->path.toString() != "actor") {
            qEx.addChild(extra.children[i]->clone());
        }
    }
    Array<Bough*> matches = queryAll(sanTarget, qEx);
    if (!matches.isEmpty() && matches[0]) {
        Bough* existing = matches[0];
        Bough* par = existing->parent;
        Bough* replacement = bough.clone();
        replacement->path = existing->path;
        if (!verifySubtreeSigns(root(), replacement, par ? par : existing)) {
            delete replacement;
            return nullptr;
        }
        if (!existing->encryptionKey.isEmpty()) {
            replacement->encryptionKey = existing->encryptionKey;
        }
        if (par) {
            for (usz i = 0; i < par->children.size(); ++i) {
                if (par->children[i] == existing) {
                    delete existing;
                    replacement->parent = par;
                    par->children[i] = replacement;
                    return replacement;
                }
            }
        }
        *existing = Ksee::Move(*replacement);
        delete replacement;
        return existing;
    }

    // Create new node at concrete path
    Bough* base = full.isRoot() ? root() : this;
    usz startIdx = full.isRoot() ? 1 : 0;
    const Bough* ctxPar = base;
    for (usz i = startIdx; i + 1 < full.size(); ++i) {
        Path segP(unescapePathSegment(full[i]));
        Bough* next = const_cast<Bough*>(ctxPar)->findNode(segP);
        if (!next) break;
        ctxPar = next;
    }

    Bough* child = bough.clone();
    if (full.size() > startIdx) {
        child->path = Path(unescapePathSegment(full[full.size() - 1]));
    }
    if (!verifySubtreeSigns(root(), child, ctxPar)) {
        delete child;
        return nullptr;
    }

    for (usz i = startIdx; i + 1 < full.size(); ++i) {
        Path segP(unescapePathSegment(full[i]));
        Bough* next = base->findNode(segP);
        if (!next) next = base->push(segP);
        if (next && next->isLink()) {
            if (Bough* lt = resolveLinkTarget(next)) next = lt;
        }
        base = next;
    }
    if (full.size() > startIdx) {
        Path leaf(unescapePathSegment(full[full.size() - 1]));
        base->deleteKey(leaf);
        child->path = leaf;
    }
    if (!ex.encryptKey.isEmpty()) child->encryptionKey = ex.encryptKey;
    return base->addChild(child);
}

bool Bough::set(const String &target, const Bough &bough, const Bough &extra) {
    bool handled = false;
    Bough* res = setNode(target, bough, extra, &handled);
    return handled || res != nullptr;
}

Path Bough::generate(const Path &target) const {
    const Bough* node = (target.isEmpty() || target == this->path) ? this : findNode(target);
    u64 idx = 0;
    while (true) {
        String suffix = String::fromNumber(idx);
        bool exists = false;
        if (node) {
            for (usz i = 0; i < node->children.size(); ++i) {
                if (node->children[i] && node->children[i]->deleted == 0) {
                    String cName = node->children[i]->path.toString();
                    if (cName == suffix || (node->children[i]->path.size() == 1 && node->children[i]->path[0] == suffix)) {
                        exists = true;
                        break;
                    }
                }
            }
        }
        if (!exists) {
            if (target.isEmpty() || target.toString() == "") {
                return Path(suffix);
            }
            String baseStr = target.toString();
            if (baseStr.includes("/")) {
                if (baseStr.endsWith("/")) return Path(baseStr + suffix);
                return Path(baseStr + "/" + suffix);
            } else {
                return Path(baseStr + "." + suffix);
            }
        }
        idx++;
    }
}

// -----------------------------------------------------------------------------
// Link & Commit
// -----------------------------------------------------------------------------

BoughString* Bough::link(const String &path, const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz argCursor = 0;
    String sanPath = sanitizePathWithArgs(path, ex.args, argCursor);
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);
    return dynamic_cast<BoughString*>(writeNode<Link>(sanPath, Link(sanTarget), extra));
}

static const char KSEE_CDIFF_MAGIC[11] = {'K','S','E','E','_','C','D','I','F','F','\0'};

static bool isCommitDiffBlob(const String &s) {
    if (s.size() < 11) return false;
    for (usz i = 0; i < 11; ++i) {
        if (s[i] != KSEE_CDIFF_MAGIC[i]) return false;
    }
    return true;
}

static String encodeCommitDiff(const String &baseName, const String &baseBin, const String &newBin) {
    usz prefix = 0;
    usz minLen = (baseBin.size() < newBin.size()) ? baseBin.size() : newBin.size();
    while (prefix < minLen && baseBin[prefix] == newBin[prefix]) {
        prefix++;
    }
    usz suffix = 0;
    while (suffix < (minLen - prefix) &&
           baseBin[baseBin.size() - 1 - suffix] == newBin[newBin.size() - 1 - suffix]) {
        suffix++;
    }
    String mid = newBin.substring(prefix, newBin.size() - suffix);
    String out;
    for (usz i = 0; i < 11; ++i) out.push((u8)KSEE_CDIFF_MAGIC[i]);
    out.pushVarLong((long long)baseName.size());
    out += baseName;
    out.pushVarLong((long long)prefix);
    out.pushVarLong((long long)suffix);
    out.pushVarLong((long long)mid.size());
    out += mid;
    return out;
}

Bough* Bough::resolveLinkTarget(const Bough* linkNode, int maxHops) {
    const Bough* cur = linkNode;
    for (int hop = 0; hop < maxHops && cur && cur->isLink(); ++hop) {
        String targetStr = cur->asString();
        if (targetStr.isEmpty()) return nullptr;
        Bough* next = cur->root()->findNode(Path(targetStr));
        if (!next || next == cur) return nullptr;
        cur = next;
    }
    if (!cur || cur->isLink()) return nullptr;
    return const_cast<Bough*>(cur);
}

String Bough::resolveCommitBinary(const Bough* commitNode, int maxDepth) {
    if (!commitNode || maxDepth <= 0) return String();
    String raw = commitNode->asString();
    if (!isCommitDiffBlob(raw)) return raw;

    usz off = 11;
    auto bnLen = raw.peekVarLong(off);
    if (bnLen.error || bnLen.value < 0) return String();
    off += bnLen.bytes;
    if (off + (usz)bnLen.value > raw.size()) return String();
    String baseName = raw.substring(off, off + (usz)bnLen.value);
    off += (usz)bnLen.value;

    auto prefV = raw.peekVarLong(off);
    if (prefV.error || prefV.value < 0) return String();
    off += prefV.bytes;
    auto sufV = raw.peekVarLong(off);
    if (sufV.error || sufV.value < 0) return String();
    off += sufV.bytes;
    auto midV = raw.peekVarLong(off);
    if (midV.error || midV.value < 0) return String();
    off += midV.bytes;
    if (off + (usz)midV.value > raw.size()) return String();
    String mid = raw.substring(off, off + (usz)midV.value);

    const Bough* par = commitNode->parent;
    if (!par) return String();
    const Bough* baseNode = par->findNode(Path(baseName));
    if (!baseNode || !baseNode->isCommit() || baseNode == commitNode) return String();

    String baseBin = resolveCommitBinary(baseNode, maxDepth - 1);
    usz pLen = (usz)prefV.value;
    usz sLen = (usz)sufV.value;
    if (pLen > baseBin.size() || sLen > baseBin.size() || pLen + sLen > baseBin.size()) return String();
    return baseBin.substring(0, pLen) + mid + baseBin.substring(baseBin.size() - sLen);
}

Bough* Bough::resolveCommitTree(const Bough* commitNode) const {
    if (!commitNode || !commitNode->isCommit()) return nullptr;
    Bough* r = const_cast<Bough*>(this)->root();
    if (Bough** cached = r->_commitTreeCache.get(commitNode)) {
        return *cached;
    }
    String bin = resolveCommitBinary(commitNode);
    if (bin.isEmpty()) return nullptr;
    Bough* tree = new Bough();
    usz bytesRead = 0;
    if (!tree->readFromBinary((const u8*)bin.data(), bin.size(), bytesRead)) {
        delete tree;
        return nullptr;
    }
    r->_commitTreeNodes.push(tree);
    r->_commitTreeCache.put(commitNode, tree);
    return tree;
}

void Bough::materializeDependentCommits(const Bough* baseNode) {
    if (!baseNode || !baseNode->isCommit()) return;
    String baseName = baseNode->path.toString();
    for (usz i = 0; i < children.size(); ++i) {
        Bough* sib = children[i];
        if (!sib || sib == baseNode || sib->deleted != 0 || !sib->isCommit()) continue;
        String raw = sib->asString();
        if (!isCommitDiffBlob(raw)) continue;
        usz off = 11;
        auto bnLen = raw.peekVarLong(off);
        if (bnLen.error || bnLen.value < 0) continue;
        off += bnLen.bytes;
        if (off + (usz)bnLen.value > raw.size()) continue;
        String refName = raw.substring(off, off + (usz)bnLen.value);
        if (refName == baseName) {
            String fullBin = resolveCommitBinary(sib);
            if (auto* typed = dynamic_cast<BoughString*>(sib)) {
                typed->value = fullBin;
                typed->rawValue = fullBin;
                typed->builtinType = (u8)BuiltinType::Commit;
            }
        }
    }
}

BoughString* Bough::commit(const String &path, const String &target, const Bough &extra) {
    BoughExtra ex = parseBoughExtra(extra);
    usz argCursor = 0;
    String sanPath = sanitizePathWithArgs(path, ex.args, argCursor);
    String sanTarget = sanitizePathWithArgs(target, ex.args, argCursor);
    if (!ex.actor.isEmpty() && !checkBoughPathPermission(this, Path(sanTarget), ex.actor, PermAction::READ)) {
        return nullptr;
    }
    Bough* targetNode = findNode(Path(sanTarget));
    String frozen = targetNode ? targetNode->toBinary() : sanTarget;

    // Intelligently store as a prefix/suffix diff if a sibling Commit yields a smaller blob
    Path pFull(sanPath);
    Bough* destParent = pFull.isRoot() ? root() : this;
    usz startIdx = pFull.isRoot() ? 1 : 0;
    for (usz i = startIdx; i + 1 < pFull.size() && destParent; ++i) {
        destParent = destParent->findNode(Path(unescapePathSegment(pFull[i])));
        if (destParent && destParent->isLink()) destParent = resolveLinkTarget(destParent);
    }
    String leafName = (pFull.size() > startIdx) ? unescapePathSegment(pFull[pFull.size() - 1]) : String();
    String bestPayload = frozen;
    if (destParent) {
        if (Bough* oldSame = destParent->findNode(Path(leafName))) {
            if (oldSame->isCommit()) {
                destParent->materializeDependentCommits(oldSame);
                root()->_commitTreeCache.remove(oldSame);
            }
        }
        for (long long i = (long long)destParent->children.size() - 1; i >= 0; --i) {
            Bough* sib = destParent->children[(usz)i];
            if (!sib || sib->deleted != 0 || !sib->isCommit()) continue;
            if (sib->path.toString() == leafName) continue;
            String baseBin = resolveCommitBinary(sib);
            if (!baseBin.isEmpty()) {
                String diffBlob = encodeCommitDiff(sib->path.toString(), baseBin, frozen);
                if (diffBlob.size() < bestPayload.size()) {
                    bestPayload = diffBlob;
                }
            }
            break; // check most recent sibling commit
        }
    }

    return dynamic_cast<BoughString*>(writeNode<Commit>(sanPath, Commit(bestPayload), extra));
}

// -----------------------------------------------------------------------------
// Selector Query Engine (*, **, :Type, #tag, ?predicates, (), [idx], @ HNSW)
// -----------------------------------------------------------------------------

namespace {

struct SelectorSegment {
    bool isDoubleStar = false;
    bool isWildcard = false;
    bool isParent = false;  // ".."
    bool isSelf = false;    // "."
    String name;            // Unescaped base name (before first '.')
    String typeFilter;      // After ':'
    Array<String> tags;     // Dot-separated tags in order (empty parts ignored)
    String predicate;       // After '?'
};

static Array<String> splitByDotRaw(const String &s) {
    Array<String> out;
    usz start = 0;
    for (usz i = 0; i < s.size(); ++i) {
        if (s[i] == '.') {
            out.push(s.substring(start, i));
            start = i + 1;
        }
    }
    out.push(s.substring(start));
    return out;
}

static String unescapeSegment(const String &s) {
    String out;
    for (usz i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            i++;
            out.push(s[i]);
        } else {
            out.push(s[i]);
        }
    }
    return out;
}

static Array<String> splitSelectorSegments(const String &sel, bool &fromRoot) {
    Array<String> segs;
    usz i = 0;
    fromRoot = false;
    if (i < sel.size() && sel[i] == '/') {
        fromRoot = true;
        i++;
    }
    int parenDepth = 0;
    String curr;
    while (i < sel.size()) {
        char c = (char)sel[i];
        if (c == '\\' && i + 1 < sel.size()) {
            curr.push((u8)c);
            curr.push(sel[i + 1]);
            i += 2;
            continue;
        }
        if (c == '(') parenDepth++;
        else if (c == ')' && parenDepth > 0) parenDepth--;
        if (c == '/' && parenDepth == 0) {
            if (!curr.isEmpty()) segs.push(curr);
            curr = "";
        } else {
            curr.push((u8)c);
        }
        i++;
    }
    if (!curr.isEmpty()) segs.push(curr);
    return segs;
}

static SelectorSegment parseSelectorSegment(const String &raw) {
    SelectorSegment seg;
    if (raw == "**") {
        seg.isDoubleStar = true;
        return seg;
    }
    if (raw == "..") {
        seg.isParent = true;
        return seg;
    }
    if (raw == ".") {
        seg.isSelf = true;
        return seg;
    }

    // Extract ?predicate first (outside parentheses/escapes)
    long long qPos = -1;
    int parenDepth = 0;
    for (usz i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\') { i++; continue; }
        if (raw[i] == '(') parenDepth++;
        else if (raw[i] == ')' && parenDepth > 0) parenDepth--;
        else if (raw[i] == '?' && parenDepth == 0) { qPos = (long long)i; break; }
    }
    String head = (qPos >= 0) ? raw.substring(0, (usz)qPos) : raw;
    if (qPos >= 0) seg.predicate = raw.substring((usz)qPos + 1);

    // Extract :Type from head
    String namePart;
    usz i = 0;
    while (i < head.size()) {
        if (head[i] == '\\' && i + 1 < head.size() && head[i + 1] != '.') {
            namePart.push(head[i]);
            namePart.push(head[i + 1]);
            i += 2;
            continue;
        }
        if (head[i] == ':') break;
        namePart.push(head[i]);
        i++;
    }

    if (i < head.size() && head[i] == ':') {
        i++;
        String tok;
        while (i < head.size()) {
            if (head[i] == '\\' && i + 1 < head.size()) {
                tok.push(head[i + 1]);
                i += 2;
                continue;
            }
            tok.push(head[i++]);
        }
        seg.typeFilter = tok;
    }

    if (namePart == "..") {
        seg.isParent = true;
        return seg;
    }
    if (namePart == ".") {
        seg.isSelf = true;
        return seg;
    }

    Array<String> dotParts = splitByDotRaw(namePart);
    String baseRaw = dotParts.isEmpty() ? String() : dotParts[0];
    if (baseRaw.isEmpty() || baseRaw == "*") {
        seg.isWildcard = true;
    } else {
        seg.name = unescapeSegment(baseRaw);
    }
    for (usz d = 1; d < dotParts.size(); ++d) {
        if (!dotParts[d].isEmpty()) {
            seg.tags.push(unescapeSegment(dotParts[d]));
        }
    }
    return seg;
}

static bool matchesDotNameAndTags(const String &chName, const SelectorSegment &seg) {
    Array<String> chParts = splitByDotRaw(chName);
    String chBase = chParts.isEmpty() ? String() : chParts[0];
    if (!seg.isWildcard && chBase != seg.name) return false;
    if (seg.tags.isEmpty()) return true;

    Array<String> chTags;
    for (usz j = 1; j < chParts.size(); ++j) {
        if (!chParts[j].isEmpty()) chTags.push(chParts[j]);
    }
    Array<bool> used;
    used.allocate(chTags.size());
    for (usz j = 0; j < chTags.size(); ++j) used.push(false);

    usz wildCount = 0;
    for (usz i = 0; i < seg.tags.size(); ++i) {
        if (seg.tags[i] == "*") {
            wildCount++;
            continue;
        }
        bool found = false;
        for (usz j = 0; j < chTags.size(); ++j) {
            if (!used[j] && chTags[j] == seg.tags[i]) {
                used[j] = true;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    if (wildCount > 0) {
        usz avail = 0;
        for (usz j = 0; j < chTags.size(); ++j) {
            if (!used[j]) avail++;
        }
        if (avail < wildCount) return false;
    }
    return true;
}

static bool matchesTypeFilter(const Bough* node, const String &tf) {
    if (tf.isEmpty()) return true;
    if (node->type == tf) return true;
    if (Bough::builtinTypeName(node->builtinType) == tf) return true;
    if ((tf == "bool" || tf == "bit") && node->builtinType == (u8)Bough::BuiltinType::Bit) return true;
    if ((tf == "f32" || tf == "f64") && node->builtinType == (u8)Bough::BuiltinType::Number) return true;
    return false;
}

// Resolve a relative path with optional [index] on a candidate node
static bool resolveOperand(const Bough* node, const String &expr, f64 &numOut, String &strOut, Tensor &tenOut, bool &isNum, bool &isTen) {
    isNum = false;
    isTen = false;
    String s = expr.trim();
    if (s.startsWith("*?")) {
        s = s.substring(2).trim();
    }
    while (s.size() >= 2 && s.startsWith("(") && s.endsWith(")")) {
        s = s.substring(1, s.size() - 1).trim();
    }

    // Check trailing [index]
    long long bracketIdx = -1;
    bool hasBracket = false;
    if (s.endsWith("]")) {
        long long openB = -1;
        for (long long k = (long long)s.size() - 1; k >= 0; --k) {
            if (s[(usz)k] == '[') { openB = k; break; }
        }
        if (openB > 0) {
            bracketIdx = s.substring((usz)openB + 1, s.size() - 1).toLong();
            hasBracket = true;
            s = s.substring(0, (usz)openB);
        }
    }

    // Locate target node
    const Bough* target = nullptr;
    if (s.isEmpty() || s == ".") {
        target = node;
    } else {
        Path p(s);
        const Bough* curr = node;
        for (usz i = 0; i < p.size(); ++i) {
            if (!curr) break;
            curr = curr->findNode(Path(p[i]));
            target = curr;
        }
    }

    if (!target || target->deleted != 0) {
        return false;
    }

    if (hasBracket && bracketIdx >= 0) {
        if (target->isTensor()) {
            Tensor t = target->asTensor();
            if ((usz)bracketIdx < t.size()) {
                numOut = t[(usz)bracketIdx];
                strOut = String((f64)numOut);
                isNum = true;
                return true;
            }
            return false;
        }
        if (target->isArray() && (usz)bracketIdx < target->children.size()) {
            const Bough* elem = target->children[(usz)bracketIdx];
            if (elem && elem->deleted == 0) {
                if (elem->builtinType == (u8)Bough::BuiltinType::Number) {
                    numOut = elem->asNumber();
                    isNum = true;
                } else {
                    strOut = elem->asString();
                }
                return true;
            }
        }
        return false;
    }

    u8 bt = target->builtinType;
    if (bt == (u8)Bough::BuiltinType::Tensor) {
        tenOut = target->asTensor();
        isTen = true;
    } else if (bt == (u8)Bough::BuiltinType::Bit || bt == (u8)Bough::BuiltinType::Number) {
        numOut = target->asNumber();
        strOut = target->asString();
        isNum = true;
    } else {
        strOut = target->asString();
    }
    return true;
}

static bool parseLiteralValue(const String &raw, const Array<const Bough*> &args, f64 &numOut, String &strOut, Tensor &tenOut, bool &isNum, bool &isTen) {
    isNum = false;
    isTen = false;
    String s = raw.trim();
    if (s.startsWith("$")) {
        usz idx = (usz)s.substring(1).toLong();
        if (idx < args.size() && args[idx]) {
            if (args[idx]->isTensor()) {
                tenOut = args[idx]->asTensor();
                isTen = true;
                return true;
            }
            u8 bt = args[idx]->builtinType;
            if (bt == (u8)Bough::BuiltinType::Bit || bt == (u8)Bough::BuiltinType::Number) {
                numOut = args[idx]->asNumber();
                strOut = args[idx]->asString();
                isNum = true;
                return true;
            }
            strOut = args[idx]->asString();
            return true;
        }
        return false;
    }
    if ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'"))) {
        strOut = s.substring(1, s.size() - 1);
        return true;
    }
    if (s.startsWith("[") && s.endsWith("]")) {
        String inner = s.substring(1, s.size() - 1);
        usz start = 0;
        for (usz i = 0; i <= inner.size(); ++i) {
            if (i == inner.size() || inner[i] == ',') {
                String item = inner.substring(start, i).trim();
                if (!item.isEmpty()) tenOut.push((f32)item.toDouble());
                start = i + 1;
            }
        }
        isTen = true;
        return true;
    }
    if (s == "true") { numOut = 1.0; strOut = "true"; isNum = true; return true; }
    if (s == "false") { numOut = 0.0; strOut = "false"; isNum = true; return true; }

    bool numeric = !s.isEmpty();
    int dots = 0;
    for (usz i = 0; i < s.size(); ++i) {
        char c = (char)s[i];
        if (c == '.') dots++;
        else if (c < '0' || c > '9') {
            if (i != 0 || c != '-') numeric = false;
        }
    }
    if (numeric && s != "-" && dots <= 1) {
        numOut = s.toDouble();
        strOut = s;
        isNum = true;
        return true;
    }
    strOut = s;
    return true;
}

struct PredClause {
    String lhs;
    String op;
    String rhs;
};

static Array<PredClause> splitPredicateClauses(const String &pred) {
    Array<PredClause> out;
    int depth = 0;
    usz start = 0;
    for (usz i = 0; i <= pred.size(); ++i) {
        if (i < pred.size()) {
            if (pred[i] == '\\') { i++; continue; }
            if (pred[i] == '(') depth++;
            else if (pred[i] == ')' && depth > 0) depth--;
        }
        if (i == pred.size() || (pred[i] == '&' && depth == 0)) {
            String part = pred.substring(start, i).trim();
            start = i + 1;
            if (part.isEmpty()) continue;

            // Strip outer parens if wrapping entire clause
            while (part.size() >= 2 && part.startsWith("(") && part.endsWith(")")) {
                int d = 0;
                bool wraps = true;
                for (usz k = 0; k + 1 < part.size(); ++k) {
                    if (part[k] == '(') d++;
                    else if (part[k] == ')') d--;
                    if (d == 0) { wraps = false; break; }
                }
                if (wraps) part = part.substring(1, part.size() - 1).trim();
                else break;
            }

            // Find operator outside parens
            long long opPos = -1;
            usz opLen = 0;
            int d = 0;
            for (usz k = 0; k < part.size(); ++k) {
                if (part[k] == '\\') { k++; continue; }
                if (part[k] == '(') d++;
                else if (part[k] == ')' && d > 0) d--;
                else if (d == 0) {
                    char c = (char)part[k];
                    char n = (k + 1 < part.size()) ? (char)part[k + 1] : '\0';
                    if ((c == '<' || c == '>') && n == '=') { opPos = (long long)k; opLen = 2; break; }
                    if (c == '=' || c == '<' || c == '>' || c == '@') { opPos = (long long)k; opLen = 1; break; }
                }
            }
            if (opPos >= 0) {
                out.push({part.substring(0, (usz)opPos).trim(), part.substring((usz)opPos, (usz)opPos + opLen), part.substring((usz)opPos + opLen).trim()});
            } else {
                out.push({part, "", ""});
            }
        }
    }
    return out;
}

static bool evalNonHnswPredicates(const Bough* node, const Array<PredClause> &clauses, const Array<const Bough*> &args, Array<PredClause> &hnswClausesOut) {
    for (usz i = 0; i < clauses.size(); ++i) {
        const PredClause &cl = clauses[i];
        if (cl.op == "@") {
            hnswClausesOut.push(cl);
            continue;
        }
        f64 lNum = 0.0;
        String lStr;
        Tensor lTen;
        bool lIsNum = false, lIsTen = false;
        if (!resolveOperand(node, cl.lhs, lNum, lStr, lTen, lIsNum, lIsTen)) {
            return false;
        }
        if (cl.op.isEmpty()) continue; // Presence check passed

        f64 rNum = 0.0;
        String rStr;
        Tensor rTen;
        bool rIsNum = false, rIsTen = false;
        if (!parseLiteralValue(cl.rhs, args, rNum, rStr, rTen, rIsNum, rIsTen)) {
            return false;
        }

        if (lIsNum && rIsNum) {
            if (cl.op == "=") { if (lNum != rNum) return false; }
            else if (cl.op == "<") { if (!(lNum < rNum)) return false; }
            else if (cl.op == ">") { if (!(lNum > rNum)) return false; }
            else if (cl.op == "<=") { if (!(lNum <= rNum)) return false; }
            else if (cl.op == ">=") { if (!(lNum >= rNum)) return false; }
        } else {
            if (cl.op == "=") { if (lStr != rStr) return false; }
            else if (cl.op == "<") { if (!(lStr < rStr)) return false; }
            else if (cl.op == ">") { if (!(lStr > rStr)) return false; }
            else if (cl.op == "<=") { if (!(lStr <= rStr)) return false; }
            else if (cl.op == ">=") { if (!(lStr >= rStr)) return false; }
        }
    }
    return true;
}

static void matchSegmentsRec(const Bough* node,
                             const Array<SelectorSegment> &segs,
                             const Array<Array<PredClause>> &segClauses,
                             usz segIdx,
                             const Array<const Bough*> &args,
                             Array<Bough*> &out,
                             Map<const Bough*, bool> &seen,
                             Array<PredClause> &pendingHnsw,
                             Array<const Bough*> &activeLinks) {
    if (!node || node->deleted != 0) return;
    if (segIdx == segs.size()) {
        if (seen.has(node)) return;
        seen.put(node, true);
        out.push(const_cast<Bough*>(node));
        return;
    }

    // Automatically dereference Link (direct target, no copy) and Commit (hydrated snapshot)
    // when descending into children.
    if (node->isLink()) {
        Bough* target = Bough::resolveLinkTarget(node);
        if (!target || target->deleted != 0) return;
        for (usz i = 0; i < activeLinks.size(); ++i) {
            if (activeLinks[i] == target) return; // cycle guard
        }
        activeLinks.push(target);
        matchSegmentsRec(target, segs, segClauses, segIdx, args, out, seen, pendingHnsw, activeLinks);
        activeLinks.pop();
        return;
    }
    if (node->isCommit()) {
        Bough* snap = node->root()->resolveCommitTree(node);
        if (!snap || snap->deleted != 0) return;
        matchSegmentsRec(snap, segs, segClauses, segIdx, args, out, seen, pendingHnsw, activeLinks);
        return;
    }

    const SelectorSegment &seg = segs[segIdx];
    if (seg.isDoubleStar) {
        // 0-step match
        matchSegmentsRec(node, segs, segClauses, segIdx + 1, args, out, seen, pendingHnsw, activeLinks);
        // Recurse into children
        for (usz i = 0; i < node->children.size(); ++i) {
            if (node->children[i] && node->children[i]->deleted == 0) {
                matchSegmentsRec(node->children[i], segs, segClauses, segIdx, args, out, seen, pendingHnsw, activeLinks);
            }
        }
        return;
    }

    if (seg.isParent) {
        if (node->parent) {
            matchSegmentsRec(node->parent, segs, segClauses, segIdx + 1, args, out, seen, pendingHnsw, activeLinks);
        }
        return;
    }
    if (seg.isSelf) {
        matchSegmentsRec(node, segs, segClauses, segIdx + 1, args, out, seen, pendingHnsw, activeLinks);
        return;
    }

    const Array<PredClause> &clauses = segClauses[segIdx];
    for (usz i = 0; i < node->children.size(); ++i) {
        Bough* ch = node->children[i];
        if (!ch || ch->deleted != 0) continue;

        String chName = ch->path.toString();
        if (!matchesDotNameAndTags(chName, seg)) continue;
        if (!matchesTypeFilter(ch, seg.typeFilter)) continue;

        if (!clauses.isEmpty()) {
            Array<PredClause> hnswCls;
            if (!evalNonHnswPredicates(ch, clauses, args, hnswCls)) continue;
            for (usz h = 0; h < hnswCls.size(); ++h) pendingHnsw.push(hnswCls[h]);
        }
        matchSegmentsRec(ch, segs, segClauses, segIdx + 1, args, out, seen, pendingHnsw, activeLinks);
    }
}

struct BoughDistItem {
    Bough* node = nullptr;
    f32 dist = 2.0f;
};

struct BoughOrderItem {
    Bough* node = nullptr;
    f64 numVal = 0.0;
    String strVal;
    bool isNum = false;
};

// Lightweight in-memory HNSW for large in-memory Bough @ queries
static Array<Bough*> memHnswRank(const Array<Bough*> &matches, const String &vecField, const Tensor &targetVec, usz k) {
    struct MemNode {
        Tensor vec;
        Array<Array<usz>> nbs;
    };
    usz n = matches.size();
    Array<MemNode> graph;
    graph.allocate(n);
    for (usz i = 0; i < n; ++i) {
        MemNode mn;
        f64 lN = 0.0; String lS; bool lIsN = false, lIsT = false;
        if (resolveOperand(matches[i], vecField, lN, lS, mn.vec, lIsN, lIsT) && lIsT) {
        }
        graph.push(Ksee::Move(mn));
    }
    const usz M = 16;
    usz ep = 0;
    i32 maxLvl = 0;
    for (usz i = 0; i < n; ++i) {
        u32 r = Ksee::random();
        i32 lvl = 0;
        while ((r & 3u) == 0 && lvl < 8) { lvl++; r >>= 2; }
        for (i32 l = 0; l <= lvl; ++l) graph[i].nbs.push(Array<usz>());
        if (i == 0 || graph[i].vec.isEmpty()) {
            if (lvl > maxLvl) { maxLvl = lvl; ep = i; }
            continue;
        }
        usz cur = ep;
        f32 curD = graph[cur].vec.isEmpty() ? 2.0f : graph[i].vec.cosineDistance(graph[cur].vec);
        for (i32 l = maxLvl; l > lvl; --l) {
            bool moved = true;
            while (moved) {
                moved = false;
                if ((usz)l >= graph[cur].nbs.size()) break;
                for (usz j = 0; j < graph[cur].nbs[(usz)l].size(); ++j) {
                    usz nb = graph[cur].nbs[(usz)l][j];
                    f32 d = graph[nb].vec.isEmpty() ? 2.0f : graph[i].vec.cosineDistance(graph[nb].vec);
                    if (d < curD) { curD = d; cur = nb; moved = true; }
                }
            }
        }
        i32 top = (lvl < maxLvl) ? lvl : maxLvl;
        for (i32 l = top; l >= 0; --l) {
            graph[i].nbs[(usz)l].push(cur);
            if ((usz)l < graph[cur].nbs.size() && graph[cur].nbs[(usz)l].size() < M) {
                graph[cur].nbs[(usz)l].push(i);
            }
        }
        if (lvl > maxLvl) { maxLvl = lvl; ep = i; }
    }
    // Search from entry point
    usz cur = ep;
    f32 curD = graph[cur].vec.isEmpty() ? 2.0f : targetVec.cosineDistance(graph[cur].vec);
    for (i32 l = maxLvl; l > 0; --l) {
        bool moved = true;
        while (moved) {
            moved = false;
            if ((usz)l >= graph[cur].nbs.size()) break;
            for (usz j = 0; j < graph[cur].nbs[(usz)l].size(); ++j) {
                usz nb = graph[cur].nbs[(usz)l][j];
                f32 d = graph[nb].vec.isEmpty() ? 2.0f : targetVec.cosineDistance(graph[nb].vec);
                if (d < curD) { curD = d; cur = nb; moved = true; }
            }
        }
    }
    Array<BoughDistItem> cands;
    Map<usz, bool> vis;
    Array<usz> q;
    q.push(cur);
    vis.put(cur, true);
    usz ef = k > 32 ? k : 32;
    for (usz qi = 0; qi < q.size() && cands.size() < ef * 4; ++qi) {
        usz u = q[qi];
        f32 d = graph[u].vec.isEmpty() ? 2.0f : targetVec.cosineDistance(graph[u].vec);
        cands.push({matches[u], d});
        if (!graph[u].nbs.isEmpty()) {
            for (usz j = 0; j < graph[u].nbs[0].size(); ++j) {
                usz nb = graph[u].nbs[0][j];
                if (!vis.has(nb)) { vis.put(nb, true); q.push(nb); }
            }
        }
    }
    Ksee::sort(cands.data(), cands.size(), [](const BoughDistItem &a, const BoughDistItem &b) {
        return a.dist < b.dist;
    });
    Array<Bough*> out;
    for (usz i = 0; i < cands.size(); ++i) out.push(cands[i].node);
    return out;
}

} // namespace

Array<Bough*> Bough::queryAll(const String &selector,
                                       const Bough &extra) const {
    BoughExtra ex = parseBoughExtra(extra);
    usz argCursor = 0;
    String sanSelector = sanitizePathWithArgs(selector, ex.args, argCursor);

    bool fromRoot = false;
    Array<String> rawSegs = splitSelectorSegments(sanSelector, fromRoot);
    const Bough* startNode = fromRoot ? root() : this;

    Array<SelectorSegment> segs;
    Array<Array<PredClause>> segClauses;
    for (usz i = 0; i < rawSegs.size(); ++i) {
        SelectorSegment s = parseSelectorSegment(rawSegs[i]);
        segClauses.push(splitPredicateClauses(s.predicate));
        segs.push(Ksee::Move(s));
    }

    for (usz i = 0; i < _tempHandlerNodes.size(); ++i) {
        delete _tempHandlerNodes[i];
    }
    _tempHandlerNodes.clear();

    Array<Bough*> matches;
    Map<const Bough*, bool> seen;
    Array<PredClause> hnswClauses;
    Array<const Bough*> activeLinks;
    matchSegmentsRec(startNode, segs, segClauses, 0, ex.args, matches, seen, hnswClauses, activeLinks);

    if (matches.isEmpty() && !boughGetHandlers.isEmpty()) {
        Bough tmpOut;
        Bough curState = extra;
        Path p(sanSelector);
        if (tryResolveReadHandler(p, tmpOut, curState)) {
            Bough* heapTmp = tmpOut.clone();
            heapTmp->parent = tmpOut.parent;
            _tempHandlerNodes.push(heapTmp);
            matches.push(heapTmp);
        }
    }

    // Filter by read permissions when actor is specified
    if (!ex.actor.isEmpty()) {
        const Bough* rNode = root();
        for (long long i = (long long)matches.size() - 1; i >= 0; --i) {
            if (!checkBoughPermission(rNode, matches[(usz)i], ex.actor, PermAction::READ)) {
                matches.remove((usz)i);
            }
        }
    }

    // Memory-based HNSW / Vector Cosine Ranking (@) on surviving candidates
    if (!hnswClauses.isEmpty() && matches.size() > 1) {
        const PredClause &hc = hnswClauses[0];
        f64 rNum = 0.0; String rStr; Tensor targetVec; bool rIsNum = false, rIsTen = false;
        if (parseLiteralValue(hc.rhs, ex.args, rNum, rStr, targetVec, rIsNum, rIsTen) && rIsTen) {
            if (matches.size() > 64) {
                usz wantK = ex.hasLimit ? (ex.offset + ex.limit) : matches.size();
                matches = memHnswRank(matches, hc.lhs, targetVec, wantK);
            } else {
                Array<BoughDistItem> items;
                items.allocate(matches.size());
                for (usz i = 0; i < matches.size(); ++i) {
                    f64 lNum = 0.0; String lStr; Tensor candVec; bool lIsNum = false, lIsTen = false;
                    f32 d = 2.0f;
                    if (resolveOperand(matches[i], hc.lhs, lNum, lStr, candVec, lIsNum, lIsTen) && lIsTen) {
                        d = candVec.cosineDistance(targetVec);
                    }
                    items.push({matches[i], d});
                }
                Ksee::sort(items.data(), items.size(), [](const BoughDistItem &a, const BoughDistItem &b) {
                    return a.dist < b.dist;
                });
                for (usz i = 0; i < items.size(); ++i) matches[i] = items[i].node;
            }
        }
    } else if (!ex.orderBy.isEmpty() && matches.size() > 1) {
        Array<BoughOrderItem> items;
        items.allocate(matches.size());
        for (usz i = 0; i < matches.size(); ++i) {
            BoughOrderItem it;
            it.node = matches[i];
            Tensor dummyTen;
            bool dummyIsT = false;
            resolveOperand(matches[i], ex.orderBy, it.numVal, it.strVal, dummyTen, it.isNum, dummyIsT);
            items.push(Ksee::Move(it));
        }
        bool asc = ex.orderAsc;
        Ksee::sort(items.data(), items.size(), [asc](const BoughOrderItem &a, const BoughOrderItem &b) {
            if (a.isNum && b.isNum) {
                return asc ? (a.numVal < b.numVal) : (a.numVal > b.numVal);
            }
            return asc ? (a.strVal < b.strVal) : (a.strVal > b.strVal);
        });
        for (usz i = 0; i < items.size(); ++i) matches[i] = items[i].node;
    }

    if (ex.offset > 0 || ex.hasLimit) {
        Array<Bough*> paged;
        usz start = ex.offset < matches.size() ? ex.offset : matches.size();
        usz end = (!ex.hasLimit || start + ex.limit > matches.size()) ? matches.size() : (start + ex.limit);
        for (usz i = start; i < end; ++i) {
            paged.push(matches[i]);
        }
        return paged;
    }

    return matches;
}

// -----------------------------------------------------------------------------
// Serialization Bridge Methods on Bough
// -----------------------------------------------------------------------------

String Bough::toString() const {
    return petrify(*this);
}

String Bough::toBinary() const {
    return petrify(*this);
}

bool Bough::readFromBinary(const u8 *data, usz length, usz &bytesRead) {
    if (!data || length == 0) return false;
    String s(data, length);
    bool ok = hydrate(s, *this);
    if (ok) bytesRead = length;
    return ok;
}

Bough Bough::parse(const String &val) {
    Bough b;
    if (!hydrate(val, b)) {
        parseYaml(val, b);
    }
    return b;
}

Array<Bough> Bough::parseMany(const String &data) {
    return parseManyPetrified(data);
}

} // namespace Ksee
