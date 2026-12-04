/**
 * @file Path.cpp
 * @brief High-performance pure hierarchical Path extending directly and only Array<String>.
 */

#include "../../include/Ksee/Path.hpp"

namespace Ksee {

static bool isAllDigits(const String &s) {
    if (s.isEmpty()) return false;
    for (usz i = 0; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

static Array<String> splitByChar(const String &s, char delim) {
    Array<String> out;
    usz start = 0;
    for (usz i = 0; i < s.size(); ++i) {
        if (s[i] == (u8)delim) {
            out.push(s.substring(start, i));
            start = i + 1;
        }
    }
    out.push(s.substring(start));
    return out;
}

static Array<String> splitPathEscaped(const String &s, char delim) {
    Array<String> out;
    usz start = 0;
    for (usz i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            i++;
            continue;
        }
        if (s[i] == (u8)delim) {
            out.push(s.substring(start, i));
            start = i + 1;
        }
    }
    out.push(s.substring(start));
    return out;
}

// -----------------------------------------------------------------------------
// Constructors
// -----------------------------------------------------------------------------

Path::Path() : Array<String>() {}

Path::Path(const Array<String> &other) : Array<String>(other) {}

Path::Path(Array<String> &&other) noexcept : Array<String>(Ksee::Move(other)) {}

Path::Path(const char *str) : Path(String(str)) {}

Path::Path(const Array<u32> &parts) : Array<String>() {
    for (usz i = 0; i < parts.size(); ++i) {
        push(String::fromNumber(parts[i]));
    }
}

Path::Path(const String &path) : Array<String>() {
    if (path.isEmpty()) return;

    // 1. Direct comma-separated segments: "1,1" or "0,path,to"
    if (path.includes(",")) {
        Array<String> items = splitByChar(path, ',');
        for (usz i = 0; i < items.size(); ++i) {
            push(items[i]);
        }
        return;
    }

    // 2. Root path: starts with /
    if (path.startsWith("/")) {
        push("0");
        String rest = path.substring(1);
        if (!rest.isEmpty()) {
            Array<String> segs = splitPathEscaped(rest, '/');
            for (usz i = 0; i < segs.size(); ++i) {
                push(segs[i]);
            }
        }
        return;
    }

    // 5. General relative path: "a/b/c"
    if (path.includes("/")) {
        Array<String> segs = splitPathEscaped(path, '/');
        for (usz i = 0; i < segs.size(); ++i) {
            push(segs[i]);
        }
        return;
    }

    // Single token: "0", "1", "4", "6", "token"
    push(path);
}

Path &Path::operator=(const String &str) {
    *this = Path(str);
    return *this;
}

Path &Path::operator=(const char *str) {
    *this = Path(String(str));
    return *this;
}

// -----------------------------------------------------------------------------
// Static Constants
// -----------------------------------------------------------------------------

const Path Path::Back = Path(String("1,1"));
const Path Path::Self = Path(String("0"));

// -----------------------------------------------------------------------------
// Type / Mode checks
// -----------------------------------------------------------------------------

bool Path::isBack() const {
    return size() >= 2 && (*this)[0] == "1" && (*this)[1] == "1";
}

bool Path::isSelf() const {
    return size() == 1 && (*this)[0] == "0";
}

bool Path::isRoot() const {
    return size() >= 1 && (*this)[0] == "0";
}

// -----------------------------------------------------------------------------
// Common path computation with wildcard support (* and **)
// -----------------------------------------------------------------------------

static bool matchFull(const Path &a, usz i, const Path &b, usz j, Path &out) {
    if (i == a.size() && j == b.size()) return true;

    // a[i] == "**"
    if (i < a.size() && a[i] == "**") {
        // Try lazy matching: 0, 1, 2, ... items from b
        for (usz k = 0; j + k <= b.size(); ++k) {
            Path branch = out;
            for (usz m = 0; m < k; ++m) branch.push(b[j + m]);
            if (matchFull(a, i + 1, b, j + k, branch)) {
                out = branch;
                return true;
            }
        }
        return false;
    }

    // b[j] == "**"
    if (j < b.size() && b[j] == "**") {
        for (usz k = 0; i + k <= a.size(); ++k) {
            Path branch = out;
            for (usz m = 0; m < k; ++m) branch.push(a[i + m]);
            if (matchFull(a, i + k, b, j + 1, branch)) {
                out = branch;
                return true;
            }
        }
        return false;
    }

    if (i < a.size() && j < b.size()) {
        if (a[i] == "*" && b[j] == "*") {
            out.push("*");
            return matchFull(a, i + 1, b, j + 1, out);
        } else if (a[i] == "*") {
            out.push(b[j]);
            return matchFull(a, i + 1, b, j + 1, out);
        } else if (b[j] == "*") {
            out.push(a[i]);
            return matchFull(a, i + 1, b, j + 1, out);
        } else if (a[i] == b[j]) {
            out.push(a[i]);
            return matchFull(a, i + 1, b, j + 1, out);
        }
    }

    return false;
}

Path Path::common(const Path &other) const {
    // 1. Try full pattern match first (handles *, **)
    Path fullMatch;
    if (matchFull(*this, 0, other, 0, fullMatch)) {
        return fullMatch;
    }

    // 2. Otherwise return longest common prefix up to divergence
    Path lcp;
    usz i = 0, j = 0;
    while (i < size() && j < other.size()) {
        if ((*this)[i] == "*" && other[j] == "*") {
            lcp.push("*");
            i++; j++;
        } else if ((*this)[i] == "*") {
            lcp.push(other[j]);
            i++; j++;
        } else if (other[j] == "*") {
            lcp.push((*this)[i]);
            i++; j++;
        } else if ((*this)[i] == other[j]) {
            lcp.push((*this)[i]);
            i++; j++;
        } else {
            break;
        }
    }
    return lcp;
}

// -----------------------------------------------------------------------------
// Wildcard Capture Matching & Inline Predicate Helpers
// -----------------------------------------------------------------------------

static bool matchDotSegment(const String &patSeg, const String &targetSeg, Array<String> &captures) {
    if (patSeg == "*") {
        captures.push(targetSeg);
        return true;
    }
    if (patSeg == "." || patSeg == ".." || !patSeg.includes(".")) {
        return patSeg == targetSeg;
    }

    Array<String> patParts = splitByChar(patSeg, '.');
    Array<String> tgtParts = splitByChar(targetSeg, '.');

    String patBase = patParts.isEmpty() ? String() : patParts[0];
    String tgtBase = tgtParts.isEmpty() ? String() : tgtParts[0];

    if (patBase == "*") {
        captures.push(tgtBase);
    } else if (!patBase.isEmpty() && patBase != tgtBase) {
        return false;
    }

    Array<String> patTags;
    for (usz i = 1; i < patParts.size(); ++i) {
        if (!patParts[i].isEmpty()) patTags.push(patParts[i]);
    }
    Array<String> tgtTags;
    for (usz i = 1; i < tgtParts.size(); ++i) {
        if (!tgtParts[i].isEmpty()) tgtTags.push(tgtParts[i]);
    }

    Array<bool> used;
    used.allocate(tgtTags.size());
    for (usz j = 0; j < tgtTags.size(); ++j) used.push(false);

    for (usz i = 0; i < patTags.size(); ++i) {
        if (patTags[i] == "*") continue;
        bool found = false;
        for (usz j = 0; j < tgtTags.size(); ++j) {
            if (!used[j] && tgtTags[j] == patTags[i]) {
                used[j] = true;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }

    for (usz i = 0; i < patTags.size(); ++i) {
        if (patTags[i] != "*") continue;
        bool picked = false;
        for (usz j = 0; j < tgtTags.size(); ++j) {
            if (!used[j]) {
                used[j] = true;
                captures.push(tgtTags[j]);
                picked = true;
                break;
            }
        }
        if (!picked) return false;
    }
    return true;
}

static bool matchCaptureRec(const Path &pat, usz pi, const Path &target, usz ti, Array<String> &captures) {
    if (pi == pat.size() && ti == target.size()) {
        return true;
    }
    if (pi == pat.size()) {
        return false;
    }
    if (pat[pi] == "**") {
        // Greedy or non-greedy: try consuming 0..remaining segments
        for (usz take = 0; ti + take <= target.size(); ++take) {
            Array<String> sub = captures;
            String joined;
            for (usz k = 0; k < take; ++k) {
                if (k > 0) joined += "/";
                joined += target[ti + k];
            }
            sub.push(joined);
            if (matchCaptureRec(pat, pi + 1, target, ti + take, sub)) {
                captures = Ksee::Move(sub);
                return true;
            }
        }
        return false;
    }
    if (ti == target.size()) {
        return false;
    }
    Array<String> sub = captures;
    if (matchDotSegment(pat[pi], target[ti], sub)) {
        if (matchCaptureRec(pat, pi + 1, target, ti + 1, sub)) {
            captures = Ksee::Move(sub);
            return true;
        }
    }
    return false;
}

Array<String> Path::match(const Path &other) const {
    Array<String> captures;
    if (!matchCaptureRec(*this, 0, other, 0, captures)) {
        captures.clear();
    }
    return captures;
}

static long long findUnescapedChar(const String &s, char target, usz start = 0) {
    for (usz i = start; i < s.size(); ++i) {
        if (s[i] == '\\') { i++; continue; }
        if ((char)s[i] == target) return (long long)i;
    }
    return -1;
}

struct PathPredPart {
    String key;
    String op;
    String val;
};

static Array<PathPredPart> parseLastSegmentPreds(const String &seg, String &baseOut) {
    Array<PathPredPart> out;
    long long qPos = findUnescapedChar(seg, '?');
    if (qPos < 0) {
        baseOut = seg;
        return out;
    }
    baseOut = seg.substring(0, (usz)qPos);
    String query = seg.substring((usz)qPos + 1);
    usz i = 0;
    while (i < query.size()) {
        usz nextAmp = query.size();
        long long amp = findUnescapedChar(query, '&', i);
        if (amp >= 0) nextAmp = (usz)amp;
        String item = query.substring(i, nextAmp);
        i = nextAmp + 1;
        if (item.isEmpty()) continue;

        PathPredPart p;
        // Detect operators: <=, >=, =, <, >, @
        long long opPos = -1;
        usz opLen = 0;
        for (usz k = 0; k < item.size(); ++k) {
            if (item[k] == '\\') { k++; continue; }
            char c = (char)item[k];
            char n = (k + 1 < item.size()) ? (char)item[k + 1] : '\0';
            if ((c == '<' || c == '>') && n == '=') {
                opPos = (long long)k; opLen = 2; break;
            }
            if (c == '=' || c == '<' || c == '>' || c == '@') {
                opPos = (long long)k; opLen = 1; break;
            }
        }
        if (opPos >= 0) {
            p.key = item.substring(0, (usz)opPos);
            p.op = item.substring((usz)opPos, (usz)opPos + opLen);
            p.val = item.substring((usz)opPos + opLen);
        } else {
            p.key = item;
        }
        out.push(p);
    }
    return out;
}

String Path::get(const String &key) const {
    if (isEmpty()) return "";
    String base;
    Array<PathPredPart> preds = parseLastSegmentPreds((*this)[size() - 1], base);
    for (usz i = 0; i < preds.size(); ++i) {
        if (preds[i].key == key) return preds[i].val;
    }
    return "";
}

bool Path::has(const String &key) const {
    if (isEmpty()) return false;
    String base;
    Array<PathPredPart> preds = parseLastSegmentPreds((*this)[size() - 1], base);
    for (usz i = 0; i < preds.size(); ++i) {
        if (preds[i].key == key) return true;
    }
    return false;
}

String Path::op(const String &key) const {
    if (isEmpty()) return "";
    String base;
    Array<PathPredPart> preds = parseLastSegmentPreds((*this)[size() - 1], base);
    for (usz i = 0; i < preds.size(); ++i) {
        if (preds[i].key == key) return preds[i].op;
    }
    return "";
}

void Path::set(const String &key, const String &value, const String &opStr) {
    if (isEmpty()) {
        push("");
    }
    String base;
    Array<PathPredPart> preds = parseLastSegmentPreds((*this)[size() - 1], base);
    bool updated = false;
    for (usz i = 0; i < preds.size(); ++i) {
        if (preds[i].key == key) {
            preds[i].op = opStr;
            preds[i].val = value;
            updated = true;
            break;
        }
    }
    if (!updated) {
        preds.push({key, opStr, value});
    }
    String rebuilt = base;
    if (!preds.isEmpty()) {
        rebuilt += "?";
        for (usz i = 0; i < preds.size(); ++i) {
            if (i > 0) rebuilt += "&";
            rebuilt += preds[i].key + preds[i].op + preds[i].val;
        }
    }
    (*this)[size() - 1] = rebuilt;
}

// -----------------------------------------------------------------------------
// Range & Index Helpers ([from:to], [x:], [:x], [x], [])
// -----------------------------------------------------------------------------

struct ParsedPathRange {
    bool valid = false;
    bool hasFrom = false;
    usz from = 0;
    bool hasTo = false;
    usz to = 0;
    bool hasPos = false;
    usz pos = 0;
    bool hasAppend = false;
    usz bracketStart = 0;
};

static bool isCharEscaped(const String &s, usz idx) {
    usz bs = 0;
    while (idx > bs && s[idx - 1 - bs] == '\\') bs++;
    return (bs % 2) == 1;
}

static ParsedPathRange parseLastSegmentRange(const String &seg) {
    ParsedPathRange r;
    if (seg.size() < 2 || seg[seg.size() - 1] != ']') return r;
    if (isCharEscaped(seg, seg.size() - 1)) return r;

    long long openB = -1;
    for (long long k = (long long)seg.size() - 2; k >= 0; --k) {
        if (seg[(usz)k] == '[' && !isCharEscaped(seg, (usz)k)) {
            openB = k;
            break;
        }
        if (seg[(usz)k] == ']') break;
    }
    if (openB < 0) return r;

    String inner = seg.substring((usz)openB + 1, seg.size() - 1);
    r.bracketStart = (usz)openB;
    if (inner.isEmpty()) {
        r.valid = true;
        r.hasAppend = true;
        return r;
    }

    long long colon = -1;
    for (usz i = 0; i < inner.size(); ++i) {
        if (inner[i] == ':') { colon = (long long)i; break; }
    }

    if (colon >= 0) {
        String lhs = inner.substring(0, (usz)colon);
        String rhs = inner.substring((usz)colon + 1);
        if ((!lhs.isEmpty() && !isAllDigits(lhs)) || (!rhs.isEmpty() && !isAllDigits(rhs))) {
            return ParsedPathRange{};
        }
        r.valid = true;
        if (!lhs.isEmpty()) {
            r.hasFrom = true;
            r.from = (usz)lhs.toLong();
        }
        if (!rhs.isEmpty()) {
            r.hasTo = true;
            r.to = (usz)rhs.toLong();
        }
        return r;
    }

    if (!isAllDigits(inner)) return ParsedPathRange{};
    r.valid = true;
    r.hasPos = true;
    r.pos = (usz)inner.toLong();
    return r;
}

bool Path::hasRangeFrom() const {
    if (isEmpty()) return false;
    return parseLastSegmentRange((*this)[size() - 1]).hasFrom;
}

usz Path::rangeFrom() const {
    if (isEmpty()) return 0;
    return parseLastSegmentRange((*this)[size() - 1]).from;
}

bool Path::hasRangeTo() const {
    if (isEmpty()) return false;
    return parseLastSegmentRange((*this)[size() - 1]).hasTo;
}

usz Path::rangeTo() const {
    if (isEmpty()) return 0;
    return parseLastSegmentRange((*this)[size() - 1]).to;
}

bool Path::hasPos() const {
    if (isEmpty()) return false;
    return parseLastSegmentRange((*this)[size() - 1]).hasPos;
}

usz Path::pos() const {
    if (isEmpty()) return 0;
    return parseLastSegmentRange((*this)[size() - 1]).pos;
}

bool Path::hasPosAppend() const {
    if (isEmpty()) return false;
    return parseLastSegmentRange((*this)[size() - 1]).hasAppend;
}

Path Path::stripRange() const {
    if (isEmpty()) return *this;
    ParsedPathRange r = parseLastSegmentRange((*this)[size() - 1]);
    if (!r.valid) return *this;
    Path out;
    for (usz i = 0; i + 1 < size(); ++i) {
        out.push((*this)[i]);
    }
    String stripped = (*this)[size() - 1].substring(0, r.bracketStart);
    if (!stripped.isEmpty()) {
        out.push(stripped);
    }
    return out;
}

String Path::name() const {
    if (isEmpty()) return "";
    if (isRoot() && size() == 1) return "";
    Path base = stripRange();
    if (base.isEmpty() || (base.isRoot() && base.size() == 1)) return "";
    const String &last = base[base.size() - 1];
    long long qPos = findUnescapedChar(last, '?');
    String head = (qPos >= 0) ? last.substring(0, (usz)qPos) : last;
    // Unescape backslash escapes ('.' is not escapable)
    String out;
    for (usz i = 0; i < head.size(); ++i) {
        if (head[i] == '\\' && i + 1 < head.size() && head[i + 1] != '.') {
            i++;
            out.push(head[i]);
        } else {
            out.push(head[i]);
        }
    }
    return out;
}

// -----------------------------------------------------------------------------
// Serialization
// -----------------------------------------------------------------------------

String Path::toString() const {
    if (isEmpty()) return "";

    if (isRoot()) {
        if (size() == 1) return "/";
        String s;
        for (usz i = 1; i < size(); ++i) {
            s += "/" + (*this)[i];
        }
        return s;
    }

    String s;
    for (usz i = 0; i < size(); ++i) {
        if (i > 0) s += "/";
        s += (*this)[i];
    }
    return s;
}

} // namespace Ksee
