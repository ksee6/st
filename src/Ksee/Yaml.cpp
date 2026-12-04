/**
 * @file Yaml.cpp
 * @brief Unified JSON, JSONC, and YAML stringification & parsing for Ksee::Bough.
 */

#include "../../include/Ksee/Yaml.hpp"
#include <stdio.h>

namespace Ksee {

static String getCommentText(const Bough &cNode) {
    if (!cNode.children.isEmpty() && cNode.children[0]) {
        return cNode.children[0]->asString();
    }
    return String();
}

static Bough* makeCommentNode(const String &text) {
    Bough* cNode = new Bough();
    cNode->builtinType = (u8)Bough::BuiltinType::Comment;
    cNode->type = "Comment";
    cNode->addChild(new BoughString(text));
    return cNode;
}

// -----------------------------------------------------------------------------
// JSON Stringifier (compact when identation == 0)
// -----------------------------------------------------------------------------

static String escapeJSON(const String &s) {
    String out = "\"";
    for (usz i = 0; i < s.size(); ++i) {
        char c = (char)s[i];
        if (c == '\"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\b') out += "\\b";
        else if (c == '\f') out += "\\f";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if ((unsigned char)c < 0x20) {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char)c);
            out += buf;
        } else {
            out.push((u8)c);
        }
    }
    out += "\"";
    return out;
}

static void emitIdentSpaces(String &out, u32 count) {
    for (u32 i = 0; i < count; ++i) out.push(' ');
}

static void stringifyJSONNode(const Bough &node, u32 indentSize, u32 currentIndent, String &out) {
    if (node.isComment()) {
        if (indentSize > 0) {
            out += "// " + getCommentText(node);
        }
        return;
    }

    if (node.hasValue()) {
        u8 bt = node.builtinType;
        if (bt == (u8)Bough::BuiltinType::Bit) {
            out += node.asBool() ? "true" : "false";
        } else if (bt == (u8)Bough::BuiltinType::Number) {
            char buf[64];
            snprintf(buf, sizeof(buf), "%.15g", node.asNumber());
            out += buf;
        } else if (bt == (u8)Bough::BuiltinType::Tensor) {
            Tensor t = node.asTensor();
            out += "[";
            for (usz i = 0; i < t.size(); ++i) {
                if (i > 0) out += ",";
                char buf[32];
                snprintf(buf, sizeof(buf), "%g", (double)t[i]);
                out += buf;
            }
            out += "]";
        } else {
            out += escapeJSON(node.asString());
        }
        return;
    }

    if (node.isArray()) {
        Array<Bough*> items;
        for (usz i = 0; i < node.children.size(); ++i) {
            Bough* ch = node.children[i];
            if (!ch || ch->deleted != 0) continue;
            if (indentSize == 0 && ch->isComment()) continue;
            items.push(ch);
        }
        if (items.isEmpty()) {
            out += "[]";
            return;
        }
        out += "[";
        if (indentSize > 0) out += "\n";
        for (usz i = 0; i < items.size(); ++i) {
            if (indentSize > 0) emitIdentSpaces(out, currentIndent + indentSize);
            stringifyJSONNode(*items[i], indentSize, currentIndent + indentSize, out);
            if (i + 1 < items.size()) out += ",";
            if (indentSize > 0) out += "\n";
        }
        if (indentSize > 0) emitIdentSpaces(out, currentIndent);
        out += "]";
        return;
    }

    if (node.children.isEmpty() && node.builtinType == (u8)Bough::BuiltinType::Null) {
        out += "null";
        return;
    }

    Array<Bough*> fields;
    for (usz i = 0; i < node.children.size(); ++i) {
        Bough* ch = node.children[i];
        if (!ch || ch->deleted != 0) continue;
        if (indentSize == 0 && ch->isComment()) continue;
        fields.push(ch);
    }
    if (fields.isEmpty()) {
        out += "{}";
        return;
    }
    out += "{";
    if (indentSize > 0) out += "\n";
    for (usz i = 0; i < fields.size(); ++i) {
        Bough* f = fields[i];
        if (f->isComment() && indentSize > 0) {
            emitIdentSpaces(out, currentIndent + indentSize);
            out += "// " + getCommentText(*f) + "\n";
            continue;
        }
        if (indentSize > 0) emitIdentSpaces(out, currentIndent + indentSize);
        out += escapeJSON(f->path.toString()) + (indentSize > 0 ? ": " : ":");
        stringifyJSONNode(*f, indentSize, currentIndent + indentSize, out);
        if (i + 1 < fields.size()) out += ",";
        if (indentSize > 0) out += "\n";
    }
    if (indentSize > 0) emitIdentSpaces(out, currentIndent);
    out += "}";
}

static bool isRecognizedType(const Bough &node) {
    if (!node.type.isEmpty() &&
        node.type != "Null" &&
        node.type != "Array" &&
        node.type != "Number" &&
        node.type != "String" &&
        node.type != "Bit" &&
        node.type != "Tensor" &&
        node.type != "Comment" &&
        node.type != "Link" &&
        node.type != "Commit") {
        return false;
    }
    for (usz i = 0; i < node.children.size(); ++i) {
        if (node.children[i] && node.children[i]->deleted == 0 && !isRecognizedType(*node.children[i])) {
            return false;
        }
    }
    return true;
}

String stringifyJSON(const Bough &bough, u32 identation) {
    if (!isRecognizedType(bough)) return "";
    String out;
    stringifyJSONNode(bough, identation, 0, out);
    return out;
}

// -----------------------------------------------------------------------------
// YAML Stringifier
// -----------------------------------------------------------------------------

static bool needsYamlQuotes(const String &s) {
    if (s.isEmpty()) return true;
    if (s == "true" || s == "false" || s == "null" || s == "~" || s == "yes" || s == "no") return true;
    char first = (char)s[0];
    if (first == '-' || first == '?' || first == ':' || first == ',' || first == '[' || first == ']' ||
        first == '{' || first == '}' || first == '#' || first == '&' || first == '*' || first == '!' ||
        first == '|' || first == '>' || first == '\'' || first == '\"' || first == '%' || first == '@') {
        return true;
    }
    for (usz i = 0; i < s.size(); ++i) {
        char c = (char)s[i];
        if (c == ':' || c == '#' || c == '\n' || c == '\r' || c == '\t' || c == '\"' || c == '\'') return true;
    }
    return false;
}

static void stringifyYamlNode(const Bough &node, u32 indentStep, u32 currentIndent, bool firstLineNoIndent, String &out) {
    if (node.isComment()) {
        out += "# " + getCommentText(node) + "\n";
        return;
    }

    if (node.hasValue()) {
        u8 bt = node.builtinType;
        if (bt == (u8)Bough::BuiltinType::Bit) {
            out += node.asBool() ? "true\n" : "false\n";
        } else if (bt == (u8)Bough::BuiltinType::Number) {
            char buf[64];
            snprintf(buf, sizeof(buf), "%.15g\n", node.asNumber());
            out += buf;
        } else if (bt == (u8)Bough::BuiltinType::Tensor) {
            Tensor t = node.asTensor();
            out += "[";
            for (usz i = 0; i < t.size(); ++i) {
                if (i > 0) out += ", ";
                char buf[32];
                snprintf(buf, sizeof(buf), "%g", (double)t[i]);
                out += buf;
            }
            out += "]\n";
        } else {
            String s = node.asString();
            if (needsYamlQuotes(s)) out += escapeJSON(s) + "\n";
            else out += s + "\n";
        }
        return;
    }

    if (node.isArray()) {
        bool any = false;
        for (usz i = 0; i < node.children.size(); ++i) {
            Bough* c = node.children[i];
            if (!c || c->deleted != 0) continue;
            any = true;
            if (c->isComment()) {
                emitIdentSpaces(out, currentIndent);
                out += "# " + getCommentText(*c) + "\n";
                continue;
            }
            emitIdentSpaces(out, currentIndent);
            out += "- ";
            stringifyYamlNode(*c, indentStep, currentIndent + indentStep, true, out);
        }
        if (!any) out += "[]\n";
        return;
    }

    bool any = false;
    for (usz i = 0; i < node.children.size(); ++i) {
        Bough* c = node.children[i];
        if (!c || c->deleted != 0) continue;
        any = true;
        if (c->isComment()) {
            emitIdentSpaces(out, currentIndent);
            out += "# " + getCommentText(*c) + "\n";
            continue;
        }
        if (!firstLineNoIndent || i > 0) {
            emitIdentSpaces(out, currentIndent);
        }
        firstLineNoIndent = false;
        String k = c->path.toString();
        if (needsYamlQuotes(k)) out += escapeJSON(k);
        else out += k;
        out += ":";

        if (c->hasValue() && c->children.isEmpty()) {
            out += " ";
            stringifyYamlNode(*c, indentStep, currentIndent + indentStep, true, out);
        } else if (c->children.isEmpty() && !c->hasValue()) {
            out += " {}\n";
        } else {
            out += "\n";
            stringifyYamlNode(*c, indentStep, currentIndent + indentStep, false, out);
        }
    }
    if (!any) out += "{}\n";
}

String stringifyYaml(const Bough &bough, u32 identation) {
    if (!isRecognizedType(bough)) return "";
    String out;
    stringifyYamlNode(bough, identation, 0, false, out);
    return out;
}

// -----------------------------------------------------------------------------
// Unified YAML & JSON/JSONC Parser with Comments, Anchors/Aliases, and Type Check
// Allowed deserialized types: Number, Array, Tensor, Null, Bit, String, Comment
// -----------------------------------------------------------------------------

static bool isAllowedYamlTag(const String &tag, String &normalizedOut) {
    if (tag == "Number" || tag == "!!int" || tag == "!!float") { normalizedOut = "Number"; return true; }
    if (tag == "Array" || tag == "!!seq") { normalizedOut = "Array"; return true; }
    if (tag == "Tensor") { normalizedOut = "Tensor"; return true; }
    if (tag == "Null" || tag == "!!null") { normalizedOut = "Null"; return true; }
    if (tag == "Bit" || tag == "!!bool") { normalizedOut = "Bit"; return true; }
    if (tag == "String" || tag == "!!str") { normalizedOut = "String"; return true; }
    if (tag == "Comment") { normalizedOut = "Comment"; return true; }
    return false;
}

struct YamlJsonParser {
    const String &input;
    usz i = 0;
    int currentIndent = 0;
    bool isNewLine = true;
    bool hasError = false;
    Map<String, Bough*> anchors;

    YamlJsonParser(const String &s) : input(s) {}

    static inline bool isWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    void skipSpace() {
        while (i < input.length()) {
            char c = (char)input[i];
            if (c == ' ') {
                if (isNewLine) currentIndent++;
                i++;
            } else if (c == '\t') {
                if (isNewLine) currentIndent += 4;
                i++;
            } else if (c == '\r' || c == '\n') {
                isNewLine = true;
                currentIndent = 0;
                i++;
            } else {
                isNewLine = false;
                break;
            }
        }
    }

    void skipComments(Bough* parent = nullptr) {
        while (i < input.length()) {
            skipSpace();
            if (i >= input.length()) break;
            char c1 = (char)input[i];
            char c2 = (i + 1 < input.length()) ? (char)input[i + 1] : '\0';

            if (c1 == '#') {
                i++;
                String comm;
                while (i < input.length() && input[i] != '\n' && input[i] != '\r') {
                    comm.push(input[i++]);
                }
                if (parent) parent->addChild(makeCommentNode(comm.trim()));
                isNewLine = true;
                currentIndent = 0;
            } else if (c1 == '/' && c2 == '/') {
                i += 2;
                String comm;
                while (i < input.length() && input[i] != '\n' && input[i] != '\r') {
                    comm.push(input[i++]);
                }
                if (parent) parent->addChild(makeCommentNode(comm.trim()));
                isNewLine = true;
                currentIndent = 0;
            } else if (c1 == '/' && c2 == '*') {
                i += 2;
                String comm;
                while (i + 1 < input.length() && !(input[i] == '*' && input[i + 1] == '/')) {
                    comm.push(input[i++]);
                }
                i += 2;
                if (parent) parent->addChild(makeCommentNode(comm.trim()));
            } else {
                break;
            }
        }
    }

    String parseQuotedString(char quote) {
        String res;
        i++;
        while (i < input.length()) {
            char c = (char)input[i];
            if (c == quote) {
                i++;
                break;
            }
            if (c == '\\' && i + 1 < input.length()) {
                i++;
                char esc = (char)input[i];
                if (esc == 'n') res.push('\n');
                else if (esc == 'r') res.push('\r');
                else if (esc == 't') res.push('\t');
                else if (esc == '\"') res.push('\"');
                else if (esc == '\'') res.push('\'');
                else if (esc == '\\') res.push('\\');
                else if (esc == 'u' && i + 4 < input.length()) {
                    char hex[5] = { (char)input[i+1], (char)input[i+2], (char)input[i+3], (char)input[i+4], 0 };
                    unsigned int code = 0;
                    sscanf(hex, "%x", &code);
                    i += 4;
                    if (code < 0x80) res.push((u8)code);
                    else res.push('?');
                } else {
                    res.push((u8)esc);
                }
            } else {
                res.push((u8)c);
            }
            i++;
        }
        return res;
    }

    String parseScalar() {
        String res;
        while (i < input.length()) {
            char c = (char)input[i];
            if (c == ':' || c == ',' || c == ']' || c == '}' || c == '#' ||
                c == '\n' || c == '\r' || (c == '/' && i + 1 < input.length() && (input[i+1] == '/' || input[i+1] == '*'))) {
                break;
            }
            res.push((u8)c);
            i++;
        }
        return res.trim();
    }

    Bough* applyExplicitTag(const String &normTag, Bough* val) {
        if (!val) return nullptr;
        if (normTag == "Tensor") {
            if (val->isTensor()) return val;
            if (val->isArray()) {
                Tensor t;
                for (usz k = 0; k < val->children.size(); ++k) {
                    if (val->children[k] && val->children[k]->isNumber()) {
                        t.push((f32)val->children[k]->asNumber());
                    } else if (val->children[k] && !val->children[k]->isComment()) {
                        hasError = true;
                        delete val;
                        return nullptr;
                    }
                }
                delete val;
                return new BoughTensor(t);
            }
            hasError = true;
            delete val;
            return nullptr;
        }
        if (normTag == "Comment") {
            Bough* cNode = makeCommentNode(val->asString());
            delete val;
            return cNode;
        }
        if (normTag == "Null") {
            delete val;
            return new Bough();
        }
        if (normTag == "Bit") {
            Bough* b = new BoughBit(val->asBool());
            delete val;
            return b;
        }
        if (normTag == "Number") {
            Bough* n = new BoughNumber(val->asNumber());
            delete val;
            return n;
        }
        if (normTag == "String") {
            Bough* s = new BoughString(val->asString());
            delete val;
            return s;
        }
        if (normTag == "Array") {
            if (!val->isArray()) {
                hasError = true;
                delete val;
                return nullptr;
            }
            return val;
        }
        hasError = true;
        delete val;
        return nullptr;
    }

    Bough* parseValue(int parentIndent, Bough* parentBranch = nullptr) {
        while (true) {
            skipComments(parentBranch);
            if (i >= input.length()) return nullptr;

            if (currentIndent == 0 && input[i] == '%' &&
                (input.indexOf("%YAML", i) == (long long)i || input.indexOf("%TAG", i) == (long long)i)) {
                while (i < input.length() && input[i] != '\n') i++;
                isNewLine = true;
                currentIndent = 0;
                continue;
            }

            if (input[i] == '-' && i + 2 < input.length() && input[i + 1] == '-' && input[i + 2] == '-') {
                i += 3;
                while (i < input.length() && input[i] != '\n') i++;
                isNewLine = true;
                currentIndent = 0;
                continue;
            }
            break;
        }

        if (i >= input.length()) return nullptr;

        // Explicit YAML tag (!Type or !<Type>)
        if (input[i] == '!') {
            i++;
            String rawTag;
            if (i < input.length() && input[i] == '<') {
                i++;
                while (i < input.length() && input[i] != '>') rawTag.push(input[i++]);
                if (i < input.length() && input[i] == '>') i++;
            } else {
                rawTag = "!";
                while (i < input.length() && !isWhitespace((char)input[i]) && input[i] != ',' && input[i] != ']' && input[i] != '}') {
                    rawTag.push(input[i++]);
                }
                if (rawTag.startsWith("!!") && rawTag.size() > 2) {
                    // keep "!!..." for isAllowedYamlTag
                } else if (rawTag.startsWith("!")) {
                    rawTag = rawTag.substring(1);
                }
            }
            String normTag;
            if (!isAllowedYamlTag(rawTag, normTag)) {
                hasError = true;
                return nullptr;
            }
            skipSpace();
            Bough* inner = parseValue(parentIndent, parentBranch);
            if (hasError) { delete inner; return nullptr; }
            if (!inner) inner = new Bough();
            return applyExplicitTag(normTag, inner);
        }

        if (input[i] == '&') {
            i++;
            String anchorName;
            while (i < input.length() && !isWhitespace((char)input[i])) {
                anchorName.push(input[i++]);
            }
            Bough* val = parseValue(parentIndent, parentBranch);
            if (val) anchors.put(anchorName, val);
            return val;
        }

        if (input[i] == '*') {
            i++;
            String aliasName;
            while (i < input.length() && !isWhitespace((char)input[i]) && input[i] != ',' && input[i] != ']' && input[i] != '}') {
                aliasName.push(input[i++]);
            }
            Bough** ref = anchors.get(aliasName);
            if (ref && *ref) return (*ref)->clone();
            return new Bough();
        }

        int blockIndent = currentIndent;

        if (input[i] == '[') {
            i++;
            Bough* arr = new Bough();
            arr->setArray(true);
            while (i < input.length()) {
                skipComments(arr);
                if (i < input.length() && input[i] == ']') {
                    i++;
                    break;
                }
                Bough* val = parseValue(blockIndent, arr);
                if (hasError) { delete val; delete arr; return nullptr; }
                if (val) arr->addChild(val);
                skipSpace();
                if (i < input.length() && input[i] == ',') i++;
            }
            return arr;
        }

        if (input[i] == '{') {
            i++;
            Bough* mapNode = new Bough();
            mapNode->builtinType = (u8)Bough::BuiltinType::Object;
            while (i < input.length()) {
                skipComments(mapNode);
                if (i < input.length() && input[i] == '}') {
                    i++;
                    break;
                }
                String k;
                skipSpace();
                if (i < input.length() && (input[i] == '\"' || input[i] == '\'')) {
                    k = parseQuotedString((char)input[i]);
                } else {
                    k = parseScalar();
                }
                skipSpace();
                if (i < input.length() && input[i] == ':') i++;
                Bough* val = parseValue(blockIndent, mapNode);
                if (hasError) { delete val; delete mapNode; return nullptr; }
                if (val) {
                    if (k == "<<" && !val->hasValue()) {
                        for (usz m = 0; m < val->children.size(); ++m) {
                            mapNode->addChild(val->children[m]->clone());
                        }
                        delete val;
                    } else {
                        val->path = k;
                        mapNode->addChild(val);
                    }
                }
                skipSpace();
                if (i < input.length() && input[i] == ',') i++;
            }
            return mapNode;
        }

        if (input[i] == '-' && (i + 1 < input.length() && isWhitespace((char)input[i + 1]))) {
            Bough* arr = new Bough();
            arr->setArray(true);
            int seqIndent = currentIndent;
            while (i < input.length()) {
                skipComments(arr);
                if (currentIndent < seqIndent) break;
                if (i >= input.length() || input[i] != '-') break;
                i++;
                skipSpace();
                Bough* val = parseValue(seqIndent + 1, arr);
                if (hasError) { delete val; delete arr; return nullptr; }
                if (val) arr->addChild(val);
                skipComments(arr);
            }
            return arr;
        }

        bool isKey = false;
        usz peek = i;
        if (peek < input.length() && (input[peek] == '\"' || input[peek] == '\'')) {
            char q = (char)input[peek++];
            while (peek < input.length()) {
                if (input[peek] == '\\' && peek + 1 < input.length()) { peek += 2; continue; }
                if (input[peek] == q) { peek++; break; }
                peek++;
            }
            while (peek < input.length() && (input[peek] == ' ' || input[peek] == '\t')) peek++;
            if (peek < input.length() && input[peek] == ':' &&
                (peek + 1 >= input.length() || isWhitespace((char)input[peek + 1]))) {
                isKey = true;
            }
        } else {
            while (peek < input.length()) {
                char cp = (char)input[peek];
                if (cp == '\n' || cp == '\r') break;
                if (cp == ':' && (peek + 1 >= input.length() || isWhitespace((char)input[peek + 1]))) {
                    isKey = true;
                    break;
                }
                peek++;
            }
        }

        if (isKey) {
            Bough* branch = new Bough();
            branch->builtinType = (u8)Bough::BuiltinType::Object;
            while (i < input.length()) {
                skipComments(branch);
                if (currentIndent < blockIndent) break;
                if (i >= input.length()) break;
                if (input[i] == '-' && (i + 1 >= input.length() || isWhitespace((char)input[i + 1]))) break;

                String k;
                if (input[i] == '\"' || input[i] == '\'') {
                    k = parseQuotedString((char)input[i]);
                    skipSpace();
                    if (i < input.length() && input[i] == ':') i++;
                } else {
                    while (i < input.length()) {
                        char ck = (char)input[i];
                        if (ck == '\n' || ck == '\r') break;
                        if (ck == ':' && (i + 1 >= input.length() || isWhitespace((char)input[i + 1]))) {
                            i++;
                            break;
                        }
                        k.push((u8)ck);
                        i++;
                    }
                }
                k = k.trim();
                if (k.isEmpty()) break;

                Bough* v = parseValue(blockIndent, branch);
                if (hasError) { delete v; delete branch; return nullptr; }
                if (v) {
                    if (k == "<<" && !v->hasValue()) {
                        for (usz m = 0; m < v->children.size(); ++m) {
                            branch->addChild(v->children[m]->clone());
                        }
                        delete v;
                    } else {
                        v->path = k;
                        branch->addChild(v);
                    }
                }
                skipComments(branch);
                if (currentIndent < blockIndent) break;
            }
            return branch;
        }

        String s;
        if (input[i] == '\"' || input[i] == '\'') {
            s = parseQuotedString((char)input[i]);
            return new BoughString(s);
        } else {
            s = parseScalar();
        }

        if (s == "true") return new BoughBit(true);
        if (s == "false") return new BoughBit(false);
        if (s == "null" || s == "~") return new Bough();

        bool isNum = true;
        int dotCount = 0;
        for (usz k = 0; k < s.length(); ++k) {
            char ch = (char)s[k];
            if (ch == '.') dotCount++;
            else if (ch < '0' || ch > '9') {
                if (k != 0 || ch != '-') isNum = false;
            }
        }
        if (isNum && s.length() > 0 && s != "-" && dotCount <= 1) {
            return new BoughNumber(s.toDouble());
        }

        return new BoughString(s);
    }
};

static bool checkParsedYamlTypes(const Bough &node) {
    if (!node.type.isEmpty() &&
        node.type != "Null" &&
        node.type != "Array" &&
        node.type != "Number" &&
        node.type != "String" &&
        node.type != "Bit" &&
        node.type != "Tensor" &&
        node.type != "Comment") {
        return false;
    }
    for (usz i = 0; i < node.children.size(); ++i) {
        if (node.children[i] && !checkParsedYamlTypes(*node.children[i])) return false;
    }
    return true;
}

bool parseYamlWithTyps(const Array<Typ> &th, const String &string, Bough &bough) {
    (void)th;
    return parseYaml(string, bough);
}

bool parseYaml(const String &string, Bough &bough) {
    bough.clear();
    YamlJsonParser p(string);
    Bough* parsed = p.parseValue(-1, &bough);
    if (p.hasError || !parsed) {
        delete parsed;
        bough.clear();
        return false;
    }

    if (!checkParsedYamlTypes(*parsed)) {
        delete parsed;
        bough.clear();
        return false;
    }

    if (!parsed->hasValue()) {
        bough.builtinType = parsed->builtinType;
        bough.type = parsed->type;
        for (usz i = 0; i < parsed->children.size(); ++i) {
            bough.addChild(parsed->children[i]->clone());
        }
        delete parsed;
    } else {
        bough.addChild(parsed);
    }
    return true;
}

} // namespace Ksee
