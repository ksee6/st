/**
 * @file Writ.cpp
 * @brief Trust token and capability delegation tree (Writ) implementation for Ksee.
 */

#include "../../../include/St/Norm/Writ.hpp"
#include "../../../include/St/Record/Yaml.hpp"
#include "../../../include/St/Record/Petrify.hpp"

#include <functional>
#include <cstdio>

namespace Norm {
using namespace Record;


static String canonicalBytes(const Bough &writ) {
    Bough stripped = writ;
    for (long long i = (long long)stripped.children.size() - 1; i >= 0; --i) {
        String p = stripped.children[(usz)i]->path.toString();
        if (p == "vouch" || p == "hash") {
            delete stripped.children[(usz)i];
            stripped.children.remove((usz)i);
        }
    }
    return stripped.toBinary();
}

static String vouchMessage(const Bough &writ) {
    Bough stripped = writ;
    for (long long i = (long long)stripped.children.size() - 1; i >= 0; --i) {
        String p = stripped.children[(usz)i]->path.toString();
        if (p == "vouch") {
            delete stripped.children[(usz)i];
            stripped.children.remove((usz)i);
        }
    }
    return stripped.toBinary();
}

String Writ::canonicalHash(const Bough &writ, const String &secret) {
    String bytes = canonicalBytes(writ);
    String data = bytes + secret;
    return Record::hash(data, 16);
}

void Writ::vouch(const Keypair &us, Bough &writ) {
    String msg = vouchMessage(writ);
    u512 sig = us.sign(msg);
    String pub32 = us.publicKey().asString();
    String pub8 = pub32.substring(0, 8);
    String vouchData = pub8 + sig.asString();

    writ.children.push(new BoughString(Path("vouch"), vouchData));
}

void Writ::unvouch(const Keypair &us, Bough &writ) {
    String pub8 = us.publicKey().asString().substring(0, 8);
    for (long long i = (long long)writ.children.size() - 1; i >= 0; --i) {
        if (writ.children[(usz)i]->path.toString() == "vouch") {
            if (writ.children[(usz)i]->asString().startsWith(pub8)) {
                delete writ.children[(usz)i];
                writ.children.remove((usz)i);
            }
        }
    }
}

void Writ::unvouch(Bough &writ) {
    for (long long i = (long long)writ.children.size() - 1; i >= 0; --i) {
        if (writ.children[(usz)i]->path.toString() == "vouch") {
            delete writ.children[(usz)i];
            writ.children.remove((usz)i);
        }
    }
}

void Writ::hash(const Keypair &us, Bough &writ) {
    writ["hash"] = canonicalHash(writ, us.secretKey.asString());
}

void Writ::hash(const String &secret, Bough &writ) {
    writ["hash"] = canonicalHash(writ, secret);
}

void Writ::unhash(const Keypair &us, Bough &writ) {
    (void)us;
    writ.deleteKey("hash");
}

void Writ::unhash(const String &secret, Bough &writ) {
    (void)secret;
    writ.deleteKey("hash");
}

void Writ::unhash(Bough &writ) {
    writ.deleteKey("hash");
}

struct VouchInfo {
    String pub8;
    String sig64;
};

static Array<VouchInfo> extractVouches(const Bough &w) {
    Array<VouchInfo> list;
    for (usz i = 0; i < w.children.size(); ++i) {
        if (w.children[i]->path.toString() == "vouch") {
            String val = w.children[i]->asString();
            if (val.size() >= 72) {
                list.push({val.substring(0, 8), val.substring(8, 72)});
            }
            for (usz c = 0; c < w.children[i]->children.size(); ++c) {
                String cval = w.children[i]->children[c]->asString();
                if (cval.size() >= 72) {
                    list.push({cval.substring(0, 8), cval.substring(8, 72)});
                }
            }
        }
    }
    return list;
}

Array<Array<Bough>> Writ::validate(
    const Array<String> &leafPublicHints,
    const Array<Bough> &allWrits,
    const Array<String> &roots,
    u64 now
) {
    Array<Array<Bough>> allChains;
    usz n = allWrits.size();
    if (n == 0) return allChains;

    // 1. Time validity
    Array<bool> validTime;
    validTime.allocate(n);
    for (usz i = 0; i < n; ++i) validTime.push(true);
    for (usz i = 0; i < n; ++i) {
        if (now > 0) {
            Bough* startsNode = allWrits[i].findNode("starts");
            if (startsNode && now < (u64)startsNode->asNumber()) {
                validTime[i] = false;
                continue;
            }
            Bough* expiresNode = allWrits[i].findNode("expires");
            if (expiresNode && now > (u64)expiresNode->asNumber()) {
                validTime[i] = false;
                continue;
            }
        }
    }

    // 2. Identify writs directly trusted by roots
    Array<bool> isRootTrusted;
    isRootTrusted.allocate(n);
    for (usz i = 0; i < n; ++i) isRootTrusted.push(false);
    for (usz i = 0; i < n; ++i) {
        if (!validTime[i]) continue;

        const Bough &w = allWrits[i];

        // Symmetric hash check
        Bough* hashNode = w.findNode("hash");
        if (hashNode) {
            String actualHash = hashNode->asString();
            for (usz r = 0; r < roots.size(); ++r) {
                if (canonicalHash(w, roots[r]) == actualHash) {
                    isRootTrusted[i] = true;
                    break;
                }
            }
            if (isRootTrusted[i]) continue;
        }

        // Direct public key match with a root
        Bough* pubNode = w.findNode("public");
        String writPub = pubNode ? pubNode->asString() : String();
        if (!writPub.isEmpty()) {
            for (usz r = 0; r < roots.size(); ++r) {
                if (roots[r] == writPub) {
                    isRootTrusted[i] = true;
                    break;
                }
                if (roots[r].size() == 32) {
                    Keypair kp(roots[r]);
                    if (kp.publicKey().asString() == writPub) {
                        isRootTrusted[i] = true;
                        break;
                    }
                }
            }
            if (isRootTrusted[i]) continue;
        }

        // Root vouch check
        String msg = vouchMessage(w);
        Array<VouchInfo> vouches = extractVouches(w);
        for (usz v = 0; v < vouches.size() && !isRootTrusted[i]; ++v) {
            for (usz r = 0; r < roots.size(); ++r) {
                const String &rootKey = roots[r];
                if (rootKey.size() == 32) {
                    if (rootKey.startsWith(vouches[v].pub8) && edVerify(rootKey, msg, vouches[v].sig64)) {
                        isRootTrusted[i] = true;
                        break;
                    }
                    Keypair kp(rootKey);
                    String derivedPub = kp.publicKey().asString();
                    if (derivedPub.startsWith(vouches[v].pub8) && edVerify(derivedPub, msg, vouches[v].sig64)) {
                        isRootTrusted[i] = true;
                        break;
                    }
                } else {
                    if (rootKey.startsWith(vouches[v].pub8) && edVerify(rootKey, msg, vouches[v].sig64)) {
                        isRootTrusted[i] = true;
                        break;
                    }
                }
            }
        }
    }

    // 3. Parent-child delegation edges
    Array<Array<usz>> childrenOf;
    childrenOf.allocate(n);
    for (usz i = 0; i < n; ++i) childrenOf.push(Array<usz>());
    for (usz i = 0; i < n; ++i) {
        if (!validTime[i]) continue;
        Bough* pubNode = allWrits[i].findNode("public");
        if (!pubNode) continue;
        String pub = pubNode->asString();
        if (pub.size() != 32) continue;

        for (usz c = 0; c < n; ++c) {
            if (i == c || !validTime[c]) continue;
            String msg_c = vouchMessage(allWrits[c]);
            Array<VouchInfo> vouches_c = extractVouches(allWrits[c]);
            for (usz v = 0; v < vouches_c.size(); ++v) {
                if (pub.startsWith(vouches_c[v].pub8) && edVerify(pub, msg_c, vouches_c[v].sig64)) {
                    childrenOf[i].push(c);
                    break;
                }
            }
        }
    }

    // 4. Candidate leaf selection
    Array<usz> candidateLeaves;
    for (usz i = 0; i < n; ++i) {
        if (!validTime[i]) continue;
        if (leafPublicHints.isEmpty()) {
            candidateLeaves.push(i);
        } else {
            Bough* pubNode = allWrits[i].findNode("public");
            String pub = pubNode ? pubNode->asString() : String();
            bool matched = false;
            for (usz h = 0; h < leafPublicHints.size(); ++h) {
                const String &hint = leafPublicHints[h];
                if (pub == hint || pub.startsWith(hint)) {
                    matched = true;
                    break;
                }
                if (pub.size() == 32 && hint.size() == 64 && u256((const u8*)pub.data()).toHex() == hint) {
                    matched = true;
                    break;
                }
            }
            if (matched) {
                candidateLeaves.push(i);
            }
        }
    }

    // 5. Discover all valid chains of trust
    std::function<void(usz, usz, Array<usz>&, Array<bool>&)> dfs =
        [&](usz curr, usz target, Array<usz> &path, Array<bool> &visited) {
            if (curr == target) {
                Array<Bough> chain;
                for (usz p = 0; p < path.size(); ++p) {
                    chain.push(allWrits[path[p]]);
                }
                allChains.push(::Move(chain));
                return;
            }
            for (usz ch = 0; ch < childrenOf[curr].size(); ++ch) {
                usz nextIdx = childrenOf[curr][ch];
                if (!visited[nextIdx]) {
                    visited[nextIdx] = true;
                    path.push(nextIdx);
                    dfs(nextIdx, target, path, visited);
                    path.pop();
                    visited[nextIdx] = false;
                }
            }
        };

    for (usz l = 0; l < candidateLeaves.size(); ++l) {
        usz leaf = candidateLeaves[l];
        for (usz r = 0; r < n; ++r) {
            if (!isRootTrusted[r]) continue;
            Array<usz> path;
            Array<bool> visited;
            visited.allocate(n);
            for (usz k = 0; k < n; ++k) visited.push(false);
            visited[r] = true;
            path.push(r);
            dfs(r, leaf, path, visited);
        }
    }

    return allChains;
}

struct NodeRule {
    Path relPath;
    Bough* node;
};

static void collectLeafRules(
    const Bough* curr,
    Path currentRel,
    Array<NodeRule> &out
) {
    for (usz i = 0; i < curr->children.size(); ++i) {
        Bough* ch = curr->children[i];
        Path nextRel = currentRel.isEmpty() ? ch->path : Path(currentRel.toString() + "/" + ch->path.toString());
        if (ch->hasValue() || ch->builtinType != (u8)Bough::BuiltinType::Null) {
            out.push({nextRel, ch});
        }
        collectLeafRules(ch, nextRel, out);
    }
}

Bough Writ::mask(const Array<Bough> &chain) {
    Bough result;
    if (chain.size() == 0) return result;

    Bough* firstPerm = chain[0].findNode("perm");
    if (firstPerm) {
        result = *firstPerm;
    }
    result.path = Path("perm");

    for (usz step = 1; step < chain.size(); ++step) {
        Bough* childPerm = chain[step].findNode("perm");
        if (!childPerm) continue;

        Array<NodeRule> childRules;
        collectLeafRules(childPerm, Path(), childRules);

        for (usz r = 0; r < childRules.size(); ++r) {
            const Path &p = childRules[r].relPath;
            Bough* chNode = childRules[r].node;

            Array<Bough*> matches;
            for (usz c = 0; c < result.children.size(); ++c) {
                Bough* ch = result.children[c];
                if (!ch || ch->deleted != 0) continue;
                Path cp = p.common(ch->path);
                if (!cp.isEmpty() && (cp == ch->path || cp == p)) matches.push(ch);
            }
            Bough* parentMatch = nullptr;
            if (!matches.isEmpty()) {
                for (usz m = 0; m < matches.size(); ++m) {
                    if (matches[m]->path == p) { parentMatch = matches[m]; break; }
                }
                if (!parentMatch) {
                    usz bestIdx = 0;
                    int bestScore = -1;
                    for (usz m = 0; m < matches.size(); ++m) {
                        int score = 0;
                        for (usz k = 0; k < matches[m]->path.size(); ++k) {
                            const String &pt = matches[m]->path[k];
                            if (pt != "*" && pt != "**" && !pt.isEmpty()) score++;
                        }
                        if (score > bestScore) { bestScore = score; bestIdx = m; }
                    }
                    parentMatch = matches[bestIdx];
                }
            }
            if (parentMatch) {
                if (chNode->isNumber()) {
                    f64 pVal = parentMatch->asNumber();
                    f64 cVal = chNode->asNumber();
                    f64 eff = (cVal < pVal) ? cVal : pVal;
                    result[p] = (Number)eff;
                } else {
                    result[p] = chNode->asString();
                }
            } else {
                if (result.children.size() == 0) {
                    if (chNode->isNumber()) {
                        result[p] = chNode->asNumber();
                    } else {
                        result[p] = chNode->asString();
                    }
                } else {
                    result[p] = (Number)0;
                }
            }
        }
    }

    return result;
}

} // namespace Norm
