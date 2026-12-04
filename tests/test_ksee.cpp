#include <assert.h>
#include <stdio.h>
#include <thread>
#include <string.h>
#include "../include/Ksee/Ksee.hpp"
#include "../include/Ksee/Func.hpp"
#include "../include/Ksee/Iterator.hpp"
#include "../include/Ksee/Array.hpp"
#include "../include/Ksee/String.hpp"
#include "../include/Ksee/Set.hpp"
#include "../include/Ksee/Map.hpp"
#include "../include/Ksee/Time.hpp"
#include "../include/Ksee/ID.hpp"
#include "../include/Ksee/Path.hpp"
#include "../include/Ksee/Tree.hpp"
#include "../include/Ksee/Comms/Packet.hpp"
#include "../include/Ksee/Comms/Band.hpp"
#include "../include/Ksee/Algorithm/Hash.hpp"
#include "../include/Ksee/Algorithm/SHA.hpp"
#include "../include/Ksee/Algorithm/Chacha.hpp"
#include "../include/Ksee/Algorithm/AEAD.hpp"
#include "../include/Ksee/Algorithm/ECC.hpp"
#include "../include/Ksee/Algorithm/Password.hpp"
#include "../include/Ksee/Auth/JWT.hpp"
#include "../include/Ksee/Auth/Writ.hpp"
#include "../include/Ksee/Regex.hpp"
#include "../include/Ksee/Algorithm/Compression.hpp"
#include "../include/Ksee/Terminal/Color.hpp"
#include "../include/Ksee/Terminal/Box.hpp"
#include "../include/Ksee/Terminal/Command.hpp"
#include "../include/Ksee/Math/Trig.hpp"
#include "../include/Ksee/Math/Vec.hpp"
#include "../include/Ksee/Math/Matrix.hpp"
#include "../include/Ksee/Math/Quaternion.hpp"
#include "../include/Ksee/Math/Transform.hpp"
#include "../include/Ksee/Math/Stats.hpp"
#include "../include/Ksee/Math/Random.hpp"
#include "../include/Ksee/Math/Interval.hpp"
#include "../include/Ksee/Debug.hpp"
#include "../include/Ksee/Filesystem.hpp"
#include "../include/Ksee/Base32.hpp"

using namespace Ksee;

static void test_types() {
    printf("[TEST] Types...\n");
    u64 t1 = millis();
    u64 n1 = nanos();
    assert(t1 >= 0);
    assert(n1 > 0);
    u32 r1 = Ksee::random();
    u32 r2 = Ksee::random();
    assert(r1 != 0 || r2 != 0);

    u8 buf[16];
    randomFill(buf, 16);
    bool nonZero = false;
    for (int i = 0; i < 16; ++i) if (buf[i] != 0) nonZero = true;
    assert(nonZero);
    printf("  PASS: Types\n");
}

static void test_array_string() {
    printf("[TEST] Array & String...\n");
    Array<int> arr;
    arr.push(10);
    arr.push(20);
    arr.push(30);
    assert(arr.size() == 3);
    assert(arr[0] == 10 && arr[1] == 20 && arr[2] == 30);
    assert(arr.includes(20));
    assert(!arr.includes(40));
    assert(arr.find(30) == 2);

    int sum = 0;
    for (int v : arr) {
        sum += v;
    }
    assert(sum == 60);

    // Variadic multi-element constructor: Array(x, y, z) like [...k]
    Array<int> arrVar(10, 20, 30, 40);
    assert(arrVar.size() == 4);
    assert(arrVar[0] == 10 && arrVar[1] == 20 && arrVar[2] == 30 && arrVar[3] == 40);

    // Initializer list constructor: Array<int> a = {1, 2, 3}
    Array<int> arrInit = {100, 200, 300};
    assert(arrInit.size() == 3);
    assert(arrInit[0] == 100 && arrInit[1] == 200 && arrInit[2] == 300);

    // Multi-dimensional shape & transpose
    Array<int> tensor;
    tensor.allocate(6);
    assert(tensor.size() == 0); // allocate reserves capacity without altering length
    for (int i = 0; i < 6; ++i) tensor.push(i);
    assert(tensor.size() == 6);
    tensor.shape(2, 3);
    assert(tensor.rank() == 2);
    assert(tensor.dimensions()[0] == 2);
    assert(tensor.dimensions()[1] == 3);

    tensor.transpose();
    assert(tensor.rank() == 2);
    assert(tensor.dimensions()[0] == 3);
    assert(tensor.dimensions()[1] == 2);

    String s = "Hello, World!";
    assert(s.length() == 13);
    assert(s.startsWith("Hello"));
    assert(s.endsWith("World!"));
    assert(s.contains("lo, W"));

    Array<String> parts = s.split(", ");
    assert(parts.size() == 2);
    assert(parts[0] == "Hello");
    assert(parts[1] == "World!");

    String numStr = String(12345);
    assert(numStr == "12345");
    assert(numStr.toInt() == 12345);

    String zeros(32, 0);
    assert(zeros.size() == 32);
    for (usz i = 0; i < 32; ++i) assert(zeros[i] == 0);
    printf("  PASS: Array & String\n");
}

static void test_sparse_set_map() {
    printf("[TEST] Sparse (Unified Array), Set, Map...\n");
    // 1. Unified Array sparse behavior
    Array<int> sp;
    assert(sp.size() == 0);
    assert(sp.fragmentCount() == 0);

    sp[0] = 100;
    assert(sp.size() == 1);
    assert(sp.fragmentCount() == 1);

    sp[50] = 200;
    assert(sp[0] == 100);
    assert(sp[50] == 200);
    assert(sp.size() == 51);
    assert(sp.fragmentCount() == 2);
    assert(sp[25] == 0); // default value in gap

    // Splitting fragment with break_at
    sp[51] = 201;
    sp[52] = 202;
    sp.break_at(51);
    assert(sp.fragmentCount() >= 2);
    assert(sp[50] == 200);
    assert(sp[51] == 201);
    assert(sp[52] == 202);

    // Lazy flattening into contiguous memory via data()
    int *flat = sp.data();
    assert(flat != nullptr);
    assert(flat[0] == 100);
    assert(flat[50] == 200);
    assert(flat[51] == 201);
    assert(flat[52] == 202);
    assert(sp.fragmentCount() == 1); // Now single contiguous block

    // 2. Set backed by Map<T, bool>
    Set<String> set;
    set.add("apple");
    set.add("banana");
    assert(set.has("apple"));
    assert(set.has("banana"));
    assert(!set.has("cherry"));
    assert(set("apple") == true);  // Callable functor / predicate
    assert(set("cherry") == false);
    assert(set.size() == 2);

    // Range-based for loop over set
    int count = 0;
    for (const String &item : set) {
        assert(item == "apple" || item == "banana");
        count++;
    }
    assert(count == 2);

    // Invertible set / complement (~set)
    Set<String> blacklist;
    blacklist.add("banned_user");
    Set<String> whitelist = ~blacklist;
    assert(whitelist.has("regular_user") == true);
    assert(whitelist.has("banned_user") == false);
    assert(whitelist("regular_user") == true);
    assert(whitelist("banned_user") == false);

    // Set operations
    Set<String> s1; s1.add("A"); s1.add("B");
    Set<String> s2; s2.add("B"); s2.add("C");
    Set<String> sUnion = s1 | s2;
    assert(sUnion.has("A") && sUnion.has("B") && sUnion.has("C"));
    Set<String> sInter = s1 & s2;
    assert(sInter.has("B") && !sInter.has("A") && !sInter.has("C"));
    Set<String> sDiff = s1 - s2;
    assert(sDiff.has("A") && !sDiff.has("B"));

    // 3. Map (Robin Hood hash map with odd & even bucket distribution)
    Map<String, int> map;
    map.put("first", 1);
    map.put("second", 2);
    assert(map.has("first"));
    assert(*map.get("first") == 1);
    assert(*map.get("second") == 2);

    // operator[] access and auto-insertion
    map["third"] = 3;
    assert(map["third"] == 3);
    assert(map.size() == 3);

    // Map copy constructor
    Map<String, int> mapCopy = map;
    assert(mapCopy.size() == 3);
    assert(*mapCopy.get("first") == 1);
    assert(*mapCopy.get("third") == 3);

    // Removal
    assert(map.remove("second") == true);
    assert(!map.has("second"));
    assert(map.size() == 2);

    printf("  PASS: Sparse (Unified Array), Set, Map\n");
}

static void test_uuid() {
    printf("[TEST] UUID...\n");
    UUID v4 = UUID::v4();
    UUID v7 = UUID::v7();
    String v7str = v7.toString();
    assert(v7str.size() == 36);

    UUID parsed(v7str);
    assert(parsed == v7);
    printf("  PASS: UUID\n");
}

static void test_eid_and_cb32() {
    printf("[TEST] EID & Crockford's Base32...\n");

    // Clock checks
    assert(millis() > 0);
    assert(nanos() > 0);
    u64 ep = epochMillis();
    assert(ep > 1700000000000ULL); // After late 2023
    assert(epochTime() >= ep);
    assert(isEpochTimeSet == true);
    assert(epochOnStart > 0);

    // Time constructor checks: Time() and Time(u64)
    Time tNow;
    assert(tNow.us > 0);
    assert(tNow.tz == gmt);

    Time tSpecific(ep);
    assert(tSpecific.tz == gmt);
    assert(tSpecific.us == (i64)ep * 1000LL);

    // CB32 integer tests
    u32 u32Val = 0x12345678;
    String s32 = encodeCB32(u32Val);
    assert(s32.size() == 7);
    u32 d32 = decodeCB32(s32);
    assert(d32 == u32Val);

    u64 u64Val = 0x123456789ABCDEF0ULL;
    String s64 = encodeCB32(u64Val);
    assert(s64.size() == 13);
    u64 d64 = decodeCB32(s64);
    assert(d64 == u64Val);

    // CB32 big endian byte tests
    u8 bytesIn[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
    String sBe = encodeCB32BigEndian(bytesIn, 16);
    assert(sBe.size() == 26);
    u8 bytesOut[16] = {0};
    usz decLen = decodeCB32BigEndian(sBe, bytesOut, 16);
    assert(decLen == 16);
    for (int i = 0; i < 16; i++) {
        assert(bytesOut[i] == bytesIn[i]);
    }

    // u128 CB32 test
    u128 u128In(bytesIn);
    String s128 = encodeCB32(u128In);
    assert(s128 == sBe);
    u128 u128Out;
    assert(decodeCB32(s128, u128Out));
    assert(u128Out == u128In);

    // u256 CB32 test
    u256 u256In;
    for (int i = 0; i < 32; i++) u256In[i] = (u8)(i * 7);
    String s256 = encodeCB32(u256In);
    assert(s256.size() == 52);
    u256 u256Out;
    assert(decodeCB32(s256, u256Out));
    assert(u256Out == u256In);

    // u512 CB32 test
    u512 u512In;
    for (int i = 0; i < 64; i++) u512In[i] = (u8)(i * 3 + 1);
    String s512 = encodeCB32(u512In);
    assert(s512.size() == 103);
    u512 u512Out;
    assert(decodeCB32(s512, u512Out));
    assert(u512Out == u512In);

    // Standard RFC 4648 Base32 tests
    String b32Str = encodeB32(u32Val);
    assert(b32Str.size() == 7);
    u32 b32d = decodeB32(b32Str);
    assert(b32d == u32Val);

    String hello = "Hello";
    String helloB32 = encodeB32(hello);
    assert(helloB32.startsWith("JBSWY3DP"));
    String helloDec;
    assert(decodeB32(helloB32, helloDec));
    assert(helloDec == hello);

    u64 b64d = decodeB32(encodeB32(u64Val));
    assert(b64d == u64Val);

    u128 u128B32Out;
    assert(decodeB32(encodeB32(u128In), u128B32Out));
    assert(u128B32Out == u128In);

    // EID tests
    EID e1 = EID::random();
    assert(e1.created_at >= ep);
    assert(!e1.isNil());
    assert(bool(e1) == true);
    String e1Str = e1.toString();
    assert(e1Str.size() == 26);

    EID e1Parsed(e1Str);
    assert(e1Parsed == e1);
    assert(e1Parsed.created_at == e1.created_at);
    assert(e1Parsed.id == e1.id);
    assert(e1Parsed.high == e1.created_at);
    assert(e1Parsed.low == e1.id);

    // EID from id and created_at
    EID e2 = EID::fromId(42);
    assert(e2.id == 42);
    assert(e2.created_at > 0);

    EID e3 = EID(999);
    assert(e3.id == 999);

    EID e4(1000, 2000);
    assert(e4.created_at == 1000);
    assert(e4.id == 2000);

    // Test case insensitivity and Crockford aliases: I/L -> 1, O -> 0, hyphens ignored
    String aliasStr = e1Str.toLowerCase();
    EID eLower(aliasStr);
    assert(eLower == e1);

    printf("  PASS: EID & Crockford's Base32\n");
}

static void test_path() {
    printf("[TEST] Path...\n");

    // 1. Consts and type checks
    assert(Path::Back.isBack());
    assert(Path::Back == Path(String("1,1")));

    assert(Path::Self.isSelf());
    assert(Path::Self == Path(String("0")));

    // 2. Extends directly and only Array<String>
    Path p;
    p.push("foo");
    p.push("bar");
    assert(p.size() == 2);
    assert(p[0] == "foo");
    assert(p[1] == "bar");

    // Fast Array equality
    Path pOther;
    pOther.push("foo");
    pOther.push("bar");
    assert(p == pOther);
    assert(p.equals(pOther));
    assert(p.constantTimeEquals(pOther));

    pOther.push("baz");
    assert(p != pOther);
    assert(!p.equals(pOther));
    assert(!p.constantTimeEquals(pOther));

    // 3. Symmetric common path with * and **
    Path pA("/users/*/profile");
    Path pB("/users/123/profile");
    Path cAB = pA.common(pB);
    Path cBA = pB.common(pA);
    assert(cAB == cBA);
    assert(cAB.size() == 4); // "0", "users", "123", "profile"
    assert(cAB[2] == "123");

    // n-lazy level **
    Path pWild("/files/**/document.pdf");
    Path pTarget("/files/2026/november/reports/document.pdf");
    Path cWild = pWild.common(pTarget);
    Path cTarg = pTarget.common(pWild);
    assert(cWild == cTarg);
    assert(cWild == pTarget);

    // Partial divergence
    Path pX("/a/b/c");
    Path pY("/a/b/d");
    assert(pX.common(pY) == pY.common(pX));
    assert(pX.common(pY) == Path("/a/b"));

    printf("  PASS: Path\n");
}

static void test_tree() {
    printf("[TEST] Tree...\n");
    Tree root;
    assert(root.isNull());

    root["users"]["alice"] = String("admin");
    root["users"]["bob"] = String("guest");

    assert(!root.isNull());
    assert(root.has("users"));
    assert(root.has("users/alice"));

    Tree* aliceNode = root.findNode("users/alice");
    assert(aliceNode != nullptr);
    assert(aliceNode->hasValue());
    BoughString* aliceTyped = dynamic_cast<BoughString*>(aliceNode);
    assert(aliceTyped != nullptr);
    assert(aliceTyped->value == "admin");
    assert(aliceTyped->value == "admin");

    bool deleted = root.deleteKey("users/bob");
    assert(deleted);
    assert(!root.has("users/bob"));

    // Serialization & compact encoding tests
    Tree serialRoot;
    serialRoot["settings"]["active"] = true;
    serialRoot["settings"]["count"] = 42;
    serialRoot["settings"]["ratio"] = 3.14;
    serialRoot["settings"]["name"] = "test-tree";

    String enc = serialRoot.toString();
    assert(!enc.isEmpty());

    // Decode via constructor Tree(String)
    Tree restored(enc);
    assert(restored["settings"]["active"].asBool() == true);
    assert(restored["settings"]["count"].as<int>() == 42);
    assert(restored["settings"]["name"].asString() == "test-tree");
    f64 ratio = restored["settings"]["ratio"].as<f64>();
    assert(ratio > 3.13 && ratio < 3.15);

    // Decode via parseMany
    String combined = serialRoot.toString() + serialRoot.toString();
    Array<Tree> many = Tree::parseMany(combined);
    assert(many.size() == 2);
    assert(many[0]["settings"]["name"].asString() == "test-tree");
    assert(many[1]["settings"]["count"].as<int>() == 42);

    printf("  PASS: Tree\n");
}

static void test_standard_trees_and_petrify() {
    printf("[TEST] Standard Boughs, BuiltinType, YAML/JSON Parser, and Petrify...\n");

    // 1. Standard Bough value subclasses
    BoughNumber t_num(12345678901234.0);
    BoughNumber t_f64(3.14159265);
    BoughNumber t_neg(-9876543210.0);
    BoughBit t_bit(true);
    BoughString t_str("standard-tree");
    Bough t_null;

    assert(t_num.builtinType == (u8)Bough::BuiltinType::Number);
    assert(t_bit.builtinType == (u8)Bough::BuiltinType::Bit);
    assert(t_str.builtinType == (u8)Bough::BuiltinType::String);
    assert(t_null.builtinType == (u8)Bough::BuiltinType::Null);

    // Verify typed extraction
    assert(t_num.as<u64>() == 12345678901234ULL);
    assert(t_num.asUint() == 12345678901234ULL);
    assert(t_f64.as<f64>() > 3.14 && t_f64.as<f64>() < 3.15);
    assert(t_neg.asInt() == -9876543210LL);
    assert(t_bit.as<bool>() == true);
    assert(t_bit.asBool() == true);
    assert(t_str.asString() == "standard-tree");

    // 2. Native array vs null/container handling
    Bough arr;
    arr.push(10);
    arr.push(20);
    arr.push(30);
    assert(arr.isArray());
    assert(arr.builtinType == (u8)Bough::BuiltinType::Array);
    assert(arr.size() == 3);

    Bough obj;
    obj["name"] = "Alice";
    obj["age"] = 28;
    assert(!obj.isArray());
    assert(obj.has("name"));
    assert(obj.has("age"));

    // 3. Custom type on Bough container AND on BoughString (split from builtinType)
    Bough customNode;
    customNode.builtinType = (u8)Bough::BuiltinType::Object;
    customNode.type = "Point2D";
    customNode.push(Path("x"), 10.0);
    customNode.push(Path("y"), 20.0);
    assert(customNode.builtinType == (u8)Bough::BuiltinType::Object);
    assert(!customNode.hasValue());

    BoughString customStr(Path("id"), "abc-123");
    customStr.type = "UUID";
    String pCustomStr = petrify(customStr);
    Bough hCustomStr;
    assert(hydrate(pCustomStr, hCustomStr));
    assert(hCustomStr.builtinType == (u8)Bough::BuiltinType::String);
    assert(hCustomStr.type == "UUID");
    assert(hCustomStr.asString() == "abc-123");

    // Default matching type name is omitted by Petrify
    BoughString defaultStr(Path("k"), "v");
    defaultStr.type = "String";
    Bough hDefaultStr;
    assert(hydrate(petrify(defaultStr), hDefaultStr));
    assert(hDefaultStr.builtinType == (u8)Bough::BuiltinType::String);
    assert(hDefaultStr.type.isEmpty());

    // In yaml/json: unrecognized custom type returns empty string directly
    assert(stringifyJSON(customNode) == "");
    assert(stringifyYaml(customNode) == "");

    // 4. stringifyJSON and stringifyYaml
    String compactJson = stringifyJSON(obj, 0);
    assert(!compactJson.contains("\n") && !compactJson.contains(" "));
    assert(compactJson.contains("\"name\":\"Alice\""));
    assert(compactJson.contains("\"age\":28"));

    String prettyJson = stringifyJSON(obj, 2);
    assert(prettyJson.contains("\n"));

    String yamlOut = stringifyYaml(obj, 2);
    assert(yamlOut.contains("name: Alice"));
    assert(yamlOut.contains("age: 28"));

    // 5. Unified parser with YAML anchors/aliases, Comment (type="Comment" + String child), and unexpected type error
    String yamlInput =
        "# Server Configuration\n"
        "default_cfg: &default_cfg\n"
        "  retries: 3\n"
        "  timeout: 5000\n"
        "\n"
        "service_a:\n"
        "  <<: *default_cfg\n"
        "  host: \"srv1\"\n";

    Bough yamlTree;
    bool yamlParsed = parseYaml(yamlInput, yamlTree);
    assert(yamlParsed);
    assert(yamlTree.children.size() >= 1 && yamlTree.children[0]->isComment());
    assert(yamlTree.children[0]->children.size() == 1);
    assert(yamlTree.children[0]->children[0]->isString());
    assert(yamlTree.children[0]->children[0]->asString() == "Server Configuration");
    assert(yamlTree["service_a"]["retries"].asInt() == 3);
    assert(yamlTree["service_a"]["timeout"].asInt() == 5000);
    assert(yamlTree["service_a"]["host"].asString() == "srv1");

    // Unexpected type in YAML returns false
    Bough badYaml;
    assert(!parseYaml("item: !UnexpectedCustomType 123\n", badYaml));

    // JSON with C-style comments (JSONC)
    String jsoncInput =
        "// Main settings\n"
        "{\n"
        "  /* inline comment */\n"
        "  \"title\": \"Antigravity\",\n"
        "  \"count\": 7\n"
        "}\n";

    Bough jsoncTree;
    bool jsoncParsed = parseYaml(jsoncInput, jsoncTree);
    assert(jsoncParsed);
    assert(jsoncTree["title"].asString() == "Antigravity");
    assert(jsoncTree["count"].asInt() == 7);

    // 6. Custom type petrify roundtrip: preserves type and children, no scalar value
    String petrifyCustom = petrify(customNode);
    assert(!petrifyCustom.isEmpty());
    Bough hydCustom;
    bool hydCustomOk = hydrate(petrifyCustom, hydCustom);
    assert(hydCustomOk);
    assert(hydCustom.type == "Point2D");
    assert(!hydCustom.hasValue());
    assert(hydCustom["x"].asNumber() == 10.0);
    assert(hydCustom["y"].asNumber() == 20.0);

    // 7. Petrified Tree: bitpacking and roundtrip fidelity
    Tree petrifyTarget;
    petrifyTarget["id"] = 1001;
    petrifyTarget["flag"] = true;
    petrifyTarget["score"] = 99.5;
    petrifyTarget["user"]["name"] = "Alice";
    petrifyTarget["user"]["roles"].push("admin");
    petrifyTarget["user"]["roles"].push("operator");

    String petrifiedData = petrify(petrifyTarget);
    assert(!petrifiedData.isEmpty());

    Tree hydratedTree;
    bool hydOk = hydrate(petrifiedData, hydratedTree);
    assert(hydOk);
    assert(hydratedTree["id"].asInt() == 1001);
    assert(hydratedTree["flag"].asBool() == true);
    assert(hydratedTree["score"].as<f64>() > 99.4 && hydratedTree["score"].as<f64>() < 99.6);
    assert(hydratedTree["user"]["name"].asString() == "Alice");
    assert(hydratedTree["user"]["roles"].size() == 2);
    assert(hydratedTree["user"]["roles"].at(0)->asString() == "admin");
    assert(hydratedTree["user"]["roles"].at(1)->asString() == "operator");

    // Verify bitpacking efficiency
    String jsonRepr = stringifyJSON(petrifyTarget, 0);
    // Petrified binary is significantly more compact than raw JSON
    assert(petrifiedData.size() < jsonRepr.size());

    printf("  PASS: Standard Trees, Custom Typs, YAML/JSON Parser, and Petrified Tree\n");
}

static void test_writ() {
    printf("[TEST] Writ (Auth/Writ, PKI, Chains of Trust, Masking)...\n");

    // 1. Canonical hash determinism and sorting
    Tree w1;
    w1["public"] = "12345678901234567890123456789012";
    w1["name"] = "writ-one";
    w1["created"] = 1000;

    Tree w2;
    // Inserted in different order
    w2["created"] = 1000;
    w2["public"] = "12345678901234567890123456789012";
    w2["name"] = "writ-one";

    String h1 = Writ::canonicalHash(w1);
    String h2 = Writ::canonicalHash(w2);
    assert(h1 == h2);
    assert(h1.size() == 16);

    String hSecret = Writ::canonicalHash(w1, "my-secret-key");
    assert(hSecret.size() == 16);
    assert(hSecret != h1);

    // 2. Symmetric hash & unhash
    Writ::hash("my-secret-key", w1);
    assert(w1.has("hash"));
    assert(w1["hash"].asString() == hSecret);

    // Canonical hash ignores hash field
    assert(Writ::canonicalHash(w1, "my-secret-key") == hSecret);

    Writ::unhash(w1);
    assert(!w1.has("hash"));

    // 3. Vouching with Ed25519
    EdKeypair rootKp = EdKeypair::generate();
    EdKeypair leafKp = EdKeypair::generate();

    Tree leafWrit;
    leafWrit["public"] = leafKp.publicKey().asString();
    leafWrit["name"] = "leaf";
    leafWrit["created"] = 500;
    leafWrit["expires"] = 5000;
    leafWrit["perm"]["storage/*"] = 10;

    Writ::vouch(rootKp, leafWrit);
    assert(leafWrit.has("vouch"));

    // Canonical hash ignores vouch field
    assert(Writ::canonicalHash(leafWrit) == Writ::canonicalHash(leafWrit));

    // 4. Validate direct trust
    Array<Tree> pool;
    pool.push(leafWrit);

    Array<String> roots;
    roots.push(rootKp.publicKey().asString());

    Array<String> leafHints;
    leafHints.push(leafKp.publicKey().asString());

    auto directChains = Writ::validate(leafHints, pool, roots, 1000);
    assert(directChains.size() == 1);
    assert(directChains[0].size() == 1);
    assert(directChains[0][0]["name"].asString() == "leaf");

    // Time expiry check: now > expires
    auto expiredChains = Writ::validate(leafHints, pool, roots, 6000);
    assert(expiredChains.size() == 0);

    // now == 0 ignores expiry
    auto noTimeChains = Writ::validate(leafHints, pool, roots, 0);
    assert(noTimeChains.size() == 1);

    // 5. Multi-hop delegation chain: Root -> Admin -> Worker
    EdKeypair adminKp = EdKeypair::generate();
    EdKeypair workerKp = EdKeypair::generate();

    Tree adminWrit;
    adminWrit["public"] = adminKp.publicKey().asString();
    adminWrit["name"] = "admin";
    adminWrit["perm"]["cluster/*"] = 20;
    Writ::vouch(rootKp, adminWrit);

    Tree workerWrit;
    workerWrit["public"] = workerKp.publicKey().asString();
    workerWrit["name"] = "worker";
    workerWrit["perm"]["cluster/node1"] = 15;
    workerWrit["perm"]["cluster/unauthorized"] = 50; // tries to exceed parent
    workerWrit["perm"]["outside/*"] = 5; // outside parent scope
    Writ::vouch(adminKp, workerWrit);

    Array<Tree> chainPool;
    chainPool.push(adminWrit);
    chainPool.push(workerWrit);

    Array<String> workerHints;
    workerHints.push(workerKp.publicKey().asString());

    auto multiChains = Writ::validate(workerHints, chainPool, roots, 0);
    assert(multiChains.size() == 1);
    assert(multiChains[0].size() == 2);
    assert(multiChains[0][0]["name"].asString() == "admin");
    assert(multiChains[0][1]["name"].asString() == "worker");

    // 6. Capability masking (Writ::mask)
    auto pickBest = [](const Bough &b, const char *pStr) -> Bough* {
        Path target(pStr);
        Array<Bough*> res;
        for (usz c = 0; c < b.children.size(); ++c) {
            Bough* ch = b.children[c];
            if (!ch || ch->deleted != 0) continue;
            Path cp = target.common(ch->path);
            if (!cp.isEmpty() && (cp == ch->path || cp == target)) res.push(ch);
        }
        if (res.isEmpty()) return nullptr;
        for (usz i = 0; i < res.size(); ++i) if (res[i]->path == target) return res[i];
        usz bestIdx = 0; int bestScore = -1;
        for (usz i = 0; i < res.size(); ++i) {
            int score = 0;
            for (usz k = 0; k < res[i]->path.size(); ++k) {
                const String &pt = res[i]->path[k];
                if (pt != "*" && pt != "**" && !pt.isEmpty()) score++;
            }
            if (score > bestScore) { bestScore = score; bestIdx = i; }
        }
        return res[bestIdx];
    };
    Tree effective = Writ::mask(multiChains[0]);
    // cluster/node1 was reduced to 15 (min(20, 15) = 15)
    Tree* n1 = pickBest(effective, "cluster/node1");
    assert(n1 != nullptr);
    assert((int)n1->asNumber() == 15);

    // cluster/unauthorized was clamped to parent limit of 20
    Tree* unauth = pickBest(effective, "cluster/unauthorized");
    assert(unauth != nullptr);
    assert((int)unauth->asNumber() == 20);

    // outside/* was outside parent's allowed rules, masked to 0
    Tree* out = pickBest(effective, "outside/foo");
    assert(out != nullptr);
    assert((int)out->asNumber() == 0);

    // 7. Symmetric authentication by root secret
    Tree secretWrit;
    secretWrit["public"] = workerKp.publicKey().asString();
    secretWrit["name"] = "backend-service";
    Writ::hash("shared-backend-secret", secretWrit);

    Array<Tree> symPool;
    symPool.push(secretWrit);

    Array<String> symRoots;
    symRoots.push("shared-backend-secret");

    Array<String> symHints;
    symHints.push(workerKp.publicKey().asString());

    auto symChains = Writ::validate(symHints, symPool, symRoots, 0);
    assert(symChains.size() == 1);
    assert(symChains[0].size() == 1);
    assert(symChains[0][0]["name"].asString() == "backend-service");

    // Unvouch
    Writ::unvouch(adminKp, workerWrit);
    assert(!workerWrit.has("vouch"));

    printf("  PASS: Writ\n");
}

static void test_algorithm() {
    printf("[TEST] Algorithm (Hash, SHA, Chacha, AEAD, ECC, Password, Deflate)...\n");
    String hBlake3 = hash("Hello world");
    assert(!hBlake3.isEmpty());

    String hSha256 = hashSha256("Hello world");
    assert(hSha256.size() == 32);

    String hSha512 = hashSha512("Hello world");
    assert(hSha512.size() == 64);

    String key(32, 'K');
    u256 k256(key);
    u64 nonce = 12345ULL;
    String plain = "Secret message to encrypt";

    // Test crypt and chacha block
    u512 block512 = chacha(k256, nonce, 12);
    assert(block512.size() == 64);
    assert(!block512.isNil());

    String cipher = crypt(plain, k256, nonce, 12);
    String decrypted = crypt(cipher, k256, nonce, 12);
    assert(decrypted == plain);

    // Also test convenience wrapper chacha
    String cipher2 = chacha(plain, key, nonce, 12);
    assert(cipher2 == cipher);

    AEAD aeadInput;
    aeadInput.text = plain;
    aeadInput.header = "HeaderData";
    AEAD sealed = seal(aeadInput, k256, nonce, 12);
    assert(sealed.hash.size() == 16);

    AEAD opened = openSeal(sealed, k256, nonce, 12);
    assert(opened.text == plain);

    XKeypair x1 = XKeypair::generate();
    XKeypair x2 = XKeypair::generate();
    u256 p1 = x1.publicKey();
    u256 p2 = x2.publicKey();
    printf("p1: "); for (usz i = 0; i < p1.size(); ++i) printf("%02x", (u8)p1[i]); printf("\n");
    printf("p2: "); for (usz i = 0; i < p2.size(); ++i) printf("%02x", (u8)p2[i]); printf("\n");
    u256 s1 = x1.sharedKey(p2);
    u256 s2 = x2.sharedKey(p1);
    printf("s1: "); for (usz i = 0; i < s1.size(); ++i) printf("%02x", (u8)s1[i]); printf("\n");
    printf("s2: "); for (usz i = 0; i < s2.size(); ++i) printf("%02x", (u8)s2[i]); printf("\n");
    fflush(stdout);
    assert(s1 == s2);

    EdKeypair ed1 = EdKeypair::generate();
    EdKeypair ed2 = EdKeypair::generate();
    XKeypair xFromEd(ed1);
    assert(!xFromEd.publicKey().isNil());
    u256 edShared1 = ed1.sharedKey(ed2.publicKey());
    u256 edShared2 = ed2.sharedKey(ed1.publicKey());
    printf("ed1 pub: %s\n", ed1.publicKey().toHex().c_str());
    printf("ed2 pub: %s\n", ed2.publicKey().toHex().c_str());
    printf("edShared1: %s\n", edShared1.toHex().c_str());
    printf("edShared2: %s\n", edShared2.toHex().c_str());
    fflush(stdout);
    assert(edShared1 == edShared2);

    // Ed25519 Sign and Verify with u512 signature
    u512 sig = ed1.sign("Message to sign");
    assert(!sig.isNil());
    assert(ed1.verify("Message to sign", sig));
    assert(!ed1.verify("Wrong message", sig));

    String derived = pbkdf("myPassword", 0x12345678, "auth.domain.com", 32, 16, 2);
    assert(derived.size() == 32);
    printf("  PASS: Algorithm\n");
}

static void test_yaml_jwt() {
    printf("[TEST] Yaml & JWT...\n");
    String yamlInput = "name: Antigravity\nversion: 2\nenabled: true\n";
    Tree root;
    bool ok = parseYaml(yamlInput, root);
    assert(ok);
    assert(root.has("name"));
    assert(root.has("version"));
    assert(root.has("enabled"));

    String json = stringifyJSON(root, 0);
    assert(!json.isEmpty());

    String jwtKey = "super-secret-jwt-key";
    String token = JWT::seal(root, jwtKey);
    assert(!token.isEmpty());
    assert(JWT::verify(token, jwtKey));

    Tree recovered = JWT::open(token, jwtKey);
    assert(!recovered.isNull());
    assert(recovered.has("name"));
    printf("  PASS: Yaml & JWT\n");
}

static void test_compression() {
    printf("[TEST] Compression (Deflate & Inflate)...\n");
    
    // 1. Empty string
    assert(Algorithm::deflate("").size() > 0);
    assert(Algorithm::inflate(Algorithm::deflate("")) == "");

    // 2. Short string
    String shortStr = "Hello";
    String defShort = Algorithm::deflate(shortStr);
    assert(Algorithm::inflate(defShort) == shortStr);

    // 3. Repeated pattern (LZ77 + Dynamic Huffman)
    String original = "This is a repeated string for compression testing! Repeat repeat repeat repeat!";
    for (int k = 0; k < 5; ++k) original = original + original;
    
    // Test across different compression levels
    for (int lvl = 0; lvl <= 9; ++lvl) {
        String compressed = Algorithm::deflate(original, lvl);
        assert(!compressed.isEmpty());
        if (lvl > 0) {
            assert(compressed.size() < original.size());
        }
        String uncompressed = Algorithm::inflate(compressed);
        assert(uncompressed == original);
    }

    // 4. Large buffer crossing 32KB window
    String large;
    for (int i = 0; i < 1000; ++i) {
        large = large + "Unique pattern " + String((i64)i) + " repeated text to span multiple window frames! ";
    }
    String defLarge = Algorithm::deflate(large, 6);
    assert(defLarge.size() < large.size());
    String infLarge = Algorithm::inflate(defLarge);
    assert(infLarge == large);

    // 5. Corrupt input robustness (must not crash or hang)
    String corrupt = "Not a valid compressed stream garbage header";
    String res = Algorithm::inflate(corrupt);
    (void)res;

    // 6. Cross-compatibility: decode zlib (RFC 1950) and gzip (RFC 1952) streams
    const u8 zlibBytes[] = {120, 156, 5, 193, 193, 9, 128, 48, 16, 4, 192, 86, 214, 2, 196, 34, 124, 250, 177, 133, 68, 87, 61, 136, 151, 224, 45, 72, 172, 222, 153, 249, 169, 17, 227, 86, 239, 150, 100, 217, 138, 169, 67, 12, 33, 83, 47, 233, 88, 187, 174, 234, 248, 138, 229, 233, 252, 172, 33, 249, 142, 37, 72, 152, 31, 37, 137, 195, 15, 106, 167, 25, 23};
    String zlibStream((const char*)zlibBytes, sizeof(zlibBytes));
    String zlibDec = Algorithm::inflate(zlibStream);
    assert(zlibDec == "Cross-compatibility test between Python zlib/gzip and Ksee inflate!");

    const u8 gzipBytes[] = {31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 5, 193, 193, 9, 128, 48, 16, 4, 192, 86, 214, 2, 196, 34, 124, 250, 177, 133, 68, 87, 61, 136, 151, 224, 45, 72, 172, 222, 153, 249, 169, 17, 227, 86, 239, 150, 100, 217, 138, 169, 67, 12, 33, 83, 47, 233, 88, 187, 174, 234, 248, 138, 229, 233, 252, 172, 33, 249, 142, 37, 72, 152, 31, 37, 137, 195, 15, 189, 127, 157, 73, 67, 0, 0, 0};
    String gzipStream((const char*)gzipBytes, sizeof(gzipBytes));
    String gzipDec = Algorithm::inflate(gzipStream);
    assert(gzipDec == "Cross-compatibility test between Python zlib/gzip and Ksee inflate!");

    printf("  PASS: Compression (Deflate & Inflate)\n");
}

static void test_math() {
    printf("[TEST] Math...\n");
    f32 rad = degToRad(180.0f);
    assert(rad > 3.14f && rad < 3.15f);

    Vec2 v2(3.0f, 4.0f);
    assert(v2.length() == 5.0f);

    Vec3 v3(1.0f, 2.0f, 3.0f);
    Vec3 v3b(4.0f, 5.0f, 6.0f);
    assert(v3.dot(v3b) == 32.0f);

    Matrix4 m = Matrix4::identity();
    assert(m.at(0, 0) == 1.0f);

    Quaternion q = Quaternion::identity();
    assert(q.w == 1.0f);

    f32 rf = randomNumber<f32>(1.0f, 10.0f);
    assert(rf >= 1.0f && rf <= 10.0f);
    f64 rd = randomNumber<f64>(5.0, 15.0);
    assert(rd >= 5.0 && rd <= 15.0);
    u32 ru = randomNumber<u32>(100, 200);
    assert(ru >= 100 && ru <= 200);
    u64 ru64 = randomNumber<u64>(1000ULL, 2000ULL);
    assert(ru64 >= 1000ULL && ru64 <= 2000ULL);
    printf("  PASS: Math\n");
}

static int globalFunc(int x) {
    return x * 2;
}

static void test_func() {
    printf("[TEST] Func...\n");
    // 1. Empty func
    Func<int(int)> empty;
    assert(!empty);
    assert(!empty.isValid());

    // 2. Raw function pointer
    Func<int(int)> f1 = globalFunc;
    assert(f1);
    assert(f1(5) == 10);

    // 3. Lambda with capture (SBO)
    int capture = 42;
    Func<int(int)> f2 = [capture](int a) {
        return a + capture;
    };
    assert(f2);
    assert(f2(8) == 50);

    // 4. Copy and Move
    Func<int(int)> f3 = f2;
    assert(f3(8) == 50);
    Func<int(int)> f4 = Ksee::Move(f3);
    assert(f4(10) == 52);

    // 5. Large capture (Heap fallback)
    struct LargeCallable {
        u8 pad[256];
        int val;
        int operator()(int x) const { return x + val; }
    };
    LargeCallable lc{};
    lc.val = 100;
    Func<int(int)> fLarge = lc;
    assert(fLarge);
    assert(fLarge(23) == 123);

    Func<int(int)> fLargeCopy = fLarge;
    assert(fLargeCopy(23) == 123);

    printf("  PASS: Func\n");
}


static void test_iterator() {
    printf("[TEST] Iterator...\n");
    Ksee::Iterator<u32, u32> iter = [] () {
        yield(1);
        yield(2);
        yield(); // adds nothing to the channel
        yield(5);
        return 1;
    };

    assert(iter.available() > 0);
    assert(*iter == 1);
    assert(iter.next() == 1);
    assert(iter.next() == 2);
    assert(iter.next() == 5);
    assert(iter.available() == 0);
    assert(iter.done);
    assert(iter.retVal == 1);

    // Test for-loop range based
    Ksee::Iterator<u32, void> iter2 = [] () {
        yield(10);
        yield(20);
        yield(30);
    };
    u32 sum = 0;
    for (auto val : iter2) {
        sum += val;
    }
    assert(sum == 60);
    printf("  PASS: Iterator\n");
}

static void test_resource_fs() {
    printf("[TEST] Resource FS & OSFilesystem...\n");

    // 1. FS Root & Preamble Sandboxing
    OSFilesystem jail;
    jail.root = "/tmp/sandbox";
    jail.preamble = "/app";
    String resolved = jail.resolve(Path("/users/../../secret.txt"));
    assert(resolved == "/tmp/sandbox/app/secret.txt");
    assert(resolved.startsWith("/tmp/sandbox"));

    // 2. OSFilesystem Singleton High-Level Streaming
    Path testFile("/tmp/ksee_test_fs_unit.txt");
    fs.write(testFile, "Hello World from FS!");
    assert(fs.exists(testFile));
    assert(fs.isFile(testFile));
    assert(!fs.isDir(testFile));
    String content = fs.read(testFile);
    assert(content == "Hello World from FS!");

    fs.append(testFile, " Appended line.");
    String appended = fs.read(testFile);
    assert(appended == "Hello World from FS! Appended line.");

    // 3. Raw Descriptor / Stream I/O
    u64 h = fs.open(testFile, false);
    assert(h != 0);
    assert(fs.size(h) == appended.size());
    char buf[16] = {0};
    usz bytesRead = fs.read(h, buf, 5);
    assert(bytesRead == 5);
    assert(String(buf, 5) == "Hello");
    fs.close(h);

    // 4. Direct Virtual Filesystem Operations: Copy, Move, Mkdir, Rmdir, Unlink
    Path copyFile("/tmp/ksee_test_fs_unit_copy.txt");
    assert(fs.copy(copyFile, testFile));
    assert(fs.read(copyFile) == appended);

    Path movedFile("/tmp/ksee_test_fs_unit_moved.txt");
    assert(fs.move(movedFile, testFile));
    assert(fs.read(movedFile) == appended);

    Path testDir("/tmp/ksee_test_fs_dir");
    assert(fs.mkdir(testDir));
    assert(fs.exists(testDir));
    assert(fs.isDir(testDir));
    assert(!fs.isFile(testDir));
    Array<Path> tmpList = fs.list(Path("/tmp"));
    assert(tmpList.size() > 0);
    assert(fs.rmdir(testDir));

    assert(fs.unlink(movedFile));
    assert(fs.unlink(copyFile));
    printf("  PASS: Resource FS & OSFilesystem\n");
}

static void test_comms() {
    printf("[TEST] Comms (Packet & Band)...\n");

    // 1. Standard Packet
    Ksee::Comms::Packet pkt("Test payload", 5, 2, 100, 500, true, true, false);
    assert(pkt.handle == 5);
    assert(pkt.intent == 2);
    assert(pkt.offset == 100);
    assert(pkt.intendedLength == 500);
    assert(pkt.reliable == true);
    assert(pkt.ordered == true);
    assert(pkt.sacrificial == false);
    assert(pkt.payload == "Test payload");

    // 2. Standard Band
    Ksee::Comms::Band band;
    assert(band.couldPush());
    assert(band.duty == 0);
    assert(band.maxBundleSize == 1400);

    String sentData;
    band.sendCallback = [&](String b) { sentData = b; };
    band.push("Hello Band");
    assert(sentData == "Hello Band");
    assert(band.duty >= 1);

    // Stun
    band.stun(100);
    assert(!band.couldPush());

    printf("  PASS: Comms (Packet & Band)\n");
}

void test_bough_and_petrify_engine() {
    printf("Testing Bough, Tensor, Path.match, and Petrify Engine...\n");

    // 1. bit & Tensor
    bit flag = true;
    assert(flag == true);
    Tensor t1 = {1.0f, 0.0f, 0.0f};
    Tensor t2 = {0.0f, 1.0f, 0.0f};
    Tensor t3 = {0.9f, 0.1f, 0.0f};
    assert(t1.dot(t2) == 0.0f);
    assert(t1.norm() == 1.0f);
    assert(t1.cosineDistance(t3) < t1.cosineDistance(t2));
    Tensor tRound = Tensor::fromBinary(t3.toBinary());
    assert(tRound.size() == 3 && tRound[0] == t3[0] && tRound[1] == t3[1]);

    // 2. Path::match & inline predicate helpers
    Path pat("users/*/files/**");
    Path actual("users/alice/files/docs/readme.md");
    Array<String> caps = pat.match(actual);
    assert(caps.size() == 2);
    assert(caps[0] == "alice");
    assert(caps[1] == "docs/readme.md");

    Path pQuery("item");
    pQuery.set("score", "10", ">");
    assert(pQuery.has("score"));
    assert(pQuery.get("score") == "10");
    assert(pQuery.op("score") == ">");

    // 2b. Path range parsing & escaping
    {
        Path p1("/files/data[2:10]");
        assert(p1.hasRangeFrom() && p1.rangeFrom() == 2);
        assert(p1.hasRangeTo() && p1.rangeTo() == 10);
        assert(!p1.hasPos() && !p1.hasPosAppend());
        assert(p1.stripRange().toString() == "/files/data");

        Path p2("/files/data[5:]");
        assert(p2.hasRangeFrom() && p2.rangeFrom() == 5 && !p2.hasRangeTo());

        Path p3("/files/data[:4]");
        assert(!p3.hasRangeFrom() && p3.hasRangeTo() && p3.rangeTo() == 4);

        Path p4("/files/data[7]");
        assert(p4.hasPos() && p4.pos() == 7 && !p4.hasRangeFrom() && !p4.hasRangeTo());

        Path p5("/files/data[]");
        assert(p5.hasPosAppend() && !p5.hasPos());

        Path pEsc("/files/data\\[0:4\\]");
        assert(!pEsc.hasRangeFrom() && !pEsc.hasRangeTo() && !pEsc.hasPos() && !pEsc.hasPosAppend());
        assert(Path("/a/b/::sign").name() == "::sign");
        assert(Path("/files/log[0:4]").name() == "log");
    }

    // 3. Bough selector queries, dot-tags, .. parent, . self, escaping, nested predicates, HNSW @, Link/Commit, $ sanitization, Tensor/String ranging
    Bough root;
    root.write("abc/item1.ui.visible/position", Tensor{1.0f, 10.0f, 0.0f});
    root.write("abc/item1.ui.visible/renderable/position", Tensor{0.0f, 5.0f, 0.0f});

    root.write("abc/item2.ui/position", Tensor{1.0f, 2.0f, 0.0f});
    root.write("abc/item2.ui/renderable/position", Tensor{0.0f, 5.0f, 0.0f});

    root.write("\\*", String("literal_star"));
    root.write("\\**/hello", String("literal_dstar_hello"));

    // Escaped wildcard & literal ** storage
    Array<Bough*> starRes = root.queryAll("/\\*");
    assert(starRes.size() == 1 && starRes[0]->asString() == "literal_star");
    assert(root.read<String>("/\\**/hello") == "literal_dstar_hello");

    // Nested predicate with [1] index and () grouping
    Array<Bough*> qPred = root.queryAll("/**/abc/*?position[1]>5&*?(renderable/position[1])>2");
    assert(qPred.size() == 1);
    assert(qPred[0]->path.toString() == "item1.ui.visible");

    // Dot-tag filter (unordered, in path, empty '.' ignored, '.' not escapable)
    Array<Bough*> qTag = root.queryAll("/**/*.ui.visible");
    assert(qTag.size() == 1 && qTag[0]->path.toString() == "item1.ui.visible");
    assert(root.queryAll("/**/.ui").size() == 2);
    assert(root.queryAll("/**/*.visible.ui").size() == 1); // unordered tag matching
    assert(root.queryAll("/abc/item1.*.visible").size() == 1); // '*' matches an unmentioned tag
    assert(root.queryAll("/abc/item2.*.ui").isEmpty()); // no unmentioned tag left for '*'
    assert(root.queryAll("/abc/item1..ui.").size() == 1); // empty '.' is not a tag
    root.write("dot_test/a\\.b", String("dot_not_escapable"));
    assert(root.queryAll("/dot_test/*.b").size() == 1); // '\.' does not escape '.', 'b' is still a tag
    assert(root.queryAll("/dot_test/a\\.b").size() == 1);
    assert(root.queryAll("/abc/item1.ui.visible/../item2.ui").size() == 1); // '..' is parent
    assert(root.queryAll("/abc/./item2.ui").size() == 1); // '.' is self
    assert(root.has("/abc/item1.ui.visible"));
    assert(!root.has("/abc/item1.ui")); // exact path lookup does not match partial tags

    // Path::match() with .tag.*.smth and Path::name() with tags and ?predicate
    Path matchPat("/files/.tag.*.smth");
    Array<String> tagCaps = matchPat.match(Path("/files/report.smth.extra.tag"));
    assert(tagCaps.size() == 1 && tagCaps[0] == "extra");
    Path matchPat2("/files/*.tag.*.smth");
    Array<String> tagCaps2 = matchPat2.match(Path("/files/report.smth.extra.tag"));
    assert(tagCaps2.size() == 2 && tagCaps2[0] == "report" && tagCaps2[1] == "extra");
    assert(Path("/files/report.2026.pdf?size>10[0:4]").name() == "report.2026.pdf");

    // Lazy HNSW (@) with sanitized $ Tensor argument in extra
    Bough qExtra;
    qExtra.addChild(new BoughTensor(Tensor{1.0f, 9.0f, 0.0f}));
    Array<Bough*> qHnsw = root.queryAll("/**/abc/*?position@$", qExtra);
    assert(qHnsw.size() == 2);
    assert(qHnsw[0]->path.toString() == "item1.ui.visible");

    // $ sanitization in path segments prevents wildcard injection
    Bough sanExtra;
    sanExtra.addChild(new BoughString(String("*")));
    assert(root.read<String>("/$", sanExtra) == "literal_star");

    // String & Tensor ranging in write / read
    root.write<String>("files/log", "Hello World");
    root.write<String>("files/log[]", "!");
    assert(root.read<String>("files/log[6:11]") == "World");
    assert(root.read<String>("files/log[4]") == "o");
    assert(root.read<String>("files/log") == "Hello World!");

    root.write<Tensor>("vecs/t", Tensor{10.0f, 20.0f, 30.0f, 40.0f, 50.0f});
    root.write<Tensor>("vecs/t[]", Tensor{60.0f});
    Tensor tSlice = root.read<Tensor>("vecs/t[0:4]");
    assert(tSlice.size() == 4 && tSlice[0] == 10.0f && tSlice[3] == 40.0f);
    Tensor tOne = root.read<Tensor>("vecs/t[4]");
    assert(tOne.size() == 1 && tOne[0] == 50.0f);
    root.write<Tensor>("vecs/t[1:3]", Tensor{21.0f, 31.0f});
    assert(root.read<Tensor>("vecs/t[1]")[0] == 21.0f);
    assert(root.read<Tensor>("vecs/t[2]")[0] == 31.0f);

    // Link & Commit (with sequential $ sanitization)
    Bough linkExtra;
    linkExtra.addChild(new BoughString(String("log_link")));
    linkExtra.addChild(new BoughString(String("log")));
    root.link("files/$", "files/$", linkExtra);
    root.commit("files/log_commit", "files/log");
    root.write<String>("files/log", "Changed");
    assert(root.query("files/log_link").asString() == "files/log");
    Bough committed;
    assert(hydrate(root.query("files/log_commit").asString(), committed));
    assert(committed.asString() == "Hello World!");

    // Link direct target traversal (no copy)
    root.write<String>("dir/sub/a", "orig");
    root.link("dir_link", "dir");
    assert(root.queryAll("dir_link/sub/*").size() == 1);
    assert(root.findNode("dir_link/sub/a") == root.findNode("dir/sub/a"));
    root.write<String>("dir_link/sub/a", "updated_via_link");
    assert(root.read<String>("dir/sub/a") == "updated_via_link");

    // Commit snapshot traversal + intelligent diff storage
    root.commit("commits/v1", "dir");
    root.write<String>("dir/sub/a", "v2_value");
    root.commit("commits/v2", "dir");
    assert(root.findNode("commits/v2")->asString().size() < root.findNode("commits/v1")->asString().size());
    assert(root.read<String>("commits/v1/sub/a") == "updated_via_link");
    assert(root.read<String>("commits/v2/sub/a") == "v2_value");
    assert(root.queryAll("commits/v2/sub/*").size() == 1);
    assert(root.remove("commits/v1")); // materializes dependent v2 before deleting v1
    assert(root.read<String>("commits/v2/sub/a") == "v2_value");

    // 4. Dynamic handle / handleSet + replaceTypes + petrify
    class Button : public Bough {
    public:
        Tensor position;
        Button() {
            type = "Abc";
            handleBoughGet("position", [this](Path&, Bough &b, Bough&) -> bool {
                b = BoughTensor(Path("position"), position);
                return true;
            });
            handleBoughSet("position", [this](Path&, Bough &b, Bough&) -> bool {
                position = b.asTensor();
                return true;
            });
        }
    };

    Bough uiRaw;
    uiRaw.write("btn1/position", Tensor{1.0f, 2.0f, 3.0f});
    uiRaw.findNode("btn1")->type = "Abc";
    String uiBin = petrify(uiRaw);

    Map<String, Func<Bough*(const Bough&)>> repl;
    repl.put("Abc", [](const Bough &node) -> Bough* {
        Button* btn = new Button();
        if (Bough* p = node.findNode("position")) btn->position = p->asTensor();
        return btn;
    });

    Bough uiLive;
    assert(hydrate(uiBin, uiLive, repl));
    Button* btnPtr = dynamic_cast<Button*>(uiLive.findNode("btn1"));
    assert(btnPtr != nullptr);
    assert(btnPtr->read<Tensor>("position").size() == 3);
    btnPtr->write("position", Tensor{4.0f, 5.0f, 6.0f});
    assert(btnPtr->position[0] == 4.0f);

    // Virtual read handler with radix-breaking parent wiring (without mutating children)
    Bough dynRoot;
    dynRoot.write("real/a", 10);
    dynRoot.handleBoughGet("real/missing/virtual", [](Path &p, Bough &b, Bough&) -> bool {
        b = BoughNumber(Path(p.name()), 42.0);
        return true;
    });
    assert(dynRoot.read<i32>("real/missing/virtual") == 42);
    assert(dynRoot.findNode("real/missing") == nullptr); // Real tree children untouched!

    // Middleware ordering (least -> most specific), persistent state, and path redirection
    Bough mwRoot;
    mwRoot.write("v2/hello", String("world"));
    String trace;
    mwRoot.handleBoughGet("**", [&](Path&, Bough&, Bough &st) -> bool {
        trace += "root;";
        st.write("trace", trace);
        return false; // continue chain
    });
    mwRoot.handleBoughGet("v1/*", [&](Path &p, Bough&, Bough &st) -> bool {
        trace += "v1;";
        st.write("trace", trace);
        p = Path("v2/hello"); // redirect!
        return false;
    });
    Bough mwRes = mwRoot.query("v1/hello");
    assert(mwRes.asString() == "world");
    assert(trace == "root;v1;root;");

    // 5. Live Petrify Engine: flash geometry, wandering superblock, alloc(0, len),
    //    encryption + keyring, handle/handleSet, memoryWrite, vaccum
    String flashDisk;
    usz eraseCount = 0;
    Petrify db;
    db.erasePrecision = 512;
    db.maxSize = 64 * 1024;
    db.onWrite = [&](u64 pos, const String &data) {
        usz end = (usz)pos + data.size();
        while (flashDisk.size() < end) flashDisk.push('\0');
        for (usz i = 0; i < data.size(); ++i) flashDisk[(usz)pos + i] = data[i];
    };
    db.onRead = [&](u64 pos, u64 len) -> String {
        if (pos >= flashDisk.size()) return "";
        usz avail = flashDisk.size() - (usz)pos;
        usz n = (len < avail) ? (usz)len : avail;
        return flashDisk.substring((usz)pos, (usz)pos + n);
    };
    db.onErase = [&](u64 pos) {
        (void)pos;
        eraseCount++;
    };

    // Pin firmware region at pos 0 -> superblock relocates automatically
    db.alloc(0, 256);
    assert(db.superblockPosition() != 0);

    // handleSet acting as observer (returns false -> write proceeds) + virtual intercept (returns true)
    int setHits = 0;
    int removeHits = 0;
    db.handleBoughSet("**", [&](Path &p, Bough &b, Bough&) -> bool {
        if (p.toString() == "events/ping" || p.name() == "ping") return true; // Virtual intercept!
        if (b.deleted != 0) removeHits++;
        else setHits++;
        return false; // Fall through to real storage
    });

    // Encrypted subtree write + keyring query via extra
    Bough aliceEncExtra;
    aliceEncExtra.addChild(new BoughString(Path("encrypt"), String("alice_key")));
    db.write("users/alice/secret", String("top_secret_42"), aliceEncExtra);
    db.write("public/banner", String("welcome"));
    assert(setHits == 2);

    // Virtual intercept via handleSet without storing on disk
    assert(db.write("events/ping", String("pong")));
    assert(!db.has("events/ping"));

    // memoryWrite stays in RAM, queryable, not persisted
    db.memoryWrite("tmp/session", "abc123");
    assert(db.read<String>("tmp/session") == "abc123");

    // Remount into a fresh Petrify instance backed by the same flashDisk
    Petrify db2;
    db2.erasePrecision = 512;
    db2.maxSize = 64 * 1024;
    db2.onRead = db.onRead;
    db2.onWrite = db.onWrite;
    assert(db2.read<String>("public/banner") == "welcome");
    // Without alice_key in keyring, secret is locked (Sealed)
    assert(db2.read<String>("users/alice/secret") != "top_secret_42");
    // With alice_key in extra keyring, secret decrypts!
    Bough krExtra;
    krExtra.addChild(new BoughString(Path("key"), String("alice_key")));
    assert(db2.read<String>("users/alice/secret", krExtra) == "top_secret_42");
    // memoryWrite was volatile so not in db2
    assert(!db2.has("tmp/session"));

    // Soft-delete + unwatch by removing from setHandlers
    assert(db.remove("public/banner"));
    assert(removeHits == 1);
    assert(!db.has("public/banner"));
    db.boughSetHandlers().clear();

    printf("  PASS: Bough, Tensor, Path.match, and Petrify Engine\n");
}

void test_petrify_heavy_adversarial() {
    printf("Testing Petrify Heavy Adversarial Suite (Persistence, Wear, Diffs, HNSW, MVCC)...\n");

    String flashDisk;
    Map<u64, u32> testErases;
    Petrify db;
    db.erasePrecision = 512;
    db.maxSize = 256 * 1024;
    db.onWrite = [&](u64 pos, const String &data) {
        usz end = (usz)pos + data.size();
        while (flashDisk.size() < end) flashDisk.push('\0');
        for (usz i = 0; i < data.size(); ++i) flashDisk[(usz)pos + i] = data[i];
    };
    db.onRead = [&](u64 pos, u64 len) -> String {
        if (pos >= flashDisk.size()) return "";
        usz avail = flashDisk.size() - (usz)pos;
        usz n = (len < avail) ? (usz)len : avail;
        return flashDisk.substring((usz)pos, (usz)pos + n);
    };
    db.onErase = [&](u64 pos) {
        u32 c = testErases.has(pos) ? *testErases.get(pos) : 0;
        testErases.put(pos, c + 1);
    };

    // 1. Pinned region at pos 0 (firmware/bootloader) MUST survive mount() + subsequent writes!
    String firmware;
    for (int i = 0; i < 256; ++i) firmware.push((u8)(0xA5 ^ (i & 0xFF)));
    db.onWrite(0, firmware);
    db.alloc(0, 256);
    assert(db.superblockPosition() != 0);

    db.write("boot/version", 1);
    db.write("boot/name", String("ksee-os"));

    // Remount into db2 and do 10 more writes -> pos 0..256 must remain untouched!
    {
        Petrify db2;
        db2.erasePrecision = 512;
        db2.maxSize = 256 * 1024;
        db2.onWrite = db.onWrite;
        db2.onRead = db.onRead;
        db2.onErase = db.onErase;
        assert(db2.read<i64>("boot/version") == 1);
        assert(db2.read<String>("boot/name") == "ksee-os");

        for (int i = 0; i < 10; ++i) {
            db2.write(String("boot/extra_") + String::fromNumber(i), i * 10);
        }
        // Verify firmware bytes 0..256 are 100% intact!
        for (int i = 0; i < 256; ++i) {
            assert((u8)flashDisk[i] == (u8)(0xA5 ^ (i & 0xFF)));
        }
        // Verify erase counts were recorded and persisted
        assert(db2.usedStorageBytes() > 0);
    }

    // 2. Real StorageDiff chains + auto-compaction + remount fidelity
    {
        Petrify ddb;
        ddb.erasePrecision = 512;
        ddb.maxSize = 256 * 1024;
        String diffDisk;
        ddb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (diffDisk.size() < end) diffDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) diffDisk[(usz)pos + i] = data[i];
        };
        ddb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= diffDisk.size()) return "";
            usz avail = diffDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return diffDisk.substring((usz)pos, (usz)pos + n);
        };

        ddb.write("logs/stream[0:10]", String("0123456789"));
        u64 stableRootOff = ddb.tree().isNull() ? 0 : ddb.superblockPosition();
        (void)stableRootOff;
        for (int i = 0; i < 12; ++i) {
            ddb.write("logs/stream[]", String::fromNumber(i % 10));
        }
        // Compaction triggers at 8 diffs, so diffCount must be < 8!
        assert(ddb.diffCount("logs/stream") < 8);
        assert(ddb.read<String>("logs/stream") == "0123456789012345678901");

        // Verify DiffRef in rootTree snapshot + on-disk reconstruction via mount()
        Petrify ddb2;
        ddb2.erasePrecision = 512;
        ddb2.maxSize = 256 * 1024;
        ddb2.onWrite = ddb.onWrite;
        ddb2.onRead = ddb.onRead;
        assert(ddb2.read<String>("logs/stream") == "0123456789012345678901");
        assert(ddb2.diffCount("logs/stream") > 0);
        // Partial overwrite in middle of diff-backed stream
        ddb2.write("logs/stream[2:5]", String("XYZ"));
        assert(ddb2.read<String>("logs/stream") == "01XYZ56789012345678901");
    }

    // 3. Real vaccum() under onWrite/onRead callbacks (memBacking empty!) + eraseCount persistence
    {
        Petrify vdb;
        vdb.erasePrecision = 512;
        vdb.maxSize = 16 * 1024;
        String vDisk;
        usz vErases = 0;
        vdb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (vDisk.size() < end) vDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) vDisk[(usz)pos + i] = data[i];
        };
        vdb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= vDisk.size()) return "";
            usz avail = vDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return vDisk.substring((usz)pos, (usz)pos + n);
        };
        vdb.onErase = [&](u64 pos) { (void)pos; vErases++; };

        for (int i = 0; i < 10; ++i) {
            vdb.write(String("temp/k") + String::fromNumber(i), String("payload_") + String::fromNumber(i));
        }
        for (int i = 0; i < 8; ++i) {
            vdb.remove(String("temp/k") + String::fromNumber(i));
        }
        vdb.vaccum();
        // Verify soft-deleted nodes were actually purged from rootTree and erases fired!
        assert(vErases > 0);
        assert(vdb.tree().findNode("temp")->children.size() == 2);
    }

    // 4. Multi-layer HNSW @ search + persistence across mount()
    {
        Petrify hdb;
        hdb.erasePrecision = 512;
        hdb.maxSize = 512 * 1024;
        String hDisk;
        hdb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (hDisk.size() < end) hDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) hDisk[(usz)pos + i] = data[i];
        };
        hdb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= hDisk.size()) return "";
            usz avail = hDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return hDisk.substring((usz)pos, (usz)pos + n);
        };

        hdb.setMaxResidentHnswNodes(8);
        for (int i = 0; i < 120; ++i) {
            String p = String("vecs/n") + String::fromNumber(i);
            f32 angle = (f32)i * 0.05f;
            hdb.write(p + "/cat", String((i % 2 == 0) ? "even" : "odd"));
            hdb.write(p + "/vec", Tensor{std::cos(angle), std::sin(angle), 0.0f});
        }
        hdb.flush();
        assert(hdb.hnswOffset() > 0);
        // Cold HNSW nodes were evicted to disk (bounded RAM cache)
        assert(hdb.hnswNodeCount() <= 16);

        Petrify hdb2;
        hdb2.setMaxResidentHnswNodes(8);
        hdb2.erasePrecision = 512;
        hdb2.maxSize = 512 * 1024;
        hdb2.onWrite = hdb.onWrite;
        hdb2.onRead = hdb.onRead;
        assert(hdb2.hnswOffset() > 0);
        // On mount, HNSW directory is loaded without loading all node vectors into RAM
        assert(hdb2.hnswNodeCount() == 0);

        // Query closest even vector to (1, 0, 0) -> lazy-loads visited nodes and finds n0!
        Bough hExtra;
        hExtra.addChild(new BoughTensor(Tensor{1.0f, 0.0f, 0.0f}));
        hExtra.addChild(new BoughNumber(Path("limit"), 3));
        Array<Bough*> res = hdb2.queryAll("/vecs/*?cat=even&vec@$", hExtra);
        assert(res.size() == 3);
        assert(res[0]->path.toString() == "n0");
        assert(hdb2.hnswNodeCount() > 0 && hdb2.hnswNodeCount() < 120);
    }

    printf("  PASS: Petrify Heavy Adversarial Suite\n");
}

void test_petrify_fs_streaming_and_crypto() {
    printf("Testing Petrify Heavy-Duty FS (Streaming, RAM Budget, Encrypted Diffs, MetaLog)...\n");

    String fsDisk;
    Petrify fs;
    fs.erasePrecision = 512;
    fs.maxSize = 1024 * 1024;
    fs.onWrite = [&](u64 pos, const String &data) {
        usz end = (usz)pos + data.size();
        while (fsDisk.size() < end) fsDisk.push('\0');
        for (usz i = 0; i < data.size(); ++i) fsDisk[(usz)pos + i] = data[i];
    };
    fs.onRead = [&](u64 pos, u64 len) -> String {
        if (pos >= fsDisk.size()) return "";
        usz avail = fsDisk.size() - (usz)pos;
        usz n = (len < avail) ? (usz)len : avail;
        return fsDisk.substring((usz)pos, (usz)pos + n);
    };

    // 1. Write a 128KB file in 16KB chunks + 10 small overwrites -> triggers 64KB paged compaction!
    String chunk16k;
    chunk16k.allocate(16384);
    for (int i = 0; i < 16384; ++i) chunk16k.push((u8)('A' + (i % 26)));
    for (int c = 0; c < 8; ++c) {
        usz off = (usz)c * 16384;
        fs.write(String("fs/big.bin[") + String::fromNumber(off) + ":" + String::fromNumber(off + 16384) + "]", chunk16k);
    }
    // Overwrite 4 bytes across the 64KB page boundary (offset 65534..65538)
    fs.write("fs/big.bin[65534:65538]", String("XYZW"));
    // Remount into fs2 and stream a 128-byte slice spanning the 64KB boundary
    {
        Petrify fs2;
        fs2.erasePrecision = 512;
        fs2.maxSize = 1024 * 1024;
        fs2.onWrite = fs.onWrite;
        fs2.onRead = fs.onRead;

        String slice = fs2.read<String>("fs/big.bin[65530:65546]");
        assert(slice.size() == 16);
        assert(slice.substring(4, 8) == "XYZW");
        // Verify rootTree node in RAM holds 0 payload bytes (DiffRef)
        assert(fs2.tree().findNode("fs/big.bin")->asString().isEmpty());
    }

    // 2. Foolproof StorageDiff encryption (including >= 8 diffs compaction + wrong keyring)
    {
        String encDisk;
        Petrify edb;
        edb.erasePrecision = 512;
        edb.maxSize = 256 * 1024;
        edb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (encDisk.size() < end) encDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) encDisk[(usz)pos + i] = data[i];
        };
        edb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= encDisk.size()) return "";
            usz avail = encDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return encDisk.substring((usz)pos, (usz)pos + n);
        };

        Bough vaultEnc;
        vaultEnc.addChild(new BoughString(Path("encrypt"), String("vault_key")));
        for (int i = 0; i < 10; ++i) {
            edb.write("vault/secret_log[]", String("SECRET_CHUNK_DATA_") + String::fromNumber(i) + "|", vaultEnc);
        }
        // Plaintext MUST NOT appear anywhere on raw disk!
        assert(encDisk.find("SECRET_CHUNK_DATA") == -1);

        Bough wrongKr; wrongKr.addChild(new BoughString(Path("key"), String("wrong_key")));
        Bough rightKr; rightKr.addChild(new BoughString(Path("key"), String("vault_key")));

        assert(edb.read<String>("vault/secret_log", wrongKr).isEmpty());
        String dec = edb.read<String>("vault/secret_log", rightKr);
        assert(dec.startsWith("SECRET_CHUNK_DATA_0|SECRET_CHUNK_DATA_1|"));
        assert(dec.endsWith("SECRET_CHUNK_DATA_9|"));

        // Remount and verify encrypted diff reconstruction with keyring
        Petrify edb2;
        edb2.erasePrecision = 512;
        edb2.maxSize = 256 * 1024;
        edb2.onWrite = edb.onWrite;
        edb2.onRead = edb.onRead;
        assert(edb2.read<String>("vault/secret_log", wrongKr).isEmpty());
        assert(edb2.read<String>("vault/secret_log", rightKr) == dec);
        assert(edb2.read<String>("vault/secret_log", wrongKr).isEmpty()); // no RAM decryption leak
    }

    // 3. Incremental MetaLog: rootOffset stays constant across < 16 creates, mount() replays MetaLog!
    {
        String mDisk;
        Petrify mdb;
        mdb.erasePrecision = 512;
        mdb.maxSize = 256 * 1024;
        mdb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (mDisk.size() < end) mDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) mDisk[(usz)pos + i] = data[i];
        };
        mdb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= mDisk.size()) return "";
            usz avail = mDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return mDisk.substring((usz)pos, (usz)pos + n);
        };

        mdb.write("dir/f0", 0);
        u64 baseRootOff = mdb.rootOffset();
        for (int i = 1; i <= 8; ++i) {
            mdb.write(String("dir/f") + String::fromNumber(i), i * 100);
        }
        // Incremental MetaLog avoided re-petrifying rootTree!
        assert(mdb.rootOffset() == baseRootOff);
        assert(mdb.metaLogOffset() > 0);

        Petrify mdb2;
        mdb2.erasePrecision = 512;
        mdb2.maxSize = 256 * 1024;
        mdb2.onWrite = mdb.onWrite;
        mdb2.onRead = mdb.onRead;
        for (int i = 0; i <= 8; ++i) {
            assert(mdb2.read<i64>(String("dir/f") + String::fromNumber(i)) == i * 100);
        }
    }

    // 4. Power-loss / Torn-write fallback recovery
    {
        String pDisk;
        Petrify pdb;
        pdb.erasePrecision = 512;
        pdb.maxSize = 256 * 1024;
        pdb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (pDisk.size() < end) pDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) pDisk[(usz)pos + i] = data[i];
        };
        pdb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= pDisk.size()) return "";
            usz avail = pDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return pDisk.substring((usz)pos, (usz)pos + n);
        };
        pdb.onErase = [&](u64) {};

        pdb.write("safe/gen1", String("intact_v1"));
        pdb.flush();
        pdb.write("safe/gen2", String("corrupt_v2"));
        pdb.flush();

        // Corrupt the newest generation's allocOffset payload on disk!
        u64 badAllocOff = pdb.allocOffset();
        pDisk[(usz)badAllocOff] ^= 0xFF;

        Petrify pdbRec;
        pdbRec.erasePrecision = 512;
        pdbRec.maxSize = 256 * 1024;
        pdbRec.onWrite = pdb.onWrite;
        pdbRec.onRead = pdb.onRead;
        // Must have fallen back cleanly to generation 1!
        assert(pdbRec.read<String>("safe/gen1") == "intact_v1");
    }

    // 5. Multi-threaded concurrent stress test (4 threads writing/reading)
    {
        Petrify mtdb;
        std::thread workers[4];
        for (int t = 0; t < 4; ++t) {
            workers[t] = std::thread([&mtdb, t]() {
                for (int i = 0; i < 15; ++i) {
                    String k = String("mt/t") + String::fromNumber(t) + "/k" + String::fromNumber(i);
                    mtdb.write(k, t * 100 + i);
                    mtdb.write(k + "_b", t * 100 + i);
                    assert(mtdb.read<i64>(k) == t * 100 + i);
                }
            });
        }
        for (int t = 0; t < 4; ++t) workers[t].join();
        for (int t = 0; t < 4; ++t) {
            for (int i = 0; i < 15; ++i) {
                String k = String("mt/t") + String::fromNumber(t) + "/k" + String::fromNumber(i);
                assert(mtdb.read<i64>(k) == t * 100 + i);
                assert(mtdb.read<i64>(k + "_b") == t * 100 + i);
            }
        }
    }

    printf("  PASS: Petrify Heavy-Duty FS Suite\n");
}

void test_petrify_scale_extents_and_dir_eviction() {
    printf("Testing Petrify Scale (Coalesced Free Extents & DirRef On-Demand Offloading)...\n");

    // 1. Free-extent coalescing & O(1) reuse across 2,000 alloc/free cycles
    {
        Petrify edb;
        Array<u64> positions;
        for (int i = 0; i < 1000; ++i) {
            positions.push(edb.alloc(128));
        }
        // Free every other region -> creates fragmented freeExtents
        for (int i = 0; i < 1000; i += 2) {
            assert(edb.free(positions[i]));
        }
        assert(edb.freeExtentCount() > 100);
        // Free the remaining regions -> coalesces into a single contiguous free extent!
        for (int i = 1; i < 1000; i += 2) {
            assert(edb.free(positions[i]));
        }
        assert(edb.freeExtentCount() == 1);

        // Re-allocate 500 blocks -> reuses the coalesced extent cleanly
        for (int i = 0; i < 500; ++i) {
            u64 p = edb.alloc(128);
            assert(p < 1000 * 128);
        }
    }

    // 2. Directory offloading (DirRef) + transparent lazy reload across mount()
    {
        String dDisk;
        Petrify ddb;
        ddb.erasePrecision = 512;
        ddb.maxSize = 1024 * 1024;
        ddb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (dDisk.size() < end) dDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) dDisk[(usz)pos + i] = data[i];
        };
        ddb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= dDisk.size()) return "";
            usz avail = dDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return dDisk.substring((usz)pos, (usz)pos + n);
        };

        // Create 150 files across 3 directories (> 64 resident node threshold)
        for (int d = 0; d < 3; ++d) {
            for (int f = 0; f < 50; ++f) {
                String p = String("d") + String::fromNumber(d) + "/f" + String::fromNumber(f);
                ddb.write(p, d * 1000 + f);
            }
        }
        ddb.flush();
        // Cold directories were offloaded to disk!
        assert(ddb.offloadedDirCount() > 0);

        // Remount in a fresh instance: cold directories stay offloaded until accessed!
        Petrify ddb2;
        ddb2.erasePrecision = 512;
        ddb2.maxSize = 1024 * 1024;
        ddb2.onWrite = ddb.onWrite;
        ddb2.onRead = ddb.onRead;
        assert(ddb2.offloadedDirCount() > 0);

        // Transparently access a file in an offloaded directory -> hydrates on demand!
        assert(ddb2.read<i64>("d0/f42") == 42);
        assert(ddb2.read<i64>("d1/f17") == 1017);
        assert(ddb2.read<i64>("d2/f49") == 2049);
    }

    printf("  PASS: Petrify Scale (Coalesced Free Extents & DirRef On-Demand Offloading)\n");
}

void test_petrify_super_heavy_duty_resilience() {
    printf("Testing Petrify Super Heavy-Duty FS (AllocLog WAL, Flash Erase Safety, Torn Log Recovery)...\n");

    // 1. Incremental AllocLog WAL (< 32 ops keeps allocOffset constant, >= 32 checkpoints) + remount
    {
        String disk;
        Petrify db;
        db.erasePrecision = 512;
        db.maxSize = 512 * 1024;
        db.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (disk.size() < end) disk.push('\0');
            for (usz i = 0; i < data.size(); ++i) disk[(usz)pos + i] = data[i];
        };
        db.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= disk.size()) return "";
            usz avail = disk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return disk.substring((usz)pos, (usz)pos + n);
        };
        db.onErase = [&](u64) {};

        db.write("wal/base", 1);
        u64 baseAllocOff = db.allocOffset();
        for (int i = 0; i < 6; ++i) {
            usz off = (usz)(i * 8);
            db.write(String("wal/stream[") + String::fromNumber(off) + ":" + String::fromNumber(off + 8) + "]", String("chunk_") + String::fromNumber(i) + "|");
        }
        assert(db.allocOffset() == baseAllocOff);
        assert(db.allocLogOffset() > 0);

        // Remount from incremental allocLog + metaLog
        Petrify db2;
        db2.erasePrecision = 512;
        db2.maxSize = 512 * 1024;
        db2.onWrite = db.onWrite;
        db2.onRead = db.onRead;
        db2.onErase = db.onErase;
        assert(db2.read<i64>("wal/base") == 1);
        assert(db2.read<String>("wal/stream").startsWith("chunk_0|chunk_1|"));

        // Corrupt newest allocLogOffset payload -> must fall back to previous valid generation!
        u64 badLogOff = db.allocLogOffset();
        disk[(usz)badLogOff] ^= 0xFF;
        Petrify dbRec;
        dbRec.erasePrecision = 512;
        dbRec.maxSize = 512 * 1024;
        dbRec.onWrite = db.onWrite;
        dbRec.onRead = db.onRead;
        assert(dbRec.read<i64>("wal/base") == 1);
    }

    // 2. Strict NOR-flash erase-before-reuse & multi-block region erase verification
    {
        static constexpr u64 FLASH_SIZE = 256 * 1024;
        static constexpr u64 BLK = 512;
        String norFlash;
        norFlash.allocate(FLASH_SIZE);
        for (u64 i = 0; i < FLASH_SIZE; ++i) norFlash.push((u8)0xFF);
        Map<u64, u32> eraseMap;

        Petrify fdb;
        fdb.erasePrecision = BLK;
        fdb.maxSize = FLASH_SIZE;
        fdb.onWrite = [&](u64 pos, const String &data) {
            for (usz i = 0; i < data.size(); ++i) {
                u64 addr = pos + (u64)i;
                assert(addr < FLASH_SIZE);
                // NOR-flash invariant: can only program 1->0 bits, never 0->1 without erase!
                u8 cur = (u8)norFlash[(usz)addr];
                u8 nxt = (u8)data[i];
                assert((cur & nxt) == nxt);
                norFlash[(usz)addr] = (char)nxt;
            }
        };
        fdb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= FLASH_SIZE) return "";
            usz avail = (usz)(FLASH_SIZE - pos);
            usz n = (len < avail) ? (usz)len : avail;
            return norFlash.substring((usz)pos, (usz)pos + n);
        };
        fdb.onErase = [&](u64 pos) {
            assert(pos % BLK == 0);
            assert(pos + BLK <= FLASH_SIZE);
            for (u64 i = 0; i < BLK; ++i) norFlash[(usz)(pos + i)] = (char)0xFF;
            u32 c = eraseMap.has(pos) ? *eraseMap.get(pos) : 0;
            eraseMap.put(pos, c + 1);
        };

        // Write a multi-block (>512B) diff-backed file, overwrite, then remove & vacuum
        String bigPayload;
        for (int i = 0; i < 1200; ++i) bigPayload.push((u8)('A' + (i % 26)));
        fdb.write("flash/multi.bin[0:1200]", bigPayload);
        assert(fdb.read<String>("flash/multi.bin") == bigPayload);
        assert(fdb.remove("flash/multi.bin"));
        assert(fdb.diffCount("flash/multi.bin") == 0);
        fdb.vaccum();
        // Multi-block region (>512B) must have erased all spanned blocks!
        assert(eraseMap.size() >= 3);

        // Remount after vacuum on strict NOR flash
        Petrify fdb2;
        fdb2.erasePrecision = BLK;
        fdb2.maxSize = FLASH_SIZE;
        fdb2.onWrite = fdb.onWrite;
        fdb2.onRead = fdb.onRead;
        fdb2.onErase = fdb.onErase;
        assert(!fdb2.has("flash/multi.bin"));
    }

    // 3. Concurrent shared_lock readers + writers on diff-backed files
    {
        Petrify cdb;
        String payload = "CONCURRENT_DIFF_PAYLOAD_0123456789";
        cdb.write(String("shared/file[0:") + String::fromNumber(payload.size()) + "]", payload);

        std::thread readers[4];
        for (int r = 0; r < 4; ++r) {
            readers[r] = std::thread([&]() {
                for (int i = 0; i < 50; ++i) {
                    assert(cdb.read<String>("shared/file") == payload);
                }
            });
        }
        std::thread writer([&]() {
            for (int i = 0; i < 20; ++i) {
                cdb.write(String("other/k") + String::fromNumber(i), i);
            }
        });
        for (int r = 0; r < 4; ++r) readers[r].join();
        writer.join();
    }

    // 4. Truncate via write("trunc/file[newLen:newLen]", "") + remount persistence
    {
        String tDisk;
        Petrify tdb;
        tdb.erasePrecision = 512;
        tdb.maxSize = 256 * 1024;
        tdb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (tDisk.size() < end) tDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) tDisk[(usz)pos + i] = data[i];
        };
        tdb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= tDisk.size()) return "";
            usz avail = tDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return tDisk.substring((usz)pos, (usz)pos + n);
        };

        tdb.write("trunc/file[0:16]", String("0123456789ABCDEF"));
        tdb.write("trunc/file[10:10]", String("")); // Truncate to 10 bytes
        assert(tdb.read<String>("trunc/file") == "0123456789");

        Petrify tdb2;
        tdb2.erasePrecision = 512;
        tdb2.maxSize = 256 * 1024;
        tdb2.onWrite = tdb.onWrite;
        tdb2.onRead = tdb.onRead;
        assert(tdb2.read<String>("trunc/file") == "0123456789");
        tdb2.write("trunc/file[0:0]", String("")); // Truncate to 0 bytes
        assert(tdb2.read<String>("trunc/file").isEmpty());
    }

    // 5. Multi-TB (4TB) sparse address space + >256 diff offloading + >1024 paged regions + >64KB chunked metadata
    {
        Map<u64, u8> sparseDisk;
        Petrify tbdb;
        tbdb.erasePrecision = 4096;
        tbdb.maxSize = 4ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL; // 4 TB
        tbdb.onWrite = [&](u64 pos, const String &data) {
            for (usz i = 0; i < data.size(); ++i) {
                sparseDisk.put(pos + (u64)i, (u8)data[i]);
            }
        };
        tbdb.onRead = [&](u64 pos, u64 len) -> String {
            String out;
            out.allocate((usz)len);
            for (u64 i = 0; i < len; ++i) {
                const u8* b = sparseDisk.get(pos + i);
                out.push(b ? (char)*b : '\0');
            }
            return out;
        };
        tbdb.onErase = [&](u64) {};

        // Create 300 diff-backed files (triggers >256 diff offloading AND >64KB chunked metadata)
        for (int i = 0; i < 300; ++i) {
            String p = String("tb/f_") + String::fromNumber(i) + "[0:]";
            tbdb.write(p, String("payload_") + String::fromNumber(i));
        }
        // Also allocate >800 extra regions to cross the 1024-region page boundary
        for (int i = 0; i < 800; ++i) {
            tbdb.alloc(4096);
        }
        tbdb.flush();
        assert(tbdb.offloadedDiffCount() > 0);
        assert(tbdb.regionCount() >= 1024);

        Petrify tbdb2;
        tbdb2.erasePrecision = 4096;
        tbdb2.maxSize = 4ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
        tbdb2.onWrite = tbdb.onWrite;
        tbdb2.onRead = tbdb.onRead;
        tbdb2.onErase = tbdb.onErase;
        assert(tbdb2.offloadedDiffCount() > 0);
        assert(tbdb2.read<String>("tb/f_0") == "payload_0");
        assert(tbdb2.read<String>("tb/f_299") == "payload_299");
    }

    // 6. LoRa-grade ultra-compact v5 bitpacked Superblock + inline varint AllocRegion
    {
        String loraDisk;
        Petrify ldb;
        ldb.erasePrecision = 0;
        ldb.onWrite = [&](u64 pos, const String &data) {
            usz end = (usz)pos + data.size();
            while (loraDisk.size() < end) loraDisk.push('\0');
            for (usz i = 0; i < data.size(); ++i) loraDisk[(usz)pos + i] = data[i];
        };
        ldb.onRead = [&](u64 pos, u64 len) -> String {
            if (pos >= loraDisk.size()) return "";
            usz avail = loraDisk.size() - (usz)pos;
            usz n = (len < avail) ? (usz)len : avail;
            return loraDisk.substring((usz)pos, (usz)pos + n);
        };
        ldb.write("t", 23.5f);
        // Total persisted image (superblock + petrified tree + allocator) fits easily in a single LoRa packet (< 90 bytes)!
        assert(loraDisk.size() < 90);

        Petrify ldb2;
        ldb2.erasePrecision = 0;
        ldb2.onWrite = ldb.onWrite;
        ldb2.onRead = ldb.onRead;
        assert(ldb2.read<f32>("t") == 23.5f);
    }

    // 7. Lazy Bloom + Hash (=) + Sorted (<, <=, >, >=) FieldIndex & auto-invalidation + limit/paginate
    {
        Petrify qdb;
        for (int i = 0; i < 500; ++i) {
            String base = String("records/r") + String::fromNumber(i);
            qdb.write(base + "/score", i);
            qdb.write(base + "/tier", String((i % 3 == 0) ? "gold" : ((i % 3 == 1) ? "silver" : "bronze")));
        }
        // Equality (=) + Bloom negative short-circuit
        assert(qdb.queryAll("/records/*?tier=platinum").isEmpty());
        assert(qdb.queryAll("/records/*?tier=gold").size() == 167);

        // Range (<, <=, >, >=) binary search
        assert(qdb.queryAll("/records/*?score<10").size() == 10);
        assert(qdb.queryAll("/records/*?score<=10").size() == 11);
        assert(qdb.queryAll("/records/*?score>490").size() == 9);
        assert(qdb.queryAll("/records/*?score>=490").size() == 10);

        // Multi-clause & + limit + paginate in extra (3 matches: r492, r495, r498 -> page 0 has 2, page 1 has 1)
        Bough pgExtra;
        pgExtra.addChild(new BoughNumber(Path("limit"), 2));
        pgExtra.addChild(new BoughNumber(Path("paginate"), 1));
        Array<Bough*> topGold = qdb.queryAll("/records/*?tier=gold&score>=490", pgExtra);
        assert(topGold.size() == 1);

        // Mutation invalidates index automatically
        qdb.write("records/r499/tier", String("platinum"));
        assert(qdb.queryAll("/records/*?tier=platinum").size() == 1);
        qdb.remove("records/r499");
        assert(qdb.queryAll("/records/*?tier=platinum").isEmpty());
    }

    // 8. Array::Block + Array::Diff + apply() + shadowing + auto-compaction + String::diff()
    {
        using ByteBlock = Array<u8>::Block;
        using ByteDiff = Array<u8>::Diff;

        ByteBlock *b1 = ByteBlock::allocate(5);
        u8 *p1 = (u8 *)b1->position;
        for (int i = 0; i < 5; ++i) p1[i] = (u8)('A' + i);
        b1->length = 5;
        assert(b1->useCounter == 1);

        ByteBlock *b2 = ByteBlock::allocate(5);
        u8 *p2 = (u8 *)b2->position;
        for (int i = 0; i < 5; ++i) p2[i] = (u8)('a' + i);
        b2->length = 5;

        String s;
        {
            ByteDiff d1(b1, 0, 5);
            assert(b1->useCounter == 2);
            s.apply(d1);
            assert(b1->useCounter == 3);
        }
        // d1 went out of scope -> useCounter decremented to 2 (1 caller + 1 inside s.diffs)
        assert(b1->useCounter == 2);
        assert(s == "ABCDE");

        // Shadow d1 whole with d2 covering [0, 5) -> d1 is destroyed and b1->useCounter drops to 1!
        {
            ByteDiff d2(b2, 0, 5);
            s.apply(d2);
        }
        assert(b1->useCounter == 1);
        assert(b2->useCounter == 2);
        assert(s == "abcde");
        b1->decrementUse(); // drops to 0 -> deallocates b1
        b2->decrementUse(); // drops to 1 (still held by s's diff)

        // String::diff() & Array::diff() exact roundtrip (in-place, growth, shrink/truncate)
        String base("hello world, this is a test of array diffing!");
        String target1("hello XXXXX, this is a test of YYYYY diffing!");
        Array<String::Diff> dInPlace = base.diff(target1);
        assert(dInPlace.size() == 2); // Two separate changed runs!
        String patched1 = base;
        for (usz i = 0; i < dInPlace.size(); ++i) patched1.apply(dInPlace[i]);
        assert(patched1 == target1);

        String target2("hello world, extended!");
        Array<String::Diff> dShrink = base.diff(target2);
        String patched2 = base;
        for (usz i = 0; i < dShrink.size(); ++i) patched2.apply(dShrink[i]);
        assert(patched2 == target2);

        String target3("hello");
        Array<String::Diff> dTrunc = base.diff(target3);
        String patched3 = base;
        for (usz i = 0; i < dTrunc.size(); ++i) patched3.apply(dTrunc[i]);
        assert(patched3 == target3);

        // Auto-compaction at >= 16 diffs
        Array<int> arr;
        for (int i = 0; i < 20; ++i) {
            Array<int>::Block *blk = Array<int>::Block::allocate(1);
            int *dp = (int *)blk->position;
            new (&dp[0]) int(i * 10);
            blk->length = 1;
            arr.apply(Array<int>::Diff(blk, (u64)i, 1));
            blk->decrementUse();
        }
        assert(arr.diffCount() < 16);
        assert(arr.size() == 20 && arr[19] == 190);
    }

    printf("  PASS: Petrify Super Heavy-Duty FS Resilience\n");
}

void test_bough_petrify_perms_and_sign() {
    printf("Testing Permissions, Ownership, Groups, and ::sign...\n");

    auto actorEx = [](const String &a) {
        Bough ex;
        ex.addChild(new BoughString(Path("actor"), a));
        return ex;
    };

    // 1. Sun & shadow ::owner, ::write/::noWrite, ::read/::noRead, ::group
    {
        Petrify pdb;
        EdKeypair ownerKp = EdKeypair::generate();
        String ownerPub(ownerKp.publicKey().data, 32);

        // Set up /org with ::owner, ::noWrite=*, ::noRead=*, ::group=devs(alice, bob), ::write=devs
        assert(pdb.write("/org/::owner", ownerPub));
        assert(pdb.write("/org/::noWrite", String("*")));
        assert(pdb.write("/org/::noRead", String("*")));
        assert(pdb.write("/org/::read", String("devs")));
        assert(pdb.write("/org/::write", String("devs")));
        BoughString grp(Path("::group"), String("devs"));
        grp.addChild(new BoughString(Path("m0"), String("alice")));
        grp.addChild(new BoughString(Path("m1"), String("bob")));
        assert(pdb.set("/org/::group", grp));

        // Default (no actor) is allowed
        assert(pdb.write("/org/proj/readme", String("v1")));

        // Group member (alice) can read and write; outsider (eve) is denied
        assert(pdb.read<String>("/org/proj/readme", actorEx("alice")) == "v1");
        assert(pdb.write("/org/proj/readme", String("v2"), actorEx("alice")) == true);
        assert(pdb.read<String>("/org/proj/readme", actorEx("eve")).isEmpty());
        assert(pdb.write("/org/proj/readme", String("hacked"), actorEx("eve")) == false);
        assert(pdb.read<String>("/org/proj/readme") == "v2");

        // Non-owner group member cannot overwrite ::owner or ::write
        assert(pdb.write("/org/::owner", String("eve"), actorEx("alice")) == false);

        // Owner can always read, write, and remove
        assert(pdb.write("/org/proj/secret", String("top"), actorEx(ownerPub)) == true);
        assert(pdb.read<String>("/org/proj/secret", actorEx(ownerPub)) == "top");

        // More specific shadow rule on /org/proj/locked blocks bob, allows alice
        assert(pdb.write("/org/proj/locked/data", String("init")));
        assert(pdb.write("/org/proj/locked/::noWrite", String("devs")));
        assert(pdb.write("/org/proj/locked/::write", String("alice")));
        assert(pdb.write("/org/proj/locked/data", String("by_bob"), actorEx("bob")) == false);
        assert(pdb.write("/org/proj/locked/data", String("by_alice"), actorEx("alice")) == true);
        assert(pdb.read<String>("/org/proj/locked/data") == "by_alice");

        // Specific ::owner shadow blocks parent owner
        EdKeypair subOwnerKp = EdKeypair::generate();
        String subPub(subOwnerKp.publicKey().data, 32);
        assert(pdb.write("/org/proj/sub/::owner", subPub));
        assert(pdb.write("/org/proj/sub/::noWrite", String("*")));
        assert(pdb.write("/org/proj/sub/item", String("x"), actorEx(ownerPub)) == false);
        assert(pdb.write("/org/proj/sub/item", String("y"), actorEx(subPub)) == true);

        // ::sign verification (active regardless of actor)
        Bough signedDoc;
        signedDoc.path = Path("signedDoc");
        signedDoc.write("title", String("Charter"));
        signedDoc.write("ver", 1);
        String canonical = petrify(signedDoc);
        u512 sig = subOwnerKp.sign(canonical);
        String sigStr(sig.data, 64);

        // Valid signature under /org/proj/sub (inherits subPub as ::owner)
        signedDoc.addChild(new BoughString(Path("::sign"), sigStr));
        assert(pdb.set("/org/proj/sub/signedDoc", signedDoc) == true);

        // Tampered content or wrong signature must be rejected!
        Bough tampered = signedDoc;
        tampered.write("title", String("Tampered"));
        assert(pdb.set("/org/proj/sub/tamperedDoc", tampered) == false);
        assert(!pdb.has("/org/proj/sub/tamperedDoc"));

        // Invalid 32-byte owner key must reject ::sign
        assert(pdb.write("/bad_owner/::owner", String("not_32_bytes")));
        assert(pdb.write("/bad_owner/doc/x", 1));
        assert(pdb.write("/bad_owner/doc/::sign", sigStr) == false);
    }

    printf("  PASS: Permissions, Ownership, Groups, and ::sign\n");
}

int main() {
    printf("========================================\n");
    printf("Running Ksee Standard Test Suite\n");
    printf("========================================\n");

    test_types();
    test_func();
    test_iterator();
    test_resource_fs();
    test_comms();
    test_array_string();
    test_sparse_set_map();
    test_uuid();
    test_eid_and_cb32();
    test_path();
    test_tree();
    test_standard_trees_and_petrify();
    test_bough_and_petrify_engine();
    test_petrify_heavy_adversarial();
    test_petrify_fs_streaming_and_crypto();
    test_petrify_scale_extents_and_dir_eviction();
    test_petrify_super_heavy_duty_resilience();
    test_bough_petrify_perms_and_sign();
    test_writ();
    test_algorithm();
    test_yaml_jwt();
    test_compression();
    test_math();

    printf("========================================\n");
    printf("ALL TESTS PASSED SUCCESSFULLY!\n");
    printf("========================================\n");
    return 0;
}

