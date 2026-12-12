/**
 * @file Petrify.hpp
 * @brief Ultra-bitpacked Bough serialization (petrify/hydrate/replaceTypes) and
 *        persistent, wear-leveled, diff-backed, encrypted, HNSW-indexed tree database engine.
 */

#ifndef ST_PETRIFY_HPP
#define ST_PETRIFY_HPP

#include "Bough.hpp"
#include "Func.hpp"
#include "Set.hpp"
#include "Array.hpp"
#include "String.hpp"
#include "Bough.hpp"

namespace Record {

// -----------------------------------------------------------------------------
// One-Shot Bitpacked Serialization & Type Replacement API
// -----------------------------------------------------------------------------

String petrify(const Bough &bough);

bool hydrateOnly(const String &petrified,
                 Bough &bough,
                 const Array<String> &decryptionKeyring = Array<String>());

void replaceTypes(Bough &bough,
                  const Set<String, Func<Bough*(const Bough&)>> &typeReplacement);

void replaceTypes(Bough &bough, const Array<Typ> &th);

bool hydrate(const String &petrified,
             Bough &bough,
             const Array<String> &decryptionKeyring = Array<String>());

bool hydrate(const String &petrified,
             Bough &bough,
             const Set<String, Func<Bough*(const Bough&)>> &typeReplacement,
             const Array<String> &decryptionKeyring = Array<String>());

Array<Bough> parseManyPetrified(const String &data);

// -----------------------------------------------------------------------------
// Live Petrify Database Engine
// -----------------------------------------------------------------------------

class Petrify {
public:
    // Storage geometry & callbacks
    u64 erasePrecision = 0; // 0 = byte-addressable RAM/file; >0 = flash/CD block size
    u64 maxSize = 1024 * 1024; // Max capacity in bytes (drives vacuum urgency)

    Func<void(u64 position)> onErase;
    Func<void(u64 position, const String &data)> onWrite;
    Func<String(u64 position, u64 length)> onRead;

    // Default keyring for transparent decryption
    Array<String> keyring;

    struct AllocRegion {
        u64 pos = 0;
        u64 length = 0;
        u32 useCount = 0;
        u32 eraseCount = 0;
        u64 age = 0; // Write/relocation generation for static wear-leveling
        bool pinned = false;
        bool dirty = false;
        bool encrypted = false;
        String contentHash; // Post-encryption BLAKE3-128 for dedup
    };

    struct FreeExtent {
        u64 pos = 0;
        u64 length = 0;
    };

    struct DirExtent {
        u64 regionPos = 0;
        u64 regionLen = 0;
    };
    struct StorageDiff {
        u64 offset = 0;         // Logical byte offset in target string
        u64 intendedLength = 0; // Logical patch length
        u64 regionPos = 0;      // Physical storage position
        u64 regionLen = 0;      // Physical byte length
        u64 modifyCounter = 0;  // Nonce derivation counter (starts at 0)
        bool encrypted = false; // True if stored chunk is MAC-sealed
    };

    struct Allocator {
        u8 magic = 0x50u; // 'P'
        u64 generation = 0;
        u64 pos = 0;
        u64 rootOffset = 0;
        u64 rootLength = 0;
        u64 allocOffset = 0;
        u64 allocLength = 0;
        u64 metaLogOffset = 0;
        u64 metaLogLength = 0;
        u64 allocLogOffset = 0;
        u64 allocLogLength = 0;
        u32 checksum = 0;
    };

    // Hybrid Disk + RAM Multi-layer HNSW Graph Index
    struct HnswNode {
        u64 id = 0;
        String path;
        Reason::Tensor vec;
        Array<Array<u64>> neighbors; // neighbors[layer] -> list of node IDs
    };

    struct HnswGraph {
        u32 M = 16;
        u32 M0 = 32;
        u32 efConstruction = 64;
        u32 efSearch = 32;
        u64 entryPoint = 0;
        i32 maxLevel = -1;
        u64 nextId = 1;
        bool dirty = false;
        usz maxResidentNodes = 256;

        mutable Set<u64, HnswNode> nodes;      // Hot RAM cache
        mutable Array<u64> lruOrder;           // Simple eviction ring/queue
        Set<String, u64> pathToId;
        Set<u64, DirExtent> nodeExtents;       // Disk extents per node ID
        Set<u64, bool> dirtyNodes;             // Dirty node IDs to write on persist
        Array<DirExtent> retiredExtents;       // Old extents to release on persist
        Func<bool(const DirExtent&, HnswNode&)> onLoadNode;

        void clear();
        const HnswNode* findNode(u64 id) const;
        HnswNode* getNodeMut(u64 id);
        void evictColdNodes(usz maxKeep) const;
        u64 insertOrUpdate(const String &path, const Reason::Tensor &vec);
        void removePath(const String &path);
        Array<u64> search(const Reason::Tensor &queryVec, usz k, const Set<u64, bool> *allowedIds = nullptr) const;
        static String serializeSingleNode(const HnswNode &n);
        static bool deserializeSingleNode(const String &bin, HnswNode &n);
        String serializeDirectory() const;
        bool deserializeDirectory(const String &bin);
        String serialize() const;
        bool deserialize(const String &bin);
    };

    Petrify();
    ~Petrify();

    // Lifecycle (auto-mounts transparently on first read/write)
    void flush();
    void clear();

    // Explicit Allocator API (e.g. reserve pos 0 for firmware/executable)
    u64 alloc(u64 pos, u64 byteLength);
    u64 alloc(u64 length);
    bool free(u64 pos);

    // Incremental Garbage Collector / Wear Leveler
    void vaccum();

    // Diagnostics & Stats
    u64 allocatorPosition() const { ensureMountedIfNeeded(); return currentAllocator.pos; }
    u64 generation() const { ensureMountedIfNeeded(); return currentAllocator.generation; }
    void setMaxResidentHnswNodes(usz n) { WriteGuard lock(rwMutex); hnsw.maxResidentNodes = n; }
    usz hnswNodeCount() const { ensureMountedIfNeeded(); return hnsw.nodes.size(); }
    u64 allocOffset() const { ensureMountedIfNeeded(); return currentAllocator.allocOffset; }
    u64 rootOffset() const { ensureMountedIfNeeded(); return currentAllocator.rootOffset; }
    u64 metaLogOffset() const { ensureMountedIfNeeded(); return currentAllocator.metaLogOffset; }
    u64 allocLogOffset() const { ensureMountedIfNeeded(); return currentAllocator.allocLogOffset; }
    u64 usedStorageBytes() const { ensureMountedIfNeeded(); return usedBytes; }
    usz freeExtentCount() const { ensureMountedIfNeeded(); return freeExtents.size(); }
    usz offloadedDirCount() const { ensureMountedIfNeeded(); return dirExtents.size(); }
    usz offloadedDiffCount() const { ensureMountedIfNeeded(); return offloadedDiffs.size(); }
    bool offloadDir(const String &dirPath);
    usz regionCount() const { ensureMountedIfNeeded(); return regions.size(); }
    usz dedupCount() const { ensureMountedIfNeeded(); return dedupIndex.size(); }
    usz diffCount(const String &path) const {
        ensureMountedIfNeeded();
        const auto *arr = diffChains.get(path);
        return arr ? arr->size() : 0;
    }
    u32 blockEraseCount(u64 blockPos) const {
        ensureMountedIfNeeded();
        const u32 *c = blockEraseCounts.get(blockPos);
        return c ? *c : 0;
    }

    // Open Handles & Unified API
    u64 open(Handle *handle) { return rootTree.open(handle); }
    u64 open(const String &target, const Bough &request = Bough(), u64 actor = 0);
    u64 open(const char *target, const Bough &request = Bough(), u64 actor = 0) {
        return open(String(target), request, actor);
    }
    u64 open(const Path &target, const Bough &request = Bough(), u64 actor = 0) {
        return open(target.toString(), request, actor);
    }
    Handle &getHandle(u64 handleId) { return rootTree.getHandle(handleId); }
    void close(u64 handleId) { rootTree.close(handleId); }

    // Bough-compatible Query & Read API (thread-safe via RwLock)
    Array<Bough*> queryAll(const String &selector,
                           usz length = 0,
                           const Bough &request = Bough(),
                           u64 actor = 0);
    Array<Bough*> queryAll(u64 handleId, usz length = 0);

    Bough query(const String &target,
                const Bough &request = Bough(),
                u64 actor = 0);
    Bough query(u64 handleId);

    bool has(const String &target,
             const Bough &request = Bough(),
             u64 actor = 0);
    bool has(u64 handleId);

    String read(const String &target,
                u64 offset = 0,
                u64 length = 0,
                const Bough &request = Bough(),
                u64 actor = 0);
    String read(u64 handleId,
                u64 offset = 0,
                u64 length = 0);

    Bough* get(const String &target,
               const Bough &request = Bough(),
               u64 actor = 0);
    Bough* get(u64 handleId);

    template <typename ValT = Bough>
    ValT read(const String &target,
              u64 offset = 0,
              u64 length = 0,
              const Bough &request = Bough(),
              u64 actor = 0);

    template <typename ValT = Bough>
    ValT read(const String &target,
              const Bough &request,
              u64 actor = 0) {
        return read<ValT>(target, 0, 0, request, actor);
    }

    template <typename ValT = Bough>
    ValT read(u64 handleId,
              u64 offset = 0,
              u64 length = 0);

    // Bough-compatible Mutation API (persisted + triggers vacuum + watchers)
    bool set(const String &target,
             Bough *bough,
             const Bough &request = Bough(),
             u64 actor = 0);
    bool set(const String &target,
             const Bough &bough,
             const Bough &request = Bough(),
             u64 actor = 0);
    bool set(u64 handleId);
    bool set(u64 handleId, Bough *bough);
    bool set(u64 handleId, const Bough &bough);

    bool write(const String &target,
               const String &payload,
               u64 offset = 0,
               u64 length = 0,
               const Bough &request = Bough(),
               u64 actor = 0);
    bool write(u64 handleId,
               const String &payload,
               u64 offset = 0,
               u64 length = 0);

    bool append(const String &target,
                const String &payload,
                const Bough &request = Bough(),
                u64 actor = 0);
    bool append(u64 handleId,
                const String &payload);

    Bough* push(const String &target,
                      const Bough &bough,
                      const Bough &request = Bough(),
                      u64 actor = 0);
    Bough* push(u64 handleId, const Bough &bough);

    template <typename ValT>
    bool write(const String &target,
               const ValT &val,
               u64 offset = 0,
               u64 length = 0,
               const Bough &request = Bough(),
               u64 actor = 0);

    template <typename ValT>
    bool write(const String &target,
               const ValT &val,
               const Bough &request,
               u64 actor = 0) {
        return write<ValT>(target, val, 0, 0, request, actor);
    }

    template <typename ValT>
    bool write(u64 handleId,
               const ValT &val,
               u64 offset = 0,
               u64 length = 0);

    template <typename ValT>
    bool writeTemp(const String &target,
                   const ValT &val,
                   u64 offset = 0,
                   u64 length = 0,
                   const Bough &request = Bough(),
                   u64 actor = 0);

    template <typename ValT>
    bool writeTemp(const String &target,
                   const ValT &val,
                   const Bough &request,
                   u64 actor = 0) {
        return writeTemp<ValT>(target, val, 0, 0, request, actor);
    }

    template <typename ValT>
    bool writeTemp(u64 handleId,
                   const ValT &val,
                   u64 offset = 0,
                   u64 length = 0);

    template <typename ValT>
    bool writeTrigger(const String &target,
                      const ValT &val,
                      u64 offset = 0,
                      u64 length = 0,
                      const Bough &request = Bough(),
                      u64 actor = 0);

    template <typename ValT>
    bool writeTrigger(const String &target,
                      const ValT &val,
                      const Bough &request,
                      u64 actor = 0) {
        return writeTrigger<ValT>(target, val, 0, 0, request, actor);
    }

    template <typename ValT>
    bool writeTrigger(u64 handleId,
                      const ValT &val,
                      u64 offset = 0,
                      u64 length = 0);

    bool remove(const String &target, const Bough &request = Bough(), u64 actor = 0);
    bool remove(u64 handleId);

    BoughString* link(const String &path, const String &target, const Bough &request = Bough(), u64 actor = 0);
    BoughString* commit(const String &path, const String &target, const Bough &request = Bough(), u64 actor = 0);

    // Volatile Writes
    Bough* memoryWrite(const String &target,
                             const String &content,
                             usz offset = 0,
                             usz intendedLength = 0);

    // Dynamic Handlers (unified under .handlers)
    void handle(const String &path, Harmony::Handler fn, const Bough &request = Bough());
    Array<Bough::BoughHandlerEntry>& handlers() { return rootTree.handlers; }

    // Access in-memory root (for inspection)
    Bough& tree() { return rootTree; }
    const Bough& tree() const { return rootTree; }

    // Encrypted bough value helpers (used internally and by static helpers)
    String sealBoughEncryptedValueLocked(const Bough* plainNode,
                                         const Set<String, Array<StorageDiff>> &localDiffs,
                                         const String &userKey,
                                         u64 salt,
                                         u64 modifyCounter) const;
    bool openBoughEncryptedValueLocked(const String &encValue,
                                       const Array<String> &kr,
                                       Bough* &plainOut,
                                       Set<String, Array<StorageDiff>> &localDiffsOut,
                                       String &matchedKeyOut,
                                       u64 &saltOut,
                                       u64 &modCtrOut) const;

private:
    mutable RwLock rwMutex;
    bool mounted = false;
    Bough rootTree;
    Bough memoryTree; // Volatile memoryWrite overlay

    Allocator currentAllocator;
    Array<AllocRegion> regions;
    Array<FreeExtent> freeExtents; // Sorted, coalesced free intervals
    u64 highWaterMark = 0;
    Set<u64, usz> regionPosIndex; // pos -> index in regions (O(1) lookup)
    Set<String, usz> dedupIndex; // post-encryption hash -> region index
    Set<u64, u32> blockEraseCounts; // blockPos -> eraseCount (persisted!)
    Set<String, Array<StorageDiff>> diffChains; // path -> ordered storage diffs
    Set<String, DirExtent> offloadedDiffs; // offloaded diff-chain path -> on-disk extent
    Set<String, DirExtent> dirExtents; // offloaded directory path -> on-disk extent
    Array<DirExtent> regionPageExtents; // persisted page extents (1024 AllocRegions/page)
    Set<usz, bool> dirtyRegionPages;    // pageIndex -> dirty flag
    u64 usedBytes = 0;
    u64 allocCursor = 0;
    String memBacking;           // Used when onWrite/onRead are not set

    // Incremental Metadata & Allocator Delta Logs
    String metaLogBuffer;
    usz metaLogOps = 0;
    String allocLogBuffer;
    usz allocLogOps = 0;
    Set<u64, bool> usedAllocSlots; // Allocator slots written on flash (require erase before reuse)

    HnswGraph hnsw;

    enum class MetaOpKind : u8 {
        WRITE_RANGE = 0,
        APPEND_RANGE = 1,
        SET_NODE = 2,
        PUSH_NODE = 3,
        REMOVE_PATH = 4,
        LINK_PATH = 5,
        COMMIT_PATH = 6
    };

    // Lazy Secondary Field Indexes (Bloom + Hash + Sorted Range per parentPath|fieldName)
    struct FieldIndexEntry {
        f64 numVal = 0.0;
        String strVal;
        bool isNum = false;
        Bough* node = nullptr;
    };
    struct FieldIndex {
        u8 bloom[256] = {}; // 2048-bit Bloom filter
        Set<String, Array<Bough*>> hashBuckets;
        Array<FieldIndexEntry> sorted;
        bool built = false;
    };
    Set<String, FieldIndex> fieldIndexes;

    // Internal storage, allocator, diff & GC helpers
    Array<String> mergeKeyringsLocked(const Array<String> &extraKeys) const;
    Array<Bough*> queryLocked(const String &sanitizedSelector,
                                    usz length,
                                    const BoughExtra &ex,
                                    const Bough &request,
                                    u64 actor,
                                    const Array<String> &kr);
    bool writeStringLocked(u64 handleId,
                           const String &sanTarget,
                           const String &content,
                           u64 offset,
                           u64 length,
                           const BoughExtra &ex,
                           const Bough &request,
                           u64 actor);
    bool writeTensorLocked(u64 handleId,
                           const String &sanTarget,
                           const Reason::Tensor &val,
                           u64 offset,
                           u64 length,
                           const BoughExtra &ex,
                           const Bough &request,
                           u64 actor);
    bool writeNodeLocked(u64 handleId,
                         const String &sanTarget,
                         Bough* newNode,
                         const BoughExtra &ex,
                         const Bough &request,
                         u64 actor,
                         bool isTensorVal = false);
    String readStringLocked(u64 handleId,
                            const String &sanTarget,
                            u64 offset,
                            u64 length,
                            const BoughExtra &ex,
                            const Bough &request,
                            u64 actor,
                            const Array<String> &kr);
    Reason::Tensor readTensorLocked(u64 handleId,
                            const String &sanTarget,
                            u64 offset,
                            u64 length,
                            const BoughExtra &ex,
                            const Bough &request,
                            u64 actor,
                            const Array<String> &kr);
    Bough* readNodeLocked(u64 handleId,
                                const String &sanTarget,
                                const BoughExtra &ex,
                                const Bough &request,
                                u64 actor,
                                const Array<String> &kr);
    void ensureMountedLocked();
    void ensureMountedIfNeeded() const {
        if (!mounted) {
            WriteGuard lock(rwMutex);
            const_cast<Petrify*>(this)->ensureMountedLocked();
        }
    }
    bool tryMountLocked();
    void invalidateFieldIndexLocked(const String &path);
    bool tryFastIndexedQueryLocked(const String &selector,
                                   usz limit,
                                   const String &orderBy,
                                   bool orderAsc,
                                   usz offset,
                                   Array<Bough*> &out,
                                   const Array<String> &kr = Array<String>());
    void rawWrite(u64 pos, const String &data);
    String rawRead(u64 pos, u64 length) const;
    void rebuildFreeExtentsLocked();
    void insertFreeExtentLocked(u64 pos, u64 length);
    void consumeFreeExtentLocked(u64 pos, u64 length);
    u64 findFreeRegion(u64 length, u64 align);
    void relocateAllocatorIfOverlaps(u64 pos, u64 len);
    u64 alignSpan(u64 length) const {
        if (length == 0) length = 1;
        if (erasePrecision == 0) return length;
        return ((length + erasePrecision - 1) / erasePrecision) * erasePrecision;
    }
    void appendAllocDeltaLocked(u8 kind, u64 pos, u64 len = 0, u32 val = 0, const String &str = "");
    bool replayAllocLogLocked(const String &bin);
    void eraseSpanLocked(u64 pos, u64 length);
    bool needsHydrationLocked(const String &path) const;
    void ensurePathHydratedLocked(const String &path, const Array<String> &kr);
    void offloadColdDirsLocked(usz maxResidentNodes = 64);
    u64 writeDedupBlockLocked(const String &data, bool isPinned = false);
    u64 writeChunkedBlobLocked(const String &rawPayload, u64 &storedLenOut);
    bool readChunkedBlobLocked(u64 pos, u64 len, String &out) const;
    void releaseChunkedBlobLocked(u64 pos, u64 len);
    void markRegionDirtyLocked(usz regionIdx);
    bool isSpanFreeLocked(u64 pos, u64 len) const;
    void ensureDiffHydratedLocked(const String &path);
    void offloadColdDiffsLocked(usz maxResidentDiffs = 256);
    void truncateDiffLocked(const String &path, usz newLen);
    void releaseRegionAtLocked(u64 pos);
    void recomputeUsedBytesLocked();
    String serializeAllocatorState() const;
    bool deserializeAllocatorState(const String &bin);
    String reconstructFromDiffsLocked(const String &path,
                                        usz reqOffset,
                                        usz reqLength,
                                        const Array<String> &kr,
                                        bool fullRange = false,
                                        const Set<String, Array<StorageDiff>> *overrideDiffs = nullptr,
                                        u64 overrideSalt = 0) const;
    u64 sealEncryptedAtPosLocked(const String &plain, const String &userKey, u64 parentSalt, u64 modifyCounter, u64 &lenOut);
    bool openEncryptedAtPosLocked(u64 pos, u64 len, u64 parentSalt, u64 modifyCounter, const Array<String> &kr, String &plainOut, String &matchedKeyOut) const;
    void persistHnswToBoughsLocked();
    bool loadHnswFromBoughsLocked();
    struct SavedPermNode { Bough* node; String oldRaw; };
    void hydratePermNodesLocked(const Path &targetPath, const Array<String> &kr, Array<SavedPermNode> &savedOut) const;
    static void restorePermNodesLocked(const Array<SavedPermNode> &saved);
    bool checkPetrifyPathPermLocked(const Path &targetPath, u64 actor, PermAction action, const Array<String> &kr) const;
    void appendMetaDeltaLocked(u8 opKind, const String &path, const Bough* node);
    void recordDiffLocked(const String &path, const String &chunk, usz offset, usz intendedLen, const String &encKey, u64 encSalt = 0, Set<String, Array<StorageDiff>> *targetDiffs = nullptr);
    void compactDiffsIfNeededLocked(const String &path, const String &encKey, u64 encSalt, const Array<String> &kr, Set<String, Array<StorageDiff>> *targetDiffs = nullptr);
    void persistLocked(bool treeStructureChanged = true, bool forceCheckpoint = false);
    bool relocateRegionLocked(usz regionIdx);
    void vaccumLocked(bool forcePurge = false);
    void onMutatedLocked(const String &path, bool treeStructureChanged = true);
};

template <typename ValT>
bool Petrify::write(const String &target, const ValT &val, u64 offset, u64 length, const Bough &request, u64 actor) {
    using D = typename Decay<ValT>::Type;
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    u64 hid = rootTree.open(sanTarget, request, actor);
    bool ok = false;
    if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
        ok = writeStringLocked(hid, sanTarget, String(val), offset, length, ex, request, actor);
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        ok = writeTensorLocked(hid, sanTarget, val, offset, length, ex, request, actor);
    } else {
        Bough* node = Bough::makeValue(Path(sanTarget), val);
        ok = writeNodeLocked(hid, sanTarget, node, ex, request, actor, false);
    }
    rootTree.close(hid);
    return ok;
}

template <typename ValT>
bool Petrify::write(u64 handleId, const ValT &val, u64 offset, u64 length) {
    using D = typename Decay<ValT>::Type;
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    const Bough &reqRef = h.request ? *h.request : emptyReq;
    BoughExtra ex = parseBoughExtra(reqRef);
    String sanTarget = h.target.toString();

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
        return writeStringLocked(handleId, sanTarget, String(val), offset, length, ex, reqRef, 0);
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        return writeTensorLocked(handleId, sanTarget, val, offset, length, ex, reqRef, 0);
    } else {
        Bough* node = Bough::makeValue(Path(sanTarget), val);
        return writeNodeLocked(handleId, sanTarget, node, ex, reqRef, 0, false);
    }
}

template <typename ValT>
bool Petrify::writeTemp(const String &target, const ValT &val, u64 offset, u64 length, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    if (actor > 0 && !checkPetrifyPathPermLocked(Path(sanTarget), actor, PermAction::WRITE, mergeKeyringsLocked(ex.keyring))) {
        return false;
    }
    u64 hid = rootTree.open(sanTarget, request, actor);
    using D = typename Decay<ValT>::Type;
    Handle &h = rootTree.getHandle(hid);
    bool handled = false;
    if (!rootTree.handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = hid;
        pkt.offset = offset;
        pkt.length = length;
        if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value) {
            pkt.intent = Bough::Intents::WRITE;
            pkt.payload = String(val);
            h.setOut(nullptr);
        } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
            pkt.intent = Bough::Intents::SET;
            h.setOut(new BoughTensor(Path("result"), val));
            pkt.payload = val.toBinary();
        } else {
            pkt.intent = Bough::Intents::SET;
            Bough *v = Bough::makeValue(Path("result"), val);
            h.setOut(v);
            pkt.payload = v->toBinary();
        }
        handled = rootTree.dispatchHandlers(hid, pkt);
    }
    Bough emptyReq;
    bool ok = handled || (memoryTree.writeNode<ValT>(h.target.toString(), val, offset, length, h.request ? *h.request : emptyReq, 0, nullptr, false) != nullptr);
    rootTree.close(hid);
    return ok;
}

template <typename ValT>
bool Petrify::writeTemp(u64 handleId, const ValT &val, u64 offset, u64 length) {
    using D = typename Decay<ValT>::Type;
    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Handle &h = rootTree.getHandle(handleId);
    if (!rootTree.handlers.isEmpty()) {
        Harmony::Packet pkt;
        pkt.handle = handleId;
        pkt.offset = offset;
        pkt.length = length;
        if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value) {
            pkt.intent = Bough::Intents::WRITE;
            pkt.payload = String(val);
            h.setOut(nullptr);
        } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
            pkt.intent = Bough::Intents::SET;
            h.setOut(new BoughTensor(Path("result"), val));
            pkt.payload = val.toBinary();
        } else {
            pkt.intent = Bough::Intents::SET;
            Bough *v = Bough::makeValue(Path("result"), val);
            h.setOut(v);
            pkt.payload = v->toBinary();
        }
        if (rootTree.dispatchHandlers(handleId, pkt)) {
            return true;
        }
    }
    Bough emptyReq;
    return memoryTree.writeNode<ValT>(h.target.toString(), val, offset, length, h.request ? *h.request : emptyReq, 0, nullptr, false) != nullptr;
}

template <typename ValT>
bool Petrify::writeTrigger(const String &target, const ValT &val, u64 offset, u64 length, const Bough &request, u64 actor) {
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);
    u64 hid = rootTree.open(sanTarget, request, actor);
    bool handled = writeTrigger<ValT>(hid, val, offset, length);
    rootTree.close(hid);
    return handled;
}

template <typename ValT>
bool Petrify::writeTrigger(u64 handleId, const ValT &val, u64 offset, u64 length) {
    if (rootTree.handlers.isEmpty()) return false;
    using D = typename Decay<ValT>::Type;
    Handle &h = rootTree.getHandle(handleId);
    Harmony::Packet pkt;
    pkt.handle = handleId;
    pkt.offset = offset;
    pkt.length = length;
    if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value) {
        pkt.intent = Bough::Intents::WRITE;
        pkt.payload = String(val);
        h.setOut(nullptr);
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        pkt.intent = Bough::Intents::SET;
        h.setOut(new BoughTensor(Path("result"), val));
        pkt.payload = val.toBinary();
    } else {
        pkt.intent = Bough::Intents::SET;
        Bough *v = Bough::makeValue(Path("result"), val);
        h.setOut(v);
        pkt.payload = v->toBinary();
    }
    return rootTree.dispatchHandlers(handleId, pkt);
}

template <typename ValT>
ValT Petrify::read(const String &target, u64 offset, u64 length, const Bough &request, u64 actor) {
    using D = typename Decay<ValT>::Type;
    BoughExtra ex = parseBoughExtra(request);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    if (mounted) {
        ReadGuard rlock(rwMutex);
        String diffKey = sanTarget;
        while (diffKey.startsWith("/")) diffKey = diffKey.substring(1);
        Array<String> kr = mergeKeyringsLocked(ex.keyring);
        if (!needsHydrationLocked(sanTarget) && !offloadedDiffs.has(diffKey) && (diffChains.has(diffKey) || kr.isEmpty())) {
            u64 hid = rootTree.handlers.isEmpty() ? 0 : rootTree.open(sanTarget, request, actor);
            ValT res{};
            if constexpr (IsSame<D, String>::Value) {
                res = readStringLocked(hid, sanTarget, offset, length, ex, request, actor, kr);
            } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
                res = readTensorLocked(hid, sanTarget, offset, length, ex, request, actor, kr);
            } else {
                Bough* node = readNodeLocked(hid, sanTarget, ex, request, actor, kr);
                res = node ? node->as<ValT>() : ValT{};
            }
            if (hid != 0) rootTree.close(hid);
            return res;
        }
    }

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    u64 hid = rootTree.handlers.isEmpty() ? 0 : rootTree.open(sanTarget, request, actor);
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    ValT res{};
    if constexpr (IsSame<D, String>::Value) {
        res = readStringLocked(hid, sanTarget, offset, length, ex, request, actor, kr);
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        res = readTensorLocked(hid, sanTarget, offset, length, ex, request, actor, kr);
    } else {
        Bough* node = readNodeLocked(hid, sanTarget, ex, request, actor, kr);
        res = node ? node->as<ValT>() : ValT{};
    }
    if (hid != 0) rootTree.close(hid);
    return res;
}

template <typename ValT>
ValT Petrify::read(u64 handleId, u64 offset, u64 length) {
    using D = typename Decay<ValT>::Type;
    Handle &h = rootTree.getHandle(handleId);
    Bough emptyReq;
    const Bough &reqRef = h.request ? *h.request : emptyReq;
    BoughExtra ex = parseBoughExtra(reqRef);
    String sanTarget = h.target.toString();

    if (mounted) {
        ReadGuard rlock(rwMutex);
        String diffKey = sanTarget;
        while (diffKey.startsWith("/")) diffKey = diffKey.substring(1);
        Array<String> kr = mergeKeyringsLocked(ex.keyring);
        if (!needsHydrationLocked(sanTarget) && !offloadedDiffs.has(diffKey) && (diffChains.has(diffKey) || kr.isEmpty())) {
            if constexpr (IsSame<D, String>::Value) {
                return readStringLocked(handleId, sanTarget, offset, length, ex, reqRef, 0, kr);
            } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
                return readTensorLocked(handleId, sanTarget, offset, length, ex, reqRef, 0, kr);
            } else {
                Bough* node = readNodeLocked(handleId, sanTarget, ex, reqRef, 0, kr);
                return node ? node->as<ValT>() : ValT{};
            }
        }
    }

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    if constexpr (IsSame<D, String>::Value) {
        return readStringLocked(handleId, sanTarget, offset, length, ex, reqRef, 0, kr);
    } else if constexpr (IsSame<D, Reason::Tensor>::Value) {
        return readTensorLocked(handleId, sanTarget, offset, length, ex, reqRef, 0, kr);
    } else {
        Bough* node = readNodeLocked(handleId, sanTarget, ex, reqRef, 0, kr);
        return node ? node->as<ValT>() : ValT{};
    }
}

} // namespace Record

#endif // ST_PETRIFY_HPP
