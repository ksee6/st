/**
 * @file Petrify.hpp
 * @brief Ultra-bitpacked Bough serialization (petrify/hydrate/replaceTypes) and
 *        persistent, wear-leveled, diff-backed, encrypted, HNSW-indexed tree database engine.
 */

#ifndef KSEE_PETRIFY_HPP
#define KSEE_PETRIFY_HPP

#include "Bough.hpp"
#include "Func.hpp"
#include "Map.hpp"
#include "Array.hpp"
#include "String.hpp"
#include "Path.hpp"

namespace Ksee {

// -----------------------------------------------------------------------------
// One-Shot Bitpacked Serialization & Type Replacement API
// -----------------------------------------------------------------------------

String petrify(const Bough &bough);

bool hydrateOnly(const String &petrified,
                 Bough &bough,
                 const Array<String> &decryptionKeyring = Array<String>());

void replaceTypes(Bough &bough,
                  const Map<String, Func<Bough*(const Bough&)>> &typeReplacement);

void replaceTypes(Bough &bough, const Array<Typ> &th);

bool hydrate(const String &petrified,
             Bough &bough,
             const Array<String> &decryptionKeyring = Array<String>());

bool hydrate(const String &petrified,
             Bough &bough,
             const Map<String, Func<Bough*(const Bough&)>> &typeReplacement,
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
        bool encrypted = false; // True if stored chunk is AEAD/MAC-sealed
    };

    struct Superblock {
        u8 magic = 0x50u; // 'P'
        u64 generation = 0;
        u64 pos = 0;
        u64 rootOffset = 0;
        u64 rootLength = 0;
        u64 allocOffset = 0;
        u64 allocLength = 0;
        u64 hnswOffset = 0;
        u64 hnswLength = 0;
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
        Tensor vec;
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

        mutable Map<u64, HnswNode> nodes;      // Hot RAM cache
        mutable Array<u64> lruOrder;           // Simple eviction ring/queue
        Map<String, u64> pathToId;
        Map<u64, DirExtent> nodeExtents;       // Disk extents per node ID
        Map<u64, bool> dirtyNodes;             // Dirty node IDs to write on persist
        Array<DirExtent> retiredExtents;       // Old extents to release on persist
        Func<bool(const DirExtent&, HnswNode&)> onLoadNode;

        void clear();
        const HnswNode* findNode(u64 id) const;
        HnswNode* getNodeMut(u64 id);
        void evictColdNodes(usz maxKeep) const;
        u64 insertOrUpdate(const String &path, const Tensor &vec);
        void removePath(const String &path);
        Array<u64> search(const Tensor &queryVec, usz k, const Map<u64, bool> *allowedIds = nullptr) const;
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
    u64 superblockPosition() const { ensureMountedIfNeeded(); return currentSuperblock.pos; }
    u64 generation() const { ensureMountedIfNeeded(); return currentSuperblock.generation; }
    void setMaxResidentHnswNodes(usz n) { WriteGuard lock(rwMutex); hnsw.maxResidentNodes = n; }
    usz hnswNodeCount() const { ensureMountedIfNeeded(); return hnsw.nodes.size(); }
    u64 hnswOffset() const { ensureMountedIfNeeded(); return currentSuperblock.hnswOffset; }
    u64 allocOffset() const { ensureMountedIfNeeded(); return currentSuperblock.allocOffset; }
    u64 rootOffset() const { ensureMountedIfNeeded(); return currentSuperblock.rootOffset; }
    u64 metaLogOffset() const { ensureMountedIfNeeded(); return currentSuperblock.metaLogOffset; }
    u64 allocLogOffset() const { ensureMountedIfNeeded(); return currentSuperblock.allocLogOffset; }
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

    // Bough-compatible Query & Read API (thread-safe via RwLock)
    Array<Bough*> queryAll(const String &selector,
                           const Bough &state = Bough());

    Bough query(const String &target,
                const Bough &state = Bough());

    bool has(const String &target,
             const Bough &extra = Bough());

    template <typename ValT>
    ValT read(const String &target,
              const Bough &extra = Bough());

    // Bough-compatible Mutation API (persisted + triggers vacuum + watchers)
    bool set(const String &target,
             const Bough &bough,
             const Bough &extra = Bough());

    Bough* push(const String &target,
                      const Bough &bough,
                      const Bough &extra = Bough());

    template <typename ValT>
    bool write(const String &target,
               const ValT &val,
               const Bough &extra = Bough());

    bool remove(const String &target, const Bough &extra = Bough());

    BoughString* link(const String &path, const String &target, const Bough &extra = Bough());
    BoughString* commit(const String &path, const String &target, const Bough &extra = Bough());

    // Volatile Writes
    Bough* memoryWrite(const String &target,
                             const String &content,
                             usz offset = 0,
                             usz intendedLength = 0);

    // Dynamic Handlers (replace virtual parameters and watchers)
    void handleBoughGet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state = Bough());
    void handleBoughSet(const String &path, Func<bool(Path&, Bough&, Bough&)> fn, const Bough &state = Bough());
    Array<Bough::BoughGetHandler>& boughGetHandlers() { return rootTree.boughGetHandlers; }
    Array<Bough::BoughSetHandler>& boughSetHandlers() { return rootTree.boughSetHandlers; }

    // Access in-memory root (for inspection)
    Bough& tree() { return rootTree; }
    const Bough& tree() const { return rootTree; }

private:
    mutable RwLock rwMutex;
    bool mounted = false;
    Bough rootTree;
    Bough memoryTree; // Volatile memoryWrite overlay

    Superblock currentSuperblock;
    Array<AllocRegion> regions;
    Array<FreeExtent> freeExtents; // Sorted, coalesced free intervals
    u64 highWaterMark = 0;
    Map<u64, usz> regionPosIndex; // pos -> index in regions (O(1) lookup)
    Map<String, usz> dedupIndex; // post-encryption hash -> region index
    Map<u64, u32> blockEraseCounts; // blockPos -> eraseCount (persisted!)
    Map<String, Array<StorageDiff>> diffChains; // path -> ordered storage diffs
    Map<String, DirExtent> offloadedDiffs; // offloaded diff-chain path -> on-disk extent
    Map<String, DirExtent> dirExtents; // offloaded directory path -> on-disk extent
    Array<DirExtent> regionPageExtents; // persisted page extents (1024 AllocRegions/page)
    Map<usz, bool> dirtyRegionPages;    // pageIndex -> dirty flag
    u64 usedBytes = 0;
    u64 allocCursor = 0;
    String memBacking;           // Used when onWrite/onRead are not set

    // Incremental Metadata & Allocator Delta Logs
    String metaLogBuffer;
    usz metaLogOps = 0;
    String allocLogBuffer;
    usz allocLogOps = 0;
    Map<u64, bool> usedSbSlots; // Superblock slots written on flash (require erase before reuse)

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
        Map<String, Array<Bough*>> hashBuckets;
        Array<FieldIndexEntry> sorted;
        bool built = false;
    };
    Map<String, FieldIndex> fieldIndexes;

    // Internal storage, allocator, diff & GC helpers
    Array<String> mergeKeyringsLocked(const Array<String> &extraKeys) const;
    Array<Bough*> queryLocked(const String &sanitizedSelector,
                                    const BoughExtra &ex,
                                    const Bough &extra,
                                    const Array<String> &kr);
    bool writeStringLocked(const String &sanTarget,
                           const String &content,
                           const BoughExtra &ex,
                           const Bough &extra);
    bool writeTensorLocked(const String &sanTarget,
                           const Tensor &val,
                           const BoughExtra &ex,
                           const Bough &extra);
    bool writeNodeLocked(const String &sanTarget,
                         Bough* newNode,
                         const BoughExtra &ex,
                         const Bough &extra,
                         bool isTensorVal = false);
    String readStringLocked(const String &sanTarget,
                            const BoughExtra &ex,
                            const Bough &extra,
                            const Array<String> &kr);
    Tensor readTensorLocked(const String &sanTarget,
                            const BoughExtra &ex,
                            const Bough &extra,
                            const Array<String> &kr);
    Bough* readNodeLocked(const String &sanTarget,
                                const BoughExtra &ex,
                                const Bough &extra,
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
                                   Array<Bough*> &out);
    void rawWrite(u64 pos, const String &data);
    String rawRead(u64 pos, u64 length) const;
    void rebuildFreeExtentsLocked();
    void insertFreeExtentLocked(u64 pos, u64 length);
    void consumeFreeExtentLocked(u64 pos, u64 length);
    u64 findFreeRegion(u64 length, u64 align);
    void relocateSuperblockIfOverlaps(u64 pos, u64 len);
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
                                        bool fullRange = false) const;
    String effectiveEncryptionKeyLocked(const String &path, const String &explicitKey) const;
    void appendMetaDeltaLocked(u8 opKind, const String &path, const Bough* node);
    void recordDiffLocked(const String &path, const String &chunk, usz offset, usz intendedLen, const String &encKey);
    void compactDiffsIfNeededLocked(const String &path, const String &encKey, const Array<String> &kr);
    void persistLocked(bool treeStructureChanged = true, bool forceCheckpoint = false);
    bool relocateRegionLocked(usz regionIdx);
    void vaccumLocked(bool forcePurge = false);
    void onMutatedLocked(const String &path, bool treeStructureChanged = true);
};

template <typename ValT>
bool Petrify::write(const String &target, const ValT &val, const Bough &extra) {
    using D = typename Decay<ValT>::Type;
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    if constexpr (IsSame<D, String>::Value || IsSame<D, const char*>::Value || IsSame<D, char*>::Value || IsArrayType<ValT>::Value) {
        return writeStringLocked(sanTarget, String(val), ex, extra);
    } else if constexpr (IsSame<D, Tensor>::Value) {
        return writeTensorLocked(sanTarget, val, ex, extra);
    } else {
        Path fullRaw(sanTarget);
        String baseTarget = fullRaw.hasRange() ? fullRaw.stripRange().toString() : sanTarget;
        Bough* node = Bough::makeValue(Path(baseTarget), val);
        return writeNodeLocked(baseTarget, node, ex, extra, false);
    }
}

template <typename ValT>
ValT Petrify::read(const String &target, const Bough &extra) {
    using D = typename Decay<ValT>::Type;
    BoughExtra ex = parseBoughExtra(extra);
    usz cursor = 0;
    String sanTarget = sanitizePathWithArgs(target, ex.args, cursor);

    if (mounted) {
        ReadGuard rlock(rwMutex);
        Path fullRaw(sanTarget);
        Path baseP = fullRaw.hasRange() ? fullRaw.stripRange() : fullRaw;
        String baseTarget = baseP.toString();
        String diffKey = baseTarget;
        while (diffKey.startsWith("/")) diffKey = diffKey.substring(1);
        Array<String> kr = mergeKeyringsLocked(ex.keyring);
        if (!needsHydrationLocked(baseTarget) && !offloadedDiffs.has(diffKey) && (diffChains.has(diffKey) || kr.isEmpty())) {
            if constexpr (IsSame<D, String>::Value) {
                return readStringLocked(sanTarget, ex, extra, kr);
            } else if constexpr (IsSame<D, Tensor>::Value) {
                return readTensorLocked(sanTarget, ex, extra, kr);
            } else {
                Bough* node = readNodeLocked(sanTarget, ex, extra, kr);
                return node ? node->as<ValT>() : ValT{};
            }
        }
    }

    WriteGuard lock(rwMutex);
    ensureMountedLocked();
    Array<String> kr = mergeKeyringsLocked(ex.keyring);
    if constexpr (IsSame<D, String>::Value) {
        return readStringLocked(sanTarget, ex, extra, kr);
    } else if constexpr (IsSame<D, Tensor>::Value) {
        return readTensorLocked(sanTarget, ex, extra, kr);
    } else {
        Bough* node = readNodeLocked(sanTarget, ex, extra, kr);
        return node ? node->as<ValT>() : ValT{};
    }
}

} // namespace Ksee

#endif // KSEE_PETRIFY_HPP
