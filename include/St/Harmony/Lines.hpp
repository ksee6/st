/**
 * @file Lines.hpp
 * @brief High-performance, cryptographically secure transport engine.
 */

#ifndef ST_HARMONY_LINES_HPP
#define ST_HARMONY_LINES_HPP

#include "../St.hpp"
#include "../Record/String.hpp"
#include "../Record/Array.hpp"
#include "../Record/Set.hpp"
#include "../Record/Func.hpp"
#include "../Record/Bough.hpp"
#include "../Record/Elliptic.hpp"
#include "../Record/Hash.hpp"
#include "../Record/Crypt.hpp"
#include "../Reason/Tensor.hpp"
#include "../Reason/Range.hpp"
#include "Packet.hpp"
#include "Band.hpp"

namespace Harmony {

class Lines;
struct BandStats;
struct SentBundle;
struct RecvBundle;

/**
 * @struct BandStats
 * @brief Rolling throughput/capacity statistics tracked by Lines per Band.
 */
struct BandStats {
    u64 bytesSentLastSec = 0;
    u64 bytesRecvLastSec = 0;
    u64 ackedBytesLastSec = 0;
    u64 dutyConsumedLastSec = 0;
    u64 windowResetTime = 0;
    u64 minObservedLatency = 0;

    u64 getSendThroughput() const { return bytesSentLastSec; }
    u64 getRecvThroughput() const { return bytesRecvLastSec; }
    u64 getThroughput() const { return bytesSentLastSec + bytesRecvLastSec; }

    u64 getSendCapacity() const {
        if (dutyConsumedLastSec == 0) return ackedBytesLastSec * 1000;
        return (ackedBytesLastSec * 1000) / dutyConsumedLastSec;
    }

    u64 getCapacity() const { return getSendCapacity(); }
    u64 getLatency() const { return (minObservedLatency > 0) ? minObservedLatency : 1; }
};

/**
 * @struct SentBundle
 * @brief Metadata and payload tracked in outbox.
 */
struct SentBundle {
    u64 sentTime = 0;
    u64 ackTime = 0;                    ///< in ms; 0 if unacknowledged
    u64 duty = 0;                       ///< airtime in ms
    u64 size = 0;                       ///< bundle wire size
    Record::String bundle;                      ///< Kept ONLY for reliable bundles; empty for unreliable/sacrificial
    Band *band = nullptr;                       ///< the band we sent on
    bool reliable = true;
    bool sacrificial = false;
};

/**
 * @struct RecvBundle
 * @brief Reception record tracked in inbox.
 */
struct RecvBundle {
    u64 recvTime = 0;
    u64 size = 0;
    Band *band = nullptr;                       ///< the band we received on
};

/**
 * @class Lines
 * @brief The Lines protocol engine.
 */
class Lines {
public:
    
    // Window and Buffer constants
    static constexpr u32 size = 64;

    // Special Control & Config Packet Intents (Channel 0)
    static constexpr u64 IntentDisconnect = 0;
    static constexpr u64 IntentData = 1;       ///< Default payload intent
    static constexpr u64 IntentSack = 2;       ///< Selective Acknowledgement Heartbeat

    // Cryptographic Identity & Handshake State
    Record::XKeypair epheKeypair;
    u256 theirEphePublic;
    Record::Bough theirMetadata;
    Record::Array<Record::XKeypair> staticKeypairs;
    Record::Array<Record::String> theirStaticPublics;
    Record::Array<Record::String> theirStatics;

    // Session Keys & Directionality
    Record::String sharedKey;
    u256 ourDirectionalKey;
    u256 theirDirectionalKey;
    bool initiator = false;

    // Silicon Sliding Window (Native 64-bit word)
    u64 nonce = 2;
    u64 base = 2;                      ///< Our receiving sliding window base
    u64 sendBase = 2;                  ///< Peer's receive base (our outbox base)
    u64 windowBitmap = 0;
    u64 baseMoveTime = 0;
    u64 retransmitFrom = 0;

    // Buffer Backpressure & Pressure
    Record::Set<u64, SentBundle> outbox;
    Record::Set<u64, RecvBundle> inbox;
    Record::Array<Packet> toBeBundled;         ///< Staged pushes waiting to be bundled

    // Timing & Metrics
    Record::String tune = "";                  ///< Pre-upgrade tuning tag; incorporates into CRC-15 with 0 wire bytes
    u64 lastSeen = 0;
    u64 lastSent = 0;
    u64 upgradeTime = 0;
    u64 timeout = 21300;               ///< Default 21.3s session timeout
    u32 paddingBlockSize = 32;         ///< Block padding alignment (default 32 bytes)
    u32 paddingSize = 32;              ///< Alias for paddingBlockSize
    u64 maxThroughput = 0;             ///< 0 = unlimited

    // Dual Heartbeat Schedulers
    u64 nextBestEffortHeartbeat = 0;
    u64 nextCuriosityHeartbeat = 0;

    // Multi-Band Architecture
    Record::Array<Band*> bands;
    Record::Array<BandStats> bandStats;
    u64 primingBandSlot = 0;

    // Handle Queues & Reordering
    struct HandleSeq {
        u64 nextDeliverBundleId = 0;
        Record::Set<u64, Packet> holQueue;
    };
    Record::Set<u64, HandleSeq> handleSequences;

    // Handshake Callback Wrappers
    struct OnProbeHandler {
        Record::Func<bool(Record::Bough, Record::Bough&)> withMeta;
        Record::Func<bool(Record::Bough)> simple;

        OnProbeHandler() = default;

        template <typename F>
        OnProbeHandler& operator=(F &&f) {
            if constexpr (std::is_invocable_v<F, Record::Bough, Record::Bough&>) {
                withMeta = [fn = std::forward<F>(f)](Record::Bough sel, Record::Bough &meta) -> bool { return (bool)fn(sel, meta); };
                simple = nullptr;
            } else if constexpr (std::is_invocable_v<F, Record::Bough>) {
                simple = [fn = std::forward<F>(f)](Record::Bough sel) -> bool { return (bool)fn(sel); };
                withMeta = nullptr;
            } else if constexpr (std::is_invocable_v<F>) {
                simple = [fn = std::forward<F>(f)](Record::Bough) -> bool { return (bool)fn(); };
                withMeta = nullptr;
            }
            return *this;
        }

        bool operator()(const Record::Bough &sel, Record::Bough &meta) const {
            if (withMeta) return withMeta(sel, meta);
            if (simple) return simple(sel);
            return true;
        }

        explicit operator bool() const {
            return (bool)withMeta || (bool)simple;
        }
    };

    struct OnAnnounceHandler {
        Record::Func<bool(Record::Bough)> withMeta;
        Record::Func<bool()> simple;

        OnAnnounceHandler() = default;

        template <typename F>
        OnAnnounceHandler& operator=(F &&f) {
            if constexpr (std::is_invocable_v<F, Record::Bough>) {
                withMeta = [fn = std::forward<F>(f)](Record::Bough meta) -> bool { return (bool)fn(meta); };
                simple = nullptr;
            } else if constexpr (std::is_invocable_v<F>) {
                simple = [fn = std::forward<F>(f)]() -> bool { return (bool)fn(); };
                withMeta = nullptr;
            }
            return *this;
        }

        bool operator()(const Record::Bough &meta) const {
            if (withMeta) return withMeta(meta);
            if (simple) return simple();
            return true;
        }

        explicit operator bool() const {
            return (bool)withMeta || (bool)simple;
        }
    };

    struct OnUpgradeHandler {
        Record::Func<void(Record::Bough)> withMeta;
        Record::Func<void()> simple;

        OnUpgradeHandler() = default;

        template <typename F>
        OnUpgradeHandler& operator=(F &&f) {
            if constexpr (std::is_invocable_v<F, Record::Bough>) {
                withMeta = [fn = std::forward<F>(f)](Record::Bough t) { (void)fn(t); };
                simple = nullptr;
            } else if constexpr (std::is_invocable_v<F>) {
                simple = [fn = std::forward<F>(f)]() { (void)fn(); };
                withMeta = nullptr;
            }
            return *this;
        }

        void operator()(const Record::Bough &meta) const {
            if (withMeta) withMeta(meta);
            else if (simple) simple();
        }

        explicit operator bool() const {
            return (bool)withMeta || (bool)simple;
        }
    };

    struct OnDisconnectHandler {
        Record::Func<void(Record::Bough, bool)> withByUs;
        Record::Func<void(Record::Bough)> simple;

        OnDisconnectHandler() = default;

        template <typename F>
        OnDisconnectHandler& operator=(F &&f) {
            if constexpr (std::is_invocable_v<F, Record::Bough, bool>) {
                withByUs = [fn = std::forward<F>(f)](Record::Bough t, bool b) { (void)fn(t, b); };
                simple = nullptr;
            } else if constexpr (std::is_invocable_v<F, Record::Bough>) {
                simple = [fn = std::forward<F>(f)](Record::Bough t) { (void)fn(t); };
                withByUs = nullptr;
            } else if constexpr (std::is_invocable_v<F>) {
                simple = [fn = std::forward<F>(f)](Record::Bough) { (void)fn(); };
                withByUs = nullptr;
            }
            return *this;
        }

        void operator()(const Record::Bough &reason, bool byUs) const {
            if (withByUs) withByUs(reason, byUs);
            else if (simple) simple(reason);
        }

        explicit operator bool() const {
            return (bool)withByUs || (bool)simple;
        }
    };

    // Callbacks
    OnProbeHandler onProbe;
    OnAnnounceHandler onAnnounce;
    OnUpgradeHandler onUpgrade;
    OnDisconnectHandler onDisconnect;
    Record::Func<void(Packet)> onPacket;

    Lines();
    ~Lines();

    // Lifecycle
    bool isUpgraded() const { return upgradeTime > 0; }
    void probe(const Record::Bough &sel = Record::Bough());
    void upgrade(const Record::Bough &clientMetadata = Record::Bough());
    void manualUpgrade(const Record::String &key, bool isInitiator, u64 initialNonce = 2);
    void disconnect(const Record::Bough &reason = Record::Bough());
    void reset();

    // Multi-Band Management
    Band* enable(Record::Func<void(const Record::String &)> sendCallback);
    Band* enable(Band &band);
    Band* enable(Band *band);
    Band* enable();

    void disable(Band *band);
    void disable(u64 bandIdx);

    // Band Routing Selectors & Capacity (returns index in bands, or -1 on failure)
    i64 findBandIndex(const Band *band) const;
    i64 getBestBand() const;
    u64 getCapacity(usz bandIdx) const;
    u64 getPotential(usz bandIdx) const;

    // System-wide Metrics
    u64 getSendThroughput() const;
    u64 getRecvThroughput() const;
    u64 getThroughput() const;
    u64 getLatency() const;
    f32 getPressure() const;
    bool couldPush() const;

    // Transmission & Window Operations
    void push(const Packet &packet);
    Record::String flush(Band *targetBand = nullptr);
    Record::String flushSacrificial(Band *targetBand = nullptr);
    void flushBundles();
    void pretendReceived(u64 fromDelta, u64 toDelta);
    void setAcknowledged(u64 fromDelta, u64 toDelta, u64 ackTime = 0);

    Record::Array<Reason::Interval<u64>> showReceived() const;
    Record::Array<Reason::Interval<u64>> showUnavailableToRetransmit() const;

    // Scheduling
    void scheduleNextBestEffortHeartbeat();
    void scheduleNextCuriosityHeartbeat();
    void sendSackHeartbeat(Band *targetBand = nullptr);
    void sendSackHeartbeat(u64 targetBandIdx);

    // Wire Processing & Parsing
    bool parse(const Record::String &bundle, Band *band = nullptr);
    bool recv(const Record::String &bundle, Band *band = nullptr) { return parse(bundle, band); }

    bool matchesBundle(const Record::String &bundle) const;
    static bool isEncrypted(const Record::String &bytes);

    void update(bool callBandUpdates = true);
    void tick() { update(); }

private:
    u16 getTuneSeed() const;
    void setupDirectionalKeys();
    Record::String encodePostUpgradeBundle(const Record::Array<Packet> &packets, bool reliable, bool sacrificial, Band *targetBand);
    void transmitBundle(u64 bundleId, const Record::String &rawBundle, Band *band, bool reliable, bool sacrificial);
    void sendPostUpgradeBundle(const Record::Array<Packet> &packets, bool reliable, bool sacrificial, Band *preferredBand = nullptr);
    Record::String buildSackBundle(bool sacrificial, Band *targetBand);
    void sendSack(bool sacrificial = false, Band *targetBand = nullptr);
    void advanceWindow(u64 newBase);
    void advanceSendBase();
    void dispatchPacket(const Packet &packet, u64 bundleId);
    void updateRollingStats();

    void handleProbe(const Record::String &payload, Band *band);
    void handleAnnounce(const Record::String &payload, Band *band);
    void handleUpgrade(const Record::String &payload, Band *band);
    void handleDisconnect(const Record::String &payload);
    void handleSack(const Record::String &payload);
};

} // namespace Harmony

#endif // ST_HARMONY_LINES_HPP
