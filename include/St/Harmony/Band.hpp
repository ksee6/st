/**
 * @file Band.hpp
 * @brief Standard Band physical medium with gain/sense CCA, duty cycle management, and handlers.
 */

#ifndef ST_HARMONY_BAND_HPP
#define ST_HARMONY_BAND_HPP

#include "../St.hpp"
#include "../Record/String.hpp"
#include "../Record/Array.hpp"
#include "../Record/Func.hpp"
#include "../Reason/Tensor.hpp"

namespace Harmony {

/**
 * @class Band
 * @brief Represents a physical transmission medium/channel with dB gain/sense CCA,
 *        nanosecond update intervals, duty cycle limits, and parse/update handlers.
 */
class Band {
public:
    f64 gain = 0.0;                      ///< Busy threshold in dB; sense() > gain means busy
    u64 updateInterval = 10000000ULL;    ///< Update interval in nanoseconds (default: 10ms)
    u64 nextUpdate = 0;                  ///< Next allowed update timestamp in nanoseconds

    u64 lastDebtRegenTime = 0;           ///< Deducts maxDuty from duty every second (ms)
    u64 duty = 0;                        ///< Current debt in ms
    u64 maxDuty = 0;                     ///< Duty cycle limit in ms per second (0 = infinite)
    u64 maxCapacity = 0;                 ///< Maximum capacity in bytes/sec (0 = unspecified)
    u64 maxBundleSize = 1400;            ///< Maximum bundle size allowed (0 = infinite)
    bool isDynamicallyAllocated = false;

    Record::Func<void(const Record::String &)> sendCallback;
    Record::Array<Record::Func<void()>> updateHandlers;
    Record::Array<Record::Func<void(const Record::String &)>> parseHandlers;

    Band();
    virtual ~Band();

    virtual f64 sense() const { return gain - 1.0; }
    virtual void push(const Record::String &bundle);

    bool couldPush() const;
    void parse(const Record::String &bundle);
    void update();
};

} // namespace Harmony

#endif // ST_HARMONY_BAND_HPP
