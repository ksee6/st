/**
 * @file Band.cpp
 * @brief Implementation of Standard Band physical medium.
 */

#include <St/Harmony/Band.hpp>

namespace Harmony {
using namespace Record;
using namespace Reason;

Band::Band() {
    lastDebtRegenTime = millis();
    nextUpdate = 0;
}

Band::~Band() {}

bool Band::couldPush() const {
    if (maxDuty > 0 && duty >= maxDuty) return false;
    return true;
}

void Band::push(const String &bundle) {
    if (sendCallback) {
        sendCallback(bundle);
    }
}

void Band::parse(const String &bundle) {
    if (maxBundleSize > 0 && bundle.size() > maxBundleSize) return;
    for (usz i = 0; i < parseHandlers.size(); ++i) {
        if (parseHandlers[i]) {
            parseHandlers[i](bundle);
        }
    }
}

void Band::update() {
    u64 nowNs = nanos();
    if (nowNs < nextUpdate) return;
    nextUpdate = nowNs + ((updateInterval > 0) ? randomNumber<u64>(0, updateInterval) : 0);

    u64 nowMs = millis();
    if (lastDebtRegenTime == 0) lastDebtRegenTime = nowMs;
    if (nowMs >= lastDebtRegenTime + 1000) {
        u64 elapsedSec = (nowMs - lastDebtRegenTime) / 1000;
        lastDebtRegenTime += elapsedSec * 1000;
        if (maxDuty > 0) {
            u64 deduct = maxDuty * elapsedSec;
            if (duty > deduct) duty -= deduct;
            else duty = 0;
        } else {
            duty = 0;
        }
    }

    if (!couldPush()) return;
    if (sense() > gain) return;

    for (usz i = 0; i < updateHandlers.size(); ++i) {
        if (updateHandlers[i]) {
            updateHandlers[i]();
        }
    }
}

} // namespace Harmony
