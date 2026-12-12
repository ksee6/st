/**
 * @file Range.cpp
 * @brief Range set-algebra (union and intersection over Interval<f64> + Set<f64>).
 */

#include "../../../include/St/Reason/Range.hpp"

namespace Reason {

Range Range::operator|(const Range &o) const {
    Range res;
    for (const f64 &k : *this) res.add(k);
    for (const f64 &k : o) res.add(k);
    for (usz i = 0; i < intervals.size(); ++i) {
        if (!intervals[i].isEmptyInterval()) res.intervals.push(intervals[i]);
    }
    for (usz i = 0; i < o.intervals.size(); ++i) {
        if (!o.intervals[i].isEmptyInterval()) res.intervals.push(o.intervals[i]);
    }
    return res;
}

Range Range::operator&(const Range &o) const {
    Range res;
    for (const f64 &k : *this) {
        if (o.has(k)) res.add(k);
    }
    for (const f64 &k : o) {
        if (has(k)) res.add(k);
    }
    for (usz i = 0; i < intervals.size(); ++i) {
        for (usz j = 0; j < o.intervals.size(); ++j) {
            Interval<f64> iv = intervals[i].inter(o.intervals[j]);
            if (!iv.isEmptyInterval()) {
                res.intervals.push(iv);
            }
        }
    }
    return res;
}

} // namespace Reason
