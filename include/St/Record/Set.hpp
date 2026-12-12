/**
 * @file Set.hpp
 * @brief Unified Robin Hood hash Set<K, V> and invertible Set<K> (Set<K, bool>).
 */

#ifndef ST_SET_HPP
#define ST_SET_HPP

#include "Array.hpp"

namespace Record {

/**
 * @struct SetEntry
 * @brief Internal container for key-value pairs in Set<K, V>.
 *
 * Uses the LSB of the fnvHash for occupancy tracking.
 */
template <typename K, typename V> struct SetEntry {
  K key;       ///< The entry key.
  V value;     ///< The entry value.
  u32 fnvHash; ///< Cached hash of the key (Bit 0 = occupied flag).

  SetEntry() : key(), value(), fnvHash(0) {}

  SetEntry(K &&k, V &&v, u32 h)
      : key(::Move(k)), value(::Move(v)), fnvHash(h | 1) {}

  SetEntry(const K &k, const V &v, u32 h)
      : key(k), value(v), fnvHash(h | 1) {}

  SetEntry(SetEntry &&o) noexcept
      : key(::Move(o.key)), value(::Move(o.value)), fnvHash(o.fnvHash) {
    o.fnvHash = 0;
  }

  SetEntry &operator=(SetEntry &&o) noexcept {
    if (this != &o) {
      key = ::Move(o.key);
      value = ::Move(o.value);
      fnvHash = o.fnvHash;
      o.fnvHash = 0;
    }
    return *this;
  }

  SetEntry(const SetEntry &) = delete;
  SetEntry &operator=(const SetEntry &) = delete;

  inline bool isEmpty() const { return (fnvHash & 1) == 0; }
  inline void markEmpty() { fnvHash = 0; }
  inline void setHash(u32 h) { fnvHash = (h | 1); }
};

/**
 * @class SetTable
 * @brief Robin Hood hash table storage backing Set<K, V> and Set<K, bool>.
 */
template <typename K, typename V> class SetTable {
protected:
  Array<SetEntry<K, V>> buckets; ///< Contiguous bucket storage.
  usz count = 0;                 ///< Number of elements currently in the set.
  usz capacity = 0;              ///< Total number of buckets.
  usz mask = 0;                  ///< Bitmask for fast modulo (capacity - 1).
  usz threshold = 0;             ///< Resize threshold (load factor).

  static constexpr usz MIN_CAPACITY = 16; ///< Minimum capacity for new sets.

  static inline u32 clean_hash(usz h) {
    u32 h32 = (u32)h;
    if (sizeof(usz) == 8)
      h32 ^= (u32)((u64)h >> 32);
    return (h32 | 1);
  }

  static inline usz bucket_index(u32 h, usz capMask) {
    return ((usz)h >> 1) & capMask;
  }

  void allocate_buckets(usz newCap) {
    if (newCap < MIN_CAPACITY)
      newCap = MIN_CAPACITY;
    free_buckets();
    buckets.allocate(newCap);
    for (usz i = 0; i < newCap; ++i)
      new (&buckets._data[i]) SetEntry<K, V>();
    buckets._length = newCap;
    if (buckets.block)
      buckets.block->length = newCap;
    capacity = newCap;
    mask = newCap - 1;
    threshold = (newCap * 85) / 100;
    count = 0;
  }

  void free_buckets() {
    buckets.destroy();
    capacity = 0;
    mask = 0;
    threshold = 0;
    count = 0;
  }

  bool insert_internal(SetEntry<K, V> *slots, usz cap, usz capMask, K &&key,
                       V &&val, bool overwrite) {
    usz hRaw = FNVHasher<K>::fnvHash(key);
    u32 h = clean_hash(hRaw);
    usz idx = bucket_index(h, capMask);
    usz psl = 0;

    SetEntry<K, V> toInsert(::Move(key), ::Move(val), h);

    for (usz i = 0; i < cap; ++i) {
      SetEntry<K, V> &slot = slots[idx];
      if (slot.isEmpty()) {
        slot = ::Move(toInsert);
        return true;
      }
      if (slot.fnvHash == h && Equal<K>::eq(slot.key, toInsert.key)) {
        if (overwrite)
          slot.value = ::Move(toInsert.value);
        return false;
      }
      usz slotHome = bucket_index(slot.fnvHash, capMask);
      usz slotPSL = (idx - slotHome) & capMask;
      if (psl > slotPSL) {
        ::Swap(toInsert, slot);
        psl = slotPSL;
        h = toInsert.fnvHash;
      }
      idx = (idx + 1) & capMask;
      psl++;
    }
    return true;
  }

  void resize(usz newCap) {
    Array<SetEntry<K, V>> oldBuckets = ::Move(buckets);
    usz oldCap = capacity;
    allocate_buckets(newCap);
    if (oldBuckets.data()) {
      for (usz i = 0; i < oldCap; ++i) {
        SetEntry<K, V> &e = oldBuckets[i];
        if (!e.isEmpty()) {
          insert_internal(buckets.data(), capacity, mask, ::Move(e.key),
                          ::Move(e.value), true);
          count++;
        }
      }
    }
  }

public:
  SetTable() : count(0), capacity(0), mask(0), threshold(0) {}

  SetTable(const SetTable &other)
      : count(0), capacity(0), mask(0), threshold(0) {
    if (other.capacity > 0) {
      allocate_buckets(other.capacity);
      for (usz i = 0; i < other.capacity; ++i) {
        if (!other.buckets[i].isEmpty()) {
          buckets[i] = SetEntry<K, V>(K(other.buckets[i].key),
                                      V(other.buckets[i].value),
                                      other.buckets[i].fnvHash);
        }
      }
      count = other.count;
    }
  }

  SetTable(SetTable &&other) noexcept {
    buckets = ::Move(other.buckets);
    count = other.count;
    capacity = other.capacity;
    mask = other.mask;
    threshold = other.threshold;
    other.count = 0;
    other.capacity = 0;
    other.mask = 0;
    other.threshold = 0;
  }

  SetTable &operator=(SetTable &&other) noexcept {
    if (this != &other) {
      free_buckets();
      buckets = ::Move(other.buckets);
      count = other.count;
      capacity = other.capacity;
      mask = other.mask;
      threshold = other.threshold;
      other.count = 0;
      other.capacity = 0;
      other.mask = 0;
      other.threshold = 0;
    }
    return *this;
  }

  SetTable &operator=(const SetTable &other) {
    if (this != &other) {
      free_buckets();
      if (other.capacity > 0) {
        allocate_buckets(other.capacity);
        for (usz i = 0; i < other.capacity; ++i) {
          if (!other.buckets[i].isEmpty()) {
            buckets[i] = SetEntry<K, V>(K(other.buckets[i].key),
                                        V(other.buckets[i].value),
                                        other.buckets[i].fnvHash);
          }
        }
        count = other.count;
      }
    }
    return *this;
  }

  ~SetTable() { free_buckets(); }

  usz size() const { return count; }
  usz length() const { return count; }
  bool isEmpty() const { return count == 0; }

  Array<K> keys() const {
    Array<K> res;
    if (count == 0) return res;
    for (usz i = 0; i < capacity; ++i) {
      if (!buckets[i].isEmpty()) {
        res.push(buckets[i].key);
      }
    }
    return res;
  }

  Array<V> values() const {
    Array<V> res;
    if (count == 0) return res;
    for (usz i = 0; i < capacity; ++i) {
      if (!buckets[i].isEmpty()) {
        res.push(buckets[i].value);
      }
    }
    return res;
  }

  void set(const K &key, const V &val) {
    K k = key;
    V v = val;
    put(::Move(k), ::Move(v));
  }

  void put(K key, V val) {
    if (capacity == 0)
      allocate_buckets(MIN_CAPACITY);
    if (count >= threshold)
      resize(capacity * 2);
    if (insert_internal(buckets.data(), capacity, mask, ::Move(key),
                        ::Move(val), true))
      count++;
  }

  V *get(const K &key) {
    if (count == 0)
      return nullptr;
    usz hRaw = FNVHasher<K>::fnvHash(key);
    u32 h = clean_hash(hRaw);
    usz idx = bucket_index(h, mask);
    usz dist = 0;
    for (usz i = 0; i < capacity; ++i) {
      SetEntry<K, V> &slot = buckets[idx];
      if (slot.isEmpty())
        return nullptr;
      if (slot.fnvHash == h && Equal<K>::eq(slot.key, key))
        return &slot.value;
      usz slotHome = bucket_index(slot.fnvHash, mask);
      usz slotDist = (idx - slotHome) & mask;
      if (dist > slotDist)
        return nullptr;
      idx = (idx + 1) & mask;
      dist++;
    }
    return nullptr;
  }

  const V *get(const K &key) const { return const_cast<SetTable *>(this)->get(key); }

  bool has(const K &key) const { return get(key) != nullptr; }

  V &operator[](const K &key) {
    if (capacity == 0)
      allocate_buckets(MIN_CAPACITY);
    if (count >= threshold)
      resize(capacity * 2);

    usz hRaw = FNVHasher<K>::fnvHash(key);
    u32 h = clean_hash(hRaw);
    usz idx = bucket_index(h, mask);
    usz dist = 0;

    for (usz i = 0; i < capacity; ++i) {
      SetEntry<K, V> &slot = buckets[idx];
      if (slot.isEmpty()) {
        slot = SetEntry<K, V>(K(key), V(), h);
        count++;
        return slot.value;
      }
      if (slot.fnvHash == h && Equal<K>::eq(slot.key, key)) {
        return slot.value;
      }
      usz slotHome = bucket_index(slot.fnvHash, mask);
      usz slotDist = (idx - slotHome) & mask;
      if (dist > slotDist) {
        break;
      }
      idx = (idx + 1) & mask;
      dist++;
    }

    put(key, V());
    return *get(key);
  }

  bool remove(const K &key) {
    if (count == 0)
      return false;
    usz hRaw = FNVHasher<K>::fnvHash(key);
    u32 h = clean_hash(hRaw);
    usz idx = bucket_index(h, mask);
    usz dist = 0;
    for (usz i = 0; i < capacity; ++i) {
      SetEntry<K, V> &slot = buckets[idx];
      if (slot.isEmpty())
        return false;
      usz slotHome = bucket_index(slot.fnvHash, mask);
      usz slotDist = (idx - slotHome) & mask;
      if (dist > slotDist)
        return false;
      if (slot.fnvHash == h && Equal<K>::eq(slot.key, key)) {
        count--;
        usz nextIdx = (idx + 1) & mask;
        for (usz j = 0; j < capacity; ++j) {
          SetEntry<K, V> &nextSlot = buckets[nextIdx];
          if (nextSlot.isEmpty()) {
            buckets[idx] = SetEntry<K, V>();
            return true;
          }
          usz nextHome = bucket_index(nextSlot.fnvHash, mask);
          usz distFromHome = (nextIdx - nextHome) & mask;
          if (distFromHome == 0) {
            buckets[idx] = SetEntry<K, V>();
            return true;
          }
          buckets[idx] = ::Move(nextSlot);
          idx = nextIdx;
          nextIdx = (nextIdx + 1) & mask;
        }
        buckets[idx] = SetEntry<K, V>();
        return true;
      }
      idx = (idx + 1) & mask;
      dist++;
    }
    return false;
  }

  void clear() {
    if (count == 0)
      return;
    for (usz i = 0; i < capacity; ++i)
      if (!buckets[i].isEmpty())
        buckets[i] = SetEntry<K, V>();
    count = 0;
  }

  // --- Iterators ---

  struct Iterator {
    SetEntry<K, V> *ptr;
    SetEntry<K, V> *endPtr;
    Iterator(SetEntry<K, V> *p, SetEntry<K, V> *e) : ptr(p), endPtr(e) {
      if (ptr && ptr < endPtr && ptr->isEmpty())
        ++(*this);
    }
    bool operator!=(const Iterator &o) const { return ptr != o.ptr; }
    Iterator &operator++() {
      do {
        ptr++;
      } while (ptr < endPtr && ptr->isEmpty());
      return *this;
    }
    SetEntry<K, V> &operator*() const { return *ptr; }
    SetEntry<K, V> *operator->() const { return ptr; }
  };

  struct ConstIterator {
    const SetEntry<K, V> *ptr;
    const SetEntry<K, V> *endPtr;
    ConstIterator(const SetEntry<K, V> *p, const SetEntry<K, V> *e)
        : ptr(p), endPtr(e) {
      if (ptr && ptr < endPtr && ptr->isEmpty())
        ++(*this);
    }
    bool operator!=(const ConstIterator &o) const { return ptr != o.ptr; }
    ConstIterator &operator++() {
      do {
        ptr++;
      } while (ptr < endPtr && ptr->isEmpty());
      return *this;
    }
    const SetEntry<K, V> &operator*() const { return *ptr; }
    const SetEntry<K, V> *operator->() const { return ptr; }
  };

  Iterator begin() {
    return Iterator(buckets.data(), buckets.data() + capacity);
  }
  Iterator end() {
    return Iterator(buckets.data() + capacity, buckets.data() + capacity);
  }
  ConstIterator begin() const {
    return ConstIterator(buckets.data(), buckets.data() + capacity);
  }
  ConstIterator end() const {
    return ConstIterator(buckets.data() + capacity, buckets.data() + capacity);
  }

  template <typename S = String> S serialize() const {
    S s;
    s.pushVarLong((long long)count);
    if (count == 0)
      return s;

    Array<usz> occupied;
    for (usz i = 0; i < capacity; ++i) {
      if (!buckets[i].isEmpty())
        occupied.push(i);
    }

    for (usz i = 0; i < occupied.size(); ++i) {
      for (usz j = i + 1; j < occupied.size(); ++j) {
        if (buckets[occupied[j]].key < buckets[occupied[i]].key) {
          usz tmp = occupied[i];
          occupied[i] = occupied[j];
          occupied[j] = tmp;
        }
      }
    }

    for (usz i = 0; i < occupied.size(); ++i) {
      const SetEntry<K, V> &e = buckets[occupied[i]];
      s += ::serialize<K>(e.key);
      s += ::serialize<V>(e.value);
    }
    return s;
  }
};

/**
 * @class Set
 * @brief Associative container Set<K, V> (default V = bool for mathematical sets).
 */
template <typename K, typename V = bool>
class Set : public SetTable<K, V> {
public:
  using SetTable<K, V>::SetTable;

  template <typename S = String> static Set<K, V> deserialize(const S &s) {
    usz at = 0;
    return deserialize(s, at);
  }

  template <typename S = String>
  static Set<K, V> deserialize(const S &s, usz &at) {
    Set<K, V> m;
    auto countRes = s.peekVarLong(at);
    if (countRes.error)
      return m;
    at += countRes.bytes;
    for (usz i = 0; i < (usz)countRes.value; ++i) {
      K key = ::deserialize<K, S>(s, at);
      V val = ::deserialize<V, S>(s, at);
      m.put(::Move(key), ::Move(val));
    }
    return m;
  }
};

/**
 * @class Set<K, bool>
 * @brief Invertible mathematical Set<K> (inherits SetTable<K, bool>), automatically
 * removing keys assigned false and supporting .inverse.
 */
template <typename K>
class Set<K, bool> : public SetTable<K, bool> {
private:
  using Base = SetTable<K, bool>;

public:
  bool inverse = false;

  Set() : Base(), inverse(false) {}
  Set(const Set &other) = default;
  Set(Set &&other) noexcept = default;
  Set &operator=(const Set &other) = default;
  Set &operator=(Set &&other) noexcept = default;

  bool has(const K &val) const {
    bool found = Base::has(val);
    return inverse ? !found : found;
  }

  bool *get(const K &key) {
    if (!inverse) {
      return Base::get(key);
    }
    if (!Base::has(key)) {
      static thread_local bool invTrue = true;
      invTrue = true;
      return &invTrue;
    }
    return nullptr;
  }

  const bool *get(const K &key) const {
    if (!inverse) {
      return Base::get(key);
    }
    if (!Base::has(key)) {
      static const bool invTrue = true;
      return &invTrue;
    }
    return nullptr;
  }

  bool includes(const K &val) const {
    return has(val);
  }

  bool operator()(const K &val) const {
    return has(val);
  }

  void set(const K &key, bool val) {
    if (!inverse) {
      if (val) {
        Base::set(key, true);
      } else {
        Base::remove(key);
      }
    } else {
      if (val) {
        Base::remove(key);
      } else {
        Base::set(key, true);
      }
    }
  }

  void put(K key, bool val) {
    if (!inverse) {
      if (val) {
        Base::put(::Move(key), true);
      } else {
        Base::remove(key);
      }
    } else {
      if (val) {
        Base::remove(key);
      } else {
        Base::put(::Move(key), true);
      }
    }
  }

  struct BoolProxy {
    Set<K, bool> &setRef;
    K key;
    BoolProxy(Set<K, bool> &s, const K &k) : setRef(s), key(k) {}
    operator bool() const { return setRef.has(key); }
    BoolProxy &operator=(bool v) {
      setRef.set(key, v);
      return *this;
    }
  };

  BoolProxy operator[](const K &key) {
    return BoolProxy(*this, key);
  }

  bool operator[](const K &key) const {
    return has(key);
  }

  void add(const K &val) {
    set(val, true);
  }

  void del(const K &val) {
    set(val, false);
  }

  bool remove(const K &val) {
    if (!inverse) {
      return Base::remove(val);
    }
    bool existed = !Base::has(val);
    Base::set(val, true);
    return existed;
  }

  bool isEmpty() const {
    return Base::isEmpty() && !inverse;
  }

  void clear() {
    Base::clear();
    inverse = false;
  }

  Set<K, bool> bar() const {
    Set<K, bool> res = *this;
    res.inverse = !res.inverse;
    return res;
  }

  Set<K, bool> operator~() const {
    return bar();
  }

  Set<K, bool> operator&(const Set<K, bool> &o) const {
    if (!inverse && !o.inverse) {
      Set<K, bool> res;
      const Set<K, bool> &smaller = (this->size() <= o.size()) ? *this : o;
      const Set<K, bool> &larger = (this->size() <= o.size()) ? o : *this;
      for (auto it = smaller.Base::begin(); it != smaller.Base::end(); ++it) {
        if (larger.has(it->key))
          res.add(it->key);
      }
      return res;
    }
    if (inverse && o.inverse) {
      Set<K, bool> res;
      res.inverse = true;
      for (auto it = Base::begin(); it != Base::end(); ++it)
        res.Base::put(it->key, true);
      for (auto it = o.Base::begin(); it != o.Base::end(); ++it)
        res.Base::put(it->key, true);
      return res;
    }
    if (!inverse && o.inverse) {
      Set<K, bool> res;
      for (auto it = Base::begin(); it != Base::end(); ++it) {
        if (o.has(it->key))
          res.add(it->key);
      }
      return res;
    }
    Set<K, bool> res;
    for (auto it = o.Base::begin(); it != o.Base::end(); ++it) {
      if (has(it->key))
        res.add(it->key);
    }
    return res;
  }

  Set<K, bool> operator|(const Set<K, bool> &o) const {
    if (!inverse && !o.inverse) {
      Set<K, bool> res = *this;
      for (auto it = o.Base::begin(); it != o.Base::end(); ++it) {
        res.add(it->key);
      }
      return res;
    }
    if (inverse && o.inverse) {
      Set<K, bool> res;
      res.inverse = true;
      for (auto it = Base::begin(); it != Base::end(); ++it) {
        if (o.Base::has(it->key))
          res.Base::put(it->key, true);
      }
      return res;
    }
    if (inverse && !o.inverse) {
      Set<K, bool> res = *this;
      for (auto it = o.Base::begin(); it != o.Base::end(); ++it) {
        res.add(it->key);
      }
      return res;
    }
    Set<K, bool> res = o;
    for (auto it = Base::begin(); it != Base::end(); ++it) {
      res.add(it->key);
    }
    return res;
  }

  Set<K, bool> operator-(const Set<K, bool> &o) const {
    return (*this) & (~o);
  }

  Array<K> toArray() const {
    return Base::keys();
  }

  // Key-yielding iterators for range-based for loops on Set<K>
  struct Iterator {
    typename Base::Iterator it;
    Iterator(typename Base::Iterator i) : it(i) {}
    bool operator!=(const Iterator &o) const { return it != o.it; }
    Iterator &operator++() { ++it; return *this; }
    const K &operator*() const { return it->key; }
  };

  struct ConstIterator {
    typename Base::ConstIterator it;
    ConstIterator(typename Base::ConstIterator i) : it(i) {}
    bool operator!=(const ConstIterator &o) const { return it != o.it; }
    ConstIterator &operator++() { ++it; return *this; }
    const K &operator*() const { return it->key; }
  };

  Iterator begin() { return Iterator(Base::begin()); }
  Iterator end() { return Iterator(Base::end()); }
  ConstIterator begin() const { return ConstIterator(Base::begin()); }
  ConstIterator end() const { return ConstIterator(Base::end()); }

  template <typename S = String> static Set<K, bool> deserialize(const S &s) {
    usz at = 0;
    return deserialize(s, at);
  }

  template <typename S = String>
  static Set<K, bool> deserialize(const S &s, usz &at) {
    Set<K, bool> m;
    auto countRes = s.peekVarLong(at);
    if (countRes.error)
      return m;
    at += countRes.bytes;
    for (usz i = 0; i < (usz)countRes.value; ++i) {
      K key = ::deserialize<K, S>(s, at);
      bool val = ::deserialize<bool, S>(s, at);
      m.put(::Move(key), val);
    }
    return m;
  }
};

} // namespace Record

#endif // ST_SET_HPP
