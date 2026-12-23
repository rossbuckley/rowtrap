use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rowtrap_wire::{CompactKey, RowDescription};

/// Tightened Phase 2 micro-buffer TTL (`100ms`), paired with `--burst-gap-ms 15`.
pub const DEFAULT_MICRO_BUFFER_TTL: Duration = Duration::from_millis(100);
pub const DEFAULT_MAX_BUFFER_BYTES: usize = 2 * 1024 * 1024; // 2 MiB per connection

pub const RESULT_FMT_ALL_TEXT: u64 = 0;
pub const RESULT_FMT_ALL_BINARY: u64 = 1;

/// Encodes `Bind` `result_formats` into a zero-allocation 64-bit tag.
#[inline]
pub fn compute_result_format_tag(result_formats: &[i16]) -> u64 {
    match result_formats {
        [] | [0] => RESULT_FMT_ALL_TEXT,
        [1] => RESULT_FMT_ALL_BINARY,
        many => {
            if many.iter().all(|&f| f == 0) {
                RESULT_FMT_ALL_TEXT
            } else if many.iter().all(|&f| f == 1) {
                RESULT_FMT_ALL_BINARY
            } else {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &f in many {
                    for b in f.to_le_bytes() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0100_0000_01b3);
                    }
                }
                if h <= 1 { h.wrapping_add(2) } else { h }
            }
        }
    }
}

#[inline]
pub fn hash_non_target_params(other_params: &[(i16, Option<Bytes>)]) -> u64 {
    if other_params.is_empty() {
        return 0;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (fmt, val) in other_params {
        for b in fmt.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        match val {
            None => {
                for b in (-1i32).to_le_bytes() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            }
            Some(bytes) => {
                for b in (bytes.len() as i32).to_le_bytes() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
                for &b in bytes.as_ref() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
    }
    h
}

/// Zero-heap-allocation lookup key for Rowtrap's ephemeral MVCC micro-buffer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BufferKey {
    pub template_hash: u64,
    pub non_target_params_hash: u64,
    pub result_format_tag: u64,
    pub key: CompactKey,
}

#[derive(Debug, Clone)]
pub struct CachedResult {
    pub row_desc: Arc<RowDescription>,
    pub rows: Arc<Vec<Bytes>>,
    pub inserted_at: Instant,
    pub approx_bytes: usize,
    pub batch_parent_chain_key: Option<u64>,
    generation: u64,
}

pub struct MicroBuffer {
    ttl: Duration,
    max_bytes: usize,
    current_bytes: usize,
    next_generation: u64,
    ttl_expired_since_drain: usize,
    entries: HashMap<BufferKey, CachedResult>,
    fifo: VecDeque<(BufferKey, u64)>,
}

impl Default for MicroBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_MICRO_BUFFER_TTL, DEFAULT_MAX_BUFFER_BYTES)
    }
}

impl MicroBuffer {
    pub fn new(ttl: Duration, max_bytes: usize) -> Self {
        Self {
            ttl,
            max_bytes,
            current_bytes: 0,
            next_generation: 1,
            ttl_expired_since_drain: 0,
            entries: HashMap::with_capacity(256),
            fifo: VecDeque::with_capacity(256),
        }
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn take_ttl_expired_count(&mut self) -> usize {
        std::mem::take(&mut self.ttl_expired_since_drain)
    }

    /// Immediately invalidates the entire per-connection micro-buffer, returning the count of
    /// live entries evicted (`0` if already empty).
    pub fn clear(&mut self) -> usize {
        let count = self.entries.len();
        if count > 0 {
            self.entries.clear();
            self.fifo.clear();
            self.current_bytes = 0;
        }
        count
    }

    /// Audit mode: drops every result except the placeholders of keys that a loop is still expected to
    /// look up. Returns how many of those are left.
    pub fn keep_awaited(&mut self) -> usize {
        self.entries.retain(|_, entry| entry.batch_parent_chain_key.is_some());
        let Self { entries, fifo, .. } = self;
        fifo.retain(|(key, generation)| entries.get(key).is_some_and(|e| e.generation == *generation));
        self.current_bytes = entries.values().map(|e| e.approx_bytes).sum();
        entries.len()
    }

    #[inline]
    pub fn get(&mut self, key: &BufferKey) -> Option<CachedResult> {
        self.get_ref(key).cloned()
    }

    #[inline]
    pub fn get_ref(&mut self, key: &BufferKey) -> Option<&CachedResult> {
        let now = Instant::now();
        self.evict_expired(now);
        let is_fresh = self
            .entries
            .get(key)
            .is_some_and(|entry| now.duration_since(entry.inserted_at) <= self.ttl);
        if is_fresh {
            return self.entries.get(key);
        }
        if let Some(expired) = self.entries.remove(key) {
            self.current_bytes = self.current_bytes.saturating_sub(expired.approx_bytes);
            self.ttl_expired_since_drain += 1;
        }
        None
    }

    #[inline]
    pub fn contains_fresh(&mut self, key: &BufferKey, now: Instant) -> bool {
        if let Some(entry) = self.entries.get(key) {
            if now.duration_since(entry.inserted_at) <= self.ttl {
                return true;
            }
        }
        if let Some(expired) = self.entries.remove(key) {
            self.current_bytes = self.current_bytes.saturating_sub(expired.approx_bytes);
            self.ttl_expired_since_drain += 1;
        }
        false
    }

    pub fn insert(
        &mut self,
        key: BufferKey,
        row_desc: Arc<RowDescription>,
        rows: Vec<Bytes>,
    ) -> bool {
        self.insert_tagged(key, row_desc, rows, None)
    }

    pub fn insert_tagged(
        &mut self,
        key: BufferKey,
        row_desc: Arc<RowDescription>,
        rows: Vec<Bytes>,
        batch_parent_chain_key: Option<u64>,
    ) -> bool {
        let now = Instant::now();
        self.evict_expired(now);

        let payload_bytes: usize = rows.iter().map(|r| r.len() + 24).sum();
        let approx_bytes = 80 + key.key.approx_heap_bytes() + payload_bytes;
        if approx_bytes > self.max_bytes {
            return false;
        }

        if let Some(prev) = self.entries.remove(&key) {
            self.current_bytes = self.current_bytes.saturating_sub(prev.approx_bytes);
        }

        while self.current_bytes + approx_bytes > self.max_bytes {
            let Some((old_key, old_gen)) = self.fifo.pop_front() else {
                self.current_bytes = 0;
                break;
            };
            if let Some(existing) = self.entries.get(&old_key) {
                if existing.generation == old_gen {
                    let removed = self.entries.remove(&old_key).expect("checked Some");
                    self.current_bytes = self.current_bytes.saturating_sub(removed.approx_bytes);
                }
            }
        }

        let generation = self.next_generation;
        self.next_generation += 1;

        self.current_bytes += approx_bytes;
        self.fifo.push_back((key.clone(), generation));
        self.entries.insert(
            key,
            CachedResult {
                row_desc,
                rows: Arc::new(rows),
                inserted_at: now,
                approx_bytes,
                batch_parent_chain_key,
                generation,
            },
        );
        true
    }

    #[inline]
    fn evict_expired(&mut self, now: Instant) {
        while let Some((front_key, front_gen)) = self.fifo.front() {
            let should_pop = match self.entries.get(front_key) {
                None => true,
                Some(entry) if entry.generation != *front_gen => true,
                Some(entry) => now.duration_since(entry.inserted_at) > self.ttl,
            };
            if !should_pop {
                break;
            }
            let (old_key, old_gen) = self.fifo.pop_front().expect("checked front");
            if let Some(entry) = self.entries.get(&old_key) {
                if entry.generation == old_gen && now.duration_since(entry.inserted_at) > self.ttl
                {
                    let removed = self.entries.remove(&old_key).expect("checked Some");
                    self.current_bytes = self.current_bytes.saturating_sub(removed.approx_bytes);
                    self.ttl_expired_since_drain += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rowtrap_wire::{FieldDescriptor, OID_INT8};

    fn dummy_rd() -> Arc<RowDescription> {
        Arc::new(RowDescription::from_fields(vec![FieldDescriptor {
            name: "id".to_owned(),
            table_oid: 1,
            col_attr_num: 1,
            type_oid: OID_INT8,
            type_size: 8,
            type_modifier: -1,
            format_code: 0,
        }]))
    }

    #[test]
    fn test_negative_cache_and_memory_cap_eviction() {
        let mut buf = MicroBuffer::new(Duration::from_secs(5), 512);
        let rd = dummy_rd();

        let k_empty = BufferKey {
            template_hash: 1,
            non_target_params_hash: 0,
            result_format_tag: RESULT_FMT_ALL_TEXT,
            key: CompactKey::Int(404),
        };
        assert!(buf.insert(k_empty.clone(), rd.clone(), Vec::new()));
        let hit = buf.get(&k_empty).expect("negative cache entry must hit");
        assert!(hit.rows.is_empty());

        for i in 0..10 {
            let k = BufferKey {
                template_hash: 1,
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                key: CompactKey::Int(i),
            };
            buf.insert(k, rd.clone(), vec![Bytes::from(vec![b'x'; 80])]);
            assert!(buf.current_bytes() <= 512);
        }

        assert!(buf.clear() > 0);
        assert_eq!(buf.clear(), 0, "second clear on empty buffer must report 0");
        assert_eq!(buf.current_bytes(), 0);
        assert!(buf.get(&k_empty).is_none());
    }

    #[test]
    fn test_ttl_expiration() {
        let mut buf = MicroBuffer::new(Duration::from_millis(15), 65536);
        let k = BufferKey {
            template_hash: 99,
            non_target_params_hash: 0,
            result_format_tag: RESULT_FMT_ALL_TEXT,
            key: CompactKey::Int(1),
        };
        buf.insert(k.clone(), dummy_rd(), vec![Bytes::from_static(b"row1")]);
        assert!(buf.get(&k).is_some());
        std::thread::sleep(Duration::from_millis(25));
        assert!(buf.get(&k).is_none());
        assert_eq!(buf.current_bytes(), 0);
    }

    #[test]
    fn a_write_keeps_only_the_keys_a_loop_still_awaits() {
        let mut buf = MicroBuffer::new(Duration::from_secs(5), 4096);
        let key = |i| BufferKey {
            template_hash: 1,
            non_target_params_hash: 0,
            result_format_tag: RESULT_FMT_ALL_TEXT,
            key: CompactKey::Int(i),
        };
        for i in 0..4 {
            buf.insert_tagged(key(i), dummy_rd(), Vec::new(), Some(7));
        }
        // Two of them have been looked up.
        for i in 0..2 {
            buf.insert(key(i), dummy_rd(), vec![Bytes::from_static(b"row")]);
        }
        assert_eq!(buf.keep_awaited(), 2);
        assert!(buf.get(&key(0)).is_none() && buf.get(&key(3)).is_some());
        for i in 2..4 {
            buf.insert(key(i), dummy_rd(), Vec::new());
        }
        assert_eq!((buf.keep_awaited(), buf.current_bytes()), (0, 0));
    }
}
