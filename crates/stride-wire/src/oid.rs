use bytes::{BufMut, Bytes, BytesMut};

pub const OID_BOOL: u32 = 16;
pub const OID_INT8: u32 = 20;
pub const OID_INT2: u32 = 21;
pub const OID_INT4: u32 = 23;
pub const OID_TEXT: u32 = 25;
pub const OID_BPCHAR: u32 = 1042;
pub const OID_VARCHAR: u32 = 1043;
pub const OID_UUID: u32 = 2950;

pub const OID_INT2_ARRAY: u32 = 1005;
pub const OID_INT4_ARRAY: u32 = 1007;
pub const OID_TEXT_ARRAY: u32 = 1009;
pub const OID_BPCHAR_ARRAY: u32 = 1014;
pub const OID_VARCHAR_ARRAY: u32 = 1015;
pub const OID_INT8_ARRAY: u32 = 1016;
pub const OID_UUID_ARRAY: u32 = 2951;

/// Maximum byte length for direct lookup text keys.
pub const MAX_CANDIDATE_KEY_BYTES: usize = 256;
/// Strict lineage ingestion byte limit for `text`/`varchar` columns (skips large strings with zero allocs).
pub const MAX_LINEAGE_TEXT_KEY_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyFamily {
    Int,
    Uuid,
    Text,
}

impl KeyFamily {
    #[inline]
    pub fn from_oid(oid: u32) -> Option<Self> {
        match oid {
            OID_INT2 | OID_INT4 | OID_INT8 => Some(Self::Int),
            OID_UUID => Some(Self::Uuid),
            OID_TEXT | OID_VARCHAR | OID_BPCHAR => Some(Self::Text),
            _ => None,
        }
    }

    #[inline]
    pub fn batch_sql_type(self) -> &'static str {
        match self {
            Self::Int => "bigint",
            Self::Uuid => "uuid",
            Self::Text => "text",
        }
    }

    #[inline]
    pub fn batch_array_oid(self) -> u32 {
        match self {
            Self::Int => OID_INT8_ARRAY,
            Self::Uuid => OID_UUID_ARRAY,
            Self::Text => OID_TEXT_ARRAY,
        }
    }

    #[inline]
    pub fn index(self) -> usize {
        match self {
            Self::Int => 0,
            Self::Uuid => 1,
            Self::Text => 2,
        }
    }

    pub fn validate_canonical(self, val: &str) -> bool {
        match self {
            Self::Int => val.parse::<i64>().is_ok(),
            Self::Uuid => parse_uuid_str_to_bytes(val).is_some(),
            Self::Text => val.len() <= MAX_CANDIDATE_KEY_BYTES && !val.contains('\0'),
        }
    }
}

/// Zero-heap-allocation compact key representation used across hot-path MicroBuffer & LineageRing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CompactKey {
    Int(i64),
    Uuid([u8; 16]),
    Text(Bytes),
}

impl CompactKey {
    #[inline]
    pub fn family(&self) -> KeyFamily {
        match self {
            Self::Int(_) => KeyFamily::Int,
            Self::Uuid(_) => KeyFamily::Uuid,
            Self::Text(_) => KeyFamily::Text,
        }
    }

    #[inline]
    pub fn approx_heap_bytes(&self) -> usize {
        match self {
            Self::Int(_) | Self::Uuid(_) => 0,
            Self::Text(b) => b.len(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalKey {
    pub family: KeyFamily,
    pub canonical: String,
}

#[inline]
pub fn parse_i64_ascii(raw: &[u8]) -> Option<i64> {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let slice = &raw[start..end];
    if slice.is_empty() || slice.len() > 20 {
        return None;
    }
    let (neg, digits) = match slice[0] {
        b'-' => (true, &slice[1..]),
        b'+' => (false, &slice[1..]),
        _ => (false, slice),
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: i128 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + i128::from(b - b'0');
        if acc > (i64::MAX as i128) + 1 {
            return None;
        }
    }
    let signed = if neg { -acc } else { acc };
    i64::try_from(signed).ok()
}

pub fn parse_uuid_str_to_bytes(input: &str) -> Option<[u8; 16]> {
    parse_uuid_ascii_to_bytes(input.as_bytes())
}

pub fn parse_uuid_ascii_to_bytes(raw: &[u8]) -> Option<[u8; 16]> {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &raw[start..end];
    if trimmed.len() != 36 && trimmed.len() != 32 {
        return None;
    }
    let mut nibbles = [0u8; 32];
    let mut idx = 0usize;
    for (pos, &b) in trimmed.iter().enumerate() {
        if trimmed.len() == 36 && (pos == 8 || pos == 13 || pos == 18 || pos == 23) {
            if b != b'-' {
                return None;
            }
            continue;
        }
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if idx >= 32 {
            return None;
        }
        nibbles[idx] = val;
        idx += 1;
    }
    if idx != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    Some(out)
}

pub fn normalize_uuid_str(input: &str) -> Option<String> {
    let bytes = parse_uuid_str_to_bytes(input)?;
    Some(format_uuid_bytes(&bytes))
}

pub fn format_uuid_bytes(raw: &[u8; 16]) -> String {
    let mut buf = [0u8; 36];
    write_uuid_hex(raw, &mut buf);
    std::str::from_utf8(&buf).unwrap_or_default().to_owned()
}

#[inline]
pub fn write_uuid_hex(raw: &[u8; 16], out: &mut [u8; 36]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pos = 0;
    for (i, &byte) in raw.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out[pos] = b'-';
            pos += 1;
        }
        out[pos] = HEX[(byte >> 4) as usize];
        out[pos + 1] = HEX[(byte & 0x0f) as usize];
        pos += 2;
    }
}

/// Zero-allocation hot-path decoder returning a stack-compact `CompactKey`.
#[inline]
pub fn decode_typed_compact(
    oid: u32,
    format_code: i16,
    raw: &Bytes,
    max_text_bytes: usize,
) -> Option<CompactKey> {
    match format_code {
        0 => match oid {
            OID_INT2 | OID_INT4 | OID_INT8 => parse_i64_ascii(raw).map(CompactKey::Int),
            OID_UUID => parse_uuid_ascii_to_bytes(raw).map(CompactKey::Uuid),
            OID_TEXT | OID_VARCHAR | OID_BPCHAR => {
                if raw.len() > max_text_bytes || raw.contains(&0) {
                    return None;
                }
                std::str::from_utf8(raw).ok()?;
                Some(CompactKey::Text(raw.clone()))
            }
            _ => None,
        },
        1 => match oid {
            OID_INT2 => {
                let arr: [u8; 2] = raw.as_ref().try_into().ok()?;
                Some(CompactKey::Int(i64::from(i16::from_be_bytes(arr))))
            }
            OID_INT4 => {
                let arr: [u8; 4] = raw.as_ref().try_into().ok()?;
                Some(CompactKey::Int(i64::from(i32::from_be_bytes(arr))))
            }
            OID_INT8 => {
                let arr: [u8; 8] = raw.as_ref().try_into().ok()?;
                Some(CompactKey::Int(i64::from_be_bytes(arr)))
            }
            OID_UUID => {
                let arr: [u8; 16] = raw.as_ref().try_into().ok()?;
                Some(CompactKey::Uuid(arr))
            }
            OID_TEXT | OID_VARCHAR | OID_BPCHAR => {
                if raw.len() > max_text_bytes || raw.contains(&0) {
                    return None;
                }
                std::str::from_utf8(raw).ok()?;
                Some(CompactKey::Text(raw.clone()))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Slice-based hot-path decoder (allocates zero heap bytes for `Int` and `Uuid`; copies slice only for `Text`).
#[inline]
pub fn decode_typed_compact_slice(
    oid: u32,
    format_code: i16,
    raw: &[u8],
    max_text_bytes: usize,
) -> Option<CompactKey> {
    match format_code {
        0 => match oid {
            OID_INT2 | OID_INT4 | OID_INT8 => parse_i64_ascii(raw).map(CompactKey::Int),
            OID_UUID => parse_uuid_ascii_to_bytes(raw).map(CompactKey::Uuid),
            OID_TEXT | OID_VARCHAR | OID_BPCHAR => {
                if raw.len() > max_text_bytes || raw.contains(&0) {
                    return None;
                }
                std::str::from_utf8(raw).ok()?;
                Some(CompactKey::Text(Bytes::copy_from_slice(raw)))
            }
            _ => None,
        },
        1 => match oid {
            OID_INT2 => {
                let arr: [u8; 2] = raw.try_into().ok()?;
                Some(CompactKey::Int(i64::from(i16::from_be_bytes(arr))))
            }
            OID_INT4 => {
                let arr: [u8; 4] = raw.try_into().ok()?;
                Some(CompactKey::Int(i64::from(i32::from_be_bytes(arr))))
            }
            OID_INT8 => {
                let arr: [u8; 8] = raw.try_into().ok()?;
                Some(CompactKey::Int(i64::from_be_bytes(arr)))
            }
            OID_UUID => {
                let arr: [u8; 16] = raw.try_into().ok()?;
                Some(CompactKey::Uuid(arr))
            }
            OID_TEXT | OID_VARCHAR | OID_BPCHAR => {
                if raw.len() > max_text_bytes || raw.contains(&0) {
                    return None;
                }
                std::str::from_utf8(raw).ok()?;
                Some(CompactKey::Text(Bytes::copy_from_slice(raw)))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Decodes an untyped (`oid == 0`, text format) parameter into up to 3 stack-compact candidates.
#[inline]
pub fn decode_untyped_compact_candidates(raw: &Bytes) -> ([Option<CompactKey>; 3], usize) {
    let mut out = [None, None, None];
    let mut len = 0usize;
    if raw.len() > MAX_CANDIDATE_KEY_BYTES || raw.contains(&0) {
        return (out, 0);
    }
    if std::str::from_utf8(raw).is_err() {
        return (out, 0);
    }
    if let Some(i) = parse_i64_ascii(raw) {
        out[len] = Some(CompactKey::Int(i));
        len += 1;
    }
    if let Some(u) = parse_uuid_ascii_to_bytes(raw) {
        out[len] = Some(CompactKey::Uuid(u));
        len += 1;
    }
    out[len] = Some(CompactKey::Text(raw.clone()));
    len += 1;
    (out, len)
}

/// Encodes a slice of `CompactKey`s directly into PostgreSQL's 1D text-array format (`{...}`)
/// with a single `BytesMut` allocation.
pub fn encode_pg_compact_array(family: KeyFamily, keys: &[CompactKey]) -> Option<Bytes> {
    if keys.is_empty() {
        return None;
    }
    let mut buf = BytesMut::with_capacity(2 + keys.len() * 12);
    buf.put_u8(b'{');
    let mut uuid_scratch = [0u8; 36];

    for (idx, key) in keys.iter().enumerate() {
        if key.family() != family {
            return None;
        }
        if idx > 0 {
            buf.put_u8(b',');
        }
        match key {
            CompactKey::Int(v) => {
                use std::fmt::Write;
                let _ = write!(buf, "{v}");
            }
            CompactKey::Uuid(u) => {
                write_uuid_hex(u, &mut uuid_scratch);
                buf.put_slice(&uuid_scratch);
            }
            CompactKey::Text(bytes) => {
                if bytes.len() > MAX_CANDIDATE_KEY_BYTES || bytes.contains(&0) {
                    return None;
                }
                let s = std::str::from_utf8(bytes).ok()?;
                buf.put_u8(b'"');
                for &b in s.as_bytes() {
                    match b {
                        b'\\' => buf.put_slice(b"\\\\"),
                        b'"' => buf.put_slice(b"\\\""),
                        other => buf.put_u8(other),
                    }
                }
                buf.put_u8(b'"');
            }
        }
    }
    buf.put_u8(b'}');
    Some(buf.freeze())
}

// Legacy string-based helpers retained for AST literal analysis & CLI rewrite subcommand
pub fn decode_typed_value(oid: u32, format_code: i16, raw: &[u8]) -> Option<CanonicalKey> {
    let b = Bytes::copy_from_slice(raw);
    let ck = decode_typed_compact(oid, format_code, &b, MAX_CANDIDATE_KEY_BYTES)?;
    Some(compact_to_canonical(&ck))
}

pub fn decode_text_for_family(family: KeyFamily, text: &str) -> Option<CanonicalKey> {
    if text.len() > MAX_CANDIDATE_KEY_BYTES || text.contains('\0') {
        return None;
    }
    match family {
        KeyFamily::Int => {
            let v = parse_i64_ascii(text.as_bytes())?;
            Some(CanonicalKey {
                family: KeyFamily::Int,
                canonical: v.to_string(),
            })
        }
        KeyFamily::Uuid => {
            let norm = normalize_uuid_str(text)?;
            Some(CanonicalKey {
                family: KeyFamily::Uuid,
                canonical: norm,
            })
        }
        KeyFamily::Text => Some(CanonicalKey {
            family: KeyFamily::Text,
            canonical: text.to_owned(),
        }),
    }
}

pub fn compact_to_canonical(ck: &CompactKey) -> CanonicalKey {
    match ck {
        CompactKey::Int(v) => CanonicalKey {
            family: KeyFamily::Int,
            canonical: v.to_string(),
        },
        CompactKey::Uuid(u) => CanonicalKey {
            family: KeyFamily::Uuid,
            canonical: format_uuid_bytes(u),
        },
        CompactKey::Text(b) => CanonicalKey {
            family: KeyFamily::Text,
            canonical: std::str::from_utf8(b).unwrap_or_default().to_owned(),
        },
    }
}

pub fn encode_pg_text_array(family: KeyFamily, keys: &[String]) -> Option<Bytes> {
    let mut compact = Vec::with_capacity(keys.len());
    for k in keys {
        if !family.validate_canonical(k) {
            return None;
        }
        match family {
            KeyFamily::Int => compact.push(CompactKey::Int(k.parse::<i64>().ok()?)),
            KeyFamily::Uuid => compact.push(CompactKey::Uuid(parse_uuid_str_to_bytes(k)?)),
            KeyFamily::Text => compact.push(CompactKey::Text(Bytes::copy_from_slice(k.as_bytes()))),
        }
    }
    encode_pg_compact_array(family, &compact)
}
