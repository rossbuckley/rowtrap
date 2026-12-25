use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::oid::{CompactKey, MAX_LINEAGE_TEXT_KEY_BYTES, decode_typed_compact};

pub const SSL_REQUEST_CODE: i32 = 80_877_103;
pub const GSSENC_REQUEST_CODE: i32 = 80_877_104;
pub const CANCEL_REQUEST_CODE: i32 = 80_877_102;
pub const PROTOCOL_V3_0: i32 = 196_608; // 0x0003_0000

pub const MAX_FRAME_LEN: usize = 64 * 1024 * 1024; // 64 MiB defensive frame bound

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("pgwire protocol error: {0}")]
    Protocol(String),
    #[error("upstream TLS handshake failed: {0}")]
    UpstreamTls(String),
}

#[derive(Debug, Clone)]
pub enum StartupPacket {
    SslRequest,
    GssEncRequest,
    CancelRequest {
        pid: i32,
        secret_key: i32,
        raw: Bytes,
    },
    StartupMessage {
        protocol_version: i32,
        params: Vec<(String, String)>,
        raw: Bytes,
    },
}

pub async fn read_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<StartupPacket>, WireError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(WireError::Io(e)),
    }
    let total_len = i32::from_be_bytes(len_buf);
    if total_len < 8 || (total_len as usize) > 1024 * 1024 {
        return Err(WireError::Protocol(format!(
            "invalid startup packet length: {total_len}"
        )));
    }
    let total_usize = total_len as usize;
    let mut full = BytesMut::with_capacity(total_usize);
    full.put_slice(&len_buf);
    full.resize(total_usize, 0);
    reader.read_exact(&mut full[4..]).await?;

    let code = i32::from_be_bytes([full[4], full[5], full[6], full[7]]);
    match code {
        SSL_REQUEST_CODE if total_usize == 8 => Ok(Some(StartupPacket::SslRequest)),
        GSSENC_REQUEST_CODE if total_usize == 8 => Ok(Some(StartupPacket::GssEncRequest)),
        CANCEL_REQUEST_CODE if total_usize == 16 => {
            let pid = i32::from_be_bytes([full[8], full[9], full[10], full[11]]);
            let secret_key = i32::from_be_bytes([full[12], full[13], full[14], full[15]]);
            Ok(Some(StartupPacket::CancelRequest {
                pid,
                secret_key,
                raw: full.freeze(),
            }))
        }
        _ => {
            let mut params = Vec::new();
            let mut cursor = &full[8..];
            while !cursor.is_empty() && cursor[0] != 0 {
                let key = read_cstring(&mut cursor)?;
                let val = read_cstring(&mut cursor)?;
                params.push((key, val));
            }
            Ok(Some(StartupPacket::StartupMessage {
                protocol_version: code,
                params,
                raw: full.freeze(),
            }))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub tag: u8,
    pub payload: Bytes,
}

impl RawFrame {
    pub fn try_decode(buf: &mut BytesMut) -> Result<Option<Self>, WireError> {
        if buf.len() < 5 {
            return Ok(None);
        }
        let tag = buf[0];
        let len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if len < 4 || (len as usize) > MAX_FRAME_LEN {
            return Err(WireError::Protocol(format!(
                "invalid frame length {len} for tag 0x{tag:02x}"
            )));
        }
        let total = 1 + (len as usize);
        if buf.len() < total {
            return Ok(None);
        }
        let mut frame_bytes = buf.split_to(total);
        frame_bytes.advance(5);
        Ok(Some(Self {
            tag,
            payload: frame_bytes.freeze(),
        }))
    }

    pub fn encode_into(&self, out: &mut BytesMut) {
        encode_raw_frame(self.tag, &self.payload, out);
    }
}

pub async fn read_raw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> Result<Option<RawFrame>, WireError> {
    loop {
        if let Some(frame) = RawFrame::try_decode(buf)? {
            return Ok(Some(frame));
        }
        let n = reader.read_buf(buf).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(WireError::Protocol(
                "unexpected EOF in middle of pgwire frame".to_owned(),
            ));
        }
    }
}

pub fn encode_raw_frame(tag: u8, payload: &[u8], out: &mut BytesMut) {
    let len = (4 + payload.len()) as i32;
    out.reserve(1 + 4 + payload.len());
    out.put_u8(tag);
    out.put_i32(len);
    out.put_slice(payload);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMsg {
    Query {
        sql: String,
    },
    Parse {
        stmt_name: String,
        query: String,
        param_oids: Vec<u32>,
    },
    Bind {
        portal_name: String,
        stmt_name: String,
        param_formats: Vec<i16>,
        params: Vec<Option<Bytes>>,
        result_formats: Vec<i16>,
    },
    Describe {
        kind: u8,
        name: String,
    },
    Execute {
        portal_name: String,
        max_rows: i32,
    },
    Close {
        kind: u8,
        name: String,
    },
    Flush,
    Sync,
    Terminate,
    Other {
        tag: u8,
    },
}

impl FrontendMsg {
    pub fn parse(frame: &RawFrame) -> Result<Self, WireError> {
        let mut cur: &[u8] = &frame.payload;
        match frame.tag {
            b'Q' => {
                let sql = read_cstring(&mut cur)?;
                Ok(Self::Query { sql })
            }
            b'P' => {
                let stmt_name = read_cstring(&mut cur)?;
                let query = read_cstring(&mut cur)?;
                let count = read_i16(&mut cur)?;
                if count < 0 {
                    return Err(WireError::Protocol("negative param OID count".to_owned()));
                }
                let mut param_oids = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    param_oids.push(read_u32(&mut cur)?);
                }
                Ok(Self::Parse {
                    stmt_name,
                    query,
                    param_oids,
                })
            }
            b'B' => {
                let portal_name = read_cstring(&mut cur)?;
                let stmt_name = read_cstring(&mut cur)?;
                let num_fmt = read_i16(&mut cur)?;
                if num_fmt < 0 {
                    return Err(WireError::Protocol("negative format count".to_owned()));
                }
                let mut param_formats = Vec::with_capacity(num_fmt as usize);
                for _ in 0..num_fmt {
                    param_formats.push(read_i16(&mut cur)?);
                }
                let num_params = read_i16(&mut cur)?;
                if num_params < 0 {
                    return Err(WireError::Protocol("negative param count".to_owned()));
                }
                let offset_base = frame.payload.len() - cur.len();
                let mut pos = offset_base;
                let mut params = Vec::with_capacity(num_params as usize);
                for _ in 0..num_params {
                    if pos + 4 > frame.payload.len() {
                        return Err(WireError::Protocol("truncated Bind param len".to_owned()));
                    }
                    let plen = i32::from_be_bytes([
                        frame.payload[pos],
                        frame.payload[pos + 1],
                        frame.payload[pos + 2],
                        frame.payload[pos + 3],
                    ]);
                    pos += 4;
                    if plen == -1 {
                        params.push(None);
                    } else if plen < -1 || pos + (plen as usize) > frame.payload.len() {
                        return Err(WireError::Protocol("invalid Bind param length".to_owned()));
                    } else {
                        let end = pos + (plen as usize);
                        params.push(Some(frame.payload.slice(pos..end)));
                        pos = end;
                    }
                }
                cur = &frame.payload[pos..];
                let num_res_fmt = read_i16(&mut cur)?;
                if num_res_fmt < 0 {
                    return Err(WireError::Protocol(
                        "negative result format count".to_owned(),
                    ));
                }
                let mut result_formats = Vec::with_capacity(num_res_fmt as usize);
                for _ in 0..num_res_fmt {
                    result_formats.push(read_i16(&mut cur)?);
                }
                Ok(Self::Bind {
                    portal_name,
                    stmt_name,
                    param_formats,
                    params,
                    result_formats,
                })
            }
            b'D' => {
                let kind = read_u8(&mut cur)?;
                let name = read_cstring(&mut cur)?;
                Ok(Self::Describe { kind, name })
            }
            b'E' => {
                let portal_name = read_cstring(&mut cur)?;
                let max_rows = read_i32(&mut cur)?;
                Ok(Self::Execute {
                    portal_name,
                    max_rows,
                })
            }
            b'C' => {
                let kind = read_u8(&mut cur)?;
                let name = read_cstring(&mut cur)?;
                Ok(Self::Close { kind, name })
            }
            b'H' => Ok(Self::Flush),
            b'S' => Ok(Self::Sync),
            b'X' => Ok(Self::Terminate),
            other => Ok(Self::Other { tag: other }),
        }
    }
}

pub fn resolve_format_code(formats: &[i16], idx: usize) -> i16 {
    match formats.len() {
        0 => 0,
        1 => formats[0],
        _ => formats.get(idx).copied().unwrap_or(0),
    }
}

pub fn encode_simple_query(sql: &str, out: &mut BytesMut) {
    let payload_len = sql.len() + 1;
    out.reserve(5 + payload_len);
    out.put_u8(b'Q');
    out.put_i32((4 + payload_len) as i32);
    out.put_slice(sql.as_bytes());
    out.put_u8(0);
}

pub fn encode_parse(stmt_name: &str, query: &str, param_oids: &[u32], out: &mut BytesMut) {
    let payload_len = stmt_name.len() + 1 + query.len() + 1 + 2 + param_oids.len() * 4;
    out.reserve(5 + payload_len);
    out.put_u8(b'P');
    out.put_i32((4 + payload_len) as i32);
    out.put_slice(stmt_name.as_bytes());
    out.put_u8(0);
    out.put_slice(query.as_bytes());
    out.put_u8(0);
    out.put_i16(param_oids.len() as i16);
    for &oid in param_oids {
        out.put_u32(oid);
    }
}

pub fn encode_bind(
    portal_name: &str,
    stmt_name: &str,
    param_formats: &[i16],
    params: &[Option<Bytes>],
    result_formats: &[i16],
    out: &mut BytesMut,
) {
    let params_bytes_len: usize = params
        .iter()
        .map(|p| 4 + p.as_ref().map_or(0, Bytes::len))
        .sum();
    let payload_len = portal_name.len()
        + 1
        + stmt_name.len()
        + 1
        + 2
        + param_formats.len() * 2
        + 2
        + params_bytes_len
        + 2
        + result_formats.len() * 2;
    out.reserve(5 + payload_len);
    out.put_u8(b'B');
    out.put_i32((4 + payload_len) as i32);
    out.put_slice(portal_name.as_bytes());
    out.put_u8(0);
    out.put_slice(stmt_name.as_bytes());
    out.put_u8(0);
    out.put_i16(param_formats.len() as i16);
    for &f in param_formats {
        out.put_i16(f);
    }
    out.put_i16(params.len() as i16);
    for p in params {
        match p {
            None => out.put_i32(-1),
            Some(b) => {
                out.put_i32(b.len() as i32);
                out.put_slice(b);
            }
        }
    }
    out.put_i16(result_formats.len() as i16);
    for &rf in result_formats {
        out.put_i16(rf);
    }
}

pub fn encode_describe(kind: u8, name: &str, out: &mut BytesMut) {
    let payload_len = 1 + name.len() + 1;
    out.reserve(5 + payload_len);
    out.put_u8(b'D');
    out.put_i32((4 + payload_len) as i32);
    out.put_u8(kind);
    out.put_slice(name.as_bytes());
    out.put_u8(0);
}

pub fn encode_execute(portal_name: &str, max_rows: i32, out: &mut BytesMut) {
    let payload_len = portal_name.len() + 1 + 4;
    out.reserve(5 + payload_len);
    out.put_u8(b'E');
    out.put_i32((4 + payload_len) as i32);
    out.put_slice(portal_name.as_bytes());
    out.put_u8(0);
    out.put_i32(max_rows);
}

pub fn encode_close(kind: u8, name: &str, out: &mut BytesMut) {
    let payload_len = 1 + name.len() + 1;
    out.reserve(5 + payload_len);
    out.put_u8(b'C');
    out.put_i32((4 + payload_len) as i32);
    out.put_u8(kind);
    out.put_slice(name.as_bytes());
    out.put_u8(0);
}

pub fn encode_sync(out: &mut BytesMut) {
    out.reserve(5);
    out.put_u8(b'S');
    out.put_i32(4);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDescriptor {
    pub name: String,
    pub table_oid: u32,
    pub col_attr_num: i16,
    pub type_oid: u32,
    pub type_size: i16,
    pub type_modifier: i32,
    pub format_code: i16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowDescription {
    pub fields: Vec<FieldDescriptor>,
    pub raw_payload: Bytes,
}

impl RowDescription {
    pub fn parse(payload: Bytes) -> Result<Self, WireError> {
        let mut cur: &[u8] = &payload;
        let num_fields = read_i16(&mut cur)?;
        if num_fields < 0 {
            return Err(WireError::Protocol("negative RowDescription fields".to_owned()));
        }
        let mut fields = Vec::with_capacity(num_fields as usize);
        for _ in 0..num_fields {
            let name = read_cstring(&mut cur)?;
            let table_oid = read_u32(&mut cur)?;
            let col_attr_num = read_i16(&mut cur)?;
            let type_oid = read_u32(&mut cur)?;
            let type_size = read_i16(&mut cur)?;
            let type_modifier = read_i32(&mut cur)?;
            let format_code = read_i16(&mut cur)?;
            fields.push(FieldDescriptor {
                name,
                table_oid,
                col_attr_num,
                type_oid,
                type_size,
                type_modifier,
                format_code,
            });
        }
        Ok(Self {
            fields,
            raw_payload: payload,
        })
    }

    pub fn from_fields(fields: Vec<FieldDescriptor>) -> Self {
        let mut buf = BytesMut::with_capacity(2 + fields.len() * 28);
        buf.put_i16(fields.len() as i16);
        for f in &fields {
            buf.put_slice(f.name.as_bytes());
            buf.put_u8(0);
            buf.put_u32(f.table_oid);
            buf.put_i16(f.col_attr_num);
            buf.put_u32(f.type_oid);
            buf.put_i16(f.type_size);
            buf.put_i32(f.type_modifier);
            buf.put_i16(f.format_code);
        }
        Self {
            fields,
            raw_payload: buf.freeze(),
        }
    }

    pub fn with_result_formats(&self, result_formats: &[i16]) -> Self {
        let needs_change = self
            .fields
            .iter()
            .enumerate()
            .any(|(idx, f)| f.format_code != resolve_format_code(result_formats, idx));
        if !needs_change {
            return self.clone();
        }
        let mut updated = self.fields.clone();
        for (idx, field) in updated.iter_mut().enumerate() {
            field.format_code = resolve_format_code(result_formats, idx);
        }
        Self::from_fields(updated)
    }

    pub fn strip_first_column(&self) -> Result<Self, WireError> {
        if self.fields.is_empty() {
            return Err(WireError::Protocol(
                "cannot strip column 0 from empty RowDescription".to_owned(),
            ));
        }
        Ok(Self::from_fields(self.fields[1..].to_vec()))
    }
}

pub fn parse_parameter_description(payload: &[u8]) -> Result<Vec<u32>, WireError> {
    let mut cur = payload;
    let count = read_i16(&mut cur)?;
    if count < 0 {
        return Err(WireError::Protocol(
            "negative ParameterDescription count".to_owned(),
        ));
    }
    let mut oids = Vec::with_capacity(count as usize);
    for _ in 0..count {
        oids.push(read_u32(&mut cur)?);
    }
    Ok(oids)
}

#[derive(Debug, Clone, Copy)]
pub struct SelectedColSpec {
    pub col_index: usize,
    pub lineage_col_pos: usize,
    pub type_oid: u32,
    pub format_code: i16,
}

/// Zero-allocation in-place `DataRow` scanner for lineage key extraction.
/// Walks `payload` up to the highest selected `col_index`, skipping non-selected columns,
/// SQL NULLs, and strings > `MAX_LINEAGE_TEXT_KEY_BYTES` (64 bytes) via pointer offset jumps.
pub fn scan_datarow_selected_columns<F>(
    payload: &Bytes,
    selected: &[SelectedColSpec],
    mut on_key: F,
) -> Result<(), WireError>
where
    F: FnMut(usize, CompactKey),
{
    if selected.is_empty() {
        return Ok(());
    }
    if payload.len() < 2 {
        return Err(WireError::Protocol("DataRow too short".to_owned()));
    }
    let num_cols = i16::from_be_bytes([payload[0], payload[1]]);
    if num_cols <= 0 {
        return Ok(());
    }
    let num_cols_usize = num_cols as usize;
    let mut pos = 2usize;
    let mut sel_cursor = 0usize;

    for col_idx in 0..num_cols_usize {
        if sel_cursor >= selected.len() {
            break; // Early exit: all selected key columns in this row have already been visited!
        }
        if pos + 4 > payload.len() {
            return Err(WireError::Protocol("truncated DataRow cell length".to_owned()));
        }
        let clen = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if clen == -1 {
            if selected[sel_cursor].col_index == col_idx {
                sel_cursor += 1;
            }
            continue;
        }
        if clen < -1 || pos + (clen as usize) > payload.len() {
            return Err(WireError::Protocol("invalid DataRow cell length".to_owned()));
        }
        let cell_len = clen as usize;
        let end = pos + cell_len;

        if selected[sel_cursor].col_index == col_idx {
            let spec = selected[sel_cursor];
            sel_cursor += 1;
            if cell_len <= MAX_LINEAGE_TEXT_KEY_BYTES {
                let cell_slice = payload.slice(pos..end);
                if let Some(ck) = decode_typed_compact(
                    spec.type_oid,
                    spec.format_code,
                    &cell_slice,
                    MAX_LINEAGE_TEXT_KEY_BYTES,
                ) {
                    on_key(spec.lineage_col_pos, ck);
                }
            }
        }
        pos = end;
    }
    Ok(())
}

pub fn parse_data_row_cells(payload: &Bytes) -> Result<Vec<Option<Bytes>>, WireError> {
    if payload.len() < 2 {
        return Err(WireError::Protocol("DataRow too short".to_owned()));
    }
    let num_cols = i16::from_be_bytes([payload[0], payload[1]]);
    if num_cols < 0 {
        return Err(WireError::Protocol("negative DataRow column count".to_owned()));
    }
    let mut pos = 2usize;
    let mut cells = Vec::with_capacity(num_cols as usize);
    for _ in 0..num_cols {
        if pos + 4 > payload.len() {
            return Err(WireError::Protocol("truncated DataRow cell length".to_owned()));
        }
        let clen = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if clen == -1 {
            cells.push(None);
        } else if clen < -1 || pos + (clen as usize) > payload.len() {
            return Err(WireError::Protocol("invalid DataRow cell length".to_owned()));
        } else {
            let end = pos + (clen as usize);
            cells.push(Some(payload.slice(pos..end)));
            pos = end;
        }
    }
    Ok(cells)
}

/// Decodes column 0 (`__rowtrap_idx`, 1-based ordinality) and returns `(ordinal_idx, stripped_datarow_payload)`
/// in a single O(1) slice copy without touching columns `1..N`.
pub fn strip_first_column_from_datarow(
    payload: &Bytes,
    col0_format: i16,
) -> Result<(i64, Bytes), WireError> {
    if payload.len() < 6 {
        return Err(WireError::Protocol(
            "batch DataRow too short for __rowtrap_idx".to_owned(),
        ));
    }
    let num_cols = i16::from_be_bytes([payload[0], payload[1]]);
    if num_cols < 1 {
        return Err(WireError::Protocol(
            "batch DataRow has zero columns".to_owned(),
        ));
    }
    let col0_len = i32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    if col0_len <= 0 || 6 + (col0_len as usize) > payload.len() {
        return Err(WireError::Protocol(
            "invalid __rowtrap_idx column length".to_owned(),
        ));
    }
    let col0_end = 6 + (col0_len as usize);
    let col0_bytes = &payload[6..col0_end];
    let ordinal = match col0_format {
        0 => {
            let s = std::str::from_utf8(col0_bytes)
                .map_err(|_| WireError::Protocol("non-UTF8 __rowtrap_idx".to_owned()))?;
            s.parse::<i64>()
                .map_err(|_| WireError::Protocol(format!("invalid __rowtrap_idx '{s}'")))?
        }
        1 => {
            let arr: [u8; 8] = col0_bytes
                .try_into()
                .map_err(|_| WireError::Protocol("expected 8-byte binary int8 __rowtrap_idx".to_owned()))?;
            i64::from_be_bytes(arr)
        }
        other => {
            return Err(WireError::Protocol(format!(
                "unsupported __rowtrap_idx format code {other}"
            )));
        }
    };

    let remaining = &payload[col0_end..];
    let mut stripped = BytesMut::with_capacity(2 + remaining.len());
    stripped.put_i16(num_cols - 1);
    stripped.put_slice(remaining);
    Ok((ordinal, stripped.freeze()))
}

pub fn encode_parse_complete(out: &mut BytesMut) {
    out.reserve(5);
    out.put_u8(b'1');
    out.put_i32(4);
}

pub fn encode_bind_complete(out: &mut BytesMut) {
    out.reserve(5);
    out.put_u8(b'2');
    out.put_i32(4);
}

pub fn encode_close_complete(out: &mut BytesMut) {
    out.reserve(5);
    out.put_u8(b'3');
    out.put_i32(4);
}

pub fn encode_no_data(out: &mut BytesMut) {
    out.reserve(5);
    out.put_u8(b'n');
    out.put_i32(4);
}

pub fn encode_parameter_description(oids: &[u32], out: &mut BytesMut) {
    let payload_len = 2 + oids.len() * 4;
    out.reserve(5 + payload_len);
    out.put_u8(b't');
    out.put_i32((4 + payload_len) as i32);
    out.put_i16(oids.len() as i16);
    for &oid in oids {
        out.put_u32(oid);
    }
}

pub fn encode_row_description(row_desc: &RowDescription, out: &mut BytesMut) {
    encode_raw_frame(b'T', &row_desc.raw_payload, out);
}

/// Encodes `RowDescription` with requested `result_formats` with zero heap allocations
/// when formats already match `row_desc.fields` (the 100% hot-path case on MicroBuffer hits).
#[inline]
pub fn encode_row_description_with_formats(
    row_desc: &RowDescription,
    result_formats: &[i16],
    out: &mut BytesMut,
) {
    let needs_change = row_desc
        .fields
        .iter()
        .enumerate()
        .any(|(idx, f)| f.format_code != resolve_format_code(result_formats, idx));
    if !needs_change {
        encode_raw_frame(b'T', &row_desc.raw_payload, out);
    } else {
        let adjusted = row_desc.with_result_formats(result_formats);
        encode_raw_frame(b'T', &adjusted.raw_payload, out);
    }
}

pub fn encode_data_row(row_payload: &[u8], out: &mut BytesMut) {
    encode_raw_frame(b'D', row_payload, out);
}

/// Stack-allocated zero-malloc `CommandComplete` encoder for `SELECT <row_count>\0`.
#[inline]
pub fn encode_command_complete_select(row_count: usize, out: &mut BytesMut) {
    let mut digits = [0u8; 20];
    let mut dpos = digits.len();
    if row_count == 0 {
        dpos -= 1;
        digits[dpos] = b'0';
    } else {
        let mut n = row_count;
        while n > 0 {
            dpos -= 1;
            digits[dpos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    let digit_slice = &digits[dpos..];
    // Payload: "SELECT " (7 bytes) + digits + '\0' (1 byte)
    let payload_len = 8 + digit_slice.len();
    out.reserve(5 + payload_len);
    out.put_u8(b'C');
    out.put_i32((4 + payload_len) as i32);
    out.put_slice(b"SELECT ");
    out.put_slice(digit_slice);
    out.put_u8(0);
}

pub fn encode_ready_for_query(tx_status: u8, out: &mut BytesMut) {
    out.reserve(6);
    out.put_u8(b'Z');
    out.put_i32(5);
    out.put_u8(tx_status);
}

/// Encodes a PostgreSQL `ErrorResponse ('E')` with severity, SQLSTATE and message fields
/// (e.g. `FATAL` / `57P01` "terminating connection due to administrator command").
pub fn encode_error_response(severity: &str, sqlstate: &str, message: &str, out: &mut BytesMut) {
    let body_len = 1 + severity.len() + 1 // 'S'
        + 1 + severity.len() + 1 // 'V'
        + 1 + sqlstate.len() + 1 // 'C'
        + 1 + message.len() + 1 // 'M'
        + 1; // terminator
    out.reserve(1 + 4 + body_len);
    out.put_u8(b'E');
    out.put_i32((4 + body_len) as i32);
    for (field, val) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', sqlstate),
        (b'M', message),
    ] {
        out.put_u8(field);
        out.put_slice(val.as_bytes());
        out.put_u8(0);
    }
    out.put_u8(0);
}

/// Extracts the 5-byte ASCII SQLSTATE code (`field_type == b'C'`, e.g. `*b"0A000"`, `*b"26000"`)
/// from a PostgreSQL `ErrorResponse ('E')` payload.
pub fn parse_error_sqlstate(payload: &[u8]) -> Option<[u8; 5]> {
    parse_error_field(payload, b'C')?.try_into().ok()
}

/// One field of an `ErrorResponse ('E')` or `NoticeResponse ('N')` payload.
pub fn parse_error_field(payload: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let field_type = payload[pos];
        if field_type == 0 {
            break;
        }
        pos += 1;
        let rel_nul = payload[pos..].iter().position(|&b| b == 0)?;
        let val = &payload[pos..pos + rel_nul];
        if field_type == wanted {
            return Some(val);
        }
        pos += rel_nul + 1;
    }
    None
}

fn read_u8(cur: &mut &[u8]) -> Result<u8, WireError> {
    if cur.is_empty() {
        return Err(WireError::Protocol("unexpected end of payload (u8)".to_owned()));
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn read_i16(cur: &mut &[u8]) -> Result<i16, WireError> {
    if cur.len() < 2 {
        return Err(WireError::Protocol(
            "unexpected end of payload (i16)".to_owned(),
        ));
    }
    let v = i16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(v)
}

fn read_i32(cur: &mut &[u8]) -> Result<i32, WireError> {
    if cur.len() < 4 {
        return Err(WireError::Protocol(
            "unexpected end of payload (i32)".to_owned(),
        ));
    }
    let v = i32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn read_u32(cur: &mut &[u8]) -> Result<u32, WireError> {
    if cur.len() < 4 {
        return Err(WireError::Protocol(
            "unexpected end of payload (u32)".to_owned(),
        ));
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn read_cstring(cur: &mut &[u8]) -> Result<String, WireError> {
    let nul_pos = cur
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| WireError::Protocol("unterminated C-string in frame".to_owned()))?;
    let s = std::str::from_utf8(&cur[..nul_pos])
        .map_err(|_| WireError::Protocol("invalid UTF-8 in C-string".to_owned()))?
        .to_owned();
    *cur = &cur[nul_pos + 1..];
    Ok(s)
}
