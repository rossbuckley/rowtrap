pub mod frame;
pub mod oid;
pub mod tls;

pub use frame::*;
pub use oid::*;
pub use tls::*;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, Bytes, BytesMut};

    #[test]
    fn test_oid_decoding_text_and_binary() {
        // int4 text & binary
        let k_txt = decode_typed_value(OID_INT4, 0, b"  42 ").unwrap();
        let k_bin = decode_typed_value(OID_INT4, 1, &42i32.to_be_bytes()).unwrap();
        assert_eq!(k_txt, k_bin);
        assert_eq!(k_txt.family, KeyFamily::Int);
        assert_eq!(k_txt.canonical, "42");

        // int2 & int8 normalize into identical KeyFamily::Int
        let k_i2 = decode_typed_value(OID_INT2, 1, &(-17i16).to_be_bytes()).unwrap();
        let k_i8 = decode_typed_value(OID_INT8, 1, &(-17i64).to_be_bytes()).unwrap();
        assert_eq!(k_i2, k_i8);
        assert_eq!(k_i2.canonical, "-17");

        // UUID text uppercase vs binary 16 bytes
        let uuid_raw: [u8; 16] = [
            0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44,
            0x00, 0x00,
        ];
        let u_bin = decode_typed_value(OID_UUID, 1, &uuid_raw).unwrap();
        let u_txt =
            decode_typed_value(OID_UUID, 0, b"550E8400-E29B-41D4-A716-446655440000").unwrap();
        assert_eq!(u_bin, u_txt);
        assert_eq!(u_bin.canonical, "550e8400-e29b-41d4-a716-446655440000");

        // Exotic binary OID fails closed (returns None)
        assert!(decode_typed_value(1700, 1, &[0, 1, 2, 3]).is_none());
    }

    #[test]
    fn test_encode_pg_text_array_escaping() {
        let ints = vec!["10".to_owned(), "-25".to_owned(), "9999999999".to_owned()];
        assert_eq!(
            encode_pg_text_array(KeyFamily::Int, &ints).unwrap().as_ref(),
            b"{10,-25,9999999999}"
        );
        // Invalid integer rejected strictly
        assert!(encode_pg_text_array(KeyFamily::Int, &["12abc".to_owned()]).is_none());

        // Special strings: NULL literal, empty string, commas, quotes, backslashes, braces
        let texts = vec![
            "".to_owned(),
            "NULL".to_owned(),
            "a,b".to_owned(),
            "he\"llo\\world".to_owned(),
            "{nested}".to_owned(),
        ];
        let encoded = encode_pg_text_array(KeyFamily::Text, &texts).unwrap();
        assert_eq!(
            std::str::from_utf8(&encoded).unwrap(),
            r#"{"","NULL","a,b","he\"llo\\world","{nested}"}"#
        );
    }

    #[test]
    fn test_frontend_roundtrip_and_column0_stripping() {
        let mut wire = BytesMut::new();
        encode_parse("s1", "SELECT * FROM items WHERE id = $1", &[OID_INT8], &mut wire);
        encode_bind(
            "p1",
            "s1",
            &[0],
            &[Some(Bytes::from_static(b"123")), None],
            &[0],
            &mut wire,
        );
        encode_describe(b'P', "p1", &mut wire);
        encode_execute("p1", 0, &mut wire);
        encode_sync(&mut wire);

        let f1 = RawFrame::try_decode(&mut wire).unwrap().unwrap();
        assert_eq!(
            FrontendMsg::parse(&f1).unwrap(),
            FrontendMsg::Parse {
                stmt_name: "s1".to_owned(),
                query: "SELECT * FROM items WHERE id = $1".to_owned(),
                param_oids: vec![OID_INT8],
            }
        );

        let f2 = RawFrame::try_decode(&mut wire).unwrap().unwrap();
        assert_eq!(
            FrontendMsg::parse(&f2).unwrap(),
            FrontendMsg::Bind {
                portal_name: "p1".to_owned(),
                stmt_name: "s1".to_owned(),
                param_formats: vec![0],
                params: vec![Some(Bytes::from_static(b"123")), None],
                result_formats: vec![0],
            }
        );

        // RowDescription & DataRow column-0 stripping
        let rd = RowDescription::from_fields(vec![
            FieldDescriptor {
                name: "__rowtrap_idx".to_owned(),
                table_oid: 0,
                col_attr_num: 0,
                type_oid: OID_INT8,
                type_size: 8,
                type_modifier: -1,
                format_code: 0,
            },
            FieldDescriptor {
                name: "id".to_owned(),
                table_oid: 16384,
                col_attr_num: 1,
                type_oid: OID_INT8,
                type_size: 8,
                type_modifier: -1,
                format_code: 0,
            },
            FieldDescriptor {
                name: "sku".to_owned(),
                table_oid: 16384,
                col_attr_num: 2,
                type_oid: OID_TEXT,
                type_size: -1,
                type_modifier: -1,
                format_code: 0,
            },
        ]);
        let stripped_rd = rd.strip_first_column().unwrap();
        assert_eq!(stripped_rd.fields.len(), 2);
        assert_eq!(stripped_rd.fields[0].name, "id");
        assert_eq!(stripped_rd.fields[1].name, "sku");

        // Build 3-column DataRow: ("7", "101", NULL)
        let mut dr = BytesMut::new();
        dr.put_i16(3);
        dr.put_i32(1);
        dr.put_slice(b"7");
        dr.put_i32(3);
        dr.put_slice(b"101");
        dr.put_i32(-1);
        let dr_bytes = dr.freeze();

        let (ord, stripped_dr) = strip_first_column_from_datarow(&dr_bytes, 0).unwrap();
        assert_eq!(ord, 7);
        let cells = parse_data_row_cells(&stripped_dr).unwrap();
        assert_eq!(cells, vec![Some(Bytes::from_static(b"101")), None]);

        // Verify zero-alloc selective DataRow scanner skips >64B text and NULLs cleanly
        let mut big_dr = BytesMut::new();
        big_dr.put_i16(3);
        big_dr.put_i32(2);
        big_dr.put_slice(b"99");
        let long_blob = vec![b'a'; 128];
        big_dr.put_i32(long_blob.len() as i32);
        big_dr.put_slice(&long_blob);
        big_dr.put_i32(7);
        big_dr.put_slice(b"SKU-001");
        let big_frozen = big_dr.freeze();

        let specs = [
            SelectedColSpec {
                col_index: 0,
                lineage_col_pos: 0,
                type_oid: OID_INT8,
                format_code: 0,
            },
            SelectedColSpec {
                col_index: 1,
                lineage_col_pos: 1,
                type_oid: OID_TEXT,
                format_code: 0,
            },
            SelectedColSpec {
                col_index: 2,
                lineage_col_pos: 2,
                type_oid: OID_VARCHAR,
                format_code: 0,
            },
        ];
        let mut extracted = Vec::new();
        scan_datarow_selected_columns(&big_frozen, &specs, |pos, ck| extracted.push((pos, ck)))
            .unwrap();
        assert_eq!(
            extracted,
            vec![
                (0, CompactKey::Int(99)),
                (2, CompactKey::Text(Bytes::from_static(b"SKU-001"))),
            ]
        );
    }

    #[test]
    fn test_parse_error_sqlstate() {
        let err_payload = b"SERROR\0VERROR\0C0A000\0Mcached plan must not change result type\0\0";
        assert_eq!(parse_error_sqlstate(err_payload), Some(*b"0A000"));
        let err_26000 = b"SERROR\0C26000\0Mprepared statement \"__rowtrap_b_1\" does not exist\0\0";
        assert_eq!(parse_error_sqlstate(err_26000), Some(*b"26000"));
        assert_eq!(parse_error_sqlstate(b"\0"), None);
        let notice = b"SNOTICE\0C00000\0Mgone\0Rroutine\0\0";
        assert_eq!(parse_error_field(notice, b'R'), Some(&b"routine"[..]));
        assert_eq!(parse_error_field(notice, b'D'), None);
        assert_eq!(parse_error_field(b"Rcut", b'R'), None);
    }

    #[test]
    fn test_encode_error_response_roundtrip() {
        let mut out = BytesMut::new();
        encode_error_response("FATAL", "57P01", "terminating connection", &mut out);
        let frame = RawFrame::try_decode(&mut out).unwrap().unwrap();
        assert_eq!(frame.tag, b'E');
        assert_eq!(parse_error_sqlstate(&frame.payload), Some(*b"57P01"));
        assert!(out.is_empty());
    }
}
