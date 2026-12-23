//! Removes values from SQL before it is shown, so reports and logs carry the shape of a query but
//! not the data in it.

use crate::safety::{dollar_quote_end, find, skip_block_comment, skip_quoted};

/// Replaces string literals with `'?'` and numbers with `?`, and drops comments, which can hold
/// anything. Identifiers, keywords and `$1` parameters stay. Text that ends inside a literal is
/// treated as one, so truncated SQL cannot leak its tail.
pub fn redact_sql(sql: &str) -> String {
    let b = sql.as_bytes();
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || !c.is_ascii();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < b.len() {
        let start = i;
        match b[i] {
            b'-' if b.get(i + 1) == Some(&b'-') => {
                // Keep the newline: it separates the words around the comment.
                i = find(b, i, b"\n").unwrap_or(b.len());
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = skip_block_comment(b, i);
                out.push(' ');
            }
            b'\'' => {
                let prefix_e = i > 0
                    && b[i - 1].eq_ignore_ascii_case(&b'e')
                    && (i == 1 || !is_ident(b[i - 2]));
                i = skip_quoted(b, i, b'\'', prefix_e);
                out.push_str("'?'");
            }
            b'"' => {
                i = skip_quoted(b, i, b'"', false);
                out.push_str(&sql[start..i]);
            }
            b'$' => match dollar_quote_end(b, i) {
                Some(end) => {
                    i = end;
                    out.push_str("'?'");
                }
                None => {
                    i += 1;
                    while i < b.len() && is_ident(b[i]) {
                        i += 1;
                    }
                    out.push_str(&sql[start..i]);
                }
            },
            c if c.is_ascii_digit() => {
                while i < b.len()
                    && (is_ident(b[i])
                        || b[i] == b'.'
                        || (matches!(b[i], b'+' | b'-')
                            && b[i - 1].eq_ignore_ascii_case(&b'e')
                            && b.get(i + 1).is_some_and(u8::is_ascii_digit)))
                {
                    i += 1;
                }
                out.push('?');
            }
            c if is_ident(c) => {
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                out.push_str(&sql[start..i]);
            }
            c => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_removed_and_structure_is_kept() {
        for (sql, want) in [
            (
                "SELECT * FROM users WHERE email = 'a@b.example' AND age > 42 LIMIT 10",
                "SELECT * FROM users WHERE email = '?' AND age > ? LIMIT ?",
            ),
            ("SELECT 'it''s', E'a\\'b', N'x' FROM t1", "SELECT '?', E'?', N'?' FROM t1"),
            ("SELECT $$secret$$, $tag$ 'x' $tag$, $1", "SELECT '?', '?', $1"),
            ("WHERE a IN (1, 2.5, 1e-9, 0xFF) AND b = -3", "WHERE a IN (?, ?, ?, ?) AND b = -?"),
            ("SELECT \"col 9\", t2.c3 FROM \"o'brien\"", "SELECT \"col 9\", t2.c3 FROM \"o'brien\""),
            ("SELECT 1 -- key=sk_live\nFROM t /* bob@x.y /* n */ */ WHERE a", "SELECT ? \nFROM t   WHERE a"),
            ("SELECT größe FROM t WHERE name <> 'Müller 日本 ✅'", "SELECT größe FROM t WHERE name <> '?'"),
            ("CREATE TABLE naïve_1 (a varchar(255))", "CREATE TABLE naïve_1 (a varchar(?))"),
        ] {
            assert_eq!(redact_sql(sql), want, "{sql}");
        }
    }

    #[test]
    fn unterminated_text_never_leaks_its_tail() {
        for sql in ["a = 'secret", "a = E'secret\\", "a $$secret", "a $t$secret $t", "a /* secret", "a -- secret"] {
            assert!(!redact_sql(sql).contains("secret"), "{sql} -> {}", redact_sql(sql));
        }
        for sql in ["", "'", "\"", "$", "$$", "é", "'é", "$é$é", "1é", "\"é"] {
            let _ = redact_sql(sql);
        }
    }
}
