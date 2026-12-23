//! The shape of a statement: what stays the same when only the data changes.
//!
//! `ci-gate` baselines store shapes and compare them between runs, so a shape must not depend on
//! values, on how many values a list holds, or on formatting. Tokens do not carry the text of a
//! literal at all, so a shape cannot contain one.

use crate::safety::{Token, lex};

/// Lower-cased SQL without comments, with every literal and parameter as `?`. Lists of values are
/// cut to one item, so `IN (1, 2, 3)` and `IN ($1)` have the same shape.
pub fn sql_shape(sql: &str) -> String {
    lex(sql)
        .into_iter()
        .map(|(_, tokens)| render(&collapse(tokens)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Where the items of one comma-separated list start.
struct List {
    previous: Option<usize>,
    current: usize,
}

fn collapse(tokens: Vec<Token>) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::with_capacity(tokens.len());
    let mut lists = vec![List { previous: None, current: 0 }];
    for token in tokens {
        match token {
            Token::Value => {
                // A sign belongs to the value: `x > -5` and `x > 5` differ only in data.
                if let [before @ .., Token::Punct('-' | '+')] = out.as_slice() {
                    if matches!(before.last(), Some(Token::Punct(c)) if !matches!(c, ')' | ']')) {
                        out.pop();
                    }
                }
                if out.ends_with(&[Token::Value, Token::Punct(',')]) {
                    out.pop();
                    if let Some(list) = lists.last_mut() {
                        list.current = list.previous.take().unwrap_or(list.current);
                    }
                } else {
                    out.push(Token::Value);
                }
            }
            Token::Punct(',') => {
                drop_repeated_item(&mut out, lists.last_mut());
                out.push(token);
                if let Some(list) = lists.last_mut() {
                    *list = List { previous: Some(list.current), current: out.len() };
                }
            }
            Token::Punct('(' | '[') => {
                out.push(token);
                lists.push(List { previous: None, current: out.len() });
            }
            Token::Punct(')' | ']') => {
                drop_repeated_item(&mut out, lists.last_mut());
                if lists.len() > 1 {
                    lists.pop();
                }
                out.push(token);
            }
            _ => out.push(token),
        }
    }
    out
}

/// Removes the last list item if it repeats the one before and holds a value: `$1::int, $2::int`,
/// or `(1, 2), (3, 4)`.
fn drop_repeated_item(out: &mut Vec<Token>, list: Option<&mut List>) {
    let Some(list) = list else { return };
    let Some(previous) = list.previous else { return };
    let (Some(before), Some(last)) = (out.get(previous..list.current - 1), out.get(list.current..))
    else {
        return;
    };
    if before == last && last.contains(&Token::Value) {
        out.truncate(list.current - 1);
        *list = List { previous: None, current: previous };
    }
}

fn render(tokens: &[Token]) -> String {
    let mut out = String::new();
    let mut previous: Option<&Token> = None;
    for token in tokens {
        let joined = match (previous, token) {
            (None, _) => true,
            (Some(Token::Punct('(' | '[' | '.')), _) => true,
            (_, Token::Punct(')' | ']' | '[' | '.' | ',')) => true,
            // Operators such as `<=`, `::` and `->>`.
            (Some(Token::Punct(a)), Token::Punct(b)) => is_operator(*a) && is_operator(*b),
            (Some(Token::Punct(':')), _) => out.ends_with("::"),
            (_, Token::Punct(':')) => true,
            _ => false,
        };
        if !joined {
            out.push(' ');
        }
        match token {
            Token::Word(word) => out.push_str(word),
            Token::Quoted(name) => {
                out.push('"');
                out.push_str(&name.replace('"', "\"\""));
                out.push('"');
            }
            Token::Value => out.push('?'),
            Token::Punct(c) => out.push(*c),
        }
        previous = Some(token);
    }
    out
}

fn is_operator(c: char) -> bool {
    !matches!(c, '(' | ')' | '[' | ']' | ',' | '.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_are_readable() {
        for (sql, want) in [
            (
                "SELECT id,  product_id\nFROM order_items WHERE order_id = $1 ORDER BY id LIMIT 10;",
                "select id, product_id from order_items where order_id = ? order by id limit ?",
            ),
            (
                "SELECT \"o\".\"Id\", data->>'k' FROM \"we\"\"ird\" AS \"o\" WHERE a::text <= 'x'::text",
                "select \"o\".\"Id\", data ->> ? from \"we\"\"ird\" as \"o\" where a::text <= ?::text",
            ),
            ("SELECT count(*) FROM t WHERE tags[1] = 'a'", "select count (*) from t where tags[?] = ?"),
            ("SELECT 1; SELECT 2", "select ?; select ?"),
            ("", ""),
        ] {
            assert_eq!(sql_shape(sql), want, "{sql}");
        }
    }

    #[test]
    fn data_and_formatting_do_not_change_a_shape() {
        for group in [
            &["WHERE a IN (1)", "where a in (1, 2, 3)", "WHERE a IN ($1,$2)", "WHERE a /* x */ IN (-4, 5) -- y"][..],
            &["a IN ($1::int)", "a IN ($1::int, $2::int, $3::int)"],
            &["(a, b) IN ((1, 'x'))", "(a, b) IN ((1, 'x'), (2, 'y'), ($5, $6))"],
            &["a = ANY(ARRAY[1])", "a = ANY(ARRAY[1, 2])"],
            // The unbounded SELECT check groups these, so which one it records depends on timing.
            &["SELECT 1 FROM t", "SELECT 1, 2, 3 FROM t"],
            &["x > 5 AND y = 'Müller'", "x > -5 AND y = E'it\\'s'", "x > $1 AND y = $$z$$", "x > 1_000 AND y = 'a''b'"],
        ] {
            for sql in group {
                assert_eq!(sql_shape(sql), sql_shape(group[0]), "{sql}");
            }
        }
    }

    #[test]
    fn different_queries_have_different_shapes() {
        let all = [
            "SELECT a FROM t WHERE b = 1",
            "SELECT a FROM t WHERE c = 1",
            "SELECT a FROM t WHERE b = 1 ORDER BY a",
            "SELECT a, a FROM t WHERE b = 1",
            "SELECT a FROM t WHERE b IS NULL",
            "SELECT a FROM t WHERE b = c - 1",
            "SELECT a FROM t WHERE b = c",
            "SELECT a FROM \"T\" WHERE b = 1",
            "SELECT a FROM t WHERE b = f(x, 1)",
            "SELECT a FROM t WHERE b = f(y, 1)",
        ];
        let shapes: std::collections::HashSet<String> = all.iter().map(|s| sql_shape(s)).collect();
        assert_eq!(shapes.len(), all.len(), "{shapes:?}");
    }

    #[test]
    fn literals_and_comments_never_appear() {
        for sql in [
            "SELECT 'SECRET'", "SELECT E'\\'SECRET'", "SELECT $t$SECRET$t$", "SELECT N'SECRET'", "SELECT U&'SECRET'",
            "SELECT 1 /* SECRET /* SECRET */ SECRET */", "SELECT 1 -- SECRET", "a = 'SECRET", "a = $$SECRET",
            "a /* SECRET", "SELECT 'it''s SECRET', 'Müller SECRET'", "SELECT X'5EC12E7'",
        ] {
            let shape = sql_shape(sql);
            assert!(!shape.to_uppercase().contains("SECRET") && !shape.contains("5ec"), "{sql} -> {shape}");
        }
        for sql in ["SELECT 1_234_567", "SELECT 0xDEAD_BEEF", "SELECT 12.345e-67", "SELECT -98765"] {
            assert!(!sql_shape(sql).contains(|c: char| c.is_ascii_digit()), "{}", sql_shape(sql));
        }
    }

    #[test]
    fn malformed_sql_never_panics() {
        for sql in [")", "))((", "]", "(,)", ",", ",,1,,", "(1,", "[1,)", "1,1,1", "- 1", "\"", "'", ".", "::", "é(", "(-", "-1"] {
            assert_eq!(sql_shape(sql), sql_shape(&format!(" {sql} ")), "{sql}");
        }
    }
}
