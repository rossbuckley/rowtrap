//! Where a query came from, according to the comment its application put into the SQL.
//!
//! Reads the formats that ORMs and tracing libraries write: SQLCommenter
//! (`/*controller='books',route='%2Fbooks'*/`), Marginalia (`/*controller:books,action:index*/`) and
//! a plain `/* app/books.py:42 */`. Comments can hold anything, so only known keys are read, and
//! only values that look like code locations are kept.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::safety::{dollar_quote_end, find, skip_block_comment, skip_quoted};

// The limits below are listed in the README. They only affect which call site is shown, never what is
// found, the verdict or a baseline.

/// Longer comments are not read at all.
const MAX_COMMENT_BYTES: usize = 2048;
/// Longest route, controller, action or other name. Longer ones are cut at the end.
const MAX_VALUE_CHARS: usize = 80;
/// Longest file path. Longer ones lose their beginning, because the end names the file.
const MAX_PATH_CHARS: usize = 120;
/// Different call sites remembered for one finding. Later ones are not counted, so the most common
/// one is chosen from these.
const MAX_TALLIED: usize = 64;

/// The keys that are read. Everything else in a comment is dropped.
const KEYS: [&str; 9] = [
    "action",
    "application",
    "controller",
    "db_driver",
    "file",
    "framework",
    "job",
    "line",
    "route",
];

/// A call site. Every value has been checked and shortened.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Origin {
    tags: BTreeMap<&'static str, String>,
    label: String,
}

impl Origin {
    /// One line for the reports: `app/books.py:42 (/books)` or `books#index`.
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn tags(&self) -> &BTreeMap<&'static str, String> {
        &self.tags
    }

    /// `None` if the tags do not name a place in the code.
    fn new(tags: BTreeMap<&'static str, String>) -> Option<Self> {
        let get = |key: &str| tags.get(key).map(String::as_str);
        let file = get("file").map(|file| match get("line") {
            Some(line) => format!("{file}:{line}"),
            None => file.to_owned(),
        });
        let handler = match (get("controller"), get("action")) {
            (Some(controller), Some(action)) => Some(format!("{controller}#{action}")),
            (one, other) => one.or(other).or(get("job")).map(str::to_owned),
        };
        let mut places = [file, handler, get("route").map(str::to_owned)].into_iter().flatten();
        let mut label = places.next()?;
        // The most specific place, and the widest one next to it.
        if let Some(context) = places.next_back() {
            label = format!("{label} ({context})");
        }
        Some(Self { tags, label })
    }

    fn parse(comments: &[&str]) -> Option<Self> {
        let mut tags = BTreeMap::new();
        for comment in comments {
            // `/*+ ... */` holds planner hints.
            if comment.len() <= MAX_COMMENT_BYTES && !comment.starts_with('+') {
                read_tags(comment.trim(), &mut tags);
            }
        }
        Self::new(tags)
    }
}

/// SQL without its comments, and the call site they name. `None` if there are no comments.
///
/// Analysis only ever sees this text, so a comment can neither split a chain nor change a baseline.
pub fn split_comments(sql: &str) -> Option<(String, Option<Arc<Origin>>)> {
    let b = sql.as_bytes();
    if !b.windows(2).any(|w| w == b"/*" || w == b"--") {
        return None;
    }
    let is_word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || !c.is_ascii();
    let mut out = String::with_capacity(sql.len());
    let mut comments = Vec::new();
    let mut found = false;
    let (mut i, mut kept) = (0, 0);
    while i < b.len() {
        let start = i;
        match b[i] {
            b'\'' => {
                let escapes = i > 0
                    && b[i - 1].eq_ignore_ascii_case(&b'e')
                    && (i == 1 || !is_word(b[i - 2]));
                i = skip_quoted(b, i, b'\'', escapes);
            }
            b'"' => i = skip_quoted(b, i, b'"', false),
            b'$' => i = dollar_quote_end(b, i).unwrap_or(i + 1),
            c if is_word(c) => {
                while i < b.len() && is_word(b[i]) {
                    i += 1;
                }
            }
            c @ (b'-' | b'/') if b.get(i + 1) == Some(if c == b'-' { &b'-' } else { &b'*' }) => {
                if c == b'-' {
                    i = find(b, i, b"\n").unwrap_or(b.len());
                } else {
                    i = skip_block_comment(b, i);
                    comments.push(sql[start + 2..i].trim_end_matches("*/"));
                }
                found = true;
                push_joined(&mut out, &sql[kept..start]);
                kept = i;
            }
            _ => i += 1,
        }
    }
    if !found {
        return None;
    }
    push_joined(&mut out, &sql[kept..]);
    Some((out, Origin::parse(&comments).map(Arc::new)))
}

/// Appends the text after a comment the way it would read if the comment had never been there.
fn push_joined(out: &mut String, text: &str) {
    let text = text.trim();
    if !out.is_empty() && !text.is_empty() && !text.starts_with(';') {
        out.push(' ');
    }
    out.push_str(text);
}

fn read_tags(comment: &str, tags: &mut BTreeMap<&'static str, String>) {
    if let Some((file, line)) = location(comment) {
        tags.insert("file", file);
        tags.insert("line", line);
        return;
    }
    let mut rest = comment;
    while let Some(at) = rest.find(['=', ':']) {
        // Text without a separator, up to the next comma, belongs to no key.
        let key = rest[..at].rsplit(',').next().unwrap_or("").trim();
        let quoted = rest[at..].starts_with("='");
        let value = &rest[at + if quoted { 2 } else { 1 }..];
        let end = if quoted { closing_quote(value) } else { value.find(',') }.unwrap_or(value.len());
        if let Some(key) = KEYS.iter().find(|k| k.eq_ignore_ascii_case(key)) {
            let value = &value[..end];
            let value = if quoted { decode(value) } else { Cow::Borrowed(value.trim()) };
            add_tag(key, &value, tags);
        }
        rest = value[end..].trim_start_matches('\'');
    }
}

fn add_tag(key: &'static str, value: &str, tags: &mut BTreeMap<&'static str, String>) {
    let clean = match key {
        "file" => clean_path(value),
        // Marginalia writes the whole location here: `/app/books.rb:5:in `index'`.
        "line" => match location(value) {
            Some((file, line)) => {
                tags.insert("file", file);
                Some(line)
            }
            None => line_number(value),
        },
        "route" => clean_route(value),
        _ => clean_name(value),
    };
    if let Some(clean) = clean {
        tags.insert(key, clean);
    }
}

/// End of a SQLCommenter value: the first quote without a backslash.
fn closing_quote(value: &str) -> Option<usize> {
    value.match_indices('\'').map(|(i, _)| i).find(|&i| !value[..i].ends_with('\\'))
}

/// Decodes `%2F`. Invalid sequences stay as they are.
fn decode(value: &str) -> Cow<'_, str> {
    if !value.contains('%') {
        return Cow::Borrowed(value);
    }
    let b = value.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let byte = (b[i] == b'%')
            .then(|| b.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        out.push(byte.unwrap_or(b[i]));
        i += if byte.is_some() { 3 } else { 1 };
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// `app/books.py:42`, also with a column or `:in ...` after it.
fn location(text: &str) -> Option<(String, String)> {
    let (file, rest) = text.split_once(':')?;
    let (line, after) = rest.split_at(rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len()));
    let has_extension = file.rsplit(['/', '\\']).next()?.contains('.');
    (has_extension && (after.is_empty() || after.starts_with(':')))
        .then(|| Some((clean_path(file)?, line_number(line)?)))?
}

fn line_number(text: &str) -> Option<String> {
    text.parse::<u32>().ok().filter(|n| (1..10_000_000).contains(n)).map(|n| n.to_string())
}

/// A file path without the user's home directory. Long ones lose their beginning.
fn clean_path(path: &str) -> Option<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "_-./\\@+[]()~".contains(c);
    let is_path = path.contains(['.', '/', '\\']) && path.chars().all(allowed);
    // `@scope/package` is a path, `someone@example.com` is not.
    let names_someone = path.char_indices().any(|(i, c)| c == '@' && !path[..i].ends_with('/') && i > 0);
    if !is_path || names_someone || path.split(['/', '\\', '.']).any(is_data) {
        return None;
    }
    let path = ["/Users/", "/home/"]
        .iter()
        .find_map(|home| path.strip_prefix(home)?.split_once('/'))
        .map_or(path, |(_, inside)| inside);
    if path.len() <= MAX_PATH_CHARS {
        return Some(path.to_owned());
    }
    let tail = &path[path.len() - MAX_PATH_CHARS..];
    Some(format!("...{}", &tail[tail.find('/').unwrap_or(0)..]))
}

/// A controller, action, job, framework or driver name.
fn clean_name(name: &str) -> Option<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "_-./:#".contains(c);
    let starts_well = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    (starts_well && name.chars().all(allowed) && !name.split(['.', '/', ':', '#']).any(is_data))
        .then(|| shorten(name))
}

/// A route pattern. Parts that look like data, as in a real URL, become `:id`.
fn clean_route(route: &str) -> Option<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "_-./:<>{}[]()*^$?+\\|@".contains(c);
    // In a pattern, `?` belongs to a regular expression. In a URL, it starts the parameters.
    let route = match route.split_once('?') {
        Some((path, _)) if !route.contains('(') => path,
        _ => route,
    };
    if route.is_empty() || !route.chars().all(allowed) {
        return None;
    }
    let parts: Vec<&str> = route
        .split('/')
        .map(|part| {
            let number = !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit());
            if number || part.contains('@') || is_data(part) { ":id" } else { part }
        })
        .collect();
    Some(shorten(&parts.join("/")))
}

/// Whether a part of a name is an id, a token or a hash rather than something a programmer wrote.
fn is_data(part: &str) -> bool {
    let is_uuid = part.len() == 36 && part.matches('-').count() == 4;
    is_uuid
        || part.split(|c: char| !c.is_ascii_alphanumeric()).any(|run| {
            let digits = run.bytes().filter(u8::is_ascii_digit).count();
            (run.len() >= 16 && digits > 0) || (digits >= 6 && digits == run.len())
        })
}

fn shorten(text: &str) -> String {
    // Only ASCII gets here.
    match text.get(..MAX_VALUE_CHARS) {
        Some(start) if text.len() > MAX_VALUE_CHARS => format!("{start}..."),
        _ => text.to_owned(),
    }
}

/// How often each call site was seen for one finding.
#[derive(Debug, Clone, Default)]
pub struct OriginTally(BTreeMap<Arc<Origin>, u64>);

impl OriginTally {
    pub fn add(&mut self, origin: Option<&Arc<Origin>>) {
        let Some(origin) = origin else { return };
        if let Some(n) = self.0.get_mut(origin) {
            *n += 1;
        } else if self.0.len() < MAX_TALLIED {
            self.0.insert(origin.clone(), 1);
        }
    }

    /// The most common one. The first in alphabetical order wins a draw.
    pub fn most_common(&self) -> Option<&Arc<Origin>> {
        self.0.iter().rev().max_by_key(|(_, n)| **n).map(|(origin, _)| origin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(sql: &str) -> Option<String> {
        split_comments(sql)?.1.map(|o| o.label().to_owned())
    }

    #[test]
    fn known_formats_name_the_call_site() {
        for (comment, want) in [
            ("/* app/books.py:42 */", "app/books.py:42"),
            ("/*src/books.ts:42:17*/", "src/books.ts:42"),
            ("/*file='app%2Fbooks.py',line='42',route='%2Fbooks'*/", "app/books.py:42 (/books)"),
            (
                "/*action='index',controller='books',framework='django%3A5.0',db_driver='django.db.backends.postgresql',route='%5Ebooks/(%3FP%3Cid%3E%5Cd%2B)/%24',traceparent='00-5bd66ef5095369c7b0d1f8f4bd33716a-c532cb4098ac3dd2-01'*/",
                "books#index (^books/(?P<id>\\d+)/$)",
            ),
            ("/*application:Shop,controller:books,action:index*/", "books#index"),
            ("/*application:Shop,controller:Api::V1::Books,action:index,line:/srv/app/books.rb:5:in `index'*/", "/srv/app/books.rb:5 (Api::V1::Books#index)"),
            ("/* job: SyncBooks */", "SyncBooks"),
            ("/*route='/books/[id]',file='app/(shop)/books/[id]/route.ts'*/", "app/(shop)/books/[id]/route.ts (/books/[id])"),
        ] {
            for sql in [format!("SELECT 1 {comment}"), format!("{comment} SELECT 1;"), format!("SELECT/* x */1 {comment};")] {
                assert_eq!(label(&sql).as_deref(), Some(want), "{sql}");
            }
        }
    }

    #[test]
    fn tags_are_kept_apart() {
        let (_, origin) = split_comments("SELECT 1 /*framework='fastapi',file='a.py',line='7',user='bob'*/").unwrap();
        let origin = origin.unwrap();
        let tags: Vec<_> = origin.tags().iter().map(|(k, v)| (*k, v.as_str())).collect();
        assert_eq!(tags, [("file", "a.py"), ("framework", "fastapi"), ("line", "7")]);
    }

    #[test]
    fn nothing_but_code_locations_gets_through() {
        for comment in [
            "just a note",
            "bob@example.com:42",
            "password: hunter2",
            "user_id='42',email='bob%40example.com',token='sk_live_abc'",
            "controller='bob@example.com'",
            "controller='4111111111111111'",
            "action='PLANTED0secret1token2'",
            "action='x','; DROP TABLE users'",
            "file='bob@example.com'",
            "file='notes about bob.txt'",
            "action='<script>alert(1)</script>'",
            "action='`rm`'",
            "route='/reset|token=abc'",
            "framework='django',db_driver='psycopg'",
            "+ IndexScan(books) controller='books'",
            "",
            "=',:'",
            "line='0'",
            "file='%FF%FE.py'",
        ] {
            let got = label(&format!("SELECT 1 /*{comment}*/"));
            assert!(got.is_none() || got.as_deref() == Some("x"), "{comment} -> {got:?}");
        }
        assert_eq!(label(&format!("SELECT 1 /*{}action='a'*/", "x".repeat(3000))), None);
    }

    #[test]
    fn values_in_urls_and_home_directories_are_masked() {
        for (comment, want) in [
            ("route='/users/1234/reset?token=abc&email=bob'", "/users/:id/reset"),
            ("route='/u/bob@example.com/550e8400-e29b-41d4-a716-446655440000'", "/u/:id/:id"),
            ("route='/invite/aB3dE5gH7jK9mN1pQ3'", "/invite/:id"),
            ("/Users/bob/shop/app/books.py:3", "shop/app/books.py:3"),
            ("file='/home/runner/work/books.py'", "work/books.py"),
        ] {
            assert_eq!(label(&format!("SELECT 1 /*{comment}*/")).as_deref(), Some(want));
        }
    }

    #[test]
    fn long_values_are_cut() {
        let deep = format!("{}books.py:42", "very_long_directory/".repeat(20));
        let got = label(&format!("SELECT 1 /*{deep}*/")).unwrap();
        assert!(got.len() < 140 && got.starts_with(".../") && got.ends_with("/books.py:42"), "{got}");
        assert_eq!(label(&format!("SELECT 1 /*action='{}'*/", "a".repeat(500))).unwrap().len(), 83);
    }

    #[test]
    fn sql_reads_as_if_the_comment_was_never_there() {
        for (sql, want) in [
            ("SELECT 1 /* a */", "SELECT 1"),
            ("/* a */ SELECT 1", "SELECT 1"),
            ("SELECT/* a */1", "SELECT 1"),
            ("SELECT a /* b */ , c -- d\nFROM t; -- e", "SELECT a , c FROM t;"),
            ("SELECT 1 /* a */;", "SELECT 1;"),
            ("SELECT /* a /* nested */ b */ 1", "SELECT 1"),
            ("SELECT '/* no */', \"-- no\", $$ -- no $$ /* yes */", "SELECT '/* no */', \"-- no\", $$ -- no $$"),
            ("SELECT E'\\'/* no */' /* yes */", "SELECT E'\\'/* no */'"),
            ("SELECT 'Müller ✅' /* é */ , a$b$c", "SELECT 'Müller ✅' , a$b$c"),
            ("SELECT 1 /* open", "SELECT 1"),
        ] {
            assert_eq!(split_comments(sql).unwrap().0, want, "{sql}");
        }
        for sql in ["SELECT 1", "SELECT '/* x */ -- y'", "SELECT 5 - -3", "", "/", "-"] {
            assert_eq!(split_comments(sql), None, "{sql}");
        }
    }

    #[test]
    fn baselines_and_labels_are_the_same_with_and_without_comments() {
        use crate::{redact::redact_sql, shape::sql_shape};
        for (sql, commented) in [
            ("SELECT * FROM t WHERE a = 1", "SELECT * FROM t WHERE a = 1 /*controller='x'*/"),
            ("SELECT * FROM t WHERE a = 1;", "/* a.py:3 */ SELECT * FROM t -- x\n WHERE a = 1 /*x*/;"),
            ("SELECT 'it''s' , \"A\" FROM t", "SELECT 'it''s'/*x*/, \"A\"/**/FROM t"),
        ] {
            let clean = split_comments(commented).unwrap().0;
            assert_eq!(sql_shape(&clean), sql_shape(sql));
            // What v1.2.0 wrote for the same commented SQL.
            assert_eq!(sql_shape(&clean), sql_shape(commented));
            assert!(!redact_sql(&clean).contains("/*"));
        }
    }

    #[test]
    fn the_most_common_call_site_wins() {
        let origin = |file: &str| split_comments(&format!("SELECT 1 /*{file}:1*/")).unwrap().1;
        let mut tally = OriginTally::default();
        for file in ["b.py", "c.py", "a.py", "c.py", "b.py"] {
            tally.add(origin(file).as_ref());
        }
        tally.add(None);
        assert_eq!(tally.most_common().unwrap().label(), "b.py:1");
        for i in 0..1000 {
            tally.add(origin(&format!("x{i}.py")).as_ref());
        }
        assert_eq!(tally.0.len(), MAX_TALLIED);
    }
}
