//! Which PostgreSQL server `ci-gate` forwards to.
//!
//! A wrong guess would run the tests against another database and still report a pass, so anything
//! that does not name exactly one server is an error. Nothing here may show a user name, password
//! or parameter of `DATABASE_URL`: the reasons are fixed texts, and only hosts and ports are shown.

use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, lookup_host};

pub const DEFAULT_UPSTREAM: &str = "127.0.0.1:5432";
const DEFAULT_PORT: u16 = 5432;
/// The URL schemes that Python, Ruby, Node and Go projects use for PostgreSQL, before any `+driver`.
const SCHEMES: [&str; 5] = ["postgres", "postgresql", "postgis", "pgsql", "psql"];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

const SOCKET: &str = "uses a Unix socket, and Rowtrap only connects over TCP";
const SEVERAL: &str = "names more than one server";
const BAD_HOST: &str = "has a host that Rowtrap cannot read";
const BAD_PORT: &str = "has a port that Rowtrap cannot read";
const ASK: &str = "Pass --upstream host:port with the server your tests should use.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: u16,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl Target {
    fn same_as(&self, other: &Self) -> bool {
        self.port == other.port && same_host(&self.host, &other.host)
    }
}

/// `localhost` can be either loopback address, but those two can be different servers.
fn same_host(a: &str, b: &str) -> bool {
    let local = |name: &str, address: &str| name.eq_ignore_ascii_case("localhost") && matches!(address, "127.0.0.1" | "::1");
    a.eq_ignore_ascii_case(b) || local(a, b) || local(b, a)
}

/// The settings that can name a server. Empty ones count as not set.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub database_url: Option<String>,
    pub pghost: Option<String>,
    pub pgport: Option<String>,
}

impl Settings {
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| match std::env::var(name) {
            Ok(v) => Ok(Some(v.trim().to_owned()).filter(|v| !v.is_empty())),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8. {ASK}")),
        };
        Ok(Self {
            database_url: var("DATABASE_URL")?,
            pghost: var("PGHOST")?,
            pgport: var("PGPORT")?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Upstream {
    /// `host:port`
    pub address: String,
    pub source: &'static str,
    pub note: Option<String>,
}

/// `--upstream`, else `DATABASE_URL`, else `PGHOST` and `PGPORT`, else the default.
pub fn resolve(explicit: Option<&str>, settings: &Settings) -> Result<Upstream, String> {
    if let Some(address) = explicit {
        if address.contains('@') || address.contains("://") {
            return Err("--upstream takes only host:port, not a connection string.".to_owned());
        }
        let target = settings.database_url.as_deref().and_then(|url| {
            let named = Named::read(url).ok()?;
            Some(Target { host: named.host?, port: named.port.unwrap_or(DEFAULT_PORT) })
        });
        let mut own = Named::default();
        let own = own.add_address(address).ok().and(own.host.zip(own.port)).map(|(host, port)| Target { host, port });
        return Ok(Upstream {
            address: address.to_owned(),
            source: "--upstream",
            note: target
                .filter(|t| own.as_ref().is_none_or(|o| !o.same_as(t)))
                .map(|t| format!("--upstream {address} overrides DATABASE_URL, which points to {t}")),
        });
    }

    let mut from_env = Named::default();
    let pghost = settings.pghost.as_deref().map(|h| from_env.add_host(h)).transpose();
    let pgport = settings.pgport.as_deref().map(|p| from_env.add_port(p)).transpose();

    let Some(url) = settings.database_url.as_deref() else {
        pghost.map_err(|why| format!("PGHOST {why}. {ASK}"))?;
        pgport.map_err(|why| format!("PGPORT {why}. {ASK}"))?;
        let source = match (&from_env.host, from_env.port) {
            (Some(_), Some(_)) => "from PGHOST and PGPORT",
            (Some(_), None) => "from PGHOST",
            (None, Some(_)) => "from PGPORT",
            (None, None) => "default: --upstream, DATABASE_URL, PGHOST and PGPORT are not set",
        };
        let target = Target {
            host: from_env.host.unwrap_or_else(|| "127.0.0.1".to_owned()),
            port: from_env.port.unwrap_or(DEFAULT_PORT),
        };
        return Ok(Upstream { address: target.to_string(), source, note: None });
    };

    let named = Named::read(url).map_err(|why| format!("DATABASE_URL {why}. {ASK}"))?;
    let Some(host) = named.host else {
        // Clients fill in the missing host from PGHOST, and use a socket without it.
        pghost.map_err(|why| format!("DATABASE_URL names no host, and PGHOST {why}. {ASK}"))?;
        pgport.map_err(|why| format!("PGPORT {why}. {ASK}"))?;
        let Some(host) = from_env.host else {
            return Err(format!("DATABASE_URL names no host, and PGHOST is not set. {ASK}"));
        };
        if let (Some(url), Some(env)) = (named.port, from_env.port)
            && url != env
        {
            return Err(format!("DATABASE_URL has port {url}, but PGPORT is {env}. {ASK}"));
        }
        let port = named.port.or(from_env.port).unwrap_or(DEFAULT_PORT);
        return Ok(Upstream {
            address: Target { host, port }.to_string(),
            source: "from PGHOST, because DATABASE_URL names no host",
            note: None,
        });
    };
    let target = Target { host, port: named.port.unwrap_or(DEFAULT_PORT) };
    let conflict = |name: &str, found: &str| Err(format!("DATABASE_URL points to {target}, but {name} {found}. {ASK}"));
    match (pghost, from_env.host) {
        (Err(why), _) => return conflict("PGHOST", why),
        (_, Some(h)) if !same_host(&h, &target.host) => return conflict("PGHOST", &format!("is {h}")),
        _ => {}
    }
    match (pgport, from_env.port) {
        (Err(why), _) => return conflict("PGPORT", why),
        (_, Some(p)) if p != target.port => return conflict("PGPORT", &format!("is {p}")),
        _ => {}
    }
    Ok(Upstream { address: target.to_string(), source: "from DATABASE_URL", note: None })
}

/// The server that a setting names, as far as it does.
#[derive(Debug, Default, PartialEq, Eq)]
struct Named {
    host: Option<String>,
    port: Option<u16>,
}

impl Named {
    /// A URL, or libpq's `key=value` form.
    fn read(text: &str) -> Result<Self, &'static str> {
        let text = text.trim();
        let mut named = Self::default();
        let Some((scheme, rest)) = text.split_once("://") else {
            for (key, value) in read_pairs(text).ok_or("is not a PostgreSQL connection string")? {
                named.add_option(&key, &value)?;
            }
            return Ok(named);
        };
        let scheme = scheme.to_ascii_lowercase();
        let scheme = scheme.strip_prefix("jdbc:").unwrap_or(&scheme);
        if !SCHEMES.contains(&scheme.split('+').next().unwrap_or_default()) {
            return Err("is not a PostgreSQL URL");
        }
        let (authority, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        // The password goes on after the `/` or `?`, so what looks like the host is a part of it.
        if tail.contains('@') {
            return Err("has a special character in it that is not percent-encoded");
        }
        named.add_address(authority.rsplit_once('@').map_or(authority, |(_, address)| address))?;
        let query = tail.split_once('?').map_or("", |(_, query)| query);
        for pair in query.split('#').next().unwrap_or_default().split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            named.add_option(key, &percent_decode(value).ok_or(BAD_HOST)?)?;
        }
        Ok(named)
    }

    fn add_option(&mut self, key: &str, value: &str) -> Result<(), &'static str> {
        match key {
            "host" | "hostaddr" => self.add_host(value),
            "port" => self.add_port(value),
            "service" => Err("takes its server from a service file"),
            _ => Ok(()),
        }
    }

    /// `host`, `host:port`, `[ipv6]:port`, `:port` or nothing.
    fn add_address(&mut self, address: &str) -> Result<(), &'static str> {
        if address.contains(',') {
            return Err(SEVERAL);
        }
        let (host, port) = match address.strip_prefix('[') {
            Some(rest) => {
                let (host, after) = rest.split_once(']').ok_or(BAD_HOST)?;
                if !host.contains(':') || !(after.is_empty() || after.starts_with(':')) {
                    return Err(BAD_HOST);
                }
                (host, after.trim_start_matches(':'))
            }
            None => {
                let (host, port) = address.rsplit_once(':').unwrap_or((address, ""));
                if host.contains(':') {
                    return Err(BAD_HOST);
                }
                (host, port)
            }
        };
        self.add_host(&percent_decode(host).ok_or(BAD_HOST)?)?;
        self.add_port(port)
    }

    fn add_host(&mut self, host: &str) -> Result<(), &'static str> {
        if host.is_empty() {
            return Ok(());
        }
        if host.contains(',') {
            return Err(SEVERAL);
        }
        if host.starts_with('/') {
            return Err(SOCKET);
        }
        let is_name = host.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
        if !is_name && host.parse::<Ipv6Addr>().is_err() {
            return Err(BAD_HOST);
        }
        if self.host.as_ref().is_some_and(|h| !same_host(h, host)) {
            return Err(SEVERAL);
        }
        self.host.get_or_insert_with(|| host.to_owned());
        Ok(())
    }

    fn add_port(&mut self, port: &str) -> Result<(), &'static str> {
        if port.is_empty() {
            return Ok(());
        }
        if port.contains(',') {
            return Err(SEVERAL);
        }
        let port = port.parse().ok().filter(|p| *p > 0).ok_or(BAD_PORT)?;
        if self.port.is_some_and(|p| p != port) {
            return Err(SEVERAL);
        }
        self.port = Some(port);
        Ok(())
    }
}

fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::with_capacity(text.len());
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            let digit = |b: Option<u8>| (b? as char).to_digit(16);
            u8::try_from(digit(bytes.next())? * 16 + digit(bytes.next())?).ok()?
        } else {
            b
        });
    }
    String::from_utf8(out).ok()
}

/// `key = value` pairs as libpq reads them: values may be quoted, and `\` escapes a character.
fn read_pairs(text: &str) -> Option<Vec<(String, String)>> {
    let mut rest = text.chars().peekable();
    let mut pairs = Vec::new();
    loop {
        while rest.next_if(|c| c.is_whitespace()).is_some() {}
        if rest.peek().is_none() {
            return Some(pairs);
        }
        let mut key = String::new();
        while let Some(c) = rest.next_if(|c| *c != '=' && !c.is_whitespace()) {
            key.push(c);
        }
        while rest.next_if(|c| c.is_whitespace()).is_some() {}
        rest.next_if_eq(&'=')?;
        while rest.next_if(|c| c.is_whitespace()).is_some() {}
        let quoted = rest.next_if_eq(&'\'').is_some();
        let mut value = String::new();
        loop {
            match rest.next() {
                Some('\'') if quoted => break,
                None if quoted => return None,
                None => break,
                Some(c) if !quoted && c.is_whitespace() => break,
                Some('\\') => value.extend(rest.next()),
                Some(c) => value.push(c),
            }
        }
        pairs.push((key, value));
    }
}

/// The address to forward to. A name like `localhost` can have several, and clients use the first
/// that answers.
pub async fn reachable(address: &str) -> Result<SocketAddr, String> {
    let found: Vec<SocketAddr> = lookup_host(address)
        .await
        .map_err(|e| format!("could not resolve upstream address '{address}': {e}"))?
        .collect();
    if found.len() > 1 {
        for candidate in &found {
            if matches!(tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(candidate)).await, Ok(Ok(_))) {
                return Ok(*candidate);
            }
        }
    }
    found
        .iter()
        .find(|a| a.is_ipv4())
        .or(found.first())
        .copied()
        .ok_or_else(|| format!("could not resolve upstream address '{address}'"))
}

/// The test command as it may be shown: a shell puts the value of `$DATABASE_URL` in it.
pub fn redact_command(command: &[String], database_url: Option<&str>) -> Vec<String> {
    command
        .iter()
        .map(|arg| {
            let arg = match database_url {
                Some(url) => arg.replace(url, "$DATABASE_URL"),
                None => arg.clone(),
            };
            hide_url_secrets(&arg)
        })
        .collect()
}

/// Hides the credentials and parameters of every URL that has credentials.
fn hide_url_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        out.push_str(before);
        let end = after.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'')).unwrap_or(after.len());
        let (url, next) = after.split_at(end);
        match url.rsplit_once('@') {
            Some((_, address)) => {
                out.push_str("***@");
                let (address, query) = address.split_once('?').map_or((address, false), |(a, _)| (a, true));
                out.push_str(address);
                if query {
                    out.push_str("?***");
                }
            }
            None => out.push_str(url),
        }
        rest = next;
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `url`, `PGHOST` and `PGPORT`; an empty text is not set.
    fn settings(url: &str, pghost: &str, pgport: &str) -> Settings {
        let set = |v: &str| Some(v.to_owned()).filter(|v| !v.is_empty());
        Settings { database_url: set(url), pghost: set(pghost), pgport: set(pgport) }
    }

    fn address(url: &str, pghost: &str, pgport: &str) -> String {
        resolve(None, &settings(url, pghost, pgport)).unwrap_or_else(|e| panic!("{url}: {e}")).address
    }

    fn refusal(url: &str, pghost: &str, pgport: &str) -> String {
        let e = resolve(None, &settings(url, pghost, pgport)).expect_err(url);
        assert!(e.contains("--upstream host:port"), "{e}");
        e
    }

    #[test]
    fn database_url_names_the_server() {
        for (url, expected) in [
            ("postgresql://postgres@127.0.0.1:55432/postgres", "127.0.0.1:55432"),
            ("postgres://db.internal/app", "db.internal:5432"),
            ("postgres://db.internal:6000", "db.internal:6000"),
            ("postgresql://u:p@[::1]:55432/app", "[::1]:55432"),
            ("postgresql://[2001:db8::7]/app", "[2001:db8::7]:5432"),
            ("postgresql://app%40corp:p%40ss%3A%2F%3F%23@db:55432/app?sslmode=disable", "db:55432"),
            ("postgresql://u:p@ss@db:55432/app", "db:55432"),
            ("postgresql+psycopg://u@db:55432/app", "db:55432"),
            ("jdbc:postgresql://db:55432/app?user=u&password=p", "db:55432"),
            ("POSTGRES://db:55432/app", "db:55432"),
            ("postgresql://u@/app?host=db&port=55432", "db:55432"),
            ("host=db port=55432 user=app password='a b' dbname=shop", "db:55432"),
            ("host = 'db' dbname=shop", "db:5432"),
        ] {
            assert_eq!(address(url, "", ""), expected, "{url}");
        }
        assert_eq!(resolve(None, &settings("postgres://db/a", "", "")).unwrap().source, "from DATABASE_URL");
    }

    #[test]
    fn pghost_and_pgport_come_next() {
        assert_eq!(address("", "db", "55432"), "db:55432");
        assert_eq!(address("", "db", ""), "db:5432");
        assert_eq!(address("", "", "55432"), "127.0.0.1:55432");
        assert_eq!(address("", "::1", "55432"), "[::1]:55432");
        assert_eq!(address("", "", ""), DEFAULT_UPSTREAM);
        let source = |h, p| resolve(None, &settings("", h, p)).unwrap().source;
        assert_eq!(source("db", "1"), "from PGHOST and PGPORT");
        assert_eq!(source("", "1"), "from PGPORT");
        assert!(source("", "").starts_with("default"));
    }

    #[test]
    fn a_url_without_a_host_needs_pghost() {
        assert_eq!(address("postgresql:///app", "db", "55432"), "db:55432");
        assert_eq!(address("postgresql://u@:55432/app", "db", ""), "db:55432");
        assert_eq!(address("dbname=app", "db", ""), "db:5432");
        for (url, pghost, pgport) in [
            ("postgresql:///app", "", ""),
            ("postgresql:///app", "", "55432"),
            ("postgresql://u@:55432/app", "", ""),
            ("dbname=app", "", ""),
            ("postgresql:///app", "/var/run/postgresql", ""),
            ("postgresql://:55432/app", "db", "55433"),
        ] {
            refusal(url, pghost, pgport);
        }
    }

    #[test]
    fn unclear_targets_are_refused() {
        for (url, reason) in [
            ("postgresql:///app?host=/var/run/postgresql", SOCKET),
            ("postgresql://%2Fvar%2Frun%2Fpostgresql/app", SOCKET),
            ("host=/var/run/postgresql dbname=app", SOCKET),
            ("postgresql://h1:5432,h2:5432/app", SEVERAL),
            ("postgresql://h1/app?host=h2", SEVERAL),
            ("host=h1,h2 dbname=app", SEVERAL),
            ("postgresql://h1:1/app?port=2", SEVERAL),
            ("postgresql://db:port/app", BAD_PORT),
            ("postgresql://db:0/app", BAD_PORT),
            ("postgresql://db:70000/app", BAD_PORT),
            ("postgresql://::1:5432/app", BAD_HOST),
            ("postgresql://[::1/app", BAD_HOST),
            ("postgresql://d%zzb/app", BAD_HOST),
            ("service=mydb", "service file"),
            ("mysql://db:3306/app", "is not a PostgreSQL URL"),
            ("sqlite:///db.sqlite3", "is not a PostgreSQL URL"),
            ("app_test", "is not a PostgreSQL connection string"),
            ("postgresql://u:5432/word@db/app", "percent-encoded"),
        ] {
            assert!(refusal(url, "", "").contains(reason), "{url}");
        }
        refusal("", "/var/run/postgresql", "");
        refusal("", "h1,h2", "");
        refusal("", "db", "1,2");
    }

    #[test]
    fn disagreeing_settings_are_refused() {
        let url = "postgresql://u@127.0.0.1:55432/app";
        assert_eq!(address(url, "127.0.0.1", "55432"), "127.0.0.1:55432");
        assert_eq!(address(url, "localhost", ""), "127.0.0.1:55432");
        assert!(refusal(url, "", "5432").contains("points to 127.0.0.1:55432, but PGPORT is 5432"));
        assert!(refusal(url, "db", "").contains("but PGHOST is db"));
        refusal(url, "::1", "");
        refusal(url, "/tmp", "");
        refusal(url, "", "x");
        // libpq would use PGPORT here, and others 5432.
        refusal("postgresql://u@127.0.0.1/app", "", "55432");
    }

    #[test]
    fn upstream_wins_and_says_so() {
        let with = |up: &str, url: &str| resolve(Some(up), &settings(url, "other", "1")).unwrap();
        let won = with("db:6000", "postgresql://u:hunter2@127.0.0.1:55432/app?x=hunter2");
        assert_eq!((won.address.as_str(), won.source), ("db:6000", "--upstream"));
        assert_eq!(won.note.as_deref(), Some("--upstream db:6000 overrides DATABASE_URL, which points to 127.0.0.1:55432"));
        assert_eq!(with("127.0.0.1:5432", "postgresql://localhost/app").note, None);
        for url in ["", "postgresql:///app?host=/tmp", "h1,h2"] {
            assert_eq!(with("db:6000", url).note, None, "{url}");
        }
        let e = resolve(Some("postgresql://u:hunter2@db/app"), &Settings::default()).unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
    }

    #[test]
    fn messages_hold_no_secrets() {
        for (url, pgport) in [
            ("postgresql://hunter1:hunter2@db:55432/app?k=hunter3", "1"),
            ("postgresql://hunter1:hunter2@h1,h2/app?k=hunter3", ""),
            ("postgresql://hunter1:hunter2@/app?host=/tmp/hunter3", ""),
            ("postgresql://hunter1:hun/ter2@db/app", ""),
            ("postgresql://hunter1:hunter2", ""),
            ("mysql://hunter1:hunter2@db/app", ""),
            ("user=hunter1 password=hunter2 host=/tmp/hunter3", ""),
            ("user=hunter1 password='hunter2", ""),
        ] {
            let e = refusal(url, "", pgport);
            assert!(!e.contains("hunter") && !e.contains("ter2"), "{e}");
        }
    }

    #[test]
    fn commands_are_shown_without_secrets() {
        let url = "postgresql://u:hunter2@db/app?k=hunter3";
        let command: Vec<String> = [
            "psql",
            url,
            "--db=postgres://u:hunter2@db:1/app?k=hunter3",
            "A=postgres://u:hunter2@h/a B='redis://:hunter2@r/0' run",
            "https://example.test/?q=1",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            redact_command(&command, Some(url)),
            [
                "psql",
                "$DATABASE_URL",
                "--db=postgres://***@db:1/app?***",
                "A=postgres://***@h/a B='redis://***@r/0' run",
                "https://example.test/?q=1",
            ]
        );
        assert_eq!(redact_command(&command, None)[1], "postgresql://***@db/app?***");
        assert_eq!(redact_command(&["host=db password=hunter2".to_owned()], Some("host=db password=hunter2")), ["$DATABASE_URL"]);
    }

    #[tokio::test]
    async fn the_address_that_answers_is_used() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let expected = server.local_addr().unwrap();
        assert_eq!(reachable(&format!("localhost:{}", expected.port())).await.unwrap(), expected);
        assert!(reachable("no port").await.is_err());
    }
}
