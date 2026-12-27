//! Indicators of compromise: values a defender can search for or block.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IocKind {
    Url,
    Domain,
    Ipv4,
    File,
    Registry,
    Mutex,
}

impl IocKind {
    pub fn label(self) -> &'static str {
        match self {
            IocKind::Url => "url",
            IocKind::Domain => "domain",
            IocKind::Ipv4 => "ipv4",
            IocKind::File => "file",
            IocKind::Registry => "registry",
            IocKind::Mutex => "mutex",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Ioc {
    pub kind: IocKind,
    pub value: String,
    /// Safe to paste in a ticket or chat: not clickable.
    pub defanged: String,
    pub offset: usize,
    /// How it was hidden ("xor 0x2a"), or `None` if in plain sight.
    pub hidden: Option<String>,
}

/// A piece of text to search, wherever it came from.
pub struct Text<'a> {
    pub text: &'a str,
    pub offset: usize,
    /// Bytes per character in the file (2 for UTF-16).
    pub step: usize,
    pub hidden: Option<&'a str>,
}

static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?|ftp)://[^\s"'<>\\^`{}|]+"#).unwrap());
static IP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?$").unwrap());
static MUTEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:Global|Local)\\[\w.{}-]{4,}$").unwrap());

/// Hosts found in ordinary software: certificate, schema and vendor URLs.
/// Listing them as indicators would bury the real ones.
const COMMON_HOSTS: &[&str] = &[
    "adobe.com",
    "apache.org",
    "comodoca.com",
    "digicert.com",
    "entrust.net",
    "globalsign.com",
    "globalsign.net",
    "gnu.org",
    "lencr.org",
    "letsencrypt.org",
    "microsoft.com",
    "mozilla.org",
    "openssl.org",
    "openxmlformats.org",
    "purl.org",
    "python.org",
    "rust-lang.org",
    "sectigo.com",
    "symantec.com",
    "symcb.com",
    "symcd.com",
    "thawte.com",
    "usertrust.com",
    "verisign.com",
    "w3.org",
    "windows.com",
    "windows.net",
    "xmlsoap.org",
];

pub fn extract(texts: &[Text]) -> Vec<Ioc> {
    let mut out = Collector::default();

    for t in texts {
        for m in URL.find_iter(t.text) {
            let url = m.as_str().trim_end_matches(['.', ',', ';', ':', ')', ']']);
            let Some(host) = host_of(url) else { continue };
            let offset = t.offset + m.start() * t.step;
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                if is_meaningful(ip) {
                    out.push(IocKind::Url, url, offset, t.hidden);
                    out.push(IocKind::Ipv4, host, offset, t.hidden);
                }
            } else if is_domain(host) && !is_common(host) {
                out.push(IocKind::Url, url, offset, t.hidden);
                out.push(IocKind::Domain, host, offset, t.hidden);
            }
        }

        // Bare addresses only count when they are the whole string. Inside
        // longer text, version numbers and certificate OIDs look the same.
        if let Some(c) = IP.captures(t.text.trim()) {
            if c[1].parse().is_ok_and(is_meaningful) {
                out.push(IocKind::Ipv4, &c[1], t.offset, t.hidden);
            }
        }
        if MUTEX.is_match(t.text) {
            out.push(IocKind::Mutex, t.text, t.offset, t.hidden);
        }
    }
    out.iocs
}

#[derive(Default)]
struct Collector {
    seen: HashSet<(IocKind, String)>,
    iocs: Vec<Ioc>,
}

impl Collector {
    fn push(&mut self, kind: IocKind, value: &str, offset: usize, hidden: Option<&str>) {
        if self.seen.insert((kind, value.to_string())) {
            self.iocs.push(new(kind, value, offset, hidden));
        }
    }
}

pub fn new(kind: IocKind, value: &str, offset: usize, hidden: Option<&str>) -> Ioc {
    Ioc {
        kind,
        value: value.to_string(),
        defanged: defang(kind, value),
        offset,
        hidden: hidden.map(str::to_string),
    }
}

fn defang(kind: IocKind, value: &str) -> String {
    match kind {
        IocKind::Url => {
            let Some(host) = host_of(value) else {
                return value.to_string();
            };
            let start = host.as_ptr() as usize - value.as_ptr() as usize;
            let scheme = value[..start].to_ascii_lowercase().replacen("tt", "xx", 1);
            format!("{scheme}{}{}", host.replace('.', "[.]"), &value[start + host.len()..])
        }
        IocKind::Domain | IocKind::Ipv4 => value.replace('.', "[.]"),
        _ => value.to_string(),
    }
}

/// Host part of a URL, without credentials or port.
pub fn host_of(url: &str) -> Option<&str> {
    let rest = &url[url.find("://")? + 3..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host = authority.rsplit('@').next()?;
    let host = host.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

fn is_domain(host: &str) -> bool {
    host.contains('.')
        && !host.starts_with('.')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && host.rsplit('.').next().is_some_and(|tld| {
            tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) || tld.starts_with("xn--")
        })
}

fn is_common(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    COMMON_HOSTS.iter().any(|c| host == *c || host.strip_suffix(c).is_some_and(|rest| rest.ends_with('.')))
}

/// Rejects placeholders, masks, version numbers and certificate OIDs.
fn is_meaningful(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let zeros = o.iter().filter(|x| **x == 0).count();
    let looks_like_oid = o[0] <= 2 && (o[0] != 1 || matches!(o[1], 2 | 3));
    !ip.is_loopback() && zeros < 2 && o[0] < 224 && !looks_like_oid
}

/// Reachable over the internet, so worth flagging. The RFC 5737 documentation
/// ranges count on purpose: the testbed uses them in place of real hosts.
pub fn is_public(ip: Ipv4Addr) -> bool {
    !(ip.is_private() || ip.is_link_local() || ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str) -> Vec<String> {
        extract(&[Text { text, offset: 0, step: 1, hidden: None }]).into_iter().map(|i| i.defanged).collect()
    }

    #[test]
    fn finds_urls_inside_sentences() {
        assert_eq!(
            values("retry against http://198.51.100.24/gate.php."),
            ["hxxp://198[.]51[.]100[.]24/gate.php", "198[.]51[.]100[.]24"]
        );
        assert_eq!(
            values("https://user:pw@evil.example.net:8443/a?b=c.d"),
            ["hxxps://user:pw@evil[.]example[.]net:8443/a?b=c.d", "evil[.]example[.]net"]
        );
    }

    #[test]
    fn ignores_lookalikes() {
        for text in [
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.0", // placeholders
            "4.0.0.0",
            "Version=6.1.7.2 build", // versions
            "2.5.29.15",
            "1.3.6.1", // certificate OIDs
            "http://%s/x",
            "http://localhost/", // templates
            "http://www.w3.org/2001/XMLSchema",
            "http://crl.microsoft.com/x.crl",
        ] {
            assert!(values(text).is_empty(), "{text}: {:?}", values(text));
        }
    }

    #[test]
    fn a_common_host_must_match_on_a_label_boundary() {
        assert_eq!(values("http://notmicrosoft.com/")[1], "notmicrosoft[.]com");
        assert_eq!(values("http://microsoft.com.evil.io/")[1], "microsoft[.]com[.]evil[.]io");
    }

    #[test]
    fn recognises_named_mutexes() {
        assert_eq!(values("Global\\svc_update_2f8a"), ["Global\\svc_update_2f8a"]);
    }
}
