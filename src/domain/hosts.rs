use std::collections::BTreeSet;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::host::{Hostname, ManagedHosts};

pub const BEGIN_MARKER: &[u8] = b"# BEGIN agy-local managed block";
pub const END_MARKER: &[u8] = b"# END agy-local managed block";
pub const DISABLED_PREFIX: &[u8] = b"#agy-local-disabled# ";
pub const LEGACY_HOSTS_IP: &str = "192.168.31.22";
pub const LOOPBACK_ADDRESSES: [&str; 2] = ["127.0.0.1", "::1"];

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostsLine(Vec<u8>);

impl HostsLine {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn display(&self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}

impl fmt::Debug for HostsLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostsLine({:?})", self.display())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum LineRepr {
    Text(String),
    Bytes { base64: String },
}

impl Serialize for HostsLine {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => LineRepr::Text(text.to_owned()),
            Err(_) => LineRepr::Bytes {
                base64: STANDARD.encode(&self.0),
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HostsLine {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match LineRepr::deserialize(deserializer)? {
            LineRepr::Text(text) => Ok(Self(text.into_bytes())),
            LineRepr::Bytes { base64 } => STANDARD
                .decode(base64)
                .map(Self)
                .map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsView {
    pub block: Option<ManagedHosts>,
    pub disabled: BTreeSet<HostsLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing_newline: Option<bool>,
}

impl HostsView {
    pub fn released() -> Self {
        Self::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorruptKind {
    NestedBegin,
    UnmatchedEnd,
    Unterminated,
    DuplicateBlock,
}

impl fmt::Display for CorruptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CorruptKind::NestedBegin => "nested BEGIN marker",
            CorruptKind::UnmatchedEnd => "END marker without BEGIN",
            CorruptKind::Unterminated => "BEGIN marker without END",
            CorruptKind::DuplicateBlock => "second managed block",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictKind {
    SingleHost,
    MultiHost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub line: usize,
    pub text: HostsLine,
    pub kind: ConflictKind,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HostsError {
    #[error("/etc/hosts line {line}: {kind}; refusing to modify")]
    Corrupt { line: usize, kind: CorruptKind },
    #[error("/etc/hosts has conflicting entries for managed hosts: {}", describe(.0))]
    Conflicts(Vec<Conflict>),
}

fn describe(conflicts: &[Conflict]) -> String {
    conflicts
        .iter()
        .map(|c| {
            let hint = match c.kind {
                ConflictKind::SingleHost => "pass --disable-conflicting-hosts to disable it",
                ConflictKind::MultiHost => "split this line by hand",
            };
            format!("line {} {:?} ({hint})", c.line, c.text.display())
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    BlockBegin,
    BlockBody,
    BlockEnd,
    Disabled,
    Plain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Line {
    raw: Vec<u8>,
    kind: Kind,
}

impl Line {
    fn content(&self) -> &[u8] {
        self.raw.strip_suffix(b"\r").unwrap_or(&self.raw)
    }

    fn disabled_inner(&self) -> &[u8] {
        &self.content()[DISABLED_PREFIX.len()..]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostsDocument {
    original: Vec<u8>,
    lines: Vec<Line>,
    trailing_newline: bool,
    crlf: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Unrelated,
    Legacy,
    Single,
    Multi,
}

impl HostsDocument {
    pub fn parse(bytes: &[u8]) -> Result<Self, HostsError> {
        let trailing_newline = bytes.ends_with(b"\n");
        let body = if trailing_newline {
            &bytes[..bytes.len() - 1]
        } else {
            bytes
        };
        let raws: Vec<&[u8]> = if bytes.is_empty() {
            Vec::new()
        } else {
            body.split(|b| *b == b'\n').collect()
        };
        let mut lines = Vec::with_capacity(raws.len());
        let mut open: Option<usize> = None;
        let mut seen_block = false;
        for (index, raw) in raws.iter().enumerate() {
            let number = index + 1;
            let trimmed = raw.trim_ascii();
            let kind = if trimmed == BEGIN_MARKER {
                if open.is_some() {
                    return Err(HostsError::Corrupt {
                        line: number,
                        kind: CorruptKind::NestedBegin,
                    });
                }
                if seen_block {
                    return Err(HostsError::Corrupt {
                        line: number,
                        kind: CorruptKind::DuplicateBlock,
                    });
                }
                open = Some(number);
                Kind::BlockBegin
            } else if trimmed == END_MARKER {
                if open.take().is_none() {
                    return Err(HostsError::Corrupt {
                        line: number,
                        kind: CorruptKind::UnmatchedEnd,
                    });
                }
                seen_block = true;
                Kind::BlockEnd
            } else if open.is_some() {
                Kind::BlockBody
            } else if raw.starts_with(DISABLED_PREFIX) {
                Kind::Disabled
            } else {
                Kind::Plain
            };
            lines.push(Line {
                raw: raw.to_vec(),
                kind,
            });
        }
        if let Some(line) = open {
            return Err(HostsError::Corrupt {
                line,
                kind: CorruptKind::Unterminated,
            });
        }
        let crlf_count = lines.iter().filter(|l| l.raw.ends_with(b"\r")).count();
        Ok(Self {
            original: bytes.to_vec(),
            crlf: crlf_count > 0 && crlf_count * 2 >= lines.len(),
            lines,
            trailing_newline,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.original
    }

    pub fn view(&self) -> HostsView {
        let mut order: Vec<Hostname> = Vec::new();
        let mut families: Vec<[bool; 2]> = Vec::new();
        for line in self.lines.iter().filter(|l| l.kind == Kind::BlockBody) {
            let fields = fields(line.content());
            let Some(family) = fields
                .first()
                .and_then(|address| LOOPBACK_ADDRESSES.iter().position(|a| *address == a.as_bytes()))
            else {
                continue;
            };
            for name in fields.iter().skip(1) {
                let Some(host) = std::str::from_utf8(name)
                    .ok()
                    .and_then(|n| Hostname::parse(n).ok())
                else {
                    continue;
                };
                let slot = match order.iter().position(|known| *known == host) {
                    Some(slot) => slot,
                    None => {
                        order.push(host);
                        families.push([false; 2]);
                        order.len() - 1
                    }
                };
                families[slot][family] = true;
            }
        }
        let complete: Vec<Hostname> = order
            .into_iter()
            .zip(families)
            .filter(|(_, seen)| seen.iter().all(|s| *s))
            .map(|(host, _)| host)
            .collect();
        HostsView {
            block: self
                .has_block()
                .then(|| ManagedHosts::new(complete).ok())
                .flatten(),
            disabled: self
                .lines
                .iter()
                .filter(|l| l.kind == Kind::Disabled)
                .map(|l| HostsLine::new(l.disabled_inner()))
                .collect(),
            trailing_newline: Some(self.trailing_newline),
        }
    }

    pub fn has_block(&self) -> bool {
        self.lines.iter().any(|l| l.kind == Kind::BlockBegin)
    }

    pub fn active_view(
        &self,
        hosts: &ManagedHosts,
        allow_disable: bool,
    ) -> Result<HostsView, HostsError> {
        let mut disabled = BTreeSet::new();
        let mut conflicts = Vec::new();
        for (index, line) in self.lines.iter().enumerate() {
            match line.kind {
                Kind::Disabled => {
                    let inner = line.disabled_inner();
                    if classify(inner, hosts) != Shape::Unrelated {
                        disabled.insert(HostsLine::new(inner));
                    }
                }
                Kind::Plain => {
                    let content = line.content();
                    let conflict = |kind| Conflict {
                        line: index + 1,
                        text: HostsLine::new(content),
                        kind,
                    };
                    match classify(content, hosts) {
                        Shape::Unrelated => {}
                        Shape::Legacy => {
                            disabled.insert(HostsLine::new(content));
                        }
                        Shape::Single if allow_disable => {
                            disabled.insert(HostsLine::new(content));
                        }
                        Shape::Single => conflicts.push(conflict(ConflictKind::SingleHost)),
                        Shape::Multi => conflicts.push(conflict(ConflictKind::MultiHost)),
                    }
                }
                _ => {}
            }
        }
        if !conflicts.is_empty() {
            return Err(HostsError::Conflicts(conflicts));
        }
        Ok(HostsView {
            block: Some(hosts.clone()),
            disabled,
            trailing_newline: None,
        })
    }

    pub fn render(&self, view: &HostsView) -> Vec<u8> {
        let eol: &[u8] = if self.crlf { b"\r\n" } else { b"\n" };
        let block = view.block.as_ref().map(|hosts| render_block(hosts, eol));
        let mut out: Vec<Vec<u8>> = Vec::with_capacity(self.lines.len() + 4);
        let mut placed = false;
        for line in &self.lines {
            match line.kind {
                Kind::BlockBegin => {
                    if let Some(block) = &block {
                        out.extend(block.iter().cloned());
                        placed = true;
                    }
                }
                Kind::BlockBody | Kind::BlockEnd => {}
                Kind::Disabled => {
                    if view.disabled.contains(&HostsLine::new(line.disabled_inner())) {
                        out.push(line.raw.clone());
                    } else {
                        out.push(line.raw[DISABLED_PREFIX.len()..].to_vec());
                    }
                }
                Kind::Plain => {
                    if view.disabled.contains(&HostsLine::new(line.content())) {
                        out.push([DISABLED_PREFIX, &line.raw].concat());
                    } else {
                        out.push(line.raw.clone());
                    }
                }
            }
        }
        let appended = match (&block, placed) {
            (Some(block), false) => {
                out.extend(block.iter().cloned());
                true
            }
            _ => false,
        };
        let trailing = view
            .trailing_newline
            .unwrap_or(self.trailing_newline || appended);
        join(out, trailing)
    }

    pub fn needs(&self, view: &HostsView) -> bool {
        self.render(view) != self.original
    }

    pub fn legacy_lines(&self, hosts: &ManagedHosts) -> Vec<HostsLine> {
        self.lines
            .iter()
            .filter_map(|line| match line.kind {
                Kind::Plain => Some(line.content()),
                Kind::Disabled => Some(line.disabled_inner()),
                _ => None,
            })
            .filter(|content| classify(content, hosts) == Shape::Legacy)
            .map(HostsLine::new)
            .collect()
    }

    pub fn without_legacy(&self, hosts: &ManagedHosts) -> Vec<u8> {
        let kept: Vec<Vec<u8>> = self
            .lines
            .iter()
            .filter(|line| {
                let content = match line.kind {
                    Kind::Plain => line.content(),
                    Kind::Disabled => line.disabled_inner(),
                    _ => return true,
                };
                classify(content, hosts) != Shape::Legacy
            })
            .map(|line| line.raw.clone())
            .collect();
        let trailing = self.trailing_newline && !kept.is_empty();
        join(kept, trailing)
    }
}

fn join(lines: Vec<Vec<u8>>, trailing_newline: bool) -> Vec<u8> {
    let mut out = lines.join(&b'\n');
    if trailing_newline && !lines.is_empty() {
        out.push(b'\n');
    }
    out
}

fn render_block(hosts: &ManagedHosts, eol: &[u8]) -> Vec<Vec<u8>> {
    let cr: &[u8] = if eol == b"\r\n" { b"\r" } else { b"" };
    let mut block = vec![[BEGIN_MARKER, cr].concat()];
    for host in hosts {
        for address in LOOPBACK_ADDRESSES {
            block.push([address.as_bytes(), b"\t", host.as_str().as_bytes(), cr].concat());
        }
    }
    block.push([END_MARKER, cr].concat());
    block
}

fn fields(content: &[u8]) -> Vec<&[u8]> {
    let without_comment = match content.iter().position(|b| *b == b'#') {
        Some(at) => &content[..at],
        None => content,
    };
    without_comment
        .split(|b| b.is_ascii_whitespace())
        .filter(|f| !f.is_empty())
        .collect()
}

fn classify(content: &[u8], hosts: &ManagedHosts) -> Shape {
    let fields = fields(content);
    if fields.len() < 2 {
        return Shape::Unrelated;
    }
    let names = &fields[1..];
    let hits = names
        .iter()
        .any(|name| std::str::from_utf8(name).is_ok_and(|n| hosts.contains(n)));
    match (hits, names.len()) {
        (false, _) => Shape::Unrelated,
        (true, 1) if fields[0] == LEGACY_HOSTS_IP.as_bytes() => Shape::Legacy,
        (true, 1) => Shape::Single,
        (true, _) => Shape::Multi,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> HostsDocument {
        HostsDocument::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn comment_lines_and_inline_comments_are_not_conflicts() {
        let hosts = ManagedHosts::default();
        let text = "# 127.0.0.1 daily-cloudcode-pa.googleapis.com\n10.0.0.1 keep.local # daily-cloudcode-pa.googleapis.com\n";
        let view = doc(text).active_view(&hosts, false).unwrap();
        assert!(view.disabled.is_empty());
    }

    #[test]
    fn view_reads_block_hosts_and_disabled_lines() {
        let text = "#agy-local-disabled# 192.168.31.22 daily-cloudcode-pa.googleapis.com\n# BEGIN agy-local managed block\n127.0.0.1\tdaily-cloudcode-pa.googleapis.com\n::1\tdaily-cloudcode-pa.googleapis.com\n# END agy-local managed block\n";
        let view = doc(text).view();
        assert_eq!(view.block, Some(ManagedHosts::default()));
        assert_eq!(
            view.disabled.into_iter().collect::<Vec<_>>(),
            vec![HostsLine::new(
                "192.168.31.22 daily-cloudcode-pa.googleapis.com"
            )]
        );
    }

    #[test]
    fn view_requires_both_loopback_families_per_host() {
        let partial = "# BEGIN agy-local managed block\n127.0.0.1\tdaily-cloudcode-pa.googleapis.com\n# END agy-local managed block\n";
        assert_eq!(doc(partial).view().block, None);
        assert!(doc(partial).has_block());
        let mixed = "# BEGIN agy-local managed block\n127.0.0.1\ta.example.com b.example.com\n::1\tb.example.com\n::1\ta.example.com\n127.0.0.1\tc.example.com\n# END agy-local managed block\n";
        let block = doc(mixed).view().block.unwrap();
        assert_eq!(block.to_strings(), ["a.example.com", "b.example.com"]);
        let wanted = ManagedHosts::default();
        assert!(doc(partial).needs(&doc(partial).active_view(&wanted, false).unwrap()));
    }

    #[test]
    fn view_round_trips_the_trailing_newline_exactly() {
        for original in ["127.0.0.1 localhost", "127.0.0.1 localhost\n", ""] {
            let before = doc(original);
            let captured = before.view();
            let active = before.active_view(&ManagedHosts::default(), false).unwrap();
            let switched = HostsDocument::parse(&before.render(&active)).unwrap();
            assert!(switched.bytes().ends_with(b"# END agy-local managed block\n"));
            assert_eq!(switched.render(&captured), original.as_bytes(), "{original:?}");
            let json = serde_json::to_string(&captured).unwrap();
            assert_eq!(serde_json::from_str::<HostsView>(&json).unwrap(), captured);
        }
        let legacy: HostsView = serde_json::from_str(r#"{"block":null,"disabled":[]}"#).unwrap();
        assert_eq!(legacy.trailing_newline, None);
    }

    #[test]
    fn hosts_line_serializes_text_and_binary() {
        let text = HostsLine::new("a b");
        let binary = HostsLine::new(vec![0xff, b' ', b'x']);
        for line in [text, binary] {
            let json = serde_json::to_string(&line).unwrap();
            assert_eq!(serde_json::from_str::<HostsLine>(&json).unwrap(), line);
        }
    }
}
