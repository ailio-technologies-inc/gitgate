//! Git's pkt-line framing, just enough to read a push's commands and to answer one with git's own report.
//!
//! A `git-receive-pack` request body starts with one pkt-line per ref update (`<old> <new> <ref>`, the first carrying
//! `\0<capabilities>`), then a flush packet (`0000`), then the pack. gitgate reads up to the flush, decides, and either
//! refuses with a report git prints per ref, or streams the bytes it read followed by the rest of the body upstream.

/// One ref update of a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub old: String,
    pub new: String,
    pub reference: String,
}

impl Command {
    /// A delete: the new object id is all zeros.
    pub fn is_delete(&self) -> bool {
        self.new.bytes().all(|b| b == b'0')
    }
}

/// The outcome of reading a push's command section.
#[derive(Debug, PartialEq, Eq)]
pub enum Commands {
    /// More bytes are needed.
    Incomplete,
    /// The body is not a push gitgate will read (it is refused).
    Invalid(String),
    /// Every command, the capabilities, and where the command section ends in the buffer.
    Complete {
        commands: Vec<Command>,
        capabilities: Vec<String>,
        end: usize,
    },
}

fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Reads the command section at the start of a receive-pack request body.
pub fn read_commands(buf: &[u8]) -> Commands {
    let mut commands = Vec::new();
    let mut capabilities = Vec::new();
    let mut at = 0usize;
    loop {
        if buf.len() < at + 4 {
            return Commands::Incomplete;
        }
        let Some(len) = std::str::from_utf8(&buf[at..at + 4])
            .ok()
            .and_then(|h| usize::from_str_radix(h, 16).ok())
        else {
            return Commands::Invalid("not a pkt-line".into());
        };
        if len == 0 {
            return Commands::Complete {
                commands,
                capabilities,
                end: at + 4,
            };
        }
        if len < 5 {
            return Commands::Invalid("a special packet among the commands".into());
        }
        if buf.len() < at + len {
            return Commands::Incomplete;
        }
        let Ok(mut line) = std::str::from_utf8(&buf[at + 4..at + len]) else {
            return Commands::Invalid("a command that is not UTF-8".into());
        };
        at += len;
        line = line.strip_suffix('\n').unwrap_or(line);
        if commands.is_empty() {
            if line.starts_with("shallow ") {
                return Commands::Invalid("a shallow push".into());
            }
            if line.starts_with("push-cert") {
                return Commands::Invalid("a signed push".into());
            }
            if let Some((cmd, caps)) = line.split_once('\0') {
                capabilities = caps
                    .split(' ')
                    .filter(|c| !c.is_empty())
                    .map(String::from)
                    .collect();
                line = cmd;
            }
        }
        let mut parts = line.split(' ');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(old), Some(new), Some(reference), None)
                if is_oid(old) && is_oid(new) && !reference.is_empty() =>
            {
                commands.push(Command {
                    old: old.into(),
                    new: new.into(),
                    reference: reference.into(),
                })
            }
            _ => {
                let shown: String = line.chars().take(80).collect();
                return Commands::Invalid(format!("not a push command: {shown}"));
            }
        }
    }
}

/// What unmanaged mode refuses.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Branch name patterns no unmanaged push may touch (`*` matches any run of characters, `/` included).
    pub protected: Vec<String>,
    /// Also protect the repository's default branch, as the upstream reports it.
    pub protect_default_branch: bool,
    /// Allow tags (by default a tag is refused: it cuts a release).
    pub allow_tags: bool,
    /// Allow deleting ordinary branches.
    pub allow_deletes: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            protected: ["main", "master", "production", "release/*", "releases/*"]
                .map(String::from)
                .to_vec(),
            protect_default_branch: true,
            allow_tags: false,
            allow_deletes: true,
        }
    }
}

/// Whether `name` matches `pattern`, where `*` matches any run of characters.
pub fn glob(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// The refused refs of an unmanaged push and why; empty when every command may land.
pub fn refusals(
    commands: &[Command],
    default_branch: Option<&str>,
    policy: &Policy,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for c in commands {
        let r = &c.reference;
        let why = if let Some(_tag) = r.strip_prefix("refs/tags/") {
            (!policy.allow_tags).then(|| {
                "unmanaged: no tags (a tag cuts a release; ask an operator to tag, or use managed mode)"
                    .to_string()
            })
        } else if let Some(branch) = r.strip_prefix("refs/heads/") {
            if (policy.protect_default_branch && Some(branch) == default_branch)
                || policy.protected.iter().any(|p| glob(p, branch))
            {
                Some(format!(
                    "unmanaged: {branch} is protected; push a branch of your own and open a pull request"
                ))
            } else if c.is_delete() && !policy.allow_deletes {
                Some("unmanaged: no deletes; ask an operator to delete the branch".to_string())
            } else {
                None
            }
        } else {
            Some(
                "unmanaged: branches under refs/heads/ only; push to refs/heads/<branch>"
                    .to_string(),
            )
        };
        if let Some(w) = why {
            out.push((r.clone(), w));
        }
    }
    out
}

/// One pkt-line.
pub fn pkt(data: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", data.len() + 4).into_bytes();
    v.extend_from_slice(data);
    v
}

/// git's own answer refusing a whole push, so the pusher reads why: `! [remote rejected] main (unmanaged: main is protected)`.
pub fn refusal_report(
    commands: &[Command],
    capabilities: &[String],
    refused: &[(String, String)],
    banner: &str,
) -> Vec<u8> {
    let mut report = pkt(b"unpack ok\n");
    for c in commands {
        let why = refused
            .iter()
            .find(|(r, _)| r == &c.reference)
            .map(|(_, w)| w.as_str())
            .unwrap_or("another ref in this push is refused; push the allowed refs on their own");
        report.extend(pkt(format!("ng {} {}\n", c.reference, why).as_bytes()));
    }
    report.extend_from_slice(b"0000");
    let has = |c: &str| capabilities.iter().any(|x| x == c);
    let max = if has("side-band-64k") {
        65515
    } else if has("side-band") {
        995
    } else {
        return report;
    };
    let mut out = Vec::new();
    if !banner.is_empty() {
        let mut msg = vec![2u8];
        msg.extend_from_slice(banner.as_bytes());
        msg.push(b'\n');
        out.extend(pkt(&msg));
    }
    for chunk in report.chunks(max) {
        let mut band = vec![1u8];
        band.extend_from_slice(chunk);
        out.extend(pkt(&band));
    }
    out.extend_from_slice(b"0000");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const Z: &str = "0000000000000000000000000000000000000000";

    fn body(lines: &[String]) -> Vec<u8> {
        let mut v = Vec::new();
        for l in lines {
            v.extend(pkt(l.as_bytes()));
        }
        v.extend_from_slice(b"0000PACK....");
        v
    }

    #[test]
    fn reads_commands_and_capabilities() {
        let b = body(&[
            format!("{A} {B} refs/heads/main\0report-status side-band-64k agent=git/2.43"),
            format!("{Z} {B} refs/tags/v1\n"),
        ]);
        let Commands::Complete {
            commands,
            capabilities,
            end,
        } = read_commands(&b)
        else {
            panic!()
        };
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0].reference, "refs/heads/main");
        assert_eq!(commands[1].reference, "refs/tags/v1");
        assert_eq!(
            capabilities,
            ["report-status", "side-band-64k", "agent=git/2.43"]
        );
        assert_eq!(&b[end..], b"PACK....");
        for cut in 0..end {
            assert_eq!(
                read_commands(&b[..cut]),
                Commands::Incomplete,
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for b in [
            b"zzzz".to_vec(),
            b"0001".to_vec(),
            body(&[format!("shallow {A}")]),
            body(&["push-cert\0x".into()]),
            body(&["junk".into()]),
        ] {
            assert!(
                matches!(read_commands(&b), Commands::Invalid(_)),
                "{:?}",
                String::from_utf8_lossy(&b)
            );
        }
    }

    #[test]
    fn policy() {
        let p = Policy::default();
        let cmd = |r: &str, new: &str| Command {
            old: A.into(),
            new: new.into(),
            reference: r.into(),
        };
        let refused = |r: &str| !refusals(&[cmd(r, B)], Some("trunk"), &p).is_empty();
        for r in [
            "refs/heads/main",
            "refs/heads/master",
            "refs/heads/trunk",
            "refs/heads/release/1.2",
            "refs/heads/releases/x",
            "refs/heads/production",
            "refs/tags/v1",
            "refs/notes/x",
            "refs/pull/1/head",
            "HEAD",
        ] {
            assert!(refused(r), "{r}");
        }
        for r in [
            "refs/heads/feature",
            "refs/heads/claude/plan-42",
            "refs/heads/mainline",
            "refs/heads/my-release/x",
        ] {
            assert!(!refused(r), "{r}");
        }
        assert!(refusals(&[cmd("refs/heads/feature", Z)], None, &p).is_empty());
        assert!(
            !refusals(
                &[cmd("refs/heads/feature", Z)],
                None,
                &Policy {
                    allow_deletes: false,
                    ..p.clone()
                }
            )
            .is_empty()
        );
        assert!(
            refusals(
                &[cmd("refs/tags/v1", B)],
                None,
                &Policy {
                    allow_tags: true,
                    ..p
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn globs() {
        assert!(glob("release/*", "release/1.2/rc"));
        assert!(glob("*", "x"));
        assert!(glob("a*c", "abbbc"));
        assert!(!glob("release/*", "release"));
        assert!(!glob("main", "main2"));
    }
}
