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
///
/// `shallow <oid>` lines before the first command (a push from a shallow clone, e.g. `git clone --depth 1`) are accepted
/// and passed on unchanged: they name the clone's boundary commits and update no ref.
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
        if let Some(oid) = line.strip_prefix("shallow ") {
            if !commands.is_empty() || !is_oid(oid) {
                return Commands::Invalid("a shallow line out of place".into());
            }
            continue;
        }
        if commands.is_empty() {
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

/// Which deletes an unmanaged push may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletes {
    /// None (the default).
    No,
    /// Any branch that is not protected.
    Yes,
    /// Only the caller's own branches: in its `{caller}` namespace, or claimed by it in the ownership ledger.
    Own,
}

/// A rule gitgate applies; the newer ones can run in report-only mode (`GITGATE_POLICY_EVALUATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    Tags,
    Protected,
    Refs,
    Branches,
    Deletes,
    Ownership,
    Repos,
    ReadOnly,
    Rate,
    /// The pack content policy (`GITGATE_CONTENT_POLICY`): what the new commits change.
    Content,
}

impl Rule {
    pub fn as_str(self) -> &'static str {
        match self {
            Rule::Tags => "tags",
            Rule::Protected => "protected",
            Rule::Refs => "refs",
            Rule::Branches => "branches",
            Rule::Deletes => "deletes",
            Rule::Ownership => "ownership",
            Rule::Repos => "repos",
            Rule::ReadOnly => "read_only",
            Rule::Rate => "rate",
            Rule::Content => "content",
        }
    }

    /// Any rule by its name (as [`Rule::as_str`] gives it).
    pub fn parse(s: &str) -> Option<Rule> {
        Some(match s {
            "tags" => Rule::Tags,
            "protected" => Rule::Protected,
            "refs" => Rule::Refs,
            _ => return Rule::parse_evaluable(s),
        })
    }

    /// The rules that may be put in report-only mode: the ones added after the first release, so they can be rolled out
    /// without breaking running agents.
    pub fn parse_evaluable(s: &str) -> Option<Rule> {
        Some(match s {
            "branches" => Rule::Branches,
            "deletes" => Rule::Deletes,
            "ownership" => Rule::Ownership,
            "repos" => Rule::Repos,
            "read_only" => Rule::ReadOnly,
            "rate" => Rule::Rate,
            "content" => Rule::Content,
            _ => return None,
        })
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
    /// Which branch deletes are allowed.
    pub deletes: Deletes,
    /// If not empty, the only branches an unmanaged push may write (`{caller}` expands to the caller's name). A caller's
    /// own `branches` replace these.
    pub branches: Vec<String>,
    /// Refuse every unmanaged push (fetches still work).
    pub read_only: bool,
    /// Rules that log and count what they would refuse, without refusing.
    pub evaluate: Vec<Rule>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            protected: ["main", "master", "production", "release/*", "releases/*"]
                .map(String::from)
                .to_vec(),
            protect_default_branch: true,
            allow_tags: false,
            deletes: Deletes::No,
            branches: vec![],
            read_only: false,
            evaluate: vec![],
        }
    }
}

impl Policy {
    pub fn enforces(&self, rule: Rule) -> bool {
        !self.evaluate.contains(&rule)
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

/// One ref gitgate refuses (or, for a rule in report-only mode, would refuse).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reference: String,
    pub why: String,
    pub rule: Rule,
}

/// Who is pushing, as the unmanaged rules see it.
pub struct Pusher<'a> {
    pub caller: &'a str,
    /// The branch allowlist that applies (the caller's own, else the mode's), `{caller}` not yet expanded.
    pub branches: &'a [String],
    /// Whether the ownership ledger names this caller as the branch's owner.
    pub owns: &'a (dyn Fn(&str) -> bool + Sync),
}

impl Pusher<'_> {
    fn patterns(&self) -> impl Iterator<Item = (String, bool)> + '_ {
        self.branches
            .iter()
            .map(|p| (p.replace("{caller}", self.caller), p.contains("{caller}")))
    }

    /// Whether the branch is in this caller's own namespace (an allowlist pattern naming `{caller}`).
    pub fn in_namespace(&self, branch: &str) -> bool {
        self.patterns().any(|(p, own)| own && glob(&p, branch))
    }
}

/// The refs of an unmanaged push gitgate refuses and why, by rule; empty when every command may land. Rules in
/// report-only mode are included too: the caller decides what to enforce with [`Policy::enforces`].
pub fn refusals(
    commands: &[Command],
    default_branch: Option<&str>,
    policy: &Policy,
    who: &Pusher,
) -> Vec<Refusal> {
    let mut out = Vec::new();
    for c in commands {
        let r = &c.reference;
        let mut refuse = |rule: Rule, why: String| {
            out.push(Refusal {
                reference: r.clone(),
                why,
                rule,
            })
        };
        if policy.read_only {
            refuse(
                Rule::ReadOnly,
                "unmanaged: pushes are switched off for now (read-only); ask an operator".into(),
            );
            continue;
        }
        if r.starts_with("refs/tags/") {
            if !policy.allow_tags {
                refuse(
                    Rule::Tags,
                    "unmanaged: no tags (a tag cuts a release; ask an operator to tag, or use managed mode)".into(),
                );
            }
            continue;
        }
        let Some(branch) = r.strip_prefix("refs/heads/") else {
            refuse(
                Rule::Refs,
                "unmanaged: branches under refs/heads/ only; push to refs/heads/<branch>".into(),
            );
            continue;
        };
        if (policy.protect_default_branch && Some(branch) == default_branch)
            || policy.protected.iter().any(|p| glob(p, branch))
        {
            refuse(
                Rule::Protected,
                format!(
                    "unmanaged: {branch} is protected; push a branch of your own and open a pull request"
                ),
            );
            continue;
        }
        if !who.branches.is_empty() && !who.patterns().any(|(p, _)| glob(&p, branch)) {
            let allowed: Vec<String> = who.patterns().map(|(p, _)| p).collect();
            let example = allowed
                .first()
                .map(|p| p.replace('*', "<topic>"))
                .unwrap_or_default();
            refuse(
                Rule::Branches,
                format!(
                    "unmanaged: {} may push only branches matching {}; push to e.g. {example}",
                    who.caller,
                    allowed.join(", ")
                ),
            );
            continue;
        }
        if c.is_delete() {
            let allowed = match policy.deletes {
                Deletes::Yes => true,
                Deletes::No => false,
                Deletes::Own => who.in_namespace(branch) || (who.owns)(branch),
            };
            if !allowed {
                let why = if policy.deletes == Deletes::Own {
                    "unmanaged: only your own branches may be deleted; ask an operator to delete this one"
                } else {
                    "unmanaged: no deletes; ask an operator to delete the branch"
                };
                refuse(Rule::Deletes, why.into());
            }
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
    refused: &[Refusal],
    banner: &str,
) -> Vec<u8> {
    let mut report = pkt(b"unpack ok\n");
    for c in commands {
        let why = refused
            .iter()
            .find(|f| f.reference == c.reference)
            .map(|f| f.why.as_str())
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
            body(&[
                format!("{A} {B} refs/heads/x\0report-status"),
                format!("shallow {A}"),
            ]),
            body(&["shallow nope".into()]),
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
    fn reads_a_shallow_push() {
        let b = body(&[
            format!("shallow {A}"),
            format!("shallow {B}"),
            format!("{A} {B} refs/heads/x\0report-status"),
        ]);
        let Commands::Complete {
            commands,
            capabilities,
            ..
        } = read_commands(&b)
        else {
            panic!()
        };
        assert_eq!(commands.len(), 1);
        assert_eq!(capabilities, ["report-status"]);
    }

    fn cmd(r: &str, new: &str) -> Command {
        Command {
            old: A.into(),
            new: new.into(),
            reference: r.into(),
        }
    }

    fn check(
        p: &Policy,
        caller: &str,
        branches: &[&str],
        owned: &[&str],
        r: &str,
        new: &str,
    ) -> Option<Rule> {
        let branches: Vec<String> = branches.iter().map(|s| s.to_string()).collect();
        let owns = |b: &str| owned.contains(&b);
        let who = Pusher {
            caller,
            branches: &branches,
            owns: &owns,
        };
        refusals(&[cmd(r, new)], Some("trunk"), p, &who)
            .first()
            .map(|f| f.rule)
    }

    #[test]
    fn policy() {
        let p = Policy::default();
        let refused = |r: &str| check(&p, "a", &[], &[], r, B);
        for (r, rule) in [
            ("refs/heads/main", Rule::Protected),
            ("refs/heads/master", Rule::Protected),
            ("refs/heads/trunk", Rule::Protected),
            ("refs/heads/release/1.2", Rule::Protected),
            ("refs/heads/releases/x", Rule::Protected),
            ("refs/heads/production", Rule::Protected),
            ("refs/tags/v1", Rule::Tags),
            ("refs/notes/x", Rule::Refs),
            ("refs/pull/1/head", Rule::Refs),
            ("HEAD", Rule::Refs),
        ] {
            assert_eq!(refused(r), Some(rule), "{r}");
        }
        for r in [
            "refs/heads/feature",
            "refs/heads/claude/plan-42",
            "refs/heads/mainline",
            "refs/heads/my-release/x",
        ] {
            assert_eq!(refused(r), None, "{r}");
        }
        assert_eq!(
            check(&p, "a", &[], &[], "refs/heads/feature", Z),
            Some(Rule::Deletes),
            "no deletes by default"
        );
        let yes = Policy {
            deletes: Deletes::Yes,
            ..p.clone()
        };
        assert_eq!(check(&yes, "a", &[], &[], "refs/heads/feature", Z), None);
        assert_eq!(
            check(&yes, "a", &[], &[], "refs/heads/main", Z),
            Some(Rule::Protected)
        );
        let tags = Policy {
            allow_tags: true,
            ..p.clone()
        };
        assert_eq!(check(&tags, "a", &[], &[], "refs/tags/v1", B), None);
        let ro = Policy {
            read_only: true,
            ..p.clone()
        };
        assert_eq!(
            check(&ro, "a", &[], &[], "refs/heads/feature", B),
            Some(Rule::ReadOnly)
        );
    }

    #[test]
    fn branch_allowlist_and_own_deletes() {
        let p = Policy {
            deletes: Deletes::Own,
            ..Policy::default()
        };
        let ns = ["agent/{caller}/*", "scratch/*"];
        assert_eq!(
            check(&p, "a7", &ns, &[], "refs/heads/agent/a7/fix", B),
            None
        );
        assert_eq!(check(&p, "a7", &ns, &[], "refs/heads/scratch/x", B), None);
        assert_eq!(
            check(&p, "a7", &ns, &[], "refs/heads/agent/a8/fix", B),
            Some(Rule::Branches)
        );
        assert_eq!(
            check(&p, "a7", &ns, &[], "refs/heads/feature", B),
            Some(Rule::Branches)
        );
        assert_eq!(
            check(&p, "a7", &ns, &[], "refs/heads/main", B),
            Some(Rule::Protected),
            "protected still wins"
        );
        // Deletes: in its own namespace, or a branch the ledger says it owns.
        assert_eq!(
            check(&p, "a7", &ns, &[], "refs/heads/agent/a7/fix", Z),
            None
        );
        assert_eq!(
            check(&p, "a7", &ns, &[], "refs/heads/scratch/x", Z),
            Some(Rule::Deletes)
        );
        assert_eq!(
            check(&p, "a7", &ns, &["scratch/x"], "refs/heads/scratch/x", Z),
            None
        );
        let branches = ["agent/{caller}/*".to_string()];
        let who = Pusher {
            caller: "a7",
            branches: &branches,
            owns: &|_| false,
        };
        let r = refusals(&[cmd("refs/heads/x", B)], None, &p, &who);
        assert!(
            r[0].why
                .contains("matching agent/a7/*; push to e.g. agent/a7/<topic>"),
            "{}",
            r[0].why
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
