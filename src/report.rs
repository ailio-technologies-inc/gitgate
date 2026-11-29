//! Reading the upstream's answer to a push while it streams to the caller, untouched.
//!
//! GitHub answers HTTP 200 to a push it rejected ref by ref (branch protection, rulesets, push protection): the truth is
//! in git's report-status inside the body, `unpack ok`, then `ok <ref>` or `ng <ref> <reason>` per ref, carried in
//! side-band channel 1 when the client asked for side-band. [`Report`] parses a copy of the bytes as they pass; it never
//! holds more than one pkt-line and never alters or delays the stream.

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// What the upstream reported about a push.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// `ok`, or the reason the pack did not unpack.
    pub unpack: Option<String>,
    /// Each ref and its outcome: `Ok(())` or `Err(reason)`.
    pub refs: Vec<(String, Result<(), String>)>,
    /// Side-band channel 3 (a fatal error the remote sent).
    pub errors: Vec<String>,
    /// The report ended with its flush packet.
    pub complete: bool,
}

impl Report {
    pub fn status(&self, reference: &str) -> Option<&Result<(), String>> {
        self.refs
            .iter()
            .find(|(r, _)| r == reference)
            .map(|(_, s)| s)
    }
}

/// An incremental pkt-line reader.
#[derive(Default)]
struct Lines {
    buf: Vec<u8>,
    broken: bool,
}

enum Pkt {
    Flush,
    Data(Vec<u8>),
}

impl Lines {
    fn push(&mut self, data: &[u8], mut each: impl FnMut(Pkt)) {
        if self.broken {
            return;
        }
        self.buf.extend_from_slice(data);
        let mut at = 0;
        loop {
            let rest = &self.buf[at..];
            if rest.len() < 4 {
                break;
            }
            let Some(len) = std::str::from_utf8(&rest[..4])
                .ok()
                .and_then(|h| usize::from_str_radix(h, 16).ok())
            else {
                self.broken = true;
                self.buf.clear();
                return;
            };
            match len {
                0 => {
                    at += 4;
                    each(Pkt::Flush);
                }
                1..=3 => at += 4, // delim and response-end: nothing to read
                _ if rest.len() < len => break,
                _ => {
                    each(Pkt::Data(rest[4..len].to_vec()));
                    at += len;
                }
            }
        }
        self.buf.drain(..at);
    }
}

/// Parses a receive-pack response, plain or side-band, as its bytes arrive.
#[derive(Default)]
pub struct Parser {
    outer: Lines,
    inner: Lines,
    sideband: Option<bool>,
    pub report: Report,
}

fn line(p: &[u8]) -> String {
    let s = String::from_utf8_lossy(p);
    s.strip_suffix('\n').unwrap_or(&s).to_string()
}

fn report_line(r: &mut Report, pkt: Pkt) {
    match pkt {
        Pkt::Flush => r.complete = true,
        Pkt::Data(d) => {
            let l = line(&d);
            if let Some(u) = l.strip_prefix("unpack ") {
                r.unpack = Some(u.to_string());
            } else if let Some(rf) = l.strip_prefix("ok ") {
                r.refs.push((rf.to_string(), Ok(())));
            } else if let Some(rest) = l.strip_prefix("ng ") {
                let (rf, why) = rest.split_once(' ').unwrap_or((rest, ""));
                r.refs.push((rf.to_string(), Err(why.to_string())));
            }
            // `option ...` lines (report-status-v2) only refine the ref before them.
        }
    }
}

impl Parser {
    pub fn push(&mut self, data: &[u8]) {
        let (outer, inner, sideband, report) = (
            &mut self.outer,
            &mut self.inner,
            &mut self.sideband,
            &mut self.report,
        );
        outer.push(data, |pkt| {
            if let Pkt::Data(d) = &pkt
                && sideband.is_none()
            {
                *sideband = Some(matches!(d.first(), Some(1..=3)));
            }
            match (*sideband, pkt) {
                (Some(true), Pkt::Data(d)) => match d.first() {
                    Some(1) => inner.push(&d[1..], |p| report_line(report, p)),
                    Some(3) => report.errors.push(line(&d[1..])),
                    _ => {}
                },
                (Some(true), Pkt::Flush) => {}
                (_, p) => report_line(report, p),
            }
        });
    }
}

type OnEnd = Box<dyn FnOnce(Option<Report>, u64, bool) + Send>;

/// A response body passed through unchanged while it is counted (and, for a push, parsed). `on_end` runs exactly once,
/// with the report, the bytes passed, and whether the body reached its end (false: it failed or the caller went away).
pub struct Watch<B> {
    inner: B,
    bytes: u64,
    parser: Option<Parser>,
    on_end: Option<OnEnd>,
}

impl<B> Watch<B> {
    /// Watches `inner`. With `parse`, the bytes are read as a receive-pack report.
    pub fn new(
        inner: B,
        parse: bool,
        on_end: impl FnOnce(Option<Report>, u64, bool) + Send + 'static,
    ) -> Self {
        Watch {
            inner,
            bytes: 0,
            parser: parse.then(Parser::default),
            on_end: Some(Box::new(on_end)),
        }
    }

    fn finish(&mut self, completed: bool) {
        if let Some(f) = self.on_end.take() {
            f(self.parser.take().map(|p| p.report), self.bytes, completed);
        }
    }
}

impl<B> Drop for Watch<B> {
    fn drop(&mut self) {
        self.finish(false);
    }
}

impl<B> Body for Watch<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    this.bytes += d.len() as u64;
                    if let Some(p) = &mut this.parser {
                        p.push(d);
                    }
                }
            }
            Poll::Ready(Some(Err(_))) => this.finish(false),
            Poll::Ready(None) => this.finish(true),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkt::pkt;

    fn plain() -> Vec<u8> {
        let mut v = pkt(b"unpack ok\n");
        v.extend(pkt(b"ok refs/heads/a\n"));
        v.extend(pkt(b"ng refs/heads/main protected branch hook declined\n"));
        v.extend(pkt(b"option refname refs/heads/a\n"));
        v.extend_from_slice(b"0000");
        v
    }

    fn check(r: &Report) {
        assert_eq!(r.unpack.as_deref(), Some("ok"));
        assert_eq!(r.status("refs/heads/a"), Some(&Ok(())));
        assert_eq!(
            r.status("refs/heads/main"),
            Some(&Err("protected branch hook declined".into()))
        );
        assert!(r.complete);
    }

    #[test]
    fn plain_report_byte_by_byte() {
        let mut p = Parser::default();
        for b in plain() {
            p.push(&[b]);
        }
        check(&p.report);
    }

    #[test]
    fn side_band_report() {
        let inner = plain();
        let mut v = Vec::new();
        v.extend(pkt(b"\x02remote: Resolving deltas: 100%\n"));
        for chunk in inner.chunks(7) {
            let mut b = vec![1u8];
            b.extend_from_slice(chunk);
            v.extend(pkt(&b));
        }
        v.extend(pkt(b"\x03oops\n"));
        v.extend_from_slice(b"0000");
        for size in [1, 3, 64, v.len()] {
            let mut p = Parser::default();
            for c in v.chunks(size) {
                p.push(c);
            }
            check(&p.report);
            assert_eq!(p.report.errors, ["oops"]);
        }
    }

    #[test]
    fn garbage_is_harmless() {
        let mut p = Parser::default();
        p.push(b"HTTP/1.1 nonsense");
        p.push(&plain());
        assert_eq!(p.report, Report::default());
    }
}
