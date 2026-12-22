//! The HTTP agent for S3 objects: ureq's own connector, with user metadata (`x-amz-meta-*`)
//! dropped from response heads before ureq parses them. ureq accepts a fixed number of response
//! headers, and whether an object can be read must not depend on how much metadata it carries.
//!
//! Only whole `x-amz-meta-*` lines in a response head are dropped. Status lines, every other
//! header and all bodies are passed on as received, and the size limit of a head
//! (`max_response_header_size`) counts the dropped lines too.

use ureq::config::Config;
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};
use ureq::{Agent, Error};

const USER_METADATA: &[u8] = b"x-amz-meta-";
/// The user metadata that is read: the signature of a CloudTrail digest file (`caphub watch`).
const KEPT: [&[u8]; 2] = [b"x-amz-meta-signature", b"x-amz-meta-signature-algorithm"];

/// `config.new_agent()`, except that unused user metadata is dropped from the answers.
pub(crate) fn new_agent(config: Config) -> Agent {
    Agent::with_parts(
        config,
        DefaultConnector::default().chain(DropMetadata),
        DefaultResolver::default(),
    )
}

/// The last connector of the chain: it sees the plain HTTP bytes, after TLS.
#[derive(Debug)]
struct DropMetadata;

impl<In: Transport> Connector<In> for DropMetadata {
    type Out = Filtered<In>;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        let max = details.config.max_response_header_size();
        Ok(chained.map(|inner| Filtered {
            inner,
            head: Head::new(max),
        }))
    }
}

/// A transport whose response heads go through [`Head`]; everything else is `inner`'s.
#[derive(Debug)]
struct Filtered<T> {
    inner: T,
    head: Head,
}

impl<T: Transport> Transport for Filtered<T> {
    /// `inner`'s own buffers, except while a response head is read or not yet consumed.
    fn buffers(&mut self) -> &mut dyn Buffers {
        if self.head.open || !self.head.bytes.is_empty() {
            self
        } else {
            self.inner.buffers()
        }
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        // Sending with nothing left to read starts the next exchange on this connection.
        if !self.head.open && self.buffers().input().is_empty() {
            self.head = Head::new(self.head.max);
        }
        self.inner.transmit_output(amount, timeout)
    }

    /// One read of `inner`, so its timeouts apply unchanged.
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let progress = self.inner.await_input(timeout)?;
        if self.head.open {
            let used = self.head.feed(self.inner.buffers().input())?;
            // What follows the head stays in `inner` for the body.
            self.inner.buffers().input_consume(used);
        }
        Ok(progress)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

/// The buffers while a head is read: input from [`Head`], everything else from `inner`.
impl<T: Transport> Buffers for Filtered<T> {
    fn output(&mut self) -> &mut [u8] {
        self.inner.buffers().output()
    }

    fn input(&self) -> &[u8] {
        self.head.input()
    }

    fn input_append_buf(&mut self) -> &mut [u8] {
        self.inner.buffers().input_append_buf()
    }

    fn input_appended(&mut self, amount: usize) {
        self.inner.buffers().input_appended(amount)
    }

    fn input_consume(&mut self, amount: usize) {
        self.head.consume(amount)
    }

    fn tmp_and_output(&mut self) -> (&mut [u8], &mut [u8]) {
        self.inner.buffers().tmp_and_output()
    }

    fn can_use_input(&self) -> bool {
        self.head.progress && !self.head.input().is_empty()
    }
}

/// The response head of one exchange (interim 1xx heads included), without dropped lines.
#[derive(Debug)]
struct Head {
    /// Kept lines, then the line being received.
    bytes: Vec<u8>,
    /// Where the line being received starts in `bytes`.
    line: usize,
    /// More head bytes are expected; false once the final head is complete.
    open: bool,
    /// The status line of the current head was received.
    status_seen: bool,
    /// The current head is interim: another one follows it.
    interim: bool,
    /// Bytes received of the current head, dropped lines included.
    received: usize,
    /// Largest `received` accepted.
    max: usize,
    /// The last `consume` took something (the contract of `Buffers::can_use_input`).
    progress: bool,
}

impl Head {
    fn new(max: usize) -> Self {
        Head {
            bytes: Vec::new(),
            line: 0,
            open: true,
            status_seen: false,
            interim: false,
            received: 0,
            max,
            progress: false,
        }
    }

    /// Takes head bytes from `input`, stops after the final head, and returns how many it took.
    fn feed(&mut self, input: &[u8]) -> Result<usize, Error> {
        let mut used = 0;
        while self.open && used < input.len() {
            let rest = &input[used..];
            let newline = rest.iter().position(|b| *b == b'\n');
            let n = newline.map_or(rest.len(), |i| i + 1);
            self.received += n;
            if self.received > self.max {
                return Err(Error::LargeResponseHeader(self.received, self.max));
            }
            self.bytes.extend_from_slice(&rest[..n]);
            used += n;
            if newline.is_some() {
                self.end_line();
            }
        }
        Ok(used)
    }

    fn end_line(&mut self) {
        let line = &self.bytes[self.line..];
        let blank = line == b"\n" || line == b"\r\n";
        if !self.status_seen {
            // Blank lines before a status line are skipped by the parser too.
            if !blank {
                self.interim = is_interim(line);
                self.status_seen = true;
            }
        } else if blank {
            self.open = self.interim;
            self.status_seen = false;
            self.received = 0;
        } else if is_dropped(line) {
            self.bytes.truncate(self.line);
        }
        self.line = self.bytes.len();
    }

    /// The complete lines kept so far; before the first one, the unfinished status line.
    fn input(&self) -> &[u8] {
        if self.line == 0 {
            &self.bytes
        } else {
            &self.bytes[..self.line]
        }
    }

    fn consume(&mut self, amount: usize) {
        self.progress = amount > 0;
        self.bytes.drain(..amount);
        self.line = self.line.saturating_sub(amount);
    }
}

/// `HTTP/1.x 1yz`, except 101 (the final answer of its exchange).
fn is_interim(status_line: &[u8]) -> bool {
    status_line
        .get(9..12)
        .is_some_and(|code| code[0] == b'1' && code != b"101")
}

fn is_dropped(line: &[u8]) -> bool {
    let name = line.split(|b| *b == b':').next().unwrap_or(line);
    name.get(..USER_METADATA.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(USER_METADATA))
        && !KEPT.iter().any(|k| name.eq_ignore_ascii_case(k))
}

#[cfg(test)]
mod tests;
