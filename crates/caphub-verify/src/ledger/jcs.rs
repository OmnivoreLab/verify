//! Strict RFC 8785 (JCS) canonicalisation for ledger events (FORMATS §49 P1; pb-ledger
//! core/jcs.go). Strict I-JSON on input: valid UTF-8, no duplicate keys, no lone surrogates, no
//! raw control characters in strings, nesting depth at most 64, and numbers must be integers within
//! ±(2^53−1) (any notation: `1.0`, `1e2` and `-0` are integers). Output: keys sorted by UTF-16 code
//! units, no whitespace, ECMAScript string escaping, integers in shortest form.
//!
//! A JSON parser of our own: serde_json keeps the last of duplicate keys and rounds numbers through
//! f64, either of which would let two different inputs hash alike.

/// Largest magnitude allowed for a number (I-JSON safe integers).
pub const MAX_SAFE: i64 = (1 << 53) - 1;
/// Deepest nesting of arrays and objects.
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum JcsError {
    #[error("not UTF-8")]
    Utf8,
    #[error("syntax error at byte {0}")]
    Syntax(usize),
    #[error("duplicate key at byte {0}")]
    DuplicateKey(usize),
    #[error("lone surrogate at byte {0}")]
    LoneSurrogate(usize),
    #[error("number at byte {0} is not an integer within ±(2^53−1)")]
    Number(usize),
    #[error("nesting deeper than {MAX_DEPTH}")]
    Depth,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

/// Parses strict I-JSON and returns its JCS bytes.
pub fn canonicalize(input: &[u8]) -> Result<Vec<u8>, JcsError> {
    let v = parse(input)?;
    let mut out = Vec::with_capacity(input.len());
    write(&v, &mut out);
    Ok(out)
}

pub fn parse(input: &[u8]) -> Result<Value, JcsError> {
    std::str::from_utf8(input).map_err(|_| JcsError::Utf8)?;
    let mut p = Parser { b: input, i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(JcsError::Syntax(p.i));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn eat(&mut self, c: u8) -> Result<(), JcsError> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(JcsError::Syntax(self.i))
        }
    }

    fn lit(&mut self, s: &[u8], v: Value) -> Result<Value, JcsError> {
        if self.b[self.i..].starts_with(s) {
            self.i += s.len();
            Ok(v)
        } else {
            Err(JcsError::Syntax(self.i))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JcsError> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.lit(b"true", Value::Bool(true)),
            Some(b'f') => self.lit(b"false", Value::Bool(false)),
            Some(b'n') => self.lit(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(JcsError::Syntax(self.i)),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JcsError> {
        if depth > MAX_DEPTH {
            return Err(JcsError::Depth);
        }
        self.eat(b'{')?;
        let mut members: Vec<(String, Value)> = Vec::new();
        // Linear-time duplicate detection (a scan per key would be quadratic on hostile input).
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            let at = self.i;
            if self.peek() != Some(b'"') {
                return Err(JcsError::Syntax(self.i));
            }
            let k = self.string()?;
            if !seen.insert(k.clone()) {
                return Err(JcsError::DuplicateKey(at));
            }
            self.ws();
            self.eat(b':')?;
            self.ws();
            let v = self.value(depth)?;
            members.push((k, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(JcsError::Syntax(self.i)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JcsError> {
        if depth > MAX_DEPTH {
            return Err(JcsError::Depth);
        }
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(JcsError::Syntax(self.i)),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, JcsError> {
        let s = self
            .b
            .get(self.i..self.i + 4)
            .ok_or(JcsError::Syntax(self.i))?;
        let s = std::str::from_utf8(s).map_err(|_| JcsError::Syntax(self.i))?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(JcsError::Syntax(self.i));
        }
        let v = u16::from_str_radix(s, 16).map_err(|_| JcsError::Syntax(self.i))?;
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JcsError> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let at = self.i;
            let c = self.peek().ok_or(JcsError::Syntax(at))?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek().ok_or(JcsError::Syntax(self.i))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = match hi {
                                0xD800..=0xDBFF => {
                                    if !self.b[self.i..].starts_with(b"\\u") {
                                        return Err(JcsError::LoneSurrogate(at));
                                    }
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&lo) {
                                        return Err(JcsError::LoneSurrogate(at));
                                    }
                                    0x10000
                                        + ((u32::from(hi) - 0xD800) << 10)
                                        + (u32::from(lo) - 0xDC00)
                                }
                                0xDC00..=0xDFFF => return Err(JcsError::LoneSurrogate(at)),
                                v => u32::from(v),
                            };
                            out.push(char::from_u32(cp).ok_or(JcsError::LoneSurrogate(at))?);
                        }
                        _ => return Err(JcsError::Syntax(at)),
                    }
                }
                0x00..=0x1f => return Err(JcsError::Syntax(at)),
                _ => {
                    // Copy one UTF-8 scalar (the whole input was checked as UTF-8).
                    let len = match c {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let s =
                        std::str::from_utf8(&self.b[at..at + len]).map_err(|_| JcsError::Utf8)?;
                    out.push_str(s);
                    self.i += len;
                }
            }
        }
    }

    /// Exact decimal arithmetic: refuse anything that is not an integer within ±(2^53−1).
    fn number(&mut self) -> Result<Value, JcsError> {
        let at = self.i;
        let neg = self.peek() == Some(b'-');
        if neg {
            self.i += 1;
        }
        let int_start = self.i;
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(JcsError::Syntax(self.i)),
        }
        let int_digits = &self.b[int_start..self.i];
        let mut frac_digits: &[u8] = &[];
        if self.peek() == Some(b'.') {
            self.i += 1;
            let s = self.i;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if s == self.i {
                return Err(JcsError::Syntax(self.i));
            }
            frac_digits = &self.b[s..self.i];
        }
        let mut exp: i64 = 0;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            let eneg = match self.peek() {
                Some(b'-') => {
                    self.i += 1;
                    true
                }
                Some(b'+') => {
                    self.i += 1;
                    false
                }
                _ => false,
            };
            let s = self.i;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if s == self.i {
                return Err(JcsError::Syntax(self.i));
            }
            // Clamp huge exponents: anything beyond ±10_000 is far outside the range anyway.
            for d in &self.b[s..self.i] {
                exp = (exp * 10 + i64::from(d - b'0')).min(10_000);
            }
            if eneg {
                exp = -exp;
            }
            // pb-ledger's parser (core/jcs.go) refuses exponents of more than 3 digits.
            if self.i - s > 3 {
                return Err(JcsError::Number(at));
            }
        }
        // ... and fraction/exponent forms longer than 40 characters (plain integers past 2^53−1
        // are refused below either way). Same grammar on both verifiers.
        if (!frac_digits.is_empty() || self.i - int_start > int_digits.len()) && self.i - at > 40 {
            return Err(JcsError::Number(at));
        }
        // mantissa digits (int ‖ frac) × 10^(exp − len(frac)), trailing zeros normalised.
        let mut digits: Vec<u8> = int_digits
            .iter()
            .chain(frac_digits)
            .map(|d| d - b'0')
            .collect();
        let mut e = exp - frac_digits.len() as i64;
        // Strip leading zeros in one step (a loop of remove(0) is quadratic on hostile input).
        let first = digits
            .iter()
            .position(|d| *d != 0)
            .unwrap_or(digits.len() - 1);
        digits.drain(..first);
        while digits.len() > 1 && digits[digits.len() - 1] == 0 {
            digits.pop();
            e += 1;
        }
        if digits == [0] {
            return Ok(Value::Int(0));
        }
        if e < 0 {
            return Err(JcsError::Number(at));
        }
        if digits.len() as i64 + e > 16 {
            return Err(JcsError::Number(at));
        }
        let mut v: i64 = 0;
        for d in digits {
            v = v * 10 + i64::from(d);
        }
        for _ in 0..e {
            v *= 10;
        }
        if v > MAX_SAFE {
            return Err(JcsError::Number(at));
        }
        Ok(Value::Int(if neg { -v } else { v }))
    }
}

pub fn write(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        // serde_json's string escaping equals ECMAScript JSON.stringify's (RFC 8785 §3.2.2.2).
        Value::Str(s) => {
            out.extend_from_slice(serde_json::to_string(s).expect("string").as_bytes())
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(x, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut sorted: Vec<&(String, Value)> = m.iter().collect();
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (k, x)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(serde_json::to_string(k).expect("string").as_bytes());
                out.push(b':');
                write(x, out);
            }
            out.push(b'}');
        }
    }
}
