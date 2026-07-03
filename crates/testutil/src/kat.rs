//! Known-answer-test (KAT) harness: load published test vectors and check a
//! backend's output against them. Shared by the crates' tests.
//!
//! The line format is one `name = hexvalue` per record line; a blank line ends a
//! record; `#` lines are comments, except `# tcId N:`, which sets the following
//! record's Wycheproof test-case id. Every value is hex.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;

/// One test vector: an optional Wycheproof `tcId` and its named byte fields
/// (`pk`, `msg`, `sig`, `seed`, `ct`, ...) in file order.
pub struct Record {
    tc_id: Option<u32>,
    fields: Vec<(String, Vec<u8>)>,
}

impl Record {
    /// The record's test-case id, or `None` if it had no `# tcId N:` comment.
    pub fn tc_id(&self) -> Option<u32> {
        self.tc_id
    }

    /// The bytes of field `name`, or `None` if this record has no such field.
    pub fn field(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_slice())
    }
}

/// A failure while loading a KAT vector.
#[derive(Debug)]
pub enum KatError {
    /// A line was not of the form `name = hexvalue`.
    MalformedLine(String),
    /// A field's value was not valid hex.
    BadHex(String),
}

impl fmt::Display for KatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KatError::MalformedLine(line) => write!(f, "malformed KAT line: {line}"),
            KatError::BadHex(value) => write!(f, "invalid hex in KAT value: {value}"),
        }
    }
}

/// Parses the line-based KAT format: one `name = hexvalue` per line, blank lines
/// separating records, a `# tcId N:` comment setting the next record's test-case id,
/// other `#` lines ignored. Every value is hex.
pub fn parse(input: &str) -> Result<Vec<Record>, KatError> {
    let mut records = Vec::new();
    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    let mut tc_id: Option<u32> = None;

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if !fields.is_empty() {
                records.push(Record {
                    tc_id,
                    fields: core::mem::take(&mut fields),
                });
                tc_id = None;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# tcId ") {
            tc_id = rest.split(':').next().and_then(|n| n.trim().parse().ok());
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| KatError::MalformedLine(line.to_string()))?;
        fields.push((name.trim().to_string(), decode_hex_str(value.trim())?));
    }
    if !fields.is_empty() {
        records.push(Record { tc_id, fields });
    }
    Ok(records)
}

/// Decodes a hex string to bytes; errors on an odd length or a non-hex digit.
fn decode_hex_str(s: &str) -> Result<Vec<u8>, KatError> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }

    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(KatError::BadHex(s.to_string()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0]).ok_or_else(|| KatError::BadHex(s.to_string()))?;
        let lo = nibble(pair[1]).ok_or_else(|| KatError::BadHex(s.to_string()))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Asserts that `actual` matches the record's `name` field, panicking with a
/// message naming the field on mismatch or if the field is absent. For KAT tests.
pub fn assert_field(record: &Record, name: &str, actual: &[u8]) {
    let expected = record
        .field(name)
        .unwrap_or_else(|| panic!("KAT record has no field `{name}`"));
    assert_eq!(actual, expected, "KAT field `{name}` does not match");
}

#[cfg(test)]
mod tests {
    use super::*;

    // Trivial fixture proving the harness end to end: `output` is `input` reversed,
    // so a passing check exercises load -> run -> compare with no real crypto.
    const FIXTURE: &str = "\
# two made-up records
input = 010203
output = 030201

input = aabb
output = bbaa
";

    #[test]
    fn parses_fixture_and_checks_the_operation() {
        let records = parse(FIXTURE).unwrap();
        assert_eq!(records.len(), 2);
        for record in &records {
            let input = record.field("input").unwrap();
            let reversed: Vec<u8> = input.iter().rev().copied().collect();
            assert_field(record, "output", &reversed);
        }
    }

    #[test]
    fn rejects_bad_hex() {
        assert!(parse("k = 0g").is_err());
    }

    #[test]
    fn missing_field_is_none() {
        let records = parse("k = 00").unwrap();
        assert!(records[0].field("absent").is_none());
    }

    #[test]
    fn reads_tc_id() {
        let records = parse("# tcId 7:\nk = 00").unwrap();
        assert_eq!(records[0].tc_id(), Some(7));
        assert_eq!(records[0].field("k"), Some([0x00].as_slice()));
    }
}
