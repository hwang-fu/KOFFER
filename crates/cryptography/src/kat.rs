//! Known-answer-test (KAT) harness: load published test vectors and check a
//! backend's output against them. Test-only; the real vectors and the per-backend
//! wiring arrive with each scheme.

use std::collections::BTreeMap;

/// One test vector: a set of named byte fields (`pk`, `msg`, `sig`, `ek`, `ct`, ...).
pub(crate) struct KatRecord {
    fields: BTreeMap<String, Vec<u8>>,
}

impl KatRecord {
    /// Returns the bytes of field `name`, or an error if the record has no such field.
    pub(crate) fn field(&self, name: &str) -> Result<&[u8], KatError> {
        self.fields
            .get(name)
            .map(Vec::as_slice)
            .ok_or_else(|| KatError::MissingField(name.to_string()))
    }
}

/// A failure while loading or reading a KAT vector.
#[derive(Debug)]
pub(crate) enum KatError {
    /// A line was not of the form `name = hexvalue`.
    MalformedLine(String),
    /// A field's value was not valid hex.
    BadHex(String),
    /// A record was missing a field the test asked for.
    MissingField(String),
}

impl std::fmt::Display for KatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KatError::MalformedLine(line) => write!(f, "malformed KAT line: {line}"),
            KatError::BadHex(value) => write!(f, "invalid hex in KAT value: {value}"),
            KatError::MissingField(name) => write!(f, "KAT record has no field `{name}`"),
        }
    }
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

/// Parses the line-based KAT format: one `name = hexvalue` per line, blank lines
/// separating records, `#` comment lines ignored. Every value is hex.
pub(crate) fn parse_kat(input: &str) -> Result<Vec<KatRecord>, KatError> {
    let mut records = Vec::new();
    let mut current = BTreeMap::new();

    for raw in input.lines() {
        let line = raw.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !current.is_empty() {
                records.push(KatRecord {
                    fields: std::mem::take(&mut current),
                });
            }
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| KatError::MalformedLine(line.to_string()))?;
        current.insert(name.trim().to_string(), decode_hex_str(value.trim())?);
    }
    if !current.is_empty() {
        records.push(KatRecord { fields: current });
    }
    Ok(records)
}

/// Asserts that `actual` matches the record's `name` field, panicking with a
/// message naming the field on mismatch or if the field is absent. For KAT tests.
pub(crate) fn assert_field(record: &KatRecord, name: &str, actual: &[u8]) {
    let expected = record
        .field(name)
        .unwrap_or_else(|e| panic!("KAT field `{name}`: {e:?}"));
    assert_eq!(actual, expected, "KAT field `{name}` does not match");
}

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
    let records = parse_kat(FIXTURE).unwrap();
    assert_eq!(records.len(), 2);
    for record in &records {
        let input = record.field("input").unwrap();
        let reversed: Vec<u8> = input.iter().rev().copied().collect();
        assert_field(record, "output", &reversed);
    }
}

#[test]
fn rejects_bad_hex() {
    assert!(parse_kat("k = 0g").is_err());
}

#[test]
fn missing_field_is_an_error() {
    let records = parse_kat("k = 00").unwrap();
    assert!(records[0].field("absent").is_err());
}
