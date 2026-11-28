//! A tiny codec to fuzz: bytes to hex and back.

pub fn encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

/// The planted bug: a length is trusted without being checked.
pub fn first_field(data: &[u8]) -> &[u8] {
    match data {
        [b'!', len, rest @ ..] => &rest[..*len as usize],
        _ => data,
    }
}
