// Reading and writing JSON.

use std::sync::Arc;

mod wide;

/// How deeply lists and objects may nest.
const DEPTH_LIMIT: usize = 128;

#[derive(Clone, PartialEq, Debug)]
pub enum Json {
    Null,
    Bool(bool),
    /// A number, as it was written.
    Number(String),
    Text(String),
    List(Vec<Json>),
    /// The members in their order.
    Object(Vec<(String, Json)>),
    /// Some value that is written already, since it would take much more memory as
    /// a tree. Reading gives no such thing.
    Written(Arc<String>),
}

/// The place in the text where it isn't valid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct JsonError(pub usize);

impl Json {
    /// The member with this name.
    pub fn get(&self, name: &str) -> Option<&Json> {
        if let Json::Object(members) = self {
            for (key, value) in members {
                if key.as_str() == name {
                    return Some(value);
                }
            }
        }
        None
    }

    /// The members of an object, or none.
    pub fn members(&self) -> &[(String, Json)] {
        match self {
            Json::Object(members) => members,
            _ => &[],
        }
    }

    /// The items of a list, or none.
    pub fn items(&self) -> &[Json] {
        match self {
            Json::List(items) => items,
            _ => &[],
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The bytes that some hexadecimal text stands for, with or without `0x`.
    /// An odd number of digits counts as if a zero came first.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        hex(self.text()?)
    }
}

const DIGITS: [u8; 16] = *b"0123456789abcdef";

/// `0x` and two digits for each byte.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(2 + 2 * bytes.len());
    put_hex(&mut out, bytes);
    // All of these are digits.
    String::from_utf8(out).unwrap_or_default()
}

/// Adds the same to a text that somebody writes without a tree.
pub fn put_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(b"0x");
    for byte in wide::write(bytes, out) {
        out.push(DIGITS[(byte >> 4) as usize]);
        out.push(DIGITS[(byte & 15) as usize]);
    }
}

/// Adds `0x` and the digits of a number, without zeros before them.
pub fn put_quantity(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(b"0x");
    let mut left = 64 - (value | 1).leading_zeros() / 4 * 4;
    while left > 0 {
        left -= 4;
        out.push(DIGITS[(value >> left & 15) as usize]);
    }
}

/// About how long a value is as text. It is a little longer if there is something to escape.
fn length(value: &Json) -> usize {
    match value {
        Json::Null | Json::Bool(_) => 5,
        Json::Number(digits) => digits.len(),
        Json::Text(text) => text.len() + 2,
        Json::Written(text) => text.len(),
        Json::List(items) => {
            let mut sum = 2 + items.len();
            for item in items {
                sum += length(item);
            }
            sum
        }
        Json::Object(members) => {
            let mut sum = 2;
            for (name, member) in members {
                sum += name.len() + 4 + length(member);
            }
            sum
        }
    }
}

/// Writes a value, without spaces.
pub fn write(value: &Json) -> String {
    // A long text would be copied many times while it grows.
    let mut out = String::with_capacity(length(value));
    put(&mut out, value);
    out
}

fn put(out: &mut String, value: &Json) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Number(digits) => out.push_str(digits),
        Json::Text(text) => put_text(out, text),
        Json::Written(text) => out.push_str(text),
        Json::List(items) => {
            let mut before = '[';
            for item in items {
                out.push(before);
                put(out, item);
                before = ',';
            }
            if items.is_empty() {
                out.push('[');
            }
            out.push(']');
        }
        Json::Object(members) => {
            let mut before = '{';
            for (name, member) in members {
                out.push(before);
                put_text(out, name);
                out.push(':');
                put(out, member);
                before = ',';
            }
            if members.is_empty() {
                out.push('{');
            }
            out.push('}');
        }
    }
}

fn put_text(out: &mut String, text: &str) {
    out.push('"');
    // Most texts are long and have nothing to escape.
    let mut is_plain = true;
    for byte in text.as_bytes() {
        if *byte < 0x20 || *byte == b'"' || *byte == b'\\' {
            is_plain = false;
        }
    }
    if is_plain {
        out.push_str(text);
    } else {
        for letter in text.chars() {
            let code = letter as u32;
            if code < 0x20 {
                out.push_str("\\u00");
                out.push(DIGITS[(code >> 4) as usize] as char);
                out.push(DIGITS[(code & 15) as usize] as char);
            } else {
                if letter == '"' || letter == '\\' {
                    out.push('\\');
                }
                out.push(letter);
            }
        }
    }
    out.push('"');
}

/// Reads hexadecimal digits, with or without `0x`.
pub fn hex(text: &str) -> Option<Vec<u8>> {
    let mut digits = text.as_bytes();
    if digits.len() >= 2 && digits[0] == b'0' && (digits[1] == b'x' || digits[1] == b'X') {
        digits = &digits[2..];
    }
    let mut out = Vec::with_capacity(digits.len().div_ceil(2));
    // All that isn't a digit has the high bits, and they stay in here.
    let mut all = 0;
    if digits.len() % 2 == 1 {
        all = VALUES[digits[0] as usize];
        out.push(all);
        digits = &digits[1..];
    }
    let (rest, _) = wide::read(digits, &mut out)?.as_chunks::<2>();
    for [high, low] in rest {
        let (high, low) = (VALUES[*high as usize], VALUES[*low as usize]);
        all |= high | low;
        out.push(high << 4 | low);
    }
    if all > 15 {
        return None;
    }
    Some(out)
}

/// What each byte is worth as a hexadecimal digit, or 255.
const VALUES: [u8; 256] = {
    let mut table = [255; 256];
    let mut i = 0;
    while i < 10 {
        table[b'0' as usize + i] = i as u8;
        i += 1;
    }
    while i < 16 {
        table[b'a' as usize + i - 10] = i as u8;
        table[b'A' as usize + i - 10] = i as u8;
        i += 1;
    }
    table
};

fn digit(byte: u8) -> Option<u8> {
    match VALUES[byte as usize] {
        255 => None,
        value => Some(value),
    }
}

/// Reads a whole text.
pub fn parse(text: &[u8]) -> Result<Json, JsonError> {
    parse_short(text, usize::MAX)
}

/// The same for a text with at most so many values. Each takes up to a hundred bytes of memory,
/// although it can be a single digit in the text.
pub fn parse_short(text: &[u8], most: usize) -> Result<Json, JsonError> {
    let mut parser = Parser {
        text,
        at: 0,
        left: most,
    };
    let value = parser.value(0)?;
    parser.space();
    if parser.at != text.len() {
        return Err(JsonError(parser.at));
    }
    Ok(value)
}

/// The same byte eight times.
const fn eight(byte: u8) -> u64 {
    0x0101_0101_0101_0101 * byte as u64
}

/// How many bytes at the start of some text belong to a string as they are: up to the first
/// quotation mark, backslash or control character.
fn plain(text: &[u8]) -> usize {
    let mut at = wide::plain(text);
    // Payloads are strings of up to megabytes, so this looks at eight bytes at once. Taking
    // away the same from each borrows from the high bit of those that are less, if it wasn't
    // set before. A borrow can reach the next byte too, but only after one that is less.
    while text.len() - at >= 8 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&text[at..at + 8]);
        let word = u64::from_le_bytes(word);
        let less = |word: u64, than: u8| word.wrapping_sub(eight(than)) & !word;
        let quotes = less(word ^ eight(b'"'), 1);
        let backslashes = less(word ^ eight(b'\\'), 1);
        if (less(word, 0x20) | quotes | backslashes) & eight(0x80) != 0 {
            break;
        }
        at += 8;
    }
    while at < text.len() && text[at] >= 0x20 && text[at] != b'"' && text[at] != b'\\' {
        at += 1;
    }
    at
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
    /// How many more values there may be.
    left: usize,
}

impl<'a> Parser<'a> {
    fn fail<T>(&self) -> Result<T, JsonError> {
        Err(JsonError(self.at))
    }

    /// The next byte, or zero at the end.
    fn peek(&self) -> u8 {
        if self.at < self.text.len() {
            self.text[self.at]
        } else {
            0
        }
    }

    fn space(&mut self) {
        while self.peek() == b' '
            || self.peek() == b'\n'
            || self.peek() == b'\r'
            || self.peek() == b'\t'
        {
            self.at += 1;
        }
    }

    fn word(&mut self, word: &[u8], value: Json) -> Result<Json, JsonError> {
        let end = self.at + word.len();
        if end > self.text.len() || &self.text[self.at..end] != word {
            return self.fail();
        }
        self.at = end;
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.space();
        if depth > DEPTH_LIMIT || self.left == 0 {
            return self.fail();
        }
        self.left -= 1;
        match self.peek() {
            b'{' => self.object(depth),
            b'[' => self.list(depth),
            b'"' => Ok(Json::Text(self.string()?)),
            b't' => self.word(b"true", Json::Bool(true)),
            b'f' => self.word(b"false", Json::Bool(false)),
            b'n' => self.word(b"null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.fail(),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, JsonError> {
        let mut members = Vec::new();
        self.at += 1;
        self.space();
        if self.peek() == b'}' {
            self.at += 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.space();
            if self.peek() != b'"' {
                return self.fail();
            }
            let name = self.string()?;
            self.space();
            if self.peek() != b':' {
                return self.fail();
            }
            self.at += 1;
            let value = self.value(depth + 1)?;
            members.push((name, value));
            self.space();
            let next = self.peek();
            if next != b',' && next != b'}' {
                return self.fail();
            }
            self.at += 1;
            if next == b'}' {
                return Ok(Json::Object(members));
            }
        }
    }

    fn list(&mut self, depth: usize) -> Result<Json, JsonError> {
        let mut items = Vec::new();
        self.at += 1;
        self.space();
        if self.peek() == b']' {
            self.at += 1;
            return Ok(Json::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.space();
            let next = self.peek();
            if next != b',' && next != b']' {
                return self.fail();
            }
            self.at += 1;
            if next == b']' {
                return Ok(Json::List(items));
            }
        }
    }

    fn digits(&mut self) -> Result<(), JsonError> {
        let start = self.at;
        while self.peek() >= b'0' && self.peek() <= b'9' {
            self.at += 1;
        }
        if self.at == start {
            return self.fail();
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.at;
        if self.peek() == b'-' {
            self.at += 1;
        }
        // A zero can't have more digits after it.
        if self.peek() == b'0' {
            self.at += 1;
        } else {
            self.digits()?;
        }
        if self.peek() == b'.' {
            self.at += 1;
            self.digits()?;
        }
        if self.peek() == b'e' || self.peek() == b'E' {
            self.at += 1;
            if self.peek() == b'+' || self.peek() == b'-' {
                self.at += 1;
            }
            self.digits()?;
        }
        self.copy(start).map(Json::Number)
    }

    /// The text from `start` to here.
    fn copy(&self, start: usize) -> Result<String, JsonError> {
        match String::from_utf8(self.text[start..self.at].to_vec()) {
            Ok(text) => Ok(text),
            Err(_) => Err(JsonError(start)),
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        let mut out = String::new();
        self.at += 1;
        loop {
            let start = self.at;
            let Some(rest) = self.text.get(start..) else {
                return self.fail();
            };
            self.at = start + plain(rest);
            let part = self.copy(start)?;
            // Most strings are one part, which isn't copied again.
            if out.is_empty() {
                out = part;
            } else {
                out.push_str(&part);
            }
            match self.peek() {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let escaped = self.escape()?;
                    out.push(escaped);
                }
                _ => return self.fail(),
            }
        }
    }

    /// The character after a backslash.
    fn escape(&mut self) -> Result<char, JsonError> {
        let kind = self.peek();
        self.at += 1;
        match kind {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{8}'),
            b'f' => Ok('\u{c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let mut code = self.four_digits()?;
                // Two in a row can stand for one character.
                if code >= 0xd800 && code < 0xdc00 {
                    if self.peek() != b'\\' {
                        return self.fail();
                    }
                    self.at += 1;
                    if self.peek() != b'u' {
                        return self.fail();
                    }
                    self.at += 1;
                    let low = self.four_digits()?;
                    if low < 0xdc00 || low > 0xdfff {
                        return self.fail();
                    }
                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                }
                char::from_u32(code).ok_or(JsonError(self.at))
            }
            _ => self.fail(),
        }
    }

    fn four_digits(&mut self) -> Result<u32, JsonError> {
        let mut code = 0u32;
        let mut i = 0;
        while i < 4 {
            match digit(self.peek()) {
                Some(value) => code = code << 4 | value as u32,
                None => return self.fail(),
            }
            self.at += 1;
            i += 1;
        }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_lengths_of_digits() {
        let mut bytes = Vec::new();
        for i in 0..200 {
            let mut wanted = String::from("0x");
            for byte in &bytes {
                wanted += &format!("{byte:02x}");
            }
            assert_eq!(to_hex(&bytes), wanted);
            assert_eq!(hex(&wanted).as_ref(), Some(&bytes));
            assert_eq!(hex(&wanted[2..].to_uppercase()).as_ref(), Some(&bytes));
            // One that isn't a digit is found wherever it is.
            for at in 2..wanted.len() {
                let mut other = wanted.clone();
                other.replace_range(at..=at, "g");
                assert_eq!(hex(&other), None);
            }
            // So is each kind of wrong byte, and the digits around them are right.
            if i == 100 {
                for byte in 0..128u8 {
                    let mut other = wanted.clone();
                    other.replace_range(9..=9, &(byte as char).to_string());
                    let value = VALUES[byte as usize];
                    let right = hex(&other).map(|bytes| bytes[3] & 15);
                    assert_eq!(right, (value < 16).then_some(value), "{byte}");
                }
                assert_eq!(hex(&wanted.replacen(&wanted[8..10], "é", 1)), None);
            }
            bytes.push((i * 167 + 13) as u8);
        }
    }

    #[test]
    fn finds_the_end_of_strings_of_all_lengths() {
        for length in 0..150 {
            let text = "x".repeat(length);
            for end in ['"', '\\', '\u{1f}', '\0', '\n'] {
                let whole = format!("{text}{end}{}", "é\"".repeat(40));
                assert_eq!(plain(whole.as_bytes()), length);
            }
            assert_eq!(plain(text.as_bytes()), length);
            let long = "é \u{7f}".repeat(length);
            assert_eq!(plain(long.as_bytes()), long.len());
        }
    }

    #[test]
    fn knows_how_long_the_text_is() {
        let text = br#"{"a":[1,"b",null,{}],"c":{"d":true,"e":[]},"f":"0x00"}"#;
        let value = parse(text).unwrap();
        let written = write(&value);
        assert_eq!(written.as_bytes(), text);
        assert!(length(&value) >= written.len() && length(&value) < written.len() + 16);
        let whole = Json::List(vec![Json::Written(Arc::new(written.clone())), Json::Null]);
        assert_eq!(write(&whole), format!("[{written},null]"));
    }

    #[test]
    fn reads_hexadecimal_digits() {
        assert_eq!(hex("0x"), Some(vec![]));
        assert_eq!(hex(""), Some(vec![]));
        assert_eq!(hex("0x0"), Some(vec![0]));
        assert_eq!(hex("0Xabc"), Some(vec![0x0a, 0xbc]));
        assert_eq!(hex("09afAF"), Some(vec![0x09, 0xaf, 0xaf]));
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(hex(&to_hex(&all)), Some(all));
        // Every other byte is refused, in each place.
        for byte in 0..=127u8 {
            let is_digit = byte.is_ascii_hexdigit();
            let letter = byte as char;
            for text in [
                format!("{letter}"),
                format!("0x{letter}1"),
                format!("0x1{letter}"),
                format!("0x12{letter}"),
            ] {
                assert_eq!(hex(&text).is_some(), is_digit, "{text:?}");
            }
        }
        assert_eq!(hex("0x1é"), None);
        assert_eq!(hex("0x0x"), None);
    }

    /// Every byte at every place among eight, after bytes that could borrow from it.
    #[test]
    fn finds_the_end_of_plain_text() {
        for before in [
            b'a', 0x20, 0x21, 0x23, 0x5b, 0x5d, 0x7f, 0x80, 0xa2, 0xdc, 0xff,
        ] {
            for byte in 0..=255u8 {
                for at in 0..20 {
                    let mut text = [before; 20];
                    text[at] = byte;
                    let is_plain = byte >= 0x20 && byte != b'"' && byte != b'\\';
                    assert_eq!(
                        plain(&text),
                        if is_plain { 20 } else { at },
                        "{byte} at {at}"
                    );
                }
            }
        }
        assert_eq!(plain(b""), 0);
    }

    #[test]
    fn reads_strings() {
        let text = |json: &str| match parse(json.as_bytes()) {
            Ok(Json::Text(text)) => Some(text),
            _ => None,
        };
        assert_eq!(text("\"\""), Some(String::new()));
        assert_eq!(text("\"0xab\""), Some("0xab".to_string()));
        assert_eq!(text("\"a\\nb\\\"c\\\\\""), Some("a\nb\"c\\".to_string()));
        assert_eq!(
            text("\"\\u00e9\\ud83d\\ude00é\""),
            Some("é\u{1f600}é".to_string())
        );
        for bad in [
            "\"",
            "\"a",
            "\"a\\",
            "\"a\\u12",
            "\"a\nb\"",
            "\"a\u{1}\"",
            "\"\\x\"",
            "\"\\ud83d\"",
        ] {
            assert_eq!(text(bad), None, "{bad:?}");
        }
        assert!(parse(b"\"\xff\"").is_err());
    }

    #[test]
    fn counts_values() {
        // The object, its list, the three values there and the other member.
        let text = br#"{"a":[1,"b",null],"c":true}"#;
        assert_eq!(parse_short(text, 6), parse(text));
        assert_eq!(parse_short(text, 5), Err(JsonError(22)));
        assert!(parse_short(b"1", 0).is_err());
    }

    #[test]
    fn writes_numbers_and_bytes_without_a_tree() {
        let mut numbers = vec![0, u64::MAX];
        for bits in 0..64 {
            numbers.extend([1 << bits, (1 << bits) - 1, 0x0123_4567_89ab_cdef >> bits]);
        }
        for number in numbers {
            let mut out = b"n".to_vec();
            put_quantity(&mut out, number);
            assert_eq!(out, format!("n{number:#x}").into_bytes());
        }
        for size in 0..100 {
            let bytes: Vec<u8> = (0..size).map(|index: u8| index.wrapping_mul(37)).collect();
            let mut out = b"b".to_vec();
            put_hex(&mut out, &bytes);
            assert_eq!(out, format!("b{}", to_hex(&bytes)).into_bytes());
        }
    }
}
