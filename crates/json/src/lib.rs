// Reading and writing JSON.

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
    Written(String),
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

const DIGITS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// `0x` and two digits for each byte.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize]);
        out.push(DIGITS[(byte & 15) as usize]);
    }
    out
}

/// Writes a value, without spaces.
pub fn write(value: &Json) -> String {
    let mut out = String::new();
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
                out.push(DIGITS[(code >> 4) as usize]);
                out.push(DIGITS[(code & 15) as usize]);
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
    let digits = text.as_bytes();
    let mut at = 0;
    if digits.len() >= 2 && digits[0] == b'0' && (digits[1] == b'x' || digits[1] == b'X') {
        at = 2;
    }
    let mut out = Vec::with_capacity((digits.len() - at).div_ceil(2));
    if (digits.len() - at) % 2 == 1 {
        out.push(digit(digits[at])?);
        at += 1;
    }
    while at < digits.len() {
        out.push(digit(digits[at])? << 4 | digit(digits[at + 1])?);
        at += 2;
    }
    Some(out)
}

fn digit(byte: u8) -> Option<u8> {
    if byte >= b'0' && byte <= b'9' {
        Some(byte - b'0')
    } else if byte >= b'a' && byte <= b'f' {
        Some(byte - b'a' + 10)
    } else if byte >= b'A' && byte <= b'F' {
        Some(byte - b'A' + 10)
    } else {
        None
    }
}

/// Reads a whole text.
pub fn parse(text: &[u8]) -> Result<Json, JsonError> {
    let mut parser = Parser { text, at: 0 };
    let value = parser.value(0)?;
    parser.space();
    if parser.at != text.len() {
        return Err(JsonError(parser.at));
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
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
        if depth > DEPTH_LIMIT {
            return self.fail();
        }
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
            while self.at < self.text.len() && self.peek() >= 0x20 {
                if self.peek() == b'"' || self.peek() == b'\\' {
                    break;
                }
                self.at += 1;
            }
            out.push_str(&self.copy(start)?);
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
