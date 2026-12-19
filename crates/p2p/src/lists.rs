// Lists of nodes that somebody keeps in the domain name system, as of EIP-1459, and what
// it takes to ask that system for a text.

use curves::expand;
use hashes::keccak256;

use crate::record::{Record, is_signed};
use crate::rlpx::PublicKey;

const LIST: &str = "enrtree://";
const ROOT: &str = "enrtree-root:v1 ";
const BRANCH: &str = "enrtree-branch:";
const NODE: &str = "enr:";

/// Where a list is, and whose signature it has.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ListName {
    pub key: PublicKey,
    pub domain: String,
}

/// The first text of a list. It has the names of the others, which are in front of the
/// list's own name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Root {
    pub nodes: String,
    pub lists: String,
    /// The newest has the highest.
    pub number: u64,
}

/// Any other text.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Entry {
    /// The names of more texts.
    Branch(Vec<String>),
    List(ListName),
    Node(Record),
}

/// Reads digits that have `bits` bits each. What is left over at the end has to be zero.
fn decode(text: &str, bits: u32, digit: impl Fn(u8) -> Option<u8>) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let (mut value, mut count) = (0u32, 0);
    for byte in text.bytes() {
        value = value << bits | digit(byte)? as u32;
        count += bits;
        if count >= 8 {
            count -= 8;
            out.push((value >> count) as u8);
            value &= (1 << count) - 1;
        }
    }
    if count >= bits || value != 0 {
        return None;
    }
    Some(out)
}

fn base32(text: &str) -> Option<Vec<u8>> {
    decode(text, 5, |byte| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    })
}

/// In the form for addresses on the web.
fn base64(text: &str) -> Option<Vec<u8>> {
    decode(text, 6, |byte| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    })
}

/// Part of a hash, as the name of a text.
fn read_hash(name: &str) -> Option<Vec<u8>> {
    let hash = base32(name)?;
    if hash.len() < 12 || hash.len() > 32 {
        return None;
    }
    Some(hash)
}

impl ListName {
    /// Reads a name such as `enrtree://KEY@nodes.example.org`.
    pub fn read(text: &str) -> Option<ListName> {
        let (key, domain) = text.strip_prefix(LIST)?.split_once('@')?;
        let short: [u8; 33] = base32(key)?.try_into().ok()?;
        // It also has to be a name that can be asked for.
        ask(0, domain)?;
        Some(ListName {
            key: expand(&short)?,
            domain: String::from(domain),
        })
    }
}

impl Root {
    /// Reads the first text, if the owner of the key has signed it.
    pub fn read(text: &str, key: &PublicKey) -> Option<Root> {
        let (signed, signature) = text.split_once(" sig=")?;
        let mut parts = signed.strip_prefix(ROOT)?.split(' ');
        let nodes = parts.next()?.strip_prefix("e=")?;
        let lists = parts.next()?.strip_prefix("l=")?;
        let number = parts.next()?.strip_prefix("seq=")?.parse().ok()?;
        read_hash(nodes)?;
        read_hash(lists)?;
        let signature = base64(signature)?;
        if parts.next().is_some() || signature.len() != 65 {
            return None;
        }
        // The last byte only says which of two keys it is.
        let signature = signature[..64].try_into().ok()?;
        if !is_signed(&keccak256(signed.as_bytes()), &signature, key) {
            return None;
        }
        Some(Root {
            nodes: String::from(nodes),
            lists: String::from(lists),
            number,
        })
    }
}

impl Entry {
    /// Reads the text with this name, which says what its hash is.
    pub fn read(text: &str, name: &str) -> Option<Entry> {
        if !keccak256(text.as_bytes()).starts_with(&read_hash(name)?) {
            return None;
        }
        if text.starts_with(LIST) {
            return ListName::read(text).map(Entry::List);
        }
        if let Some(node) = text.strip_prefix(NODE) {
            return Record::read(&base64(node)?).map(Entry::Node);
        }
        let mut names = Vec::new();
        let all = text.strip_prefix(BRANCH)?;
        if !all.is_empty() {
            for name in all.split(',') {
                read_hash(name)?;
                names.push(String::from(name));
            }
        }
        Some(Entry::Branch(names))
    }
}

// Questions and answers, as of RFC 1035.

/// The kinds of records for texts, and for what a question says about itself.
const TEXT: u16 = 16;
const OPTIONS: u16 = 41;
/// The longest answer in one packet. Longer ones don't always get through.
pub const MOST_ANSWER: usize = 1232;
/// A name can refer to the end of an earlier one, but not for ever.
const MOST_STEPS: usize = 128;

/// What an answer has.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    Text(String),
    /// There is no such text.
    Nothing,
    /// It is too long for a packet. Somebody has to ask over a connection.
    TooLong,
}

/// Asks for the text with a name.
pub fn ask(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 29);
    // It is a question that the other one should answer even if it has to ask others.
    for number in [id, 0x0100, 1, 0, 0, 1] {
        out.extend_from_slice(&number.to_be_bytes());
    }
    if name.len() > 253 || !name.is_ascii() {
        return None;
    }
    for part in name.split('.') {
        if part.is_empty() || part.len() > 63 {
            return None;
        }
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.push(0);
    for number in [TEXT, 1] {
        out.extend_from_slice(&number.to_be_bytes());
    }
    // How long the answer may be.
    out.push(0);
    for number in [OPTIONS, MOST_ANSWER as u16, 0, 0, 0] {
        out.extend_from_slice(&number.to_be_bytes());
    }
    Some(out)
}

struct Parts<'a> {
    all: &'a [u8],
    at: usize,
}

impl<'a> Parts<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let some = self.all.get(self.at..self.at + count)?;
        self.at += count;
        Some(some)
    }

    fn number(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some((bytes[0] as u16) << 8 | bytes[1] as u16)
    }

    fn skip_name(&mut self) -> Option<()> {
        for _ in 0..MOST_STEPS {
            let size = self.take(1)?[0] as usize;
            if size >= 0xc0 {
                // The rest is elsewhere.
                self.take(1)?;
                return Some(());
            }
            if size == 0 {
                return Some(());
            }
            self.take(size)?;
        }
        None
    }
}

/// Reads the answer to a question. Returns nothing if it isn't one.
pub fn read_answer(question: &[u8], answer: &[u8]) -> Option<Answer> {
    let mut parts = Parts { all: answer, at: 0 };
    let id = parts.number()?;
    let flags = parts.number()?;
    let count = parts.number()?;
    let answers = parts.number()?;
    parts.take(4)?;
    if question.get(..2)? != id.to_be_bytes() || flags & 0x8000 == 0 || count != 1 {
        return None;
    }
    let start = parts.at;
    parts.skip_name()?;
    parts.take(4)?;
    // Some change which letters are capital.
    let asked = question.get(start..parts.at)?;
    if !answer[start..parts.at].eq_ignore_ascii_case(asked) {
        return None;
    }
    if flags & 0x0200 != 0 {
        return Some(Answer::TooLong);
    }
    match flags & 0xf {
        0 => (),
        3 => return Some(Answer::Nothing),
        // It couldn't find out.
        _ => return None,
    }
    for _ in 0..answers {
        parts.skip_name()?;
        let kind = parts.number()?;
        parts.take(6)?;
        let size = parts.number()? as usize;
        let data = parts.take(size)?;
        if kind != TEXT {
            continue;
        }
        // A text is cut into pieces of up to 255 bytes.
        let mut text = Vec::new();
        let mut rest = Parts { all: data, at: 0 };
        while rest.at < data.len() {
            let size = rest.take(1)?[0] as usize;
            text.extend_from_slice(rest.take(size)?);
        }
        // Other texts can have the same name.
        match String::from_utf8(text) {
            Ok(text) if text.starts_with("enr") => return Some(Answer::Text(text)),
            _ => (),
        }
    }
    Some(Answer::Nothing)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list from geth's tests (`p2p/dnsdisc/client_test.go`).
    const NAME: &str = "enrtree://AKPYQIUQIL7PSIACI32J7FGZW56E5FKHEFCCOFHILBIMW3M6LWXS2@n";
    const FIRST: &str = "enrtree-root:v1 e=JWXYDBPXYWG6FX3GMDIBFA6CJ4 \
         l=C7HRFPF3BLGF3YR4DY5KX3SMBE seq=1 sig=o908WmNp7LibOfPsr4btQwatZJ5URBr2ZAuxvK4UWH\
         lsB9sUOTJQaGAlLPVAhM__XJesCHxLISo94z5Z2a463gA";
    const ENTRIES: [(&str, &str); 5] = [
        (
            "C7HRFPF3BLGF3YR4DY5KX3SMBE",
            "enrtree://AM5FCQLWIZX2QFPNJAP7VUERCCRNGRHWZG3YYHIUV7BVDQ5FDPRT2@morenodes.example.org",
        ),
        (
            "JWXYDBPXYWG6FX3GMDIBFA6CJ4",
            "enrtree-branch:2XS2367YHAXJFGLZHVAWLQD4ZY,H4FHT4B454P6UXFD7JCYQ5PWDY,\
             MHTDO6TMUBRIA2XWG5LUDACK24",
        ),
        (
            "2XS2367YHAXJFGLZHVAWLQD4ZY",
            "enr:-HW4QOFzoVLaFJnNhbgMoDXPnOvcdVuj7pDpqRvh6BRDO68aVi5ZcjB3vzQRZH2IcLBGHzo8uUN3s\
             nqmgTiE56CH3AMBgmlkgnY0iXNlY3AyNTZrMaECC2_24YYkYHEgdzxlSNKQEnHhuNAbNlMlWJxrJxbAFvA",
        ),
        (
            "H4FHT4B454P6UXFD7JCYQ5PWDY",
            "enr:-HW4QAggRauloj2SDLtIHN1XBkvhFZ1vtf1raYQp9TBW2RD5EEawDzbtSmlXUfnaHcvwOizhVYLtr\
             7e6vw7NAf6mTuoCgmlkgnY0iXNlY3AyNTZrMaECjrXI8TLNXU0f8cthpAMxEshUyQlK-AM0PW2wfrnacNI",
        ),
        (
            "MHTDO6TMUBRIA2XWG5LUDACK24",
            "enr:-HW4QLAYqmrwllBEnzWWs7I5Ev2IAs7x_dZlbYdRdMUx5EyKHDXp7AV5CkuPGUPdvbv1_Ms1CPfhc\
             GCvSElSosZmyoqAgmlkgnY0iXNlY3AyNTZrMaECriawHKWdDRk2xeZkrOXBQ0dfMFLHY4eENZwdufn1S1o",
        ),
    ];

    #[test]
    fn reads_a_list() {
        let name = ListName::read(NAME).unwrap();
        assert_eq!(name.domain, "n");
        let root = Root::read(FIRST, &name.key).unwrap();
        assert_eq!((root.number, root.lists.as_str()), (1, ENTRIES[0].0));
        let mut keys = std::collections::BTreeSet::new();
        for (name, text) in ENTRIES {
            match Entry::read(text, name).unwrap() {
                Entry::Branch(names) => {
                    assert_eq!(root.nodes, name);
                    assert_eq!(names, [ENTRIES[2].0, ENTRIES[3].0, ENTRIES[4].0]);
                }
                Entry::List(other) => assert_eq!(other.domain, "morenodes.example.org"),
                Entry::Node(record) => {
                    assert!(keys.insert(record.key));
                    assert_eq!((record.ip, record.fork), (None, None));
                }
            }
            // Any other text isn't the one with that name.
            assert_eq!(Entry::read(&format!("{text}A"), name), None);
            assert_eq!(Entry::read(text, "AAAAAAAAAAAAAAAAAAAAAAAAAA"), None);
        }
        assert_eq!(keys.len(), 3);
    }

    #[test]
    fn refuses_other_roots() {
        let key = ListName::read(NAME).unwrap().key;
        for (one, other) in [
            ("seq=1", "seq=2"),
            (" l=C", " l=D"),
            ("sig=o9", "sig=o8"),
            ("v1", "v2"),
            (" seq=1", ""),
            ("seq=1", "seq=1 a=b"),
        ] {
            assert!(FIRST.contains(one));
            assert_eq!(Root::read(&FIRST.replacen(one, other, 1), &key), None);
        }
        let mut other = key;
        other[0] ^= 1;
        assert_eq!(Root::read(FIRST, &other), None);
        for name in ["", "enrtree://n", "enrtree://AAAA@n", "enrtree://@"] {
            assert_eq!(ListName::read(name), None);
        }
        assert_eq!(ListName::read(&NAME.replace("@n", "@")), None);
        assert_eq!(ListName::read(&NAME.replace("@n", "@a..b")), None);
    }

    /// An answer with one name that refers to the question.
    fn answer(question: &[u8], flags: u16, kind: u16, pieces: &[&str]) -> Vec<u8> {
        let mut out = question[..question.len() - 11].to_vec();
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        out[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
        out.extend_from_slice(&[0xc0, 12]);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        let size: usize = pieces.iter().map(|piece| piece.len() + 1).sum();
        out.extend_from_slice(&(size as u16).to_be_bytes());
        for piece in pieces {
            out.push(piece.len() as u8);
            out.extend_from_slice(piece.as_bytes());
        }
        out
    }

    #[test]
    fn questions_and_answers() {
        let question = ask(0x1234, "ab.example").unwrap();
        let start = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
        assert_eq!(question[..12], start);
        assert_eq!(question[12..28], *b"\x02ab\x07example\0\0\x10\0\x01");
        for name in ["", ".", "a.", &"a".repeat(64), &"a.".repeat(130)] {
            assert_eq!(ask(1, name), None);
        }

        let right = answer(&question, 0x8180, TEXT, &["enrtree-", "branch:"]);
        let text = Answer::Text(String::from("enrtree-branch:"));
        assert_eq!(read_answer(&question, &right), Some(text.clone()));
        let mut capital = right.clone();
        capital[13] = b'A';
        assert_eq!(read_answer(&question, &capital), Some(text));
        for (flags, kind, wanted) in [
            (0x8183, TEXT, Some(Answer::Nothing)),
            (0x8380, TEXT, Some(Answer::TooLong)),
            (0x8182, TEXT, None),
            (0x0100, TEXT, None),
            (0x8180, 5, Some(Answer::Nothing)),
        ] {
            let other = answer(&question, flags, kind, &["enr:"]);
            assert_eq!(read_answer(&question, &other), wanted);
        }
        let other = answer(&question, 0x8180, TEXT, &["v=spf1 -all"]);
        assert_eq!(read_answer(&question, &other), Some(Answer::Nothing));

        // One for another question, and any that end too early.
        let others = [ask(0x1235, "ab.example"), ask(0x1234, "ac.example")];
        for other in others {
            assert_eq!(read_answer(&other.unwrap(), &right), None);
        }
        for size in 0..right.len() {
            assert_eq!(read_answer(&question, &right[..size]), None);
        }
        // Whatever comes, it ends.
        let mut random = crate::Random::new([5; 32]);
        for _ in 0..20_000 {
            let bits = random.take();
            let mut other = right.clone();
            for pair in bits[..6].chunks(2) {
                let at = pair[0] as usize % other.len();
                other[at] = pair[1];
            }
            let _ = read_answer(&question, &other);
        }
    }
}
