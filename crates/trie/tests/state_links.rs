use rlp::{put_bytes, put_list};
use trie::state_links;

// A 63-nibble extension followed by an inline branch and two inline
// storage leaves. The final nibble comes from the branch.
fn extension(nibbles: usize, children: usize) -> Vec<u8> {
    let mut compact = vec![0; 1 + nibbles / 2];
    compact[0] = if nibbles % 2 == 1 { 0x10 } else { 0 };
    let mut fields = Vec::new();
    put_bytes(&mut fields, &compact);
    let mut links = Vec::new();
    for i in 0..children {
        links.extend_from_slice(&[0xc2, 0x20, 1 + i as u8]);
    }
    links.extend_from_slice(&vec![0x80; 17 - children]);
    put_list(&mut fields, &links);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

#[test]
fn checks_inline_nodes_and_secure_key_depth() {
    let node = extension(63, 2);
    let mut links = state_links(&node, 0, false).unwrap();
    links.values.sort();
    assert_eq!(links.values, [(vec![1], 0), (vec![2], 0)]);
    assert!(links.hashes.is_empty());
    assert!(state_links(&node, 0, true).is_err());
    assert!(state_links(&node, 1, false).is_err());
    assert!(state_links(&extension(62, 2), 0, false).is_err());
    assert!(state_links(&extension(63, 1), 0, false).is_err());
    assert!(state_links(&[0xc2, 0x20, 1], 64, false).is_err());
}
