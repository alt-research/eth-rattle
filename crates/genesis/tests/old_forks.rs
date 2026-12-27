// Networks from before the merge.

fn dao_block(members: &str) -> Option<u64> {
    let text = format!(
        r#"{{"config": {{"chainId": 11155111, "homesteadBlock": 0, "eip150Block": 0,
        "eip155Block": 0, "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0,
        "petersburgBlock": 0, "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0,
        "terminalTotalDifficulty": 17000000000000000{members}}}, "alloc": {{}}}}"#
    );
    let (config, _) = genesis::read(&json::parse(text.as_bytes()).unwrap()).unwrap();
    config.dao_block
}

/// Geth's file for Sepolia says that it is for the fork, which it never had.
#[test]
fn a_fork_for_the_dao_needs_a_block() {
    assert_eq!(dao_block(""), None);
    assert_eq!(dao_block(r#", "daoForkSupport": true"#), None);
    assert_eq!(dao_block(r#", "daoForkBlock": 5"#), None);
    let both = r#", "daoForkSupport": true, "daoForkBlock": 5"#;
    assert_eq!(dao_block(both), Some(5));
}
