// Which version of Bogota a genesis file is for.

use evm::Fork;

const VALIDATOR_KEYS_0: &str = "0000a087e18201adfab5f03b33cb571f7e158344";
const BUILDER_KEYS_0: &str = "00001d225e8c1148b8f9c412a514727f9808ee20";
const BUILDER_KEYS: &str = "b02e5e352e1abbd14ebb6968110cac90270b8483";

/// The last fork of a network with these members in its configuration, and with
/// these contracts in its first state.
fn last_fork(members: &str, contracts: &[(&str, &str)]) -> Result<Fork, String> {
    let mut accounts = Vec::new();
    for (address, code) in contracts {
        accounts.push(format!(
            r#""0x{address}": {{"balance": "0x1", "code": "0x{code}"}}"#
        ));
    }
    let text = format!(
        r#"{{"config": {{"chainId": 7, {members} "terminalTotalDifficulty": 0, "shanghaiTime": 0,
        "cancunTime": 0, "pragueTime": 0, "osakaTime": 0, "bpo1Time": 0, "bpo2Time": 0,
        "amsterdamTime": 0, "bogotaTime": 15000}},
        "gasLimit": "0x1c9c380", "alloc": {{{}}}}}"#,
        accounts.join(",")
    );
    let (config, _) = genesis::read(&json::parse(text.as_bytes()).unwrap())?;
    Ok(config.forks.last().unwrap().1.fork)
}

#[test]
fn shows_in_the_first_state() {
    let both = [(VALIDATOR_KEYS_0, "00"), (BUILDER_KEYS_0, "00")];
    assert_eq!(last_fork("", &both), Ok(Fork::Bogota));
    // The network creates the other one later. It can have ether before.
    assert_eq!(last_fork("", &both[..1]), Ok(Fork::Bogota));
    assert_eq!(last_fork("", &both[1..]), Ok(Fork::Bogota));
    let no_code = [(VALIDATOR_KEYS_0, ""), (BUILDER_KEYS_0, "00")];
    assert_eq!(last_fork("", &no_code), Ok(Fork::Bogota));

    assert_eq!(last_fork("", &[(BUILDER_KEYS, "00")]), Ok(Fork::Bogota1));
    assert_eq!(last_fork("", &[]), Ok(Fork::Bogota1));
}

#[test]
fn can_be_named() {
    assert_eq!(last_fork(r#""hegotaDevnet": 0,"#, &[]), Ok(Fork::Bogota));
    assert_eq!(last_fork(r#""hegotaDevnet": 1,"#, &[]), Ok(Fork::Bogota1));
    assert!(last_fork(r#""hegotaDevnet": 2,"#, &[]).is_err());
}

#[test]
fn independent_frame_upgrades() {
    let schedule = |options: &str| {
        let text = format!(
            r#"{{"config":{{"chainId":7,"terminalTotalDifficulty":0,
            "bogotaTime":10,"hegotaDevnet":1,"blobSchedule":{{"bogota":{{"max":33}}}},{options}}},
            "gasLimit":"0x1c9c380","alloc":{{}}}}"#
        );
        genesis::read(&json::parse(text.as_bytes()).unwrap()).map(|v| v.0)
    };
    let c = schedule(r#""eip8288":true,"eip8288Time":"0x14","frameGasTime":30"#).unwrap();
    for (t, f) in [
        (19, Fork::Bogota1),
        (20, Fork::Bogota8288),
        (29, Fork::Bogota8288),
        (30, Fork::Bogota8288V2),
    ] {
        let r = c.rules_at(t).unwrap();
        assert_eq!((r.fork, r.blob_max), (f, 33));
    }
    let gas_first = schedule(r#""eip8288Time":21,"frameGasTime":11"#).unwrap();
    assert_eq!(gas_first.rules_at(11).unwrap().fork, Fork::Bogota9000);
    assert_eq!(gas_first.rules_at(21).unwrap().fork, Fork::Bogota8288V2);
    let both = schedule(r#""eip8288Time":10,"frameGasTime":10"#).unwrap();
    assert_eq!(both.forks.iter().filter(|(t, _)| *t == 10).count(), 1);
    assert_eq!(both.rules_at(10).unwrap().fork, Fork::Bogota8288V2);
    let legacy = schedule(r#""eip8288":true"#).unwrap();
    assert_eq!(legacy.rules_at(10).unwrap().fork, Fork::Bogota8288);
    for bad in [
        r#""eip8288Time":9"#,
        r#""frameGasTime":8"#,
        r#""eip8288":false,"eip8288Time":10"#,
        r#""eip8288":"true""#,
    ] {
        assert!(schedule(bad).is_err(), "{bad}");
    }
}
