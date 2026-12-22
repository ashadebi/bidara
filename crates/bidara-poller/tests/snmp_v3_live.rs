//! Live SNMPv3 test against a real net-snmp agent.
//! Ignored by default; run with a local snmpd configured with users:
//!   authpriv   SHA    authpass123 / AES    privpass123
//!   authonly   SHA256 authpass256 (authNoPriv)
//!   desuser    MD5    authpassmd5 / DES    privpassdes
//!   aes256user SHA256 authpass256 / AES256 privpass256
//!   noauthuser (noAuthNoPriv)
//! on udp:127.0.0.1:1161 (override BIDARA_TEST_SNMP_ADDR).
use bidara_poller::snmp::{parse_oid, AuthProtocol, PrivProtocol, SnmpTarget, V3Config};
use std::time::Duration;

fn target(user: &str, auth: AuthProtocol, ap: &str, privp: PrivProtocol, pp: &str) -> SnmpTarget {
    let addr = std::env::var("BIDARA_TEST_SNMP_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:1161".into())
        .parse()
        .unwrap();
    SnmpTarget {
        addr,
        version: 3,
        community: String::new(),
        timeout: Duration::from_millis(2000),
        retries: 1,
        v3: Some(V3Config::new(
            user.into(),
            auth,
            ap.into(),
            privp,
            pp.into(),
            String::new(),
        )),
    }
}

#[tokio::test]
#[ignore = "needs local snmpd with v3 users"]
async fn v3_live_against_net_snmp() {
    let uptime = parse_oid(".1.3.6.1.2.1.1.3.0").unwrap();
    let cases = [
        (
            "authpriv SHA+AES128",
            target(
                "authpriv",
                AuthProtocol::Sha1,
                "authpass123",
                PrivProtocol::Aes128,
                "privpass123",
            ),
        ),
        (
            "authonly SHA256",
            target(
                "authonly",
                AuthProtocol::Sha256,
                "authpass256",
                PrivProtocol::None,
                "",
            ),
        ),
        (
            "desuser MD5+DES",
            target(
                "desuser",
                AuthProtocol::Md5,
                "authpassmd5",
                PrivProtocol::Des,
                "privpassdes",
            ),
        ),
        (
            "aes256user SHA256+AES256",
            target(
                "aes256user",
                AuthProtocol::Sha256,
                "authpass256",
                PrivProtocol::Aes256,
                "privpass256",
            ),
        ),
        (
            "noauthuser",
            target("noauthuser", AuthProtocol::None, "", PrivProtocol::None, ""),
        ),
    ];
    for (name, t) in &cases {
        let map = t
            .get_many(std::slice::from_ref(&uptime))
            .await
            .unwrap_or_else(|e| panic!("{name} GET failed: {e}"));
        let v = map[".1.3.6.1.2.1.1.3.0"].as_f64().expect("uptime numeric");
        println!("{name}: sysUpTime={v}");
        assert!(v >= 0.0);
        let rows = t
            .walk(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2])
            .await
            .unwrap_or_else(|e| panic!("{name} walk failed: {e}"));
        println!("{name}: ifDescr walk {} rows", rows.len());
        assert!(!rows.is_empty(), "{name} walk empty");
    }
    // Wrong auth password must fail cleanly (no hang, clear error).
    let bad = target(
        "authpriv",
        AuthProtocol::Sha1,
        "wrongpassword",
        PrivProtocol::Aes128,
        "privpass123",
    );
    let err = bad
        .get_many(std::slice::from_ref(&uptime))
        .await
        .expect_err("wrong password must fail");
    println!("wrong password error: {err}");
    // Wrong priv password must fail cleanly too.
    let bad_priv = target(
        "authpriv",
        AuthProtocol::Sha1,
        "authpass123",
        PrivProtocol::Aes128,
        "wrongprivpass",
    );
    let err = bad_priv
        .get_many(std::slice::from_ref(&uptime))
        .await
        .expect_err("wrong priv password must fail");
    println!("wrong priv error: {err}");
}
