//! Exercise the actual Rust and Lua key builders on a disposable one-node cluster.
//! Cluster mode supports database zero only. Never use the shared Redis test URL.

mod support;

use std::time::Duration;

use common::types::Partition;
use proxyx_store::Hot;
use support::{RawRedis, TestResult, org, seed_static, static_grant};

async fn slot(conn: &mut RawRedis, key: &str) -> redis::RedisResult<u16> {
    redis::cmd("CLUSTER")
        .arg("KEYSLOT")
        .arg(key)
        .query_async(conn)
        .await
}

// Inspect the keys emitted by this fixture, not a second implementation of the
// key constructors. The cluster starts empty and has no other clients writing.
async fn check_slots(
    conn: &mut RawRedis,
    partition: u16,
    owner: u16,
    required: &[&str],
) -> TestResult {
    let mut families = std::collections::BTreeSet::new();
    let mut cursor = 0_u64;
    loop {
        let (next, keys): (u64, Vec<String>) =
            redis::cmd("SCAN").arg(cursor).query_async(conn).await?;
        for key in keys {
            let (family, _) = key.split_once(':').ok_or("missing key family")?;
            let expected = match family {
                "orgtun" | "orgtunx" | "orgtunp" => owner,
                _ => partition,
            };
            assert_eq!(slot(conn, &key).await?, expected, "wrong slot for {family}");
            families.insert(family.to_owned());
        }
        cursor = next;
        if cursor == 0 {
            break;
        }
    }
    for family in required {
        assert!(families.contains(*family), "missing key family {family}");
    }
    Ok(())
}

#[tokio::test]
async fn partition_and_org_scripts_keep_separate_slot_boundaries() -> TestResult {
    let Ok(url) = std::env::var("PROXYX_TEST_CLUSTER_URL") else {
        eprintln!("SKIP: PROXYX_TEST_CLUSTER_URL is not set");
        return Ok(());
    };
    let mut conn = redis::Client::open(url.as_str())?
        .get_multiplexed_async_connection()
        .await?;
    let size: u64 = redis::cmd("DBSIZE").query_async(&mut conn).await?;
    assert_eq!(size, 0, "use an empty disposable cluster");
    let hot = Hot::connect(&url).await?;
    let p = Partition {
        provider: "slotprovider".parse()?,
        region: "fr".parse()?,
    };
    seed_static(&hot, &p, &[1]).await?;
    let tenant = org("slot-test")?;
    let partition = slot(&mut conn, &p.tag()).await?;
    let owner = slot(&mut conn, &tenant.to_string()).await?;
    assert_ne!(
        partition, owner,
        "the two fixtures must exercise distinct slots"
    );
    let ttl = Duration::from_secs(60);
    let reservation = hot.reserve_create(&p, 3).await?.ok_or("reservation")?;
    check_slots(&mut conn, partition, owner, &["ready", "unit", "reserve"]).await?;
    assert!(hot.create_start(&p, &reservation, "pending", ttl).await?);
    let grant = static_grant(&hot, &p, &tenant, "first").await?;
    assert!(hot.tunnel_touch(&grant.tunnel, ttl).await?);
    check_slots(
        &mut conn,
        partition,
        owner,
        &["creating", "lease", "tun", "orgtun"],
    )
    .await?;
    hot.tunnel_close(&grant.tunnel).await?;
    assert!(!hot.tunnel_touch(&grant.tunnel, ttl).await?);
    check_slots(&mut conn, partition, owner, &["tunx", "orgtunx"]).await
}
