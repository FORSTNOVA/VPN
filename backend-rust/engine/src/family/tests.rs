use super::*;
use std::future::pending;
use std::sync::atomic::{AtomicUsize, Ordering};

const VIDEO: &str = "fixture.bilivideo.com";
fn pair() -> (SocketAddr, SocketAddr) {
    (
        "192.0.2.90:443".parse().unwrap(),
        "[2001:db8::1]:443".parse().unwrap(),
    )
}

fn verified(peer: SocketAddr, until: Instant) -> Option<Record> {
    Some(Record {
        peer: Some(peer),
        until,
    })
}

#[test]
fn scopes_only_public_video_initials_and_recognizes_both_quic_versions() {
    let mut data = vec![0; 1200];
    data[..6].copy_from_slice(&[0xc3, 0, 0, 0, 1, 8]);
    assert!(initial(&data));
    assert!(!initial(&data[..1199]));
    data[0] = 0xe0;
    assert!(!initial(&data));
    data[..6].copy_from_slice(&[0xdf, 0x6b, 0x33, 0x43, 0xcf, 20]);
    assert!(initial(&data));
    data[5] = 21;
    assert!(!initial(&data));
    data[5] = 8;
    data[4] = 0;
    assert!(!initial(&data));
    for ip in [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.1.1",
        "172.16.1.1",
        "192.168.0.1",
        "198.18.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "255.255.255.255",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:a00:1",
        "2001:db8::5",
    ] {
        assert!(!public(ip.parse().unwrap()), "{ip}");
    }
    assert!(public("1.1.1.1".parse().unwrap()));
    assert!(public("2606:4700:4700::1111".parse().unwrap()));
    for name in [
        "bilivideo.com",
        VIDEO,
        "cdn.bilivideo.cn",
        "a.edge.mountaintoys.cn",
    ] {
        assert!(crate::domestic::video_origin(name));
    }
    for name in [
        "notbilivideo.com",
        "cdn.bilivideo.com.example",
        "bilibili.com",
        "example.test",
    ] {
        assert!(!crate::domestic::video_origin(name));
    }
}

#[tokio::test]
async fn preference_never_crosses_addresses_ports_names_networks_or_process_rules() {
    let (a, b) = pair();
    let until = Instant::now() + MAX_AGE;
    let s = Selector::default();
    let allow = |_| Ok(true);
    let selected = s
        .choose(VIDEO, a, until, &allow, async { None }, async {
            Ok(verified(b, until))
        })
        .await
        .unwrap();
    assert_eq!(selected, Some(b));
    assert_eq!(
        s.choose(
            VIDEO,
            a,
            until,
            &allow,
            async { panic!("cache missed") },
            pending()
        )
        .await
        .unwrap(),
        Some(b)
    );
    assert_eq!(
        s.choose(
            VIDEO,
            a,
            until,
            &|ip| Ok(ip != b.ip()),
            pending(),
            pending()
        )
        .await
        .unwrap(),
        None
    );
    let error = s
        .choose(
            VIDEO,
            a,
            until,
            &|_| Err(io::Error::other("country DB failed")),
            pending(),
            pending(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "country DB failed");
    for (name, primary) in [
        (VIDEO, "192.0.2.88:443".parse().unwrap()),
        (VIDEO, "192.0.2.90:486".parse().unwrap()),
        ("other.bilivideo.com", a),
    ] {
        assert_eq!(
            s.choose(
                name,
                primary,
                until,
                &allow,
                async { verified(primary, until) },
                pending()
            )
            .await
            .unwrap(),
            Some(primary)
        );
    }
    assert_eq!(s.report()["hits"], 1);
    assert_eq!(s.report()["policyLimited"], 1);
    let other = Selector::default();
    assert_eq!(
        other
            .choose(
                VIDEO,
                a,
                until,
                &allow,
                async { verified(a, until) },
                pending()
            )
            .await
            .unwrap(),
        Some(a)
    );
}

#[tokio::test]
async fn expires_at_shorter_dns_ttl_and_suppresses_a_failed_probe_storm() {
    let (a, b) = pair();
    let now = Instant::now();
    let until = now + MAX_AGE;
    let s = Selector::default();
    assert_eq!(
        s.choose(VIDEO, a, until, &|_| Ok(true), async { None }, async {
            Ok(verified(b, now))
        })
        .await
        .unwrap(),
        Some(b)
    );
    assert_eq!(
        s.choose(VIDEO, a, until, &|_| Ok(true), async { None }, async {
            Ok(None)
        })
        .await
        .unwrap(),
        None
    );
    assert_eq!(
        s.choose(
            VIDEO,
            a,
            until,
            &|_| Ok(true),
            async { panic!("negative cache missed") },
            pending()
        )
        .await
        .unwrap(),
        None
    );
    assert_eq!(s.report()["hits"], 1);
    assert_eq!(s.report()["unverified"], 2);
    assert_eq!(s.report()["ipv4"], 0);
}

#[tokio::test(start_paused = true)]
async fn fast_success_saves_aaaa_and_slow_primary_is_not_a_serial_timeout() {
    let (a, b) = pair();
    let s = Selector::default();
    let until = Instant::now() + MAX_AGE;
    assert_eq!(
        s.choose(
            VIDEO,
            a,
            until,
            &|_| Ok(true),
            async { verified(a, until) },
            async { panic!("redundant AAAA") }
        )
        .await
        .unwrap(),
        Some(a)
    );
    let at = tokio::time::Instant::now();
    let peer = s
        .choose(
            "new.bilivideo.com",
            a,
            until,
            &|_| Ok(true),
            pending(),
            async { Ok(verified(b, until)) },
        )
        .await
        .unwrap();
    assert_eq!(peer, Some(b));
    assert!(at.elapsed() <= Duration::from_millis(200));
}

#[tokio::test]
async fn simultaneous_first_datagrams_share_work_and_cancel_releases_the_slot() {
    let (a, b) = pair();
    let s = Selector::default();
    let until = Instant::now() + MAX_AGE;
    let allow = |_| Ok(true);
    let calls = AtomicUsize::new(0);
    let lookup = || {
        s.choose(
            VIDEO,
            a,
            until,
            &allow,
            async {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
                None
            },
            async { Ok(verified(b, until)) },
        )
    };
    let (x, y, z) = tokio::join!(lookup(), lookup(), lookup());
    for result in [x, y, z] {
        assert_eq!(result.unwrap(), Some(b));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(s.report()["hits"], 2);
    let other = "new.bilivideo.com";
    assert!(tokio::time::timeout(
        Duration::from_millis(10),
        s.choose(other, a, until, &allow, pending(), pending())
    )
    .await
    .is_err());
    assert_eq!(s.active.available_permits(), ACTIVE);
    assert_eq!(
        s.choose(
            other,
            a,
            until,
            &allow,
            async { verified(a, until) },
            pending()
        )
        .await
        .unwrap(),
        Some(a)
    );
}

#[tokio::test]
async fn overload_cannot_trigger_unbounded_work_or_choose_an_unverified_address() {
    let (a, _) = pair();
    let s = Selector::default();
    let until = Instant::now() + MAX_AGE;
    let permits = s.active.acquire_many(ACTIVE as u32).await.unwrap();
    assert_eq!(
        s.choose(VIDEO, a, until, &|_| Ok(true), pending(), pending())
            .await
            .unwrap(),
        None
    );
    drop(permits);
    for i in 0..CAPACITY {
        let slot = s.slot(&i.to_string(), a).unwrap();
        *slot.lock().await = verified(a, until);
    }
    assert!(s.slot("over", a).is_none());
    let slot = s.slot("0", a).unwrap();
    *slot.lock().await = verified(a, Instant::now());
    drop(slot);
    assert!(s.slot("next", a).is_some());
    assert_eq!(s.slots.lock().unwrap().len(), CAPACITY);
    assert_eq!(s.report()["capacityLimited"], 2);
}
