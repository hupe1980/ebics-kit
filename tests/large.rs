//! 100 MB through the test bank (plan.md, Performance Goals). Slow: `just large`, which
//! runs it in release mode.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{client, noise};
use ebics_kit::btf;

const SIZE: usize = 100 << 20;

/// The resident set size in bytes, from `ps` (Linux and macOS).
fn rss() -> Option<u64> {
    let out = Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse::<u64>().ok().map(|kib| kib * 1024)
}

/// Runs `f` while a thread samples the resident set size; returns the peak above the
/// level before `f` started.
fn peak_growth(f: impl FnOnce()) -> Option<u64> {
    let base = rss()?;
    let peak = Arc::new(AtomicU64::new(base));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak, stop) = (peak.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(r) = rss() {
                    peak.fetch_max(r, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };
    f();
    stop.store(true, Ordering::Relaxed);
    sampler.join().unwrap();
    Some(peak.load(Ordering::Relaxed).saturating_sub(base))
}

fn report(what: &str, started: Instant, growth: Option<u64>) {
    let mb = |b: u64| b as f64 / f64::from(1 << 20);
    match growth {
        Some(g) => println!(
            "{what}: {:.1?}, peak growth {:.0} MB ({:.2}× the file)",
            started.elapsed(),
            mb(g),
            g as f64 / SIZE as f64
        ),
        None => println!("{what}: {:.1?}, no RSS reading on this platform", started.elapsed()),
    }
}

#[test]
#[ignore = "100 MB; run with `just large`"]
fn a_100_mb_upload_and_download() {
    let (bank, mut client) = client();
    let data = noise(SIZE); // incompressible: the worst case for segments and memory

    let started = Instant::now();
    let session = client.session().clone();
    let prep = peak_growth(|| {
        let mut rng = ebics_kit::SystemRng;
        let mut env = ebics_kit::core::Env::new(ebics_kit::Timestamp::now(), &mut rng);
        let (req, st) = ebics_kit::core::upload::begin(&session, &btf::de::SCT, &data, &mut env).unwrap();
        drop((req, st));
    });
    report("upload preparation (client only)", started, prep);
    let started = Instant::now();
    let up = peak_growth(|| {
        client.upload(&btf::de::SCT, &data).unwrap();
    });
    report("upload", started, up);
    let stored = bank.uploads().pop().unwrap();
    assert_eq!(stored.data.len(), SIZE);
    assert!(stored.data == data);
    drop(stored);

    bank.add_download(&btf::de::CAMT_053, data.clone());
    let started = Instant::now();
    let down = peak_growth(|| {
        let d = client.download(&btf::de::CAMT_053).unwrap().unwrap();
        assert!(d.data == data);
        d.acknowledge().unwrap();
    });
    report("download", started, down);

    // The plan's budget, 3× the file, is for the client side: preparing the upload
    // (compressed, encrypted and segmented data). A whole exchange also counts the test
    // bank's own copies (the stored upload, the queued download and its segments).
    if let Some(g) = prep {
        assert!(g < 3 * SIZE as u64, "client-side peak growth {g} bytes");
    }
    for g in [up, down].into_iter().flatten() {
        assert!(g < 6 * SIZE as u64, "peak growth {g} bytes with the test bank");
    }
}
