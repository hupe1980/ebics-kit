# CI sets this for every job. A local gate that does not deny warnings cannot
# reproduce a CI failure.
export RUSTFLAGS := "-D warnings"

default: ci

# Everything CI gates on, runnable locally.
ci: fmt-check lint test msrv deny one-crypto-stack library-alone

# Which tools the gates and oracles need, and which are missing.
doctor:
    #!/usr/bin/env bash
    for t in cargo-deny cargo-fuzz xmllint xmlsec1 openssl zip zola; do
        if command -v "$t" >/dev/null; then echo "ok       $t"; else echo "missing  $t"; fi
    done
    rustup toolchain list | grep -q '^1.88' && echo "ok       rust 1.88 (MSRV)" || echo "missing  rust 1.88: rustup toolchain install 1.88"
    rustup toolchain list | grep -q nightly && echo "ok       nightly (fuzz)" || echo "missing  nightly (fuzz)"

test:
    cargo test --workspace --all-features
    cargo test -p ebics-kit --no-default-features --features testbank
    cargo run -q --example quickstart --features testbank
    cargo run -q --example onboarding --features testbank

# The oracle tests compare against xmllint, xmlsec1, openssl and zip. CI=1 makes a missing tool fail.
oracle:
    CI=1 cargo test --all-features --lib oracle

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --workspace --all-targets --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

msrv:
    cargo +1.88 build --workspace --all-features --locked

deny:
    cargo deny check

# aws-lc-rs is the only crypto provider, for EBICS and for TLS.
one-crypto-stack:
    #!/usr/bin/env bash
    set -euo pipefail
    if cargo tree --workspace --all-features -e normal -i ring 2>/dev/null | grep -q ring; then
        echo "ring is in the dependency graph"; exit 1
    fi
    echo "one crypto stack: aws-lc-rs"

# Every feature but `cli` builds none of the command line's dependencies (clap, rpassword).
library-alone:
    #!/usr/bin/env bash
    set -euo pipefail
    if cargo tree --features serde,jiff,time,testbank -e normal | grep -Eq '(clap|rpassword) v'; then
        echo "a command-line dependency reached the library"; exit 1
    fi
    echo "library alone: no command-line dependencies"

# The ebics command from this checkout.
install:
    cargo install --path . --features cli --locked

# 100 MB through the test bank, in release mode (minutes).
large:
    cargo test --release --all-features --test large -- --ignored --nocapture --test-threads=1

# Fuzz each target (nightly + cargo-fuzz).
fuzz seconds="60":
    cd fuzz && for t in xml envelope keymgmt hpb info hev pipeline certificate hashes keyring hac container; do cargo +nightly fuzz run "$t" -- -max_total_time={{seconds}} -timeout=20; done

site:
    zola --root site serve
