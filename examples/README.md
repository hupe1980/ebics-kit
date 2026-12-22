# Examples

Both run against the in-process test bank (`ebics_kit::testbank`), so they need no bank
and no network:

```console
cargo run --example onboarding --features testbank   # keys, INI, HIA, letter, HPB, accept
cargo run --example quickstart --features testbank   # statements down, a payment up, HTD, HAC
```

Against a real bank, replace the test bank with `Subscriber::new(url, host, partner,
user)` from the bank's access letter and build the client with `Client::new`.

## Recipe: async with reqwest

`Client` is blocking. An async program drives the sans-I/O core
(`ebics_kit::core`) itself: each step returns the request bytes and a state, and the
state reads the answer. Nothing in the core blocks, so it runs on any executor. This
recipe is not compiled here, to keep reqwest and tokio out of the dependencies.

```rust,ignore
use ebics_kit::core::{download, upload, Env};
use ebics_kit::{btf, Error, Session, SystemRng, Timestamp};

/// One EBICS POST. Map transport failures and non-EBICS answers to your own error type;
/// here they panic for brevity.
async fn post(http: &reqwest::Client, session: &Session, body: Vec<u8>) -> Vec<u8> {
    let response = http
        .post(session.url())
        .header("Content-Type", "text/xml; charset=UTF-8")
        .body(body)
        .send()
        .await
        .expect("HTTP")
        .error_for_status()
        .expect("HTTP status");
    response.bytes().await.expect("body").to_vec()
}

async fn statements(http: &reqwest::Client, session: &Session) -> Result<(), Error> {
    // `Env` borrows the RNG: create it per step, never across an `.await`.
    let order = download::Order::btd(btf::de::CAMT_053.clone(), None);
    let (mut request, mut step) = {
        let mut rng = SystemRng;
        download::begin(session, &order, &mut Env::new(Timestamp::now(), &mut rng))?
    };
    let received = loop {
        let response = post(http, session, request).await;
        match step.on_response(session, &response)? {
            download::Next::Send(next, s) => (request, step) = (next, s),
            download::Next::Done(received) => break received,
            download::Next::NoData => return Ok(()),
        }
    };
    tokio::fs::write("camt053.zip", received.data()).await.expect("write");
    // Acknowledge only after the data is stored: without the receipt the bank sends
    // the same file again next time.
    let receipt = received.receipt().request(true, session)?;
    received.receipt().on_response(session, &post(http, session, receipt).await)
}

async fn pay(http: &reqwest::Client, session: &Session, pain001: &[u8]) -> Result<(), Error> {
    let (mut request, mut step) = {
        let mut rng = SystemRng;
        upload::begin(session, &btf::de::SCT, pain001, &mut Env::new(Timestamp::now(), &mut rng))?
    };
    loop {
        let response = post(http, session, request).await;
        match step.on_response(session, &response) {
            Ok(upload::Next::Send(next, s)) => (request, step) = (next, s),
            Ok(upload::Next::Done(order_id)) => {
                println!("the bank holds order {order_id}");
                return Ok(());
            }
            // `outcome_unknown()` says whether the bank may hold the order anyway:
            // look it up in the customer protocol (`core::download::Order::hac`, then
            // `hac::Protocol::parse`) before sending the file again.
            Err(e) => return Err(e),
        }
    }
}
```

What the blocking `Client` adds on top: `ureq` with rustls and the platform's
certificate store, HTTPS only, no redirects, a response size limit, and the HTTP checks
that turn a login page into `ErrorKind::NotEbics`. An async driver should do the same:
refuse redirects and cap the body at `session.limits().max_response_bytes`.
