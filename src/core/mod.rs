//! The sans-I/O core: every exchange as request bytes plus a state value.
//!
//! Nothing here opens a socket, reads a clock or draws randomness on its own. Time and
//! randomness come in through [`Env`], response bytes through `on_response`. Drive the
//! steps with any HTTP client, sync or async; [`Client`](crate::Client) is one such driver.
//!
//! ```no_run
//! # fn post(url: &str, body: Vec<u8>) -> Vec<u8> { unimplemented!() }
//! use ebics_kit::core::{download, Env};
//! use ebics_kit::{SystemRng, Timestamp, btf};
//!
//! # fn run(session: &ebics_kit::Session) -> Result<(), ebics_kit::Error> {
//! let mut rng = SystemRng;
//! let mut env = Env::new(Timestamp::now(), &mut rng);
//! let order = download::Order::btd(btf::de::CAMT_053.clone(), None);
//! let (mut request, mut step) = download::begin(session, &order, &mut env)?;
//! let received = loop {
//!     let response = post(session.url(), request);
//!     match step.on_response(session, &response)? {
//!         download::Next::Send(next, s) => (request, step) = (next, s),
//!         download::Next::Done(received) => break Some(received),
//!         download::Next::NoData => break None,
//!     }
//! };
//! if let Some(received) = received {
//!     // store received.data() first, then:
//!     let receipt = received.receipt().request(true, session)?;
//!     received.receipt().on_response(session, &post(session.url(), receipt))?;
//! }
//! # Ok(()) }
//! ```

pub mod download;
pub mod hev;
pub mod onboarding;
pub mod upload;

use crate::crypto::Rng;
use crate::date::Timestamp;

/// Time and randomness for one step.
pub struct Env<'a> {
    /// The current time; goes into the request timestamp.
    pub now: Timestamp,
    /// Nonces, transaction keys, padding.
    pub rng: &'a mut dyn Rng,
}

impl<'a> Env<'a> {
    /// An environment from a time and a random source.
    pub fn new(now: Timestamp, rng: &'a mut dyn Rng) -> Self {
        Self { now, rng }
    }
}

impl core::fmt::Debug for Env<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Env").field("now", &self.now).finish_non_exhaustive()
    }
}
