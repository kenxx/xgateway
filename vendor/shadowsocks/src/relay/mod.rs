//! Relay server in local and server side implementations.

pub use self::socks5::Address;

pub mod socks5;
pub mod tcprelay;
pub mod udprelay;

/// AEAD 2022 maximum padding length
#[cfg(feature = "aead-cipher-2022")]
const AEAD2022_MAX_PADDING_SIZE: usize = 900;

/// Get a properly AEAD 2022 padding size according to payload's length
#[cfg(feature = "aead-cipher-2022")]
fn get_aead_2022_padding_size(payload: &[u8]) -> usize {
    use std::cell::RefCell;

    use rand::rngs::SmallRng;

    thread_local! {
        static PADDING_RNG: RefCell<SmallRng> = RefCell::new(rand::make_rng());
    }

    if payload.is_empty() {
        PADDING_RNG.with(|rng| sample_aead_2022_padding_size(&mut *rng.borrow_mut()))
    } else {
        0
    }
}

#[cfg(feature = "aead-cipher-2022")]
fn sample_aead_2022_padding_size<R: rand::Rng + ?Sized>(rng: &mut R) -> usize {
    use rand::RngExt;

    // SIP022 requires nonzero padding when the first chunk has no payload.
    rng.random_range(1..=AEAD2022_MAX_PADDING_SIZE)
}

#[cfg(all(test, feature = "aead-cipher-2022"))]
mod tests {
    use super::*;
    use std::convert::Infallible;

    // A word of 1 samples the lower range endpoint without rejection. The
    // old 0..=900 range deterministically produced the forbidden zero here.
    struct MinimumSample;
    impl rand::TryRng for MinimumSample {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(1)
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(1)
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
            bytes.fill(1);
            Ok(())
        }
    }

    #[test]
    fn header_only_padding_has_nonzero_minimum() {
        assert_eq!(sample_aead_2022_padding_size(&mut MinimumSample), 1);
        assert_eq!(get_aead_2022_padding_size(b"application payload"), 0);
    }
}
