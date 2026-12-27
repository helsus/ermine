//! OS randomness.
use std::io;

pub fn fill(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(feature = "test-support")]
    if FAIL.with(std::cell::Cell::get) {
        return Err(io::Error::other("test: randomness refused"));
    }
    getrandom::fill(buf).map_err(io::Error::other)
}

#[cfg(feature = "test-support")]
thread_local! {
    pub static FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
