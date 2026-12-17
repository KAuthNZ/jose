use getrandom::SysRng;

use getrandom::rand_core::TryRng;

use getrandom::rand_core::TryCryptoRng;

/// The randomness of the operating system, remembering whether it failed. For a backend that says
/// only that it could not sign, as the one of ML-DSA: this says whether the randomness was why.
#[derive(Default)]
pub(super) struct WatchedRng {
    failed: bool,
}

impl WatchedRng {
    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    fn watch<T>(&mut self, drawn: Result<T, getrandom::Error>) -> Result<T, getrandom::Error> {
        self.failed |= drawn.is_err();

        drawn
    }
}

impl TryRng for WatchedRng {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, getrandom::Error> {
        self.watch(SysRng.try_next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, getrandom::Error> {
        self.watch(SysRng.try_next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), getrandom::Error> {
        self.watch(SysRng.try_fill_bytes(dst))
    }
}

/// As secure as the one it watches.
impl TryCryptoRng for WatchedRng {}
