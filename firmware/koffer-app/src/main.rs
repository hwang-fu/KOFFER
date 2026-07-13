#![no_std]
#![no_main]

// Bring in the panic handler and the defmt RTT logger so the binary provides both.
use defmt_rtt as _;
use panic_probe as _;

// The reset entry point -- the async executor, clock setup, and the boot banner -- is
// not wired up yet; this skeleton fixes the crate shape (no_std / no_main) and provides
// the panic and logging handlers.
