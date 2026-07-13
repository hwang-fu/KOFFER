#![no_std]
#![no_main]

use embassy_executor::Spawner;
use embassy_stm32::gpio::{Level, Output, Speed};
use embassy_time::{Duration, Timer};
// Pull in the defmt RTT logger and the panic handler.
use {defmt_rtt as _, panic_probe as _};

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    // Bring up the chip with the default clock tree -- enough to blink and log.
    // (Clocks get configured explicitly later, when USB needs an exact frequency.)
    let p = embassy_stm32::init(Default::default());

    defmt::info!(
        "KOFFER app booted: firmware {}, chip STM32H563ZI",
        env!("CARGO_PKG_VERSION")
    );

    // LD1 (green) on the Nucleo-H563ZI is PB0.
    let mut led = Output::new(p.PB0, Level::Low, Speed::Low);

    loop {
        led.toggle();
        Timer::after(Duration::from_millis(500)).await;
    }
}
