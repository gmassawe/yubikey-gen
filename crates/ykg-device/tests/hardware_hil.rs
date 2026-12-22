//! Opt-in Hardware-in-the-Loop (HIL) tests.
//!
//! All tests in this file are `#[ignore]` by default so automated CI and `cargo test`
//! NEVER touch physical hardware. To run an authorized non-destructive inspection test:
//!
//! ```bash
//! YKG_AUTHORIZED_HIL_SERIAL=<YOUR_SERIAL> cargo test -p ykg-device --test hardware_hil -- --ignored --nocapture
//! ```

use ykg_device::{DeviceProvider, SystemDeviceProvider, resolve_capabilities};

#[test]
#[ignore = "Requires physical YubiKey and explicit YKG_AUTHORIZED_HIL_SERIAL environment variable"]
fn hil_non_destructive_inspect_authorized_device() {
    let authorized_serial = std::env::var("YKG_AUTHORIZED_HIL_SERIAL").unwrap_or_default();
    assert!(
        !authorized_serial.trim().is_empty(),
        "Refusing HIL test: set YKG_AUTHORIZED_HIL_SERIAL=<serial> to explicitly authorize target device."
    );

    let provider = SystemDeviceProvider::new();
    let inspected = provider.inspect_device(authorized_serial.trim());
    assert!(
        inspected.is_ok(),
        "Authorized physical YubiKey '{}' was not detected.",
        authorized_serial
    );
    if let Ok(dev) = inspected {
        let caps = resolve_capabilities(&dev);
        assert_eq!(dev.serial, authorized_serial.trim());
        assert!(!caps.apps.is_empty());
    }
}
