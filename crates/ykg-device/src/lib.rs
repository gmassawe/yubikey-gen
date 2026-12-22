//! Device abstraction layer, centralized hardware capability engine, deterministic
//! mock fixtures, multi-device comparison, and safe live system device adapters.

pub mod capabilities;
pub mod comparison;
pub mod fixtures;
pub mod provider;
pub mod system_adapter;

pub use capabilities::{AppCapability, DeviceCapabilities, resolve_capabilities};
pub use comparison::{ComparisonRow, DeviceComparison, compare_devices};
pub use fixtures::default_mock_fleet;
pub use provider::{
    DeviceOperationRequest, DeviceOperationResult, DeviceProvider, MockDeviceProvider,
    SystemDeviceProvider,
};
pub use system_adapter::switch_gpg_card_stub;
