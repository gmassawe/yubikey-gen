//! Cryptographic algorithm registry, post-quantum readiness assessment engine,
//! CSPRNG passphrase helper, PIV CSR/PEM inspector, and validated OpenPGP / SSH plan builders.

pub mod openpgp_plan;
pub mod passphrase;
pub mod piv_plan;
pub mod pqc;
pub mod registry;

pub use openpgp_plan::{
    MultiKeyTransferCardStep, MultiKeyTransferPlan, OpenPgpPhotoMetadata,
    OpenPgpProvisioningCommands, SshKeyPlan, build_multi_yubikey_subkey_plan,
    build_openpgp_commands, build_ssh_fido_plan, validate_openpgp_photo_file,
};
pub use passphrase::{PassphraseSpec, generate_transcription_passphrase};
pub use piv_plan::{PemInspectionResult, PivCsrPlan, build_piv_csr_plan, inspect_public_pem};
pub use pqc::{
    DevicePqcAssessment, PqcClassification, PqcFinding, QuantumExposure, assess_device_pqc,
};
pub use registry::{
    AlgorithmMetadata, StandardsStatus, algorithm_metadata, all_registered_algorithms,
    deprecation_warning,
};
