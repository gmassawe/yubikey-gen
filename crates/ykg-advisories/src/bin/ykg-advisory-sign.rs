//! Maintainer CLI for NIST FIPS 204 ML-DSA-87 key generation, signing, and verification of
//! `config/advisories/catalog.json` used by YubiKey Gen and GitHub Actions.
//!
//! Security notes:
//! - Uses AWS-maintained `aws-lc-rs` with NIST FIPS 204 ML-DSA-87 (Security Category 5 / CNSA 2.0)
//!   and automatic private key zeroization.
//! - Private keys are read exclusively from the `ADVISORY_SIGNING_KEY_PKCS8_B64` environment
//!   variable (never from CLI argv) and wrapped in zeroizing memory.
//! - Every signed catalog is validated against `AdvisoryCatalog` schema and self-verified.

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use base64::Engine;
use std::path::Path;
use std::process::ExitCode;
use ykg_advisories::{
    AdvisoryCatalog, ML_DSA_87_SIGNATURE_LEN, load_verified_local_catalog_b64_key,
};
use ykg_core::SecretText;
use zeroize::Zeroize;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => run_keygen(),
        Some("sign") => {
            let (Some(catalog), Some(sig_out)) = (args.get(1), args.get(2)) else {
                eprintln!("Usage: ykg-advisory-sign sign <catalog.json> <catalog.json.sig>");
                return ExitCode::FAILURE;
            };
            run_sign(Path::new(catalog), Path::new(sig_out))
        }
        Some("verify") => {
            let (Some(catalog), Some(sig_file), Some(pubkey_b64)) =
                (args.get(1), args.get(2), args.get(3))
            else {
                eprintln!(
                    "Usage: ykg-advisory-sign verify <catalog.json> <catalog.json.sig> <pubkey-b64>"
                );
                return ExitCode::FAILURE;
            };
            run_verify(Path::new(catalog), Path::new(sig_file), pubkey_b64)
        }
        _ => {
            eprintln!(
                "YubiKey Gen Advisory Signer (FIPS 204 ML-DSA-87)\n\n\
                 USAGE:\n\
                   ykg-advisory-sign keygen\n\
                   ADVISORY_SIGNING_KEY_PKCS8_B64=... ykg-advisory-sign sign <catalog.json> <out.sig>\n\
                   ykg-advisory-sign verify <catalog.json> <catalog.sig> <pubkey-b64>"
            );
            ExitCode::FAILURE
        }
    }
}

fn run_keygen() -> ExitCode {
    let key_pair = match PqdsaKeyPair::generate(&ML_DSA_87_SIGNING) {
        Ok(kp) => kp,
        Err(_) => {
            eprintln!("Failed generating FIPS 204 ML-DSA-87 signing keypair.");
            return ExitCode::FAILURE;
        }
    };

    let pkcs8 = match key_pair.to_pkcs8v1() {
        Ok(doc) => doc,
        Err(_) => {
            eprintln!("Failed encoding ML-DSA-87 PKCS#8 private key.");
            return ExitCode::FAILURE;
        }
    };
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(key_pair.public_key().as_ref());
    println!("ADVISORY_SIGNING_KEY_PKCS8_B64={priv_b64}");
    println!("ADVISORY_PUBLIC_KEY_B64={pub_b64}");
    eprintln!(
        "Store ADVISORY_SIGNING_KEY_PKCS8_B64 ONLY in offline encrypted storage on your trusted signing machine.\n\
         Never commit private keys to Git or upload them to CI / GitHub Actions Secrets."
    );
    ExitCode::SUCCESS
}

fn run_sign(catalog_path: &Path, sig_out_path: &Path) -> ExitCode {
    let key_env = match std::env::var("ADVISORY_SIGNING_KEY_PKCS8_B64") {
        Ok(v) if !v.trim().is_empty() => SecretText::new(v),
        _ => {
            eprintln!(
                "Missing ADVISORY_SIGNING_KEY_PKCS8_B64 environment variable (base64 PKCS#8 ML-DSA-87 key)."
            );
            return ExitCode::FAILURE;
        }
    };

    let mut pkcs8_bytes =
        match base64::engine::general_purpose::STANDARD.decode(key_env.expose_secret().trim()) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("Invalid base64 in ADVISORY_SIGNING_KEY_PKCS8_B64: {err}");
                return ExitCode::FAILURE;
            }
        };

    let signing_key = match PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &pkcs8_bytes) {
        Ok(k) => {
            pkcs8_bytes.zeroize();
            k
        }
        Err(err) => {
            pkcs8_bytes.zeroize();
            eprintln!("Invalid PKCS#8 ML-DSA-87 private key: {err}");
            return ExitCode::FAILURE;
        }
    };

    let payload = match std::fs::read(catalog_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("Failed reading {}: {err}", catalog_path.display());
            return ExitCode::FAILURE;
        }
    };

    let parsed: AdvisoryCatalog = match serde_json::from_slice(&payload) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Refusing to sign invalid AdvisoryCatalog JSON: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
    let sig_len = match signing_key.sign(&payload, &mut sig) {
        Ok(len) => len,
        Err(_) => {
            eprintln!("ML-DSA-87 signing operation failed.");
            return ExitCode::FAILURE;
        }
    };
    sig.truncate(sig_len);

    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig);
    if let Err(err) = std::fs::write(sig_out_path, format!("{sig_b64}\n")) {
        eprintln!("Failed writing signature {}: {err}", sig_out_path.display());
        return ExitCode::FAILURE;
    }

    let pub_b64 =
        base64::engine::general_purpose::STANDARD.encode(signing_key.public_key().as_ref());
    if let Err(err) = load_verified_local_catalog_b64_key(catalog_path, sig_out_path, &pub_b64) {
        eprintln!("Self-verification failed after signing: {err}");
        return ExitCode::FAILURE;
    }

    println!(
        "Signed {} (v{}, {} advisories, FIPS 204 ML-DSA-87) -> {}",
        catalog_path.display(),
        parsed.catalog_version,
        parsed.advisories.len(),
        sig_out_path.display()
    );
    println!("Public key (base64): {pub_b64}");
    ExitCode::SUCCESS
}

fn run_verify(catalog_path: &Path, sig_path: &Path, pubkey_b64: &str) -> ExitCode {
    match load_verified_local_catalog_b64_key(catalog_path, sig_path, pubkey_b64) {
        Ok(catalog) => {
            println!(
                "VERIFIED {} (v{}, {} advisories, FIPS 204 ML-DSA-87)",
                catalog_path.display(),
                catalog.catalog_version,
                catalog.advisories.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("VERIFICATION FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
