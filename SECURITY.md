# Security Policy - YubiKey Gen

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Security Architecture Commitments

- **Zero Secret Logging**: PINs, PUKs, Admin PINs, passphrases, management keys, OTP seeds, and private keys are never logged, serialized into profiles/reports, or stored in plaintext.
- **Zero Automatic PIN Retries**: Authentication failures immediately halt without retrying to protect hardware retry counters.
- **Local-First Privacy**: Core workflows operate fully offline. Device serial numbers and configurations are never transmitted externally.
- **No Unverified Claims**: Hardware capabilities, compliance statements, and post-quantum readiness assessments are derived strictly from verified specifications and device inspection.

## Reporting a Vulnerability

Please report suspected security vulnerabilities responsibly by opening a private security advisory in the project repository rather than filing a public issue with exploit details. Include:
- Affected version and operating system
- Steps to reproduce (redacted of any personal serial numbers or credentials)
- Expected vs actual security behavior
