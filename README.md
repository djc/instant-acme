# instant-acme: async, pure-Rust ACME client

[![Documentation](https://docs.rs/instant-acme/badge.svg)](https://docs.rs/instant-acme/)
[![Crates.io](https://img.shields.io/crates/v/instant-acme.svg)](https://crates.io/crates/instant-acme)
[![Build status](https://github.com/djc/instant-acme/workflows/CI/badge.svg)](https://github.com/djc/instant-acme/actions?query=workflow%3ACI)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE-APACHE)

instant-acme is an async, pure-Rust ACME (RFC 8555) client.

instant-acme is used in production at [Instant Domain Search](https://instantdomainsearch.com/) to help
us provision TLS certificates within seconds for our customers. instant-acme relies
on Tokio and rustls to implement the [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html)
specification.

## Features

* Supported extensions:
  * [ACME renewal information (ARI)]
  * [Profiles]
* Support for external account binding, key rollover, and contact updates
* Support for certificate revocation
* Store/recover your account credentials by serializing/deserializing
* Fully async implementation with tracing support
* Support for processing multiple orders concurrently
* Uses hyper with rustls and Tokio for HTTP requests
* Supports ECDSA P-256 and ML-DSA-44 account keys with aws-lc-rs
* Relatively conservative MSRV policy

[ACME renewal information (ARI)]: https://www.rfc-editor.org/rfc/rfc9773.html
[profiles]: https://datatracker.ietf.org/doc/draft-ietf-acme-profiles/

## Cargo features

* `hyper-rustls` (default): use a hyper client with rustls
* `reqwest`: implement `HttpClient` for `reqwest::Client` (0.13). Enable your
  preferred TLS backend on your own reqwest dependency for HTTPS.
* `aws-lc-rs` (default): use the aws-lc-rs crate as the crypto backend
* `fips`: enable the aws-lc-rs crate's FIPS-compliant mode
* `x509-parser`: enable extracting `CertificateIdentifier` values for ARI from
  certificates
* `time`: enable fetching `RenewalInfo` for a `CertificateIdentifier`

## Using an HTTP proxy

With the `reqwest` feature enabled, pass a configured client to the account
builder. For example, with the default crypto provider and reqwest TLS enabled:

```rust
use instant_acme::{Account, CryptoProvider};

let client = reqwest::Client::builder()
    .https_only(true)
    .redirect(reqwest::redirect::Policy::none())
    .proxy(reqwest::Proxy::all("http://localhost:8080")?)
    .build()?;
let builder = Account::builder(Box::new(client), CryptoProvider::aws_lc_rs())?;
```

## Limitations

* Other account key types require a custom `CryptoProvider`
* Device attestation support is experimental

## Getting started

See the [examples](examples) directory for an example of how to use instant-acme.
