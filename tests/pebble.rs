//! Note: tests in the file are ignored by default because they requires `pebble` and
//! `pebble-challtestsrv` binaries.
//!
//! See documentation for [`Environment`].

use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::process::{Child, Command};
use std::str::FromStr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime};
use std::{env, fs};

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use http::header::{CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeHandle,
    ChallengeType, CryptoProvider, Error, ExternalAccountKey, HttpClient, Identifier, Key,
    KeyAuthorization, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
#[cfg(all(feature = "time", feature = "x509-parser"))]
use instant_acme::{CertificateIdentifier, RevocationRequest};
use rustls::RootCertStore;
use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use serde::{Deserialize, Serialize, Serializer};
use tempfile::NamedTempFile;
#[cfg(feature = "time")]
use time::OffsetDateTime;
#[cfg(feature = "time")]
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpStream;
use tokio::time::sleep;
use tracing::{debug, info, trace};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::test]
#[ignore]
async fn http_01() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let mut identifiers = dns_identifiers(["http01.example.com"]);
    identifiers.push(Identifier::Ip(IpAddr::from_str("::1").unwrap()));
    identifiers.push(Identifier::Ip(IpAddr::from_str("127.0.0.1").unwrap()));

    Environment::new(EnvironmentConfig::default())
        .await?
        .test::<Http01>(&NewOrder::new(&identifiers))
        .await
        .map(|_| ())
}

#[tokio::test]
#[ignore]
async fn dns_01() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    Environment::new(EnvironmentConfig::default())
        .await?
        .test::<Dns01>(&NewOrder::new(&dns_identifiers([
            "dns01.example.com",
            "*.wildcard.example.com",
        ])))
        .await
        .map(|_| ())
}

#[tokio::test]
#[ignore]
async fn tls_alpn_01() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    Environment::new(EnvironmentConfig::default())
        .await?
        .test::<Alpn01>(&NewOrder::new(&dns_identifiers(["tlsalpn01.example.com"])))
        .await
        .map(|_| ())
}

#[tokio::test]
#[ignore]
async fn rate_limit_retry_after() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let retry_after = Duration::from_secs(60);
    let mut config = EnvironmentConfig::default();
    config.pebble.retry_after = RetryConfig {
        authz: retry_after,
        order: retry_after,
    };
    let mut env = Environment::new(config).await?;
    let (account, _) = Account::builder(
        Box::new(RateLimitedClient(env.client.clone())),
        CryptoProvider::aws_lc_rs(),
    )?
    .create(
        &NewAccount {
            contact: &[],
            terms_of_service_agreed: true,
            only_return_existing: false,
        },
        format!("https://{}/dir", env.config.pebble.listen_address),
        None,
    )
    .await?;
    env.account = account;

    let before = SystemTime::now();
    let err = env
        .test::<Http01>(&NewOrder::new(&dns_identifiers([
            "retry-after.example.com",
        ])))
        .await
        .unwrap_err();
    let after = SystemTime::now();
    let Error::RateLimited {
        problem,
        retry_after: Some(deadline),
    } = *err.downcast::<Error>()?
    else {
        panic!("expected a rate limit with the server's retry deadline");
    };

    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:rateLimited")
    );
    assert_eq!(problem.status, Some(429));
    // HTTP dates have one-second precision.
    assert!(deadline >= before + retry_after - Duration::from_secs(1));
    assert!(deadline <= after + retry_after);

    Ok(())
}

// Pebble supplies Retry-After headers but does not emit 429 responses.
struct RateLimitedClient<C>(C);

impl<C: HttpClient> HttpClient for RateLimitedClient<C> {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let response = self.0.request(req);
        Box::pin(async move {
            let mut response = response.await?;
            if !response.parts.headers.contains_key(RETRY_AFTER) {
                return Ok(response);
            }

            response.parts.status = StatusCode::TOO_MANY_REQUESTS;
            response.parts.headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            );
            response.body = Box::new(Bytes::from_static(
                br#"{"type":"urn:ietf:params:acme:error:rateLimited","status":429}"#,
            ));
            Ok(response)
        })
    }
}

/// Test subproblem handling by trying to issue for a forbidden identifier
#[tokio::test]
#[ignore]
async fn forbidden_identifier() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let config = EnvironmentConfig::default();
    let forbidden_name = config.pebble.domain_blocklist.first().unwrap();
    let err = Environment::new(EnvironmentConfig::default())
        .await?
        .test::<Http01>(&NewOrder::new(&dns_identifiers([
            "valid.example.com",
            forbidden_name,
        ])))
        .await
        .expect_err("issuing for blocked domain name should fail");

    let Error::Api(problem) = *err.downcast::<Error>()? else {
        panic!("unexpected error result");
    };

    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:rejectedIdentifier")
    );
    let subproblems = problem.subproblems;
    assert_eq!(subproblems.len(), 1);

    let first_subproblem = subproblems.first().unwrap();
    assert_eq!(
        first_subproblem.identifier,
        Some(Identifier::Dns(forbidden_name.to_string()))
    );
    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:rejectedIdentifier")
    );

    Ok(())
}

/// Test that account registration works when external account binding is required
#[tokio::test]
#[ignore]
async fn eab_required() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    // Creating an environment with external account binding required, but not providing
    // an external account key should provoke an error.
    let mut config = EnvironmentConfig::default();
    config.pebble.external_account_binding_required = true;
    let err = Environment::new(config).await.map(|_| ()).unwrap_err();
    let Error::Api(problem) = *err.downcast::<Error>()? else {
        panic!("unexpected error result");
    };
    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:externalAccountRequired")
    );

    // Setting a valid external account key should allow account creation to succeed.
    let eab_id = "test-account";
    let eab_hmac_key = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W";
    let raw_eab_hmac_key = BASE64_URL_SAFE_NO_PAD.decode(eab_hmac_key).unwrap();
    let mac_keys = [(eab_id, eab_hmac_key)].into();
    let mut config = EnvironmentConfig::default();
    config.pebble.external_account_binding_required = true;
    config.pebble.external_account_mac_keys = mac_keys;
    config.eab_key = Some(ExternalAccountKey::new(
        eab_id.to_string(),
        CryptoProvider::aws_lc_rs()
            .hmac
            .load_key(raw_eab_hmac_key.as_ref()),
    ));
    Environment::new(config).await.map(|_| ())
}

/// Test that the issuance logic works correctly in the presence of authz reuse
#[tokio::test]
#[ignore]
async fn authz_reuse() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let mut env = Environment::new(EnvironmentConfig {
        authz_reuse: 100,
        ..EnvironmentConfig::default()
    })
    .await?;

    // Issue an initial order so we have authzs to reuse.
    env.test::<Http01>(&NewOrder::new(&dns_identifiers([
        "authz-reuse-1.example.com",
        "authz-reuse-2.example.com",
    ])))
    .await?;

    // Issue a second order that includes the same identifiers as before, plus one new one.
    // The re-use of the previous two authz shouldn't affect the issuance.
    env.test::<Http01>(&NewOrder::new(&dns_identifiers([
        "authz-reuse-1.example.com",
        "authz-reuse-2.example.com",
        "authz-reuse-3.example.com",
    ])))
    .await
    .map(|_| ())
}

/// Test ACME automated renewal information (ARI)
#[cfg(all(feature = "x509-parser", feature = "time"))]
#[tokio::test]
#[ignore]
async fn replacement_order() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let mut env = Environment::new(EnvironmentConfig::default()).await?;

    // Issue an initial certificate.
    let names = &["example.com"];
    let initial_cert = env
        .test::<Http01>(&NewOrder::new(&dns_identifiers(names)))
        .await?;

    // Then, revoke it so that the CA suggests immediate replacement.
    env.account
        .revoke(&RevocationRequest {
            certificate: &initial_cert,
            reason: None,
        })
        .await?;

    // Construct an identifier from the initial certificate DER.
    let initial_cert_id = CertificateIdentifier::try_from(&initial_cert)?;

    // We should be able to fetch the certificate's suggested renewal window.
    let renewal_info = env
        .account
        .renewal_info(&initial_cert_id)
        .await
        .expect("failed to fetch renewal window");

    // Since we revoked the initial certificate, the window start should be in the past.
    assert!(renewal_info.0.suggested_window.start < OffsetDateTime::now_utc());

    // The next iteration to update the window should be in the future.
    assert!(renewal_info.1 > Duration::ZERO);

    // So, let's go ahead and issue a replacement certificate.
    env.test::<Http01>(&NewOrder::new(&dns_identifiers(names)).replaces(initial_cert_id))
        .await?;

    Ok(())
}

/// Test order profiles
#[cfg(feature = "x509-parser")]
#[tokio::test]
#[ignore]
async fn profiles() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    // Creat an env/initial account
    let mut env = Environment::new(EnvironmentConfig::default()).await?;
    assert_eq!(
        env.account
            .profiles()
            .find(|profile| profile.name == "default")
            .unwrap()
            .url,
        "data:text/plain,The%20profile%20you%20know%20and%20love",
    );
    assert_eq!(
        env.account
            .profiles()
            .find(|profile| profile.name == "shortlived")
            .unwrap()
            .url,
        "https://example.com/docs/profiles/shortlived",
    );
    let identifiers = dns_identifiers(["example.com"]);
    let cert = env
        .test::<Http01>(&NewOrder::new(&identifiers).profile("shortlived"))
        .await?;

    let (_, cert) = x509_parser::parse_x509_certificate(cert.as_ref())?;
    let validity = cert.validity.time_to_expiration().unwrap();
    let default_profile = env.config.pebble.profiles.get("default").unwrap();
    assert!(validity < default_profile.validity_period);

    Ok(())
}

/// Test that it is possible to deactivate an order's authorizations
#[tokio::test]
#[ignore]
async fn order_deactivate() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let env = Environment::new(EnvironmentConfig::default()).await?;

    let idents = dns_identifiers(["authz-deactivate.example.com"]);
    let new_order = &NewOrder::new(&idents);
    let mut order = env.account.new_order(new_order).await?;

    // Deactivate each pending authorization in the order.
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        result?.deactivate().await?;
    }

    // With all authz's deactivated, the order should be status == Invalid
    assert_eq!(order.refresh().await?.status, OrderStatus::Invalid);

    Ok(())
}

/// Test order with optional validity
#[tokio::test]
#[ignore]
#[cfg(feature = "time")]
async fn order_validity() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let env = Environment::new(EnvironmentConfig::default()).await?;
    let idents = dns_identifiers(["example.com"]);
    let not_before = OffsetDateTime::parse("3333-01-02T04:00:00Z", &Rfc3339)?;
    let not_after = OffsetDateTime::parse("4444-01-02T04:00:00Z", &Rfc3339)?;
    let new_order = &NewOrder::new(&idents)
        .not_before(not_before)
        .not_after(not_after);
    let mut order = env.account.new_order(new_order).await?;

    // on success the requested validity carries over to pebbles order state.
    let state = order.state();
    assert_eq!(state.not_before, Some(not_before));
    assert_eq!(state.not_after, Some(not_after));

    Ok(())
}

/// Test account deactivation
#[tokio::test]
#[ignore]
async fn account_deactivate() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    // Creat an env/initial account
    let mut env = Environment::new(EnvironmentConfig::default()).await?;

    // Deactivate the account - clone the Arc because this moves the account
    env.account.clone().deactivate().await?;

    // A second deactivation must propagate the server's rejection.
    let error = env.account.clone().deactivate().await.unwrap_err();
    let Error::Api(problem) = error else {
        panic!("unexpected error: {error:?}");
    };
    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:unauthorized")
    );

    // Using the account should now produce unauthorized errors
    let err = env
        .test::<Http01>(&NewOrder::new(&dns_identifiers(["http01.example.com"])))
        .await
        .expect_err("deactivated account should fail issuance");

    let Error::Api(problem) = *err.downcast::<Error>()? else {
        panic!("unexpected error result");
    };

    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:unauthorized")
    );
    Ok(())
}

#[tokio::test]
#[ignore]
async fn update_contacts() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    // Creat an env/initial account
    let env = Environment::new(EnvironmentConfig::default()).await?;

    // Provide empty contacts information, this is fine for pebble
    env.account.update_contacts(&[]).await?;

    // Provide an email address as contacts information
    env.account
        .update_contacts(&["mailto:alice@example.com"])
        .await?;

    Ok(())
}

#[tokio::test]
#[ignore]
async fn update_key() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    // Creat an env/initial account
    let mut env = Environment::new(EnvironmentConfig::default()).await?;
    let old_account = env.account.clone();

    // Roll over the account key from P-384 to ML-DSA-44.
    let new_provider = CryptoProvider::aws_lc_rs_post_quantum();
    let new_credentials = env.account.update_key_with_provider(new_provider).await?;

    // Using the old ACME account key should now produce malformed error.
    let Err(Error::Api(problem)) = old_account
        .update_contacts(&["mailto:bob@example.com"])
        .await
    else {
        panic!("unexpected error result");
    };

    assert_eq!(
        problem.r#type.as_deref(),
        Some("urn:ietf:params:acme:error:malformed")
    );

    // Change the Pebble environment to use the new ACME account key.
    env.account = Account::builder(Box::new(env.client.clone()), new_provider)?
        .from_credentials(new_credentials)
        .await?;

    // Using the new ACME account key should not produce an error.
    env.account
        .update_contacts(&["mailto:bob@example.com"])
        .await?;

    Ok(())
}

#[tokio::test]
#[ignore]
async fn rollover_p256_to_p384() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let env = Environment::new(EnvironmentConfig::default()).await?;
    let provider = CryptoProvider::aws_lc_rs();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let pkcs8 = PrivatePkcs8KeyDer::from(key.serialize_der());
    let key = Key::from_pkcs8_der(pkcs8.clone_key(), provider)?;
    let (mut account, _) = Account::builder(Box::new(env.client.clone()), provider)?
        .create_from_key(
            (key, pkcs8.into()),
            format!("https://{}/dir", env.config.pebble.listen_address),
        )
        .await?;

    let id = account.id().to_owned();
    let credentials = account.update_key().await?;
    assert_eq!(
        rcgen::KeyPair::try_from(credentials.private_key())?.algorithm(),
        &rcgen::PKCS_ECDSA_P384_SHA384
    );
    let restored = Account::builder(Box::new(env.client.clone()), provider)?
        .from_credentials(credentials)
        .await?;
    assert_eq!(restored.id(), id);
    restored
        .update_contacts(&["mailto:alice@example.com"])
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore]
async fn mldsa44_account() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let env = Environment::new(EnvironmentConfig::default()).await?;
    let directory_url = format!("https://{}/dir", env.config.pebble.listen_address);
    let provider = CryptoProvider::aws_lc_rs_post_quantum();
    let (_, credentials) = Account::builder(Box::new(env.client.clone()), provider)?
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url,
            None,
        )
        .await?;
    let credentials =
        serde_json::from_slice::<AccountCredentials>(&serde_json::to_vec(&credentials)?)?;
    let account = Account::builder(Box::new(env.client.clone()), provider)?
        .from_credentials(credentials)
        .await?;
    account
        .update_contacts(&["mailto:mldsa@example.com"])
        .await?;

    Ok(())
}

/// Test account loading by private key
#[tokio::test]
#[ignore]
async fn account_from_key() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    // Creat an env/initial account

    let env = Environment::new(EnvironmentConfig::default()).await?;
    let directory_url = format!("https://{}/dir", env.config.pebble.listen_address);

    let provider = CryptoProvider::aws_lc_rs();
    let (account1, credentials) = Account::builder(Box::new(env.client.clone()), provider)?
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url.clone(),
            None,
        )
        .await?;

    #[derive(Deserialize)]
    struct JsonKey<'a> {
        key_pkcs8: &'a str,
    }

    let json1 = serde_json::to_string(&credentials)?;
    let json_key = serde_json::from_str::<JsonKey<'_>>(&json1)?;
    let key_der = BASE64_URL_SAFE_NO_PAD.decode(json_key.key_pkcs8)?;
    let key = Key::from_pkcs8_der(PrivatePkcs8KeyDer::from(key_der.clone()), provider)?;

    let (account2, credentials2) = Account::builder(Box::new(env.client.clone()), provider)?
        .from_key(
            (key, PrivateKeyDer::try_from(key_der.clone())?),
            directory_url,
        )
        .await?;

    assert_eq!(account1.id(), account2.id());
    assert_eq!(
        serde_json::to_string(&credentials)?,
        serde_json::to_string(&credentials2)?,
    );

    drop(env);

    let env = Environment::new(EnvironmentConfig::default()).await?;
    let directory_url = format!("https://{}/dir", env.config.pebble.listen_address);

    let key = Key::from_pkcs8_der(PrivatePkcs8KeyDer::from(key_der.clone()), provider)?;
    let result = Account::builder(Box::new(env.client.clone()), provider)?
        .from_key((key, PrivateKeyDer::try_from(key_der)?), directory_url)
        .await;

    let Err(err) = result else {
        panic!("expected OK result");
    };

    let Error::Api(problem) = err else {
        panic!("unexpected error result {err:?}");
    };

    assert_eq!(
        problem.r#type,
        Some("urn:ietf:params:acme:error:accountDoesNotExist".to_string())
    );

    Ok(())
}

/// Test account creation with a provided private key
#[tokio::test]
#[ignore]
async fn account_create_from_key() -> Result<(), Box<dyn StdError>> {
    try_tracing_init();

    let env = Environment::new(EnvironmentConfig::default()).await?;
    let directory_url = format!("https://{}/dir", env.config.pebble.listen_address);

    // Generate a new key
    let provider = CryptoProvider::aws_lc_rs();
    let (key, key_pkcs8) = Key::generate(provider)?;

    // Create a new account with the generated key
    let (account1, credentials1) = Account::builder(Box::new(env.client.clone()), provider)?
        .create_from_key(
            (
                key,
                PrivateKeyDer::try_from(key_pkcs8.secret_pkcs8_der().to_vec())
                    .expect("PKCS#8 key should be valid"),
            ),
            directory_url.clone(),
        )
        .await?;

    // Extract the key to verify it matches what we provided
    #[derive(Deserialize)]
    struct JsonKey<'a> {
        key_pkcs8: &'a str,
    }

    let json1 = serde_json::to_string(&credentials1)?;
    let json_key = serde_json::from_str::<JsonKey<'_>>(&json1)?;
    let key_der = BASE64_URL_SAFE_NO_PAD.decode(json_key.key_pkcs8)?;

    // Verify the key matches
    assert_eq!(key_der, key_pkcs8.secret_pkcs8_der());

    // Now try to load the account using from_key to verify it was created
    let key2 = Key::from_pkcs8_der(PrivatePkcs8KeyDer::from(key_der.clone()), provider)?;
    let (account2, credentials2) = Account::builder(Box::new(env.client.clone()), provider)?
        .from_key((key2, PrivateKeyDer::try_from(key_der)?), directory_url)
        .await?;

    // Both should be the same account
    assert_eq!(account1.id(), account2.id());
    assert_eq!(
        serde_json::to_string(&credentials1)?,
        serde_json::to_string(&credentials2)?,
    );

    Ok(())
}

fn try_tracing_init() {
    let _ = tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .try_init();
}

/// A test environment running Pebble and a challenge test server
///
/// You must have the `pebble` and `pebble-challtestsrv` binaries available
/// in your `$PATH`, or, set the `PEBBLE` and `CHALLTESTSRV` environment variables
/// to the paths of the binaries.
///
/// Binary downloads for many common platforms are available at:
/// <https://github.com/letsencrypt/pebble/releases>.
struct Environment {
    account: Account,
    config: EnvironmentConfig,
    #[allow(dead_code)] // Held for the lifetime of the environment.
    config_file: NamedTempFile,
    #[allow(dead_code)] // Held for the lifetime of the environment.
    pebble: Subprocess,
    #[allow(dead_code)] // Held for the lifetime of the environment.
    challtestsrv: Subprocess,
    client: HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>,
}

impl Environment {
    /// Create a new [`Environment`] with running Pebble and challenge test servers
    ///
    /// Spawned test server subprocesses are torn down cleanly on drop to avoid leaving
    /// stray child processes.
    async fn new(config: EnvironmentConfig) -> Result<Self, Box<dyn StdError>> {
        #[derive(Clone, Serialize)]
        struct ConfigWrapper<'a> {
            pebble: &'a PebbleConfig,
        }

        let config_file = NamedTempFile::new()?;
        let config_json = serde_json::to_string_pretty(&ConfigWrapper {
            pebble: &config.pebble,
        })?;
        trace!(config = config_json, "using static config");
        fs::write(&config_file, config_json)?;

        let pebble_path = env::var("PEBBLE").unwrap_or_else(|_| "./pebble".to_owned());
        let challtestsrv_path =
            env::var("CHALLTESTSRV").unwrap_or_else(|_| "./pebble-challtestsrv".to_owned());

        debug!("starting Pebble CA environment");

        let pebble = Subprocess::new(
            Command::new(&pebble_path)
                .env("PEBBLE_AUTHZREUSE", config.authz_reuse.to_string())
                .arg("-config")
                .arg(config_file.path())
                .arg("-dnsserver")
                .arg(format!("[::1]:{}", config.dns_port))
                .arg("-strict"),
        )?;

        // Note: we bind `[::1]` for the challenge test server because by default it will
        //  return both A and AAAA records.
        let challtestsrv = Subprocess::new(
            Command::new(&challtestsrv_path)
                .arg("-management")
                .arg(format!(":{}", config.challtestsrv_port))
                .arg("-dnsserver")
                .arg(format!(":{}", config.dns_port))
                .arg("-http01")
                .arg(format!(":{}", config.pebble.http_port))
                .arg("-tlsalpn01")
                .arg(format!(":{}", config.pebble.tls_port))
                .arg("-https01")
                .arg("") // Disable HTTP-01 over https:// redirect challenges.
                .arg("-doh")
                .arg(""), // Disable DoH interface.
        )?;

        wait_for_server(&config.pebble.listen_address).await;

        // Trust the Pebble management interface root CA.
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(
            CertificateDer::pem_file_iter("tests/testdata/ca.pem")
                .unwrap()
                .map(|result| result.unwrap()),
        );

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let client = HyperClient::builder(TokioExecutor::new()).build(
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(
                    rustls::ClientConfig::builder_with_provider(provider.into())
                        .with_safe_default_protocol_versions()?
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                )
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .build(),
        );

        // Create a new `Account` with the ACME server.
        debug!("creating test account");
        let (account, _) = Account::builder(Box::new(client.clone()), CryptoProvider::aws_lc_rs())?
            .create(
                &NewAccount {
                    contact: &[],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                format!("https://{}/dir", config.pebble.listen_address),
                config.eab_key.as_ref(),
            )
            .await?;
        info!(account_id = account.id(), "created ACME account");

        Ok(Self {
            account,
            config,
            config_file,
            pebble,
            challtestsrv,
            client,
        })
    }

    /// Test certificates for an authorization method and a set of identifiers
    async fn test<A: AuthorizationMethod>(
        &mut self,
        new_order: &NewOrder<'_>,
    ) -> Result<CertificateDer<'static>, Box<dyn StdError + 'static>> {
        debug!(identifiers = ?new_order.identifiers(), "creating order");
        let mut order = self.account.new_order(new_order).await?;
        info!(order_url = order.url(), "created order");

        // Collect up the relevant challenges, provisioning the expected responses as we go.
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                _ => unreachable!("unexpected authz state: {:?}", authz.status),
            }

            let mut challenge = authz
                .challenge(A::TYPE)
                .ok_or_else(|| format!("no {:?} challenge found", A::TYPE))?;

            let key_authz = challenge.key_authorization()?;
            self.request_challenge::<A>(&challenge, &key_authz).await?;

            debug!(challenge_url = challenge.url, "marking challenge ready");
            challenge.set_ready().await?;
        }

        // Poll until the order is ready.
        let status = order.poll_ready(&RETRY_POLICY).await?;
        if status != OrderStatus::Ready {
            return Err(format!("unexpected order status: {status:?}").into());
        }

        // Issue a certificate for the names, returning the certificate chain.
        let cert_chain = self.certificate(&mut order).await?;

        // Split off and parse the EE cert, save the intermediates that follow.
        let (ee_cert_der, intermediates) = cert_chain.split_first().unwrap();
        let ee_cert = ParsedCertificate::try_from(ee_cert_der).unwrap();

        // Use the default crypto provider to verify the certificate chain to the Pebble CA root.
        let provider = rustls::crypto::aws_lc_rs::default_provider();

        verify_server_cert_signed_by_trust_anchor(
            &ee_cert,
            &self.issuer_roots().await?,
            intermediates,
            UnixTime::now(),
            provider.signature_verification_algorithms.all,
        )
        .unwrap();

        // Verify the EE cert is valid for each of the identifiers.
        let mut identifiers = order.identifiers();
        while let Some(result) = identifiers.next().await {
            let ident = result?;

            // When verifying a wildcard identifier, use a fixed label under the wildcard.
            // The wildcard identifier isn't a valid ServerName itself.
            let server_name = match (ident.identifier, ident.wildcard) {
                (Identifier::Dns(domain), true) => format!("foo.{domain}"),
                (Identifier::Dns(_), false) => ident.to_string(),
                (Identifier::Ip(addr), _) => addr.to_string(),
                _ => unreachable!("unsupported identifier {ident:?}"),
            };

            verify_server_name(&ee_cert, &ServerName::try_from(server_name)?)?;
        }

        Ok(ee_cert_der.to_owned())
    }

    /// Issue a certificate for the given order, and identifiers
    ///
    /// The issued certificate chain is verified with the provider roots.
    async fn certificate(
        &self,
        order: &mut Order,
    ) -> Result<Vec<CertificateDer<'static>>, Box<dyn StdError>> {
        info!(order_url = order.url(), "issuing certificate");

        // Finalize the order and fetch the issued certificate chain.
        debug!(order_url = order.url(), "finalizing order");
        let key_pem = order.finalize().await?;
        assert_eq!(
            rcgen::KeyPair::from_pem(&key_pem)?.algorithm(),
            &rcgen::PKCS_ECDSA_P384_SHA384
        );
        debug!(order_url = order.url(), "fetching order certificate chain");
        let cert_chain_pem = order.poll_certificate(&RETRY_POLICY).await.unwrap();

        // Parse the PEM chain into a vec of DER certificates ordered ee -> intermediates.
        info!("successfully issued certificate");
        Ok(CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes())
            .map(|result| result.unwrap())
            .collect())
    }

    /// Return a RootCertStore containing the issuer root for the Pebble CA
    ///
    /// This is distinct from the management root CA, and is randomly generated each
    /// time that Pebble starts up. This is the issuer that signs the randomly generated
    /// intermediate certificate returned as part of ACME issued certificate chains.
    async fn issuer_roots(&self) -> Result<RootCertStore, Box<dyn StdError>> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://{}/roots/0",
                self.config.pebble.management_listen_address
            ))
            .header(CONTENT_TYPE, "application/json")
            .body(BodyWrapper::default())?;

        let resp = self.client.request(req).await?;
        if resp.status() != 200 {
            return Err(format!("unexpected /roots/0 response status: {}", resp.status()).into());
        }

        let body = resp.collect().await?.aggregate();
        let mut pem = String::new();
        body.reader().read_to_string(&mut pem)?;
        let root = CertificateDer::from_pem_slice(pem.as_bytes())?;

        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(vec![root]);
        assert_eq!(roots.len(), 1);
        Ok(roots)
    }

    async fn request_challenge<'a, A: AuthorizationMethod>(
        &self,
        challenge: &'a ChallengeHandle<'a>,
        key_auth: &KeyAuthorization,
    ) -> Result<(), Box<dyn StdError>> {
        let url = format!("http://[::1]:{}/{}", self.config.challtestsrv_port, A::PATH);
        let body = serde_json::to_vec(&A::authz_request(challenge, key_auth))?;
        self.client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(url)
                    .header(CONTENT_TYPE, "application/json")
                    .body(BodyWrapper::from(body))?,
            )
            .await?;
        Ok(())
    }
}

fn dns_identifiers(dns_names: impl IntoIterator<Item = impl ToString>) -> Vec<Identifier> {
    dns_names
        .into_iter()
        .map(|id| Identifier::Dns(id.to_string()))
        .collect()
}

struct Http01;

impl AuthorizationMethod for Http01 {
    fn authz_request<'a>(
        challenge: &'a ChallengeHandle<'a>,
        key_auth: &'a KeyAuthorization,
    ) -> impl Serialize + 'a {
        debug!(
            token = challenge.token,
            key_auth = key_auth.as_str(),
            "provisioning HTTP-01 response",
        );

        #[derive(Serialize)]
        struct AddHttp01Request<'a> {
            token: &'a str,
            content: &'a str,
        }

        AddHttp01Request {
            token: &challenge.token,
            content: key_auth.as_str(),
        }
    }

    const PATH: &str = "add-http01";
    const TYPE: ChallengeType = ChallengeType::Http01;
}

struct Dns01;

impl AuthorizationMethod for Dns01 {
    fn authz_request<'a>(
        challenge: &'a ChallengeHandle<'_>,
        key_auth: &'a KeyAuthorization,
    ) -> impl Serialize + 'a {
        let identifier = challenge.identifier();
        let Identifier::Dns(domain) = identifier.identifier else {
            unreachable!("unsupported identifier {identifier:?}");
        };

        let host = format!("_acme-challenge.{domain}.");
        let value = key_auth.dns_value();
        debug!(host, value, "provisioning DNS-01 response");

        #[derive(Serialize)]
        struct AddDns01Request {
            host: String,
            value: String,
        }

        AddDns01Request { host, value }
    }

    const PATH: &str = "set-txt";
    const TYPE: ChallengeType = ChallengeType::Dns01;
}

struct Alpn01;

impl AuthorizationMethod for Alpn01 {
    fn authz_request<'a>(
        challenge: &'a ChallengeHandle<'a>,
        key_auth: &'a KeyAuthorization,
    ) -> impl Serialize + 'a {
        debug!(
            identifier = %challenge.identifier(),
            key_auth = key_auth.as_str(),
            "provisioning TLS-ALPN-01 response",
        );

        #[derive(Serialize)]
        struct AddAlpn01Request<'a> {
            host: String,
            content: &'a str,
        }

        AddAlpn01Request {
            host: challenge.identifier().to_string(),
            // Note: pebble-challtestsrv wants to hash the key auth itself, so we
            // don't use key_auth.digest() here.
            content: key_auth.as_str(),
        }
    }

    const PATH: &str = "add-tlsalpn01";
    const TYPE: ChallengeType = ChallengeType::TlsAlpn01;
}

/// A trait for something able to provision a challenge response with an external system
trait AuthorizationMethod {
    /// Provision a challenge response for the given identifier, challenge, and key auth.
    fn authz_request<'a>(
        challenge: &'a ChallengeHandle<'a>,
        key_auth: &'a KeyAuthorization,
    ) -> impl Serialize + 'a;

    const PATH: &str;
    const TYPE: ChallengeType;
}

/// Wait for the server at the given address to be ready
///
/// Sleeps a longer duration after each attempt and panics after 10 failed attempts.
async fn wait_for_server(addr: &str) {
    for i in 0..10 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        sleep(Duration::from_millis(i * 100)).await
    }
    panic!("failed to connect to {addr:?} after 10 tries");
}

/// Configuration for running a test [`Environment`] with unique per-environment ports
struct EnvironmentConfig {
    pebble: PebbleConfig,
    dns_port: u16,
    challtestsrv_port: u16,
    eab_key: Option<ExternalAccountKey>,
    /// Percentage of valid authorizations the Pebble CA will reuse between orders
    ///
    /// See <https://github.com/letsencrypt/pebble?tab=readme-ov-file#valid-authorization-reuse>
    authz_reuse: u8,
}

impl Default for EnvironmentConfig {
    fn default() -> Self {
        Self {
            pebble: PebbleConfig::default(),
            dns_port: NEXT_PORT.fetch_add(1, Ordering::SeqCst),
            challtestsrv_port: NEXT_PORT.fetch_add(1, Ordering::SeqCst),
            eab_key: None,
            authz_reuse: 50,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PebbleConfig {
    listen_address: String,
    management_listen_address: String,
    certificate: &'static Path,
    private_key: &'static Path,
    http_port: u16,
    tls_port: u16,
    ocsp_responder_url: &'static str,
    external_account_binding_required: bool,
    external_account_mac_keys: HashMap<&'static str, &'static str>,
    domain_blocklist: Vec<&'static str>,
    retry_after: RetryConfig,
    profiles: HashMap<&'static str, Profile>,
}

impl Default for PebbleConfig {
    fn default() -> Self {
        Self {
            listen_address: format!("[::1]:{}", NEXT_PORT.fetch_add(1, Ordering::SeqCst)),
            management_listen_address: format!(
                "[::1]:{}",
                NEXT_PORT.fetch_add(1, Ordering::SeqCst)
            ),
            certificate: Path::new("tests/testdata/server.pem"),
            private_key: Path::new("tests/testdata/server.key"),
            http_port: NEXT_PORT.fetch_add(1, Ordering::SeqCst),
            tls_port: NEXT_PORT.fetch_add(1, Ordering::SeqCst),
            ocsp_responder_url: "",
            external_account_binding_required: false,
            external_account_mac_keys: HashMap::default(),
            domain_blocklist: vec!["blocked-domain.example"],
            retry_after: RetryConfig {
                authz: Duration::from_secs(3),
                order: Duration::from_secs(5),
            },
            profiles: [
                (
                    "default",
                    Profile {
                        description: "data:text/plain,The%20profile%20you%20know%20and%20love",
                        validity_period: Duration::from_secs(7776000),
                    },
                ),
                (
                    "shortlived",
                    Profile {
                        description: "https://example.com/docs/profiles/shortlived",
                        validity_period: Duration::from_secs(518400),
                    },
                ),
            ]
            .into(),
        }
    }
}

#[derive(Clone, Serialize)]
struct RetryConfig {
    /// Duration to add to pending authorization retry-after headers
    #[serde(serialize_with = "duration_as_secs")]
    authz: Duration,
    /// Duration to add to pending order authorization retry-after headers
    #[serde(serialize_with = "duration_as_secs")]
    order: Duration,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    description: &'static str,
    /// lifetime of issued end entity certificates, expressed in seconds
    #[serde(serialize_with = "duration_as_secs")]
    validity_period: Duration,
}

fn duration_as_secs<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(duration.as_secs())
}

/// A wrapper type for a subprocess that ensures it is killed and waited on drop
struct Subprocess(Option<Child>);

impl Subprocess {
    fn new(cmd: &mut Command) -> io::Result<Self> {
        Ok(Self(Some(cmd.spawn()?)))
    }
}

impl Drop for Subprocess {
    fn drop(&mut self) {
        // When the subprocess drops, kill the child process and wait for it to exit.
        // This avoids leaving zombie instances of Pebble and the challenge test server
        // behind when we're done with the test environment.
        if let Some(mut child) = self.0.take() {
            child.kill().expect("failed to kill subprocess");
            child.wait().expect("failed to wait for killed subprocess");
        }
    }
}

static NEXT_PORT: AtomicU16 = AtomicU16::new(5555);
const RETRY_POLICY: RetryPolicy = RetryPolicy::new().backoff(1.0);
