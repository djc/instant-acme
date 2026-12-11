#[cfg(feature = "hyper-rustls")]
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "time")]
use std::time::{Duration, SystemTime};

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::{ML_DSA_44_SIGNING, PqdsaKeyPair};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use http::header::LOCATION;
#[cfg(feature = "time")]
use http::header::USER_AGENT;
#[cfg(feature = "time")]
use http::{Method, Request};
#[cfg(feature = "hyper-rustls")]
use rustls::RootCertStore;
#[cfg(feature = "hyper-rustls")]
use rustls_pki_types::CertificateDer;
#[cfg(feature = "hyper-rustls")]
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[cfg(feature = "hyper-rustls")]
use crate::DefaultClient;
use crate::crypto::KeyPair;
use crate::order::Order;
use crate::types::{
    AccountCredentials, AuthorizationStatus, Empty, Header, JoseJson, Jwk, JwkKeyParameters,
    KeyOrKeyId, NewAccount, NewAccountPayload, NewOrder, OrderState, Problem, ProfileMeta,
    RevocationRequest, Signer, SigningAlgorithm,
};
#[cfg(feature = "time")]
use crate::types::{CertificateIdentifier, RenewalInfo};
#[cfg(feature = "time")]
use crate::{BodyWrapper, CRATE_USER_AGENT, retry_after};
use crate::{BytesResponse, Client, Error, HttpClient, crypto, nonce_from_response};

/// An ACME account as described in RFC 8555 (section 7.1.2)
///
/// Create an [`Account`] via [`Account::builder()`] or [`Account::builder_with_http()`],
/// then use [`AccountBuilder::create()`] to create a new account or restore one from
/// serialized data by passing deserialized [`AccountCredentials`] to
/// [`AccountBuilder::from_credentials()`].
///
/// The [`Account`] type is cheap to clone.
///
/// <https://datatracker.ietf.org/doc/html/rfc8555#section-7.1.2>
#[derive(Clone)]
pub struct Account {
    inner: Arc<AccountInner>,
}

impl Account {
    /// Create an account builder with the default HTTP client
    #[cfg(feature = "hyper-rustls")]
    pub fn builder() -> Result<AccountBuilder, Error> {
        Ok(Self::builder_with_http(Box::new(DefaultClient::try_new()?)))
    }

    /// Create an account builder with an HTTP client configured using a custom root CA
    ///
    /// This is useful if your ACME server uses a testing PKI and not a certificate
    /// chain issued by a publicly trusted CA.
    #[cfg(feature = "hyper-rustls")]
    pub fn builder_with_root(pem_path: impl AsRef<Path>) -> Result<AccountBuilder, Error> {
        let root_der = match CertificateDer::from_pem_file(pem_path) {
            Ok(root_der) => root_der,
            Err(err) => return Err(Error::Other(err.into())),
        };

        let mut roots = RootCertStore::empty();
        match roots.add(root_der) {
            Ok(()) => Ok(Self::builder_with_http(Box::new(
                DefaultClient::with_roots(roots)?,
            ))),
            Err(err) => Err(Error::Other(err.into())),
        }
    }

    /// Create an account builder with the given HTTP client
    pub fn builder_with_http(http: Box<dyn HttpClient>) -> AccountBuilder {
        AccountBuilder {
            http,
            key_algorithm: KeyAlgorithm::P256,
        }
    }

    /// Create a new order based on the given [`NewOrder`]
    ///
    /// Returns an [`Order`] instance. Use the [`Order::state()`] method to inspect its state.
    pub async fn new_order(&self, order: &NewOrder<'_>) -> Result<Order, Error> {
        if order.replaces.is_some() && self.inner.client.directory.renewal_info.is_none() {
            return Err(Error::Unsupported("ACME renewal information (ARI)"));
        }

        let rsp = self
            .inner
            .post(Some(order), None, &self.inner.client.directory.new_order)
            .await?;

        let nonce = nonce_from_response(&rsp);
        let order_url = rsp
            .parts
            .headers
            .get(LOCATION)
            .and_then(|hv| hv.to_str().ok())
            .map(|s| s.to_owned());

        // We return errors from Problem::check before emitting an error for any further
        // issues (e.g. no order URL, missing replacement field).
        let state = Problem::check::<OrderState>(rsp).await?;

        // Per the ARI spec:
        // "If the Server accepts a new-order request with a "replaces" field, it MUST reflect
        // that field in the response and in subsequent requests for the corresponding Order
        // object."
        if order.replaces.is_some() && order.replaces != state.replaces {
            return Err(Error::Other(
                format!(
                    "replaces field mismatch: expected {expected:?}, found {found:?}",
                    expected = order.replaces,
                    found = state.replaces,
                )
                .into(),
            ));
        }

        Ok(Order {
            account: self.inner.clone(),
            nonce,
            retry_after: None,
            state,
            url: order_url.ok_or("no order URL found")?,
        })
    }

    /// Fetch the order state for an existing order based on the given `url`
    ///
    /// This might fail if the given URL's order belongs to a different account.
    ///
    /// Returns an [`Order`] instance. Use the [`Order::state`] method to inspect its state.
    pub async fn order(&self, url: String) -> Result<Order, Error> {
        let rsp = self.inner.post(None::<&Empty>, None, &url).await?;
        Ok(Order {
            account: self.inner.clone(),
            nonce: nonce_from_response(&rsp),
            retry_after: None,
            // Order of fields matters! We return errors from Problem::check
            // before emitting an error if there is no order url. Or the
            // simple no url error hides the causing error in `Problem::check`.
            state: Problem::check::<OrderState>(rsp).await?,
            url,
        })
    }

    /// Revokes a previously issued certificate
    pub async fn revoke<'a>(&'a self, payload: &RevocationRequest<'a>) -> Result<(), Error> {
        let Some(revoke_url) = self.inner.client.directory.revoke_cert.as_deref() else {
            // This happens because the current account credentials were deserialized from an
            // older version which only serialized a subset of the directory URLs. You should
            // make sure the account credentials include a `directory` field containing a
            // string with the server's directory URL.
            return Err("no revokeCert URL found".into());
        };

        let rsp = self.inner.post(Some(payload), None, revoke_url).await?;
        // The body is empty if the request was successful
        let _ = Problem::from_response(rsp).await?;
        Ok(())
    }

    /// Fetch `RenewalInfo` with a suggested window for renewing an identified certificate
    ///
    /// Clients may use this information to determine when to renew a certificate. If the renewal
    /// window starts in the past, then renewal should be attempted immediately. Otherwise, a
    /// uniformly random point between the window start/end should be selected and used to
    /// schedule a renewal in the future.
    ///
    /// The `Duration` is a hint from the ACME server when to again fetch the renewal window.
    /// See <https://www.rfc-editor.org/rfc/rfc9773.html#section-4.3.2> for details.
    ///
    /// This is only supported by some ACME servers. If the server does not support this feature,
    /// this method will return `Error::Unsupported`.
    ///
    /// See <https://www.rfc-editor.org/rfc/rfc9773.html#section-4.2-4> for more information.
    #[cfg(feature = "time")]
    pub async fn renewal_info(
        &self,
        certificate_id: &CertificateIdentifier<'_>,
    ) -> Result<(RenewalInfo, Duration), Error> {
        let Some(renewal_info_url) = self.inner.client.directory.renewal_info.as_deref() else {
            return Err(Error::Unsupported("ACME renewal information (ARI)"));
        };

        // Note: unlike other ACME endpoints, the renewal info endpoint does not require a nonce
        // or any JWS authentication. It's just a Plain-Old-HTTP-GET.
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{renewal_info_url}/{certificate_id}"))
            .header(USER_AGENT, CRATE_USER_AGENT)
            .body(BodyWrapper::default())?;

        let rsp = self.inner.client.http.request(request).await?;
        let Some(retry_after) = retry_after(&rsp) else {
            return Err(Error::Str("missing Retry-After header"));
        };

        let delay = retry_after
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO);

        Ok((Problem::check::<RenewalInfo>(rsp).await?, delay))
    }

    /// Update the account's authentication key
    ///
    /// This is useful if you want to change the ACME account key of an existing account, e.g.
    /// to mitigate the risk of a key compromise. This method creates a new client key and changes
    /// the key associated with the existing account. `self` will be updated with the new key,
    /// and a fresh set of [`AccountCredentials`] will be returned to update stored credentials.
    ///
    /// The new key uses the same algorithm. Use [`Self::update_key_with_algorithm`] to change it.
    ///
    /// See <https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.5> for more information.
    pub async fn update_key(&mut self) -> Result<AccountCredentials, Error> {
        self.update_key_with_algorithm(self.inner.key.inner.algorithm())
            .await
    }

    /// Update the account's authentication key using the given [`KeyAlgorithm`]
    ///
    /// This allows migrating an existing account to a different key type.
    pub async fn update_key_with_algorithm(
        &mut self,
        algorithm: KeyAlgorithm,
    ) -> Result<AccountCredentials, Error> {
        let Some(new_key_url) = self.inner.client.directory.key_change.as_deref() else {
            return Err("Account key rollover not supported by ACME CA".into());
        };

        #[derive(Debug, Serialize)]
        struct NewKey<'a> {
            account: &'a str,
            #[serde(rename = "oldKey")]
            old_key: Jwk<'a>,
        }

        let (new_key, new_key_pkcs8) = algorithm.generate_pkcs8()?;
        let mut header = new_key.header(Some("nonce"), new_key_url);
        header.nonce = None;
        let payload = NewKey {
            account: &self.inner.id,
            old_key: self.inner.key.inner.as_jwk(),
        };

        let body = JoseJson::new(Some(&payload), header, &new_key)?;
        let rsp = self.inner.post(Some(&body), None, new_key_url).await?;
        let _ = Problem::from_response(rsp).await?;

        self.inner = Arc::new(AccountInner {
            client: self.inner.client.clone(),
            key: new_key,
            id: self.inner.id.clone(),
        });

        let (directory, urls) = match &self.inner.client.directory_url {
            Some(directory_url) => (Some(directory_url.clone()), None),
            None => (None, Some(self.inner.client.directory.clone())),
        };

        Ok(AccountCredentials {
            id: self.inner.id.clone(),
            key_pkcs8: new_key_pkcs8,
            directory,
            urls,
        })
    }

    /// Updates the account contacts
    ///
    /// This is useful if you want to update the contact information of an existing account
    /// on the ACME server. The contacts argument replaces existing contacts on
    /// the server. By providing an empty array the contacts are removed from the server.
    ///
    /// See <https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.2> for more information.
    pub async fn update_contacts<'a>(&self, contacts: &'a [&'a str]) -> Result<(), Error> {
        #[derive(Debug, Serialize)]
        struct Contacts<'a> {
            contact: &'a [&'a str],
        }

        let payload = Contacts { contact: contacts };
        let rsp = self
            .inner
            .post(Some(&payload), None, &self.inner.id)
            .await?;

        #[derive(Debug, Deserialize)]
        struct Account {
            status: AuthorizationStatus,
        }

        let response = Problem::check::<Account>(rsp).await?;
        match response.status {
            AuthorizationStatus::Valid => Ok(()),
            _ => Err("Unexpected account status after updating contact information".into()),
        }
    }

    /// Deactivate the account with the ACME server
    ///
    /// This is useful when you want to cancel an account with the ACME server
    /// because you don't intend to use it further, or because the account key was
    /// compromised.
    ///
    /// After this point no further operations can be performed with the account.
    /// Any existing orders or authorizations created with the ACME server will be
    /// invalidated.
    pub async fn deactivate(self) -> Result<(), Error> {
        #[derive(Serialize)]
        struct DeactivateRequest<'a> {
            status: &'a str,
        }

        let _ = self
            .inner
            .post(
                Some(&DeactivateRequest {
                    status: "deactivated",
                }),
                None,
                self.id(),
            )
            .await?;

        Ok(())
    }

    /// Yield the profiles supported according to the account's server directory
    pub fn profiles(&self) -> impl Iterator<Item = ProfileMeta<'_>> {
        self.inner
            .client
            .directory
            .meta
            .profiles
            .iter()
            .map(|(name, description)| ProfileMeta { name, description })
    }

    /// Get the account ID
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// Get the [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) account key thumbprint
    pub fn key_thumbprint(&self) -> &str {
        &self.inner.key.thumb
    }
}

pub(crate) struct AccountInner {
    client: Arc<Client>,
    pub(crate) key: Key,
    id: String,
}

impl AccountInner {
    async fn from_credentials(
        credentials: AccountCredentials,
        http: Box<dyn HttpClient>,
    ) -> Result<Self, Error> {
        Ok(Self {
            id: credentials.id,
            key: Key::from_pkcs8_der(credentials.key_pkcs8)?,
            client: Arc::new(match (credentials.directory, credentials.urls) {
                (Some(directory_url), _) => Client::new(directory_url, http).await?,
                (None, Some(directory)) => Client {
                    http,
                    directory,
                    directory_url: None,
                },
                (None, None) => return Err("no server URLs found".into()),
            }),
        })
    }

    pub(crate) async fn get<T: DeserializeOwned>(
        &self,
        nonce: &mut Option<String>,
        url: &str,
    ) -> Result<T, Error> {
        let rsp = self.post(None::<&Empty>, nonce.take(), url).await?;
        *nonce = nonce_from_response(&rsp);
        Problem::check(rsp).await
    }

    pub(crate) async fn post(
        &self,
        payload: Option<&impl Serialize>,
        nonce: Option<String>,
        url: &str,
    ) -> Result<BytesResponse, Error> {
        self.client.post(payload, nonce, self, url).await
    }
}

impl Signer for AccountInner {
    type Signature = <Key as Signer>::Signature;

    fn header<'n, 'u: 'n, 's: 'u>(&'s self, nonce: Option<&'n str>, url: &'u str) -> Header<'n> {
        debug_assert!(nonce.is_some());
        Header {
            alg: self.key.inner.algorithm().into(),
            key: KeyOrKeyId::KeyId(&self.id),
            nonce,
            url,
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        self.key.sign(payload)
    }
}

/// Builder for `Account` values
///
/// Create one via [`Account::builder()`] or [`Account::builder_with_http()`].
pub struct AccountBuilder {
    http: Box<dyn HttpClient>,
    key_algorithm: KeyAlgorithm,
}

impl AccountBuilder {
    /// Select the account key algorithm for [`create()`][Self::create]. Defaults to P-256.
    ///
    /// When loading an existing key, the algorithm is taken from the key itself.
    pub fn key_algorithm(mut self, algorithm: KeyAlgorithm) -> Self {
        self.key_algorithm = algorithm;
        self
    }

    /// Restore an existing account from the given credentials
    ///
    /// The [`AccountCredentials`] type is opaque, but supports deserialization.
    #[allow(clippy::wrong_self_convention)]
    pub async fn from_credentials(self, credentials: AccountCredentials) -> Result<Account, Error> {
        Ok(Account {
            inner: Arc::new(AccountInner::from_credentials(credentials, self.http).await?),
        })
    }

    /// Create a new account on the `directory_url` with the information in [`NewAccount`]
    ///
    /// The returned [`AccountCredentials`] can be serialized and stored for later use.
    /// Use [`AccountBuilder::from_credentials()`] to restore the account from the credentials.
    pub async fn create(
        self,
        account: &NewAccount<'_>,
        directory_url: String,
        external_account: Option<&ExternalAccountKey>,
    ) -> Result<(Account, AccountCredentials), Error> {
        let (key, key_pkcs8) = self.key_algorithm.generate_pkcs8()?;
        Self::create_inner(
            account,
            (key, key_pkcs8),
            external_account,
            Client::new(directory_url, self.http).await?,
        )
        .await
    }

    /// Load an existing account for the given private key
    ///
    /// The returned [`AccountCredentials`] can be serialized and stored for later use.
    /// Use [`AccountBuilder::from_credentials()`] to restore the account from the credentials.
    ///
    /// Yields an error if no account matching the given key exists on the server.
    pub async fn from_key(
        self,
        key: (Key, PrivateKeyDer<'static>),
        directory_url: String,
    ) -> Result<(Account, AccountCredentials), Error> {
        self.from_key_inner(key, directory_url, true).await
    }

    /// Create a new account with the given private key
    ///
    /// The returned [`AccountCredentials`] can be serialized and stored for later use.
    /// Use [`AccountBuilder::from_credentials()`] to restore the account from the credentials.
    ///
    /// Unlike [`AccountBuilder::from_key()`] which only loads existing accounts, this method
    /// will create a new account if one doesn't already exist for the given key.
    pub async fn create_from_key(
        self,
        key: (Key, PrivateKeyDer<'static>),
        directory_url: String,
    ) -> Result<(Account, AccountCredentials), Error> {
        self.from_key_inner(key, directory_url, false).await
    }

    /// Shared implementation for `from_key` and `create_from_key`
    #[allow(clippy::wrong_self_convention)]
    async fn from_key_inner(
        self,
        key: (Key, PrivateKeyDer<'static>),
        directory_url: String,
        only_return_existing: bool,
    ) -> Result<(Account, AccountCredentials), Error> {
        Self::create_inner(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing,
            },
            match key {
                (key, PrivateKeyDer::Pkcs8(pkcs8)) => (key, pkcs8),
                _ => return Err("unsupported key format, expected PKCS#8".into()),
            },
            None,
            Client::new(directory_url, self.http).await?,
        )
        .await
    }

    /// Restore an existing account from the given ID, private key, server URL and HTTP client
    ///
    /// The key must be provided in DER-encoded PKCS#8. This is usually how ECDSA keys are
    /// encoded in PEM files. Use a crate like rustls-pemfile to decode from PEM to DER.
    #[allow(clippy::wrong_self_convention)]
    pub async fn from_parts(
        self,
        id: String,
        key_pkcs8_der: PrivatePkcs8KeyDer<'_>,
        directory_url: String,
    ) -> Result<Account, Error> {
        Ok(Account {
            inner: Arc::new(AccountInner {
                id,
                key: Key::from_pkcs8_der(key_pkcs8_der)?,
                client: Arc::new(Client::new(directory_url, self.http).await?),
            }),
        })
    }

    async fn create_inner(
        account: &NewAccount<'_>,
        (key, key_pkcs8): (Key, PrivatePkcs8KeyDer<'static>),
        external_account: Option<&ExternalAccountKey>,
        client: Client,
    ) -> Result<(Account, AccountCredentials), Error> {
        let payload = NewAccountPayload {
            new_account: account,
            external_account_binding: external_account
                .map(|eak| {
                    JoseJson::new(
                        Some(&key.inner.as_jwk()),
                        eak.header(None, &client.directory.new_account),
                        eak,
                    )
                })
                .transpose()?,
        };

        let rsp = client
            .post(Some(&payload), None, &key, &client.directory.new_account)
            .await?;

        let account_url = rsp
            .parts
            .headers
            .get(LOCATION)
            .and_then(|hv| hv.to_str().ok())
            .map(|s| s.to_owned());

        // The response redirects, we don't need the body
        let _ = Problem::from_response(rsp).await?;
        let id = account_url.ok_or("failed to get account URL")?;
        let credentials = AccountCredentials {
            id: id.clone(),
            key_pkcs8,
            directory: Some(client.directory_url.clone().unwrap()), // New clients always have `directory_url`
            // We support deserializing URLs for compatibility with versions pre 0.4,
            // but we prefer to get fresh URLs from the `directory_url` for newer credentials.
            urls: None,
        };

        let account = AccountInner {
            client: Arc::new(client),
            key,
            id: id.clone(),
        };

        Ok((
            Account {
                inner: Arc::new(account),
            },
            credentials,
        ))
    }
}

/// Private account key used to sign requests
pub struct Key {
    inner: AccountKeyPair,
    pub(crate) thumb: String,
}

impl Key {
    /// Generate a new ECDSA P-256 key pair
    #[deprecated(since = "0.8.3", note = "use `generate_pkcs8()` instead")]
    pub fn generate() -> Result<(Self, PrivateKeyDer<'static>), Error> {
        let (key, pkcs8) = Self::generate_pkcs8()?;
        Ok((key, PrivateKeyDer::Pkcs8(pkcs8)))
    }

    /// Generate a new ECDSA P-256 key pair
    pub fn generate_pkcs8() -> Result<(Self, PrivatePkcs8KeyDer<'static>), Error> {
        KeyAlgorithm::P256.generate_pkcs8()
    }

    /// Create a new key from the given PKCS#8 DER-encoded private key
    ///
    /// Supports ECDSA P-256 and, with the `aws-lc-rs` feature, ML-DSA-44.
    pub fn from_pkcs8_der(pkcs8_der: PrivatePkcs8KeyDer<'_>) -> Result<Self, Error> {
        let pkcs8 = pkcs8_der.secret_pkcs8_der();
        let rng = crypto::SystemRandom::new();
        let inner = crypto::p256_key_pair_from_pkcs8(pkcs8, &rng)
            .map(|key_pair| AccountKeyPair::P256 { key_pair, rng });
        #[cfg(feature = "aws-lc-rs")]
        let inner = inner.or_else(|_| {
            PqdsaKeyPair::from_pkcs8(&ML_DSA_44_SIGNING, pkcs8)
                .map(AccountKeyPair::MlDsa44)
                .map_err(|_| Error::KeyRejected)
        });
        Self::new(inner?)
    }

    fn new(inner: AccountKeyPair) -> Result<Self, Error> {
        let thumb = BASE64_URL_SAFE_NO_PAD.encode(inner.as_jwk().thumb_sha256()?);
        Ok(Self { inner, thumb })
    }
}

impl Signer for Key {
    type Signature = Vec<u8>;

    fn header<'n, 'u: 'n, 's: 'u>(&'s self, nonce: Option<&'n str>, url: &'u str) -> Header<'n> {
        debug_assert!(nonce.is_some());
        Header {
            alg: self.inner.algorithm().into(),
            key: KeyOrKeyId::Key(self.inner.as_jwk()),
            nonce,
            url,
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        match &self.inner {
            AccountKeyPair::P256 { key_pair, rng } => key_pair
                .sign(rng, payload)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| Error::Crypto),
            #[cfg(feature = "aws-lc-rs")]
            AccountKeyPair::MlDsa44(key_pair) => {
                let mut signature = vec![0; key_pair.algorithm().signature_len()];
                let len = key_pair
                    .sign(payload, &mut signature)
                    .map_err(|_| Error::Crypto)?;
                signature.truncate(len);
                Ok(signature)
            }
        }
    }
}

/// Signing algorithm for an ACME account key
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// ECDSA using P-256 and SHA-256 (the default)
    P256,
    /// ML-DSA using the ML-DSA-44 parameter set
    #[cfg(feature = "aws-lc-rs")]
    MlDsa44,
}

impl KeyAlgorithm {
    /// Generate a new account key pair and its PKCS#8 DER encoding
    pub fn generate_pkcs8(self) -> Result<(Key, PrivatePkcs8KeyDer<'static>), Error> {
        let (inner, pkcs8) = match self {
            Self::P256 => {
                let rng = crypto::SystemRandom::new();
                let pkcs8 = crypto::EcdsaKeyPair::generate_pkcs8(
                    &crypto::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &rng,
                )
                .map_err(|_| Error::Crypto)?;
                let key_pair = crypto::p256_key_pair_from_pkcs8(pkcs8.as_ref(), &rng)?;
                (AccountKeyPair::P256 { key_pair, rng }, pkcs8)
            }
            #[cfg(feature = "aws-lc-rs")]
            Self::MlDsa44 => {
                let key_pair =
                    PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).map_err(|_| Error::Crypto)?;
                let pkcs8 = key_pair.to_pkcs8v1().map_err(|_| Error::Crypto)?;
                (AccountKeyPair::MlDsa44(key_pair), pkcs8)
            }
        };
        Ok((
            Key::new(inner)?,
            PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
        ))
    }
}

impl From<KeyAlgorithm> for SigningAlgorithm {
    fn from(algorithm: KeyAlgorithm) -> Self {
        match algorithm {
            KeyAlgorithm::P256 => Self::Es256,
            #[cfg(feature = "aws-lc-rs")]
            KeyAlgorithm::MlDsa44 => Self::MlDsa44,
        }
    }
}

enum AccountKeyPair {
    P256 {
        key_pair: crypto::EcdsaKeyPair,
        rng: crypto::SystemRandom,
    },
    #[cfg(feature = "aws-lc-rs")]
    MlDsa44(PqdsaKeyPair),
}

impl AccountKeyPair {
    fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::P256 { .. } => KeyAlgorithm::P256,
            #[cfg(feature = "aws-lc-rs")]
            Self::MlDsa44(_) => KeyAlgorithm::MlDsa44,
        }
    }

    fn as_jwk(&self) -> Jwk<'_> {
        let key = match self {
            Self::P256 { key_pair, .. } => {
                let (x, y) = key_pair.public_key().as_ref()[1..].split_at(32);
                JwkKeyParameters::Ec { crv: "P-256", x, y }
            }
            #[cfg(feature = "aws-lc-rs")]
            Self::MlDsa44(key_pair) => JwkKeyParameters::Akp {
                public_key: key_pair.public_key().as_ref(),
            },
        };
        Jwk {
            alg: self.algorithm().into(),
            key,
            r#use: "sig",
        }
    }
}

/// A HMAC key used to link account creation requests to an external account
///
/// See RFC 8555 section 7.3.4 for more information.
pub struct ExternalAccountKey {
    id: String,
    key: crypto::hmac::Key,
}

impl ExternalAccountKey {
    /// Create a new external account key
    ///
    /// Note that the `key_value` argument represents the raw key value, so if the caller holds
    /// an encoded key value (for example, using base64), decode it before passing it in.
    pub fn new(id: String, key_value: &[u8]) -> Self {
        Self {
            id,
            key: crypto::hmac::Key::new(crypto::hmac::HMAC_SHA256, key_value),
        }
    }
}

impl Signer for ExternalAccountKey {
    type Signature = crypto::hmac::Tag;

    fn header<'n, 'u: 'n, 's: 'u>(&'s self, nonce: Option<&'n str>, url: &'u str) -> Header<'n> {
        debug_assert_eq!(nonce, None);
        Header {
            alg: SigningAlgorithm::Hs256,
            key: KeyOrKeyId::KeyId(&self.id),
            nonce,
            url,
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        Ok(crypto::hmac::sign(&self.key, payload))
    }
}

#[cfg(all(test, feature = "aws-lc-rs"))]
mod tests {
    use aws_lc_rs::signature::{ML_DSA_44, UnparsedPublicKey};

    use super::*;

    #[test]
    fn mldsa44_round_trip() {
        let message = b"complete JWS signing input";
        let (key, pkcs8) = KeyAlgorithm::MlDsa44.generate_pkcs8().unwrap();
        let JwkKeyParameters::Akp { public_key } = key.inner.as_jwk().key else {
            panic!("ML-DSA key returned a non-AKP JWK");
        };
        assert_eq!(public_key.len(), ML_DSA_44_SIGNING.public_key_len());
        let signature = key.sign(message).unwrap();
        assert_eq!(signature.len(), ML_DSA_44_SIGNING.signature_len());
        UnparsedPublicKey::new(&ML_DSA_44, public_key)
            .verify(message, &signature)
            .unwrap();

        let expected_jwk = serde_json::to_string(&key.inner.as_jwk()).unwrap();
        let loaded = Key::from_pkcs8_der(pkcs8).unwrap();
        assert_eq!(
            serde_json::to_string(&loaded.inner.as_jwk()).unwrap(),
            expected_jwk
        );
        let loaded_signature = loaded.sign(message).unwrap();
        let JwkKeyParameters::Akp { public_key } = loaded.inner.as_jwk().key else {
            panic!("ML-DSA key returned a non-AKP JWK");
        };
        UnparsedPublicKey::new(&ML_DSA_44, public_key)
            .verify(message, &loaded_signature)
            .unwrap();
    }
}
