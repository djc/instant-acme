use std::sync::Arc;

#[cfg(feature = "time")]
use std::time::{Duration, SystemTime};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use http::header::LOCATION;
#[cfg(feature = "time")]
use http::header::USER_AGENT;
#[cfg(feature = "time")]
use http::{Method, Request};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::challenges::dns_persist01::{self, DnsPersistMetadata};
use crate::crypto::HmacKey;
#[cfg(doc)]
use crate::crypto::HmacKeyProvider;
use crate::crypto::{CryptoProvider, SigningKey};
use crate::order::Order;
use crate::types::{
    AccountCredentials, AuthorizationStatus, Empty, Header, Identifier, JoseJson, Jwk, KeyOrKeyId,
    NewAccount, NewAccountPayload, NewOrder, OrderState, Problem, ProfileMeta, RevocationRequest,
    Signer,
};
#[cfg(feature = "time")]
use crate::types::{CertificateIdentifier, RenewalInfo};
#[cfg(feature = "time")]
use crate::{BodyWrapper, CRATE_USER_AGENT, retry_after};
use crate::{BytesResponse, Client, Error, HttpClient, nonce_from_response};

/// An ACME account as described in RFC 8555 (section 7.1.2)
///
/// Create an [`Account`] via [`Account::builder()`], then use [`AccountBuilder::create()`]
/// to create a new account or restore one from serialized data by passing deserialized
/// [`AccountCredentials`] to [`AccountBuilder::from_credentials()`].
///
/// The [`Account`] type is cheap to clone.
///
/// <https://datatracker.ietf.org/doc/html/rfc8555#section-7.1.2>
#[derive(Clone)]
pub struct Account {
    inner: Arc<AccountInner>,
}

impl Account {
    /// Create an account builder with the given [`CryptoProvider`] and [`HttpClient`]
    ///
    /// When the `hyper-rustls` feature is enabled, you can use the [`DefaultClient`][crate::DefaultClient].
    pub fn builder(
        http: Box<dyn HttpClient>,
        provider: &'static CryptoProvider,
    ) -> Result<AccountBuilder, Error> {
        Ok(AccountBuilder { http, provider })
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

    /// Update the account's authentication key, reusing the existing [`CryptoProvider`]
    ///
    /// This is useful if you want to change the ACME account key of an existing account, e.g.
    /// to mitigate the risk of a key compromise. This method creates a new client key and changes
    /// the key associated with the existing account. `self` will be updated with the new key,
    /// and a fresh set of [`AccountCredentials`] will be returned to update stored credentials.
    ///
    /// To change the key type (e.g. from P-256 to Ed25519), use
    /// [`update_key_with_provider()`][Self::update_key_with_provider] instead.
    ///
    /// See <https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.5> for more information.
    pub async fn update_key(&mut self) -> Result<AccountCredentials, Error> {
        self.update_key_with_provider(self.inner.key.provider).await
    }

    /// Update the account's authentication key using the given [`CryptoProvider`]
    ///
    /// Like [`update_key()`][Self::update_key], but allows switching to a different key type
    /// by supplying a different [`CryptoProvider`] (e.g. migrating from P-256 to Ed25519).
    ///
    /// See <https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.5> for more information.
    pub async fn update_key_with_provider(
        &mut self,
        provider: &'static CryptoProvider,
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

        let (new_key, new_key_pkcs8) = Key::generate(provider)?;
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
            .map(|(name, url)| ProfileMeta { name, url })
    }

    /// Get the account ID
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// Get the [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) account key thumbprint
    pub fn key_thumbprint(&self) -> &str {
        self.inner.key.thumbprint()
    }

    /// Get the directory metadata needed to provision a `dns-persist-01` record
    ///
    /// Returns `None` if the ACME server does not advertise a conforming
    /// `issuerDomainNames` directory baseline. Draft -01 servers such as Google
    /// Trust Services advertise none; records for them use the raw account URL in
    /// an `accounturi` parameter and an explicitly chosen Issuer Domain Name.
    ///
    /// The returned metadata can be used to pre-provision a persistent validation
    /// record without an open order. See [`dns_persist01::Response`].
    pub fn dns_persist_metadata(&self) -> Option<DnsPersistMetadata<'_>> {
        DnsPersistMetadata::from_meta(&self.inner.client.directory.meta)
    }

    /// Create a persistent DNS validation record for `identifier`
    ///
    /// This is useful for pre-provisioning a `dns-persist-01` record before opening
    /// an order. The first Issuer Domain Name advertised in the directory metadata
    /// is used. To choose a different Issuer Domain Name, use
    /// [`dns_persist01::Response::new`] instead.
    ///
    /// `identifier` may be an [`Identifier::Dns`] (optionally with a `*.` wildcard
    /// prefix) or an [`Identifier::Ip`]. Wildcard identifiers automatically include
    /// `policy=wildcard` in the record.
    pub fn dns_persist_response(
        &self,
        identifier: &Identifier,
    ) -> Result<dns_persist01::Response, Error> {
        let metadata = self
            .dns_persist_metadata()
            .ok_or(Error::Unsupported("dns-persist-01 directory metadata"))?;
        let issuer_domain_name = metadata
            .issuer_domain_names
            .first()
            .ok_or(Error::Unsupported("dns-persist-01 issuer domain names"))?;
        dns_persist01::Response::new(self, identifier, issuer_domain_name)
    }

    /// Create a persistent DNS validation record using an explicit Issuer Domain Name
    ///
    /// Unlike [`Self::dns_persist_response`], this also works when the directory
    /// advertises no dns-persist metadata. Responses for directories without an
    /// `issuerDomainNames` baseline use the legacy draft -01 raw `accounturi`
    /// form, as required by Google Trust Services.
    pub fn dns_persist_response_with_issuer(
        &self,
        identifier: &Identifier,
        issuer_domain_name: &str,
    ) -> Result<dns_persist01::Response, Error> {
        dns_persist01::Response::new(self, identifier, issuer_domain_name)
    }

    pub(crate) fn inner(&self) -> &AccountInner {
        &self.inner
    }
}

pub(crate) struct AccountInner {
    client: Arc<Client>,
    pub(crate) key: Key,
    id: String,
}

impl AccountInner {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn meta(&self) -> &crate::types::Meta {
        &self.client.directory.meta
    }

    async fn from_credentials(
        credentials: AccountCredentials,
        http: Box<dyn HttpClient>,
        provider: &'static CryptoProvider,
    ) -> Result<Self, Error> {
        Ok(Self {
            id: credentials.id,
            key: Key::from_pkcs8_der(credentials.key_pkcs8, provider)?,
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
    type Signature = Vec<u8>;

    fn header<'n, 'u: 'n, 's: 'u>(&'s self, nonce: Option<&'n str>, url: &'u str) -> Header<'n> {
        debug_assert!(nonce.is_some());
        Header {
            alg: self.key.inner.algorithm(),
            key: KeyOrKeyId::KeyId(&self.id),
            nonce,
            url,
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        self.key.inner.sign(payload)
    }
}

/// Builder for `Account` values
///
/// Create one via [`Account::builder()`].
pub struct AccountBuilder {
    http: Box<dyn HttpClient>,
    provider: &'static CryptoProvider,
}

impl AccountBuilder {
    /// Restore an existing account from the given credentials
    ///
    /// The [`AccountCredentials`] type is opaque, but supports deserialization.
    #[allow(clippy::wrong_self_convention)]
    pub async fn from_credentials(self, credentials: AccountCredentials) -> Result<Account, Error> {
        Ok(Account {
            inner: Arc::new(
                AccountInner::from_credentials(credentials, self.http, self.provider).await?,
            ),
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
        let (key, key_pkcs8) = Key::generate(self.provider)?;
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
                key: Key::from_pkcs8_der(key_pkcs8_der, self.provider)?,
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
    pub(crate) inner: Box<dyn SigningKey>,
    pub(crate) provider: &'static CryptoProvider,
    thumbprint: String,
}

impl Key {
    pub(crate) fn new(
        inner: Box<dyn SigningKey>,
        provider: &'static CryptoProvider,
    ) -> Result<Self, Error> {
        let thumbprint = BASE64_URL_SAFE_NO_PAD.encode(
            inner
                .as_jwk()
                .thumb_sha256(provider.sha256)
                .map_err(Error::Json)?,
        );
        Ok(Self {
            inner,
            provider,
            thumbprint,
        })
    }

    /// Generate a new key pair using the given [`CryptoProvider`]
    ///
    /// The key type depends on the provider.
    pub fn generate(
        provider: &'static CryptoProvider,
    ) -> Result<(Self, PrivatePkcs8KeyDer<'static>), Error> {
        let (key, pkcs8) = provider.key_provider.generate_key()?;
        Ok((Self::new(key, provider)?, pkcs8))
    }

    pub(crate) fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Create a key from the given PKCS#8 DER-encoded private key using the given
    /// [`CryptoProvider`]
    pub fn from_pkcs8_der(
        pkcs8_der: PrivatePkcs8KeyDer<'_>,
        provider: &'static CryptoProvider,
    ) -> Result<Self, Error> {
        let owned = PrivatePkcs8KeyDer::from(pkcs8_der.secret_pkcs8_der().to_vec());
        let key = provider.key_provider.load_key(owned)?;
        Self::new(key, provider)
    }
}

impl Signer for Key {
    type Signature = Vec<u8>;

    fn header<'n, 'u: 'n, 's: 'u>(&'s self, nonce: Option<&'n str>, url: &'u str) -> Header<'n> {
        debug_assert!(nonce.is_some());
        Header {
            alg: self.inner.algorithm(),
            key: KeyOrKeyId::Key(self.inner.as_jwk()),
            nonce,
            url,
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        self.inner.sign(payload)
    }
}

/// A HMAC key used to link account creation requests to an external account
///
/// See RFC 8555 section 7.3.4 for more information.
pub struct ExternalAccountKey {
    id: String,
    hmac_key: Box<dyn HmacKey>,
}

impl ExternalAccountKey {
    /// Create a new external account key with the given HMAC key
    ///
    /// Use [`HmacKeyProvider::load_key()`] (e.g. via [`CryptoProvider::hmac`]) to create the
    /// key from raw key bytes.
    pub fn new(id: String, hmac_key: Box<dyn HmacKey>) -> Self {
        Self { id, hmac_key }
    }
}

impl Signer for ExternalAccountKey {
    type Signature = Vec<u8>;

    fn header<'n, 'u: 'n, 's: 'u>(&'s self, nonce: Option<&'n str>, url: &'u str) -> Header<'n> {
        debug_assert_eq!(nonce, None);
        Header {
            alg: self.hmac_key.algorithm(),
            key: KeyOrKeyId::KeyId(&self.id),
            nonce,
            url,
        }
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        Ok(self.hmac_key.sign(payload))
    }
}
