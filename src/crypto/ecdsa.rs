#![allow(
    clippy::duplicate_mod,
    reason = "each backend supplies its own ring_like import"
)]

use rustls_pki_types::PrivatePkcs8KeyDer;

use super::ecdsa_from_pkcs8;
use super::ring_like::rand::SystemRandom;
use super::ring_like::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use crate::{
    EcCurve, Error, Jwk, JwkKeyParameters, SigningAlgorithm, SigningKey, SigningKeyProvider,
};

pub(super) struct EcdsaProvider;

impl SigningKeyProvider for EcdsaProvider {
    fn load_key(&self, pkcs8: PrivatePkcs8KeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        Ok(Box::new(EcdsaKey::from_pkcs8(pkcs8.secret_pkcs8_der())?))
    }

    fn generate_key(&self) -> Result<(Box<dyn SigningKey>, PrivatePkcs8KeyDer<'static>), Error> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Crypto)?;
        let key = EcdsaKey::from_pkcs8(pkcs8.as_ref())?;
        Ok((
            Box::new(key),
            PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
        ))
    }
}

struct EcdsaKey {
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl EcdsaKey {
    fn from_pkcs8(der: &[u8]) -> Result<Self, Error> {
        let rng = SystemRandom::new();
        let key_pair = ecdsa_from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng)
            .map_err(|_| Error::KeyRejected)?;
        Ok(Self { key_pair, rng })
    }
}

impl SigningKey for EcdsaKey {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self.key_pair.sign(&self.rng, data) {
            Ok(sig) => Ok(sig.as_ref().to_vec()),
            Err(_) => Err(Error::Crypto),
        }
    }

    fn as_jwk(&self) -> Jwk<'_> {
        // Both backends return 0x04 || x || y. A JWK encodes x and y separately.
        let (x, y) = self.key_pair.public_key().as_ref()[1..].split_at(32);
        Jwk {
            alg: self.algorithm(),
            key: JwkKeyParameters::Ec {
                crv: EcCurve::P256,
                x,
                y,
            },
            r#use: "sig",
        }
    }

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Es256
    }
}
