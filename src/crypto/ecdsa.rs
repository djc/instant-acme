#![allow(
    clippy::duplicate_mod,
    reason = "each backend supplies its own ring_like import"
)]

use rustls_pki_types::PrivatePkcs8KeyDer;

use super::ecdsa_from_pkcs8;
use super::ring_like::rand::SystemRandom;
use super::ring_like::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use crate::{
    EcCurve, Error, Jwk, JwkKeyParameters, SigningAlgorithm, SigningKey, SigningKeyProvider,
};

pub(super) struct EcdsaProvider;

impl SigningKeyProvider for EcdsaProvider {
    fn load_key(&self, pkcs8: PrivatePkcs8KeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        let der = pkcs8.secret_pkcs8_der();
        Ok(Box::new(
            EcdsaKey::from_pkcs8(EcCurve::P384, der)
                .or_else(|_| EcdsaKey::from_pkcs8(EcCurve::P256, der))?,
        ))
    }

    fn generate_key(&self) -> Result<(Box<dyn SigningKey>, PrivatePkcs8KeyDer<'static>), Error> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Crypto)?;
        let key = EcdsaKey::from_pkcs8(EcCurve::P384, pkcs8.as_ref())?;
        Ok((
            Box::new(key),
            PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
        ))
    }
}

struct EcdsaKey {
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
    curve: EcCurve,
    jose_algorithm: SigningAlgorithm,
}

impl EcdsaKey {
    fn from_pkcs8(curve: EcCurve, der: &[u8]) -> Result<Self, Error> {
        let (algorithm, jose_algorithm) = match curve {
            EcCurve::P256 => (&ECDSA_P256_SHA256_FIXED_SIGNING, SigningAlgorithm::Es256),
            EcCurve::P384 => (&ECDSA_P384_SHA384_FIXED_SIGNING, SigningAlgorithm::Es384),
            EcCurve::P521 => return Err(Error::KeyRejected),
        };
        let rng = SystemRandom::new();
        let key_pair = ecdsa_from_pkcs8(algorithm, der, &rng).map_err(|_| Error::KeyRejected)?;
        Ok(Self {
            key_pair,
            rng,
            curve,
            jose_algorithm,
        })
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
        let coordinates = &self.key_pair.public_key().as_ref()[1..];
        let (x, y) = coordinates.split_at(coordinates.len() / 2);
        Jwk {
            alg: self.algorithm(),
            key: JwkKeyParameters::Ec {
                crv: self.curve,
                x,
                y,
            },
            r#use: "sig",
        }
    }

    fn algorithm(&self) -> SigningAlgorithm {
        self.jose_algorithm
    }
}

#[cfg(test)]
mod tests {
    use super::super::PROVIDER;
    use super::super::ring_like::signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, UnparsedPublicKey,
    };
    use crate::JwkKeyParameters;

    #[cfg(feature = "aws-lc-rs")] // rcgen needs aws-lc-rs to generate a P-521 key.
    #[test]
    fn rejects_p521_account_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap();
        assert!(matches!(
            PROVIDER.key_provider.load_key(key.serialize_der().into()),
            Err(crate::Error::KeyRejected)
        ));
    }

    #[test]
    fn account_keys_round_trip() {
        let provider = PROVIDER.key_provider;
        let legacy = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let (generated, pkcs8) = provider.generate_key().unwrap();
        let restored = provider.load_key(pkcs8).unwrap();
        assert_eq!(
            serde_json::to_value(generated.as_jwk()).unwrap(),
            serde_json::to_value(restored.as_jwk()).unwrap()
        );
        let restored_legacy = provider.load_key(legacy.serialize_der().into()).unwrap();
        for (key, alg, curve, width, verifier) in [
            (generated, "ES384", "P-384", 48, &ECDSA_P384_SHA384_FIXED),
            (restored, "ES384", "P-384", 48, &ECDSA_P384_SHA384_FIXED),
            (
                restored_legacy,
                "ES256",
                "P-256",
                32,
                &ECDSA_P256_SHA256_FIXED,
            ),
        ] {
            let jwk = key.as_jwk();
            assert_eq!(serde_json::to_value(jwk.alg).unwrap(), alg);
            let JwkKeyParameters::Ec { crv, x, y } = jwk.key else {
                panic!("expected an EC account key");
            };
            assert_eq!(serde_json::to_value(crv).unwrap(), curve);
            assert_eq!((x.len(), y.len()), (width, width));
            let public_key = UnparsedPublicKey::new(verifier, [&[4], x, y].concat());

            assert_eq!(serde_json::to_value(key.algorithm()).unwrap(), alg);
            let message = b"ACME account key round trip";
            public_key
                .verify(message, &key.sign(message).unwrap())
                .unwrap();
        }
    }
}
