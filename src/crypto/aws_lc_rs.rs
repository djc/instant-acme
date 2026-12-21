use rustls_pki_types::PrivatePkcs8KeyDer;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    ML_DSA_44_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
};
use aws_lc_rs::{digest, hmac};

use super::{CryptoProvider, HmacKey, HmacKeyProvider, SigningKey, SigningKeyProvider};
use crate::Error;
use crate::types::{EcCurve, Jwk, JwkKeyParameters, SigningAlgorithm};

pub(crate) static PROVIDER: &CryptoProvider = &CryptoProvider {
    key_provider: &EcdsaSigningKeyProvider,
    sha256: &Sha256,
    hmac: &HmacSha256Provider,
};

pub(crate) static ML_DSA_44_PROVIDER: &CryptoProvider = &CryptoProvider {
    key_provider: &MlDsaSigningKeyProvider {
        algorithm: &ML_DSA_44_SIGNING,
        jose_algorithm: SigningAlgorithm::MlDsa44,
    },
    sha256: &Sha256,
    hmac: &HmacSha256Provider,
};

struct EcdsaSigningKeyProvider;

impl SigningKeyProvider for EcdsaSigningKeyProvider {
    fn load_key(&self, pkcs8: PrivatePkcs8KeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        let der = pkcs8.secret_pkcs8_der();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der)
            .or_else(|_| EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der))
            .map_err(|_| Error::KeyRejected)?;
        Ok(Box::new(EcdsaKey(key_pair)))
    }

    fn generate_key(&self) -> Result<(Box<dyn SigningKey>, PrivatePkcs8KeyDer<'static>), Error> {
        let key_pair =
            EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).map_err(|_| Error::Crypto)?;
        let pkcs8 = key_pair.to_pkcs8v1().map_err(|_| Error::Crypto)?;
        let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
        Ok((Box::new(EcdsaKey(key_pair)), pkcs8_der))
    }
}

struct EcdsaKey(EcdsaKeyPair);

impl EcdsaKey {
    fn jose_parameters(&self) -> (SigningAlgorithm, EcCurve) {
        if self.0.algorithm() == &ECDSA_P384_SHA384_FIXED_SIGNING {
            (SigningAlgorithm::Es384, EcCurve::P384)
        } else {
            (SigningAlgorithm::Es256, EcCurve::P256)
        }
    }
}

impl SigningKey for EcdsaKey {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self.0.sign(&SystemRandom::new(), data) {
            Ok(sig) => Ok(sig.as_ref().to_vec()),
            Err(_) => Err(Error::Crypto),
        }
    }

    fn as_jwk(&self) -> Jwk<'_> {
        let (alg, crv) = self.jose_parameters();
        // The uncompressed public key is 0x04 || x || y.
        let coordinates = &self.0.public_key().as_ref()[1..];
        let (x, y) = coordinates.split_at(coordinates.len() / 2);
        Jwk {
            alg,
            key: JwkKeyParameters::Ec { crv, x, y },
            r#use: "sig",
        }
    }

    fn algorithm(&self) -> SigningAlgorithm {
        self.jose_parameters().0
    }
}

struct MlDsaSigningKeyProvider {
    algorithm: &'static PqdsaSigningAlgorithm,
    jose_algorithm: SigningAlgorithm,
}

impl SigningKeyProvider for MlDsaSigningKeyProvider {
    fn load_key(&self, pkcs8: PrivatePkcs8KeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        let key_pair = PqdsaKeyPair::from_pkcs8(self.algorithm, pkcs8.secret_pkcs8_der())
            .map_err(|_| Error::KeyRejected)?;
        Ok(Box::new(MlDsaKey {
            key_pair,
            jose_algorithm: self.jose_algorithm,
        }))
    }

    fn generate_key(&self) -> Result<(Box<dyn SigningKey>, PrivatePkcs8KeyDer<'static>), Error> {
        let key_pair = PqdsaKeyPair::generate(self.algorithm).map_err(|_| Error::Crypto)?;
        let pkcs8 = key_pair.to_pkcs8v1().map_err(|_| Error::Crypto)?;
        let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
        Ok((
            Box::new(MlDsaKey {
                key_pair,
                jose_algorithm: self.jose_algorithm,
            }),
            pkcs8_der,
        ))
    }
}

struct MlDsaKey {
    key_pair: PqdsaKeyPair,
    jose_algorithm: SigningAlgorithm,
}

impl SigningKey for MlDsaKey {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut signature = vec![0; self.key_pair.algorithm().signature_len()];
        let len = self
            .key_pair
            .sign(data, &mut signature)
            .map_err(|_| Error::Crypto)?;
        signature.truncate(len);
        Ok(signature)
    }

    fn as_jwk(&self) -> Jwk<'_> {
        Jwk {
            alg: self.jose_algorithm,
            key: JwkKeyParameters::Akp {
                public_key: self.key_pair.public_key().as_ref(),
            },
            r#use: "sig",
        }
    }

    fn algorithm(&self) -> SigningAlgorithm {
        self.jose_algorithm
    }
}

struct Sha256;

impl super::Sha256 for Sha256 {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        digest::digest(&digest::SHA256, data)
            .as_ref()
            .try_into()
            .expect("SHA-256 output is always 32 bytes")
    }
}

struct HmacSha256Provider;

impl HmacKeyProvider for HmacSha256Provider {
    fn load_key(&self, key_value: &[u8]) -> Box<dyn HmacKey> {
        Box::new(HmacSha256Key(hmac::Key::new(hmac::HMAC_SHA256, key_value)))
    }
}

struct HmacSha256Key(hmac::Key);

impl HmacKey for HmacSha256Key {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        hmac::sign(&self.0, data).as_ref().to_vec()
    }

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Hs256
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ML_DSA_44, UnparsedPublicKey,
    };

    use super::*;

    #[test]
    fn ecdsa_account_keys() {
        let provider = PROVIDER.key_provider;
        let (generated, pkcs8) = provider.generate_key().unwrap();
        let restored = provider.load_key(pkcs8).unwrap();
        assert_eq!(
            serde_json::to_value(generated.as_jwk()).unwrap(),
            serde_json::to_value(restored.as_jwk()).unwrap()
        );

        let legacy = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let legacy = provider.load_key(legacy.serialize_der().into()).unwrap();
        for (key, alg, curve, width, verifier) in [
            (generated, "ES384", "P-384", 48, &ECDSA_P384_SHA384_FIXED),
            (restored, "ES384", "P-384", 48, &ECDSA_P384_SHA384_FIXED),
            (legacy, "ES256", "P-256", 32, &ECDSA_P256_SHA256_FIXED),
        ] {
            let jwk = key.as_jwk();
            assert_eq!(serde_json::to_value(key.algorithm()).unwrap(), alg);
            assert_eq!(serde_json::to_value(jwk.alg).unwrap(), alg);
            let JwkKeyParameters::Ec { crv, x, y } = jwk.key else {
                panic!("expected an EC account key");
            };
            assert_eq!(serde_json::to_value(crv).unwrap(), curve);
            assert_eq!((x.len(), y.len()), (width, width));

            // Reconstruct the uncompressed SEC 1 point (0x04 || x || y) from the JWK.
            let public_key = UnparsedPublicKey::new(verifier, [&[0x04], x, y].concat());
            let message = b"complete JWS signing input";
            public_key
                .verify(message, &key.sign(message).unwrap())
                .unwrap();
        }
    }

    #[test]
    fn rejects_p521_account_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512).unwrap();
        assert!(matches!(
            PROVIDER.key_provider.load_key(key.serialize_der().into()),
            Err(Error::KeyRejected)
        ));
    }

    #[test]
    fn mldsa44_round_trip() {
        let message = b"complete JWS signing input";
        let (key, pkcs8) = ML_DSA_44_PROVIDER.key_provider.generate_key().unwrap();
        let JwkKeyParameters::Akp { public_key } = key.as_jwk().key else {
            panic!("ML-DSA provider returned a non-AKP JWK");
        };
        assert_eq!(public_key.len(), ML_DSA_44_SIGNING.public_key_len());
        let signature = key.sign(message).unwrap();
        assert_eq!(signature.len(), ML_DSA_44_SIGNING.signature_len());
        UnparsedPublicKey::new(&ML_DSA_44, public_key)
            .verify(message, &signature)
            .unwrap();

        let expected_jwk = serde_json::to_string(&key.as_jwk()).unwrap();
        let loaded = ML_DSA_44_PROVIDER.key_provider.load_key(pkcs8).unwrap();
        assert_eq!(
            serde_json::to_string(&loaded.as_jwk()).unwrap(),
            expected_jwk
        );
        let loaded_signature = loaded.sign(message).unwrap();
        let JwkKeyParameters::Akp { public_key } = loaded.as_jwk().key else {
            panic!("ML-DSA provider returned a non-AKP JWK");
        };
        UnparsedPublicKey::new(&ML_DSA_44, public_key)
            .verify(message, &loaded_signature)
            .unwrap();
    }
}
