//! Strict identifiers.
//!
//! All UUID based identifiers use the canonical grammar: 36 characters, lowercase
//! hexadecimal, hyphens at offsets 8, 13, 18 and 23. Uppercase, braces, URN prefixes,
//! simple (unhyphenated) forms and the nil UUID are rejected. Lowercase only matters
//! because package directories are named after the package ID: on a case-insensitive
//! SMB share two spellings of one UUID would alias the same directory.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use uuid::Uuid;

/// Why an identifier failed to parse.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdError {
    #[error("identifier must be 36 characters")]
    WrongLength,
    #[error("identifier must be lowercase hyphenated hexadecimal")]
    BadGrammar,
    #[error("the nil identifier isn't allowed")]
    Nil,
    #[error("token must be 64 lowercase hexadecimal characters")]
    BadToken,
}

/// Parse a UUID in canonical lowercase hyphenated form. Rejects every other spelling.
pub fn parse_canonical_uuid(s: &str) -> Result<Uuid, IdError> {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return Err(IdError::WrongLength);
    }
    for (i, b) in bytes.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        };
        if !ok {
            return Err(IdError::BadGrammar);
        }
    }
    let uuid = Uuid::parse_str(s).map_err(|_| IdError::BadGrammar)?;
    if uuid.is_nil() {
        return Err(IdError::Nil);
    }
    Ok(uuid)
}

macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            /// Generate a new random (version 4) identifier from the OS CSPRNG.
            pub fn new_random() -> Self {
                Self(Uuid::new_v4())
            }

            /// Parse the canonical lowercase hyphenated form only.
            pub fn parse(s: &str) -> Result<Self, IdError> {
                parse_canonical_uuid(s).map(Self)
            }

            /// Wrap an existing UUID. Rejects the nil UUID.
            pub fn from_uuid(uuid: Uuid) -> Result<Self, IdError> {
                if uuid.is_nil() {
                    Err(IdError::Nil)
                } else {
                    Ok(Self(uuid))
                }
            }

            pub fn as_uuid(&self) -> &Uuid {
                &self.0
            }

            /// Canonical lowercase hyphenated string.
            pub fn to_canonical(&self) -> String {
                self.0.hyphenated().to_string()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0.hyphenated(), f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0.hyphenated())
            }
        }

        impl std::str::FromStr for $name {
            type Err = IdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_canonical())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                Self::parse(&s).map_err(serde::de::Error::custom)
            }
        }
    };
}

uuid_id!(
    /// Identity of a protected package. Names the package directory under the reserved data root.
    PackageId
);
uuid_id!(
    /// Vault identifier reported by the engine after authentication (Cryptomator vault config `jti`).
    EngineVaultId
);
uuid_id!(
    /// Unique identifier of one durable operation (protect, remove protection, change password ...).
    OperationId
);
uuid_id!(
    /// Identifier of one local unlock session.
    SessionId
);

/// A random 256-bit token proving ownership of a coordination claim.
///
/// Stored inside the claim on shared storage. It isn't a secret against other
/// clients (anyone with read access can see it); it only lets this client prove that a
/// claim is the one it created.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ClaimToken([u8; 32]);

impl ClaimToken {
    pub fn new_random() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("OS random number generator unavailable");
        Self(bytes)
    }

    pub fn parse(s: &str) -> Result<Self, IdError> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(IdError::BadToken);
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(s, &mut bytes).map_err(|_| IdError::BadToken)?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Constant time comparison.
    pub fn ct_eq(&self, other: &ClaimToken) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl fmt::Debug for ClaimToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show only a short prefix so logs can correlate without reproducing the token.
        write!(f, "ClaimToken({}...)", &self.to_hex()[..8])
    }
}

impl Serialize for ClaimToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ClaimToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uuid_accepted() {
        let id = PackageId::parse("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd").unwrap();
        assert_eq!(id.to_canonical(), "8c3e7ab9-5f94-4b76-a0a5-786cba9888bd");
    }

    #[test]
    fn non_canonical_uuids_rejected() {
        for bad in [
            "8C3E7AB9-5F94-4B76-A0A5-786CBA9888BD",
            "{8c3e7ab9-5f94-4b76-a0a5-786cba9888bd}",
            "urn:uuid:8c3e7ab9-5f94-4b76-a0a5-786cba9888bd",
            "8c3e7ab95f944b76a0a5786cba9888bd",
            "8c3e7ab9-5f94-4b76-a0a5-786cba9888b",
            "8c3e7ab9-5f94-4b76-a0a5-786cba9888bdx",
            "../../../../../../../../../../etc/pa",
            "8c3e7ab9_5f94_4b76_a0a5_786cba9888bd",
            "00000000-0000-0000-0000-000000000000",
            "",
        ] {
            assert!(PackageId::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn serde_is_strict() {
        let ok: PackageId = serde_json::from_str("\"8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\"").unwrap();
        assert_eq!(serde_json::to_string(&ok).unwrap(), "\"8c3e7ab9-5f94-4b76-a0a5-786cba9888bd\"");
        assert!(serde_json::from_str::<PackageId>("\"8C3E7AB9-5F94-4B76-A0A5-786CBA9888BD\"").is_err());
    }

    #[test]
    fn random_ids_differ() {
        assert_ne!(PackageId::new_random(), PackageId::new_random());
    }

    #[test]
    fn claim_token_roundtrip_and_compare() {
        let t = ClaimToken::new_random();
        let parsed = ClaimToken::parse(&t.to_hex()).unwrap();
        assert!(t.ct_eq(&parsed));
        assert!(!t.ct_eq(&ClaimToken::new_random()));
        assert!(ClaimToken::parse(&t.to_hex().to_uppercase()).is_err());
        assert!(ClaimToken::parse("abc").is_err());
        assert!(!format!("{t:?}").contains(&t.to_hex()));
    }
}
