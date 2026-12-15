//! Lockwell launcher descriptors (plan sections 5.1 and 8, `docs/package-format-v1.md`
//! section 4, `docs/schemas/descriptor-v1.schema.json`).
//!
//! A protected item is a launcher file (`Personal.lwfolder`, `Passport.pdf.lwfile`) plus
//! a payload directory under the reserved data root next to it. This crate:
//!
//! * parses and writes the launcher's JSON descriptor ([`parse`], [`to_bytes`])
//! * classifies launcher paths by extension ([`classify`])
//! * reads a launcher without following links ([`read_launcher`]) and resolves it to its
//!   payload ([`load`]), both read-only
//! * publishes a new launcher without ever replacing an existing file ([`publish`])
//! * finds other launchers in the same directory that name the same package
//!   ([`find_aliases`], [`scan_aliases`])
//!
//! The payload path is always computed from the launcher's parent directory and the
//! validated package ID ([`lockwell_core::PackageLayout`]). Nothing in a descriptor can
//! name a path, a URL, a program or a key file, and nothing in it is ever run. Engine files
//! are opaque: this crate checks that they exist and never reads them.
//!
//! The descriptor holds no secrets. It's public, untrusted input from shared storage.

pub mod aliases;
pub mod launcher;
pub mod publish;
pub mod resolve;
pub mod schema;

pub use aliases::{AliasScan, MAX_ALIAS_SCAN_ENTRIES, find_aliases, scan_aliases};
pub use launcher::{LauncherPath, classify};
pub use publish::publish;
pub use resolve::{MASTERKEY_FILE, MASTERKEY_SPARE_FILE, ResolvedPackage, VAULT_CONFIG_FILE, load, read_launcher};
pub use schema::{Descriptor, FIELDS, parse, to_bytes};
