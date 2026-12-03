//! Checks that `version.json` comes from Sunbird's release workflow, and
//! that a download is the file it lists.
//!
//! The CRC-32s in `version.json` catch a captive portal or a cut-off
//! transfer, but they come from the same site as the files, so whoever can
//! change what the site serves can list a CRC for any DLL they like and the
//! launcher loads it into Discord. CI signs `version.json` with a minisign key
//! only the release workflow holds (`version.json.minisig`), and lists a
//! SHA-256 for each loader and launcher beside the CRCs. The launcher installs
//! nothing the signed manifest doesn't name by SHA-256.

use std::collections::HashMap;

use minisign_verify::{
   PublicKey,
   Signature,
};
use sha2::{
   Digest as _,
   Sha256,
};

/// The minisign public keys the launcher trusts, each an `untrusted comment:`
/// line and its base64 key, as `minisign -G` writes them. The launcher doesn't
/// build without the file, since one that skipped the check would install
/// whatever the site lists.
///
/// Installed launchers only update through a manifest one of their keys
/// signed, so a new key is added beside the old one first: a release still
/// signed with the old key ships launchers that trust both, and fresh
/// installs from it verify that same release. Once installed launchers have
/// updated, a later release switches `SUNBIRD_UPDATE_KEY` to the new key and
/// drops the old one from this file. A launcher that skipped the overlap
/// release, or a lost key, needs a reinstall.
const UPDATE_KEYS: &str = include_str!("../update-key.pub");

/// Whether `signature` (a `.minisig` file) is one trusted key's signature of
/// exactly `manifest`.
pub fn signed(manifest: &str, signature: &str) -> bool {
   signed_by_any(UPDATE_KEYS, manifest, signature)
}

/// The base64 key lines of a public key file holding one or more keys.
fn keys(file: &str) -> impl Iterator<Item = &str> {
   file
      .lines()
      .map(str::trim)
      .filter(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
}

fn signed_by_any(keys_file: &str, manifest: &str, signature: &str) -> bool {
   let Ok(signature) = Signature::decode(signature) else {
      return false;
   };
   // Legacy signatures cover the file itself rather than its BLAKE2b hash.
   // minisign hasn't made them by default since 0.10, and CI never does.
   keys(keys_file).any(|key| {
      PublicKey::from_base64(key)
         .is_ok_and(|key| key.verify(manifest.as_bytes(), &signature, false).is_ok())
   })
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> String {
   Sha256::digest(bytes)
      .iter()
      .fold(String::with_capacity(64), |mut hex, byte| {
         use std::fmt::Write as _;
         let _ = write!(hex, "{byte:02x}");
         hex
      })
}

/// The SHA-256 tables of `version.json`. Everything else in it is ignored.
#[derive(serde::Deserialize)]
struct Hashes<'a> {
   #[serde(borrow, default)]
   loader_sha256:   HashMap<&'a str, &'a str>,
   #[serde(borrow, default)]
   launcher_sha256: HashMap<&'a str, &'a str>,
}

/// The SHA-256 `version.json` lists for `file` in its `table` object
/// (`loader_sha256` or `launcher_sha256`), lowercase hex.
pub fn listed_sha256<'a>(manifest: &'a str, table: &str, file: &str) -> Option<&'a str> {
   let hashes: Hashes<'a> = serde_json::from_str(manifest).ok()?;
   let hex = *match table {
      "loader_sha256" => hashes.loader_sha256,
      "launcher_sha256" => hashes.launcher_sha256,
      _ => return None,
   }
   .get(file)?;
   (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(hex)
}

#[cfg(test)]
mod tests {
   use super::*;

   /// A throwaway key, and what `rsign sign` (minisign's Rust port, the same
   /// format CI's `minisign -S` writes) made of `MANIFEST` with it.
   const KEY: &str = "untrusted comment: minisign public key: \
                      879DEB30D2BADC5E\nRWRe3LrSMOudh5PRyaqRejqwRmKjgWxrAEZyUmb0GKw1EJb2OmAsU+z1\n";
   const SIGNATURE: &str = "untrusted comment: signature from rsign secret key\n\
                            RURe3LrSMOudh13hasl7S3FNX1k2Gu08OsuLt1DXF3vK/\
                            Jqm1NcTP3hMfVmNprH+O4MCzvR2n7y0bAQKmVvOtHO7yeKE6h4z5g0=\n\
                            trusted comment: fixture\n\
                            POfRE9vAUeBxczW16he89FaDABl8c7kIGDtDDpb5a62SNWtHMGKYy0i8288huLiKT8Tl1AEskuVef0gwAM7NBQ==\n";
   const MANIFEST: &str = "{\"loader\": \"1\"}\n";

   #[test]
   fn the_release_keys_parse() {
      assert!(keys(UPDATE_KEYS).count() > 0);
      assert!(keys(UPDATE_KEYS).all(|key| PublicKey::from_base64(key).is_ok()));
   }

   #[test]
   fn accepts_the_keys_signature() {
      assert!(signed_by_any(KEY, MANIFEST, SIGNATURE));
   }

   #[test]
   fn refuses_anything_else() {
      assert!(!signed_by_any(KEY, "{\"loader\": \"2\"}\n", SIGNATURE));
      assert!(!signed_by_any(KEY, "{\"loader\": \"1\"}", SIGNATURE));
      assert!(!signed_by_any(KEY, MANIFEST, ""));
      assert!(!signed_by_any(KEY, MANIFEST, "<html>captive portal</html>"));
      // The trusted comment is signed too.
      let retold = SIGNATURE.replace("trusted comment: fixture", "trusted comment: other");
      assert!(!signed_by_any(KEY, MANIFEST, &retold));
      // Another valid key.
      let other =
         "untrusted comment: other\nRWTVQMJqjhuQxERMIgS2NR1v6RYQJhCRdkfuAEaB9d709clNmrWBS99q\n";
      assert!(PublicKey::decode(other).is_ok());
      assert!(!signed_by_any(other, MANIFEST, SIGNATURE));
      // Either key of a file holding two, as during a rotation.
      assert!(signed_by_any(&format!("{other}{KEY}"), MANIFEST, SIGNATURE));
      assert!(signed_by_any(&format!("{KEY}{other}"), MANIFEST, SIGNATURE));
      assert!(!signed_by_any("", MANIFEST, SIGNATURE));
   }

   #[test]
   fn hashes_as_sha256sum_does() {
      assert_eq!(
         sha256(b"abc"),
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
      );
   }

   #[test]
   fn reads_listed_hashes_from_their_table() {
      let a = "a".repeat(64);
      let b = "b".repeat(64);
      let manifest = format!(
         "{{\n  \"loader_crcs\": {{ \"phoenix-windows-x86_64.dll\": 12 }},\n  \"loader_sha256\": \
          {{\n    \"phoenix-windows-x86_64.dll\": \"{a}\"\n  }},\n  \"launcher_sha256\": {{\n    \
          \"sunbird-windows-x86_64.exe\": \"{b}\"\n  }}\n}}\n"
      );
      assert_eq!(
         listed_sha256(&manifest, "loader_sha256", "phoenix-windows-x86_64.dll"),
         Some(a.as_str())
      );
      assert_eq!(
         listed_sha256(&manifest, "launcher_sha256", "sunbird-windows-x86_64.exe"),
         Some(b.as_str())
      );
      // A file only another table lists is not this table's.
      assert_eq!(
         listed_sha256(&manifest, "launcher_sha256", "phoenix-windows-x86_64.dll"),
         None
      );
      assert_eq!(
         listed_sha256(&manifest, "loader_sha256", "phoenix-windows-aarch64.dll"),
         None
      );
      assert_eq!(
         listed_sha256("{\"loader_crcs\": {}}", "loader_sha256", "x"),
         None
      );
      // Not 64 lowercase hex digits.
      let short = "{\"loader_sha256\": {\"x\": \"abc\"}}";
      assert_eq!(listed_sha256(short, "loader_sha256", "x"), None);
      let upper = format!("{{\"loader_sha256\": {{\"x\": \"{}\"}}}}", "A".repeat(64));
      assert_eq!(listed_sha256(&upper, "loader_sha256", "x"), None);
      let long = format!("{{\"loader_sha256\": {{\"x\": \"{a}0\"}}}}");
      assert_eq!(listed_sha256(&long, "loader_sha256", "x"), None);
   }
}
