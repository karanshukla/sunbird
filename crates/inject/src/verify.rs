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

/// The release workflow's minisign public key. The launcher doesn't build
/// without it, since one that skipped the check would install whatever the
/// site lists.
///
/// Installed launchers only update through a manifest this key signed, so CI
/// checking the new key can't catch a rotation that strands them. To rotate,
/// ship a launcher carrying the new key in a release still signed with the
/// old one, and switch the secret only once installed launchers have moved
/// over. A lost key leaves them to a manual reinstall.
const UPDATE_KEY: &str = include_str!("../update-key.pub");

/// Whether `signature` (a `.minisig` file) is the release key's signature of
/// exactly `manifest`.
pub fn signed(manifest: &str, signature: &str) -> bool {
   signed_by(UPDATE_KEY, manifest, signature)
}

fn signed_by(key: &str, manifest: &str, signature: &str) -> bool {
   let (Ok(key), Ok(signature)) = (PublicKey::decode(key), Signature::decode(signature)) else {
      return false;
   };
   // Legacy signatures cover the file itself rather than its BLAKE2b hash.
   // minisign hasn't made them by default since 0.10, and CI never does.
   key.verify(manifest.as_bytes(), &signature, false).is_ok()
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
   fn the_release_key_parses() {
      assert!(PublicKey::decode(UPDATE_KEY).is_ok());
   }

   #[test]
   fn accepts_the_keys_signature() {
      assert!(signed_by(KEY, MANIFEST, SIGNATURE));
   }

   #[test]
   fn refuses_anything_else() {
      assert!(!signed_by(KEY, "{\"loader\": \"2\"}\n", SIGNATURE));
      assert!(!signed_by(KEY, "{\"loader\": \"1\"}", SIGNATURE));
      assert!(!signed_by(KEY, MANIFEST, ""));
      assert!(!signed_by(KEY, MANIFEST, "<html>captive portal</html>"));
      // The trusted comment is signed too.
      let retold = SIGNATURE.replace("trusted comment: fixture", "trusted comment: other");
      assert!(!signed_by(KEY, MANIFEST, &retold));
      // Another valid key.
      let other =
         "untrusted comment: other\nRWTVQMJqjhuQxERMIgS2NR1v6RYQJhCRdkfuAEaB9d709clNmrWBS99q\n";
      assert!(PublicKey::decode(other).is_ok());
      assert!(!signed_by(other, MANIFEST, SIGNATURE));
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
