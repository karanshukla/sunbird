//! Checks that `version.json` comes from Sunbird's release workflow, and
//! that a download is the file it lists.
//!
//! The CRC-32s in `version.json` catch a captive portal or a cut-off
//! transfer, but they come from the same site as the files, so whoever can
//! change what the site serves can list a CRC for any DLL they like and the
//! launcher loads it into Discord. CI signs `version.json` with an Ed25519 key
//! only the release workflow holds (`version.json.sig`, base64), and lists a
//! SHA-256 for each loader and launcher beside the CRCs. The launcher installs
//! nothing the signed manifest doesn't name by SHA-256.

use base64::Engine as _;
use ed25519_dalek::{
   Signature,
   VerifyingKey,
};
use sha2::{
   Digest as _,
   Sha256,
};

/// The release workflow's public key, from `crates/inject/update-key.pub`
/// (`build.rs`).
const UPDATE_KEY: [u8; 32] = *include_bytes!(concat!(env!("OUT_DIR"), "/update-key.bin"));

/// Whether `signature` (base64, as CI writes `version.json.sig`) is the
/// release key's signature of exactly `manifest`.
pub fn signed(manifest: &str, signature: &str) -> bool {
   signed_by(&UPDATE_KEY, manifest, signature)
}

fn signed_by(key: &[u8; 32], manifest: &str, signature: &str) -> bool {
   let Ok(key) = VerifyingKey::from_bytes(key) else {
      return false;
   };
   let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(signature.trim()) else {
      return false;
   };
   let Ok(signature) = Signature::from_slice(&bytes) else {
      return false;
   };
   key.verify_strict(manifest.as_bytes(), &signature).is_ok()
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

/// The SHA-256 `version.json` lists for `file` in its `table` object
/// (`loader_sha256` or `launcher_sha256`), lowercase hex.
pub fn listed_sha256<'a>(manifest: &'a str, table: &str, file: &str) -> Option<&'a str> {
   let key = format!("\"{table}\"");
   let rest = manifest[manifest.find(&key)? + key.len()..]
      .trim_start()
      .strip_prefix(':')?
      .trim_start()
      .strip_prefix('{')?;
   // The tables hold only `"name": "hex"` pairs, so the first `}` ends it.
   let body = &rest[..rest.find('}')?];
   let key = format!("\"{file}\"");
   let value = body[body.find(&key)? + key.len()..]
      .trim_start()
      .strip_prefix(':')?
      .trim_start()
      .strip_prefix('"')?;
   let hex = value.get(..64)?;
   (value[64..].starts_with('"') && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
      .then_some(hex)
}

#[cfg(test)]
mod tests {
   use ed25519_dalek::{
      Signer as _,
      SigningKey,
   };

   use super::*;

   fn key() -> SigningKey {
      SigningKey::from_bytes(&[7; 32])
   }

   fn sign(manifest: &str) -> String {
      base64::engine::general_purpose::STANDARD.encode(key().sign(manifest.as_bytes()).to_bytes())
   }

   #[test]
   fn accepts_the_release_keys_signature() {
      let public = key().verifying_key().to_bytes();
      let manifest = "{\"loader\": \"1\"}\n";
      assert!(signed_by(&public, manifest, &sign(manifest)));
      // `base64 -w0` leaves no newline, but a file saved by hand may.
      assert!(signed_by(
         &public,
         manifest,
         &format!("{}\n", sign(manifest))
      ));
   }

   /// What CI's `openssl pkeyutl -sign -rawin` writes, from a throwaway key:
   /// the formats line up, not just this crate with itself.
   #[test]
   fn accepts_an_openssl_signature() {
      let public = [
         0x56, 0xD9, 0xC5, 0xDC, 0x59, 0xF0, 0xA4, 0x0B, 0xE6, 0x3B, 0x39, 0x71, 0xA1, 0x28, 0x08,
         0x25, 0x76, 0x7E, 0x13, 0x0E, 0x2B, 0xCB, 0x32, 0x5C, 0xFC, 0xD7, 0x3F, 0x07, 0x41, 0x0D,
         0x0B, 0x52,
      ];
      let signature =
         "0fl0v6BIg4Kz62W6VvnMSbzxHnEeN9OTChpUFnCPCO+SKYykxXcxk4LeTZc0PxoK5R1/8dgriXLSzwBMZ2CiDg==";
      assert!(signed_by(&public, "{\"loader\": \"1\"}\n", signature));
      assert!(!signed_by(&public, "{\"loader\": \"1\"}", signature));
   }

   #[test]
   fn refuses_anything_else() {
      let public = key().verifying_key().to_bytes();
      let manifest = "{\"loader\": \"1\"}\n";
      let signature = sign(manifest);
      assert!(!signed_by(&public, "{\"loader\": \"2\"}\n", &signature));
      assert!(!signed_by(&public, manifest, ""));
      assert!(!signed_by(&public, manifest, "not base64!"));
      assert!(!signed_by(&public, manifest, "AAAA"));
      let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
      assert!(!signed_by(&other, manifest, &signature));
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
