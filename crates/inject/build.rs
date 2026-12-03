#[path = "../loader/winres.rs"] mod winres;

/// Runs without elevation, and tells Windows it knows Windows 10, so no
/// compatibility shims apply.
const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;

/// DER prefix of an Ed25519 `SubjectPublicKeyInfo`, as `openssl pkey -pubout`
/// writes it, before the 32-byte key.
const ED25519_SPKI: [u8; 12] = [
   0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Writes the raw release key `update-key.pub` holds to `OUT_DIR`, for
/// `src/verify.rs`. A launcher without it would install whatever the site
/// lists, so the build stops instead.
fn update_key() {
   use base64::Engine as _;
   println!("cargo::rerun-if-changed=update-key.pub");
   let pem = std::fs::read_to_string("update-key.pub").unwrap_or_else(|err| {
      panic!(
         "crates/inject/update-key.pub: {err}. It holds the public half of the key CI signs \
          version.json with; see AGENTS.md (Windows Desktop, Updates and restarts)."
      )
   });
   let body: String = pem
      .lines()
      .filter(|line| !line.starts_with("-----"))
      .collect();
   let der = base64::engine::general_purpose::STANDARD
      .decode(body.trim())
      .expect("update-key.pub is not PEM");
   let key = der
      .strip_prefix(&ED25519_SPKI)
      .filter(|key| key.len() == 32)
      .expect("update-key.pub is not an Ed25519 public key");
   let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
   std::fs::write(out.join("update-key.bin"), key).expect("writing update-key.bin");
}

fn main() {
   update_key();
   winres::embed(
      winres::Kind::App,
      "sunbird.exe",
      "Sunbird launcher for Discord Phoenix",
      Some(MANIFEST),
   );
}
