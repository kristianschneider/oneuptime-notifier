//! Web Push message decryption: RFC 8291 key derivation on top of the
//! RFC 8188 "aes128gcm" content encoding.

use aes_gcm::{
    aead::{generic_array::GenericArray, Aead, KeyInit},
    Aes128Gcm,
};
use anyhow::{anyhow, bail, Result};
use hkdf::Hkdf;
use p256::{ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};
use sha2::Sha256;

fn hkdf_expand(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .map_err(|_| anyhow!("HKDF output length is invalid"))
}

/// Decrypt one push message body addressed to `ua_secret` with auth secret `auth`.
pub fn decrypt(body: &[u8], ua_secret: &SecretKey, auth: &[u8]) -> Result<Vec<u8>> {
    // Header: salt(16) | record size(4) | key id length(1) | key id (the sender's public key)
    if body.len() < 21 {
        bail!("push message is too short");
    }
    let salt = &body[..16];
    let rs = u32::from_be_bytes(body[16..20].try_into()?) as usize;
    let idlen = body[20] as usize;
    if rs < 18 || body.len() < 21 + idlen {
        bail!("push message header is malformed");
    }
    let as_public_bytes = &body[21..21 + idlen];
    let ciphertext = &body[21 + idlen..];

    let as_public = PublicKey::from_sec1_bytes(as_public_bytes)
        .map_err(|_| anyhow!("sender public key is invalid"))?;
    let shared = diffie_hellman(ua_secret.to_nonzero_scalar(), as_public.as_affine());
    let ua_public = ua_secret.public_key().to_encoded_point(false);

    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(ua_public.as_bytes());
    key_info.extend_from_slice(as_public_bytes);
    let mut ikm = [0u8; 32];
    hkdf_expand(auth, shared.raw_secret_bytes(), &key_info, &mut ikm)?;

    let mut cek = [0u8; 16];
    hkdf_expand(salt, &ikm, b"Content-Encoding: aes128gcm\0", &mut cek)?;
    let mut base_nonce = [0u8; 12];
    hkdf_expand(salt, &ikm, b"Content-Encoding: nonce\0", &mut base_nonce)?;

    let cipher = Aes128Gcm::new(GenericArray::from_slice(&cek));
    let records: Vec<&[u8]> = ciphertext.chunks(rs).collect();
    if records.is_empty() {
        bail!("push message has no content");
    }
    let mut plaintext = Vec::new();
    for (seq, record) in records.iter().enumerate() {
        let mut nonce = base_nonce;
        for (i, b) in (seq as u64).to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let mut block = cipher
            .decrypt(GenericArray::from_slice(&nonce), *record)
            .map_err(|_| anyhow!("push message could not be decrypted"))?;
        // Padding: content, then a delimiter (2 = last record, 1 = more follow), then zeros.
        let pos = block
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| anyhow!("push record has no padding delimiter"))?;
        let is_last = seq == records.len() - 1;
        if block[pos] != if is_last { 2 } else { 1 } {
            bail!("push record padding delimiter is wrong");
        }
        block.truncate(pos);
        plaintext.extend(block);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};

    // Produced by the `http_ece` npm package (the encoder web-push uses).
    #[test]
    fn decrypts_a_message_encrypted_by_http_ece() {
        let ua = SecretKey::from_slice(&B64.decode("EH380TgC43Zahu7enusKyYM0lCz8vWVa7uG7nHLI4og").unwrap()).unwrap();
        let auth = B64.decode("jkvzoiRvkaaM_OvkeZ9bzg").unwrap();
        let body = B64.decode("6XCdHT74rZz3ZzjopcY3kwAAEABBBM0NH4P4O-Lzuke7VUJ3ZcRgWyoQKcg0khnh4qpzm1nsTA16Ne0CWxp4HV1X4paAWtQ2ZwHNhylB8BVHwZ6lta7dcgXY7IVQaLpULOgIKMV7-PV2Bo419x7N4jYh-qqSAAcnMb-PrSoxf04Yub2nTd-S0phV0Bx2EZEIq4ztmQ").unwrap();
        let plain = decrypt(&body, &ua, &auth).unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), r#"{"title":"Incident #42","body":"API is down"}"#);
    }

    #[test]
    fn rejects_a_wrong_auth_secret() {
        let ua = SecretKey::from_slice(&B64.decode("EH380TgC43Zahu7enusKyYM0lCz8vWVa7uG7nHLI4og").unwrap()).unwrap();
        let body = B64.decode("6XCdHT74rZz3ZzjopcY3kwAAEABBBM0NH4P4O-Lzuke7VUJ3ZcRgWyoQKcg0khnh4qpzm1nsTA16Ne0CWxp4HV1X4paAWtQ2ZwHNhylB8BVHwZ6lta7dcgXY7IVQaLpULOgIKMV7-PV2Bo419x7N4jYh-qqSAAcnMb-PrSoxf04Yub2nTd-S0phV0Bx2EZEIq4ztmQ").unwrap();
        assert!(decrypt(&body, &ua, &[0u8; 16]).is_err());
    }
}
