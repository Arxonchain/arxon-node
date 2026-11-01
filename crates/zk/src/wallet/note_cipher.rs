//! Wallet-side encryption of note secrets for the receiver.
//!
//! The pallet stores `encrypted_note` as opaque bytes and binds
//! `blake2_256(SCALE(notes))` into the bundle digest. The ciphertext must
//! therefore be produced **before** proving: changing it after the fact
//! invalidates the proof.
//!
//! Layout of a v1 ciphertext:
//!
//! ```text
//! magic     13 bytes  b"arxon-note-v1"
//! version    1 byte   0x01
//! nonce     16 bytes  random
//! body     104 bytes  XOR keystream of (pk || amount_u64_le || rho || blinding)
//! mac       32 bytes  blake2_256(mac_key || nonce || body)
//! ```
//!
//! Keys are derived from the recipient shielded public key, so only a wallet
//! that already knows that key (the receiver, or anyone they gave the address
//! to) can trial-decrypt. Chain observers without the key cannot.

use sp_crypto_hashing::blake2_256;

/// Version tag that used to be the entire dummy payload.
pub const NOTE_MAGIC: &[u8] = b"arxon-note-v1";
/// Current ciphertext version.
pub const NOTE_VERSION: u8 = 1;
/// Random nonce length.
pub const NOTE_NONCE_LEN: usize = 16;
/// `pk || amount || rho || blinding`.
pub const NOTE_PLAIN_LEN: usize = 32 + 8 + 32 + 32;
/// BLAKE2b-256 truncation.
pub const NOTE_MAC_LEN: usize = 32;
/// Total v1 ciphertext length.
pub const NOTE_CIPHER_LEN: usize =
	NOTE_MAGIC.len() + 1 + NOTE_NONCE_LEN + NOTE_PLAIN_LEN + NOTE_MAC_LEN;

const ENC_DOMAIN: &[u8] = b"arxon-note-enc-v1";
const MAC_DOMAIN: &[u8] = b"arxon-note-mac-v1";
const XOR_DOMAIN: &[u8] = b"arxon-note-xor-v1";

/// Secrets the receiver needs to store and later spend the note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePlain {
	/// Recipient shielded public key, little-endian field bytes.
	pub pk: [u8; 32],
	/// Amount in shielded units.
	pub amount: u64,
	/// Note randomness.
	pub rho: [u8; 32],
	/// Value-commitment blinding.
	pub blinding: [u8; 32],
}

impl NotePlain {
	fn encode(&self) -> [u8; NOTE_PLAIN_LEN] {
		let mut out = [0u8; NOTE_PLAIN_LEN];
		out[..32].copy_from_slice(&self.pk);
		out[32..40].copy_from_slice(&self.amount.to_le_bytes());
		out[40..72].copy_from_slice(&self.rho);
		out[72..104].copy_from_slice(&self.blinding);
		out
	}

	fn decode(bytes: &[u8; NOTE_PLAIN_LEN]) -> Self {
		let mut pk = [0u8; 32];
		let mut amount_bytes = [0u8; 8];
		let mut rho = [0u8; 32];
		let mut blinding = [0u8; 32];
		pk.copy_from_slice(&bytes[..32]);
		amount_bytes.copy_from_slice(&bytes[32..40]);
		rho.copy_from_slice(&bytes[40..72]);
		blinding.copy_from_slice(&bytes[72..104]);
		NotePlain {
			pk,
			amount: u64::from_le_bytes(amount_bytes),
			rho,
			blinding,
		}
	}
}

fn derive_key(domain: &[u8], pk: &[u8; 32]) -> [u8; 32] {
	let mut pre = Vec::with_capacity(domain.len() + pk.len());
	pre.extend_from_slice(domain);
	pre.extend_from_slice(pk);
	blake2_256(&pre)
}

fn keystream(enc_key: &[u8; 32], nonce: &[u8; NOTE_NONCE_LEN], len: usize) -> Vec<u8> {
	let mut out = vec![0u8; len];
	let mut off = 0usize;
	let mut i = 0u32;
	while off < len {
		let mut pre = Vec::with_capacity(XOR_DOMAIN.len() + 32 + NOTE_NONCE_LEN + 4);
		pre.extend_from_slice(XOR_DOMAIN);
		pre.extend_from_slice(enc_key);
		pre.extend_from_slice(nonce);
		pre.extend_from_slice(&i.to_be_bytes());
		let block = blake2_256(&pre);
		let n = (len - off).min(32);
		out[off..off + n].copy_from_slice(&block[..n]);
		off += n;
		i += 1;
	}
	out
}

fn xor_in_place(data: &mut [u8], stream: &[u8]) {
	for (b, k) in data.iter_mut().zip(stream.iter()) {
		*b ^= *k;
	}
}

fn mac_eq(a: &[u8], b: &[u8]) -> bool {
	if a.len() != b.len() {
		return false;
	}
	let mut acc = 0u8;
	for (x, y) in a.iter().zip(b.iter()) {
		acc |= x ^ y;
	}
	acc == 0
}

/// Encrypt `plain` under `plain.pk` with a caller-supplied nonce.
pub fn encrypt_note(plain: &NotePlain, nonce: &[u8; NOTE_NONCE_LEN]) -> Vec<u8> {
	let enc_key = derive_key(ENC_DOMAIN, &plain.pk);
	let mac_key = derive_key(MAC_DOMAIN, &plain.pk);
	let mut body = plain.encode();
	let stream = keystream(&enc_key, nonce, NOTE_PLAIN_LEN);
	xor_in_place(&mut body, &stream);
	let mut mac_pre = Vec::with_capacity(32 + NOTE_NONCE_LEN + NOTE_PLAIN_LEN);
	mac_pre.extend_from_slice(&mac_key);
	mac_pre.extend_from_slice(nonce);
	mac_pre.extend_from_slice(&body);
	let mac = blake2_256(&mac_pre);
	let mut out = Vec::with_capacity(NOTE_CIPHER_LEN);
	out.extend_from_slice(NOTE_MAGIC);
	out.push(NOTE_VERSION);
	out.extend_from_slice(nonce);
	out.extend_from_slice(&body);
	out.extend_from_slice(&mac);
	out
}

/// Trial-decrypt a ciphertext as `pk`. `None` if it is not a v1 note for that key.
pub fn decrypt_note(cipher: &[u8], pk: &[u8; 32]) -> Option<NotePlain> {
	if cipher.len() != NOTE_CIPHER_LEN {
		return None;
	}
	if &cipher[..NOTE_MAGIC.len()] != NOTE_MAGIC {
		return None;
	}
	if cipher[NOTE_MAGIC.len()] != NOTE_VERSION {
		return None;
	}
	let nonce_at = NOTE_MAGIC.len() + 1;
	let body_at = nonce_at + NOTE_NONCE_LEN;
	let mac_at = body_at + NOTE_PLAIN_LEN;
	let mut nonce = [0u8; NOTE_NONCE_LEN];
	nonce.copy_from_slice(&cipher[nonce_at..body_at]);
	let body = &cipher[body_at..mac_at];
	let mac = &cipher[mac_at..];
	let enc_key = derive_key(ENC_DOMAIN, pk);
	let mac_key = derive_key(MAC_DOMAIN, pk);
	let mut mac_pre = Vec::with_capacity(32 + NOTE_NONCE_LEN + NOTE_PLAIN_LEN);
	mac_pre.extend_from_slice(&mac_key);
	mac_pre.extend_from_slice(&nonce);
	mac_pre.extend_from_slice(body);
	if !mac_eq(&blake2_256(&mac_pre), mac) {
		return None;
	}
	let mut plain_bytes = [0u8; NOTE_PLAIN_LEN];
	plain_bytes.copy_from_slice(body);
	let stream = keystream(&enc_key, &nonce, NOTE_PLAIN_LEN);
	xor_in_place(&mut plain_bytes, &stream);
	let plain = NotePlain::decode(&plain_bytes);
	if &plain.pk != pk {
		return None;
	}
	Some(plain)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn sample_plain() -> NotePlain {
		NotePlain {
			pk: [0x11; 32],
			amount: 42,
			rho: [0x22; 32],
			blinding: [0x33; 32],
		}
	}

	#[test]
	fn roundtrip() {
		let plain = sample_plain();
		let nonce = [0x44; NOTE_NONCE_LEN];
		let cipher = encrypt_note(&plain, &nonce);
		assert_eq!(cipher.len(), NOTE_CIPHER_LEN);
		assert_eq!(&cipher[..NOTE_MAGIC.len()], NOTE_MAGIC);
		assert_eq!(decrypt_note(&cipher, &plain.pk), Some(plain));
	}

	#[test]
	fn wrong_pk_fails() {
		let plain = sample_plain();
		let cipher = encrypt_note(&plain, &[0x44; NOTE_NONCE_LEN]);
		assert_eq!(decrypt_note(&cipher, &[0x55; 32]), None);
	}

	#[test]
	fn dummy_label_is_not_a_note() {
		assert_eq!(decrypt_note(NOTE_MAGIC, &[0x11; 32]), None);
	}

	#[test]
	fn known_vector() {
		let plain = sample_plain();
		let cipher = encrypt_note(&plain, &[0x44; NOTE_NONCE_LEN]);
		assert_eq!(hex::encode(&cipher), KNOWN_V1_HEX);
		assert_eq!(
			decrypt_note(&hex::decode(KNOWN_V1_HEX).expect("hex"), &plain.pk),
			Some(plain)
		);
	}

	/// Locked so the TypeScript trial-decrypt matches this crate byte-for-byte.
	const KNOWN_V1_HEX: &str = "6172786f6e2d6e6f74652d76310144444444444444444444444444444444ac92ded563be8ceb2ae98ef303b6999826e2077434e42d9f6b6a7f0c19606009246c406901070e0ffcc4766f127c99f6c60faf01fce4ef6283fec17ed17ede6ccfab710e0c88697edd55e052c0de8200f558d7632f4a9d6a06a7cbfbd4ccac4a2807fa14f5e5d69ee6c73a9111fad2ff65d709c280cc52ac6a1a50ca4ed46821d4f543509e0152cc";
}
