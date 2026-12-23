//! Derivation paths and Ed25519 keys.

use crate::AppSW;
use eto_message::Pubkey;
use ledger_device_sdk::ecc::{ECPrivateKey, Ed25519};
use ledger_device_sdk::sys::{cx_edwards_compress_point_no_throw, CX_CURVE_Ed25519, CX_OK};

/// Flag marking a hardened BIP32 path component.
const HARDENED: u32 = 0x8000_0000;
/// `m/44'/501'`, the prefix of every path the app derives under. It matches the `path` of the
/// `[package.metadata.ledger]` section of `Cargo.toml`.
const PATH_PREFIX: [u32; 2] = [44 | HARDENED, 501 | HARDENED];
/// Deepest path accepted: `m/44'/501'/account'/change'/index'`.
pub const MAX_PATH_LEN: usize = 5;

/// A derivation path under `m/44'/501'` whose components are all hardened, as SLIP-10 requires
/// for Ed25519.
pub struct Bip32Path {
    components: [u32; MAX_PATH_LEN],
    len: usize,
}

impl AsRef<[u32]> for Bip32Path {
    fn as_ref(&self) -> &[u32] {
        &self.components[..self.len]
    }
}

impl Bip32Path {
    /// Reads a path at the start of `data` and returns it with the bytes that follow it.
    ///
    /// The encoding is one byte with the number of components, then each component as a
    /// big-endian `u32`.
    pub fn parse(data: &[u8]) -> Result<(Self, &[u8]), AppSW> {
        let (&len, rest) = data.split_first().ok_or(AppSW::WrongApduLength)?;
        let len = usize::from(len);
        let (encoded, rest) = rest
            .split_at_checked(len.checked_mul(4).ok_or(AppSW::WrongApduLength)?)
            .ok_or(AppSW::WrongApduLength)?;
        if !(PATH_PREFIX.len()..=MAX_PATH_LEN).contains(&len) {
            return Err(AppSW::InvalidPath);
        }
        let mut path = Bip32Path {
            components: [0; MAX_PATH_LEN],
            len,
        };
        for (component, bytes) in path.components.iter_mut().zip(encoded.as_chunks::<4>().0) {
            *component = u32::from_be_bytes(*bytes);
        }
        let components = path.as_ref();
        if !components.starts_with(&PATH_PREFIX) || components.iter().any(|c| c & HARDENED == 0) {
            return Err(AppSW::InvalidPath);
        }
        Ok((path, rest))
    }

    /// The private key of the path. It is erased when dropped.
    pub fn private_key(&self) -> ECPrivateKey<32, 'E'> {
        Ed25519::derive_from_path_slip10(self.as_ref())
    }
}

/// The address of `key`: its public key in the 32-byte encoding of RFC 8032.
pub fn public_key(key: &ECPrivateKey<32, 'E'>) -> Result<Pubkey, AppSW> {
    let mut point = key.public_key().map_err(|_| AppSW::KeyDeriveFail)?;
    // SAFETY: `point` is a valid Ed25519 public key of `keylength` bytes, which the call
    // compresses in place into a format byte followed by the 32-byte encoding.
    let err = unsafe {
        cx_edwards_compress_point_no_throw(
            CX_CURVE_Ed25519,
            point.pubkey.as_mut_ptr(),
            point.keylength,
        )
    };
    if err != CX_OK {
        return Err(AppSW::KeyDeriveFail);
    }
    let mut address = [0u8; 32];
    address.copy_from_slice(&point.pubkey[1..33]);
    Ok(address)
}
