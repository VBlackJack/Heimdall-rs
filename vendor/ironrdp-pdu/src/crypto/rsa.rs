use std::io;

use der_parser::parse_der;
use num_bigint::BigUint;

pub(crate) fn encrypt_with_public_key(message: &[u8], public_key_der: &[u8]) -> io::Result<Vec<u8>> {
    let (_, der_object) = parse_der(public_key_der).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unable to parse public key from DER: {err:?}"),
        )
    })?;

    let der_object_sequence = der_object.as_sequence().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unable to extract a sequence from the DER object: {err:?}"),
        )
    })?;

    if der_object_sequence.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DER object sequence is empty",
        ));
    }

    let n = der_object_sequence[0].as_slice().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unable to extract a slice from public key modulus sequence: {err:?}"),
        )
    })?;

    let e = der_object_sequence[1].as_slice().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unable to extract a slice from public key exponent sequence: {err:?}"),
        )
    })?;

    // A positive DER integer can have a leading sign byte that is not part of the RSA key width.
    let n = n.strip_prefix(&[0]).unwrap_or(n);
    let mut result = encrypt_le(message, &BigUint::from_bytes_be(n), &BigUint::from_bytes_be(e), n.len())?;
    result.extend_from_slice(&[0; 8]);
    Ok(result)
}

pub(crate) fn encrypt_le(message: &[u8], n: &BigUint, e: &BigUint, modulus_len: usize) -> io::Result<Vec<u8>> {
    // The modulus must be larger than the message: a zero modulus would make `modpow` panic, and a
    // message that is not smaller than the modulus cannot be recovered after the reduction. A
    // bigger fixed minimum is not needed: xrdp 0.9.21 sends a proprietary key of 512 declared bits
    // whose modulus has 511 significant bits (see vendor/PATCHES.md).
    if n.bits() <= u64::try_from(message.len()).unwrap_or(u64::MAX).saturating_mul(8) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RSA public key modulus is not larger than the message to encrypt",
        ));
    }
    let mut result = BigUint::from_bytes_le(message).modpow(e, n).to_bytes_le();
    result.resize(modulus_len, 0);
    Ok(result)
}
