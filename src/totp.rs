#![warn(missing_docs)]

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{hash::HashAlgorithm, hmac::Hmac};

pub struct Totp<H: HashAlgorithm> {
    algorithm: Hmac<H>,
    time_step: u64,
    digits: u32,
}

impl<H: HashAlgorithm> Totp<H> {
    pub fn new(key: &[u8], time_step: u64, digits: u32) -> Self {
        Self {
            algorithm: Hmac::<H>::new(key),
            time_step,
            digits,
        }
    }

    pub fn generate(&self, timestamp: u64) -> u32 {
        let counter = timestamp / self.time_step;
        let counter_bytes = counter.to_be_bytes();

        let hmac = self.algorithm.hmac(&counter_bytes);
        let hmac = self.algorithm.output_to_bytes(hmac);
        let offset = (hmac[hmac.len() - 1] & 0x0f) as usize;
        let code = u32::from_be_bytes([
            hmac[offset] & 0x7f,
            hmac[offset + 1],
            hmac[offset + 2],
            hmac[offset + 3],
        ]);

        code % 10u32.pow(self.digits)
    }

    pub fn generate_current(&self) -> u32 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time should be going forwards")
            .as_secs();
        self.generate(now)
    }
}

#[cfg(test)]
mod test {
    use crate::hash::{Sha1, Sha256, Sha512};

    use super::*;

    const KEY_SHA1: &[u8] = "12345678901234567890".as_bytes();
    const KEY_SHA256: &[u8] = "12345678901234567890123456789012".as_bytes();
    const KEY_SHA512: &[u8] =
        "1234567890123456789012345678901234567890123456789012345678901234".as_bytes();

    #[test]
    fn timestamp_59() {
        let totp = Totp::<Sha1>::new(KEY_SHA1, 30, 8);
        let output = totp.generate(59);
        assert_eq!(output, 94287082);

        let totp = Totp::<Sha256>::new(KEY_SHA256, 30, 8);
        let output = totp.generate(59);
        assert_eq!(output, 46119246);

        let totp = Totp::<Sha512>::new(KEY_SHA512, 30, 8);
        let output = totp.generate(59);
        assert_eq!(output, 90693936);
    }

    #[test]
    fn timestamp_1111111109() {
        let totp = Totp::<Sha1>::new(KEY_SHA1, 30, 8);
        let output = totp.generate(1111111109);
        assert_eq!(output, 7081804);

        let totp = Totp::<Sha256>::new(KEY_SHA256, 30, 8);
        let output = totp.generate(1111111109);
        assert_eq!(output, 68084774);

        let totp = Totp::<Sha512>::new(KEY_SHA512, 30, 8);
        let output = totp.generate(1111111109);
        assert_eq!(output, 25091201);
    }

    #[test]
    fn timestamp_1111111111() {
        let totp = Totp::<Sha1>::new(KEY_SHA1, 30, 8);
        let output = totp.generate(1111111111);
        assert_eq!(output, 14050471);

        let totp = Totp::<Sha256>::new(KEY_SHA256, 30, 8);
        let output = totp.generate(1111111111);
        assert_eq!(output, 67062674);

        let totp = Totp::<Sha512>::new(KEY_SHA512, 30, 8);
        let output = totp.generate(1111111111);
        assert_eq!(output, 99943326);
    }

    #[test]
    fn timestamp_1234567890() {
        let totp = Totp::<Sha1>::new(KEY_SHA1, 30, 8);
        let output = totp.generate(1234567890);
        assert_eq!(output, 89005924);

        let totp = Totp::<Sha256>::new(KEY_SHA256, 30, 8);
        let output = totp.generate(1234567890);
        assert_eq!(output, 91819424);

        let totp = Totp::<Sha512>::new(KEY_SHA512, 30, 8);
        let output = totp.generate(1234567890);
        assert_eq!(output, 93441116);
    }

    #[test]
    fn timestamp_2000000000() {
        let totp = Totp::<Sha1>::new(KEY_SHA1, 30, 8);
        let output = totp.generate(2000000000);
        assert_eq!(output, 69279037);

        let totp = Totp::<Sha256>::new(KEY_SHA256, 30, 8);
        let output = totp.generate(2000000000);
        assert_eq!(output, 90698825);

        let totp = Totp::<Sha512>::new(KEY_SHA512, 30, 8);
        let output = totp.generate(2000000000);
        assert_eq!(output, 38618901);
    }

    #[test]
    fn timestamp_20000000000() {
        let totp = Totp::<Sha1>::new(KEY_SHA1, 30, 8);
        let output = totp.generate(20000000000);
        assert_eq!(output, 65353130);

        let totp = Totp::<Sha256>::new(KEY_SHA256, 30, 8);
        let output = totp.generate(20000000000);
        assert_eq!(output, 77737706);

        let totp = Totp::<Sha512>::new(KEY_SHA512, 30, 8);
        let output = totp.generate(20000000000);
        assert_eq!(output, 47863826);
    }
}
