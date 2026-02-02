use crate::hash::HashAlgorithm;

pub(crate) struct Hmac<H: HashAlgorithm> {
    algorithm: H,
    key: Vec<u8>,
}

impl<H: HashAlgorithm> Hmac<H> {
    pub(crate) fn new(key: &[u8]) -> Self {
        Self {
            algorithm: H::create(),
            key: key.to_vec(),
        }
    }

    fn pad_key(&self) -> Vec<u8> {
        if self.key.len() > H::CHUNK_SIZE {
            let hash = self.algorithm.hash(&self.key);
            let mut hashed = self.algorithm.output_to_bytes(hash);
            hashed.resize(H::CHUNK_SIZE, 0);
            hashed
        } else if self.key.len() < H::CHUNK_SIZE {
            let mut padded = self.key.clone();
            padded.resize(H::CHUNK_SIZE, 0);
            padded
        } else {
            self.key.clone()
        }
    }

    pub(crate) fn hmac(&self, message: &[u8]) -> H::Output {
        const IPAD: u8 = 0x36;
        const OPAD: u8 = 0x5c;

        let key = self.pad_key();

        let mut inner_input = key.iter().map(|&b| b ^ IPAD).collect::<Vec<u8>>();
        inner_input.extend_from_slice(message);
        let hash = self.algorithm.hash(&inner_input);
        let inner_output = self.algorithm.output_to_bytes(hash);

        let mut outer_input = key.iter().map(|&b| b ^ OPAD).collect::<Vec<u8>>();
        outer_input.extend_from_slice(&inner_output);
        self.algorithm.hash(&outer_input)
    }

    pub(crate) fn output_to_bytes(&self, output: H::Output) -> Vec<u8> {
        self.algorithm.output_to_bytes(output)
    }
}

#[cfg(test)]
mod test {
    use crate::hash::{Sha1, Sha256, Sha512};

    use super::*;

    #[test]
    fn hi_there() {
        let key = [0x0b; 20];
        let message = "Hi There".as_bytes();

        let hmac = Hmac::<Sha1>::new(&key);
        let output = hmac.hmac(message);
        let expected = [0xb6173186, 0x55057264, 0xe28bc0b6, 0xfb378c8e, 0xf146be00];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha256>::new(&key);
        let output = hmac.hmac(message);
        let expected = [
            0xb0344c61, 0xd8db3853, 0x5ca8afce, 0xaf0bf12b, 0x881dc200, 0xc9833da7, 0x26e9376c,
            0x2e32cff7,
        ];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha512>::new(&key);
        let output = hmac.hmac(message);
        let expected = [
            0x87aa7cdea5ef619d,
            0x4ff0b4241a1d6cb0,
            0x2379f4e2ce4ec278,
            0x7ad0b30545e17cde,
            0xdaa833b7d6b8a702,
            0x038b274eaea3f4e4,
            0xbe9d914eeb61f170,
            0x2e696c203a126854,
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn jefe() {
        let key = "Jefe".as_bytes();
        let message = "what do ya want for nothing?".as_bytes();

        let hmac = Hmac::<Sha1>::new(key);
        let output = hmac.hmac(message);
        let expected = [0xeffcdf6a, 0xe5eb2fa2, 0xd27416d5, 0xf184df9c, 0x259a7c79];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha256>::new(key);
        let output = hmac.hmac(message);
        let expected = [
            0x5bdcc146, 0xbf60754e, 0x6a042426, 0x089575c7, 0x5a003f08, 0x9d273983, 0x9dec58b9,
            0x64ec3843,
        ];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha512>::new(key);
        let output = hmac.hmac(message);
        let expected = [
            0x164b7a7bfcf819e2,
            0xe395fbe73b56e0a3,
            0x87bd64222e831fd6,
            0x10270cd7ea250554,
            0x9758bf75c05a994a,
            0x6d034f65f8f0e6fd,
            0xcaeab1a34d4a6b4b,
            0x636e070a38bce737,
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn long_1() {
        let key = [0xaa; 20];
        let message = [0xdd; 50];

        let hmac = Hmac::<Sha1>::new(&key);
        let output = hmac.hmac(&message);
        let expected = [0x125d7342, 0xb9ac11cd, 0x91a39af4, 0x8aa17b4f, 0x63f175d3];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha256>::new(&key);
        let output = hmac.hmac(&message);
        let expected = [
            0x773ea91e, 0x36800e46, 0x854db8eb, 0xd09181a7, 0x2959098b, 0x3ef8c122, 0xd9635514,
            0xced565fe,
        ];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha512>::new(&key);
        let output = hmac.hmac(&message);
        let expected = [
            0xfa73b0089d56a284,
            0xefb0f0756c890be9,
            0xb1b5dbdd8ee81a36,
            0x55f83e33b2279d39,
            0xbf3e848279a722c8,
            0x06b485a47e67c807,
            0xb946a337bee89426,
            0x74278859e13292fb,
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn long_2() {
        let key = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        ];
        let message = [0xcd; 50];

        let hmac = Hmac::<Sha1>::new(&key);
        let output = hmac.hmac(&message);
        let expected = [0x4c9007f4, 0x026250c6, 0xbc8414f9, 0xbf50c86c, 0x2d7235da];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha256>::new(&key);
        let output = hmac.hmac(&message);
        let expected = [
            0x82558a38, 0x9a443c0e, 0xa4cc8198, 0x99f2083a, 0x85f0faa3, 0xe578f807, 0x7a2e3ff4,
            0x6729665b,
        ];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha512>::new(&key);
        let output = hmac.hmac(&message);
        let expected = [
            0xb0ba465637458c69,
            0x90e5a8c5f61d4af7,
            0xe576d97ff94b872d,
            0xe76f8050361ee3db,
            0xa91ca5c11aa25eb4,
            0xd679275cc5788063,
            0xa5f19741120c4f2d,
            0xe2adebeb10a298dd,
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn truncation() {
        let key = [0x0c; 20];
        let message = "Test With Truncation".as_bytes();

        let hmac = Hmac::<Sha1>::new(&key);
        let output = hmac.hmac(message);
        let expected = [0x4c1a0342, 0x4b55e07f, 0xe7f27be1, 0xd58bb932];
        assert_eq!(output[..4], expected);

        let hmac = Hmac::<Sha256>::new(&key);
        let output = hmac.hmac(message);
        let expected = [0xa3b61674, 0x73100ee0, 0x6e0c796c, 0x2955552b];
        assert_eq!(output[..4], expected);

        let hmac = Hmac::<Sha512>::new(&key);
        let output = hmac.hmac(message);
        let expected = [0x415fad6271580a53, 0x1d4179bc891d87a6];
        assert_eq!(output[..2], expected);
    }

    #[test]
    fn long_key() {
        let key = [0xaa; 131];
        let message = "Test Using Larger Than Block-Size Key - Hash Key First".as_bytes();

        let hmac = Hmac::<Sha1>::new(&key);
        let output = hmac.hmac(message);
        let expected = [0x90d0dace, 0x1c1bdc95, 0x73393078, 0x03160335, 0xbde6df2b];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha256>::new(&key);
        let output = hmac.hmac(message);
        let expected = [
            0x60e43159, 0x1ee0b67f, 0x0d8a26aa, 0xcbf5b77f, 0x8e0bc621, 0x3728c514, 0x0546040f,
            0x0ee37f54,
        ];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha512>::new(&key);
        let output = hmac.hmac(message);
        let expected = [
            0x80b24263c7c1a3eb,
            0xb71493c1dd7be8b4,
            0x9b46d1f41b4aeec1,
            0x121b013783f8f352,
            0x6b56d037e05f2598,
            0xbd0fd2215d6a1e52,
            0x95e64f73f63f0aec,
            0x8b915a985d786598,
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn long_key_and_data() {
        let key = [0xaa; 131];
        let message = "This is a test using a larger than block-size key and a larger than \
            block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            .as_bytes();

        let hmac = Hmac::<Sha1>::new(&key);
        let output = hmac.hmac(message);
        let expected = [0x217e44bb, 0x08b6e06a, 0x2d6c30f3, 0xcb9f537f, 0x97c63356];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha256>::new(&key);
        let output = hmac.hmac(message);
        let expected = [
            0x9b09ffa7, 0x1b942fcb, 0x27635fbc, 0xd5b0e944, 0xbfdc6364, 0x4f071393, 0x8a7f5153,
            0x5c3a35e2,
        ];
        assert_eq!(output, expected);

        let hmac = Hmac::<Sha512>::new(&key);
        let output = hmac.hmac(message);
        let expected = [
            0xe37b6a775dc87dba,
            0xa4dfa9f96e5e3ffd,
            0xdebd71f886728986,
            0x5df5a32d20cdc944,
            0xb6022cac3c4982b1,
            0x0d5eeb55c3e4de15,
            0x134676fb6de04460,
            0x65c97440fa8c6a58,
        ];
        assert_eq!(output, expected);
    }
}
