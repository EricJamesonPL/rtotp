use crate::hash::HashAlgorithm;

#[derive(Debug, Clone)]
pub struct Sha256;

impl Sha256 {
    const CHUNK_SIZE: usize = 64;

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self
    }

    fn pad(&self, message: &[u8]) -> Vec<u8> {
        let message_length = (message.len() * 8) as u64;
        let mut message = message.to_vec();
        message.push(0x80u8);

        while message.len() % 64 != 56 {
            message.push(0u8);
        }

        message.extend_from_slice(&message_length.to_be_bytes());

        message
    }

    fn compute_hash(&self, message: &[u8]) -> [u32; 8] {
        let mut h0: u32 = 0x6a09e667;
        let mut h1: u32 = 0xbb67ae85;
        let mut h2: u32 = 0x3c6ef372;
        let mut h3: u32 = 0xa54ff53a;
        let mut h4: u32 = 0x510e527f;
        let mut h5: u32 = 0x9b05688c;
        let mut h6: u32 = 0x1f83d9ab;
        let mut h7: u32 = 0x5be0cd19;

        let (chunks, _) = message.as_chunks::<{ Self::CHUNK_SIZE }>();
        for chunk in chunks {
            let mut w = [0u32; 64];
            for (i, bytes) in chunk.chunks_exact(4).enumerate() {
                w[i] = u32::from_be_bytes(bytes.try_into().unwrap());
            }

            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }

            let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
                (h0, h1, h2, h3, h4, h5, h6, h7);

            for (i, &wi) in w.iter().enumerate() {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let temp1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(Self::K[i])
                    .wrapping_add(wi);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }

            h0 = h0.wrapping_add(a);
            h1 = h1.wrapping_add(b);
            h2 = h2.wrapping_add(c);
            h3 = h3.wrapping_add(d);
            h4 = h4.wrapping_add(e);
            h5 = h5.wrapping_add(f);
            h6 = h6.wrapping_add(g);
            h7 = h7.wrapping_add(h);
        }

        [h0, h1, h2, h3, h4, h5, h6, h7]
    }
}

impl HashAlgorithm for Sha256 {
    type Output = [u32; 8];
    const CHUNK_SIZE: usize = Self::CHUNK_SIZE;

    fn create() -> Self {
        Self::new()
    }

    fn hash(&self, message: &[u8]) -> Self::Output {
        let padded = self.pad(message);
        self.compute_hash(&padded)
    }

    fn output_to_bytes(&self, output: Self::Output) -> Vec<u8> {
        output.iter().flat_map(|x| x.to_be_bytes()).collect()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn padding() {
        let message = "abcde".as_bytes();
        let sha256 = Sha256::new();
        let mut expected = vec![0x61, 0x62, 0x63, 0x64, 0x65, 0x80];
        expected.extend_from_slice(&[0u8; 50]);
        expected.extend_from_slice(&40u64.to_be_bytes());
        assert_eq!(sha256.pad(message), expected);
        assert_eq!(sha256.pad(message).len(), 64);
    }

    #[test]
    fn abc() {
        let message = "abc".as_bytes();
        let sha256 = Sha256::new();
        let expected = [
            0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
            0xf20015ad,
        ];
        assert_eq!(sha256.hash(message), expected);
    }

    #[test]
    fn empty() {
        let message = "".as_bytes();
        let sha256 = Sha256::new();
        let expected = [
            0xe3b0c442, 0x98fc1c14, 0x9afbf4c8, 0x996fb924, 0x27ae41e4, 0x649b934c, 0xa495991b,
            0x7852b855,
        ];
        assert_eq!(sha256.hash(message), expected);
    }

    #[test]
    fn alpha448() {
        let message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_bytes();
        let sha256 = Sha256::new();
        let expected = [
            0x248d6a61, 0xd20638b8, 0xe5c02693, 0x0c3e6039, 0xa33ce459, 0x64ff2167, 0xf6ecedd4,
            0x19db06c1,
        ];
        assert_eq!(sha256.hash(message), expected);
    }

    #[test]
    fn alpha896() {
        let message = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjkl\
        mnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            .as_bytes();
        let sha256 = Sha256::new();
        let expected = [
            0xcf5b16a7, 0x78af8380, 0x036ce59e, 0x7b049237, 0x0b249b11, 0xe8f07a51, 0xafac4503,
            0x7afee9d1,
        ];
        assert_eq!(sha256.hash(message), expected);
    }

    #[test]
    fn a_one_million() {
        let message = "a".repeat(1_000_000);
        let sha256 = Sha256::new();
        let expected = [
            0xcdc76e5c, 0x9914fb92, 0x81a1c7e2, 0x84d73e67, 0xf1809a48, 0xa497200e, 0x046d39cc,
            0xc7112cd0,
        ];
        assert_eq!(sha256.hash(message.as_bytes()), expected);
    }

    #[test]
    #[ignore]
    fn alpha_1gb() {
        let message =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno".repeat(16777216);
        let sha256 = Sha256::new();
        let expected = [
            0x50e72a0e, 0x26442fe2, 0x552dc393, 0x8ac58658, 0x228c0cbf, 0xb1d2ca87, 0x2ae43526,
            0x6fcd055e,
        ];
        assert_eq!(sha256.hash(message.as_bytes()), expected);
    }
}
