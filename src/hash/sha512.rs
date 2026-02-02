use crate::hash::HashAlgorithm;

#[derive(Debug, Clone)]
pub struct Sha512;

impl Sha512 {
    const CHUNK_SIZE: usize = 128;

    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];

    fn new() -> Self {
        Self
    }

    fn pad(&self, message: &[u8]) -> Vec<u8> {
        let message_length = (message.len() * 8) as u128;
        let mut message = message.to_vec();
        message.push(0x80u8);

        while message.len() % 128 != 112 {
            message.push(0u8);
        }

        message.extend_from_slice(&message_length.to_be_bytes());

        message
    }

    fn compute_hash(&self, message: &[u8]) -> [u64; 8] {
        let mut h0: u64 = 0x6a09e667f3bcc908;
        let mut h1: u64 = 0xbb67ae8584caa73b;
        let mut h2: u64 = 0x3c6ef372fe94f82b;
        let mut h3: u64 = 0xa54ff53a5f1d36f1;
        let mut h4: u64 = 0x510e527fade682d1;
        let mut h5: u64 = 0x9b05688c2b3e6c1f;
        let mut h6: u64 = 0x1f83d9abfb41bd6b;
        let mut h7: u64 = 0x5be0cd19137e2179;

        let (chunks, _) = message.as_chunks::<{ Self::CHUNK_SIZE }>();
        for chunk in chunks {
            let mut w = [0u64; 80];
            for (i, bytes) in chunk.chunks_exact(8).enumerate() {
                w[i] = u64::from_be_bytes(bytes.try_into().unwrap());
            }

            for i in 16..80 {
                let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
                let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }

            let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
                (h0, h1, h2, h3, h4, h5, h6, h7);

            for (i, &wi) in w.iter().enumerate() {
                let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
                let ch = (e & f) ^ (!e & g);
                let temp1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(Self::K[i])
                    .wrapping_add(wi);
                let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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

impl HashAlgorithm for Sha512 {
    type Output = [u64; 8];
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
        let sha512 = Sha512::new();
        let mut expected = vec![0x61, 0x62, 0x63, 0x64, 0x65, 0x80];
        expected.extend_from_slice(&[0u8; 106]);
        expected.extend_from_slice(&40u128.to_be_bytes());
        assert_eq!(sha512.pad(message), expected);
        assert_eq!(sha512.pad(message).len(), 128);
    }

    #[test]
    fn abc() {
        let message = "abc".as_bytes();
        let sha512 = Sha512::new();
        let expected = [
            0xddaf35a193617aba,
            0xcc417349ae204131,
            0x12e6fa4e89a97ea2,
            0x0a9eeee64b55d39a,
            0x2192992a274fc1a8,
            0x36ba3c23a3feebbd,
            0x454d4423643ce80e,
            0x2a9ac94fa54ca49f,
        ];
        assert_eq!(sha512.hash(message), expected);
    }

    #[test]
    fn empty() {
        let message = "".as_bytes();
        let sha512 = Sha512::new();
        let expected = [
            0xcf83e1357eefb8bd,
            0xf1542850d66d8007,
            0xd620e4050b5715dc,
            0x83f4a921d36ce9ce,
            0x47d0d13c5d85f2b0,
            0xff8318d2877eec2f,
            0x63b931bd47417a81,
            0xa538327af927da3e,
        ];
        assert_eq!(sha512.hash(message), expected);
    }

    #[test]
    fn alpha448() {
        let message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_bytes();
        let sha512 = Sha512::new();
        let expected = [
            0x204a8fc6dda82f0a,
            0x0ced7beb8e08a416,
            0x57c16ef468b228a8,
            0x279be331a703c335,
            0x96fd15c13b1b07f9,
            0xaa1d3bea57789ca0,
            0x31ad85c7a71dd703,
            0x54ec631238ca3445,
        ];
        assert_eq!(sha512.hash(message), expected);
    }

    #[test]
    fn alpha896() {
        let message = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjkl\
        mnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            .as_bytes();
        let sha512 = Sha512::new();
        let expected = [
            0x8e959b75dae313da,
            0x8cf4f72814fc143f,
            0x8f7779c6eb9f7fa1,
            0x7299aeadb6889018,
            0x501d289e4900f7e4,
            0x331b99dec4b5433a,
            0xc7d329eeb6dd2654,
            0x5e96e55b874be909,
        ];
        assert_eq!(sha512.hash(message), expected);
    }

    #[test]
    fn a_one_million() {
        let message = "a".repeat(1_000_000);
        let sha512 = Sha512::new();
        let expected = [
            0xe718483d0ce76964,
            0x4e2e42c7bc15b463,
            0x8e1f98b13b204428,
            0x5632a803afa973eb,
            0xde0ff244877ea60a,
            0x4cb0432ce577c31b,
            0xeb009c5c2c49aa2e,
            0x4eadb217ad8cc09b,
        ];
        assert_eq!(sha512.hash(message.as_bytes()), expected);
    }

    #[test]
    #[ignore]
    fn alpha_1gb() {
        let message =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno".repeat(16777216);
        let sha512 = Sha512::new();
        let expected = [
            0xb47c933421ea2db1,
            0x49ad6e10fce6c7f9,
            0x3d0752380180ffd7,
            0xf4629a712134831d,
            0x77be6091b819ed35,
            0x2c2967a2e2d4fa50,
            0x50723c9630691f1a,
            0x05a7281dbe6c1086,
        ];
        assert_eq!(sha512.hash(message.as_bytes()), expected);
    }
}
