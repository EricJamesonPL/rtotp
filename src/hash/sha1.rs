use crate::hash::HashAlgorithm;

#[derive(Debug, Clone)]
pub struct Sha1;

impl Sha1 {
    const CHUNK_SIZE: usize = 64;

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

    fn compute_hash(&self, message: &[u8]) -> [u32; 5] {
        let mut h0: u32 = 0x67452301;
        let mut h1: u32 = 0xefcdab89;
        let mut h2: u32 = 0x98badcfe;
        let mut h3: u32 = 0x10325476;
        let mut h4: u32 = 0xc3d2e1f0;

        let (chunks, _) = message.as_chunks::<{ Self::CHUNK_SIZE }>();
        for chunk in chunks {
            let mut w = [0u32; 80];
            for (i, bytes) in chunk.chunks_exact(4).enumerate() {
                w[i] = u32::from_be_bytes(bytes.try_into().unwrap());
            }

            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }

            let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);

            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = if i <= 19 {
                    ((b & c) | (!b & d), 0x5a827999)
                } else if i <= 39 {
                    (b ^ c ^ d, 0x6ed9eba1)
                } else if i <= 59 {
                    ((b & c) | (b & d) | (c & d), 0x8f1bbcdc)
                } else {
                    (b ^ c ^ d, 0xca62c1d6)
                };

                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }

            h0 = h0.wrapping_add(a);
            h1 = h1.wrapping_add(b);
            h2 = h2.wrapping_add(c);
            h3 = h3.wrapping_add(d);
            h4 = h4.wrapping_add(e);
        }

        [h0, h1, h2, h3, h4]
    }
}

impl HashAlgorithm for Sha1 {
    type Output = [u32; 5];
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
        let sha1 = Sha1::new();
        let mut expected = vec![0x61, 0x62, 0x63, 0x64, 0x65, 0x80];
        expected.extend_from_slice(&[0u8; 50]);
        expected.extend_from_slice(&40u64.to_be_bytes());
        assert_eq!(sha1.pad(message), expected);
        assert_eq!(sha1.pad(message).len(), 64);
    }

    #[test]
    fn abc() {
        let message = "abc".as_bytes();
        let sha1 = Sha1::new();
        let expected = [0xa9993e36, 0x4706816a, 0xba3e2571, 0x7850c26c, 0x9cd0d89d];
        assert_eq!(sha1.hash(message), expected);
    }

    #[test]
    fn empty() {
        let message = "".as_bytes();
        let sha1 = Sha1::new();
        let expected = [0xda39a3ee, 0x5e6b4b0d, 0x3255bfef, 0x95601890, 0xafd80709];
        assert_eq!(sha1.hash(message), expected);
    }

    #[test]
    fn alpha448() {
        let message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_bytes();
        let sha1 = Sha1::new();
        let expected = [0x84983e44, 0x1c3bd26e, 0xbaae4aa1, 0xf95129e5, 0xe54670f1];
        assert_eq!(sha1.hash(message), expected);
    }

    #[test]
    fn alpha896() {
        let message = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjkl\
        mnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            .as_bytes();
        let sha1 = Sha1::new();
        let expected = [0xa49b2446, 0xa02c645b, 0xf419f995, 0xb6709125, 0x3a04a259];
        assert_eq!(sha1.hash(message), expected);
    }

    #[test]
    fn a_one_million() {
        let message = "a".repeat(1_000_000);
        let sha1 = Sha1::new();
        let expected = [0x34aa973c, 0xd4c4daa4, 0xf61eeb2b, 0xdbad2731, 0x6534016f];
        assert_eq!(sha1.hash(message.as_bytes()), expected);
    }

    #[test]
    #[ignore]
    fn alpha_1gb() {
        let message =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno".repeat(16777216);
        let sha1 = Sha1::new();
        let expected = [0x7789f0c9, 0xef7bfc40, 0xd9331114, 0x3dfbe69e, 0x2017f592];
        assert_eq!(sha1.hash(message.as_bytes()), expected);
    }
}
