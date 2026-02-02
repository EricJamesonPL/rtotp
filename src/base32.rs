pub struct Base32;

impl Base32 {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    pub fn new() -> Self {
        Self
    }

    pub fn decode(&self, input: &str) -> Result<Vec<u8>, String> {
        let input = input.trim_end_matches('=');

        let mut result = Vec::new();
        let mut buffer = 0u32;
        let mut bits_in_buffer = 0;

        for c in input.chars() {
            let value = Self::ALPHABET
                .find(c)
                .ok_or_else(|| format!("Invalid base32 character: {}", c))?
                as u32;

            buffer = (buffer << 5) | value;
            bits_in_buffer += 5;

            if bits_in_buffer >= 8 {
                bits_in_buffer -= 8;
                result.push((buffer >> bits_in_buffer) as u8);
                buffer &= (1 << bits_in_buffer) - 1;
            }
        }

        Ok(result)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn empty() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("")?, vec![]);

        Ok(())
    }

    #[test]
    fn f() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MY======")?, b"f");

        Ok(())
    }

    #[test]
    fn fo() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MZXQ====")?, b"fo");

        Ok(())
    }

    #[test]
    fn foo() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MZXW6===")?, b"foo");

        Ok(())
    }

    #[test]
    fn foob() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MZXW6YQ=")?, b"foob");

        Ok(())
    }

    #[test]
    fn fooba() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MZXW6YTB")?, b"fooba");

        Ok(())
    }

    #[test]
    fn foobar() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MZXW6YTBOI======")?, b"foobar");

        Ok(())
    }

    #[test]
    fn hello() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(
            b32.decode("JBSWY3DPEHPK3PXP")?,
            vec![b'H', b'e', b'l', b'l', b'o', b'!', 0xde, 0xad, 0xbe, 0xef]
        );

        Ok(())
    }

    #[test]
    fn abc() -> Result<(), String> {
        let b32 = Base32::new();
        assert_eq!(b32.decode("MFRGG===")?, b"abc");

        Ok(())
    }
}
