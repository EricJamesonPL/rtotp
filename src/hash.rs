pub mod sha1;
pub use sha1::Sha1;

pub mod sha256;
pub use sha256::Sha256;

pub mod sha512;
pub use sha512::Sha512;

pub trait HashAlgorithm {
    type Output;
    const CHUNK_SIZE: usize;

    fn create() -> Self;
    fn hash(&self, message: &[u8]) -> Self::Output;
    fn output_to_bytes(&self, output: Self::Output) -> Vec<u8>;
}
