//! Crate
//!
#![warn(missing_docs)]

mod base32;
mod hash;
mod hmac;
mod totp;

use clap::{Parser, Subcommand, ValueEnum};

use crate::{
    base32::Base32,
    hash::{Sha1, Sha256, Sha512},
    totp::Totp,
};

#[derive(Parser)]
#[command(name = "rtotp")]
#[command(about = "A TOTP (Time-based One-Time Password) command-line utility", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a current, valid TOTP with the given parameters
    Generate {
        /// Base32-encoded secret for use in TOTP generation
        #[arg(short, long)]
        secret: String,

        /// Number of seconds between regeneration of TOTPs
        #[arg(short, long, default_value = "30")]
        time_step: u64,

        /// Number of digits to generate
        #[arg(short, long, default_value = "6")]
        digits: u32,

        /// Hash algorithm to use for TOTP generation
        #[arg(short, long, default_value = "sha1")]
        algorithm: Algorithm,
    },

    /// Verify that an input TOTP is valid with the given parameters
    Validate {
        /// Base32-encoded secret for use in TOTP generation
        #[arg(short, long)]
        secret: String,

        /// TOTP to validate
        #[arg(short, long)]
        code: u32,

        /// Number of seconds between regeneration of TOTPs
        #[arg(short, long, default_value = "30")]
        time_step: u64,

        /// Number of digits to generate
        #[arg(short, long, default_value = "6")]
        digits: u32,

        /// Hash algorithm to use for TOTP generation
        #[arg(short, long, default_value = "sha1")]
        algorithm: Algorithm,
    },
}

#[derive(Clone, ValueEnum, PartialEq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Generate {
            secret,
            time_step,
            digits,
            algorithm,
        } => {
            let base32 = Base32::new();
            let secret_bytes = base32.decode(&secret)?;

            let code = match algorithm {
                Algorithm::Sha1 => {
                    let totp = Totp::<Sha1>::new(&secret_bytes, time_step, digits);
                    totp.generate_current()
                }
                Algorithm::Sha256 => {
                    let totp = Totp::<Sha256>::new(&secret_bytes, time_step, digits);
                    totp.generate_current()
                }
                Algorithm::Sha512 => {
                    let totp = Totp::<Sha512>::new(&secret_bytes, time_step, digits);
                    totp.generate_current()
                }
            };

            println!("{:0width$}", code, width = digits as usize);
        }
        Commands::Validate {
            secret,
            code,
            time_step,
            digits,
            algorithm,
        } => {
            let base32 = Base32::new();
            let secret_bytes = base32.decode(&secret)?;

            let generated = match algorithm {
                Algorithm::Sha1 => {
                    let totp = Totp::<Sha1>::new(&secret_bytes, time_step, digits);
                    totp.generate_current()
                }
                Algorithm::Sha256 => {
                    let totp = Totp::<Sha256>::new(&secret_bytes, time_step, digits);
                    totp.generate_current()
                }
                Algorithm::Sha512 => {
                    let totp = Totp::<Sha512>::new(&secret_bytes, time_step, digits);
                    totp.generate_current()
                }
            };

            if code == generated {
                println!("✅ Code is valid");
                std::process::exit(0);
            } else {
                println!("❌ Code is invalid");
                std::process::exit(1);
            }
        }
    }

    Ok(())
}
