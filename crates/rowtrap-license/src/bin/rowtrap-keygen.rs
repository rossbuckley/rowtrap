//! `rowtrap-keygen`: vendor-side tool to generate an Ed25519 keypair and mint signed, offline
//! Rowtrap license keys. The signing key never needs to leave the machine that runs this tool.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rowtrap_license::{
    LicensePayload, Tier, decode_public_key_b64, decode_signing_key_b64, encode_b64,
    format_unix_date, generate_signing_key, mint_token, now_unix, verify_token,
};

#[derive(Debug, Parser)]
#[command(name = "rowtrap-keygen", version, about = "Generate keypairs and mint offline Rowtrap license keys")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Generate a new Ed25519 signing keypair
    Keypair {
        /// Write the base64url signing-key seed to this file (mode 0600). Without it, the
        /// signing key is printed to stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print the base64url public key for a signing key file
    Pubkey {
        #[arg(long)]
        signing_key: PathBuf,
    },
    /// Mint a signed license key
    Mint {
        /// File holding the base64url signing-key seed
        #[arg(long)]
        signing_key: PathBuf,
        /// `pro` or `enterprise`
        #[arg(long)]
        tier: String,
        /// Licensee organization name
        #[arg(long)]
        org: String,
        /// Validity in days from now (ignored when --exp is given)
        #[arg(long, default_value_t = 365)]
        days: u64,
        /// Absolute expiry as a Unix timestamp (seconds)
        #[arg(long)]
        exp: Option<u64>,
        /// Comma-separated features (ci_gate,html_report,enterprise_ha)
        #[arg(long, default_value = "ci_gate,html_report")]
        features: String,
    },
    /// Verify a license key offline and print its payload
    Verify {
        #[arg(long)]
        token: String,
        /// Base64url public key (defaults to the embedded vendor key)
        #[arg(long)]
        pubkey: Option<String>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rowtrap-keygen: {e}");
            ExitCode::from(1)
        }
    }
}

fn read_signing_key(path: &PathBuf) -> Result<ed25519_dalek::SigningKey, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    decode_signing_key_b64(&raw).map_err(|e| e.to_string())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Cmd::Keypair { out } => {
            let sk = generate_signing_key().map_err(|e| e.to_string())?;
            let pk_b64 = encode_b64(sk.verifying_key().as_bytes());
            let sk_b64 = encode_b64(&sk.to_bytes());
            match out {
                Some(path) => {
                    write_secret_file(&path, &sk_b64)?;
                    println!("signing key written to {} (mode 0600) -- keep it secret", path.display());
                }
                None => {
                    eprintln!("WARNING: printing the signing key to stdout; store it in a secrets manager.");
                    println!("ROWTRAP_LICENSE_SIGNING_KEY_B64={sk_b64}");
                }
            }
            println!("public key (base64url; embed as EMBEDDED_PUBLIC_KEY_B64): {pk_b64}");
            Ok(())
        }
        Cmd::Pubkey { signing_key } => {
            let sk = read_signing_key(&signing_key)?;
            println!("{}", encode_b64(sk.verifying_key().as_bytes()));
            Ok(())
        }
        Cmd::Mint {
            signing_key,
            tier,
            org,
            days,
            exp,
            features,
        } => {
            let sk = read_signing_key(&signing_key)?;
            let tier: Tier = tier.parse().map_err(|e: rowtrap_license::LicenseError| e.to_string())?;
            let exp = exp.unwrap_or_else(|| now_unix() + days.saturating_mul(86_400));
            let features: Vec<String> = features
                .split(',')
                .map(|f| f.trim().to_owned())
                .filter(|f| !f.is_empty())
                .collect();
            let payload = LicensePayload {
                tier,
                org,
                exp,
                features,
            };
            let token = mint_token(&sk, &payload).map_err(|e| e.to_string())?;
            eprintln!(
                "minted {} license for '{}' expiring {} UTC",
                payload.tier.as_str(),
                payload.org,
                format_unix_date(payload.exp)
            );
            println!("{token}");
            Ok(())
        }
        Cmd::Verify { token, pubkey } => {
            let vk = match pubkey {
                Some(b64) => decode_public_key_b64(&b64),
                None => rowtrap_license::vendor_public_key(),
            }
            .map_err(|e| e.to_string())?;
            let lic = verify_token(&token, &vk, now_unix()).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&lic).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}

fn write_secret_file(path: &PathBuf, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("creating {} (refusing to overwrite an existing key): {e}", path.display()))?;
    f.write_all(contents.as_bytes())
        .and_then(|_| f.write_all(b"\n"))
        .map_err(|e| format!("writing {}: {e}", path.display()))
}
