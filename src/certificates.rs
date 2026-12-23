use anyhow::Result;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{fs, path::Path, sync::Arc};

pub const HOSTS: &[&str] = &[
    "discord.com",
    "gateway.discord.gg",
    "remote-auth-gateway.discord.gg",
    "status.discord.com",
    "canary.discord.com",
    "ptb.discord.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "discordapp.com",
    "updates.discord.com",
    "dl.discordapp.net",
    "latency.discord.media",
];
pub const BUNDLE: &str = "/tmp/extractor/ca.pem";

pub fn create(scratch: &Path) -> Result<Arc<ServerConfig>> {
    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "phoenix-extractor local CA");
    let ca = ca.self_signed(&ca_key)?;

    let key = KeyPair::generate()?;
    let names: Vec<String> = HOSTS.iter().map(|h| h.to_string()).collect();
    let mut leaf = CertificateParams::new(names)?;
    leaf.distinguished_name
        .push(DnType::CommonName, "discord.com");
    let leaf = leaf.signed_by(&key, &ca, &ca_key)?;

    fs::write(scratch.join("ca.pem"), ca.pem())?;
    #[cfg(unix)]
    fs::write(
        "/etc/hosts",
        format!("127.0.0.1 localhost {}\n", HOSTS.join(" ")),
    )?;

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), ca.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
