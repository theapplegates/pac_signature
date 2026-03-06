use std::io::Write;

use anyhow::anyhow;
use sequoia_openpgp as openpgp;

use openpgp::cert::prelude::*;
use openpgp::packet::{PKESK, SKESK};
use openpgp::parse::Parse;
use openpgp::parse::stream::*;
use openpgp::policy::{Policy, StandardPolicy};
use openpgp::serialize::stream::*;
use openpgp::serialize::SerializeInto;
use openpgp::types::*;

fn main() -> openpgp::Result<()> {
    println!("SLHDSA256s + MLKEM1024_X448 demo");

    let policy = &StandardPolicy::new();
    let message = b"Hello, Post-Quantum World with SLHDSA256s_MLKEM1024_X448!";

    let (cert, _) = CertBuilder::new()
        .add_userid("Alice <alice@example.com>")
        .set_profile(openpgp::Profile::RFC9580)?
        .set_primary_key_flags(
            KeyFlags::empty()
                .set_certification()
                .set_signing(),
        )
        .set_signing_algorithm(PublicKeyAlgorithm::SLHDSA256s, None, None)
        .set_encryption_algorithm(PublicKeyAlgorithm::MLKEM1024_X448, None, None)
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?;

    println!("Certificate fingerprint: {}", cert.fingerprint());
    println!("Primary key: {:?}", cert.primary_key().key().pk_algo());

    for (index, subkey) in cert.keys().with_policy(policy, None).subkeys().enumerate() {
        println!("Subkey {}: {:?}", index, subkey.key().pk_algo());
    }

    let public_asc = cert.armored().to_vec()?;
    let secret_asc = cert.as_tsk().armored().to_vec()?;
    std::fs::write("slhdsa256s_mlkem1024_x448_public.asc", &public_asc)?;
    std::fs::write("slhdsa256s_mlkem1024_x448_secret.asc", &secret_asc)?;

    let signing_keypair = cert
        .keys()
        .with_policy(policy, None)
        .for_signing()
        .secret()
        .next()
        .ok_or_else(|| anyhow!("No signing key found"))?
        .key()
        .clone()
        .into_keypair()?;

    let mut signed_message = Vec::new();
    {
        let message_writer = Message::new(&mut signed_message);
        let message_writer = Armorer::new(message_writer)
            .kind(openpgp::armor::Kind::Message)
            .build()?;

        let mut signer = Signer::new(message_writer, signing_keypair)?
            .cleartext()
            .hash_algo(HashAlgorithm::SHA3_512)?
            .build()?;

        signer.write_all(message)?;
        signer.finalize()?;
    }

    std::fs::write("slhdsa256s_cleartext_signed.asc", &signed_message)?;

    let helper = VerifyHelper { cert: &cert };
    let mut verifier = VerifierBuilder::from_bytes(&signed_message)?
        .with_policy(policy, None, helper)?;
    let mut verified_message = Vec::new();
    std::io::copy(&mut verifier, &mut verified_message)?;

    println!("Verified cleartext signature");
    println!("Verified message: {}", String::from_utf8_lossy(&verified_message));

    let recipients = cert
        .keys()
        .with_policy(policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption();

    let mut ciphertext = Vec::new();
    {
        let message_writer = Message::new(&mut ciphertext);
        let message_writer = Armorer::new(message_writer)
            .kind(openpgp::armor::Kind::Message)
            .build()?;
        let message_writer = Encryptor::for_recipients(message_writer, recipients).build()?;
        let mut literal_writer = LiteralWriter::new(message_writer).build()?;

        literal_writer.write_all(message)?;
        literal_writer.finalize()?;
    }

    std::fs::write("slhdsa256s_mlkem1024_encrypted.asc", &ciphertext)?;

    let helper = DecryptHelper { cert: &cert, policy };
    let mut decryptor = DecryptorBuilder::from_bytes(&ciphertext)?
        .with_policy(policy, None, helper)?;
    let mut plaintext = Vec::new();
    std::io::copy(&mut decryptor, &mut plaintext)?;

    println!("Decrypted message: {}", String::from_utf8_lossy(&plaintext));

    Ok(())
}

struct VerifyHelper<'a> {
    cert: &'a openpgp::Cert,
}

impl VerificationHelper for VerifyHelper<'_> {
    fn get_certs(&mut self, _ids: &[openpgp::KeyHandle]) -> openpgp::Result<Vec<openpgp::Cert>> {
        Ok(vec![self.cert.clone()])
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        for layer in structure {
            if let MessageLayer::SignatureGroup { results } = layer {
                for result in results {
                    match result {
                        Ok(good) => {
                            if good.ka.key().pk_algo() == PublicKeyAlgorithm::SLHDSA256s {
                                return Ok(());
                            }
                            return Err(anyhow!("Unexpected signing algorithm"));
                        }
                        Err(err) => return Err(anyhow!("{}", err)),
                    }
                }
            }
        }

        Err(anyhow!("No signature found"))
    }
}

struct DecryptHelper<'a> {
    cert: &'a openpgp::Cert,
    policy: &'a dyn Policy,
}

impl VerificationHelper for DecryptHelper<'_> {
    fn get_certs(&mut self, _ids: &[openpgp::KeyHandle]) -> openpgp::Result<Vec<openpgp::Cert>> {
        Ok(Vec::new())
    }

    fn check(&mut self, _structure: MessageStructure) -> openpgp::Result<()> {
        Ok(())
    }
}

impl DecryptionHelper for DecryptHelper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &openpgp::crypto::SessionKey) -> bool,
    ) -> openpgp::Result<Option<openpgp::Cert>> {
        for pkesk in pkesks {
            let keypairs = self
                .cert
                .keys()
                .with_policy(self.policy, None)
                .supported()
                .alive()
                .revoked(false)
                .for_transport_encryption()
                .secret()
                .filter_map(|ka| ka.key().clone().into_keypair().ok());

            for mut keypair in keypairs {
                if pkesk
                    .decrypt(&mut keypair, sym_algo)
                    .map(|(algo, session_key)| {
                        if keypair.public().pk_algo() != PublicKeyAlgorithm::MLKEM1024_X448 {
                            return false;
                        }

                        decrypt(algo, &session_key)
                    })
                    .unwrap_or(false)
                {
                    return Ok(Some(self.cert.clone()));
                }
            }
        }

        Err(anyhow!("Decryption failed"))
    }
}
