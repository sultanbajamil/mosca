fn run() {
  let _ = rsa::RsaPrivateKey::new(&mut rng, 2048);
  let _ = sha1::Sha1::new();
}
