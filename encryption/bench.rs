#![doc = r#"# StringWars: Encryption

AEAD benchmarks: key generation, encryption and decryption across ring, AWS-LC, OpenSSL,
libsodium, Graviola, RustCrypto's pure-Rust `chacha20poly1305` and StringZilla.

Graviola ships its AEADs on x86-64 and AArch64 only, so its rows are compiled out elsewhere.

StringZilla also contributes an AES-256-CTR row. Counter mode is unauthenticated, so it is not
comparable to the AEAD rows on security, only on what the cipher costs without a tag to accumulate.

## System Dependencies

```sh
sudo apt install -y libssl-dev libsodium-dev   # Ubuntu/Debian
sudo dnf install -y openssl-devel libsodium-devel  # RHEL/Fedora
brew install openssl libsodium                 # macOS
```

```sh
STRINGWARS_DATASET=README.md cargo bench --features bench_encryption --bench bench_encryption
```
"#]
use std::hint::black_box;
use std::process::ExitCode;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::aead::{AeadCore, Nonce, Tag};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
use openssl::symm::{Cipher, Crypter, Mode};
use stringtape::BytesCowsAuto;
use stringzilla::{Aes256CtrKey, Aes256GcmKey, AES256_NONCE_LENGTH};

use stringwars::{
    expect_ok, finish, install_panic_hook, log_timing_overhead, measure, print_machine,
    resolve_dataset, Bytes, MeasureSpec, ResultExt, Settings, Unit, WorkUnits,
};

/// The nonce bytes a given token is sealed under: the index little-endian in the
/// leading 8, zero elsewhere.
///
/// Indexed, never counted. A counter living outside the pass closure keeps advancing
/// across passes, so pass 2 opens ciphertext 0 with a nonce it was never sealed
/// under and every decrypt row fails - invisibly, while the `Result` was discarded.
fn nonce_bytes<const N: usize>(index: u64) -> [u8; N] {
    let mut bytes = [0u8; N];
    bytes[..8].copy_from_slice(&index.to_le_bytes());
    bytes
}

fn ring_nonce_at(index: u64) -> ring::aead::Nonce {
    ring::aead::Nonce::assume_unique_for_key(nonce_bytes(index))
}

fn next_ring_nonce(counter: &mut u64) -> ring::aead::Nonce {
    *counter = counter.wrapping_add(1);
    ring_nonce_at(*counter - 1)
}

fn openssl_iv_at(index: u64) -> [u8; 12] {
    nonce_bytes(index)
}

fn next_openssl_iv(counter: &mut u64) -> [u8; 12] {
    *counter = counter.wrapping_add(1);
    openssl_iv_at(*counter - 1)
}

fn sodium_chacha20_nonce_at(index: u64) -> sodiumoxide::crypto::aead::chacha20poly1305_ietf::Nonce {
    sodiumoxide::crypto::aead::chacha20poly1305_ietf::Nonce(nonce_bytes(index))
}

fn next_sodium_chacha20_nonce(
    counter: &mut u64,
) -> sodiumoxide::crypto::aead::chacha20poly1305_ietf::Nonce {
    *counter = counter.wrapping_add(1);
    sodium_chacha20_nonce_at(*counter - 1)
}

fn sodium_xchacha20_nonce_at(
    index: u64,
) -> sodiumoxide::crypto::aead::xchacha20poly1305_ietf::Nonce {
    sodiumoxide::crypto::aead::xchacha20poly1305_ietf::Nonce(nonce_bytes(index))
}

fn next_sodium_xchacha20_nonce(
    counter: &mut u64,
) -> sodiumoxide::crypto::aead::xchacha20poly1305_ietf::Nonce {
    *counter = counter.wrapping_add(1);
    sodium_xchacha20_nonce_at(*counter - 1)
}

/// The RustCrypto nonce for a given token, laid out like [`nonce_bytes`] for either nonce width.
fn rustcrypto_nonce_at<A: AeadCore>(index: u64) -> Nonce<A> {
    let mut nonce = Nonce::<A>::default();
    nonce[..8].copy_from_slice(&index.to_le_bytes());
    nonce
}

/// Times RustCrypto's key setup from an all-zero 32-byte key.
fn bench_rustcrypto_keygen<A: KeyInit>(settings: &Settings, name: &str) {
    measure(
        settings,
        name,
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key = A::new(&Default::default());
            let _ = black_box(key);
        },
    );
}

/// Times RustCrypto sealing each token out of place into a reused buffer, its tag detached.
fn bench_rustcrypto_encryption<A: AeadInOut + KeyInit>(
    settings: &Settings,
    name: &str,
    slices: &[&[u8]],
    pass_work: WorkUnits,
) {
    let cipher = A::new(&Default::default());
    let longest_token = slices.iter().map(|token| token.len()).max().unwrap_or(0);
    let mut sealed = vec![0u8; longest_token];
    measure(settings, name, MeasureSpec::new(Unit::Bytes, pass_work), || {
        for (index, token) in slices.iter().enumerate() {
            let nonce = rustcrypto_nonce_at::<A>(index as u64);
            let buffer = expect_ok(InOutBuf::new(token, &mut sealed[..token.len()]));
            black_box(expect_ok(cipher.encrypt_inout_detached(&nonce, &[], buffer)));
        }
    });
}

/// Times RustCrypto verifying and opening each token out of place, sealed by the same crate
/// before the timed loop.
fn bench_rustcrypto_decryption<A: AeadInOut + KeyInit>(
    settings: &Settings,
    name: &str,
    tokens: &BytesCowsAuto,
    pass_work: WorkUnits,
) {
    let cipher = A::new(&Default::default());
    let sealed: Vec<(Vec<u8>, Tag<A>)> = tokens
        .iter()
        .enumerate()
        .map(|(index, token)| {
            let nonce = rustcrypto_nonce_at::<A>(index as u64);
            let mut ciphertext = vec![0u8; token.len()];
            let buffer = expect_ok(InOutBuf::new(token, &mut ciphertext));
            let tag = expect_ok(cipher.encrypt_inout_detached(&nonce, &[], buffer));
            (ciphertext, tag)
        })
        .collect();
    let longest_token = sealed.iter().map(|(ciphertext, _)| ciphertext.len()).max().unwrap_or(0);
    let mut plaintext = vec![0u8; longest_token];
    measure(settings, name, MeasureSpec::new(Unit::Bytes, pass_work), || {
        for (index, (ciphertext, tag)) in sealed.iter().enumerate() {
            let nonce = rustcrypto_nonce_at::<A>(index as u64);
            let buffer = expect_ok(InOutBuf::new(ciphertext, &mut plaintext[..ciphertext.len()]));
            expect_ok(cipher.decrypt_inout_detached(&nonce, &[], buffer, tag));
            black_box(&plaintext);
        }
    });
}

/// AWS-LC's ChaCha20-Poly1305 key, built through the `ring`-compatible API its rows mirror.
fn aws_lc_chacha20_key() -> aws_lc_rs::aead::LessSafeKey {
    use aws_lc_rs::aead::{LessSafeKey, UnboundKey, CHACHA20_POLY1305};
    LessSafeKey::new(expect_ok(UnboundKey::new(&CHACHA20_POLY1305, &[0u8; 32])))
}

fn aws_lc_nonce_at(index: u64) -> aws_lc_rs::aead::Nonce {
    aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce_bytes(index))
}

/// Times Graviola's ChaCha20-Poly1305 key setup, which keeps the 32 key bytes and expands nothing.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn bench_graviola_keygen(settings: &Settings) {
    use graviola::aead::ChaCha20Poly1305;

    measure(
        settings,
        "keygen/graviola::chacha20poly1305",
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key = ChaCha20Poly1305::new([0u8; 32]);
            let _ = black_box(key);
        },
    );
}

/// Times Graviola sealing each token in place in one reused buffer, its tag detached. Opening
/// rows verify against tags sealed before the timed loop.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn bench_graviola_encryption(settings: &Settings, tokens: &BytesCowsAuto, pass_work: WorkUnits) {
    use graviola::aead::ChaCha20Poly1305;

    let key = ChaCha20Poly1305::new([0u8; 32]);
    let longest_token = tokens.iter().map(|token| token.len()).max().unwrap_or(0);
    let mut in_out = vec![0u8; longest_token];
    measure(
        settings,
        "encryption/graviola::chacha20poly1305",
        MeasureSpec::new(Unit::Bytes, pass_work),
        || {
            for (index, token) in tokens.iter().enumerate() {
                let in_out = &mut in_out[..token.len()];
                in_out.copy_from_slice(token);
                let mut tag = [0u8; 16];
                key.encrypt(&nonce_bytes(index as u64), &[], in_out, &mut tag);
                black_box(&tag);
            }
        },
    );
}

/// Times Graviola verifying and opening each token in place in one reused buffer.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn bench_graviola_decryption(settings: &Settings, tokens: &BytesCowsAuto, pass_work: WorkUnits) {
    use graviola::aead::ChaCha20Poly1305;

    let key = ChaCha20Poly1305::new([0u8; 32]);
    let longest_token = tokens.iter().map(|token| token.len()).max().unwrap_or(0);
    let mut in_out = vec![0u8; longest_token];
    let sealed: Vec<(Vec<u8>, [u8; 16])> = tokens
        .iter()
        .enumerate()
        .map(|(index, token)| {
            let mut ciphertext = token.to_vec();
            let mut tag = [0u8; 16];
            key.encrypt(&nonce_bytes(index as u64), &[], &mut ciphertext, &mut tag);
            (ciphertext, tag)
        })
        .collect();
    measure(
        settings,
        "decryption/graviola::chacha20poly1305",
        MeasureSpec::new(Unit::Bytes, pass_work),
        || {
            for (index, (ciphertext, tag)) in sealed.iter().enumerate() {
                let in_out = &mut in_out[..ciphertext.len()];
                in_out.copy_from_slice(ciphertext);
                expect_ok(key.decrypt(&nonce_bytes(index as u64), &[], in_out, tag));
                black_box(&in_out);
            }
        },
    );
}

/// Seals `plaintext` into `out`, writing the detached tag, and returns the ciphertext length.
///
/// OpenSSL's `encrypt_aead`/`decrypt_aead` and libsodium's `seal`/`open` return an owned `Vec`
/// per message; the `Crypter` and detached forms used here write into a reused buffer, so all
/// twelve cipher rows are about the cipher rather than the allocator.
fn openssl_seal(
    cipher: Cipher,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
    tag: &mut [u8],
) -> usize {
    let mut crypter = expect_ok(Crypter::new(cipher, Mode::Encrypt, key, Some(iv)));
    let count = expect_ok(crypter.update(plaintext, out));
    let rest = expect_ok(crypter.finalize(&mut out[count..]));
    expect_ok(crypter.get_tag(tag));
    count + rest
}

/// Verifies `tag` and opens `ciphertext` into `out`, returning the plaintext length.
fn openssl_open(
    cipher: Cipher,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    out: &mut [u8],
    tag: &[u8],
) -> usize {
    let mut crypter = expect_ok(Crypter::new(cipher, Mode::Decrypt, key, Some(iv)));
    let count = expect_ok(crypter.update(ciphertext, out));
    expect_ok(crypter.set_tag(tag));
    let rest = expect_ok(crypter.finalize(&mut out[count..]));
    count + rest
}

/// Benchmarks key generation and cipher setup overhead. Each variant builds one key/cipher per
/// call and cycles until the time limit; throughput is reported as bytes/s over the 32-byte key.
fn bench_key_generation(settings: &Settings) {
    use ring::aead;

    measure(
        settings,
        "keygen/ring::chacha20poly1305",
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key_bytes = [0u8; 32]; // 256-bit key
            let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key_bytes);
            let _ = black_box(key);
        },
    );

    measure(
        settings,
        "keygen/ring::aes256gcm",
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key_bytes = [0u8; 32]; // 256-bit key
            let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key_bytes);
            let _ = black_box(key);
        },
    );

    {
        measure(
            settings,
            "keygen/openssl::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
            || {
                let key = [0u8; 32];
                // ChaCha20-Poly1305 is an AEAD, so OpenSSL requires the 12-byte IV up front; passing `None`
                // fails with "an IV is required for this cipher" on current OpenSSL builds.
                let iv = [0u8; 12];
                let cipher = Cipher::chacha20_poly1305();
                let crypter = Crypter::new(cipher, Mode::Encrypt, &key, Some(&iv));
                let _ = black_box(crypter);
            },
        );
    }

    {
        measure(
            settings,
            "keygen/openssl::aes256gcm",
            MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
            || {
                let key = [0u8; 32];
                // AES-256-GCM likewise needs its 12-byte IV at construction time (see the ChaCha20 note above).
                let iv = [0u8; 12];
                let cipher = Cipher::aes_256_gcm();
                let crypter = Crypter::new(cipher, Mode::Encrypt, &key, Some(&iv));
                let _ = black_box(crypter);
            },
        );
    }

    // The GCM key is the round-key schedule plus the eight Galois hash subkey powers.
    measure(
        settings,
        "keygen/stringzilla::Aes256GcmKey::new",
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key = Aes256GcmKey::new(&[0u8; 32]);
            let _ = black_box(&key);
        },
    );

    // Counter mode reads no hash subkey powers, so its key is the bare round-key schedule.
    measure(
        settings,
        "keygen/stringzilla::Aes256CtrKey::new",
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key = Aes256CtrKey::new(&[0u8; 32]);
            let _ = black_box(&key);
        },
    );

    {
        use sodiumoxide::crypto::aead::chacha20poly1305_ietf::{self, Key};

        measure(
            settings,
            "keygen/libsodium::chacha20poly1305_ietf",
            MeasureSpec::new(
                Unit::Bytes,
                WorkUnits::bytes(Bytes(chacha20poly1305_ietf::KEYBYTES as u64)),
            ),
            || {
                let key = Key([0u8; chacha20poly1305_ietf::KEYBYTES]);
                let _ = black_box(key);
            },
        );
    }

    {
        use sodiumoxide::crypto::aead::xchacha20poly1305_ietf::{self, Key};

        measure(
            settings,
            "keygen/libsodium::xchacha20poly1305_ietf",
            MeasureSpec::new(
                Unit::Bytes,
                WorkUnits::bytes(Bytes(xchacha20poly1305_ietf::KEYBYTES as u64)),
            ),
            || {
                let key = Key([0u8; xchacha20poly1305_ietf::KEYBYTES]);
                let _ = black_box(key);
            },
        );
    }

    measure(
        settings,
        "keygen/aws_lc_rs::chacha20poly1305",
        MeasureSpec::new(Unit::Bytes, WorkUnits::bytes(Bytes(32))),
        || {
            let key = aws_lc_rs::aead::UnboundKey::new(
                &aws_lc_rs::aead::CHACHA20_POLY1305,
                &[0u8; 32],
            );
            let _ = black_box(key);
        },
    );

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    bench_graviola_keygen(settings);

    bench_rustcrypto_keygen::<ChaCha20Poly1305>(settings, "keygen/rustcrypto::chacha20poly1305");
    bench_rustcrypto_keygen::<XChaCha20Poly1305>(settings, "keygen/rustcrypto::xchacha20poly1305");
}

/// Benchmarks AEAD encryption (encrypt + authenticate). Each variant encrypts one token per call
/// and cycles the dataset until the time limit; throughput is reported as bytes/s over the plaintext.
fn bench_encryption(settings: &Settings, tokens: &BytesCowsAuto) {
    use ring::aead::{self, Aad, LessSafeKey, UnboundKey};

    // Collect token slices once so each cyclic call indexes a single token.
    let slices: Vec<&[u8]> = tokens.iter().collect();
    let longest_token = slices.iter().map(|token| token.len()).max().unwrap_or(0);
    let pass_work = WorkUnits::new(
        slices.len() as u64,
        Bytes(slices.iter().map(|token| token.len() as u64).sum()),
    );

    {
        let key_bytes = [0u8; 32];
        let unbound_key = UnboundKey::new(&aead::CHACHA20_POLY1305, &key_bytes).unwrap();
        let key = LessSafeKey::new(unbound_key);

        // One scratch buffer, sized for the longest token plus its tag: `to_vec()`
        // allocates capacity == len, so a later `reserve` always reallocates.
        let mut in_out = Vec::with_capacity(longest_token + aead::CHACHA20_POLY1305.tag_len());
        let mut nonce_counter: u64 = 0;
        measure(
            settings,
            "encryption/ring::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for token in slices.iter() {
                    in_out.clear();
                    in_out.extend_from_slice(token);
                    let nonce = next_ring_nonce(&mut nonce_counter);
                    let _ =
                        black_box(key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out));
                }
            },
        );
    }

    {
        let key_bytes = [0u8; 32];
        let unbound_key = UnboundKey::new(&aead::AES_256_GCM, &key_bytes).unwrap();
        let key = LessSafeKey::new(unbound_key);

        // One scratch buffer, sized for the longest token plus its tag: `to_vec()`
        // allocates capacity == len, so a later `reserve` always reallocates.
        let mut in_out = Vec::with_capacity(longest_token + aead::AES_256_GCM.tag_len());
        let mut nonce_counter: u64 = 0;
        measure(
            settings,
            "encryption/ring::aes256gcm",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for token in slices.iter() {
                    in_out.clear();
                    in_out.extend_from_slice(token);
                    let nonce = next_ring_nonce(&mut nonce_counter);
                    let _ =
                        black_box(key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out));
                }
            },
        );
    }

    {
        let key = [0u8; 32];
        let cipher = Cipher::chacha20_poly1305();
        let mut ciphertext = vec![0u8; longest_token + cipher.block_size()];
        let mut nonce_counter: u64 = 0;
        measure(
            settings,
            "encryption/openssl::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for token in slices.iter() {
                    let iv = next_openssl_iv(&mut nonce_counter);
                    let mut tag = [0u8; 16];
                    black_box(openssl_seal(
                        cipher,
                        &key,
                        &iv,
                        token,
                        &mut ciphertext,
                        &mut tag,
                    ));
                }
            },
        );
    }

    {
        let key = [0u8; 32];
        let cipher = Cipher::aes_256_gcm();
        let mut ciphertext = vec![0u8; longest_token + cipher.block_size()];
        let mut nonce_counter: u64 = 0;
        measure(
            settings,
            "encryption/openssl::aes256gcm",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for token in slices.iter() {
                    let iv = next_openssl_iv(&mut nonce_counter);
                    let mut tag = [0u8; 16];
                    black_box(openssl_seal(
                        cipher,
                        &key,
                        &iv,
                        token,
                        &mut ciphertext,
                        &mut tag,
                    ));
                }
            },
        );
    }

    {
        let key = Aes256GcmKey::new(&[0u8; 32]);
        let mut sealed = vec![0u8; longest_token];
        measure(
            settings,
            "encryption/stringzilla::Aes256GcmKey::encrypt_into",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for (index, token) in slices.iter().enumerate() {
                    let nonce: [u8; AES256_NONCE_LENGTH] = nonce_bytes(index as u64);
                    let sealed = &mut sealed[..token.len()];
                    black_box(expect_ok(key.encrypt_into(&nonce, &[], token, sealed)));
                }
            },
        );
    }

    // Unauthenticated, so not comparable to the AEAD rows on security, only on what the cipher
    // costs without a tag to accumulate.
    {
        let key = Aes256CtrKey::new(&[0u8; 32]);
        let mut sealed = vec![0u8; longest_token];
        measure(
            settings,
            "encryption/stringzilla::Aes256CtrKey::xor_into",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for (index, token) in slices.iter().enumerate() {
                    let nonce: [u8; AES256_NONCE_LENGTH] = nonce_bytes(index as u64);
                    expect_ok(key.xor_into(&nonce, 0, token, &mut sealed[..token.len()]));
                    black_box(&sealed);
                }
            },
        );
    }

    {
        use sodiumoxide::crypto::aead::chacha20poly1305_ietf::{self, Key};

        let key = Key([0u8; chacha20poly1305_ietf::KEYBYTES]);
        let mut in_out = Vec::with_capacity(longest_token);
        let mut nonce_counter: u64 = 0;
        measure(
            settings,
            "encryption/libsodium::chacha20poly1305_ietf",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for token in slices.iter() {
                    in_out.clear();
                    in_out.extend_from_slice(token);
                    let nonce = next_sodium_chacha20_nonce(&mut nonce_counter);
                    let _ = black_box(chacha20poly1305_ietf::seal_detached(
                        &mut in_out,
                        None,
                        &nonce,
                        &key,
                    ));
                }
            },
        );
    }

    {
        use sodiumoxide::crypto::aead::xchacha20poly1305_ietf::{self, Key};

        let key = Key([0u8; xchacha20poly1305_ietf::KEYBYTES]);
        let mut in_out = Vec::with_capacity(longest_token);
        let mut nonce_counter: u64 = 0;
        measure(
            settings,
            "encryption/libsodium::xchacha20poly1305_ietf",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for token in slices.iter() {
                    in_out.clear();
                    in_out.extend_from_slice(token);
                    let nonce = next_sodium_xchacha20_nonce(&mut nonce_counter);
                    let _ = black_box(xchacha20poly1305_ietf::seal_detached(
                        &mut in_out,
                        None,
                        &nonce,
                        &key,
                    ));
                }
            },
        );
    }

    {
        use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305};

        let key = aws_lc_chacha20_key();
        let mut in_out = Vec::with_capacity(longest_token + CHACHA20_POLY1305.tag_len());
        measure(
            settings,
            "encryption/aws_lc_rs::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, pass_work),
            || {
                for (index, token) in slices.iter().enumerate() {
                    in_out.clear();
                    in_out.extend_from_slice(token);
                    let nonce = aws_lc_nonce_at(index as u64);
                    black_box(expect_ok(key.seal_in_place_append_tag(
                        nonce,
                        Aad::empty(),
                        &mut in_out,
                    )));
                }
            },
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    bench_graviola_encryption(settings, tokens, pass_work);

    bench_rustcrypto_encryption::<ChaCha20Poly1305>(
        settings,
        "encryption/rustcrypto::chacha20poly1305",
        &slices,
        pass_work,
    );
    bench_rustcrypto_encryption::<XChaCha20Poly1305>(
        settings,
        "encryption/rustcrypto::xchacha20poly1305",
        &slices,
        pass_work,
    );
}

/// Benchmarks AEAD decryption (verify + decrypt). Pre-encrypts every token once before the timed
/// loop; each measured call then decrypts one ciphertext and cycles the dataset until the time limit.
/// Throughput is reported over the original plaintext lengths to match the encryption accounting.
fn bench_decryption(settings: &Settings, tokens: &BytesCowsAuto) {
    use ring::aead::{self, Aad, LessSafeKey, UnboundKey};

    // Byte work is the original plaintext: the sealed blobs carry tag bytes the encryption
    // accounting excluded too.
    let decrypt_pass_work = WorkUnits::new(
        tokens.len() as u64,
        Bytes(tokens.iter().map(|token| token.len() as u64).sum()),
    );
    let longest_token = tokens.iter().map(|token| token.len()).max().unwrap_or(0);

    let key_bytes = [0u8; 32];
    let unbound_key_chacha = UnboundKey::new(&aead::CHACHA20_POLY1305, &key_bytes).unwrap();
    let key_chacha = LessSafeKey::new(unbound_key_chacha);
    let mut encrypted_tokens_chacha: Vec<Vec<u8>> = Vec::new();
    {
        let mut nonce_counter: u64 = 0;
        for token in tokens.iter() {
            let mut in_out = token.to_vec();
            in_out.reserve(aead::CHACHA20_POLY1305.tag_len());
            let nonce = next_ring_nonce(&mut nonce_counter);
            key_chacha
                .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
                .unwrap();
            encrypted_tokens_chacha.push(in_out);
        }
    }

    let unbound_key_aes = UnboundKey::new(&aead::AES_256_GCM, &key_bytes).unwrap();
    let key_aes = LessSafeKey::new(unbound_key_aes);
    let mut encrypted_tokens_aes: Vec<Vec<u8>> = Vec::new();
    {
        let mut nonce_counter: u64 = 0;
        for token in tokens.iter() {
            let mut in_out = token.to_vec();
            in_out.reserve(aead::AES_256_GCM.tag_len());
            let nonce = next_ring_nonce(&mut nonce_counter);
            key_aes
                .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
                .unwrap();
            encrypted_tokens_aes.push(in_out);
        }
    }

    {
        let mut in_out = Vec::with_capacity(
            encrypted_tokens_chacha
                .iter()
                .map(Vec::len)
                .max()
                .unwrap_or(0),
        );
        measure(
            settings,
            "decryption/ring::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, blob) in encrypted_tokens_chacha.iter().enumerate() {
                    in_out.clear();
                    in_out.extend_from_slice(blob);
                    let nonce = ring_nonce_at(index as u64);
                    black_box(expect_ok(key_chacha.open_in_place(
                        nonce,
                        Aad::empty(),
                        &mut in_out,
                    )));
                }
            },
        );
    }

    {
        let mut in_out =
            Vec::with_capacity(encrypted_tokens_aes.iter().map(Vec::len).max().unwrap_or(0));
        measure(
            settings,
            "decryption/ring::aes256gcm",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, blob) in encrypted_tokens_aes.iter().enumerate() {
                    in_out.clear();
                    in_out.extend_from_slice(blob);
                    let nonce = ring_nonce_at(index as u64);
                    black_box(expect_ok(key_aes.open_in_place(
                        nonce,
                        Aad::empty(),
                        &mut in_out,
                    )));
                }
            },
        );
    }

    use openssl::symm::encrypt_aead;

    let cipher_chacha = Cipher::chacha20_poly1305();
    let mut encrypted_tokens_openssl_chacha: Vec<(Vec<u8>, [u8; 16])> = Vec::new();
    {
        let mut nonce_counter: u64 = 0;
        for token in tokens.iter() {
            let iv = next_openssl_iv(&mut nonce_counter);
            let mut tag = [0u8; 16];
            let ciphertext =
                encrypt_aead(cipher_chacha, &key_bytes, Some(&iv), &[], token, &mut tag).unwrap();
            encrypted_tokens_openssl_chacha.push((ciphertext, tag));
        }
    }

    let cipher_aes = Cipher::aes_256_gcm();
    let mut encrypted_tokens_openssl_aes: Vec<(Vec<u8>, [u8; 16])> = Vec::new();
    {
        let mut nonce_counter: u64 = 0;
        for token in tokens.iter() {
            let iv = next_openssl_iv(&mut nonce_counter);
            let mut tag = [0u8; 16];
            let ciphertext =
                encrypt_aead(cipher_aes, &key_bytes, Some(&iv), &[], token, &mut tag).unwrap();
            encrypted_tokens_openssl_aes.push((ciphertext, tag));
        }
    }

    {
        let mut plaintext = vec![0u8; longest_token + cipher_chacha.block_size()];
        measure(
            settings,
            "decryption/openssl::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, (ciphertext, tag)) in encrypted_tokens_openssl_chacha.iter().enumerate()
                {
                    let iv = openssl_iv_at(index as u64);
                    black_box(openssl_open(
                        cipher_chacha,
                        &key_bytes,
                        &iv,
                        ciphertext,
                        &mut plaintext,
                        tag,
                    ));
                }
            },
        );
    }

    {
        let mut plaintext = vec![0u8; longest_token + cipher_aes.block_size()];
        measure(
            settings,
            "decryption/openssl::aes256gcm",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, (ciphertext, tag)) in encrypted_tokens_openssl_aes.iter().enumerate() {
                    let iv = openssl_iv_at(index as u64);
                    black_box(openssl_open(
                        cipher_aes,
                        &key_bytes,
                        &iv,
                        ciphertext,
                        &mut plaintext,
                        tag,
                    ));
                }
            },
        );
    }

    let key_stringzilla_gcm = Aes256GcmKey::new(&key_bytes);
    let encrypted_tokens_stringzilla: Vec<(Vec<u8>, [u8; 16])> = tokens
        .iter()
        .enumerate()
        .map(|(index, token)| {
            let nonce: [u8; AES256_NONCE_LENGTH] = nonce_bytes(index as u64);
            let mut ciphertext = vec![0u8; token.len()];
            let tag = expect_ok(key_stringzilla_gcm.encrypt_into(&nonce, &[], token, &mut ciphertext));
            (ciphertext, tag)
        })
        .collect();

    {
        let mut plaintext = vec![0u8; longest_token];
        measure(
            settings,
            "decryption/stringzilla::Aes256GcmKey::decrypt_into",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, (ciphertext, tag)) in encrypted_tokens_stringzilla.iter().enumerate() {
                    let nonce: [u8; AES256_NONCE_LENGTH] = nonce_bytes(index as u64);
                    expect_ok(key_stringzilla_gcm.decrypt_into(
                        &nonce,
                        &[],
                        ciphertext,
                        &mut plaintext[..ciphertext.len()],
                        tag,
                    ));
                    black_box(&plaintext);
                }
            },
        );
    }

    // Counter mode is its own inverse, so this is the encryption call again, unauthenticated.
    {
        let key = Aes256CtrKey::new(&key_bytes);
        let mut plaintext = vec![0u8; longest_token];
        measure(
            settings,
            "decryption/stringzilla::Aes256CtrKey::xor_into",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, (ciphertext, _)) in encrypted_tokens_stringzilla.iter().enumerate() {
                    let nonce: [u8; AES256_NONCE_LENGTH] = nonce_bytes(index as u64);
                    let plaintext = &mut plaintext[..ciphertext.len()];
                    expect_ok(key.xor_into(&nonce, 0, ciphertext, plaintext));
                    black_box(&plaintext);
                }
            },
        );
    }

    use sodiumoxide::crypto::aead::chacha20poly1305_ietf::{self, Key as SodiumChaCha20Key};

    let key_sodium_chacha = SodiumChaCha20Key([0u8; chacha20poly1305_ietf::KEYBYTES]);
    let mut encrypted_tokens_sodium_chacha: Vec<(Vec<u8>, chacha20poly1305_ietf::Tag)> = Vec::new();
    {
        let mut nonce_counter: u64 = 0;
        for token in tokens.iter() {
            let mut ciphertext = token.to_vec();
            let nonce = next_sodium_chacha20_nonce(&mut nonce_counter);
            let tag = chacha20poly1305_ietf::seal_detached(
                &mut ciphertext,
                None,
                &nonce,
                &key_sodium_chacha,
            );
            encrypted_tokens_sodium_chacha.push((ciphertext, tag));
        }
    }

    {
        let mut in_out = Vec::with_capacity(longest_token);
        measure(
            settings,
            "decryption/libsodium::chacha20poly1305_ietf",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, (ciphertext, tag)) in encrypted_tokens_sodium_chacha.iter().enumerate()
                {
                    in_out.clear();
                    in_out.extend_from_slice(ciphertext);
                    let nonce = sodium_chacha20_nonce_at(index as u64);
                    expect_ok(chacha20poly1305_ietf::open_detached(
                        &mut in_out,
                        None,
                        tag,
                        &nonce,
                        &key_sodium_chacha,
                    ));
                    black_box(&in_out);
                }
            },
        );
    }

    use sodiumoxide::crypto::aead::xchacha20poly1305_ietf::{self, Key as SodiumXChaCha20Key};

    let key_sodium_xchacha = SodiumXChaCha20Key([0u8; xchacha20poly1305_ietf::KEYBYTES]);
    let mut encrypted_tokens_sodium_xchacha: Vec<(Vec<u8>, xchacha20poly1305_ietf::Tag)> =
        Vec::new();
    {
        let mut nonce_counter: u64 = 0;
        for token in tokens.iter() {
            let mut ciphertext = token.to_vec();
            let nonce = next_sodium_xchacha20_nonce(&mut nonce_counter);
            let tag = xchacha20poly1305_ietf::seal_detached(
                &mut ciphertext,
                None,
                &nonce,
                &key_sodium_xchacha,
            );
            encrypted_tokens_sodium_xchacha.push((ciphertext, tag));
        }
    }

    {
        let mut in_out = Vec::with_capacity(longest_token);
        measure(
            settings,
            "decryption/libsodium::xchacha20poly1305_ietf",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, (ciphertext, tag)) in encrypted_tokens_sodium_xchacha.iter().enumerate()
                {
                    in_out.clear();
                    in_out.extend_from_slice(ciphertext);
                    let nonce = sodium_xchacha20_nonce_at(index as u64);
                    expect_ok(xchacha20poly1305_ietf::open_detached(
                        &mut in_out,
                        None,
                        tag,
                        &nonce,
                        &key_sodium_xchacha,
                    ));
                    black_box(&in_out);
                }
            },
        );
    }

    {
        use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305};

        let key = aws_lc_chacha20_key();
        let sealed: Vec<Vec<u8>> = tokens
            .iter()
            .enumerate()
            .map(|(index, token)| {
                let mut in_out = Vec::with_capacity(token.len() + CHACHA20_POLY1305.tag_len());
                in_out.extend_from_slice(token);
                let nonce = aws_lc_nonce_at(index as u64);
                expect_ok(key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out));
                in_out
            })
            .collect();
        let mut in_out = Vec::with_capacity(sealed.iter().map(Vec::len).max().unwrap_or(0));
        measure(
            settings,
            "decryption/aws_lc_rs::chacha20poly1305",
            MeasureSpec::new(Unit::Bytes, decrypt_pass_work),
            || {
                for (index, blob) in sealed.iter().enumerate() {
                    in_out.clear();
                    in_out.extend_from_slice(blob);
                    let nonce = aws_lc_nonce_at(index as u64);
                    black_box(expect_ok(key.open_in_place(nonce, Aad::empty(), &mut in_out)));
                }
            },
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    bench_graviola_decryption(settings, tokens, decrypt_pass_work);

    bench_rustcrypto_decryption::<ChaCha20Poly1305>(
        settings,
        "decryption/rustcrypto::chacha20poly1305",
        tokens,
        decrypt_pass_work,
    );
    bench_rustcrypto_decryption::<XChaCha20Poly1305>(
        settings,
        "decryption/rustcrypto::xchacha20poly1305",
        tokens,
        decrypt_pass_work,
    );
}

fn main() -> ExitCode {
    install_panic_hook();
    print_machine();
    let settings = Settings::read("encryption");
    settings.print();

    sodiumoxide::init().expect("Failed to initialize libsodium");

    let tape = resolve_dataset(&settings).unwrap_nice();
    log_timing_overhead(&settings);

    // Profile key generation and cipher initialization overhead
    println!("# keygen");
    bench_key_generation(&settings);

    // Profile encryption operations
    println!("# encryption");
    bench_encryption(&settings, &tape);

    // Profile decryption operations
    println!("# decryption");
    bench_decryption(&settings, &tape);

    finish()
}
