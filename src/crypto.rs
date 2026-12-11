use crate::types::{ByteTransformTrace, CryptoMode};

const LCG_MULTIPLIER: u64 = 1103515245;
const LCG_INCREMENT: u64 = 12345;
const LCG_MOD_MASK: u64 = 0x7FFF_FFFF;

pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub struct LcgPrng {
    state: u64,
}

impl LcgPrng {
    pub fn from_key(key: &[u8]) -> Self {
        Self {
            state: fnv1a_64(key),
        }
    }

    #[inline]
    pub fn step_with_states(&mut self) -> (u64, u64, u8) {
        let before = self.state;
        self.state = (self
            .state
            .wrapping_mul(LCG_MULTIPLIER)
            .wrapping_add(LCG_INCREMENT))
            & LCG_MOD_MASK;
        let out = ((self.state >> 16) & 0xFF) as u8;
        (before, self.state, out)
    }

    pub fn current_state(&self) -> u64 {
        self.state
    }
}

#[inline]
fn transform_byte(
    mode: CryptoMode,
    input: u8,
    key_byte: u8,
    prng: &mut LcgPrng,
    encrypt: bool,
) -> (u8, u64, u64, u8, u8) {
    match mode {
        CryptoMode::Vigenere => {
            let out = if encrypt {
                input.wrapping_add(key_byte)
            } else {
                input.wrapping_sub(key_byte)
            };
            let state = prng.current_state();
            (out, state, state, 0, out)
        }
        CryptoMode::StreamXor => {
            let (before, after, ks) = prng.step_with_states();
            let out = input ^ ks;
            (out, before, after, ks, out)
        }
        CryptoMode::SuperEncryption => {
            if encrypt {
                let stage1 = input.wrapping_add(key_byte);
                let (before, after, ks) = prng.step_with_states();
                let out = stage1 ^ ks;
                (stage1, before, after, ks, out)
            } else {
                let (before, after, ks) = prng.step_with_states();
                let stage1 = input ^ ks;
                let out = stage1.wrapping_sub(key_byte);
                (stage1, before, after, ks, out)
            }
        }
    }
}

/// Computes step-by-step byte transformation details for a small header sample without mutating the streaming engine.
pub fn trace_sample_bytes(
    mode: CryptoMode,
    key: &str,
    sample: &[u8],
    encrypt: bool,
) -> (u64, Vec<ByteTransformTrace>) {
    let key_bytes = key.as_bytes();
    let mut prng = LcgPrng::from_key(key_bytes);
    let seed = prng.current_state();
    if key_bytes.is_empty() {
        return (seed, Vec::new());
    }

    let mut traces = Vec::with_capacity(sample.len());
    for (idx, &input_byte) in sample.iter().enumerate() {
        let key_byte = key_bytes[idx % key_bytes.len()];
        let (after_stage1, lcg_state_before, lcg_state_after, xor_keystream_byte, output_byte) =
            transform_byte(mode, input_byte, key_byte, &mut prng, encrypt);
        traces.push(ByteTransformTrace {
            index: idx,
            input_byte,
            vigenere_key_byte: key_byte,
            after_stage1,
            lcg_state_before,
            lcg_state_after,
            xor_keystream_byte,
            output_byte,
        });
    }
    (seed, traces)
}

/// Stateful stream processor preserving key cursor and PRNG state across 1 MB chunks.
pub struct CryptoEngine {
    mode: CryptoMode,
    key: Vec<u8>,
    global_byte_offset: usize,
    prng: LcgPrng,
}

impl CryptoEngine {
    pub fn new(mode: CryptoMode, key: &str) -> Self {
        let key_bytes = key.as_bytes().to_vec();
        let prng = LcgPrng::from_key(&key_bytes);
        Self {
            mode,
            key: key_bytes,
            global_byte_offset: 0,
            prng,
        }
    }

    pub fn initial_seed(&self) -> u64 {
        self.prng.current_state()
    }

    pub fn process_chunk(&mut self, buf: &mut [u8], encrypt: bool) {
        let key_len = self.key.len();
        if key_len == 0 {
            return;
        }

        for byte in buf.iter_mut() {
            let k = self.key[self.global_byte_offset % key_len];
            let (_, _, _, _, out) = transform_byte(self.mode, *byte, k, &mut self.prng, encrypt);
            *byte = out;
            self.global_byte_offset = self.global_byte_offset.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip_multi_chunk(mode: CryptoMode) {
        // 2.5 MB payload spans 3 chunks when split at 1 MB boundaries.
        let total_len = 2 * 1024 * 1024 + 512 * 1024 + 37;
        let original: Vec<u8> = (0..total_len)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let key = "KunciRahasiaVideo2026!";

        let mut encrypted = original.clone();
        let mut enc_engine = CryptoEngine::new(mode, key);
        for chunk in encrypted.chunks_mut(1024 * 1024) {
            enc_engine.process_chunk(chunk, true);
        }
        assert_ne!(encrypted, original, "Ciphertext must differ from plaintext");

        let mut decrypted = encrypted;
        let mut dec_engine = CryptoEngine::new(mode, key);
        for chunk in decrypted.chunks_mut(1024 * 1024) {
            dec_engine.process_chunk(chunk, false);
        }
        assert_eq!(
            decrypted, original,
            "Decrypted bytes must match original across chunks"
        );
    }

    #[test]
    fn vigenere_multi_chunk_round_trip() {
        round_trip_multi_chunk(CryptoMode::Vigenere);
    }

    #[test]
    fn stream_xor_multi_chunk_round_trip() {
        round_trip_multi_chunk(CryptoMode::StreamXor);
    }

    #[test]
    fn super_encryption_multi_chunk_round_trip() {
        round_trip_multi_chunk(CryptoMode::SuperEncryption);
    }

    #[test]
    fn trace_sample_bytes_matches_crypto_engine_output() {
        let sample = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        let key = "DosenDemo2026";

        for mode in [
            CryptoMode::Vigenere,
            CryptoMode::StreamXor,
            CryptoMode::SuperEncryption,
        ] {
            let (seed, enc_traces) = trace_sample_bytes(mode, key, &sample, true);
            let mut enc_buf = sample;
            let mut enc_engine = CryptoEngine::new(mode, key);
            assert_eq!(seed, enc_engine.initial_seed());
            enc_engine.process_chunk(&mut enc_buf, true);

            let traced_enc: Vec<u8> = enc_traces.iter().map(|t| t.output_byte).collect();
            assert_eq!(traced_enc, enc_buf);

            let (_, dec_traces) = trace_sample_bytes(mode, key, &enc_buf, false);
            let mut dec_buf = enc_buf;
            let mut dec_engine = CryptoEngine::new(mode, key);
            dec_engine.process_chunk(&mut dec_buf, false);

            let traced_dec: Vec<u8> = dec_traces.iter().map(|t| t.output_byte).collect();
            assert_eq!(traced_dec, dec_buf);
            assert_eq!(dec_buf, sample);
        }
    }
}
