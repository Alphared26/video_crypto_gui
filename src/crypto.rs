use crate::types::CryptoMode;

const LCG_MULTIPLIER: u64 = 1103515245;
const LCG_INCREMENT: u64 = 12345;
const LCG_MOD_MASK: u64 = 0x7FFF_FFFF;

fn fnv1a_64(data: &[u8]) -> u64 {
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
    pub fn next_byte(&mut self) -> u8 {
        self.state = (self
            .state
            .wrapping_mul(LCG_MULTIPLIER)
            .wrapping_add(LCG_INCREMENT))
            & LCG_MOD_MASK;
        ((self.state >> 16) & 0xFF) as u8
    }

    pub fn current_state(&self) -> u64 {
        self.state
    }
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

        match self.mode {
            CryptoMode::Vigenere => {
                for byte in buf.iter_mut() {
                    let k = self.key[self.global_byte_offset % key_len];
                    *byte = if encrypt {
                        byte.wrapping_add(k)
                    } else {
                        byte.wrapping_sub(k)
                    };
                    self.global_byte_offset = self.global_byte_offset.wrapping_add(1);
                }
            }
            CryptoMode::StreamXor => {
                for byte in buf.iter_mut() {
                    *byte ^= self.prng.next_byte();
                }
            }
            CryptoMode::SuperEncryption => {
                if encrypt {
                    for byte in buf.iter_mut() {
                        let k = self.key[self.global_byte_offset % key_len];
                        let step1 = byte.wrapping_add(k);
                        *byte = step1 ^ self.prng.next_byte();
                        self.global_byte_offset = self.global_byte_offset.wrapping_add(1);
                    }
                } else {
                    for byte in buf.iter_mut() {
                        let k = self.key[self.global_byte_offset % key_len];
                        let step1 = *byte ^ self.prng.next_byte();
                        *byte = step1.wrapping_sub(k);
                        self.global_byte_offset = self.global_byte_offset.wrapping_add(1);
                    }
                }
            }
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
}
