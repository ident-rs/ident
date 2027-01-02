//! Pure safe RFC 1321 MD5 and RFC 2104 HMAC-MD5.
//!
//! Used strictly for RFC 2865 RADIUS authenticators, PAP `User-Password`
//! hiding/unhiding, and RFC 2869 `Message-Authenticator` interoperability.
//! Never used for password storage or general integrity checks.

use zeroize::{Zeroize, Zeroizing};

const INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

const K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

pub(crate) struct Md5 {
    state: [u32; 4],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Drop for Md5 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
        self.block_len = 0;
        self.total_len = 0;
    }
}

impl Md5 {
    pub(crate) const fn new() -> Self {
        Self {
            state: INIT,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        self.total_len = self
            .total_len
            .wrapping_add(u64::try_from(input.len()).unwrap_or(0));

        if self.block_len > 0 {
            let need = 64usize.saturating_sub(self.block_len);
            if let Some(dst) = self.block.get_mut(self.block_len..) {
                let take = need.min(input.len());
                if let (Some(dst_slice), Some((head, tail))) =
                    (dst.get_mut(..take), input.split_at_checked(take))
                {
                    dst_slice.copy_from_slice(head);
                    self.block_len = self.block_len.saturating_add(take);
                    input = tail;
                }
            }
            if self.block_len == 64 {
                compress(&mut self.state, &self.block);
                self.block.zeroize();
                self.block_len = 0;
            }
        }

        let (chunks, rem) = input.as_chunks::<64>();
        for chunk in chunks {
            compress(&mut self.state, chunk);
        }

        if !rem.is_empty()
            && let Some(dst) = self.block.get_mut(..rem.len())
        {
            dst.copy_from_slice(rem);
            self.block_len = rem.len();
        }
    }

    pub(crate) fn finalize(mut self) -> Zeroizing<[u8; 16]> {
        let bit_len = self.total_len.wrapping_mul(8);

        if let Some(slot) = self.block.get_mut(self.block_len) {
            *slot = 0x80;
            self.block_len = self.block_len.saturating_add(1);
        }

        if self.block_len > 56 {
            if let Some(rest) = self.block.get_mut(self.block_len..) {
                rest.fill(0);
            }
            compress(&mut self.state, &self.block);
            self.block.zeroize();
            self.block_len = 0;
        }

        if let Some(rest) = self.block.get_mut(self.block_len..56) {
            rest.fill(0);
        }
        if let Some(len_slot) = self.block.get_mut(56..64) {
            len_slot.copy_from_slice(&bit_len.to_le_bytes());
        }
        compress(&mut self.state, &self.block);

        let mut out = Zeroizing::new([0u8; 16]);
        let (out_chunks, _) = out.as_chunks_mut::<4>();
        for (word, slot) in self.state.iter().zip(out_chunks.iter_mut()) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = Zeroizing::new([0u32; 16]);
    let (block_chunks, _) = block.as_chunks::<4>();
    for (word, chunk) in m.iter_mut().zip(block_chunks.iter()) {
        *word = u32::from_le_bytes(*chunk);
    }

    let [mut a, mut b, mut c, mut d] = *state;

    for (i, (k, s)) in K.iter().zip(S.iter()).enumerate() {
        let (f, g) = match i {
            0..=15 => ((b & c) | ((!b) & d), i),
            16..=31 => (
                (d & b) | ((!d) & c),
                (5usize.wrapping_mul(i).wrapping_add(1)) % 16,
            ),
            32..=47 => (b ^ c ^ d, (3usize.wrapping_mul(i).wrapping_add(5)) % 16),
            _ => (c ^ (b | (!d)), (7usize.wrapping_mul(i)) % 16),
        };
        let word = m.get(g).copied().unwrap_or(0);
        let temp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(*k)
                .wrapping_add(word)
                .rotate_left(*s),
        );
        a = temp;
    }

    let [s0, s1, s2, s3] = state;
    *s0 = s0.wrapping_add(a);
    *s1 = s1.wrapping_add(b);
    *s2 = s2.wrapping_add(c);
    *s3 = s3.wrapping_add(d);
}

pub(crate) fn digest_parts(parts: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let mut h = Md5::new();
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

/// RFC 2104 HMAC-MD5 over `parts` (used only for RFC 2869 `Message-Authenticator`).
pub(crate) fn hmac_md5_parts(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = digest_parts(&[key]);
        if let Some(dst) = k_block.get_mut(..16) {
            dst.copy_from_slice(&*hashed);
        }
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for ((ip, op), kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_block.iter()) {
        *ip ^= *kb;
        *op ^= *kb;
    }

    let mut inner = Md5::new();
    inner.update(&*ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Md5::new();
    outer.update(&*opad);
    outer.update(&*inner_hash);
    outer.finalize()
}

#[cfg(test)]
mod tests {
    use super::{digest_parts, hmac_md5_parts};

    fn hex16(bytes: &[u8; 16]) -> String {
        let mut out = String::with_capacity(32);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    // RFC 1321 appendix A.5
    #[test]
    fn rfc1321_appendix_a5_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, want) in vectors {
            let got = digest_parts(&[input.as_bytes()]);
            assert_eq!(hex16(&got), want, "input={input}");
        }
    }

    #[test]
    fn streaming_matches_single_shot() {
        let msg = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let (a, b) = msg.split_at(17);
        let (b, c) = b.split_at(29);
        assert_eq!(*digest_parts(&[a, b, c]), *digest_parts(&[msg]));
    }

    // RFC 2202 test cases 1 and 2
    #[test]
    fn rfc2202_hmac_md5_vectors() {
        let k1 = [0x0bu8; 16];
        assert_eq!(
            hex16(&hmac_md5_parts(&k1, &[b"Hi There"])),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex16(&hmac_md5_parts(b"Jefe", &[b"what do ya want for nothing?"])),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        // Key longer than block size (64 bytes)
        let k6 = [0xaau8; 80];
        assert_eq!(
            hex16(&hmac_md5_parts(
                &k6,
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );
    }
}
