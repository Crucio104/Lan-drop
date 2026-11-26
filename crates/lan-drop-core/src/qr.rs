//! Pure-Rust QR Code (Versions 1..8, ECC Level L, Byte mode) SVG generator.

const GF_EXP: [u8; 512] = {
    let mut exp = [0u8; 512];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    exp
};

const GF_LOG: [u8; 256] = {
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    log
};

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[(GF_LOG[a as usize] as usize) + (GF_LOG[b as usize] as usize)]
    }
}

fn rs_generator_poly(deg: usize) -> Vec<u8> {
    let mut g = vec![1u8];
    for i in 0..deg {
        let factor = [1u8, GF_EXP[i]];
        let mut next = vec![0u8; g.len() + 1];
        for (j, &a) in g.iter().enumerate() {
            for (k, &b) in factor.iter().enumerate() {
                next[j + k] ^= gf_mul(a, b);
            }
        }
        g = next;
    }
    g
}

fn rs_encode(data: &[u8], ecc_len: usize) -> Vec<u8> {
    let gen = rs_generator_poly(ecc_len);
    let mut res = vec![0u8; ecc_len];
    for &b in data {
        let factor = b ^ res[0];
        res.rotate_left(1);
        res[ecc_len - 1] = 0;
        for (j, &g) in gen[1..].iter().enumerate() {
            res[j] ^= gf_mul(g, factor);
        }
    }
    res
}

struct VersionSpec {
    version: usize,
    total_data_cw: usize,
    ecc_per_block: usize,
    blocks: usize,
    align_pos: &'static [usize],
}

// Level L specs for Versions 1..9
const SPECS: &[VersionSpec] = &[
    VersionSpec { version: 1, total_data_cw: 19, ecc_per_block: 7, blocks: 1, align_pos: &[] },
    VersionSpec { version: 2, total_data_cw: 34, ecc_per_block: 10, blocks: 1, align_pos: &[6, 18] },
    VersionSpec { version: 3, total_data_cw: 55, ecc_per_block: 15, blocks: 1, align_pos: &[6, 22] },
    VersionSpec { version: 4, total_data_cw: 80, ecc_per_block: 20, blocks: 1, align_pos: &[6, 26] },
    VersionSpec { version: 5, total_data_cw: 108, ecc_per_block: 26, blocks: 1, align_pos: &[6, 30] },
    VersionSpec { version: 6, total_data_cw: 136, ecc_per_block: 18, blocks: 2, align_pos: &[6, 34] },
    VersionSpec { version: 7, total_data_cw: 156, ecc_per_block: 20, blocks: 2, align_pos: &[6, 22, 38] },
    VersionSpec { version: 8, total_data_cw: 194, ecc_per_block: 24, blocks: 2, align_pos: &[6, 24, 42] },
    VersionSpec { version: 9, total_data_cw: 232, ecc_per_block: 30, blocks: 2, align_pos: &[6, 26, 46] },
];

pub fn encode_qr_svg(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let spec = SPECS
        .iter()
        .find(|s| bytes.len() + 3 <= s.total_data_cw)?;

    let size = spec.version * 4 + 17;
    let mut modules = vec![vec![false; size]; size];
    let mut is_func = vec![vec![false; size]; size];

    let set_func = |r: usize, c: usize, val: bool, m: &mut [Vec<bool>], f: &mut [Vec<bool>]| {
        m[r][c] = val;
        f[r][c] = true;
    };

    // Finder patterns + separators
    for &(fr, fc) in &[(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
        for dr in 0..7 {
            for dc in 0..7 {
                let border = dr == 0 || dr == 6 || dc == 0 || dc == 6;
                let inner = (2..=4).contains(&dr) && (2..=4).contains(&dc);
                set_func(fr + dr, fc + dc, border || inner, &mut modules, &mut is_func);
            }
        }
    }
    for i in 0..8 {
        set_func(7, i, false, &mut modules, &mut is_func);
        set_func(i, 7, false, &mut modules, &mut is_func);
        set_func(7, size - 1 - i, false, &mut modules, &mut is_func);
        set_func(i, size - 8, false, &mut modules, &mut is_func);
        set_func(size - 8, i, false, &mut modules, &mut is_func);
        set_func(size - 1 - i, 7, false, &mut modules, &mut is_func);
    }

    // Timing patterns
    for i in 8..(size - 8) {
        let v = i % 2 == 0;
        set_func(6, i, v, &mut modules, &mut is_func);
        set_func(i, 6, v, &mut modules, &mut is_func);
    }

    // Alignment patterns
    for &ar in spec.align_pos {
        for &ac in spec.align_pos {
            if (ar == 6 && ac == 6)
                || (ar == 6 && ac == size - 7)
                || (ar == size - 7 && ac == 6)
            {
                continue;
            }
            for dr in 0..5 {
                for dc in 0..5 {
                    let v = dr == 0 || dr == 4 || dc == 0 || dc == 4 || (dr == 2 && dc == 2);
                    set_func(ar - 2 + dr, ac - 2 + dc, v, &mut modules, &mut is_func);
                }
            }
        }
    }

    // Reserve format info + dark module
    set_func(size - 8, 8, true, &mut modules, &mut is_func);
    for i in 0..9 {
        if i != 6 {
            is_func[8][i] = true;
            is_func[i][8] = true;
        }
    }
    for i in 0..8 {
        is_func[8][size - 1 - i] = true;
        if i < 7 {
            is_func[size - 1 - i][8] = true;
        }
    }
    if spec.version >= 7 {
        for i in 0..6 {
            for j in 0..3 {
                is_func[i][size - 11 + j] = true;
                is_func[size - 11 + j][i] = true;
            }
        }
    }

    // Build bit stream (Byte mode: 0100, 8-bit length)
    let mut bits = Vec::with_capacity(spec.total_data_cw * 8);
    let push_bits = |val: usize, len: usize, out: &mut Vec<bool>| {
        for i in (0..len).rev() {
            out.push(((val >> i) & 1) != 0);
        }
    };
    push_bits(0b0100, 4, &mut bits);
    push_bits(bytes.len(), 8, &mut bits);
    for &b in bytes {
        push_bits(b as usize, 8, &mut bits);
    }
    let cap_bits = spec.total_data_cw * 8;
    let term = (cap_bits - bits.len()).min(4);
    push_bits(0, term, &mut bits);
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut pad_idx = 0;
    while bits.len() < cap_bits {
        push_bits(if pad_idx % 2 == 0 { 0xEC } else { 0x11 }, 8, &mut bits);
        pad_idx += 1;
    }

    let mut data_cw = Vec::with_capacity(spec.total_data_cw);
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &b) in chunk.iter().enumerate() {
            if b {
                byte |= 1 << (7 - i);
            }
        }
        data_cw.push(byte);
    }

    // Split into blocks + ECC
    let block_len = spec.total_data_cw / spec.blocks;
    let mut data_blocks = Vec::new();
    let mut ecc_blocks = Vec::new();
    for i in 0..spec.blocks {
        let slice = &data_cw[i * block_len..(i + 1) * block_len];
        data_blocks.push(slice.to_vec());
        ecc_blocks.push(rs_encode(slice, spec.ecc_per_block));
    }

    let mut final_cw = Vec::new();
    for i in 0..block_len {
        for b in &data_blocks {
            final_cw.push(b[i]);
        }
    }
    for i in 0..spec.ecc_per_block {
        for e in &ecc_blocks {
            final_cw.push(e[i]);
        }
    }

    // Place data bits (mask 0: (r + c) % 2 == 0)
    let mut bit_idx = 0;
    let total_bits = final_cw.len() * 8;
    let mut col: isize = (size as isize) - 1;
    let mut upward = true;
    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            for dc in 0..2 {
                let c = (col - dc) as usize;
                if !is_func[r][c] {
                    let bit = if bit_idx < total_bits {
                        let cw = final_cw[bit_idx / 8];
                        ((cw >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    bit_idx += 1;
                    let mask = (r + c) % 2 == 0;
                    modules[r][c] = bit ^ mask;
                }
            }
        }
        upward = !upward;
        col -= 2;
    }

    // Format info for ECC Level L (01) + Mask 0 (000) -> 01000 -> BCH + XOR 0x5412 = 0x77C4
    // Bit 14 (MSB) goes to (8,0) and (size-1,8); Bit 0 (LSB) goes to (0,8) and (8,size-1).
    let fmt: u16 = 0x77C4;
    for i in 0..6 {
        let bit = ((fmt >> (14 - i)) & 1) != 0;
        modules[8][i] = bit;
        modules[size - 1 - i][8] = bit;
    }
    modules[8][7] = ((fmt >> 8) & 1) != 0;
    modules[size - 7][8] = ((fmt >> 8) & 1) != 0;
    modules[8][8] = ((fmt >> 7) & 1) != 0;
    modules[8][size - 8] = ((fmt >> 7) & 1) != 0;
    modules[7][8] = ((fmt >> 6) & 1) != 0;
    modules[8][size - 7] = ((fmt >> 6) & 1) != 0;
    for i in 9..15 {
        let bit = ((fmt >> (14 - i)) & 1) != 0;
        modules[14 - i][8] = bit;
        modules[8][size - 15 + i] = bit;
    }

    // Version info for Versions 7..9 (18-bit Golay BCH)
    if spec.version >= 7 {
        const VERSION_BITS: [u32; 3] = [0x07C94, 0x085BC, 0x09A99];
        let vbits = VERSION_BITS[spec.version - 7];
        for i in 0..18 {
            let bit = ((vbits >> i) & 1) != 0;
            let r = i / 3;
            let c = size - 11 + (i % 3);
            modules[r][c] = bit;
            modules[c][r] = bit;
        }
    }

    // Render crisp SVG with quiet zone 2
    let q = 2;
    let full = size + q * 2;
    let mut path_d = String::new();
    for (r, row) in modules.iter().enumerate() {
        for (c, &dark) in row.iter().enumerate() {
            if dark {
                path_d.push_str(&format!("M{},{}h1v1h-1z", c + q, r + q));
            }
        }
    }
    Some(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {full} {full}\" shape-rendering=\"crispEdges\"><rect width=\"{full}\" height=\"{full}\" fill=\"#ffffff\"/><path d=\"{path_d}\" fill=\"#090b10\"/></svg>"
    ))
}
