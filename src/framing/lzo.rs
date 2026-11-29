use crate::error::{Error, Result};

const LZO_MAX_OFFSET_M2: usize = 0x0800;
const LZO_MAX_OFFSET_M3: usize = 0x4000;
const LZO_MAX_OFFSET_M4: usize = 0xbfff;
const LZO_MAX_LENGTH_M2: usize = 8;
const LZO_MAX_LENGTH_M4: usize = 9;
const LZO_MARKER_M3: u8 = 32;
const LZO_MARKER_M4: u8 = 16;
const LZO_DICT_BITS: usize = 14;
const LZO_DICT_MASK: usize = (1 << LZO_DICT_BITS) - 1;
const LZO_DICT_HIGH: usize = (LZO_DICT_MASK >> 1) + 1;

/// Compresses `input` into a standard LZO1X-1 block (1:1 port of `compressLZOBlock` in `lzo_compress.go`).
pub fn compress_lzo_block(input: &[u8]) -> Vec<u8> {
    let input_length = input.len();
    let mut literal_tail_size = input_length;
    let mut output = Vec::new();
    if input_length > LZO_MAX_LENGTH_M2 + 5 {
        let (core_out, tail) = compress_lzo_block_core(input);
        output = core_out;
        literal_tail_size = tail;
    }
    if literal_tail_size > 0 {
        let literal_start = input_length - literal_tail_size;
        append_lzo_literal(&mut output, &input[literal_start..]);
    }
    output.extend_from_slice(&[LZO_MARKER_M4 | 1, 0, 0]);
    output
}

fn compress_lzo_block_core(input: &[u8]) -> (Vec<u8>, usize) {
    let input_length = input.len();
    let input_limit = input_length - LZO_MAX_LENGTH_M2 - 5;
    let mut dictionary = vec![0usize; 1 << LZO_DICT_BITS];
    let mut output = Vec::with_capacity(input_length / 2 + 16);
    let mut literal_start = 0usize;
    let mut input_position = 4usize;

    loop {
        let mut key = u32::from(input[input_position + 3]);
        key = (key << 6) ^ u32::from(input[input_position + 2]);
        key = (key << 5) ^ u32::from(input[input_position + 1]);
        key = (key << 5) ^ u32::from(input[input_position]);
        let mut dictionary_index = ((key.wrapping_mul(0x21) >> 5) as usize) & LZO_DICT_MASK;
        let mut matched = false;

        for attempt in 0..2 {
            if let Some((mut match_position, mut match_offset)) =
                find_lzo_candidate(&dictionary, input, input_position, dictionary_index)
                && input[match_position] == input[input_position]
                && input[match_position + 1] == input[input_position + 1]
                && input[match_position + 2] == input[input_position + 2]
            {
                dictionary[dictionary_index] = input_position + 1;
                if input_position != literal_start {
                    append_lzo_literal(&mut output, &input[literal_start..input_position]);
                    literal_start = input_position;
                }

                input_position += 3;
                let mut match_length = 3usize;
                while match_length < 9 {
                    input_position += 1;
                    if input[match_position + match_length] != input[input_position - 1] {
                        break;
                    }
                    match_length += 1;
                }

                if match_length < 9 {
                    input_position -= 1;
                    match_length = input_position - literal_start;
                    if match_offset <= LZO_MAX_OFFSET_M2 {
                        match_offset -= 1;
                        output.push((((match_length - 1) << 5) | ((match_offset & 7) << 2)) as u8);
                        output.push((match_offset >> 3) as u8);
                    } else if match_offset <= LZO_MAX_OFFSET_M3 {
                        match_offset -= 1;
                        output.push(LZO_MARKER_M3 | ((match_length - 2) as u8));
                        output.push(((match_offset & 63) << 2) as u8);
                        output.push((match_offset >> 6) as u8);
                    } else {
                        match_offset -= 0x4000;
                        output.push(
                            LZO_MARKER_M4
                                | (((match_offset & 0x4000) >> 11) as u8)
                                | ((match_length - 2) as u8),
                        );
                        output.push(((match_offset & 63) << 2) as u8);
                        output.push((match_offset >> 6) as u8);
                    }
                } else {
                    match_position += LZO_MAX_LENGTH_M2 + 1;
                    while input_position < input_length
                        && input[match_position] == input[input_position]
                    {
                        match_position += 1;
                        input_position += 1;
                    }
                    match_length = input_position - literal_start;
                    if match_offset <= LZO_MAX_OFFSET_M3 {
                        match_offset -= 1;
                        if match_length <= 33 {
                            output.push(LZO_MARKER_M3 | ((match_length - 2) as u8));
                        } else {
                            output.push(LZO_MARKER_M3);
                            append_lzo_multiple(&mut output, match_length - 33);
                        }
                    } else {
                        match_offset -= 0x4000;
                        let hi_bit = ((match_offset & 0x4000) >> 11) as u8;
                        if match_length <= LZO_MAX_LENGTH_M4 {
                            output.push(LZO_MARKER_M4 | hi_bit | ((match_length - 2) as u8));
                        } else {
                            output.push(LZO_MARKER_M4 | hi_bit);
                            append_lzo_multiple(&mut output, match_length - LZO_MAX_LENGTH_M4);
                        }
                    }
                    output.push(((match_offset & 63) << 2) as u8);
                    output.push((match_offset >> 6) as u8);
                }

                literal_start = input_position;
                matched = true;
                break;
            }
            if attempt == 0 {
                dictionary_index =
                    (dictionary_index & (LZO_DICT_MASK & 0x7ff)) ^ (LZO_DICT_HIGH | 0x1f);
            }
        }

        if matched {
            if input_position >= input_limit {
                break;
            }
            continue;
        }
        dictionary[dictionary_index] = input_position + 1;
        input_position += 1 + ((input_position - literal_start) >> 5);
        if input_position >= input_limit {
            break;
        }
    }

    (output, input_length - literal_start)
}

fn find_lzo_candidate(
    dictionary: &[usize],
    input: &[u8],
    input_position: usize,
    dictionary_index: usize,
) -> Option<(usize, usize)> {
    let raw = dictionary[dictionary_index];
    if raw == 0 {
        return None;
    }
    let match_position = raw - 1;
    if input_position <= match_position || input_position - match_position > LZO_MAX_OFFSET_M4 {
        return None;
    }
    let match_offset = input_position - match_position;
    if match_offset <= LZO_MAX_OFFSET_M2 || input[match_position + 3] == input[input_position + 3] {
        return Some((match_position, match_offset));
    }
    None
}

fn append_lzo_literal(output: &mut Vec<u8>, literal: &[u8]) {
    let literal_count = literal.len();
    if literal_count == 0 {
        return;
    }
    if output.is_empty() && literal_count <= 238 {
        output.push((17 + literal_count) as u8);
    } else if literal_count <= 3 {
        let idx = output.len() - 2;
        output[idx] |= literal_count as u8;
    } else if literal_count <= 18 {
        output.push((literal_count - 3) as u8);
    } else {
        output.push(0);
        append_lzo_multiple(output, literal_count - 18);
    }
    output.extend_from_slice(literal);
}

fn append_lzo_multiple(output: &mut Vec<u8>, mut value: usize) {
    while value > 255 {
        output.push(0);
        value -= 255;
    }
    output.push(value as u8);
}

/// Safe, bounds-checked LZO1X-1 decompressor enforcing `max_out` and strict EOF consumption.
pub fn decompress_lzo_block(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if input.len() < 3 {
        return Err(Error::msg("lzo: input overrun"));
    }
    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(max_out));
    let mut src_idx = 0usize;
    let mut cur_state = 0usize;

    // Initial byte encoding (> 17 copies 1..=238 leading literals)
    if input[0] >= 18 {
        let length = (input[0] as usize) - 17;
        src_idx = 1;
        if src_idx + length > input.len() {
            return Err(Error::msg("lzo: input overrun"));
        }
        if length > max_out {
            return Err(Error::msg("lzo: output overrun"));
        }
        out.extend_from_slice(&input[src_idx..src_idx + length]);
        src_idx += length;
        cur_state = length.min(4);
    }

    loop {
        if src_idx >= input.len() {
            return Err(Error::msg("lzo: input overrun"));
        }
        let inst = input[src_idx];
        src_idx += 1;

        let (dist, lb_len, next_state) = if (inst & 0xC0) != 0 {
            // M2: 3..=8 bytes within 2 KiB
            if src_idx >= input.len() {
                return Err(Error::msg("lzo: input overrun"));
            }
            let h = input[src_idx] as usize;
            src_idx += 1;
            let dist = (h << 3) + (((inst >> 2) & 0x7) as usize) + 1;
            let lb_len = ((inst >> 5) as usize) + 1;
            let next_state = (inst & 0x3) as usize;
            (dist, lb_len, next_state)
        } else if (inst & LZO_MARKER_M3) != 0 {
            // M3: >= 3 bytes within 16 KiB
            let mut lb_len = ((inst & 0x1f) as usize) + 2;
            if lb_len == 2 {
                let extra = count_zero_bytes(input, &mut src_idx, 31)?;
                lb_len = lb_len
                    .checked_add(extra)
                    .ok_or_else(|| Error::msg("lzo: length overflow"))?;
            }
            if src_idx + 2 > input.len() {
                return Err(Error::msg("lzo: input overrun"));
            }
            let val = u16::from_le_bytes([input[src_idx], input[src_idx + 1]]) as usize;
            src_idx += 2;
            let dist = (val >> 2) + 1;
            let next_state = val & 0x3;
            (dist, lb_len, next_state)
        } else if (inst & LZO_MARKER_M4) != 0 {
            // M4: >= 3 bytes within 16..48 KiB, or EOF marker (0x11 0x00 0x00)
            let mut lb_len = ((inst & 0x7) as usize) + 2;
            if lb_len == 2 {
                let extra = count_zero_bytes(input, &mut src_idx, 7)?;
                lb_len = lb_len
                    .checked_add(extra)
                    .ok_or_else(|| Error::msg("lzo: length overflow"))?;
            }
            if src_idx + 2 > input.len() {
                return Err(Error::msg("lzo: input overrun"));
            }
            let val = u16::from_le_bytes([input[src_idx], input[src_idx + 1]]) as usize;
            src_idx += 2;
            let dist_offset = (((inst & 0x8) as usize) << 11) + (val >> 2);
            let next_state = val & 0x3;
            if dist_offset == 0 {
                if lb_len != 3 {
                    return Err(Error::msg("lzo: invalid eof marker"));
                }
                if src_idx != input.len() {
                    return Err(Error::msg("lzo: input not fully consumed"));
                }
                return Ok(out);
            }
            (dist_offset + 16384, lb_len, next_state)
        } else if cur_state == 0 {
            // M1 long literal run (>= 4 bytes)
            let mut length = (inst as usize) + 3;
            if length == 3 {
                let extra = count_zero_bytes(input, &mut src_idx, 15)?;
                length = length
                    .checked_add(extra)
                    .ok_or_else(|| Error::msg("lzo: length overflow"))?;
            }
            if src_idx
                .checked_add(length)
                .is_none_or(|end| end > input.len())
            {
                return Err(Error::msg("lzo: input overrun"));
            }
            if out
                .len()
                .checked_add(length)
                .is_none_or(|end| end > max_out)
            {
                return Err(Error::msg("lzo: output overrun"));
            }
            out.extend_from_slice(&input[src_idx..src_idx + length]);
            src_idx += length;
            cur_state = 4;
            continue;
        } else if cur_state != 4 {
            // M1 short 2-byte copy within 1 KiB
            if src_idx >= input.len() {
                return Err(Error::msg("lzo: input overrun"));
            }
            let h = input[src_idx] as usize;
            src_idx += 1;
            let next_state = (inst & 0x3) as usize;
            let dist = ((inst >> 2) as usize) + (h << 2) + 1;
            (dist, 2, next_state)
        } else {
            // M1 3-byte copy within 2..3 KiB (cur_state == 4)
            if src_idx >= input.len() {
                return Err(Error::msg("lzo: input overrun"));
            }
            let h = input[src_idx] as usize;
            src_idx += 1;
            let next_state = (inst & 0x3) as usize;
            let dist = ((inst >> 2) as usize) + (h << 2) + 2049;
            (dist, 3, next_state)
        };

        if dist == 0 || dist > out.len() {
            return Err(Error::msg("lzo: lookbehind overrun"));
        }
        if src_idx + next_state > input.len() {
            return Err(Error::msg("lzo: input overrun"));
        }
        let added = lb_len
            .checked_add(next_state)
            .ok_or_else(|| Error::msg("lzo: output overrun"))?;
        if out.len().checked_add(added).is_none_or(|end| end > max_out) {
            return Err(Error::msg("lzo: output overrun"));
        }

        let lb_start = out.len() - dist;
        for i in 0..lb_len {
            let b = out[lb_start + i];
            out.push(b);
        }
        if next_state > 0 {
            out.extend_from_slice(&input[src_idx..src_idx + next_state]);
            src_idx += next_state;
        }
        cur_state = next_state;
    }
}

fn count_zero_bytes(input: &[u8], src_idx: &mut usize, factor: usize) -> Result<usize> {
    let start = *src_idx;
    while *src_idx < input.len() && input[*src_idx] == 0 {
        *src_idx += 1;
    }
    if *src_idx >= input.len() {
        return Err(Error::msg("lzo: input overrun"));
    }
    let zero_count = *src_idx - start;
    let tail_byte = input[*src_idx] as usize;
    *src_idx += 1;
    zero_count
        .checked_mul(255)
        .and_then(|v| v.checked_add(factor))
        .and_then(|v| v.checked_add(tail_byte))
        .ok_or_else(|| Error::msg("lzo: length overflow"))
}
