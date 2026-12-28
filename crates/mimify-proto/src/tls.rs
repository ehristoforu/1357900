use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHello {
    pub record_range: Range<usize>,
    pub payload_range: Range<usize>,
    pub handshake_range: Range<usize>,
    pub hostname: String,
    pub sni: Range<usize>,
    pub sni_ext: Range<usize>,
}

pub fn parse_tls_client_hello(buf: &[u8]) -> Option<TlsClientHello> {
    if buf.len() < 9 || buf[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + record_len > buf.len() || record_len < 4 {
        return None;
    }
    let payload_start = 5;
    let payload_end = payload_start + record_len;
    if buf[payload_start] != 0x01 {
        return None;
    }
    let handshake_len = ((buf[payload_start + 1] as usize) << 16)
        | ((buf[payload_start + 2] as usize) << 8)
        | buf[payload_start + 3] as usize;
    if payload_start + 4 + handshake_len > payload_end {
        return None;
    }
    let handshake_end = payload_start + 4 + handshake_len;
    let mut p = payload_start + 4;
    p = skip(buf, p, 2 + 32, payload_end)?;
    let session_len = *buf.get(p)? as usize;
    p = skip(buf, p + 1, session_len, payload_end)?;
    let cipher_len = read_u16(buf, p)? as usize;
    p = skip(buf, p + 2, cipher_len, payload_end)?;
    let compression_len = *buf.get(p)? as usize;
    p = skip(buf, p + 1, compression_len, payload_end)?;
    if p + 2 > handshake_end {
        return None;
    }
    let extensions_len = read_u16(buf, p)? as usize;
    p += 2;
    let extensions_end = p.checked_add(extensions_len)?;
    if extensions_end > handshake_end {
        return None;
    }
    while p + 4 <= extensions_end {
        let ext_type = read_u16(buf, p)?;
        let ext_len = read_u16(buf, p + 2)? as usize;
        let ext_data = p + 4;
        let ext_end = ext_data.checked_add(ext_len)?;
        if ext_end > extensions_end {
            return None;
        }
        if ext_type == 0x0000 {
            let mut q = ext_data;
            if q + 2 > ext_end {
                return None;
            }
            let list_len = read_u16(buf, q)? as usize;
            q += 2;
            let list_end = q.checked_add(list_len)?;
            if list_end > ext_end {
                return None;
            }
            while q + 3 <= list_end {
                let name_type = buf[q];
                let name_len = read_u16(buf, q + 1)? as usize;
                let name_start = q + 3;
                let name_end = name_start.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0 && name_len > 0 {
                    let hostname = std::str::from_utf8(&buf[name_start..name_end])
                        .ok()?
                        .to_ascii_lowercase();
                    return Some(TlsClientHello {
                        record_range: 0..payload_end,
                        payload_range: payload_start..payload_end,
                        handshake_range: payload_start..handshake_end,
                        hostname,
                        sni: name_start..name_end,
                        sni_ext: p..ext_end,
                    });
                }
                q = name_end;
            }
        }
        p = ext_end;
    }
    None
}

pub fn mutate_tls_client_hello(record: &[u8], mods: &[String]) -> Option<Vec<u8>> {
    parse_tls_client_hello(record)?;
    let mut out = record.to_vec();
    let base = 5 + 4;
    if out.len() < base + 2 + 32 + 1 {
        return None;
    }
    let random = base + 2..base + 34;
    let session_len = out[base + 34] as usize;
    let session_start = base + 35;
    let session_end = session_start.checked_add(session_len)?;
    if session_end > out.len() {
        return None;
    }
    for item in mods {
        match item.trim().to_ascii_lowercase().as_str() {
            "random" | "rand" | "r" | "orig" => {
                for byte in &mut out[random.clone()] {
                    *byte = fastrand::u8(..);
                }
                for byte in &mut out[session_start..session_end] {
                    *byte = fastrand::u8(..);
                }
            }
            "dupsid" | "d" => {
                if session_len >= 4 {
                    let head: Vec<u8> = out[session_start..session_start + 4].to_vec();
                    for index in 0..session_len {
                        out[session_start + index] = head[index % 4];
                    }
                }
            }
            "grease" | "g" => {
                out[random.start] = 0x0a;
                out[random.start + 1] = 0x0a;
                if session_len >= 2 {
                    out[session_start] = 0x0a;
                    out[session_start + 1] = 0x0a;
                }
            }
            "padencap" | "p" | "rndsni" | "randext" if out.len() >= 4 => {
                out[random.start] ^= fastrand::u8(..);
            }
            _ => {}
        }
    }
    Some(out)
}

pub fn fragment_tls_sni_record(record: &[u8], sni_chunk_size: usize) -> Option<Vec<Vec<u8>>> {
    if sni_chunk_size == 0 {
        return None;
    }
    let hello = parse_tls_client_hello(record)?;
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != record_len + 5 {
        return None;
    }
    let version = [record[1], record[2]];
    let payload = &record[5..];
    let sni_start = hello.sni.start - 5;
    let sni_end = hello.sni.end - 5;
    let mut chunks = Vec::new();
    push_record(&mut chunks, version, &payload[..sni_start]);
    for piece in payload[sni_start..sni_end].chunks(sni_chunk_size) {
        push_record(&mut chunks, version, piece);
    }
    push_record(&mut chunks, version, &payload[sni_end..]);
    (chunks.len() > 1).then_some(chunks)
}

pub fn resplit_tls_record(record: &[u8], cut_payload_offsets: &[usize]) -> Option<Vec<Vec<u8>>> {
    if record.len() < 5 || record[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != record_len + 5 {
        return None;
    }
    let payload = &record[5..];
    let mut cuts: Vec<usize> = cut_payload_offsets
        .iter()
        .copied()
        .filter(|cut| *cut > 0 && *cut < payload.len())
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    if cuts.is_empty() {
        return Some(vec![record.to_vec()]);
    }
    let version = [record[1], record[2]];
    let mut chunks = Vec::new();
    let mut prev = 0usize;
    for cut in cuts {
        push_record(&mut chunks, version, &payload[prev..cut]);
        prev = cut;
    }
    push_record(&mut chunks, version, &payload[prev..]);
    Some(chunks)
}

pub fn replace_tls_sni(record: &[u8], new_host: &str) -> Option<Vec<u8>> {
    let hello = parse_tls_client_hello(record)?;
    let old_len = hello.hostname.len();
    let new_len = new_host.len();
    if new_len == 0 || new_len > u16::MAX as usize {
        return None;
    }
    let delta = new_len as isize - old_len as isize;
    let mut out = Vec::with_capacity(record.len().saturating_add_signed(delta));
    out.extend_from_slice(&record[..hello.sni.start]);
    out.extend_from_slice(new_host.as_bytes());
    out.extend_from_slice(&record[hello.sni.end..]);
    let exts_len_pos = hello.sni_ext.start - 2;
    let ext_len_pos = hello.sni_ext.start + 2;
    let list_len_pos = hello.sni_ext.start + 4;
    let name_len_pos = hello.sni.start - 2;
    let hs_len_pos = hello.payload_range.start + 1;
    let rec_len_pos = 3;
    let exts_len = u16::from_be_bytes(record[exts_len_pos..exts_len_pos + 2].try_into().ok()?);
    patch_u16(&mut out, exts_len_pos, exts_len as isize + delta)?;
    let ext_len = u16::from_be_bytes(record[ext_len_pos..ext_len_pos + 2].try_into().ok()?);
    patch_u16(&mut out, ext_len_pos, ext_len as isize + delta)?;
    let list_len = u16::from_be_bytes(record[list_len_pos..list_len_pos + 2].try_into().ok()?);
    patch_u16(&mut out, list_len_pos, list_len as isize + delta)?;
    patch_u16(&mut out, name_len_pos, new_len as isize)?;
    let hs_len = ((record[hs_len_pos] as isize) << 16)
        | ((record[hs_len_pos + 1] as isize) << 8)
        | record[hs_len_pos + 2] as isize;
    patch_u24(&mut out, hs_len_pos, hs_len + delta)?;
    let rec_len = u16::from_be_bytes(record[rec_len_pos..rec_len_pos + 2].try_into().ok()?);
    patch_u16(&mut out, rec_len_pos, rec_len as isize + delta)?;
    Some(out)
}

fn push_record(out: &mut Vec<Vec<u8>>, version: [u8; 2], payload: &[u8]) {
    if payload.is_empty() || payload.len() > u16::MAX as usize {
        return;
    }
    let mut record = Vec::with_capacity(5 + payload.len());
    record.push(0x16);
    record.extend_from_slice(&version);
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    out.push(record);
}

fn patch_u16(out: &mut [u8], pos: usize, value: isize) -> Option<()> {
    if !(0..=u16::MAX as isize).contains(&value) {
        return None;
    }
    out.get_mut(pos..pos + 2)?
        .copy_from_slice(&(value as u16).to_be_bytes());
    Some(())
}

fn patch_u24(out: &mut [u8], pos: usize, value: isize) -> Option<()> {
    if !(0..=0x00ff_ffff).contains(&value) {
        return None;
    }
    let v = value as u32;
    let slice = out.get_mut(pos..pos + 3)?;
    slice[0] = ((v >> 16) & 0xff) as u8;
    slice[1] = ((v >> 8) & 0xff) as u8;
    slice[2] = (v & 0xff) as u8;
    Some(())
}

fn read_u16(buf: &[u8], pos: usize) -> Option<u16> {
    let bytes = buf.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn skip(buf: &[u8], pos: usize, len: usize, limit: usize) -> Option<usize> {
    if pos > buf.len() || limit > buf.len() {
        return None;
    }
    let end = pos.checked_add(len)?;
    (end <= limit).then_some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hello(host: &str) -> Vec<u8> {
        let host = host.as_bytes();
        let mut sni = Vec::new();
        let list_len = 1 + 2 + host.len();
        sni.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = Vec::new();
        handshake.push(0x01);
        let len = body.len();
        handshake.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_sni() {
        let record = sample_hello("www.example.com");
        let hello = parse_tls_client_hello(&record).unwrap();
        assert_eq!(hello.hostname, "www.example.com");
        assert_eq!(&record[hello.sni.clone()], b"www.example.com");
    }

    #[test]
    fn fragments_sni_into_valid_records() {
        let record = sample_hello("www.example.com");
        let chunks = fragment_tls_sni_record(&record, 2).unwrap();
        assert!(chunks.len() > 4);
        assert!(chunks.iter().all(|c| c[0] == 0x16));
        let rebuilt: Vec<u8> = chunks.iter().flat_map(|c| c[5..].iter().copied()).collect();
        assert_eq!(rebuilt, record[5..]);
    }

    #[test]
    fn resplits_at_payload_boundary() {
        let record = sample_hello("example.com");
        let chunks = resplit_tls_record(&record, &[1, 30]).unwrap();
        assert_eq!(chunks.len(), 3);
        let rebuilt: Vec<u8> = chunks.iter().flat_map(|c| c[5..].iter().copied()).collect();
        assert_eq!(rebuilt, record[5..]);
    }

    #[test]
    fn replaces_sni_and_keeps_valid_lengths() {
        let record = sample_hello("example.com");
        let replaced = replace_tls_sni(&record, "static.example.net").unwrap();
        let hello = parse_tls_client_hello(&replaced).unwrap();
        assert_eq!(hello.hostname, "static.example.net");
    }
}
