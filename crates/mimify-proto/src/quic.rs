pub fn build_quic_initial(version: u32, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let dcid = &dcid[..dcid.len().min(20)];
    let scid = &scid[..scid.len().min(20)];
    let payload_len = 96usize;
    let mut out = Vec::with_capacity(16 + dcid.len() + scid.len() + payload_len);
    out.push(0xc0 | fastrand::u8(..4));
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.push(0);
    out.extend_from_slice(&encode_varint((payload_len + 8) as u64));
    out.extend_from_slice(&fastrand::u32(..).to_be_bytes());
    out.extend_from_slice(&fastrand::u32(..).to_be_bytes());
    for _ in 0..payload_len {
        out.push(fastrand::u8(..));
    }
    out
}

fn encode_varint(value: u64) -> Vec<u8> {
    if value < 64 {
        vec![value as u8]
    } else if value <= 16_383 {
        let v = value as u16 | 0x4000;
        v.to_be_bytes().to_vec()
    } else {
        let v = value as u32 | 0x8000_0000;
        v.to_be_bytes().to_vec()
    }
}

pub fn is_quic_initial(buf: &[u8]) -> bool {
    if buf.len() < 7 || buf[0] & 0x80 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if version != 0x0000_0001 && version != 0x6b33_43cf {
        return false;
    }
    let dcid_len = buf[5] as usize;
    6 + dcid_len < buf.len()
}

pub fn parse_quic_initial_dcid(buf: &[u8]) -> Option<&[u8]> {
    if !is_quic_initial(buf) {
        return None;
    }
    let dcid_len = buf[5] as usize;
    let dcid = buf.get(6..6 + dcid_len)?;
    let scid_len_pos = 6 + dcid_len;
    let scid_len = *buf.get(scid_len_pos)? as usize;
    if scid_len_pos + 1 + scid_len > buf.len() {
        return None;
    }
    Some(dcid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_initial() {
        let packet = [0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0, 0];
        assert!(is_quic_initial(&packet));
        assert_eq!(parse_quic_initial_dcid(&packet).unwrap(), &[1, 2, 3, 4]);
    }
}
