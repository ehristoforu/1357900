pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;

pub fn build_dns_query(host: &str, record_type: u16, txid: u16) -> Result<Vec<u8>, String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err("empty dns host".to_owned());
    }
    let mut out = Vec::with_capacity(32 + host.len());
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid dns label {label:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&record_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

pub fn parse_dns_name(packet: &[u8], offset: usize) -> Result<String, String> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut jumps = 0usize;
    let mut end_offset = None;
    loop {
        let len = *packet
            .get(pos)
            .ok_or_else(|| "truncated dns name".to_owned())?;
        if len == 0 {
            if end_offset.is_none() {
                end_offset = Some(pos + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr_low = *packet
                .get(pos + 1)
                .ok_or_else(|| "truncated dns pointer".to_owned())?;
            let ptr = (((len & 0x3f) as usize) << 8) | ptr_low as usize;
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return Err("dns compression loop".to_owned());
            }
            pos = ptr;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err("unsupported dns label type".to_owned());
        }
        let len = len as usize;
        let start = pos + 1;
        let end = start + len;
        let label = packet
            .get(start..end)
            .ok_or_else(|| "truncated dns label".to_owned())?;
        let label = std::str::from_utf8(label).map_err(|_| "invalid utf8 dns label".to_owned())?;
        labels.push(label.to_owned());
        pos = end;
    }
    let _ = end_offset;
    Ok(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_query_and_parses_question_name() {
        let query = build_dns_query("www.example.com", DNS_TYPE_A, 0x1234).unwrap();
        assert_eq!(&query[..2], &[0x12, 0x34]);
        let name = parse_dns_name(&query, 12).unwrap();
        assert_eq!(name, "www.example.com");
    }
}
