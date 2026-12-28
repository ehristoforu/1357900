pub const MAGIC_COOKIE: u32 = 0x2112_a442;

pub fn build_stun_binding() -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0] = 0x00;
    out[1] = 0x01;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    for byte in &mut out[8..20] {
        *byte = fastrand::u8(..);
    }
    out
}

pub fn is_stun_binding(buf: &[u8]) -> bool {
    events_stun(buf, 0x0001)
}

pub fn is_stun_message(buf: &[u8]) -> bool {
    buf.len() >= 20
        && buf[0] & 0xc0 == 0
        && u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == MAGIC_COOKIE
}

fn events_stun(buf: &[u8], message_type: u16) -> bool {
    is_stun_message(buf) && u16::from_be_bytes([buf[0], buf[1]]) == message_type
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_stun_binding() {
        let packet = build_stun_binding();
        assert_eq!(packet.len(), 20);
        assert!(is_stun_binding(&packet));
    }
}
