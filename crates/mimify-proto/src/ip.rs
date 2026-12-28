use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPacket {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub urgent_ptr: u16,
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Tcp(TcpPacket),
    Udp(UdpPacket),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPacket {
    pub version: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
    pub tos: u8,
    pub flow_label: u32,
    pub id: u16,
    pub frag_id: u32,
    pub df: bool,
    pub mf: bool,
    pub frag_offset: u16,
    pub v4_options: Vec<u8>,
    pub transport: Transport,
}

impl IpPacket {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.is_empty() {
            return None;
        }
        match buf[0] >> 4 {
            4 => Self::parse_v4(buf),
            6 => Self::parse_v6(buf),
            _ => None,
        }
    }

    fn parse_v4(buf: &[u8]) -> Option<Self> {
        if buf.len() < 20 {
            return None;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ihl > buf.len() {
            return None;
        }
        let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total_len < ihl || total_len > buf.len() {
            return None;
        }
        let id = u16::from_be_bytes([buf[4], buf[5]]);
        let flags_frag = u16::from_be_bytes([buf[6], buf[7]]);
        let df = flags_frag & 0x4000 != 0;
        let mf = flags_frag & 0x2000 != 0;
        let frag_offset = flags_frag & 0x1fff;
        if mf || frag_offset != 0 {
            return None;
        }
        let ttl = buf[8];
        let proto = buf[9];
        let src = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
        let dst = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
        let transport = parse_transport(proto, &buf[ihl..total_len])?;
        Some(Self {
            version: 4,
            src,
            dst,
            ttl,
            tos: buf[1],
            flow_label: 0,
            id,
            frag_id: 0,
            df,
            mf: false,
            frag_offset: 0,
            v4_options: buf[20..ihl].to_vec(),
            transport,
        })
    }

    fn parse_v6(buf: &[u8]) -> Option<Self> {
        if buf.len() < 40 {
            return None;
        }
        let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        if 40 + payload_len > buf.len() {
            return None;
        }
        let next_header = buf[6];
        if next_header == 44 || next_header == 0 || next_header == 43 || next_header == 60 {
            return None;
        }
        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&buf[8..24]);
        dst_bytes.copy_from_slice(&buf[24..40]);
        let transport = parse_transport(next_header, &buf[40..40 + payload_len])?;
        let first_word = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        Some(Self {
            version: 6,
            src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
            dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
            ttl: buf[7],
            tos: ((first_word >> 20) & 0xff) as u8,
            flow_label: first_word & 0x000f_ffff,
            id: 0,
            frag_id: 0,
            df: false,
            mf: false,
            frag_offset: 0,
            v4_options: Vec::new(),
            transport,
        })
    }

    pub fn proto(&self) -> TransportProto {
        match self.transport {
            Transport::Tcp(_) => TransportProto::Tcp,
            Transport::Udp(_) => TransportProto::Udp,
        }
    }

    pub fn ports(&self) -> (u16, u16) {
        match &self.transport {
            Transport::Tcp(tcp) => (tcp.src_port, tcp.dst_port),
            Transport::Udp(udp) => (udp.src_port, udp.dst_port),
        }
    }

    pub fn payload(&self) -> &[u8] {
        match &self.transport {
            Transport::Tcp(tcp) => &tcp.payload,
            Transport::Udp(udp) => &udp.payload,
        }
    }

    pub fn payload_mut(&mut self) -> &mut Vec<u8> {
        match &mut self.transport {
            Transport::Tcp(tcp) => &mut tcp.payload,
            Transport::Udp(udp) => &mut udp.payload,
        }
    }

    pub fn tcp(&self) -> Option<&TcpPacket> {
        match &self.transport {
            Transport::Tcp(tcp) => Some(tcp),
            Transport::Udp(_) => None,
        }
    }

    pub fn tcp_mut(&mut self) -> Option<&mut TcpPacket> {
        match &mut self.transport {
            Transport::Tcp(tcp) => Some(tcp),
            Transport::Udp(_) => None,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes_with_checksum_fault(false)
    }

    pub fn to_bytes_with_checksum_fault(&self, bad_transport_checksum: bool) -> Vec<u8> {
        match &self.transport {
            Transport::Tcp(tcp) => self.build_tcp(tcp, bad_transport_checksum),
            Transport::Udp(udp) => self.build_udp(udp, bad_transport_checksum),
        }
    }

    fn build_tcp(&self, tcp: &TcpPacket, bad_checksum: bool) -> Vec<u8> {
        let mut options = tcp.options.clone();
        while options.len() % 4 != 0 {
            options.push(0);
        }
        let header_len = 20 + options.len();
        let data_offset = ((header_len / 4).min(15)) as u8;
        let effective_options_len = ((data_offset as usize) * 4).saturating_sub(20);
        let total_segment_len = 20 + effective_options_len + tcp.payload.len();
        let mut segment = vec![0u8; total_segment_len];
        segment[0..2].copy_from_slice(&tcp.src_port.to_be_bytes());
        segment[2..4].copy_from_slice(&tcp.dst_port.to_be_bytes());
        segment[4..8].copy_from_slice(&tcp.seq.to_be_bytes());
        segment[8..12].copy_from_slice(&tcp.ack.to_be_bytes());
        segment[12] = data_offset << 4;
        segment[13] = tcp.flags;
        segment[14..16].copy_from_slice(&tcp.window.to_be_bytes());
        segment[18..20].copy_from_slice(&tcp.urgent_ptr.to_be_bytes());
        segment[20..20 + effective_options_len].copy_from_slice(&options[..effective_options_len]);
        segment[20 + effective_options_len..].copy_from_slice(&tcp.payload);
        let checksum = tcp_checksum(self.src, self.dst, &segment);
        let checksum = if bad_checksum {
            checksum.wrapping_add(1)
        } else {
            checksum
        };
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        self.wrap_ip(IPPROTO_TCP, segment)
    }

    fn build_udp(&self, udp: &UdpPacket, bad_checksum: bool) -> Vec<u8> {
        let len = 8 + udp.payload.len();
        let mut segment = vec![0u8; len];
        segment[0..2].copy_from_slice(&udp.src_port.to_be_bytes());
        segment[2..4].copy_from_slice(&udp.dst_port.to_be_bytes());
        segment[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        segment[8..].copy_from_slice(&udp.payload);
        let mut checksum = udp_checksum(self.src, self.dst, &segment);
        if checksum == 0 {
            checksum = 0xffff;
        }
        if bad_checksum {
            checksum = checksum.wrapping_add(1);
            if checksum == 0 {
                checksum = 1;
            }
        }
        segment[6..8].copy_from_slice(&checksum.to_be_bytes());
        self.wrap_ip(IPPROTO_UDP, segment)
    }

    fn wrap_ip(&self, proto: u8, transport: Vec<u8>) -> Vec<u8> {
        match (self.src, self.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut options = self.v4_options.clone();
                while options.len() % 4 != 0 {
                    options.push(0);
                }
                let header_len = 20 + options.len();
                if header_len > 60 {
                    options.truncate(40);
                }
                let header_len = 20 + options.len();
                let total_len = header_len + transport.len();
                let mut out = vec![0u8; total_len];
                out[0] = 0x40 | ((header_len / 4) as u8);
                out[1] = self.tos;
                out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                out[4..6].copy_from_slice(&self.id.to_be_bytes());
                let mut flags_frag = self.frag_offset & 0x1fff;
                if self.df {
                    flags_frag |= 0x4000;
                }
                if self.mf {
                    flags_frag |= 0x2000;
                }
                out[6..8].copy_from_slice(&flags_frag.to_be_bytes());
                out[8] = self.ttl;
                out[9] = proto;
                out[12..16].copy_from_slice(&src.octets());
                out[16..20].copy_from_slice(&dst.octets());
                out[20..header_len].copy_from_slice(&options);
                let checksum = checksum16(&out[..header_len]);
                out[10..12].copy_from_slice(&checksum.to_be_bytes());
                out[header_len..].copy_from_slice(&transport);
                out
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut out = vec![0u8; 40 + transport.len()];
                let first = 0x6000_0000u32
                    | (((self.tos as u32) & 0xff) << 20)
                    | (self.flow_label & 0x000f_ffff);
                out[0..4].copy_from_slice(&first.to_be_bytes());
                out[4..6].copy_from_slice(&(transport.len() as u16).to_be_bytes());
                out[6] = proto;
                out[7] = self.ttl;
                out[8..24].copy_from_slice(&src.octets());
                out[24..40].copy_from_slice(&dst.octets());
                out[40..].copy_from_slice(&transport);
                out
            }
            _ => Vec::new(),
        }
    }

    pub fn ip_fragments(&self, frag_size: u16) -> Result<Vec<Vec<u8>>, String> {
        let mut chunk = (frag_size as usize) & !7usize;
        if chunk == 0 {
            return Err("frag_size must be at least 8".to_owned());
        }
        let full = self.to_bytes();
        if full.is_empty() {
            return Err("address family mismatch".to_owned());
        }
        let header_len = match self.version {
            4 => ((full[0] & 0x0f) as usize) * 4,
            6 => 40,
            _ => return Err("unsupported ip version".to_owned()),
        };
        let l4 = &full[header_len..];
        if l4.is_empty() {
            return Ok(vec![full]);
        }
        if chunk >= l4.len() {
            chunk = l4.len();
        }
        let mut fragments = Vec::new();
        let mut offset = 0usize;
        while offset < l4.len() {
            let end = (offset + chunk).min(l4.len());
            let more = end < l4.len();
            let part = &l4[offset..end];
            let packet = if self.version == 4 {
                let mut hdr = full[..header_len].to_vec();
                hdr[2..4].copy_from_slice(&((header_len + part.len()) as u16).to_be_bytes());
                let flags_frag = ((offset / 8) as u16 & 0x1fff) | if more { 0x2000 } else { 0 };
                hdr[6..8].copy_from_slice(&flags_frag.to_be_bytes());
                hdr[10] = 0;
                hdr[11] = 0;
                let sum = checksum16(&hdr);
                hdr[10..12].copy_from_slice(&sum.to_be_bytes());
                hdr.extend_from_slice(part);
                hdr
            } else {
                let id = if self.frag_id != 0 {
                    self.frag_id
                } else {
                    fastrand::u32(..)
                };
                let mut out = Vec::with_capacity(48 + part.len());
                let mut base = full[..40].to_vec();
                base[4..6].copy_from_slice(&((8 + part.len()) as u16).to_be_bytes());
                base[6] = 44;
                out.extend_from_slice(&base);
                out.push(full[6]);
                out.push(0);
                let frag_field = ((offset / 8) as u16) << 3 | if more { 1 } else { 0 };
                out.extend_from_slice(&frag_field.to_be_bytes());
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(part);
                out
            };
            fragments.push(packet);
            offset = end;
        }
        Ok(fragments)
    }
}

fn parse_transport(proto: u8, data: &[u8]) -> Option<Transport> {
    match proto {
        IPPROTO_TCP => {
            if data.len() < 20 {
                return None;
            }
            let data_offset = ((data[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > data.len() {
                return None;
            }
            let tcp = TcpPacket {
                src_port: u16::from_be_bytes([data[0], data[1]]),
                dst_port: u16::from_be_bytes([data[2], data[3]]),
                seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                ack: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                flags: data[13],
                window: u16::from_be_bytes([data[14], data[15]]),
                urgent_ptr: u16::from_be_bytes([data[18], data[19]]),
                options: data[20..data_offset].to_vec(),
                payload: data[data_offset..].to_vec(),
            };
            Some(Transport::Tcp(tcp))
        }
        IPPROTO_UDP => {
            if data.len() < 8 {
                return None;
            }
            let len = u16::from_be_bytes([data[4], data[5]]) as usize;
            if len < 8 || len > data.len() {
                return None;
            }
            let udp = UdpPacket {
                src_port: u16::from_be_bytes([data[0], data[1]]),
                dst_port: u16::from_be_bytes([data[2], data[3]]),
                payload: data[8..len].to_vec(),
            };
            Some(Transport::Udp(udp))
        }
        _ => None,
    }
}

pub fn checksum16(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (pairs, remainder) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(byte) = remainder.first() {
        sum += (*byte as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn tcp_checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
    transport_checksum(src, dst, IPPROTO_TCP, segment)
}

pub fn udp_checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
    transport_checksum(src, dst, IPPROTO_UDP, segment)
}

fn transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(48 + segment.len());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            data.extend_from_slice(&src.octets());
            data.extend_from_slice(&dst.octets());
            data.push(0);
            data.push(proto);
            data.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            data.extend_from_slice(&src.octets());
            data.extend_from_slice(&dst.octets());
            data.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            data.extend_from_slice(&[0, 0, 0, proto]);
        }
        _ => return 0,
    }
    data.extend_from_slice(segment);
    checksum16(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet() -> IpPacket {
        IpPacket {
            version: 4,
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst: IpAddr::V4(Ipv4Addr::new(142, 250, 185, 46)),
            ttl: 64,
            tos: 0,
            flow_label: 0,
            id: 1234,
            frag_id: 0,
            df: true,
            mf: false,
            frag_offset: 0,
            v4_options: Vec::new(),
            transport: Transport::Tcp(TcpPacket {
                src_port: 50000,
                dst_port: 443,
                seq: 1000,
                ack: 1,
                flags: TCP_FLAG_PSH | TCP_FLAG_ACK,
                window: 502,
                urgent_ptr: 0,
                options: Vec::new(),
                payload: vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05],
            }),
        }
    }

    #[test]
    fn roundtrips_ipv4_tcp() {
        let packet = tcp_packet();
        let raw = packet.to_bytes();
        let parsed = IpPacket::parse(&raw).unwrap();
        assert_eq!(parsed, packet);
        assert_eq!(parsed.ttl, 64);
        assert_eq!(parsed.ports(), (50000, 443));
    }

    #[test]
    fn roundtrips_ipv6_tcp() {
        let mut packet = tcp_packet();
        packet.version = 6;
        packet.src = IpAddr::V6("2001:db8::1".parse().unwrap());
        packet.dst = IpAddr::V6("2001:db8::2".parse().unwrap());
        packet.flow_label = 0x12345;
        packet.id = 0;
        packet.df = false;
        let raw = packet.to_bytes();
        let parsed = IpPacket::parse(&raw).unwrap();
        assert_eq!(parsed, packet);
    }

    #[test]
    fn fragments_ipv4() {
        let packet = tcp_packet();
        let fragments = packet.ip_fragments(8).unwrap();
        assert!(fragments.len() >= 2);
        for fragment in &fragments {
            assert_eq!(fragment[9], 6);
        }
    }

    #[test]
    fn checksum_changes_with_bad_flag() {
        let packet = tcp_packet();
        let good = packet.to_bytes();
        let bad = packet.to_bytes_with_checksum_fault(true);
        assert_ne!(good, bad);
    }
}
