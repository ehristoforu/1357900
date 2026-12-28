use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub method_range: Range<usize>,
    pub method_end: Option<usize>,
    pub target: String,
    pub host: Option<String>,
    pub host_range: Option<Range<usize>>,
    pub host_colon: Option<usize>,
    pub header_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpMixFlags {
    pub host_case: bool,
    pub space_after_colon: bool,
    pub unix_eol: bool,
    pub method_pad: bool,
    pub prefix_eol: bool,
    pub extra_method_spaces: u8,
}

pub fn parse_http_request(buf: &[u8]) -> Option<HttpRequest> {
    if buf.len() < 4 {
        return None;
    }
    let start = skip_leading_eol(buf);
    let line_end = find_line_end(buf, start)?;
    let line = &buf[start..line_end];
    let first_space = line.iter().position(|b| *b == b' ')?;
    if first_space == 0 {
        return None;
    }
    let method = std::str::from_utf8(&line[..first_space]).ok()?;
    if !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let target_start = start + first_space + 1;
    let target_end = line[first_space + 1..]
        .iter()
        .position(|b| *b == b' ')
        .map(|i| target_start + i)?;
    let target = std::str::from_utf8(&buf[target_start..target_end]).ok()?;
    let header_end = find_header_end(buf)?;
    let mut host = None;
    let mut host_range = None;
    let mut host_colon = None;
    let mut pos = line_end + 1;
    while pos < header_end {
        let end = find_line_end(buf, pos).unwrap_or(header_end);
        let line_bytes = &buf[pos..end];
        if line_bytes.len() >= 5 && line_bytes[..5].eq_ignore_ascii_case(b"host:") {
            host_colon = Some(pos + 4);
            let mut value_start = pos + 5;
            while value_start < end && (buf[value_start] == b' ' || buf[value_start] == b'\t') {
                value_start += 1;
            }
            let mut value_end = end;
            while value_end > value_start
                && (buf[value_end - 1] == b' '
                    || buf[value_end - 1] == b'\t'
                    || buf[value_end - 1] == b'\r')
            {
                value_end -= 1;
            }
            if value_end > value_start {
                host = std::str::from_utf8(&buf[value_start..value_end])
                    .ok()
                    .map(str::to_owned);
                host_range = Some(value_start..value_end);
            }
            break;
        }
        pos = end + 1;
    }
    Some(HttpRequest {
        method: method.to_owned(),
        method_range: start..start + first_space,
        method_end: Some(start + first_space),
        target: target.to_owned(),
        host,
        host_range,
        host_colon,
        header_end,
    })
}

pub fn apply_http_mix(
    payload: &[u8],
    flags: HttpMixFlags,
) -> Result<(Vec<u8>, Vec<usize>), String> {
    let req = parse_http_request(payload).ok_or_else(|| "not an HTTP request".to_owned())?;
    let mut edits: Vec<Edit> = Vec::new();
    if flags.prefix_eol {
        edits.push(Edit {
            start: 0,
            end: 0,
            replacement: b"\r\n".to_vec(),
        });
    }
    let extra_spaces = (flags.method_pad as u8).saturating_add(flags.extra_method_spaces);
    if extra_spaces > 0 {
        if let Some(end) = req.method_end {
            edits.push(Edit {
                start: end,
                end,
                replacement: vec![b' '; extra_spaces as usize],
            });
        }
    }
    if flags.space_after_colon {
        if let Some(colon) = req.host_colon {
            let next = payload.get(colon + 1).copied();
            if !matches!(next, Some(b' ') | Some(b'\t')) {
                edits.push(Edit {
                    start: colon + 1,
                    end: colon + 1,
                    replacement: vec![b' '],
                });
            }
        }
    }
    if flags.host_case {
        if let Some(range) = req.host_range.clone() {
            let mut index = 0usize;
            let mut replacement = Vec::with_capacity(range.len());
            for byte in &payload[range.clone()] {
                if byte.is_ascii_alphabetic() {
                    let ch = if index % 2 == 0 {
                        byte.to_ascii_lowercase()
                    } else {
                        byte.to_ascii_uppercase()
                    };
                    replacement.push(ch);
                    index += 1;
                } else {
                    replacement.push(*byte);
                }
            }
            edits.push(Edit {
                start: range.start,
                end: range.end,
                replacement,
            });
        }
    }
    if flags.unix_eol {
        let mut i = 0usize;
        let limit = req.header_end.min(payload.len());
        while i + 1 < limit {
            if payload[i] == b'\r' && payload[i + 1] == b'\n' {
                edits.push(Edit {
                    start: i,
                    end: i + 2,
                    replacement: vec![b'\n'],
                });
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    edits.sort_by_key(|e| (e.start, e.end));
    let mut out = Vec::with_capacity(payload.len() + 4);
    let mut map = vec![0usize; payload.len() + 1];
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start < cursor {
            continue;
        }
        while cursor < edit.start {
            map[cursor] = out.len();
            out.push(payload[cursor]);
            cursor += 1;
        }
        let out_start = out.len();
        for _ in edit.start..edit.end {
            map[cursor] = out_start;
            cursor += 1;
        }
        out.extend_from_slice(&edit.replacement);
        map[edit.start] = if edit.start == edit.end {
            out.len()
        } else {
            out_start
        };
    }
    while cursor < payload.len() {
        map[cursor] = out.len();
        out.push(payload[cursor]);
        cursor += 1;
    }
    map[payload.len()] = out.len();
    Ok((out, map))
}

struct Edit {
    start: usize,
    end: usize,
    replacement: Vec<u8>,
}

fn skip_leading_eol(buf: &[u8]) -> usize {
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == b'\r' && buf.get(i + 1) == Some(&b'\n') {
            i += 2;
        } else if buf[i] == b'\n' {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn find_line_end(buf: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < buf.len() {
        if buf[i] == b'\n' {
            return Some(if i > start && buf[i - 1] == b'\r' {
                i - 1
            } else {
                i
            });
        }
        i += 1;
    }
    None
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_offsets() {
        let payload = b"GET /video HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: x\r\n\r\n";
        let req = parse_http_request(payload).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.host.as_deref(), Some("www.example.com"));
        let range = req.host_range.unwrap();
        assert_eq!(&payload[range], b"www.example.com");
        assert_eq!(req.method_end, Some(3));
    }

    #[test]
    fn mixes_host_and_adds_space() {
        let payload = b"GET / HTTP/1.1\r\nHost:test.com\r\n\r\n";
        let flags = HttpMixFlags {
            host_case: true,
            space_after_colon: true,
            unix_eol: false,
            method_pad: false,
            prefix_eol: false,
            extra_method_spaces: 0,
        };
        let (out, map) = apply_http_mix(payload, flags).unwrap();
        assert!(out.windows(10).any(|w| w == b"Host: tEsT"));
        assert_eq!(map[0], 0);
        let reparsed = parse_http_request(&out).unwrap();
        assert_eq!(reparsed.host.as_deref(), Some("tEsT.cOm"));
    }

    #[test]
    fn unix_eol_and_method_pad_change_length_with_mapping() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let flags = HttpMixFlags {
            host_case: false,
            space_after_colon: false,
            unix_eol: true,
            method_pad: true,
            prefix_eol: false,
            extra_method_spaces: 0,
        };
        let (out, map) = apply_http_mix(payload, flags).unwrap();
        assert!(out.starts_with(b"GET  /"));
        assert!(!out.contains(&b'\r'));
        assert_eq!(map[payload.len()], out.len());
    }
}
