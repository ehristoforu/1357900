use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dissection {
    pub payload_len: usize,
    pub sni: Option<Range<usize>>,
    pub sni_ext: Option<Range<usize>>,
    pub host: Option<Range<usize>>,
    pub method_end: Option<usize>,
    pub header_end: Option<usize>,
}

impl Dissection {
    pub fn empty(payload_len: usize) -> Self {
        Self {
            payload_len,
            sni: None,
            sni_ext: None,
            host: None,
            method_end: None,
            header_end: None,
        }
    }

    pub fn from_payload(payload: &[u8]) -> Self {
        if let Some(hello) = crate::tls::parse_tls_client_hello(payload) {
            return Self {
                payload_len: payload.len(),
                sni: Some(hello.sni.clone()),
                sni_ext: Some(hello.sni_ext.clone()),
                host: None,
                method_end: None,
                header_end: None,
            };
        }
        if let Some(req) = crate::http::parse_http_request(payload) {
            return Self {
                payload_len: payload.len(),
                sni: None,
                sni_ext: None,
                host: req.host_range.clone(),
                method_end: req.method_end,
                header_end: Some(req.header_end),
            };
        }
        Self::empty(payload.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    Absolute(i64),
    Sni(i64),
    SniExt(i64),
    Midsld(i64),
    Host(i64),
    Endhost(i64),
    Header(i64),
    HeaderEnd(i64),
    Method(i64),
    MethodEnd(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosSpec {
    pub anchor: Anchor,
    pub raw: String,
    pub repeats: usize,
    pub stride: usize,
}

impl PosSpec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let value = raw.trim();
        if value.is_empty() {
            return Err("empty position".into());
        }
        let (base_part, repeat_part) = match value.split_once(':') {
            Some((base, rest)) => (base, Some(rest)),
            None => (value, None),
        };
        let (repeats, stride) = match repeat_part {
            None => (1usize, 1usize),
            Some(rest) => {
                let mut parts = rest.split(':');
                let repeats = parts
                    .next()
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        v.parse::<usize>()
                            .map_err(|_| format!("invalid repeats {v:?}"))
                    })
                    .transpose()?
                    .unwrap_or(1);
                let skip = parts
                    .next()
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        v.parse::<usize>()
                            .map_err(|_| format!("invalid skip {v:?}"))
                    })
                    .transpose()?
                    .unwrap_or(0);
                if repeats == 0 {
                    return Err("repeats must be positive".into());
                }
                (repeats, skip.max(1))
            }
        };
        let anchor = if let Ok(n) = base_part.parse::<i64>() {
            Anchor::Absolute(n)
        } else if let Some(rest) = base_part.strip_prefix("sniext") {
            Anchor::SniExt(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("sni") {
            Anchor::Sni(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("midsld") {
            Anchor::Midsld(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("endhost") {
            Anchor::Endhost(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("host") {
            Anchor::Host(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("method_end") {
            Anchor::MethodEnd(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("method") {
            Anchor::Method(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("+he") {
            Anchor::HeaderEnd(parse_rel(rest)?)
        } else if let Some(rest) = base_part.strip_prefix("+h") {
            Anchor::Header(parse_rel(rest)?)
        } else {
            return Err(format!("unknown position {raw:?}"));
        };
        Ok(Self {
            anchor,
            raw: value.to_owned(),
            repeats,
            stride,
        })
    }

    pub fn resolve_all(&self, dissect: &Dissection, payload: &[u8]) -> Result<Vec<usize>, String> {
        let start = self.resolve(dissect, payload)?;
        if self.repeats <= 1 {
            return Ok(vec![start]);
        }
        let len = dissect.payload_len.min(payload.len());
        let mut out = Vec::with_capacity(self.repeats);
        for index in 0..self.repeats {
            let pos = start as i64 + (index * self.stride) as i64;
            let clamped = pos.min(len as i64);
            out.push(clamped.max(0) as usize);
        }
        Ok(out)
    }

    pub fn resolve(&self, dissect: &Dissection, payload: &[u8]) -> Result<usize, String> {
        let len = dissect.payload_len.min(payload.len());
        match &self.anchor {
            Anchor::Absolute(n) => {
                let resolved = if *n < 0 { len as i64 + *n } else { *n };
                clamp_pos(resolved, len, &self.raw)
            }
            Anchor::Sni(rel) => anchored_range(dissect.sni.as_ref(), *rel, len, &self.raw),
            Anchor::SniExt(rel) => anchored_range(dissect.sni_ext.as_ref(), *rel, len, &self.raw),
            Anchor::Midsld(rel) => {
                let range = dissect
                    .sni
                    .as_ref()
                    .or(dissect.host.as_ref())
                    .ok_or_else(|| format!("position {} requires sni or host", self.raw))?;
                let mid = midsld_offset(range, payload)?;
                clamp_pos(mid as i64 + *rel, len, &self.raw)
            }
            Anchor::Host(rel) => anchored_range(dissect.host.as_ref(), *rel, len, &self.raw),
            Anchor::Endhost(rel) => {
                let range = dissect
                    .host
                    .as_ref()
                    .ok_or_else(|| format!("position {} requires host", self.raw))?;
                clamp_pos(range.end as i64 + *rel, len, &self.raw)
            }
            Anchor::Header(rel) => clamp_pos(*rel, len, &self.raw),
            Anchor::HeaderEnd(rel) => {
                let end = dissect
                    .header_end
                    .ok_or_else(|| format!("position {} requires http headers", self.raw))?;
                clamp_pos(end as i64 + *rel, len, &self.raw)
            }
            Anchor::Method(rel) => clamp_pos(*rel, len, &self.raw),
            Anchor::MethodEnd(rel) => {
                let end = dissect
                    .method_end
                    .ok_or_else(|| format!("position {} requires http method", self.raw))?;
                clamp_pos(end as i64 + *rel, len, &self.raw)
            }
        }
    }
}

fn parse_rel(rest: &str) -> Result<i64, String> {
    if rest.is_empty() {
        return Ok(0);
    }
    rest.parse::<i64>()
        .map_err(|_| format!("invalid relative offset {rest:?}"))
}

fn anchored_range(
    range: Option<&Range<usize>>,
    rel: i64,
    len: usize,
    raw: &str,
) -> Result<usize, String> {
    let range = range.ok_or_else(|| format!("position {raw} requires protocol header"))?;
    clamp_pos(range.start as i64 + rel, len, raw)
}

fn clamp_pos(pos: i64, len: usize, raw: &str) -> Result<usize, String> {
    if !(0..=len as i64).contains(&pos) {
        return Err(format!(
            "position {raw} resolves outside payload ({pos} not in 0..={len})"
        ));
    }
    Ok(pos as usize)
}

fn midsld_offset(range: &Range<usize>, payload: &[u8]) -> Result<usize, String> {
    let domain = payload
        .get(range.start..range.end)
        .ok_or_else(|| "invalid domain range".to_owned())?;
    let last_dot = domain
        .iter()
        .rposition(|b| *b == b'.')
        .ok_or_else(|| "midsld requires a dot in domain".to_owned())?;
    let prev_dot = domain[..last_dot].iter().rposition(|b| *b == b'.');
    let start = prev_dot.map(|i| i + 1).unwrap_or(0);
    let end = last_dot;
    let mid = start + (end.saturating_sub(start)) / 2;
    Ok(range.start + mid)
}

pub fn parse_positions(values: &[String]) -> Result<Vec<PosSpec>, String> {
    values.iter().map(|v| PosSpec::parse(v)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_absolute_positions() {
        let payload = b"0123456789";
        let dissect = Dissection::empty(payload.len());
        assert_eq!(
            PosSpec::parse("1")
                .unwrap()
                .resolve(&dissect, payload)
                .unwrap(),
            1
        );
        assert_eq!(
            PosSpec::parse("-2")
                .unwrap()
                .resolve(&dissect, payload)
                .unwrap(),
            8
        );
    }

    #[test]
    fn resolves_sni_positions() {
        let payload = b"01234www.abc.comxxxxx";
        let d = Dissection {
            payload_len: payload.len(),
            sni: Some(5..16),
            sni_ext: Some(2..17),
            host: None,
            method_end: None,
            header_end: None,
        };
        assert_eq!(
            PosSpec::parse("sni").unwrap().resolve(&d, payload).unwrap(),
            5
        );
        assert_eq!(
            PosSpec::parse("sni+2")
                .unwrap()
                .resolve(&d, payload)
                .unwrap(),
            7
        );
        assert_eq!(
            PosSpec::parse("sniext")
                .unwrap()
                .resolve(&d, payload)
                .unwrap(),
            2
        );
        assert_eq!(
            PosSpec::parse("midsld")
                .unwrap()
                .resolve(&d, payload)
                .unwrap(),
            10
        );
    }

    #[test]
    fn resolves_midsld_inside_second_level_domain() {
        let domain = b"www.example.com";
        let mut payload = vec![0u8; 4 + domain.len()];
        payload[4..4 + domain.len()].copy_from_slice(domain);
        let d = Dissection {
            payload_len: payload.len(),
            sni: Some(4..4 + domain.len()),
            sni_ext: None,
            host: None,
            method_end: None,
            header_end: None,
        };
        assert_eq!(
            PosSpec::parse("midsld")
                .unwrap()
                .resolve(&d, &payload)
                .unwrap(),
            4 + 7
        );
    }

    #[test]
    fn rejects_out_of_bounds() {
        let payload = b"0123456789";
        let d = Dissection::empty(payload.len());
        assert!(PosSpec::parse("200").unwrap().resolve(&d, payload).is_err());
    }
}
