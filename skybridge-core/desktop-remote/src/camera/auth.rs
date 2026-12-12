//! Challenge-based RTSP authentication. Never retry credentials with a weaker
//! scheme or a different camera. All errors deliberately omit request data.
use super::wire::Response;
use crate::{Request, denied, invalid};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
enum Hash {
    Md5,
    Sha256,
}
impl Hash {
    fn digest(&self, value: &str) -> String {
        match self {
            Self::Md5 => hex::encode(md5::Md5::digest(value.as_bytes())),
            Self::Sha256 => hex::encode(Sha256::digest(value.as_bytes())),
        }
    }
    fn name(&self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
        }
    }
}

#[derive(PartialEq, Eq)]
struct Challenge {
    hash: Hash,
    realm: String,
    nonce: String,
    opaque: Option<String>,
    stale: bool,
}
fn malformed() -> io::Error {
    invalid("Invalid or unsupported camera authentication challenge")
}
fn segments(text: &str) -> io::Result<Vec<&str>> {
    let (mut quoted, mut escape, mut start) = (false, false, 0);
    let mut parts = vec![];
    for (i, c) in text.bytes().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        match c {
            b'\\' if quoted => escape = true,
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(text[start..].trim());
    if quoted || escape || parts.len() > 64 || parts.iter().any(|s| s.is_empty()) {
        return Err(malformed());
    }
    Ok(parts)
}
fn parameter(value: &str) -> io::Result<String> {
    let v = value.trim();
    if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut result = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => result.push(chars.next().ok_or_else(malformed)?),
                '"' => return Err(malformed()),
                _ => result.push(c),
            }
        }
        Ok(result)
    } else if !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/!".contains(&b))
    {
        Ok(v.to_owned())
    } else {
        Err(malformed())
    }
}
fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}
fn challenges(response: &Response) -> io::Result<(bool, Vec<Challenge>)> {
    let mut groups: Vec<(bool, BTreeMap<String, String>)> = Vec::new();
    for header in response.all("www-authenticate") {
        let offset = groups.len();
        for mut part in segments(header)? {
            if let Some((scheme, rest)) = part.split_once([' ', '\t'])
                && (scheme.eq_ignore_ascii_case("digest") || scheme.eq_ignore_ascii_case("basic"))
            {
                groups.push((scheme.eq_ignore_ascii_case("digest"), BTreeMap::new()));
                part = rest.trim();
            }
            if groups.len() <= offset || groups.len() > 16 {
                return Err(malformed());
            }
            let (_, items) = groups.last_mut().ok_or_else(malformed)?;
            let (key, value) = part.split_once('=').ok_or_else(malformed)?;
            let key = key.trim().to_ascii_lowercase();
            if key.is_empty()
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || items.insert(key, parameter(value)?).is_some()
            {
                return Err(malformed());
            }
        }
    }
    let mut offered_digest = false;
    let mut basic = false;
    let mut accepted = vec![];
    for (digest, mut items) in groups {
        if !digest {
            basic = true;
            continue;
        }
        offered_digest = true;
        if !items.get("qop").is_some_and(|s| {
            s.split(',')
                .any(|mode| mode.trim().eq_ignore_ascii_case("auth"))
        }) {
            continue;
        }
        let hash = match items
            .get("algorithm")
            .map_or("MD5", String::as_str)
            .to_ascii_uppercase()
            .as_str()
        {
            "MD5" => Hash::Md5,
            "SHA-256" => Hash::Sha256,
            _ => continue,
        };
        let mut required = |k: &str| {
            items
                .remove(k)
                .filter(|s| !s.is_empty())
                .ok_or_else(malformed)
        };
        let realm = required("realm")?;
        let nonce = required("nonce")?;
        let c = Challenge {
            hash,
            realm,
            nonce,
            opaque: items.remove("opaque"),
            stale: items
                .get("stale")
                .is_some_and(|s| s.eq_ignore_ascii_case("true")),
        };
        if !accepted.contains(&c) {
            accepted.push(c);
        }
    }
    if offered_digest && accepted.is_empty() {
        return Err(malformed());
    }
    Ok((basic, accepted))
}
#[derive(Default)]
pub(super) struct Authentication {
    basic: bool,
    digest: Option<Challenge>,
    count: u32,
}
impl Authentication {
    pub(super) fn challenge(
        &mut self,
        input: &Request,
        response: &Response,
        secure: bool,
    ) -> io::Result<()> {
        if input.username.is_empty() || self.basic {
            return Err(denied("Camera authentication required or rejected"));
        }
        let (basic, choices) = challenges(response)?;
        if let Some(current) = &self.digest {
            let mut fresh = choices
                .into_iter()
                .filter(|c| c.stale && c.realm == current.realm && c.hash == current.hash);
            let next = fresh
                .next()
                .ok_or_else(|| denied("Camera credentials rejected"))?;
            if next.nonce == current.nonce || fresh.next().is_some() {
                return Err(malformed());
            }
            self.digest = Some(next);
        } else if let Some(best) = choices.into_iter().max_by_key(|c| c.hash == Hash::Sha256) {
            self.digest = Some(best);
        } else if basic && secure {
            self.basic = true;
        } else {
            return Err(denied("Camera Basic authentication requires RTSPS"));
        }
        self.count = 0;
        Ok(())
    }
    pub(super) fn header(
        &mut self,
        input: &Request,
        method: &str,
        uri: &str,
    ) -> io::Result<Zeroizing<String>> {
        if self.basic {
            let clear = Zeroizing::new(format!("{}:{}", input.username, input.password));
            let token = Zeroizing::new(STANDARD.encode(clear.as_bytes()));
            return Ok(Zeroizing::new(format!(
                "Authorization: Basic {}\r\n",
                token.as_str()
            )));
        }
        let Some(c) = &self.digest else {
            return Ok(Zeroizing::new(String::new()));
        };
        self.count = self.count.checked_add(1).ok_or_else(malformed)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| invalid("Camera client nonce unavailable"))?;
        let cnonce = hex::encode(random);
        let nc = format!("{:08x}", self.count);
        let identity = Zeroizing::new(format!("{}:{}:{}", input.username, c.realm, input.password));
        let ha1 = Zeroizing::new(c.hash.digest(&identity));
        let ha2 = c.hash.digest(&format!("{method}:{uri}"));
        let material = Zeroizing::new(format!(
            "{}:{}:{nc}:{cnonce}:auth:{ha2}",
            ha1.as_str(),
            c.nonce
        ));
        let signature = Zeroizing::new(c.hash.digest(&material));
        let opaque = c
            .opaque
            .as_ref()
            .map_or_else(String::new, |s| format!(", opaque=\"{}\"", escape(s)));
        Ok(Zeroizing::new(format!(
            "Authorization: Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm={}, qop=auth, nc={nc}, cnonce=\"{cnonce}\"{opaque}\r\n",
            escape(&input.username),
            escape(&c.realm),
            escape(&c.nonce),
            escape(uri),
            signature.as_str(),
            c.hash.name()
        )))
    }
}
