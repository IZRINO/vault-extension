use zeroize::Zeroize;

use crate::error::VaultError;
use crate::json_lite::JVal;

pub const MAX_LOGIN_MARK_ROWS: usize = 1024;
pub const MAX_LOGIN_MARK_VERSIONS: usize = 8;
pub const MAX_LOGIN_MARK_RECEIPTS: usize = MAX_LOGIN_MARK_ROWS * MAX_LOGIN_MARK_VERSIONS;
pub(crate) const MAX_MARK_ORIGIN_BYTES: usize = 320;
pub(crate) const MARK_ROUTE_BYTES: usize = 64;
pub(crate) const MARK_ID_BYTES: usize = 36;
pub(crate) const MAX_MARK_ATTRIBUTE_BYTES: usize = 64;
pub(crate) const MAX_MARK_FIELD_KIND_BYTES: usize = 8;
const ROLES: [&str; 3] = ["username", "password", "otp"];

#[derive(Clone, Debug, Default, Eq, PartialEq, Zeroize)]
pub struct LoginMarkState {
    pub rows: Vec<LoginMarkRecord>,
    /// Vault-bound receipts for candidates rejected by an explicit decision.
    pub receipts: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Zeroize)]
pub struct LoginMarkRecord {
    pub id: String,
    pub revision: u32,
    /// One entry is a resolved rule or tombstone; multiple entries are alternatives.
    pub versions: Vec<Option<LoginMark>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Zeroize)]
pub struct LoginMark {
    pub origin: String,
    pub route: String,
    pub form: MarkAnchor,
    /// Username, password and OTP in that order.
    pub fields: [Option<MarkField>; 3],
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Zeroize)]
pub struct MarkAnchor {
    pub id: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Zeroize)]
pub struct MarkField {
    pub anchor: MarkAnchor,
    pub kind: String,
}

pub(crate) fn invalid_login_marks() -> VaultError {
    VaultError::InvalidFormat("invalid login marks".into())
}

fn lower_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

pub fn valid_login_mark_id(id: &str) -> bool {
    id.len() == MARK_ID_BYTES && id.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' } else { lower_hex(byte) }
    })
}

// Only allow a bounded, credential-free authority in the primary engine.
// The sync worker checks full WHATWG origin canonicalization when accepting rules.
fn is_mark_origin(origin: &str) -> bool {
    if origin.len() > MAX_MARK_ORIGIN_BYTES {
        return false;
    }
    let (authority, default_port) = if let Some(authority) = origin.strip_prefix("https://") {
        (authority, 443)
    } else if let Some(authority) = origin.strip_prefix("http://") {
        (authority, 80)
    } else {
        return false;
    };
    let suffix = if let Some(literal) = authority.strip_prefix('[') {
        let Some((ip, suffix)) = literal.split_once(']') else { return false };
        if !ip.contains(':') || !ip.bytes().all(|byte| lower_hex(byte) || byte == b':') {
            return false;
        }
        suffix
    } else {
        let host_end = authority.find(':').unwrap_or(authority.len());
        let (host, suffix) = authority.split_at(host_end);
        if host.is_empty() || !host.bytes().all(|byte| lower_hex(byte) ||
            matches!(byte, b'g'..=b'z' | b'.' | b'-' | b'_')) {
            return false;
        }
        suffix
    };
    if suffix.is_empty() {
        return true;
    }
    let Some(port) = suffix.strip_prefix(':') else { return false };
    !port.is_empty() && port.len() <= 5 &&
        !(port.len() > 1 && port.starts_with('0')) && port.bytes().all(|byte| byte.is_ascii_digit()) &&
        port.parse::<u16>().is_ok_and(|port| port != default_port)
}

fn is_mark_attribute(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_MARK_ATTRIBUTE_BYTES &&
        bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic()) &&
        bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'[' | b']' | b'-'))
}

impl MarkAnchor {
    fn is_valid(&self) -> bool {
        [self.id.as_deref(), self.name.as_deref()].into_iter().flatten().all(is_mark_attribute)
    }

    fn json_entries(&self) -> Vec<(&'static str, JVal)> {
        let mut entries = Vec::new();
        if let Some(id) = &self.id { entries.push(("id", JVal::Str(id.clone()))); }
        if let Some(name) = &self.name { entries.push(("name", JVal::Str(name.clone()))); }
        entries
    }

    fn from_json_fields(value: &JVal) -> Result<Self, VaultError> {
        Ok(Self {
            id: value.get_field("id").map(|v| json_string(Some(v), MAX_MARK_ATTRIBUTE_BYTES)).transpose()?,
            name: value.get_field("name").map(|v| json_string(Some(v), MAX_MARK_ATTRIBUTE_BYTES)).transpose()?,
        })
    }
}

impl LoginMark {
    pub fn validate(&self) -> Result<(), VaultError> {
        if !is_mark_origin(&self.origin) || self.route.len() != MARK_ROUTE_BYTES ||
            !self.route.bytes().all(lower_hex) || !self.form.is_valid() ||
            self.fields.iter().all(Option::is_none) {
            return Err(invalid_login_marks());
        }
        for (index, entry) in self.fields.iter().enumerate() {
            let Some(field) = entry else { continue };
            let compatible = match index {
                0 => matches!(field.kind.as_str(), "text" | "email" | "tel" | "search" | "url"),
                1 => field.kind == "password",
                _ => matches!(field.kind.as_str(), "text" | "tel" | "number"),
            };
            if !compatible || !field.anchor.is_valid() ||
                (field.anchor.id.is_none() && field.anchor.name.is_none()) ||
                self.fields[..index].contains(entry) {
                return Err(invalid_login_marks());
            }
        }
        Ok(())
    }

    pub fn from_json_value(value: &JVal) -> Result<Self, VaultError> {
        require_json_keys(value, &["origin", "route", "form", "fields"])?;
        let form = value.get_field("form").ok_or_else(invalid_login_marks)?;
        let fields = value.get_field("fields").ok_or_else(invalid_login_marks)?;
        require_json_keys(form, &["id", "name"])?;
        require_json_keys(fields, &ROLES)?;
        let mut result = Self {
            origin: json_string(value.get_field("origin"), MAX_MARK_ORIGIN_BYTES)?,
            route: json_string(value.get_field("route"), MARK_ROUTE_BYTES)?,
            form: MarkAnchor::from_json_fields(form)?,
            fields: [None, None, None],
        };
        for (index, role) in ROLES.iter().enumerate() {
            if let Some(field) = fields.get_field(role) {
                require_json_keys(field, &["id", "name", "type"])?;
                result.fields[index] = Some(MarkField {
                    anchor: MarkAnchor::from_json_fields(field)?,
                    kind: json_string(field.get_field("type"), MAX_MARK_FIELD_KIND_BYTES)?,
                });
            }
        }
        result.validate()?;
        Ok(result)
    }

    pub fn to_json_value(&self) -> JVal {
        let mut fields = Vec::new();
        for (role, field) in ROLES.into_iter().zip(&self.fields) {
            if let Some(field) = field {
                let mut entries = field.anchor.json_entries();
                entries.push(("type", JVal::Str(field.kind.clone())));
                fields.push((role, JVal::Obj(entries)));
            }
        }
        JVal::Obj(vec![
            ("origin", JVal::Str(self.origin.clone())),
            ("route", JVal::Str(self.route.clone())),
            ("form", JVal::Obj(self.form.json_entries())),
            ("fields", JVal::Obj(fields)),
        ])
    }
}

impl LoginMarkState {
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.rows.len() > MAX_LOGIN_MARK_ROWS ||
            self.rows.windows(2).any(|pair| pair[0].id >= pair[1].id) ||
            self.receipts.len() > MAX_LOGIN_MARK_RECEIPTS ||
            self.receipts.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(invalid_login_marks());
        }
        for row in &self.rows {
            if !valid_login_mark_id(&row.id) || row.revision == 0 || row.versions.is_empty() ||
                row.versions.len() > MAX_LOGIN_MARK_VERSIONS ||
                row.versions.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(invalid_login_marks());
            }
            for version in row.versions.iter().flatten() { version.validate()?; }
        }
        Ok(())
    }

    pub fn to_json_value(&self) -> JVal {
        let rows = self.rows.iter().map(|row| {
            let versions = row.versions.iter().map(|version|
                version.as_ref().map_or(JVal::Null, LoginMark::to_json_value)
            ).collect();
            JVal::Obj(vec![
                ("id", JVal::Str(row.id.clone())),
                ("revision", JVal::Uint(u64::from(row.revision))),
                ("versions", JVal::Arr(versions)),
            ])
        }).collect();
        JVal::Obj(vec![("rows", JVal::Arr(rows))])
    }
}

fn json_string(value: Option<&JVal>, max_bytes: usize) -> Result<String, VaultError> {
    let text = value.and_then(JVal::as_str).ok_or_else(invalid_login_marks)?;
    if text.len() > max_bytes { return Err(invalid_login_marks()); }
    Ok(text.into())
}

fn require_json_keys(value: &JVal, allowed: &[&str]) -> Result<(), VaultError> {
    fn keys_allowed<'a>(keys: impl Iterator<Item = &'a str>, allowed: &[&str]) -> bool {
        let mut seen = 0;
        for key in keys {
            let Some(index) = allowed.iter().position(|name| *name == key) else { return false };
            let bit = 1u8 << index;
            if seen & bit != 0 { return false; }
            seen |= bit;
        }
        true
    }
    let valid = match value {
        JVal::Obj(entries) => keys_allowed(entries.iter().map(|(name, _)| *name), allowed),
        JVal::ParsedObj(entries) => keys_allowed(entries.iter().map(|(name, _)| name.as_str()), allowed),
        _ => false,
    };
    if !valid { return Err(invalid_login_marks()); }
    Ok(())
}
