use super::{MpReader, MsgPackWire, mp_write_array_len, mp_write_bin, mp_write_opt_str, mp_write_str, mp_write_uint};
use crate::error::VaultError;
use crate::login_marks::{
    LoginMark, LoginMarkRecord, LoginMarkState, MarkAnchor, MarkField, MAX_LOGIN_MARK_RECEIPTS, MAX_LOGIN_MARK_ROWS,
    MAX_LOGIN_MARK_VERSIONS, MAX_MARK_ATTRIBUTE_BYTES, MAX_MARK_FIELD_KIND_BYTES,
    MAX_MARK_ORIGIN_BYTES, MARK_ID_BYTES, MARK_ROUTE_BYTES, invalid_login_marks,
};

const MARK_SEGMENT_V1: u8 = 1;
const MARK_SEGMENT_V2: u8 = 2;

impl MsgPackWire for LoginMarkState {
    fn encode_msgpack(&self, wr: &mut Vec<u8>) {
        let has_receipts = !self.receipts.is_empty();
        mp_write_array_len(wr, 2 + usize::from(has_receipts));
        mp_write_uint(wr, u64::from(if has_receipts { MARK_SEGMENT_V2 } else { MARK_SEGMENT_V1 }));
        mp_write_array_len(wr, self.rows.len());
        for row in &self.rows {
            mp_write_array_len(wr, 3);
            mp_write_str(wr, &row.id);
            mp_write_uint(wr, u64::from(row.revision));
            mp_write_array_len(wr, row.versions.len());
            for version in &row.versions {
                if let Some(mark) = version {
                    write_mark(wr, mark);
                } else {
                    wr.push(0xc0);
                }
            }
        }
        if has_receipts {
            mp_write_array_len(wr, self.receipts.len());
            for receipt in &self.receipts {
                mp_write_bin(wr, receipt);
            }
        }
    }

    fn decode_msgpack(rd: &mut MpReader<'_>) -> Result<Self, VaultError> {
        let len = rd.read_array_len();
        let has_receipts = match (rd.read_u8(), len) {
            (MARK_SEGMENT_V1, 2) => false,
            (MARK_SEGMENT_V2, 3) => true,
            _ => return Err(invalid_login_marks()),
        };
        let row_count = rd.read_array_len() as usize;
        if row_count > MAX_LOGIN_MARK_ROWS {
            return Err(invalid_login_marks());
        }
        let mut rows = Vec::with_capacity(row_count);
        for _ in 0..row_count {
            rd.require_array_len(3);
            let id = rd.read_bounded_string(MARK_ID_BYTES);
            let revision = u32::try_from(rd.read_u64()).map_err(|_| invalid_login_marks())?;
            let version_count = rd.read_array_len() as usize;
            if version_count == 0 || version_count > MAX_LOGIN_MARK_VERSIONS {
                return Err(invalid_login_marks());
            }
            let mut versions = Vec::with_capacity(version_count);
            for _ in 0..version_count {
                versions.push(read_optional(rd, read_mark));
            }
            rd.finish()?;
            rows.push(LoginMarkRecord { id, revision, versions });
        }
        let mut receipts = Vec::new();
        if has_receipts {
            let receipt_count = rd.read_array_len() as usize;
            if receipt_count == 0 || receipt_count > MAX_LOGIN_MARK_RECEIPTS {
                return Err(invalid_login_marks());
            }
            receipts.reserve_exact(receipt_count);
            for _ in 0..receipt_count {
                if rd.byte() != 0xc4 || rd.byte() != 32 {
                    return Err(invalid_login_marks());
                }
                receipts.push(rd.take(32).try_into().map_err(|_| invalid_login_marks())?);
            }
        }
        rd.finish()?;
        let marks = Self { rows, receipts };
        marks.validate()?;
        Ok(marks)
    }
}

fn write_anchor(wr: &mut Vec<u8>, anchor: &MarkAnchor) {
    mp_write_array_len(wr, 2);
    mp_write_opt_str(wr, &anchor.id);
    mp_write_opt_str(wr, &anchor.name);
}

fn write_mark(wr: &mut Vec<u8>, mark: &LoginMark) {
    mp_write_array_len(wr, 4);
    mp_write_str(wr, &mark.origin);
    mp_write_str(wr, &mark.route);
    write_anchor(wr, &mark.form);
    mp_write_array_len(wr, 3);
    for field in &mark.fields {
        if let Some(field) = field {
            mp_write_array_len(wr, 2);
            write_anchor(wr, &field.anchor);
            mp_write_str(wr, &field.kind);
        } else {
            wr.push(0xc0);
        }
    }
}

fn read_optional<T>(rd: &mut MpReader<'_>, read: impl FnOnce(&mut MpReader<'_>) -> T) -> Option<T> {
    if !rd.err && rd.buf.get(rd.pos) == Some(&0xc0) {
        rd.pos += 1;
        None
    } else {
        Some(read(rd))
    }
}

fn read_anchor(rd: &mut MpReader<'_>) -> MarkAnchor {
    rd.require_array_len(2);
    fn attribute(rd: &mut MpReader<'_>) -> String {
        rd.read_bounded_string(MAX_MARK_ATTRIBUTE_BYTES)
    }
    MarkAnchor { id: read_optional(rd, attribute), name: read_optional(rd, attribute) }
}

fn read_field(rd: &mut MpReader<'_>) -> MarkField {
    rd.require_array_len(2);
    MarkField {
        anchor: read_anchor(rd),
        kind: rd.read_bounded_string(MAX_MARK_FIELD_KIND_BYTES),
    }
}

fn read_mark(rd: &mut MpReader<'_>) -> LoginMark {
    rd.require_array_len(4);
    let origin = rd.read_bounded_string(MAX_MARK_ORIGIN_BYTES);
    let route = rd.read_bounded_string(MARK_ROUTE_BYTES);
    let form = read_anchor(rd);
    rd.require_array_len(3);
    let fields = std::array::from_fn(|_| read_optional(rd, read_field));
    LoginMark { origin, route, form, fields }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_mark_receipts_have_a_bounded_canonical_wire_format() {
        let legacy = [0x92, MARK_SEGMENT_V1, 0x90];
        let state: LoginMarkState = MpReader::new(&legacy).decode_object().unwrap();
        assert!(state.receipts.is_empty());
        let mut encoded = Vec::new();
        state.encode_msgpack(&mut encoded);
        assert_eq!(encoded, legacy);

        let state = LoginMarkState { receipts: vec![[1; 32], [2; 32]], ..state };
        encoded.clear();
        state.encode_msgpack(&mut encoded);
        assert_eq!(encoded[..4], [0x93, MARK_SEGMENT_V2, 0x90, 0x92]);
        assert_eq!(MpReader::new(&encoded).decode_object::<LoginMarkState>().unwrap(), state);

        let repeated = LoginMarkState { receipts: vec![[1; 32], [1; 32]], ..state };
        let mut noncanonical = Vec::new();
        repeated.encode_msgpack(&mut noncanonical);
        assert!(MpReader::new(&noncanonical).decode_object::<LoginMarkState>().is_err());
        let mut oversized = vec![0x93, MARK_SEGMENT_V2, 0x90];
        mp_write_array_len(&mut oversized, MAX_LOGIN_MARK_RECEIPTS + 1);
        assert!(MpReader::new(&oversized).decode_object::<LoginMarkState>().is_err());
    }
}
