use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use subtle::ConstantTimeEq;
use vault_core::crypto::VaultKeyHierarchy;
use vault_core::error::VaultError;
use vault_core::json_lite::JVal;
use vault_core::login_marks::{LoginMark, LoginMarkRecord, LoginMarkState, MAX_LOGIN_MARK_RECEIPTS, MAX_LOGIN_MARK_ROWS, MAX_LOGIN_MARK_VERSIONS, MarkAnchor, MarkField, valid_login_mark_id};
use vault_core::model::VaultSnapshot;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{batch, remote::{self, Replayed}};

fn invalid() -> VaultError {
    VaultError::InvalidInput("InvalidLoginMark".into())
}

fn stale() -> VaultError {
    VaultError::InvalidInput("LoginMarkChanged".into())
}

fn limit() -> VaultError {
    VaultError::InvalidInput("LoginMarkLimit".into())
}

pub(crate) fn is_limit(error: &VaultError) -> bool {
    matches!(error, VaultError::InvalidInput(detail) if detail == "LoginMarkLimit")
}

fn validate_output(state: &LoginMarkState) -> Result<(), VaultError> {
    if state.rows.len() > MAX_LOGIN_MARK_ROWS || state.receipts.len() > MAX_LOGIN_MARK_RECEIPTS ||
        state.rows.iter().any(|row| row.versions.len() > MAX_LOGIN_MARK_VERSIONS) {
        return Err(limit());
    }
    validate_state(Some(state))
}

fn validate_origin(mark: &LoginMark) -> Result<(), VaultError> {
    let origin = url::Url::parse(&mark.origin).map_err(|_| invalid())?;
    if !matches!(origin.scheme(), "http" | "https") || origin.origin().ascii_serialization() != mark.origin {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn validate_state(state: Option<&LoginMarkState>) -> Result<(), VaultError> {
    if let Some(state) = state {
        state.validate()?;
        // Many rules share an origin. Parse each origin only once.
        let mut seen = BTreeSet::new();
        for mark in state.rows.iter().flat_map(|row| row.versions.iter().flatten()) {
            if seen.insert(mark.origin.as_str()) {
                validate_origin(mark)?;
            }
        }
    }
    Ok(())
}

fn next_revision(revision: u32) -> Result<u32, VaultError> {
    revision.checked_add(1).ok_or_else(limit)
}

fn indexed(state: Option<&LoginMarkState>) -> BTreeMap<&str, &LoginMarkRecord> {
    state.into_iter().flat_map(|state| &state.rows).map(|row| (row.id.as_str(), row)).collect()
}

fn same_versions(left: Option<&LoginMarkRecord>, right: Option<&LoginMarkRecord>) -> bool {
    left.map(|row| &row.versions) == right.map(|row| &row.versions)
}

fn independent_fields(base: &LoginMark, ours: &LoginMark, theirs: &LoginMark) -> Option<LoginMark> {
    if [ours, theirs].iter().any(|mark| mark.origin != base.origin || mark.route != base.route || mark.form != base.form) {
        return None;
    }
    let mut output = base.clone();
    for (index, field) in output.fields.iter_mut().enumerate() {
        let (base, ours, theirs) = (&base.fields[index], &ours.fields[index], &theirs.fields[index]);
        *field = if ours == theirs || theirs == base {
            ours.clone()
        } else if ours == base {
            theirs.clone()
        } else {
            return None;
        };
    }
    if base.form.id.is_none() && base.form.name.is_none() && !output.fields.iter().zip(&base.fields)
        .any(|(field, prior)| field.is_some() && field == prior) {
        return None;
    }
    // Independently valid edits could together target the same input.
    output.validate().ok()?;
    Some(output)
}

fn was_considered(base: &LoginMarkRecord, old: &LoginMarkRecord) -> bool {
    base.versions.len() > 1 && old.revision <= base.revision &&
        old.versions.iter().all(|candidate| base.versions.contains(candidate))
}

fn merge_row(
    id: &str, base: Option<&LoginMarkRecord>, ours: Option<&LoginMarkRecord>, theirs: Option<&LoginMarkRecord>,
) -> Result<LoginMarkRecord, VaultError> {
    // Each row remains present after a deletion. An absent row conveys no deletion.
    let ours = ours.or(base);
    let theirs = theirs.or(base);
    let max_revision = [base, ours, theirs].into_iter().flatten().map(|row| row.revision).max().ok_or_else(invalid)?;
    let unchanged = |branch: Option<&LoginMarkRecord>| same_versions(base, branch) ||
        (base.zip(branch).is_some_and(|(base, branch)| was_considered(base, branch)));
    let selected = match (unchanged(ours), unchanged(theirs)) {
        (true, true) => base,
        (true, false) => theirs,
        (false, true) => ours,
        (false, false) if same_versions(ours, theirs) => ours,
        (false, false) => None,
    };
    let (versions, revision) = if let Some(row) = selected {
        (row.versions.clone(), max_revision)
    } else {
        let (ours, theirs) = ours.zip(theirs).ok_or_else(invalid)?;
        let combined = match (base.map(|row| row.versions.as_slice()), ours.versions.as_slice(), theirs.versions.as_slice()) {
            (Some([Some(base)]), [Some(ours)], [Some(theirs)]) => independent_fields(base, ours, theirs),
            _ => None,
        };
        let mut versions = if let Some(mark) = combined {
            vec![Some(mark)]
        } else {
            let beyond_resolution = |side: &LoginMarkRecord, other: &LoginMarkRecord| {
                base.filter(|base| base.versions.len() > 1 && side.versions.len() > 1 &&
                    other.versions.len() == 1 && other.revision > base.revision)
            };
            let mut versions = Vec::new();
            for (side, other) in [(ours, theirs), (theirs, ours)] {
                let known = beyond_resolution(side, other);
                versions.extend(side.versions.iter().filter(|candidate| {
                    known.is_none_or(|known| !known.versions.contains(candidate))
                }).cloned());
            }
            versions
        };
        versions.sort();
        versions.dedup();
        let revision = if versions == ours.versions || versions == theirs.versions {
            max_revision
        } else {
            next_revision(max_revision)?
        };
        (versions, revision)
    };
    Ok(LoginMarkRecord { id: id.into(), revision, versions })
}

pub(crate) fn merge_states(
    base: Option<&LoginMarkState>, ours: Option<&LoginMarkState>, theirs: Option<&LoginMarkState>,
) -> Result<Option<LoginMarkState>, VaultError> {
    if base.is_none() && ours.is_none() && theirs.is_none() {
        return Ok(None);
    }
    let receipts: BTreeSet<_> = [base, ours, theirs].into_iter().flatten()
        .flat_map(|state| state.receipts.iter().copied()).collect();
    let (base, ours, theirs) = (indexed(base), indexed(ours), indexed(theirs));
    let ids: BTreeSet<_> = base.keys().chain(ours.keys()).chain(theirs.keys()).copied().collect();
    let rows = ids.into_iter()
        .map(|id| merge_row(id, base.get(id).copied(), ours.get(id).copied(), theirs.get(id).copied()))
        .collect::<Result<_, _>>()?;
    let output = LoginMarkState { rows, receipts: receipts.into_iter().collect() };
    validate_output(&output)?;
    Ok(Some(output))
}

type Scope<'a> = (&'a str, &'a str);
type FormTarget<'a> = (Scope<'a>, &'a MarkAnchor);

fn root(parent: &mut [usize], mut index: usize) -> usize {
    while parent[index] != index {
        let next = parent[index];
        parent[index] = parent[next];
        index = next;
    }
    index
}

fn connect(parent: &mut [usize], left: usize, right: usize) {
    let (left, right) = (root(parent, left), root(parent, right));
    parent[left.max(right)] = left.min(right);
}

pub(crate) fn conflict_groups(state: Option<&LoginMarkState>) -> Vec<Vec<usize>> {
    let Some(state) = state else { return Vec::new(); };
    let mut parent: Vec<_> = (0..state.rows.len()).collect();
    let mut named_roles = BTreeMap::<(FormTarget, usize), usize>::new();
    let mut locators = BTreeMap::<(FormTarget, &MarkField), usize>::new();
    for (index, row) in state.rows.iter().enumerate() {
        for mark in row.versions.iter().flatten() {
            let form = ((mark.origin.as_str(), mark.route.as_str()), &mark.form);
            let named = mark.form.id.is_some() || mark.form.name.is_some();
            for (role, field) in mark.fields.iter().enumerate() {
                let Some(field) = field else { continue; };
                // A page may reuse a form anchor for distinct login steps. A shared
                // locator or competing use of the same role on a named form is ambiguous.
                if let Some(previous) = locators.insert((form, field), index) {
                    connect(&mut parent, index, previous);
                }
                if named && let Some(previous) = named_roles.insert((form, role), index) {
                    connect(&mut parent, index, previous);
                }
            }
        }
    }
    let mut groups = BTreeMap::<usize, Vec<usize>>::new();
    for index in 0..state.rows.len() {
        let leader = root(&mut parent, index);
        if leader != index || state.rows[index].versions.len() > 1 {
            let members = groups.entry(leader).or_insert_with(|| vec![leader]);
            if leader != index { members.push(index); }
        }
    }
    groups.into_values().collect()
}

pub(crate) fn conflict_count(state: Option<&LoginMarkState>) -> u32 {
    conflict_groups(state).len() as u32
}

#[derive(Default)]
pub(crate) struct ImportSummary {
    pub present: bool,
    pub added: u32,
    pub identical: u32,
    pub conflicts: u32,
    pub removed: u32,
    pub changed: bool,
    pub unavailable: bool,
}

fn live_row(row: &LoginMarkRecord) -> bool {
    row.versions.iter().any(Option::is_some)
}

fn rejection_receipt(keys: &VaultKeyHierarchy, id: &str, candidate: Option<&LoginMark>) -> [u8; 32] {
    let mut material = Zeroizing::new(b"vault:login-marks:rejected:v1\0".to_vec());
    material.extend_from_slice(id.as_bytes());
    if let Some(mark) = candidate {
        let canonical = Zeroizing::new(mark.to_json_value().stringify());
        material.extend_from_slice(canonical.as_bytes());
    }
    keys.compute_state_mac(&material)
}

pub(crate) fn import_marks(
    keys: &VaultKeyHierarchy, current: Option<&LoginMarkState>, incoming: Option<&LoginMarkState>, same_lineage: bool,
) -> Result<(Option<LoginMarkState>, ImportSummary), VaultError> {
    let mut summary = ImportSummary { present: incoming.is_some(), ..ImportSummary::default() };
    let Some(incoming) = incoming else { return Ok((current.cloned(), summary)); };
    validate_state(Some(incoming))?;
    let receipts = current.map_or(&[][..], |state| state.receipts.as_slice());
    let mut output: BTreeMap<_, _> = indexed(current).into_iter().map(|(id, row)| (id, row.clone())).collect();
    let mut singletons: BTreeSet<_> = output.values().filter_map(|row| {
        if let [Some(mark)] = row.versions.as_slice() { Some(mark.clone()) } else { None }
    }).collect();
    let mut touched = BTreeSet::new();
    let mut introduced = BTreeSet::new();
    for row in &incoming.rows {
        let id = row.id.as_str();
        let mut versions = row.versions.clone();
        if !same_lineage {
            versions.retain(Option::is_some);
        }
        if !receipts.is_empty() {
            let newer_tombstone = same_lineage && output.get(id).is_some_and(|current| row.revision > current.revision);
            versions.retain(|candidate| {
                // A newer authenticated deletion still needs review.
                (candidate.is_none() && newer_tombstone) ||
                    receipts.binary_search(&rejection_receipt(keys, id, candidate.as_ref())).is_err()
            });
        }
        if versions.is_empty() {
            continue;
        }
        if let [Some(mark)] = versions.as_slice() {
            if singletons.contains(mark) {
                summary.identical += 1;
                continue;
            }
        }
        if let Some(old) = output.get_mut(id) {
            if versions.iter().all(|mark| old.versions.contains(mark)) {
                summary.identical += 1;
                continue;
            }
            // A target tombstone rejects old source copies and foreign copies of the same ID.
            if !live_row(old) && (!same_lineage || row.revision < old.revision) {
                continue;
            }
            // A backup has no common version for the individual rule. A proven same-vault
            // tombstone can take part in review, but cannot discard a possibly concurrent edit.
            if let [Some(mark)] = old.versions.as_slice() {
                singletons.remove(mark);
            }
            old.versions.extend(versions);
            old.versions.sort();
            old.versions.dedup();
            old.revision = next_revision(old.revision.max(row.revision))?;
        } else {
            if let [Some(mark)] = versions.as_slice() {
                singletons.insert(mark.clone());
            }
            if versions.iter().any(Option::is_some) {
                introduced.insert(id);
            }
            output.insert(id, LoginMarkRecord { id: row.id.clone(), revision: row.revision, versions });
        }
        touched.insert(id);
    }
    if touched.is_empty() {
        return Ok((current.cloned(), summary));
    }
    let output = LoginMarkState { rows: output.into_values().collect(), receipts: receipts.to_vec() };
    validate_output(&output)?;
    for group in conflict_groups(Some(&output)) {
        if group.iter().any(|&index| touched.contains(output.rows[index].id.as_str())) {
            summary.conflicts += 1;
            for index in group {
                introduced.remove(output.rows[index].id.as_str());
            }
        }
    }
    summary.added = introduced.len() as u32;
    summary.changed = true;
    Ok((Some(output), summary))
}

#[derive(Default)]
pub(crate) struct RestoreSummary {
    pub present: bool,
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
    pub conflicts: u32,
    pub unavailable: bool,
}

impl RestoreSummary {
    pub(crate) fn to_json(&self) -> String {
        JVal::Obj(vec![
            ("present", JVal::Bool(self.present)),
            ("added", JVal::Uint(self.added.into())),
            ("changed", JVal::Uint(self.changed.into())),
            ("removed", JVal::Uint(self.removed.into())),
            ("conflicts", JVal::Uint(self.conflicts.into())),
            ("unavailable", JVal::Bool(self.unavailable)),
        ]).stringify()
    }
}

pub(crate) fn restore_marks(
    current: Option<&LoginMarkState>, history: Option<&LoginMarkState>,
) -> Result<(Option<LoginMarkState>, RestoreSummary), VaultError> {
    let mut summary = RestoreSummary { present: history.is_some(), ..RestoreSummary::default() };
    let Some(history) = history else { return Ok((current.cloned(), summary)); };
    let receipts = current.map_or_else(Vec::new, |state| state.receipts.clone());
    let (before, history) = (indexed(current), indexed(Some(history)));
    let ids: BTreeSet<_> = before.keys().chain(history.keys()).copied().collect();
    let mut rows = Vec::with_capacity(ids.len());
    for id in ids {
        let old = before.get(id).copied();
        let historic = history.get(id).copied();
        let versions: &[Option<LoginMark>] = historic.map_or(&[None][..], |row| row.versions.as_slice());
        if let Some(row) = old.filter(|row| row.versions == versions) {
            rows.push(row.clone());
            continue;
        }
        let revision = old.into_iter().chain(historic).map(|row| row.revision).max().ok_or_else(invalid)?;
        let was_live = old.is_some_and(live_row);
        let will_be_live = historic.is_some_and(live_row);
        match (was_live, will_be_live) {
            (false, true) => summary.added += 1,
            (true, true) => summary.changed += 1,
            (true, false) => summary.removed += 1,
            (false, false) => {}
        }
        rows.push(LoginMarkRecord { id: id.into(), revision: next_revision(revision)?, versions: versions.to_vec() });
    }
    let output = LoginMarkState { rows, receipts };
    validate_output(&output)?;
    summary.conflicts = conflict_count(Some(&output));
    Ok((Some(output), summary))
}

fn input_fields(value: &JVal, keys: &[&str]) -> Result<(), VaultError> {
    let JVal::ParsedObj(fields) = value else { return Err(invalid()); };
    if fields.len() != keys.len() || keys.iter().any(|&key| fields.iter().filter(|(field, _)| field == key).count() != 1) {
        return Err(invalid());
    }
    Ok(())
}

fn field<'a>(input: &'a JVal, key: &str) -> Result<&'a JVal, VaultError> {
    input.get_field(key).ok_or_else(invalid)
}

fn id(input: &JVal) -> Result<&str, VaultError> {
    field(input, "id")?.as_str().filter(|id| valid_login_mark_id(id)).ok_or_else(invalid)
}

fn revision(input: &JVal) -> Result<u32, VaultError> {
    field(input, "revision")?.as_u64().and_then(|value| u32::try_from(value).ok()).filter(|value| *value > 0).ok_or_else(invalid)
}

fn login_mark(input: &JVal) -> Result<LoginMark, VaultError> {
    let mark = LoginMark::from_json_value(input)?;
    validate_origin(&mark)?;
    Ok(mark)
}

fn expected_row(input: &JVal) -> Result<Option<LoginMarkRecord>, VaultError> {
    if matches!(input, JVal::Null) {
        return Ok(None);
    }
    input_fields(input, &["id", "revision", "versions"])?;
    let versions = field(input, "versions")?.as_array().ok_or_else(invalid)?;
    if versions.len() != 1 {
        return Err(stale());
    }
    Ok(Some(LoginMarkRecord {
        id: id(input)?.into(), revision: revision(input)?,
        versions: vec![if matches!(versions[0], JVal::Null) { None } else { Some(login_mark(&versions[0])?) }],
    }))
}

fn token(keys: &VaultKeyHierarchy, snapshot: &VaultSnapshot, group: &[usize], state: &LoginMarkState) -> String {
    let mut material = Zeroizing::new(b"vault:login-marks:resolve:v1\0".to_vec());
    material.extend_from_slice(&snapshot.state_mac);
    for &index in group {
        material.extend_from_slice(state.rows[index].id.as_bytes());
    }
    let mut out = String::with_capacity(64);
    for byte in keys.compute_state_mac(&material) {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn change(
    keys: &VaultKeyHierarchy, snapshot: &VaultSnapshot, input: &JVal,
) -> Result<Option<LoginMarkState>, VaultError> {
    let original = snapshot.login_marks.as_ref();
    let mut output = original.cloned().unwrap_or_default();
    match field(input, "op")?.as_str().ok_or_else(invalid)? {
        op @ ("upsert" | "delete") => {
            let inserting = op == "upsert";
            let fields: &[_] = if inserting { &["op", "id", "expected", "mark"] } else { &["op", "id", "expected"] };
            input_fields(input, fields)?;
            let id = id(input)?;
            let expected = expected_row(field(input, "expected")?)?;
            let index = output.rows.binary_search_by(|row| row.id.as_str().cmp(id));
            if index.ok().map(|index| &output.rows[index]) != expected.as_ref() {
                return Err(stale());
            }
            let replacement = if inserting { Some(login_mark(field(input, "mark")?)?) } else { None };
            match index {
                Ok(index) => {
                    if conflict_groups(original).iter().any(|group| group.contains(&index)) {
                        return Err(stale());
                    }
                    let row = &mut output.rows[index];
                    let Some(prior) = row.versions[0].as_ref() else { return Err(stale()); };
                    if replacement.as_ref().is_some_and(|mark| mark.origin != prior.origin || mark.route != prior.route) {
                        return Err(invalid());
                    }
                    if row.versions[0] != replacement {
                        row.versions = vec![replacement];
                        row.revision = next_revision(row.revision)?;
                    }
                }
                Err(index) if inserting => output.rows.insert(index, LoginMarkRecord {
                    id: id.into(), revision: 1, versions: vec![replacement],
                }),
                Err(_) => return Err(stale()),
            }
        }
        "migrate" => {
            input_fields(input, &["op", "rows"])?;
            let rows = field(input, "rows")?.as_array().ok_or_else(invalid)?;
            if rows.len() > MAX_LOGIN_MARK_ROWS { return Err(limit()); }
            let mut seen = BTreeSet::new();
            for row in rows {
                input_fields(row, &["id", "revision", "mark"])?;
                let id = id(row)?;
                let revision = revision(row)?;
                let mark = login_mark(field(row, "mark")?)?;
                if !seen.insert(id) { return Err(invalid()); }
                if let Err(index) = output.rows.binary_search_by(|row| row.id.as_str().cmp(id)) {
                    output.rows.insert(index, LoginMarkRecord { id: id.into(), revision, versions: vec![Some(mark)] });
                }
            }
        }
        "resolve" => {
            input_fields(input, &["op", "token", "keep"])?;
            let original = original.ok_or_else(stale)?;
            let proof = field(input, "token")?.as_str().filter(|proof| proof.len() == 64).ok_or_else(invalid)?;
            let group = conflict_groups(Some(original)).into_iter().find(|group| {
                bool::from(proof.as_bytes().ct_eq(token(keys, snapshot, group, original).as_bytes()))
            }).ok_or_else(stale)?;
            let keep = field(input, "keep")?;
            let keep = if matches!(keep, JVal::Null) {
                None
            } else {
                input_fields(keep, &["id", "index"])?;
                let id = id(keep)?;
                let candidate = field(keep, "index")?.as_u64().and_then(|index| usize::try_from(index).ok()).ok_or_else(invalid)?;
                let index = group.iter().copied().find(|&index| original.rows[index].id == id).ok_or_else(stale)?;
                let chosen = original.rows[index].versions.get(candidate).ok_or_else(stale)?.clone();
                Some((index, chosen))
            };
            let mut receipts: BTreeSet<_> = output.receipts.into_iter().collect();
            for index in group {
                let row = &mut output.rows[index];
                let chosen = keep.as_ref().filter(|(chosen, _)| *chosen == index).and_then(|(_, mark)| mark.clone());
                for rejected in row.versions.iter().filter(|candidate| **candidate != chosen) {
                    receipts.insert(rejection_receipt(keys, &row.id, rejected.as_ref()));
                }
                row.versions = vec![chosen];
                row.revision = next_revision(row.revision)?;
            }
            output.receipts = receipts.into_iter().collect();
        }
        _ => return Err(invalid()),
    }
    if original.map_or(output.rows.is_empty(), |original| *original == output) {
        return Ok(None);
    }
    validate_output(&output)?;
    Ok(Some(output))
}

pub(crate) fn read_verified(
    keys: &VaultKeyHierarchy, vault: &str, epoch: u64, head: &[u8], snap: &[u8],
) -> Result<VaultSnapshot, VaultError> {
    let snapshot = crate::verified_snapshot(keys, vault, epoch, head, snap)?;
    batch::check_snapshot(keys, &snapshot)?;
    validate_state(snapshot.login_marks.as_ref())?;
    Ok(snapshot)
}

#[wasm_bindgen]
pub fn wasm_sync_login_marks_read(key: Vec<u8>, wrap: Vec<u8>, head: &[u8], snap: &[u8]) -> Result<String, JsValue> {
    let (key, wrap) = (Zeroizing::new(key), Zeroizing::new(wrap));
    let (vault, epoch, keys) = crate::keys(&key, &wrap)?;
    let snapshot = read_verified(&keys, &vault, epoch, head, snap)?;
    let state = snapshot.login_marks.as_ref();
    let groups = state.map_or_else(Vec::new, |state| {
        conflict_groups(Some(state)).into_iter().map(|group| JVal::Obj(vec![
            ("ids", JVal::Arr(group.iter().map(|&index| JVal::Str(state.rows[index].id.clone())).collect())),
            ("token", JVal::Str(token(&keys, &snapshot, &group, state))),
        ])).collect()
    });
    let mut output = state.map_or_else(|| JVal::Obj(vec![("rows", JVal::Arr(Vec::new()))]), LoginMarkState::to_json_value);
    if let JVal::Obj(fields) = &mut output {
        fields.push(("supported", JVal::Bool(state.is_some())));
        fields.push(("conflicts", JVal::Arr(groups)));
    }
    Ok(output.stringify())
}

#[wasm_bindgen]
pub fn wasm_sync_login_marks_change(
    key: Vec<u8>, wrap: Vec<u8>, head: &[u8], snap: &[u8], input: String, now: f64,
) -> Result<Option<Replayed>, JsValue> {
    let (key, wrap, input) = (Zeroizing::new(key), Zeroizing::new(wrap), Zeroizing::new(input));
    if input.len() > 2 * 1024 * 1024 || !now.is_finite() || now < 0.0 || now.fract() != 0.0 || now >= 9_007_199_254_740_991.0 {
        return Err(invalid().into());
    }
    let (vault, epoch, keys) = crate::keys(&key, &wrap)?;
    let mut snapshot = read_verified(&keys, &vault, epoch, head, snap)?;
    let Some(output) = change(&keys, &snapshot, &JVal::parse(&input)?)? else { return Ok(None); };
    snapshot.login_marks = Some(output);
    snapshot.hlc_timestamp = snapshot.hlc_timestamp.max(now as u64).saturating_add(1);
    Ok(Some(remote::materialize(&keys, head, snapshot)?))
}

#[wasm_bindgen]
pub fn wasm_sync_keep_local_login_marks(
    key: Vec<u8>, wrap: Vec<u8>, previous_head: &[u8], previous: &[u8], next_head: &[u8], next: &[u8],
) -> Result<Option<Replayed>, JsValue> {
    let (key, wrap) = (Zeroizing::new(key), Zeroizing::new(wrap));
    let (vault, epoch, keys) = crate::keys(&key, &wrap)?;
    let mut previous = read_verified(&keys, &vault, epoch, previous_head, previous)?;
    let mut next = read_verified(&keys, &vault, epoch, next_head, next)?;
    if next.login_marks == previous.login_marks { return Ok(None); }
    next.login_marks = previous.login_marks.take();
    next.hlc_timestamp = next.hlc_timestamp.max(previous.hlc_timestamp);
    Ok(Some(remote::materialize(&keys, next_head, next)?))
}
