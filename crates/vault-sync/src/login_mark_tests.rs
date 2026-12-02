use crate::login_marks::{change, conflict_groups, import_marks, merge_states, restore_marks};
use crate::remote::{self, Replayed};
use vault_core::crypto::{KdfParams, VaultKeyHierarchy};
use vault_core::json_lite::JVal;
use vault_core::login_marks::{LoginMark, LoginMarkRecord, LoginMarkState, MarkAnchor, MarkField};
use vault_core::model::VaultSnapshot;

const FIRST: &str = "23262a46-a88d-42fd-8ad7-000000000001";
const SECOND: &str = "23262a46-a88d-42fd-8ad7-000000000002";
const THIRD: &str = "23262a46-a88d-42fd-8ad7-000000000003";

fn anchor(id: &str) -> MarkAnchor {
    MarkAnchor { id: Some(id.into()), name: None }
}

fn field(id: &str, kind: &str) -> Option<MarkField> {
    Some(MarkField { anchor: anchor(id), kind: kind.into() })
}

pub(crate) fn mark(form: &str, user: &str, pass: &str) -> LoginMark {
    LoginMark {
        origin: "https://login.example".into(), route: "0".repeat(64), form: anchor(form),
        fields: [field(user, "text"), field(pass, "password"), None],
    }
}

fn row(id: &str, revision: u32, mut versions: Vec<Option<LoginMark>>) -> LoginMarkRecord {
    versions.sort();
    LoginMarkRecord { id: id.into(), revision, versions }
}

fn state(rows: Vec<LoginMarkRecord>) -> LoginMarkState {
    let output = LoginMarkState { rows, receipts: Vec::new() };
    assert!(output.validate().is_ok());
    output
}

#[test]
fn independent_field_edits_merge_without_switching_forms() {
    let base = state(vec![row(FIRST, 1, vec![Some(mark("fixture", "user", "pass"))])]);
    let ours = state(vec![row(FIRST, 2, vec![Some(mark("fixture", "newUser", "pass"))])]);
    let theirs = state(vec![row(FIRST, 2, vec![Some(mark("fixture", "user", "newPass"))])]);
    let output = merge_states(Some(&base), Some(&ours), Some(&theirs)).unwrap().unwrap();
    assert!(output == state(vec![row(FIRST, 3, vec![Some(mark("fixture", "newUser", "newPass"))])]));
    assert!(conflict_groups(Some(&output)).is_empty());
    assert!(Some(output) == merge_states(Some(&base), Some(&theirs), Some(&ours)).unwrap());

    let moved = state(vec![row(FIRST, 2, vec![Some(mark("otherForm", "user", "newPass"))])]);
    let output = merge_states(Some(&base), Some(&ours), Some(&moved)).unwrap().unwrap();
    assert_eq!(conflict_groups(Some(&output)), vec![vec![0]]);
}

#[test]
fn edit_delete_conflict_is_deterministic_and_a_resolved_row_survives_replay() {
    let base = state(vec![row(FIRST, 1, vec![Some(mark("fixture", "user", "pass"))])]);
    let ours = state(vec![row(FIRST, 2, vec![Some(mark("fixture", "localUser", "pass"))])]);
    let other_edit = state(vec![row(FIRST, 2, vec![Some(mark("fixture", "remoteUser", "pass"))])]);
    let disagreement = merge_states(Some(&base), Some(&ours), Some(&other_edit)).unwrap().unwrap();
    assert!(disagreement.rows[0].versions == vec![ours.rows[0].versions[0].clone(), other_edit.rows[0].versions[0].clone()]);

    let deletion = state(vec![row(FIRST, 2, vec![None])]);
    let output = merge_states(Some(&base), Some(&ours), Some(&deletion)).unwrap().unwrap();
    assert!(output.rows[0].versions == vec![None, ours.rows[0].versions[0].clone()]);
    assert_eq!(conflict_groups(Some(&output)), vec![vec![0]]);
    assert!(Some(output.clone()) == merge_states(Some(&base), Some(&deletion), Some(&ours)).unwrap());
    assert!(Some(output.clone()) == merge_states(Some(&base), Some(&output), Some(&ours)).unwrap());
    assert!(Some(output.clone()) == merge_states(Some(&output), Some(&deletion), Some(&ours)).unwrap());
    let resolved = state(vec![row(FIRST, 4, vec![None])]);
    assert!(Some(resolved.clone()) == merge_states(Some(&output), Some(&resolved), Some(&output)).unwrap());
    assert!(Some(resolved.clone()) == merge_states(Some(&output), Some(&ours), Some(&resolved)).unwrap());
    assert!(Some(resolved.clone()) == merge_states(Some(&resolved), Some(&resolved), None).unwrap());
}

#[test]
fn same_target_ids_form_one_conflict_and_other_steps_stay_available() {
    let ours = state(vec![row(FIRST, 1, vec![Some(mark("fixture", "firstUser", "pass"))])]);
    let theirs = state(vec![
        row(SECOND, 1, vec![Some(mark("fixture", "secondUser", "pass"))]),
        row(THIRD, 1, vec![Some(mark("otherForm", "thirdUser", "pass"))]),
    ]);
    let output = merge_states(None, Some(&ours), Some(&theirs)).unwrap().unwrap();
    assert_eq!(conflict_groups(Some(&output)), vec![vec![0, 1]]);
    let mut alternate_route = mark("fixture", "secondUser", "pass");
    alternate_route.route = "1".repeat(64);
    let multi_step = state(vec![row(SECOND, 1, vec![Some(alternate_route)])]);
    let output = merge_states(None, Some(&ours), Some(&multi_step)).unwrap().unwrap();
    assert!(conflict_groups(Some(&output)).is_empty());
}

#[test]
fn a_reused_form_anchor_can_have_independent_login_steps() {
    let mut username = mark("shared", "firstStep", "unused");
    username.fields[1] = None;
    let mut password = mark("shared", "unused", "secondStep");
    password.fields[0] = None;
    let original = state(vec![row(FIRST, 1, vec![Some(username.clone())]),
        row(SECOND, 1, vec![Some(password)])]);
    assert!(conflict_groups(Some(&original)).is_empty());

    username.fields[0] = field("alternateFirstStep", "text");
    let competing = state(vec![row(THIRD, 1, vec![Some(username)])]);
    let output = merge_states(None, Some(&original), Some(&competing)).unwrap().unwrap();
    assert_eq!(conflict_groups(Some(&output)), vec![vec![0, 2]]);
}

#[test]
fn imports_dedupe_content_and_never_follow_foreign_tombstones() {
    let fixture = Fixture::new();
    let old = mark("fixture", "user", "pass");
    let original = state(vec![row(FIRST, 2, vec![Some(old.clone())])]);
    let incoming = state(vec![row(FIRST, 3, vec![None]), row(SECOND, 1, vec![Some(old)])]);
    let (output, summary) = import_marks(&fixture.keys, Some(&original), Some(&incoming), false).unwrap();
    assert!(output == Some(original.clone()));
    assert_eq!(summary.identical, 1);
    assert!(!summary.changed);
    assert_eq!(summary.removed, 0);

    let (output, summary) = import_marks(&fixture.keys, Some(&original), Some(&incoming), true).unwrap();
    let output = output.unwrap();
    assert!(output.rows[0].versions[0].is_none());
    assert_eq!(summary.conflicts, 1);
    let (repeated, summary) = import_marks(&fixture.keys, Some(&output), Some(&incoming), true).unwrap();
    assert!(repeated == Some(output));
    assert!(!summary.changed);
}

#[test]
fn restoring_explicit_history_creates_new_revisions_and_missing_data_preserves_current() {
    let current = state(vec![row(FIRST, 5, vec![Some(mark("fixture", "current", "pass"))]),
        row(SECOND, 4, vec![Some(mark("otherForm", "user", "pass"))])]);
    let history = state(vec![row(FIRST, 2, vec![Some(mark("fixture", "old", "pass"))]),
        row(THIRD, 1, vec![Some(mark("thirdForm", "user", "pass"))])]);
    let (output, summary) = restore_marks(Some(&current), Some(&history)).unwrap();
    assert_eq!((summary.added, summary.changed, summary.removed), (1, 1, 1));
    let output = output.unwrap();
    assert_eq!(output.rows[0].revision, 6);
    assert!(output.rows[0].versions == history.rows[0].versions);
    assert!(output.rows[1].versions == vec![None]);
    assert_eq!(output.rows[1].revision, 5);

    let (output, summary) = restore_marks(Some(&current), None).unwrap();
    assert!(output == Some(current));
    assert!(!summary.present);
}

struct Fixture {
    key: Vec<u8>,
    wrap: Vec<u8>,
    head: Vec<u8>,
    snap: Vec<u8>,
    vault: String,
    epoch: u64,
    keys: VaultKeyHierarchy,
}

fn params(salt: u8) -> KdfParams {
    KdfParams { m_cost_kib: 32_768, t_cost: 2, p_cost: 1, salt: [salt; 32] }
}

impl Fixture {
    fn new() -> Self {
        let key = vec![52; 32];
        let (head, snap, _, wrap, vault, epoch) = vault_core::session::initialize_new_vault(
            b"fixture-master-password", params(13), &key, 100,
        ).unwrap();
        let (_, _, keys) = crate::keys(&key, &wrap).unwrap();
        Self { key, wrap, head, snap, vault, epoch, keys }
    }

    fn open(&self, head: &[u8], snap: &[u8]) -> VaultSnapshot {
        crate::verified_snapshot(&self.keys, &self.vault, self.epoch, head, snap).unwrap()
    }

    fn seal(&self, login_marks: Option<LoginMarkState>) -> Replayed {
        let mut snapshot = self.open(&self.head, &self.snap);
        snapshot.login_marks = login_marks;
        remote::materialize(&self.keys, &self.head, snapshot).unwrap()
    }

    fn read(&self, entry: &Replayed) -> JVal {
        JVal::parse(&crate::wasm_sync_login_marks_read(self.key.clone(), self.wrap.clone(), &entry.head(), &entry.snap()).unwrap()).unwrap()
    }

    fn change(&self, entry: &Replayed, request: &str) -> Option<Replayed> {
        crate::wasm_sync_login_marks_change(self.key.clone(), self.wrap.clone(), &entry.head(), &entry.snap(), request.into(), 200.).unwrap()
    }

    fn merge(&self, base: &Replayed, left: &Replayed, right: &Replayed) -> Replayed {
        crate::wasm_sync_pack_merge(
            self.key.clone(), self.wrap.clone(), &base.head(), &base.snap(), &left.head(), &left.snap(), &right.head(), &right.snap(),
            &[], &[], &[], None, None,
        ).unwrap()
    }
}

#[test]
fn decisions_bind_the_authenticated_snapshot_and_clear_cross_id_conflicts() {
    let fixture = Fixture::new();
    let base = fixture.seal(None);
    let first = mark("fixtureForm", "uniqueUser", "pass");
    let left = fixture.seal(Some(state(vec![row(FIRST, 1, vec![Some(first.clone())])])));
    let right = fixture.seal(Some(state(vec![
        row(SECOND, 1, vec![Some(mark("fixtureForm", "otherUser", "pass"))]),
        row(THIRD, 1, vec![Some(mark("otherForm", "otherUser", "pass"))]),
    ])));
    let fork = fixture.merge(&base, &left, &right);
    let inspection = crate::wasm_sync_pack_inspect(fixture.key.clone(), fixture.wrap.clone(), &fork.head(), &fork.snap(), &[]).unwrap();
    assert!(inspection.login_marks_supported());
    assert_eq!(inspection.login_mark_conflicts(), 1);
    assert!(!fork.snap().windows(b"uniqueUser".len()).any(|bytes| bytes == b"uniqueUser"));
    let view = fixture.read(&fork);
    let conflict = &view.get_field("conflicts").unwrap().as_array().unwrap()[0];
    let ids: Vec<_> = conflict.get_field("ids").unwrap().as_array().unwrap().iter().map(|id| id.as_str().unwrap()).collect();
    assert_eq!(ids, [FIRST, SECOND]);
    let request = format!(r#"{{"op":"resolve","token":"{}","keep":{{"id":"{FIRST}","index":0}}}}"#, conflict.get_str("token"));
    let mut changed = fixture.open(&fork.head(), &fork.snap());
    // A same-ID, same-revision edit elsewhere still invalidates this authenticated preview.
    changed.login_marks.as_mut().unwrap().rows[2].versions[0] = Some(mark("otherForm", "differentUser", "pass"));
    let edited = remote::materialize(&fixture.keys, &fork.head(), changed).unwrap();
    assert!(change(&fixture.keys, &fixture.open(&edited.head(), &edited.snap()), &JVal::parse(&request).unwrap()).is_err());
    let resolved = fixture.change(&fork, &request).unwrap();
    let result = fixture.open(&resolved.head(), &resolved.snap());
    let rows = &result.login_marks.as_ref().unwrap().rows;
    assert_eq!(resolved.login_mark_conflicts(), 0);
    assert_eq!(rows[0].versions, vec![Some(first)]);
    assert_eq!(rows[1].versions, vec![None]);
    assert_eq!(rows[2].revision, 1);
    assert!(change(&fixture.keys, &result, &JVal::parse(&request).unwrap()).is_err());
    let replayed = fixture.merge(&right, &resolved, &right);
    assert_eq!(fixture.open(&replayed.head(), &replayed.snap()).login_marks, result.login_marks);
}

#[test]
fn migrations_are_idempotent_and_regular_edits_verify_the_observed_content() {
    let fixture = Fixture::new();
    let base = fixture.seal(None);
    let first = mark("fixture", "localUser", "pass");
    let first_json = first.to_json_value().stringify();
    let migration = format!(r#"{{"op":"migrate","rows":[{{"id":"{FIRST}","revision":7,"mark":{first_json}}}]}}"#);
    let migrated = fixture.change(&base, &migration).unwrap();
    assert!(fixture.change(&migrated, &migration).is_none());
    let view = fixture.read(&migrated);
    let original = &view.get_field("rows").unwrap().as_array().unwrap()[0];
    assert_eq!(original.get_u64("revision"), 7);
    let original = original.stringify();
    let replacement = mark("fixture", "editedUser", "pass");
    let replacement_json = replacement.to_json_value().stringify();
    let request = format!(r#"{{"op":"upsert","expected":{original},"id":"{FIRST}","mark":{replacement_json}}}"#);
    let edited = fixture.change(&migrated, &request).unwrap();
    assert!(fixture.change(&edited, &migration).is_none());
    let snapshot = fixture.open(&edited.head(), &edited.snap());
    assert_eq!(snapshot.login_marks.as_ref().unwrap().rows[0].versions, vec![Some(replacement)]);
    assert!(change(&fixture.keys, &snapshot, &JVal::parse(&request).unwrap()).is_err());
    let alternate = fixture.seal(Some(state(vec![row(FIRST, 7, vec![Some(mark("fixture", "alternateUser", "pass"))])])));
    assert!(change(&fixture.keys, &fixture.open(&alternate.head(), &alternate.snap()), &JVal::parse(&request).unwrap()).is_err());
    let mut noncanonical = first;
    noncanonical.origin = "https://127.000.0.1".into();
    let invalid = format!(r#"{{"op":"upsert","expected":null,"id":"{FIRST}","mark":{}}}"#, noncanonical.to_json_value().stringify());
    assert!(change(&fixture.keys, &fixture.open(&base.head(), &base.snap()), &JVal::parse(&invalid).unwrap()).is_err());
}

#[test]
fn marker_only_backups_require_opt_in_and_tombstones_require_the_target_state_key() {
    let fixture = Fixture::new();
    let original = mark("fixture", "hiddenIdentifier", "pass");
    let marked = fixture.seal(Some(state(vec![row(FIRST, 2, vec![Some(original)])])));
    let unmarked = fixture.seal(None);
    let deleted = fixture.seal(Some(state(vec![row(FIRST, 3, vec![None])])));
    let export = |snapshot: &VaultSnapshot| vault_core::sync_codec::export_vaultpack(snapshot, b"fixture-file-password", params(14), 200).unwrap();
    let import = |current: &Replayed, pack: &[u8], confirm, include| crate::wasm_sync_import_pack(
        fixture.key.clone(), fixture.wrap.clone(), &current.head(), &current.snap(), pack.to_vec(),
        "fixture-file-password".into(), 200., confirm, None, include,
    ).unwrap();

    let pack = export(&fixture.open(&marked.head(), &marked.snap()));
    assert!(!pack.windows(b"hiddenIdentifier".len()).any(|bytes| bytes == b"hiddenIdentifier"));
    let preview = import(&unmarked, &pack, false, None);
    assert!(preview.login_marks_present());
    assert!(preview.login_marks_changed());
    assert_eq!(preview.login_marks_added(), 1);
    assert!(preview.snap().is_empty());
    assert!(import(&unmarked, &pack, true, None).snap().is_empty());
    let chosen = import(&unmarked, &pack, true, Some(true));
    assert_eq!((chosen.added(), chosen.updated()), (0, 0));
    assert_eq!(fixture.open(&chosen.head(), &chosen.snap()).login_marks, fixture.open(&marked.head(), &marked.snap()).login_marks);

    let deleted_pack = export(&fixture.open(&deleted.head(), &deleted.snap()));
    let pending = import(&marked, &deleted_pack, true, Some(true));
    assert_eq!(pending.login_marks_conflicts(), 1);
    assert!(fixture.open(&pending.head(), &pending.snap()).login_marks.as_ref().unwrap().rows[0].versions.contains(&None));

    let mut unauthenticated_tombstone = fixture.open(&marked.head(), &marked.snap());
    unauthenticated_tombstone.login_marks = fixture.open(&deleted.head(), &deleted.snap()).login_marks.clone();
    let forged = export(&unauthenticated_tombstone);
    let preserved = import(&marked, &forged, true, Some(true));
    assert_eq!(preserved.login_marks_conflicts(), 0);
    assert!(!preserved.login_marks_changed());
    assert!(preserved.snap().is_empty());
}

#[test]
fn resolving_a_backup_mark_survives_reimport_of_the_same_pack() {
    let source = Fixture::new();
    let target = Fixture::new();
    let existing = mark("fixture", "currentUser", "pass");
    let incoming = mark("fixture", "backupUser", "pass");
    let target_entry = target.seal(Some(state(vec![row(FIRST, 2, vec![Some(existing.clone())])])));
    let export = |fixture: &Fixture, id, revision, version| {
        let entry = fixture.seal(Some(state(vec![row(id, revision, vec![version])])));
        vault_core::sync_codec::export_vaultpack(&fixture.open(&entry.head(), &entry.snap()),
            b"fixture-file-password", params(14), 200).unwrap()
    };
    let import = |head: &[u8], snap: &[u8], pack: &[u8], confirm| crate::wasm_sync_import_pack(
        target.key.clone(), target.wrap.clone(), head, snap, pack.to_vec(),
        "fixture-file-password".into(), 200., confirm, None, Some(true),
    ).unwrap();

    for (id, version, delete) in [
        (FIRST, Some(incoming.clone()), false), (SECOND, Some(incoming.clone()), false),
        (FIRST, Some(incoming.clone()), true), (SECOND, Some(incoming.clone()), true), (FIRST, None, false),
    ] {
        let fixture = if version.is_none() { &target } else { &source };
        let pack = export(fixture, id, 2, version.clone());
        let pending = import(&target_entry.head(), &target_entry.snap(), &pack, true);
        assert_eq!(pending.login_marks_conflicts(), 1);
        let snapshot = target.open(&pending.head(), &pending.snap());
        let staged = remote::materialize(&target.keys, &pending.head(), snapshot.clone()).unwrap();
        let view = target.read(&staged);
        let conflict = &view.get_field("conflicts").unwrap().as_array().unwrap()[0];
        let index = snapshot.login_marks.as_ref().unwrap().rows[0].versions.iter()
            .position(|candidate| candidate.as_ref() == Some(&existing)).unwrap();
        let keep = if delete { "null".into() } else { format!(r#"{{"id":"{FIRST}","index":{index}}}"#) };
        let request = format!(r#"{{"op":"resolve","token":"{}","keep":{keep}}}"#, conflict.get_str("token"));
        let resolved = target.change(&staged, &request).unwrap();
        assert_eq!(resolved.login_mark_conflicts(), 0);
        let replay = import(&resolved.head(), &resolved.snap(), &pack, false);
        assert_eq!(replay.login_marks_conflicts(), 0, "replaying {id} after deletion={delete}");
        assert!(!replay.login_marks_changed());
        assert!(import(&resolved.head(), &resolved.snap(), &pack, true).snap().is_empty());

        if id == FIRST && version.is_some() && !delete {
            let edited = export(&source, id, 2, Some(mark("fixture", "changedBackupUser", "pass")));
            assert_eq!(import(&resolved.head(), &resolved.snap(), &edited, false).login_marks_conflicts(), 1);

            // A peer with an unrelated edit receives the decision through the authenticated
            // whole-pack merge and must likewise be able to reimport the original backup.
            let peer = target.seal(Some(state(vec![row(FIRST, 2, vec![Some(existing.clone())]),
                row(THIRD, 1, vec![Some(mark("otherForm", "peerUser", "pass"))])])));
            let integrated = target.merge(&target_entry, &peer, &resolved);
            assert!(!import(&integrated.head(), &integrated.snap(), &pack, true).login_marks_changed());
            assert_eq!(target.open(&integrated.head(), &integrated.snap()).login_marks.as_ref().unwrap().rows.len(), 2);
        }
        if version.is_none() {
            let later_deletion = export(&target, id, 5, None);
            assert_eq!(import(&resolved.head(), &resolved.snap(), &later_deletion, false).login_marks_conflicts(), 1);
        }
    }
}

#[test]
fn pack_adopt_and_restore_keep_the_target_identity_and_legacy_compaction_keeps_marks_local() {
    let source = Fixture::new();
    let target = Fixture::new();
    let source_entry = source.seal(Some(state(vec![row(FIRST, 3, vec![None]),
        row(SECOND, 2, vec![Some(mark("sourceForm", "sourceUser", "pass"))])])));
    let target_state = state(vec![row(FIRST, 1, vec![Some(mark("targetForm", "targetUser", "pass"))])]);
    let target_entry = target.seal(Some(target_state.clone()));
    let adopted = crate::wasm_sync_pack_adopt(
        source.key.clone(), source.wrap.clone(), &source_entry.head(), &source_entry.snap(),
        target.key.clone(), target.wrap.clone(), &target_entry.head(), &target_entry.snap(), &[],
    ).unwrap();
    let adopted_snapshot = target.open(&adopted.head(), &adopted.snap());
    assert_eq!(adopted_snapshot.vault_id, target.vault);
    assert_eq!(adopted_snapshot.login_marks.as_ref().unwrap().rows.len(), 2);
    assert_eq!(adopted_snapshot.login_marks.as_ref().unwrap().rows[0], target_state.rows[0]);

    let preview = crate::wasm_sync_pack_marks_preview(target.key.clone(), target.wrap.clone(),
        &adopted.head(), &adopted.snap(), &target_entry.head(), &target_entry.snap()).unwrap();
    assert_eq!(JVal::parse(&preview).unwrap().get_u64("removed"), 1);
    let restore = |include_marks| crate::wasm_sync_pack_restore(target.key.clone(), target.wrap.clone(),
        &adopted.head(), &adopted.snap(), &target_entry.head(), &target_entry.snap(), &[], &[], include_marks).unwrap();
    let default_restore = restore(None);
    assert_eq!(target.open(&default_restore.head(), &default_restore.snap()).login_marks, adopted_snapshot.login_marks);
    let chosen_restore = restore(Some(true));
    assert_eq!(target.open(&chosen_restore.head(), &chosen_restore.snap()).login_marks.as_ref().unwrap().rows[1].versions, vec![None]);

    let genesis = crate::wasm_sync_create_genesis(target.key.clone(), target.wrap.clone(), &target_entry.head(), &target_entry.snap(),
        "00000000000100_09abcd11_00000000000001", None).unwrap();
    let active = crate::wasm_sync_authenticate_head(&genesis.head(), target.key.clone(), target.wrap.clone()).unwrap();
    let compacted = crate::wasm_sync_compact(target.key.clone(), target.wrap.clone(), &genesis.head(), &active.local_head(), &genesis.snap(),
        "00000000000200_09abcd11_00000000000002", None).unwrap();
    let local = crate::wasm_sync_authenticate_head(&compacted.head(), target.key.clone(), target.wrap.clone()).unwrap();
    assert!(target.open(&local.local_head(), &compacted.snap()).login_marks.is_none());
    let carried = crate::wasm_sync_keep_local_login_marks(target.key.clone(), target.wrap.clone(),
        &target_entry.head(), &target_entry.snap(), &local.local_head(), &compacted.snap()).unwrap().unwrap();
    assert_eq!(target.open(&carried.head(), &carried.snap()).login_marks, Some(target_state));
}
