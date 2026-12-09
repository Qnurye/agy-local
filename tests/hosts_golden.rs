use agy_local::domain::hosts::{ConflictKind, CorruptKind};
use agy_local::domain::{HostsDocument, HostsError, HostsLine, HostsView, Hostname, ManagedHosts};

const MACOS_DEFAULT: &str = "##\n# Host Database\n#\n# localhost is used to configure the loopback interface\n# when the system is booting.  Do not change this entry.\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n";

const BLOCK: &str = "# BEGIN agy-local managed block\n127.0.0.1\tdaily-cloudcode-pa.googleapis.com\n::1\tdaily-cloudcode-pa.googleapis.com\n# END agy-local managed block\n";

const LEGACY: &str = "192.168.31.22 daily-cloudcode-pa.googleapis.com";

fn hosts() -> ManagedHosts {
    ManagedHosts::default()
}

fn parse(text: &[u8]) -> HostsDocument {
    HostsDocument::parse(text).unwrap()
}

fn activate(text: &[u8], allow: bool) -> Result<Vec<u8>, HostsError> {
    let doc = HostsDocument::parse(text)?;
    let view = doc.active_view(&hosts(), allow)?;
    Ok(doc.render(&view))
}

fn release(text: &[u8]) -> Vec<u8> {
    parse(text).render(&HostsView::released())
}

#[test]
fn macos_default_gets_block_appended_and_released_byte_for_byte() {
    let active = activate(MACOS_DEFAULT.as_bytes(), false).unwrap();
    assert_eq!(String::from_utf8(active.clone()).unwrap(), format!("{MACOS_DEFAULT}{BLOCK}"));
    assert_eq!(release(&active), MACOS_DEFAULT.as_bytes());
}

#[test]
fn activation_is_idempotent() {
    let once = activate(MACOS_DEFAULT.as_bytes(), false).unwrap();
    let twice = activate(&once, false).unwrap();
    assert_eq!(once, twice);
    let doc = parse(&once);
    assert!(!doc.needs(&doc.active_view(&hosts(), false).unwrap()));
}

#[test]
fn legacy_line_is_disabled_reversibly_and_restored_on_release() {
    let original = format!("{MACOS_DEFAULT}{LEGACY}\n");
    let active = activate(original.as_bytes(), false).unwrap();
    assert_eq!(
        String::from_utf8(active.clone()).unwrap(),
        format!("{MACOS_DEFAULT}#agy-local-disabled# {LEGACY}\n{BLOCK}")
    );
    assert_eq!(release(&active), original.as_bytes());
}

#[test]
fn user_lines_added_while_active_survive_release() {
    let original = format!("{MACOS_DEFAULT}{LEGACY}\n");
    let mut active = activate(original.as_bytes(), false).unwrap();
    active.extend_from_slice(b"10.0.0.1 keep.local\n");
    let released = String::from_utf8(release(&active)).unwrap();
    assert_eq!(released, format!("{MACOS_DEFAULT}{LEGACY}\n10.0.0.1 keep.local\n"));
}

#[test]
fn existing_block_is_rewritten_in_place() {
    let stale = "a.local 1.1.1.1\n# BEGIN agy-local managed block\n127.0.0.1\told.example.com\n# END agy-local managed block\n10.0.0.1 tail.local\n";
    let active = String::from_utf8(activate(stale.as_bytes(), false).unwrap()).unwrap();
    assert_eq!(active, format!("a.local 1.1.1.1\n{BLOCK}10.0.0.1 tail.local\n"));
}

#[test]
fn single_host_conflict_needs_explicit_flag() {
    let original = format!("{MACOS_DEFAULT}10.9.9.9  daily-cloudcode-pa.googleapis.com   # pinned\n");
    match activate(original.as_bytes(), false) {
        Err(HostsError::Conflicts(conflicts)) => {
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].line, 10);
            assert_eq!(conflicts[0].kind, ConflictKind::SingleHost);
        }
        other => panic!("expected conflict, got {other:?}"),
    }
    let active = activate(original.as_bytes(), true).unwrap();
    let text = String::from_utf8(active.clone()).unwrap();
    assert!(text.contains(
        "#agy-local-disabled# 10.9.9.9  daily-cloudcode-pa.googleapis.com   # pinned\n"
    ));
    assert_eq!(release(&active), original.as_bytes());
}

#[test]
fn previously_disabled_single_host_line_stays_disabled_without_flag() {
    let original = format!("{MACOS_DEFAULT}10.9.9.9 daily-cloudcode-pa.googleapis.com\n");
    let active = activate(original.as_bytes(), true).unwrap();
    assert_eq!(activate(&active, false).unwrap(), active);
}

#[test]
fn multi_host_conflict_is_refused_even_with_flag() {
    let original = "10.0.0.5 foo.local DAILY-CLOUDCODE-PA.googleapis.com\n";
    for allow in [false, true] {
        match activate(original.as_bytes(), allow) {
            Err(HostsError::Conflicts(conflicts)) => {
                assert_eq!(conflicts[0].kind, ConflictKind::MultiHost);
                assert_eq!(conflicts[0].line, 1);
            }
            other => panic!("expected multi-host conflict, got {other:?}"),
        }
    }
    let legacy_multi = "192.168.31.22 daily-cloudcode-pa.googleapis.com other.local\n";
    assert!(matches!(
        activate(legacy_multi.as_bytes(), true),
        Err(HostsError::Conflicts(c)) if c[0].kind == ConflictKind::MultiHost
    ));
}

#[test]
fn crlf_files_keep_crlf_including_block_lines() {
    let original = "127.0.0.1\tlocalhost\r\n192.168.31.22 daily-cloudcode-pa.googleapis.com\r\n";
    let active = activate(original.as_bytes(), false).unwrap();
    let expected = "127.0.0.1\tlocalhost\r\n#agy-local-disabled# 192.168.31.22 daily-cloudcode-pa.googleapis.com\r\n# BEGIN agy-local managed block\r\n127.0.0.1\tdaily-cloudcode-pa.googleapis.com\r\n::1\tdaily-cloudcode-pa.googleapis.com\r\n# END agy-local managed block\r\n";
    assert_eq!(String::from_utf8(active.clone()).unwrap(), expected);
    assert_eq!(release(&active), original.as_bytes());
}

#[test]
fn missing_trailing_newline_is_handled() {
    let original = "127.0.0.1\tlocalhost";
    let active = String::from_utf8(activate(original.as_bytes(), false).unwrap()).unwrap();
    assert_eq!(active, format!("127.0.0.1\tlocalhost\n{BLOCK}"));
    assert_eq!(release(active.as_bytes()), b"127.0.0.1\tlocalhost\n");
    assert_eq!(release(b"127.0.0.1\tlocalhost"), b"127.0.0.1\tlocalhost");
    let snapshot = parse(original.as_bytes()).view();
    assert_eq!(snapshot.trailing_newline, Some(false));
    assert_eq!(parse(active.as_bytes()).render(&snapshot), original.as_bytes());
}

#[test]
fn block_missing_an_address_family_is_not_a_managed_view() {
    for missing in ["::1", "127.0.0.1"] {
        let partial = BLOCK.replace(&format!("{missing}\tdaily-cloudcode-pa.googleapis.com\n"), "");
        let text = format!("{MACOS_DEFAULT}{partial}");
        let doc = parse(text.as_bytes());
        assert!(doc.has_block());
        assert_eq!(doc.view().block, None, "{missing}");
        let repaired = activate(text.as_bytes(), false).unwrap();
        assert_eq!(String::from_utf8(repaired).unwrap(), format!("{MACOS_DEFAULT}{BLOCK}"));
    }
    let two = "# BEGIN agy-local managed block\n127.0.0.1\ta.example.com\n::1\ta.example.com\n127.0.0.1\tb.example.com\n# END agy-local managed block\n";
    let view = parse(two.as_bytes()).view();
    assert_eq!(view.block.unwrap().to_strings(), ["a.example.com"]);
}

#[test]
fn empty_file_roundtrips() {
    let active = activate(b"", false).unwrap();
    assert_eq!(String::from_utf8(active.clone()).unwrap(), BLOCK);
    assert_eq!(release(&active), b"");
}

#[test]
fn non_utf8_bytes_are_preserved() {
    let mut original = b"10.0.0.1 caf\xe9.local\n".to_vec();
    original.extend_from_slice(LEGACY.as_bytes());
    original.push(b'\n');
    let active = activate(&original, false).unwrap();
    assert!(active.starts_with(b"10.0.0.1 caf\xe9.local\n#agy-local-disabled# "));
    assert_eq!(release(&active), original);
}

#[test]
fn corrupt_markers_are_rejected_with_line_numbers() {
    let cases: [(&str, usize, CorruptKind); 4] = [
        (
            "a\n# BEGIN agy-local managed block\n# BEGIN agy-local managed block\n# END agy-local managed block\n",
            3,
            CorruptKind::NestedBegin,
        ),
        ("a\nb\n# END agy-local managed block\n", 3, CorruptKind::UnmatchedEnd),
        ("# BEGIN agy-local managed block\n127.0.0.1\tx.example.com\n", 1, CorruptKind::Unterminated),
        (
            "# BEGIN agy-local managed block\n# END agy-local managed block\n# BEGIN agy-local managed block\n# END agy-local managed block\n",
            3,
            CorruptKind::DuplicateBlock,
        ),
    ];
    for (text, line, kind) in cases {
        assert_eq!(
            HostsDocument::parse(text.as_bytes()).unwrap_err(),
            HostsError::Corrupt { line, kind },
            "{text:?}"
        );
    }
}

#[test]
fn changing_host_set_reenables_lines_that_no_longer_conflict() {
    let original = format!("{LEGACY}\n10.1.1.1 cloudcode-pa.googleapis.com\n");
    let active = activate(original.as_bytes(), true).unwrap();
    let other = ManagedHosts::new(vec![Hostname::parse("cloudcode-pa.googleapis.com").unwrap()]).unwrap();
    let doc = parse(&active);
    let view = doc.active_view(&other, true).unwrap();
    assert_eq!(
        view.disabled.iter().cloned().collect::<Vec<_>>(),
        vec![HostsLine::new("10.1.1.1 cloudcode-pa.googleapis.com")]
    );
    let switched = String::from_utf8(doc.render(&view)).unwrap();
    assert!(switched.starts_with(&format!("{LEGACY}\n#agy-local-disabled# 10.1.1.1 cloudcode-pa.googleapis.com\n")));
    assert!(switched.contains("127.0.0.1\tcloudcode-pa.googleapis.com\n"));
    assert!(!switched.contains("\tdaily-cloudcode-pa"));
}

#[test]
fn restore_view_reproduces_snapshot_exactly() {
    let original = format!("{MACOS_DEFAULT}{LEGACY}\n");
    let active = activate(original.as_bytes(), false).unwrap();
    let snapshot = parse(&active).view();
    let released = release(&active);
    let restored = parse(&released).render(&snapshot);
    assert_eq!(restored, active);
}

#[test]
fn purge_removes_active_and_disabled_legacy_lines_only() {
    let original = format!("{MACOS_DEFAULT}{LEGACY}\n#agy-local-disabled# {LEGACY}\n10.0.0.1 keep.local\n");
    let doc = parse(original.as_bytes());
    assert_eq!(doc.legacy_lines(&hosts()).len(), 2);
    let purged = String::from_utf8(doc.without_legacy(&hosts())).unwrap();
    assert_eq!(purged, format!("{MACOS_DEFAULT}10.0.0.1 keep.local\n"));
    assert!(parse(purged.as_bytes()).legacy_lines(&hosts()).is_empty());
}

#[test]
fn multiple_hosts_render_in_order() {
    let managed = ManagedHosts::new(vec![
        Hostname::parse("daily-cloudcode-pa.googleapis.com").unwrap(),
        Hostname::parse("cloudcode-pa.googleapis.com").unwrap(),
    ])
    .unwrap();
    let doc = parse(b"");
    let view = doc.active_view(&managed, false).unwrap();
    let text = String::from_utf8(doc.render(&view)).unwrap();
    assert_eq!(
        text,
        "# BEGIN agy-local managed block\n127.0.0.1\tdaily-cloudcode-pa.googleapis.com\n::1\tdaily-cloudcode-pa.googleapis.com\n127.0.0.1\tcloudcode-pa.googleapis.com\n::1\tcloudcode-pa.googleapis.com\n# END agy-local managed block\n"
    );
    assert_eq!(parse(text.as_bytes()).view().block, Some(managed));
}
