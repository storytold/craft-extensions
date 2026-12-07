use super::*;
use crate::reader::Reader;
use crate::testutil::*;
use craft_ext_core::index::Index;
use craft_ext_core::version::Version;
use serde_json::json;

fn id(s: &str) -> ExtensionId {
    ExtensionId::new(s).unwrap()
}

fn app(s: &str) -> AppId {
    AppId::new(s).unwrap()
}

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::at(dir.path().join("ext"));
    (dir, s)
}

fn theme(id_: &str, version: &str) -> Vec<u8> {
    theme_package(id_, version, &["photocraft", "launcher"], &dark_theme())
}

fn package_folders(s: &Store) -> Vec<String> {
    let mut out = Vec::new();
    let base = s.root().join("packages");
    if let Ok(ids) = fs::read_dir(&base) {
        for i in ids.flatten() {
            if let Ok(vs) = fs::read_dir(i.path()) {
                for v in vs.flatten() {
                    out.push(format!("{}/{}", i.file_name().to_string_lossy(), v.file_name().to_string_lossy()));
                }
            }
        }
    }
    out.sort();
    out
}

fn staging_is_empty(s: &Store) -> bool {
    fs::read_dir(s.root().join("staging")).map(|mut d| d.next().is_none()).unwrap_or(true)
}

fn catalogue_entry(bytes: &[u8]) -> IndexEntry {
    IndexEntry {
        id: id("org.storytold.ocean"),
        version: Version::new(1, 0, 0),
        kind: Kind::Theme,
        name: "Sample theme".into(),
        tier: Tier::FirstParty,
        url: "https://github.com/storytold/example/releases/download/v1.0.0/ocean.zip".into(),
        sha256: hex(bytes),
        size: bytes.len() as u64,
        apps: vec![app("photocraft"), app("launcher")],
        hub_project_id: Some("project_0123456789abcdefghjkmnpqrs".into()),
    }
}

#[test]
fn a_hub_listing_installs_one_package_which_apps_enable_independently() {
    let (_d, s) = store();
    let listing = json!({"public_id": "project_0123456789abcdefghjkmnpqrs", "kind": "plugin"});
    let bytes = theme("org.storytold.ocean", "1.0.0");
    let raw_index = json!({"schema": 1, "version": 1, "expires_at": 200, "entries": [catalogue_entry(&bytes)]});
    let index = Index::parse(raw_index.to_string().as_bytes(), 100, 0).unwrap();
    let entry = index.pinned_for_hub_project(listing["public_id"].as_str().unwrap(), 100, &Policy::standard()).unwrap();
    let record = s.install_catalogue_zip(&bytes, entry).unwrap();
    drop(bytes);

    let reader = Reader::open(s.root());
    let [photo, launcher] = [app("photocraft"), app("launcher")];
    assert!(reader.installed_for(&photo, Kind::Theme).is_empty());
    assert!(reader.installed_for(&launcher, Kind::Theme).is_empty());
    s.set_enabled(&photo, &record.id, true).unwrap();
    assert!(reader.installed_for(&launcher, Kind::Theme).is_empty());
    assert_eq!(s.set_release_enabled(&launcher, &record.id, &"0".repeat(64), true), Err(StoreError::Catalogue(IndexError::PackageMismatch)));
    assert!(reader.installed_for(&launcher, Kind::Theme).is_empty());
    s.set_release_enabled(&launcher, &record.id, &entry.sha256, true).unwrap();

    let photo_extensions = reader.installed_for(&photo, Kind::Theme);
    let launcher_extensions = reader.installed_for(&launcher, Kind::Theme);
    assert_eq!(photo_extensions.len(), 1);
    assert_eq!(launcher_extensions, photo_extensions);
    assert_eq!(photo_extensions[0].dir, layout::release_dir(s.root(), &entry.id, entry.version, &entry.sha256));
    assert_eq!(package_folders(&s).len(), 1);
    assert!(staging_is_empty(&s));
}

#[test]
fn inconsistent_catalogue_downloads_never_enter_the_store() {
    let (_d, s) = store();
    let bytes = theme("org.storytold.ocean", "1.0.0");
    let entry = catalogue_entry(&bytes);

    let wrong_size = IndexEntry { size: entry.size + 1, ..entry.clone() };
    assert_eq!(s.install_catalogue_zip(&bytes, &wrong_size), Err(StoreError::CatalogueArchiveMismatch));
    let wrong_hash = IndexEntry { sha256: "0".repeat(64), ..entry.clone() };
    assert_eq!(s.install_catalogue_zip(&bytes, &wrong_hash), Err(StoreError::CatalogueArchiveMismatch));
    assert!(!s.root().exists());

    let wrong_apps = IndexEntry { apps: vec![app("photocraft"), app("filmcraft")], ..entry };
    assert_eq!(s.install_catalogue_zip(&bytes, &wrong_apps), Err(StoreError::Catalogue(IndexError::PackageMismatch)));
    assert!(package_folders(&s).is_empty() && staging_is_empty(&s));
    assert_eq!(s.state().unwrap(), State::default());
}

#[test]
fn a_catalogue_install_obeys_a_cached_version_withdrawal() {
    let (_d, s) = store();
    let bytes = theme("org.storytold.ocean", "1.0.0");
    let entry = catalogue_entry(&bytes);
    s.set_revocations(vec![Revocation { id: entry.id.clone(), below: Some(Version::new(1, 1, 0)), sha256: None }]).unwrap();
    assert_eq!(s.install_catalogue_zip(&bytes, &entry), Err(StoreError::Revoked));
    assert!(package_folders(&s).is_empty() && staging_is_empty(&s));
}

#[test]
fn installing_a_package_leaves_it_disabled_until_an_app_turns_it_on() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    let state = s.state().unwrap();
    assert!(state.enabled.is_empty(), "install enables nothing");
    assert!(!state.is_enabled(&app("photocraft"), &rec.id) && !state.is_enabled(&app("launcher"), &rec.id));
    let r = Reader::open(s.root());
    assert!(r.installed_for(&app("photocraft"), Kind::Theme).is_empty(), "the reader lists nothing until an app switches it on");
    s.set_enabled(&app("photocraft"), &rec.id, true).unwrap();
    let state = s.state().unwrap();
    assert!(state.is_enabled(&app("photocraft"), &rec.id) && !state.is_enabled(&app("launcher"), &rec.id));
    assert_eq!(r.installed_for(&app("photocraft"), Kind::Theme).len(), 1);
}

#[test]
fn installing_a_theme_puts_it_in_place_and_enables_nothing() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    assert_eq!((rec.id.as_str(), rec.version, rec.kind, rec.tier), ("org.example.ocean", Version::new(1, 0, 0), Kind::Theme, Tier::FromFile));
    assert_eq!(package_folders(&s), vec![format!("org.example.ocean/1.0.0-{}", rec.sha256)]);
    assert!(crate::layout::installed_dir(s.root(), &rec).join("theme.json").is_file());
    let state = s.state().unwrap();
    assert_eq!(state.generation, 1);
    assert!(state.enabled.is_empty(), "install enables nothing; each app turns the package on itself");
    assert!(state.active_theme.is_empty(), "installing never changes anyone's look");
    assert!(staging_is_empty(&s));
}

#[test]
fn a_newer_version_replaces_the_old_one_and_downgrades_are_refused() {
    let (_d, s) = store();
    s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    s.install_zip(&theme("org.example.ocean", "1.1.0"), Tier::FromFile).unwrap();
    let latest = s.state().unwrap().installed[0].clone();
    assert_eq!(package_folders(&s), vec![format!("org.example.ocean/1.1.0-{}", latest.sha256)], "the old version's files are gone");
    assert_eq!(s.state().unwrap().installed.len(), 1);
    assert_eq!(s.state().unwrap().generation, 2);
    assert_eq!(s.install_zip(&theme("org.example.ocean", "1.0.5"), Tier::FromFile), Err(StoreError::Downgrade));
    assert_eq!(s.install_zip(&theme("org.example.ocean", "1.1.0"), Tier::FromFile).unwrap(), latest);
    assert_eq!(s.state().unwrap().generation, 2, "refused installs change nothing");
    assert_eq!(package_folders(&s), vec![format!("org.example.ocean/1.1.0-{}", latest.sha256)]);
    assert!(staging_is_empty(&s));
}

#[test]
fn an_update_keeps_enablement_for_surviving_apps_and_clears_dropped_ones() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme_package("org.example.ocean", "1.0.0", &["photocraft", "launcher"], &dark_theme()), Tier::FromFile).unwrap();
    let pc = app("photocraft");
    let lc = app("launcher");
    s.set_enabled(&pc, &rec.id, true).unwrap();
    s.set_active_theme(&pc, Some(&rec.id)).unwrap();
    s.set_enabled(&lc, &rec.id, true).unwrap();
    s.install_zip(&theme_package("org.example.ocean", "1.1.0", &["photocraft"], &dark_theme()), Tier::FromFile).unwrap();
    let state = s.state().unwrap();
    assert!(state.is_enabled(&pc, &rec.id), "an app the new version still supports keeps its choice");
    assert_eq!(state.active_theme.get(&pc), Some(&rec.id), "its theme choice survives too");
    assert!(!state.is_enabled(&lc, &rec.id), "an app the new version dropped is switched off");
    assert!(!state.active_theme.contains_key(&lc), "its theme choice is gone too");
    assert_eq!(state.installed[0].apps, vec![pc.clone()]);
}

#[test]
fn a_file_cannot_replace_a_first_party_extension_or_use_its_names() {
    let (_d, s) = store();
    s.install_zip(&theme("org.example.official", "1.0.0"), Tier::FirstParty).unwrap();
    assert_eq!(s.install_zip(&theme("org.example.official", "2.0.0"), Tier::FromFile), Err(StoreError::WouldReplaceFirstParty));
    assert_eq!(s.install_zip(&theme("org.storytold.fake", "1.0.0"), Tier::FromFile), Err(StoreError::Tier(TierError::ReservedNamespace)));
    assert!(s.install_zip(&theme("org.storytold.real", "1.0.0"), Tier::FirstParty).is_ok());
    assert_eq!(s.state().unwrap().installed.len(), 2);
    assert!(staging_is_empty(&s));
}

#[test]
fn a_file_cannot_replace_an_extension_installed_from_the_store() {
    let (_d, s) = store();
    // A store-installed third-party extension, as the catalogue client would leave it.
    let rec = Installed {
        id: id("org.example.ocean"),
        version: Version::new(1, 0, 0),
        kind: Kind::Theme,
        name: "Ocean".into(),
        tier: Tier::ReviewedThirdParty,
        apps: vec![app("photocraft")],
        sha256: String::new(),
        manifest: None,
    };
    fs::create_dir_all(s.root()).unwrap();
    let mut state = State::default();
    state.installed.push(rec.clone());
    fs::write(s.state_path(), serde_json::to_vec(&state).unwrap()).unwrap();
    fs::create_dir_all(s.package_dir(&rec.id, rec.version)).unwrap();
    assert_eq!(s.install_zip(&theme("org.example.ocean", "1.1.0"), Tier::FromFile), Err(StoreError::WouldReplaceStorePackage));
    let state = s.state().unwrap();
    assert_eq!(state.installed[0].tier, Tier::ReviewedThirdParty, "the store copy is untouched");
    assert_eq!(state.generation, 0, "a refused install changes nothing");
    s.uninstall(&rec.id).unwrap();
    assert!(s.install_zip(&theme("org.example.ocean", "1.1.0"), Tier::FromFile).is_ok());
    assert_eq!(s.state().unwrap().installed[0].tier, Tier::FromFile);
}

#[cfg(not(feature = "third-party"))]
#[test]
fn third_party_is_refused_before_anything_is_unpacked() {
    let (_d, s) = store();
    assert_eq!(s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::ReviewedThirdParty), Err(StoreError::Tier(TierError::ThirdPartyClosed)));
    assert!(!s.root().exists(), "not even the store folder was created");
}

#[test]
fn a_theme_nobody_can_read_is_refused_and_leaves_nothing_behind() {
    let (_d, s) = store();
    let bad = theme_package("org.example.dim", "1.0.0", &["photocraft"], &low_contrast_theme());
    assert!(matches!(s.install_zip(&bad, Tier::FromFile), Err(StoreError::BadTheme(_))));
    assert!(package_folders(&s).is_empty() && staging_is_empty(&s));
    assert_eq!(s.state().unwrap(), State::default());
}

#[test]
fn a_hostile_archive_is_refused_and_leaves_nothing_behind() {
    let (_d, s) = store();
    let z = zip_of(&[("craft-extension.json", b"{}"), ("../escape.txt", b"x")]);
    assert!(matches!(s.install_zip(&z, Tier::FromFile), Err(StoreError::Unpack(_))));
    assert!(matches!(s.install_zip(b"not a zip", Tier::FromFile), Err(StoreError::Unpack(UnpackError::NotAnArchive))));
    assert!(package_folders(&s).is_empty() && staging_is_empty(&s));
    assert_eq!(s.state().unwrap().generation, 0);
}

#[test]
fn a_plugin_installs_with_its_interface_and_is_left_disabled() {
    let (_d, s) = store();
    let rec = s.install_zip(&plugin_package("org.example.tone", "1.0.0"), Tier::FromFile).unwrap();
    assert_eq!(rec.kind, Kind::Plugin);
    assert!(crate::layout::installed_dir(s.root(), &rec).join("plugin.wasm").is_file());
    assert!(!s.state().unwrap().is_enabled(&app("photocraft"), &rec.id), "the app turns the plug-in on itself");
}

#[test]
fn an_existing_package_folder_is_never_overwritten() {
    let (_d, s) = store();
    let bytes = theme("org.example.ocean", "1.0.0");
    let dir = crate::layout::release_dir(s.root(), &id("org.example.ocean"), Version::new(1, 0, 0), &hex(&bytes));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("precious"), b"keep").unwrap();
    assert_eq!(s.install_zip(&bytes, Tier::FromFile), Err(StoreError::Io));
    assert_eq!(fs::read(dir.join("precious")).unwrap(), b"keep");
    assert!(staging_is_empty(&s));
    assert_eq!(s.state().unwrap().generation, 0);
}

#[test]
fn an_existing_empty_package_folder_is_not_replaced_either() {
    let (_d, s) = store();
    let bytes = theme("org.example.ocean", "1.0.0");
    let dir = crate::layout::release_dir(s.root(), &id("org.example.ocean"), Version::new(1, 0, 0), &hex(&bytes));
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(s.install_zip(&bytes, Tier::FromFile), Err(StoreError::Io));
    assert!(fs::read_dir(&dir).unwrap().next().is_none());
    assert_eq!(s.state().unwrap().generation, 0);
}

#[test]
fn uninstall_removes_files_enablement_and_theme_choice_everywhere() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    s.set_enabled(&app("photocraft"), &rec.id, true).unwrap();
    s.set_active_theme(&app("photocraft"), Some(&rec.id)).unwrap();
    s.uninstall(&rec.id).unwrap();
    assert!(package_folders(&s).is_empty());
    assert!(!s.root().join("packages").join("org.example.ocean").exists(), "the empty id folder goes too");
    let state = s.state().unwrap();
    assert!(state.installed.is_empty() && state.active_theme.is_empty());
    assert!(!state.is_enabled(&app("photocraft"), &rec.id));
    assert_eq!(state.generation, 4);
    assert_eq!(s.uninstall(&rec.id), Err(StoreError::NotInstalled));
    assert_eq!(s.state().unwrap().generation, 4, "a refused change does not bump the generation");
}

#[test]
fn a_leased_release_survives_an_update_until_it_is_released() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    let _guard = s.acquire_lease(&rec.id, rec.version).unwrap();
    s.install_zip(&theme("org.example.ocean", "1.1.0"), Tier::FromFile).unwrap();
    let old = crate::layout::installed_dir(s.root(), &rec);
    assert!(old.is_dir(), "the leased release stays on disk");
    assert!(old.join("theme.json").is_file(), "a reader can still use it");
    drop(_guard);
    s.cleanup().unwrap();
    let current = s.state().unwrap().installed[0].clone();
    assert_eq!(package_folders(&s), vec![format!("org.example.ocean/1.1.0-{}", current.sha256)], "cleanup removes the released old version");
}

#[test]
fn an_uninstall_leaves_a_leased_release_for_cleanup() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    let _guard = s.acquire_lease(&rec.id, rec.version).unwrap();
    s.uninstall(&rec.id).unwrap();
    assert!(crate::layout::installed_dir(s.root(), &rec).is_dir(), "the leased release stays on disk");
    drop(_guard);
    s.cleanup().unwrap();
    assert!(package_folders(&s).is_empty(), "cleanup removes it once the lease is gone");
}

#[test]
fn cleanup_removes_a_lease_file_from_a_dead_process() {
    let (_d, s) = store();
    fs::create_dir_all(s.root().join("leases").join("org.example.ocean").join("1.0.0")).unwrap();
    fs::write(s.root().join("leases").join("org.example.ocean").join("1.0.0").join("ghost.json"), b"{}").unwrap();
    assert!(!s.is_leased(&id("org.example.ocean"), Version::new(1, 0, 0)), "an unlocked lease file is not a lease");
    s.cleanup().unwrap();
    assert!(!s.root().join("leases").exists(), "empty lease folders go too");
}

#[test]
fn enabling_and_choosing_a_theme_follow_the_rules() {
    let (_d, s) = store();
    let th = s.install_zip(&theme_package("org.example.ocean", "1.0.0", &["photocraft"], &dark_theme()), Tier::FromFile).unwrap();
    let pl = s.install_zip(&plugin_package("org.example.tone", "1.0.0"), Tier::FromFile).unwrap();
    let pc = app("photocraft");
    assert_eq!(s.set_active_theme(&pc, Some(&pl.id)), Err(StoreError::NotATheme));
    assert_eq!(s.set_active_theme(&app("filmcraft"), Some(&th.id)), Err(StoreError::NotForThisApp));
    assert_eq!(s.set_enabled(&app("filmcraft"), &th.id, true), Err(StoreError::NotForThisApp));
    assert_eq!(s.set_active_theme(&pc, Some(&id("org.example.nope"))), Err(StoreError::NotInstalled));
    s.set_enabled(&pc, &th.id, false).unwrap();
    assert_eq!(s.set_active_theme(&pc, Some(&th.id)), Err(StoreError::NotEnabled));
    s.set_enabled(&pc, &th.id, true).unwrap();
    s.set_active_theme(&pc, Some(&th.id)).unwrap();
    assert_eq!(s.state().unwrap().active_theme.get(&pc), Some(&th.id));
    s.set_enabled(&pc, &th.id, false).unwrap();
    assert!(s.state().unwrap().active_theme.is_empty(), "switching a theme off stops the app using it");
    s.set_enabled(&pc, &th.id, true).unwrap();
    s.set_active_theme(&pc, Some(&th.id)).unwrap();
    s.set_active_theme(&pc, None).unwrap();
    assert!(s.state().unwrap().active_theme.is_empty());
}

#[test]
fn many_installs_at_once_lose_nothing() {
    let (_d, s) = store();
    let n = 8;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(n));
    let handles: Vec<_> = (0..n)
        .map(|i| {
            let s = s.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let z = theme(&format!("org.example.t{i}"), "1.0.0");
                barrier.wait();
                s.install_zip(&z, Tier::FromFile)
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let state = s.state().unwrap();
    assert_eq!(state.installed.len(), n, "every install is recorded");
    assert_eq!(state.generation, n as u64, "every change bumped the generation exactly once");
    assert_eq!(package_folders(&s).len(), n);
    assert!(staging_is_empty(&s));
}

#[test]
fn a_damaged_or_newer_state_file_blocks_changes_and_is_left_untouched() {
    let (_d, s) = store();
    fs::create_dir_all(s.root()).unwrap();
    let path = s.root().join(STATE_FILE);
    fs::write(&path, b"{ broken").unwrap();
    assert_eq!(s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile), Err(StoreError::State(StateError::Corrupt)));
    assert_eq!(fs::read(&path).unwrap(), b"{ broken");
    assert!(package_folders(&s).is_empty() && staging_is_empty(&s));
    fs::write(&path, br#"{"schema":2,"generation":1}"#).unwrap();
    assert_eq!(s.uninstall(&id("org.example.ocean")), Err(StoreError::State(StateError::Newer(2))));
}

#[test]
fn a_state_written_by_a_newer_app_blocks_changes_and_is_left_untouched() {
    let (_d, s) = store();
    fs::create_dir_all(s.root()).unwrap();
    let path = s.root().join(STATE_FILE);
    fs::write(&path, br#"{"schema":1,"generation":7,"read_version":1,"write_version":3,"installed":[]}"#).unwrap();
    assert_eq!(s.uninstall(&id("org.example.ocean")), Err(StoreError::State(StateError::Newer(3))));
    assert_eq!(fs::read(&path).unwrap(), br#"{"schema":1,"generation":7,"read_version":1,"write_version":3,"installed":[]}"#);
}

#[test]
fn install_file_reads_a_file_and_refuses_a_giant_one() {
    let (d, s) = store();
    let path = d.path().join("ocean.craftext");
    fs::write(&path, theme("org.example.ocean", "1.0.0")).unwrap();
    assert!(s.install_file(&path, Tier::FromFile).is_ok());
    let missing = d.path().join("missing.craftext");
    assert_eq!(s.install_file(&missing, Tier::FromFile), Err(StoreError::Io));
    let mut small = Store::at(d.path().join("ext2"));
    small.caps.max_archive = 10;
    assert_eq!(small.install_file(&path, Tier::FromFile), Err(StoreError::Unpack(UnpackError::TooBig)));
}

#[test]
fn release_metadata_and_reinstall_are_stable() {
    let (_d, s) = store();
    let bytes = theme("org.example.ocean", "1.0.0");
    let rec = s.install_zip(&bytes, Tier::FromFile).unwrap();
    assert!(crate::layout::release_dir(s.root(), &rec.id, rec.version, &rec.sha256).is_dir());
    assert_eq!(s.install_zip(&bytes, Tier::FromFile).unwrap(), rec);
    assert_eq!(s.state().unwrap().installed.len(), 1);
    let text = fs::read_to_string(s.root().join(STATE_FILE)).unwrap();
    assert!(text.contains(&rec.sha256));
    assert!(s.state().unwrap().installed[0].manifest.is_some());
    assert_eq!(s.state().unwrap().write_version, 2, "new saves are tagged for newer writers");
}

#[test]
fn a_different_archive_at_the_same_version_is_refused() {
    let (_d, s) = store();
    s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    let mut changed = dark_theme();
    changed.push(b' ');
    let different = theme_package("org.example.ocean", "1.0.0", &["photocraft", "launcher"], &changed);
    assert_eq!(s.install_zip(&different, Tier::FromFile), Err(StoreError::AlreadyInstalled));
}

#[test]
fn an_explicit_version_must_match_the_package() {
    let (_d, s) = store();
    let bytes = theme("org.example.ocean", "1.0.0");
    assert_eq!(s.install_version(&bytes, Tier::FromFile, Version::new(2, 0, 0)), Err(StoreError::VersionMismatch));
}

#[test]
fn explicit_version_allows_downgrade_and_revocations_block_use() {
    let (_d, s) = store();
    let old = theme("org.example.ocean", "1.0.0");
    let newer = theme("org.example.ocean", "2.0.0");
    s.install_zip(&newer, Tier::FromFile).unwrap();
    assert_eq!(s.install_zip(&old, Tier::FromFile), Err(StoreError::Downgrade));
    let record = s.install_version(&old, Tier::FromFile, Version::new(1, 0, 0)).unwrap();
    s.set_enabled(&app("photocraft"), &record.id, true).unwrap();
    s.set_revocations(vec![Revocation { id: record.id.clone(), below: Some(Version::new(2, 0, 0)), sha256: None }]).unwrap();
    assert_eq!(s.set_enabled(&app("photocraft"), &record.id, true), Err(StoreError::Revoked));
    assert!(Reader::open(s.root()).installed_for(&app("photocraft"), Kind::Theme).is_empty());
}

#[test]
fn revoked_archive_digest_is_blocked_for_file_installs() {
    let (_d, s) = store();
    let bytes = theme("org.example.ocean", "1.0.0");
    use sha2::{Digest, Sha256};
    let sha256 = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    s.set_revocations(vec![Revocation { id: id("org.example.ocean"), below: None, sha256: Some(sha256) }]).unwrap();
    assert_eq!(s.install_zip(&bytes, Tier::FromFile), Err(StoreError::Revoked));
}

#[test]
fn a_revoked_digest_also_blocks_an_idempotent_reinstall() {
    let (_d, s) = store();
    let bytes = theme("org.example.ocean", "1.0.0");
    let rec = s.install_zip(&bytes, Tier::FromFile).unwrap();
    s.set_revocations(vec![Revocation { id: rec.id.clone(), below: None, sha256: Some(rec.sha256.clone()) }]).unwrap();
    assert_eq!(s.install_zip(&bytes, Tier::FromFile), Err(StoreError::Revoked));
}

#[test]
fn legacy_folder_remains_a_reader_fallback_and_cleanup_keeps_digest_release() {
    let (_d, s) = store();
    let rec = s.install_zip(&theme("org.example.ocean", "1.0.0"), Tier::FromFile).unwrap();
    s.cleanup().unwrap();
    assert!(crate::layout::installed_dir(s.root(), &rec).is_dir());
    let legacy = s.package_dir(&id("org.example.legacy"), Version::new(1, 0, 0));
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("theme.json"), dark_theme()).unwrap();
    let mut state = s.state().unwrap();
    let mut old = rec.clone();
    old.id = id("org.example.legacy");
    old.sha256.clear();
    old.manifest = None;
    state.installed.push(old.clone());
    state.enabled.entry(app("photocraft")).or_default().insert(old.id.clone());
    state.enabled.entry(app("photocraft")).or_default().insert(rec.id.clone());
    fs::write(s.root().join(STATE_FILE), serde_json::to_vec(&state).unwrap()).unwrap();
    assert_eq!(Reader::open(s.root()).installed_for(&app("photocraft"), Kind::Theme).len(), 2);
}

#[test]
fn every_message_is_plain_language() {
    let all = [
        StoreError::Busy,
        StoreError::Downgrade,
        StoreError::AlreadyInstalled,
        StoreError::WouldReplaceFirstParty,
        StoreError::WouldReplaceStorePackage,
        StoreError::NotInstalled,
        StoreError::NotForThisApp,
        StoreError::NotATheme,
        StoreError::NotEnabled,
        StoreError::Io,
    ];
    for e in all {
        let text = e.to_string().to_lowercase();
        for word in ["tier", "lock", "mutex", "state", "generation", "manifest", "staging", "io", "wasm"] {
            assert!(!text.split(|c: char| !c.is_alphanumeric()).any(|w| w == word), "{e:?}: {text}");
        }
    }
}
