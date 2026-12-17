// SPDX-License-Identifier: GPL-3.0-only

use super::{DESCRIPTORS, Error, MAX_HIDS, Observer, REPORT, Watch};
use crate::session::{Binding, Session, Summary, WorkerResult};
use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const NATIVE: &str = "2-3.2";
const BRIDGE: &str = "2-3.3";
const HID: &str = "0003:1209:0001.0040";
const KEYBOARD: &[u8] = b"\x05\x01\x09\x06";

struct Fixture(PathBuf);

fn fields(dir: &Path, values: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    for (name, value) in values {
        fs::write(dir.join(name), format!("{value}\n")).unwrap();
    }
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "synthetic-usb-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let f = Self(root.canonicalize().unwrap());
        for dir in ["bus/usb/devices", "bus/hid/devices", "class/hidraw"] {
            fs::create_dir_all(f.0.join(dir)).unwrap();
        }
        f.usb(NATIVE, "1209", "0001");
        f.usb(BRIDGE, "1a86", "55d3");
        let board = f.port(NATIVE);
        fields(
            &board,
            &[
                ("manufacturer", "Cortez Builds"),
                ("product", "Composite Lab"),
                ("bcdDevice", "0000"),
                ("speed", "12"),
                ("bConfigurationValue", "1"),
            ],
        );
        fs::write(board.join("descriptors"), DESCRIPTORS).unwrap();
        for (n, class) in ["0b", "03"].iter().enumerate() {
            let name = format!("{NATIVE}:1.{n}");
            let interface = board.join(&name);
            fields(
                &interface,
                &[
                    ("authorized", "1"),
                    ("bInterfaceNumber", &format!("0{n}")),
                    ("bAlternateSetting", " 0"),
                    ("bInterfaceClass", class),
                ],
            );
            symlink(&interface, f.0.join("bus/usb/devices").join(name)).unwrap();
            for direction in [0, 8] {
                fs::create_dir(interface.join(format!("ep_{direction}{}", n + 1))).unwrap();
            }
        }
        let hid = f.hid();
        fields(&hid.join("hidraw/hidraw7"), &[("dev", "240:7")]);
        fs::write(hid.join("report_descriptor"), REPORT).unwrap();
        f.link_hid(&hid);
        f
    }

    fn hid(&self) -> PathBuf {
        self.port(NATIVE).join("2-3.2:1.1").join(HID)
    }

    fn link_hid(&self, hid: &Path) {
        let raw = hid.join("hidraw/hidraw7");
        let bus = self.0.join("bus/hid/devices");
        symlink(hid, bus.join(hid.file_name().unwrap())).unwrap();
        symlink(hid, raw.join("device")).unwrap();
        symlink(raw, self.0.join("class/hidraw/hidraw7")).unwrap();
    }

    fn rename_hid(&self, name: &str) {
        let hid = self.hid();
        fs::remove_file(self.0.join("bus/hid/devices").join(HID)).unwrap();
        fs::remove_file(self.0.join("class/hidraw/hidraw7")).unwrap();
        fs::remove_file(hid.join("hidraw/hidraw7/device")).unwrap();
        let new = hid.with_file_name(name);
        fs::rename(hid, &new).unwrap();
        self.link_hid(&new);
    }

    fn keyboard(&self, name: &str) -> PathBuf {
        let dir = self.0.join("bus/hid/devices").join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("report_descriptor"), KEYBOARD).unwrap();
        dir
    }

    fn port(&self, port: &str) -> PathBuf {
        self.0.join("devices/usb2/2-3").join(port)
    }

    fn usb(&self, port: &str, vendor: &str, product: &str) {
        let path = self.port(port);
        let (num, dev) = if port == NATIVE {
            ("3", "189:130")
        } else {
            ("4", "189:131")
        };
        fields(
            &path,
            &[
                ("idVendor", vendor),
                ("idProduct", product),
                ("busnum", "2"),
                ("devpath", &port[2..]),
                ("devnum", num),
                ("dev", dev),
                ("authorized", "1"),
            ],
        );
        symlink(path, self.0.join("bus/usb/devices").join(port)).unwrap();
    }

    fn select(&self) -> Observer<'_> {
        Observer::select(&self.0, NATIVE, BRIDGE, &|| false).unwrap()
    }

    fn rejected(&self) {
        assert_eq!(
            Observer::select(&self.0, NATIVE, BRIDGE, &|| false).err(),
            Some(Error::Unavailable)
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

const BEFORE: Binding = Binding {
    board: 1,
    port: 2,
    bridge: 3,
    tty: 4,
    native: 5,
    hid: 6,
};

const AFTER: Binding = Binding {
    native: 7,
    hid: 8,
    ..BEFORE
};

fn observed() -> WorkerResult {
    WorkerResult::Observed {
        stamp: AFTER,
        summary: Summary {
            peer_digest: [1; 32],
            pgp_count: 13,
            tries: [3, 3, 3, 8],
            touch: [false; 3],
        },
    }
}

fn compared() -> Session {
    let mut session = Session::default();
    session.select(Some(BEFORE)).unwrap();
    let job = session.begin(Some(BEFORE)).unwrap();
    session.finish(job, observed(), Some(AFTER)).unwrap();
    session
}

#[test]
fn the_watch_cannot_select_or_compare_and_failed_attachment_revokes() {
    let f = Fixture::new();
    let mut session = Session::default();
    assert_eq!(
        Watch::attach(&mut session, &f.0, NATIVE, BRIDGE, &|| false).err(),
        Some(Error::Refused)
    );
    session.select(Some(BEFORE)).unwrap();
    assert_eq!(
        Watch::attach(&mut session, &f.0, NATIVE, BRIDGE, &|| false).err(),
        Some(Error::Refused)
    );
    assert!(session.begin(Some(BEFORE)).is_err());

    let mut session = compared();
    let pending = session.begin(Some(AFTER)).unwrap();
    assert_eq!(
        Watch::attach(&mut session, &f.0, NATIVE, BRIDGE, &|| false).err(),
        Some(Error::Refused)
    );
    assert!(session.finish(pending, observed(), Some(AFTER)).is_err());

    let mut session = compared();
    assert!(Watch::attach(&mut session, &f.0, NATIVE, NATIVE, &|| false).is_err());
    assert!(session.begin(Some(AFTER)).is_err());
}

#[test]
fn failed_continuity_rejects_an_otherwise_valid_pending_refresh() {
    for failure in [
        None,
        Some(Error::Cancelled),
        Some(Error::Unavailable),
        Some(Error::Changed),
    ] {
        let f = Fixture::new();
        let cancelled = Cell::new(false);
        let cancel = || cancelled.get();
        let mut session = compared();
        let mut watch = Watch::attach(&mut session, &f.0, NATIVE, BRIDGE, &cancel).unwrap();
        let job = watch.begin(Some(AFTER)).unwrap();
        match failure {
            None => (),
            Some(Error::Cancelled) => cancelled.set(true),
            Some(Error::Unavailable) => fs::remove_file(f.0.join("class/hidraw/hidraw7")).unwrap(),
            Some(Error::Changed) => f.rename_hid("0003:1209:0001.0041"),
            _ => unreachable!(),
        }
        let result = watch.finish(job, observed(), Some(AFTER));
        assert_eq!(result.err(), failure);
        cancelled.set(false);
        if failure.is_some() {
            assert_eq!(watch.begin(Some(AFTER)).err(), Some(Error::Invalidated));
        } else {
            let pending = watch.begin(Some(AFTER)).unwrap();
            drop(watch);
            assert!(session.finish(pending, observed(), Some(AFTER)).is_err());
            continue;
        }
        drop(watch);
        assert!(session.begin(Some(AFTER)).is_err());
    }
}

#[test]
fn an_unchanged_fixture_cannot_override_the_core_binding_or_worker_checks() {
    let f = Fixture::new();
    for current in [None, Some(BEFORE)] {
        let mut session = compared();
        let mut watch = Watch::attach(&mut session, &f.0, NATIVE, BRIDGE, &|| false).unwrap();
        let job = watch.begin(Some(AFTER)).unwrap();
        assert_eq!(watch.finish(job, observed(), current), Err(Error::Refused));
        assert!(watch.begin(Some(AFTER)).is_err());
    }
    let mut session = compared();
    let mut watch = Watch::attach(&mut session, &f.0, NATIVE, BRIDGE, &|| false).unwrap();
    let job = watch.begin(Some(AFTER)).unwrap();
    assert_eq!(
        watch.finish(job, WorkerResult::Cancelled, Some(AFTER)),
        Err(Error::Refused)
    );
    assert!(watch.begin(Some(AFTER)).is_err());
}

#[test]
fn only_explicit_canonical_ports() {
    let f = Fixture::new();
    for port in [
        "",
        "../2-3.2",
        "02-3.2",
        "+2-3.2",
        "2-03",
        "2-0",
        "2-3.",
        "2-3.2:1.0",
        "2-3.2\n",
        "256-1",
        "2-1.2.3.4.5.6.7",
        BRIDGE,
    ] {
        assert_eq!(
            Observer::select(&f.0, port, BRIDGE, &|| false).err(),
            Some(Error::InvalidPorts)
        );
    }
    assert!(Observer::select(&f.0, BRIDGE, NATIVE, &|| false).is_err());
}

#[test]
fn changed_or_missing_metadata() {
    let f = Fixture::new();
    f.select().check().unwrap();
    for (port, field, bad) in [
        (BRIDGE, "authorized", "0"),
        (BRIDGE, "idProduct", "55d2"),
        (BRIDGE, "devnum", "04"),
        (BRIDGE, "devnum", "0"),
        (BRIDGE, "devnum", "128"),
        (NATIVE, "idVendor", "1050"),
        (NATIVE, "idProduct", "0002"),
        (NATIVE, "bcdDevice", "0001"),
        (NATIVE, "speed", "480"),
        (NATIVE, "bConfigurationValue", "0"),
        (NATIVE, "manufacturer", "Cortez Builds\n\n"),
        (NATIVE, "2-3.2:1.0/bInterfaceNumber", "01"),
        (NATIVE, "2-3.2:1.1/bAlternateSetting", " 1"),
        (NATIVE, "busnum", "1"),
        (NATIVE, "dev", "189:131"),
        (NATIVE, "devpath", "3.3"),
        (NATIVE, "descriptors", "short"),
        (NATIVE, "product", "Composite Lab "),
        (NATIVE, "2-3.2:1.0/authorized", "0"),
        (NATIVE, "2-3.2:1.1/bInterfaceClass", "0b"),
    ] {
        let path = f.port(port).join(field);
        let original = fs::read(&path).unwrap();
        fs::write(&path, bad).unwrap();
        f.rejected();
        fs::write(path, original).unwrap();
    }
    for dev in ["240:8", "240:07", "241:7"] {
        let path = f.hid().join("hidraw/hidraw7/dev");
        fs::write(&path, dev).unwrap();
        f.rejected();
        fs::write(path, "240:7").unwrap();
    }
    f.select().check().unwrap();
    fields(&f.port(NATIVE), &[("serial", "")]);
    f.rejected();
    fs::remove_file(f.port(NATIVE).join("serial")).unwrap();
    fs::remove_dir(f.port(NATIVE).join("2-3.2:1.0/ep_81")).unwrap();
    f.rejected();
}

#[test]
fn keyboard_metadata_is_bounded_and_part_of_the_observation() {
    let f = Fixture::new();
    let other = f.keyboard("other");
    let mut observer = f.select();
    observer.check().unwrap();
    let slot = f.0.join("devices/other");
    fs::rename(&other, &slot).unwrap();
    symlink(&slot, &other).unwrap();
    assert_eq!(observer.check(), Err(Error::Changed));
    assert_eq!(observer.check(), Err(Error::Invalidated));
    f.select().check().unwrap();
    for i in (0..MAX_HIDS - 2).rev() {
        f.keyboard(&format!("keyboard-{i}"));
    }
    f.select().check().unwrap();
    f.keyboard("excess");
    f.rejected();
}

#[test]
fn second_fido_or_invalid_report_even_without_raw_node() {
    let f = Fixture::new();
    let other = f.keyboard("other");
    let path = other.join("report_descriptor");
    for report in [
        REPORT,
        &[0x06, 0xd0, 0xf1],
        &[0x0b, 1, 0, 0xd0, 0xf1],
        &[5, 1, 9, 6, 0x0b, 1, 0, 0xd0, 0xf1],
        &[5, 1, 0xd0, 0xf1],
        &[5, 1, 9, 0xff],
        &[5, 1],
        &[],
        &[0; 4097],
    ] {
        fs::write(&path, report).unwrap();
        f.rejected();
    }
    fs::remove_file(&path).unwrap();
    f.rejected();
    fs::write(path, KEYBOARD).unwrap();
    fs::create_dir(other.join("hidraw")).unwrap();
    f.rejected();
}

#[test]
fn usb_competitors_including_signing_token() {
    let f = Fixture::new();
    f.keyboard("other");
    f.select().check().unwrap();
    f.usb("2-3.4", "1209", "0001");
    for (vendor, product) in [
        ("1209", "0001"),
        ("1050", "9999"),
        ("2e8a", "10ff"),
        ("2e8a", "10fe"),
        ("cafe", "4031"),
        ("1a86", "55d3"),
        ("ffff ", "1234"),
    ] {
        fields(
            &f.port("2-3.4"),
            &[("idVendor", vendor), ("idProduct", product)],
        );
        f.rejected();
    }
}

#[test]
fn same_address_replacement_requires_reselection() {
    let f = Fixture::new();
    let mut observer = f.select();
    let spare = Fixture::new();
    // Replace only the directory. All children and the bus alias stay put.
    for dir in [
        f.port(BRIDGE),
        f.port(NATIVE),
        f.hid(),
        f.hid().join("hidraw/hidraw7"),
    ] {
        let old = spare.0.join("old");
        fs::rename(&dir, &old).unwrap();
        fs::create_dir(&dir).unwrap();
        for entry in fs::read_dir(&old).unwrap() {
            let item = entry.unwrap();
            fs::rename(item.path(), dir.join(item.file_name())).unwrap();
        }
        assert_eq!(observer.check(), Err(Error::Changed));
        fs::remove_dir(old).unwrap();
        assert_eq!(observer.check(), Err(Error::Invalidated));
        observer = f.select();
        observer.check().unwrap();
    }
}

#[test]
fn no_fallback_on_removal_or_reappearance() {
    let f = Fixture::new();
    f.keyboard("other");
    for alias in [
        "bus/usb/devices/2-3.2",
        "bus/usb/devices/2-3.3",
        "bus/usb/devices/2-3.2:1.0",
        "bus/hid/devices/0003:1209:0001.0040",
        "class/hidraw/hidraw7",
    ] {
        let mut observer = f.select();
        let path = f.0.join(alias);
        let target = fs::read_link(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(observer.check(), Err(Error::Unavailable));
        symlink(target, path).unwrap();
        assert_eq!(observer.check(), Err(Error::Invalidated));
    }
    f.select().check().unwrap();
}

#[test]
fn cancellation_during_inventory_latches() {
    let f = Fixture::new();
    let count = Cell::new(0);
    let cancel = || {
        count.set(count.get() + 1);
        count.get() == 5
    };
    assert_eq!(
        Observer::select(&f.0, NATIVE, BRIDGE, &cancel).err(),
        Some(Error::Cancelled)
    );
    assert_eq!(count.get(), 5);
    let mut observer = Observer::select(&f.0, NATIVE, BRIDGE, &cancel).unwrap();
    count.set(0);
    assert_eq!(observer.check(), Err(Error::Cancelled));
    assert_eq!(observer.check(), Err(Error::Invalidated));
    assert_eq!(count.get(), 5);
    f.select().check().unwrap();
}

#[test]
fn rejects_aliases_even_to_matching_data() {
    let f = Fixture::new();
    let other = Fixture::new();
    for path in [
        "bus",
        "class/hidraw",
        "devices/usb2",
        "devices/usb2/2-3/2-3.2/authorized",
    ] {
        let local = f.0.join(path);
        let saved = f.0.join("saved");
        fs::rename(&local, &saved).unwrap();
        symlink(other.0.join(path), &local).unwrap();
        f.rejected();
        fs::remove_file(&local).unwrap();
        fs::rename(saved, local).unwrap();
    }
    for path in [
        "bus/usb/devices/2-3.3",
        "bus/usb/devices/2-3.2:1.1",
        "bus/hid/devices/0003:1209:0001.0040",
        "class/hidraw/hidraw7",
        "devices/usb2/2-3/2-3.2/2-3.2:1.1/0003:1209:0001.0040/hidraw/hidraw7/device",
    ] {
        let local = f.0.join(path);
        let target = fs::read_link(&local).unwrap();
        fs::remove_file(&local).unwrap();
        symlink(fs::read_link(other.0.join(path)).unwrap(), &local).unwrap();
        f.rejected();
        fs::remove_file(&local).unwrap();
        symlink(target, local).unwrap();
    }
    let product = f.port(NATIVE).join("product");
    fs::remove_file(&product).unwrap();
    fs::hard_link(other.port(NATIVE).join("product"), product).unwrap();
    f.rejected();
}

#[test]
fn extra_interfaces_endpoints_and_raw_mappings() {
    let f = Fixture::new();
    for subdir in [
        "2-3.2:1.2",
        "2-3.2:1.0/ep_82",
        "2-3.2:1.1/ep_83",
        "2-3.2:1.1/0003:1209:0001.0040/hidraw/hidraw8",
    ] {
        let extra = f.port(NATIVE).join(subdir);
        fs::create_dir(&extra).unwrap();
        f.rejected();
        fs::remove_dir(extra).unwrap();
    }
    let raw = f.hid().join("hidraw/hidraw7");
    symlink(raw, f.0.join("class/hidraw/hidraw8")).unwrap();
    f.rejected();
}

#[test]
fn exact_binary_and_bounded_text() {
    let f = Fixture::new();
    let board = f.port(NATIVE);
    for (path, data) in [
        (board.join("descriptors"), DESCRIPTORS),
        (f.hid().join("report_descriptor"), REPORT),
    ] {
        let mut modified = data.to_vec();
        *modified.last_mut().unwrap() ^= 1;
        fs::write(&path, &modified).unwrap();
        f.rejected();
        fs::write(&path, [data, &[0]].concat()).unwrap();
        f.rejected();
        fs::write(&path, [0; 4097]).unwrap();
        f.rejected();
        fs::write(path, data).unwrap();
    }
    let product = board.join("product");
    fs::write(&product, [b'x'; 65]).unwrap();
    f.rejected();
    fs::write(&product, [0xff]).unwrap();
    f.rejected();
    fs::remove_file(product).unwrap();
    f.rejected();
}

#[test]
fn changed_address_between_passes_is_not_retried() {
    let f = Fixture::new();
    let calls = Cell::new(0);
    let switch = Cell::new(None);
    let checkpoint = || {
        calls.set(calls.get() + 1);
        if Some(calls.get()) == switch.get() {
            fields(&f.port(BRIDGE), &[("devnum", "5"), ("dev", "189:132")]);
        }
        false
    };
    let mut observer = Observer::select(&f.0, NATIVE, BRIDGE, &checkpoint).unwrap();
    let steps = calls.replace(0);
    switch.set(Some(steps / 2));
    assert_eq!(
        Observer::select(&f.0, NATIVE, BRIDGE, &checkpoint).err(),
        Some(Error::Changed)
    );
    assert_eq!(calls.get(), steps);
    assert_eq!(observer.check(), Err(Error::Changed));
    assert_eq!(observer.check(), Err(Error::Invalidated));
    f.select().check().unwrap();
    fields(&f.port(BRIDGE), &[("devnum", "3"), ("dev", "189:130")]);
    f.rejected();
}

#[test]
fn hid_instance_must_be_unique_and_stable() {
    let f = Fixture::new();
    let mut observer = f.select();
    f.rename_hid("0003:1209:0001.00AF");
    assert_eq!(observer.check(), Err(Error::Changed));
    assert_eq!(observer.check(), Err(Error::Invalidated));
    f.select().check().unwrap();
    let bus = f.0.join("bus/hid/devices");
    let child = fs::read_link(bus.join("0003:1209:0001.00AF")).unwrap();
    symlink(child, bus.join(HID)).unwrap();
    f.rejected();
    fs::remove_file(bus.join("0003:1209:0001.00AF")).unwrap();
    f.rejected();
}

#[test]
fn a_consistent_link_cannot_substitute_a_different_hid_identity() {
    for name in [
        "0003:1209:0001.001",
        "0003:1209:0001.00af",
        "0003:1209:0001.000G",
        "0003:1209:0002.0040",
        "0005:1209:0001.0040",
    ] {
        let f = Fixture::new();
        f.rename_hid(name);
        f.rejected();
    }
}

#[test]
fn raw_name_must_be_canonical_even_when_both_links_match() {
    let f = Fixture::new();
    let raw = f.hid().join("hidraw");
    let class = f.0.join("class/hidraw");
    fs::remove_file(class.join("hidraw7")).unwrap();
    fs::rename(raw.join("hidraw7"), raw.join("hidraw07")).unwrap();
    symlink(raw.join("hidraw07"), class.join("hidraw07")).unwrap();
    f.rejected();
}

#[test]
fn root_must_be_private_and_direct_and_errors_are_fixed() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let alias = f.0.join("alias");
    symlink(&f.0, &alias).unwrap();
    for root in [alias, f.0.join("bus/.."), f.0.join("missing")] {
        let error = Observer::select(&root, NATIVE, BRIDGE, &|| false)
            .err()
            .unwrap();
        assert_eq!(format!("{error:?}"), "Unavailable");
    }
    fs::set_permissions(&f.0, fs::Permissions::from_mode(0o750)).unwrap();
    f.rejected();
}
