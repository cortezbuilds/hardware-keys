// SPDX-License-Identifier: GPL-3.0-only
//! Passive combined-lab continuity only. Matching sysfs observations neither
//! authenticate a board or its firmware nor grant access to any operation.
//!
//! Only for private, caller-controlled synthetic trees with no concurrent
//! untrusted writers. Bus and class links are compared literally, never followed.
#![forbid(unsafe_code)]

use crate::session::{Binding, Inspection, Mode, Session, WorkerResult};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

// Exact public composite layout and HID report from combined_lab/target.py.
const DESCRIPTORS: &[u8] = &[
    0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x09, 0x12, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02,
    0x00, 0x01, 0x09, 0x02, 0x76, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x02,
    0x0b, 0x00, 0x00, 0x00, 0x36, 0x21, 0x10, 0x01, 0x00, 0x07, 0x02, 0x00, 0x00, 0x00, 0xa0, 0x0f,
    0x00, 0x00, 0xa0, 0x0f, 0x00, 0x00, 0x01, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x01,
    0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7a, 0x04, 0x02, 0x00,
    0x0f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, 0x05, 0x01, 0x02, 0x40, 0x00,
    0x00, 0x07, 0x05, 0x81, 0x02, 0x40, 0x00, 0x00, 0x09, 0x04, 0x01, 0x00, 0x02, 0x03, 0x00, 0x00,
    0x00, 0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x22, 0x00, 0x07, 0x05, 0x02, 0x03, 0x40, 0x00,
    0x05, 0x07, 0x05, 0x82, 0x03, 0x40, 0x00, 0x05,
];
const REPORT: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

// Only the synthetic keyboard metadata from combined_lab/test_target.py is
// modeled alongside the selected HID. No other USB or raw nodes are admitted.
const KEYBOARD: &[u8] = &[0x05, 0x01, 0x09, 0x06];
const MAX_HIDS: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPorts,
    Refused,
    Unavailable,
    Changed,
    Cancelled,
    Invalidated,
}

type Result<T> = std::result::Result<T, Error>;

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Unavailable
    }
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Unavailable)
}

fn decimal(s: &str) -> Option<u8> {
    s.parse::<u8>().ok().filter(|n| n.to_string() == s)
}

fn valid_port(port: &str) -> bool {
    // A bus and up to six route components, each at most three digits.
    if port.len() > 27 {
        return false;
    }
    let Some((bus, route)) = port.split_once('-') else {
        return false;
    };
    let positive = |s| decimal(s).is_some_and(|n| n > 0);
    positive(bus) && route.split('.').count() <= 6 && route.split('.').all(positive)
}

fn selected_hid(names: &[String]) -> Result<&str> {
    let mut matches = names.iter().filter(|name| {
        name.strip_prefix("0003:1209:0001.")
            .is_some_and(|instance| {
                instance.len() == 4
                    && instance
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
            })
    });
    let child = matches.next().ok_or(Error::Unavailable)?;
    require(matches.next().is_none())?;
    Ok(child)
}

/// Guard refreshes on one independently compared, simulated session.
/// The caller supplies explicit ports and a private, absolute fixture root.
/// Starting a new watch never selects a target or compares an image.
pub struct Watch<'a> {
    session: &'a mut Session,
    observer: Observer<'a>,
}

impl<'a> Watch<'a> {
    pub fn attach(
        session: &'a mut Session,
        root: &'a Path,
        native: &'a str,
        bridge: &'a str,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Result<Self> {
        // A comparison would restart the simulated board. Do not adopt
        // an inspection which began before the first observation either.
        if session.ready_mode() != Some(Mode::Refresh) {
            session.invalidate();
            return Err(Error::Refused);
        }
        let observer = Observer::select(root, native, bridge, cancelled)
            .inspect_err(|_| session.invalidate())?;
        Ok(Self { session, observer })
    }

    pub fn begin(&mut self, current: Option<Binding>) -> Result<Inspection> {
        self.check()?;
        self.session.begin(current).map_err(|_| Error::Refused)
    }

    pub fn finish(
        &mut self,
        job: Inspection,
        result: WorkerResult,
        current: Option<Binding>,
    ) -> Result<()> {
        self.check()?;
        self.session
            .finish(job, result, current)
            .map_err(|_| Error::Refused)
    }

    fn check(&mut self) -> Result<()> {
        self.observer
            .check()
            .inspect_err(|_| self.session.invalidate())
    }
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        self.session.invalidate();
    }
}

struct Observer<'a> {
    root: &'a Path,
    native: &'a str,
    bridge: &'a str,
    cancelled: &'a dyn Fn() -> bool,
    selected: Option<Evidence>,
}

impl<'a> Observer<'a> {
    fn select(
        root: &'a Path,
        native: &'a str,
        bridge: &'a str,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Result<Self> {
        if native == bridge || !valid_port(native) || !valid_port(bridge) {
            return Err(Error::InvalidPorts);
        }
        let mut observer = Self {
            root,
            native,
            bridge,
            cancelled,
            selected: None,
        };
        observer.selected = Some(observer.observe(None)?);
        Ok(observer)
    }

    fn check(&mut self) -> Result<()> {
        let previous = self.selected.take().ok_or(Error::Invalidated)?;
        self.selected = Some(self.observe(Some(&previous))?);
        Ok(())
    }

    fn observe(&self, previous: Option<&Evidence>) -> Result<Evidence> {
        // Require two consistent complete observations. Never retry a failure.
        let first = Scan::read(self)?;
        if previous.is_some_and(|p| *p != first) || first != Scan::read(self)? {
            return Err(Error::Changed);
        }
        Ok(first)
    }
}

// Deterministic traversal order. Include the change time to catch rapid inode
// reuse and compare the variable address fields independently of timestamps.
#[derive(PartialEq, Eq)]
struct Evidence {
    nodes: Vec<Stamp>,
    native: u32,
    bridge: u32,
    hid_names: Vec<String>,
    raw: u8,
}

#[derive(PartialEq, Eq)]
struct Stamp {
    filesystem: u64,
    inode: u64,
    seconds: i64,
    nanos: i64,
}

struct Scan<'a> {
    root: &'a Path,
    cancelled: &'a dyn Fn() -> bool,
    nodes: Vec<Stamp>,
}

impl Scan<'_> {
    fn read(observer: &Observer<'_>) -> Result<Evidence> {
        let Observer {
            root,
            native,
            bridge,
            cancelled,
            ..
        } = *observer;
        let mut scan = Scan {
            root,
            cancelled,
            nodes: Vec::new(),
        };
        require(
            root.is_absolute()
                && root.components().collect::<PathBuf>().as_os_str() == root.as_os_str()
                && !root
                    .components()
                    .any(|c| c == std::path::Component::ParentDir),
        )?;
        let meta = scan.inspect(root)?;
        // Real sysfs has neither this private root nor this fixture layout.
        require(meta.is_dir() && meta.mode() & 0o777 == 0o700)?;

        let ccid = format!("{native}:1.0");
        let hid = format!("{native}:1.1");
        scan.exact(
            &root.join("bus/usb/devices"),
            &[native, bridge, &ccid, &hid],
        )?;
        let (board, native) = scan.usb(native, Some([&ccid, &hid]))?;
        let (_, bridge) = scan.usb(bridge, None)?;
        require(native != bridge)?;

        let bus = root.join("bus/hid/devices");
        let mut hid_names = scan.names(&bus, MAX_HIDS)?;
        hid_names.sort_unstable();
        let child = selected_hid(&hid_names)?;
        let device = board.join(&hid).join(child);
        scan.interfaces(&board, &ccid, &hid, child)?;
        scan.link(&bus.join(child), &device)?;
        let raw = scan.hid(&device)?;
        for name in &hid_names {
            if name != child {
                scan.keyboard(&bus, name)?;
            }
        }
        scan.checkpoint()?;
        Ok(Evidence {
            nodes: scan.nodes,
            native,
            bridge,
            hid_names,
            raw,
        })
    }

    fn checkpoint(&self) -> Result<()> {
        if (self.cancelled)() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }

    fn inspect(&mut self, path: &Path) -> Result<fs::Metadata> {
        self.checkpoint()?;
        // Never resolve an alias, even one whose final destination is in-tree.
        let mut parent = PathBuf::new();
        for part in path.parent().ok_or(Error::Unavailable)?.components() {
            parent.push(part);
            require(parent.symlink_metadata()?.is_dir())?;
        }
        let meta = path.symlink_metadata()?;
        self.nodes.push(Stamp {
            filesystem: meta.dev(),
            inode: meta.ino(),
            seconds: meta.ctime(),
            nanos: meta.ctime_nsec(),
        });
        Ok(meta)
    }

    fn link(&mut self, path: &Path, target: &Path) -> Result<()> {
        require(self.inspect(path)?.is_symlink())?;
        require(fs::read_link(path)?.as_os_str() == target.as_os_str())
    }

    fn names(&mut self, dir: &Path, limit: usize) -> Result<Vec<String>> {
        require(self.inspect(dir)?.is_dir())?;
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            self.checkpoint()?;
            require(names.len() < limit)?;
            names.push(
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::Unavailable)?,
            );
        }
        Ok(names)
    }

    fn exact(&mut self, dir: &Path, expected: &[&str]) -> Result<()> {
        let names = self.names(dir, expected.len())?;
        require(
            names.len() == expected.len() && expected.iter().all(|s| names.iter().any(|n| n == s)),
        )
    }

    fn bytes(&mut self, path: &Path, limit: usize) -> Result<Vec<u8>> {
        let meta = self.inspect(path)?;
        require(meta.is_file() && meta.nlink() == 1 && meta.len() <= limit as u64)?;
        let mut data = Vec::new();
        fs::File::open(path)?
            .take(limit as u64 + 1)
            .read_to_end(&mut data)?;
        require(data.len() as u64 == meta.len())?;
        Ok(data)
    }

    fn field(&mut self, dir: &Path, key: &str) -> Result<String> {
        let mut value = self.bytes(&dir.join(key), 64)?;
        if value.last() == Some(&b'\n') {
            value.pop();
        }
        String::from_utf8(value).map_err(|_| Error::Unavailable)
    }

    fn layout(&mut self, dir: &Path, fields: &[(&str, &str)], children: &[&str]) -> Result<()> {
        let mut names: Vec<_> = fields.iter().map(|&(name, _)| name).collect();
        names.extend_from_slice(children);
        self.exact(dir, &names)?;
        for &(name, value) in fields {
            require(self.field(dir, name)? == value)?;
        }
        Ok(())
    }

    fn usb(&mut self, port: &str, interfaces: Option<[&str; 2]>) -> Result<(PathBuf, u32)> {
        let (bus, route) = port.split_once('-').ok_or(Error::InvalidPorts)?;
        let mut device = self.root.join("devices").join(format!("usb{bus}"));
        for (end, _) in port.match_indices('.') {
            device.push(&port[..end]);
        }
        device.push(port);
        self.link(&self.root.join("bus/usb/devices").join(port), &device)?;
        require(self.inspect(&device)?.is_dir())?;
        let number = decimal(&self.field(&device, "devnum")?)
            .filter(|n| (1..=127).contains(n))
            .ok_or(Error::Unavailable)?;
        let bus_number = decimal(bus).ok_or(Error::InvalidPorts)?;
        let minor = (u32::from(bus_number) - 1) * 128 + u32::from(number) - 1;
        let dev = format!("189:{minor}");
        let mut fields = vec![
            ("authorized", "1"),
            ("busnum", bus),
            ("devpath", route),
            ("dev", &dev),
        ];
        if let Some([ccid, hid]) = interfaces {
            fields.extend([
                ("idVendor", "1209"),
                ("idProduct", "0001"),
                ("manufacturer", "Cortez Builds"),
                ("product", "Composite Lab"),
                ("bcdDevice", "0000"),
                ("speed", "12"),
                ("bConfigurationValue", "1"),
            ]);
            self.layout(&device, &fields, &["devnum", "descriptors", ccid, hid])?;
        } else {
            fields.extend([("idVendor", "1a86"), ("idProduct", "55d3")]);
            self.layout(&device, &fields, &["devnum"])?;
        }
        Ok((device, minor))
    }

    fn interfaces(&mut self, board: &Path, ccid: &str, hid: &str, child: &str) -> Result<()> {
        require(self.bytes(&board.join("descriptors"), DESCRIPTORS.len())? == DESCRIPTORS)?;
        for (name, number, class, out, input) in [
            (ccid, "00", "0b", "ep_01", "ep_81"),
            (hid, "01", "03", "ep_02", "ep_82"),
        ] {
            let interface = board.join(name);
            self.link(&self.root.join("bus/usb/devices").join(name), &interface)?;
            let mut children = vec!["bAlternateSetting", out, input];
            if name == hid {
                children.push(child);
            }
            self.layout(
                &interface,
                &[
                    ("authorized", "1"),
                    ("bInterfaceNumber", number),
                    ("bInterfaceClass", class),
                ],
                &children,
            )?;
            require(matches!(
                self.field(&interface, "bAlternateSetting")?.as_str(),
                " 0" | "0"
            ))?;
            // Transfer parameters are fixed by DESCRIPTORS. The fixture
            // independently models the active endpoints as empty directories.
            self.exact(&interface.join(out), &[])?;
            self.exact(&interface.join(input), &[])?;
        }
        Ok(())
    }

    fn keyboard(&mut self, bus: &Path, name: &str) -> Result<()> {
        // Fixture labels only, never another USB identity. Allow a direct
        // metadata directory or a literal link to its same-name fixture slot.
        require(
            name.len() <= 32
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                }),
        )?;
        let entry = bus.join(name);
        let dir = if self.inspect(&entry)?.is_symlink() {
            let slot = self.root.join("devices").join(name);
            self.link(&entry, &slot)?;
            slot
        } else {
            entry
        };
        self.exact(&dir, &["report_descriptor"])?;
        // Exact equality excludes FIDO pages, embedded usages and trailing
        // items without interpreting arbitrary HID report syntax.
        require(self.bytes(&dir.join("report_descriptor"), KEYBOARD.len())? == KEYBOARD)
    }

    fn hid(&mut self, hid: &Path) -> Result<u8> {
        self.exact(hid, &["report_descriptor", "hidraw"])?;
        require(self.bytes(&hid.join("report_descriptor"), REPORT.len())? == REPORT)?;

        let class = self.root.join("class/hidraw");
        let name = self.names(&class, 1)?.pop().ok_or(Error::Unavailable)?;
        let minor = name
            .strip_prefix("hidraw")
            .and_then(decimal)
            .ok_or(Error::Unavailable)?;
        let raw = hid.join("hidraw");
        self.exact(&raw, &[&name])?;
        let node = raw.join(&name);
        self.link(&class.join(&name), &node)?;
        self.link(&node.join("device"), hid)?;
        // Synthetic fixture convention only. No kernel major is inferred.
        self.layout(&node, &[("dev", &format!("240:{minor}"))], &["device"])?;
        Ok(minor)
    }
}

#[cfg(test)]
#[path = "linux_identity/tests.rs"]
mod tests;
