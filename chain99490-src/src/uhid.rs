//! Minimal UHID userspace ABI (public linux/uhid.h), event-buffer model.
//!
//! The kernel reads/writes whole `struct uhid_event` frames (4380 bytes);
//! every write we do is one full-size frame.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

pub const UHID_EVENT_SIZE: usize = 4380;
pub const UHID_DATA_MAX: usize = 4096;

pub const UHID_DESTROY: u32 = 1;
pub const UHID_START: u32 = 2;
pub const UHID_STOP: u32 = 3;
pub const UHID_OPEN: u32 = 4;
pub const UHID_CLOSE: u32 = 5;
pub const UHID_GET_REPORT: u32 = 9;
pub const UHID_GET_REPORT_REPLY: u32 = 10;
pub const UHID_CREATE2: u32 = 11;
pub const UHID_INPUT2: u32 = 12;
pub const UHID_SET_REPORT: u32 = 13;
pub const UHID_SET_REPORT_REPLY: u32 = 14;

pub const BUS_USB: u16 = 0x03;
pub const VENDOR_WACOM: u32 = 0x056a;
pub const PID_BAMBOO_PAD: u32 = 0x318; // "Wacom USB Bamboo PAD" table entry (type BAMBOO_PAD)
pub const PID_BAMBOO_PEN: u32 = 0x318; // same product as the pad: sibling path match requires it

const O_NONBLOCK: i32 = 0o4000;

pub struct Event {
    pub buf: [u8; UHID_EVENT_SIZE],
}

impl Event {
    pub fn zeroed(kind: u32) -> Self {
        let mut e = Event { buf: [0; UHID_EVENT_SIZE] };
        e.put_u32(0, kind);
        e
    }

    pub fn put_u16(&mut self, off: usize, v: u16) {
        self.buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    pub fn put_u32(&mut self, off: usize, v: u32) {
        self.buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_bytes(&mut self, off: usize, v: &[u8]) {
        let n = v.len().min(self.buf.len() - off);
        self.buf[off..off + n].copy_from_slice(&v[..n]);
    }

    fn put_cstr(&mut self, off: usize, s: &str, max: usize) {
        let b = s.as_bytes();
        let n = b.len().min(max - 1);
        self.buf[off..off + n].copy_from_slice(&b[..n]);
    }

    pub fn kind(&self) -> u32 {
        u32::from_le_bytes(self.buf[0..4].try_into().unwrap())
    }

    pub fn id(&self) -> u32 {
        u32::from_le_bytes(self.buf[4..8].try_into().unwrap())
    }

    pub fn get_report_rnum(&self) -> u8 {
        self.buf[8]
    }

    pub fn get_report_rtype(&self) -> u8 {
        self.buf[9]
    }

    pub fn create2(
        name: &str,
        phys: &str,
        uniq: &str,
        rd_data: &[u8],
        bus: u16,
        vendor: u32,
        product: u32,
        version: u32,
        country: u32,
    ) -> Self {
        let mut e = Event::zeroed(UHID_CREATE2);
        e.put_cstr(4, name, 128);
        e.put_cstr(132, phys, 64);
        e.put_cstr(196, uniq, 64);
        e.put_u16(260, rd_data.len().min(UHID_DATA_MAX) as u16);
        e.put_u16(262, bus);
        e.put_u32(264, vendor);
        e.put_u32(268, product);
        e.put_u32(272, version);
        e.put_u32(276, country);
        e.put_bytes(280, &rd_data[..rd_data.len().min(UHID_DATA_MAX)]);
        e
    }

    pub fn input2(payload: &[u8]) -> Self {
        let mut e = Event::zeroed(UHID_INPUT2);
        let n = payload.len().min(UHID_DATA_MAX);
        e.put_u16(4, n as u16);
        e.put_bytes(6, &payload[..n]);
        e
    }

    pub fn get_report_reply(id: u32, data: &[u8]) -> Self {
        let mut e = Event::zeroed(UHID_GET_REPORT_REPLY);
        e.put_u32(4, id);
        e.put_u16(8, 0);
        let n = data.len().min(UHID_DATA_MAX);
        e.put_u16(10, n as u16);
        e.put_bytes(12, &data[..n]);
        e
    }

    pub fn set_report_reply(id: u32) -> Self {
        let mut e = Event::zeroed(UHID_SET_REPORT_REPLY);
        e.put_u32(4, id);
        e.put_u16(8, 0);
        e
    }
}

pub struct Dev {
    pub f: File,
}

impl Dev {
    pub fn open() -> io::Result<Self> {
        Ok(Dev {
            f: OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(O_NONBLOCK)
                .open("/dev/uhid")?,
        })
    }

    pub fn send(&mut self, ev: &Event) -> io::Result<()> {
        self.f.write_all(&ev.buf)
    }

    /// Non-blocking single-event read; None on EAGAIN.
    pub fn try_read(&mut self) -> io::Result<Option<Event>> {
        let mut ev = Event::zeroed(0);
        match self.f.read(&mut ev.buf) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(ev)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}
