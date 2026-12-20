//! Device-pair bring-up and the shared->pen reroute probe.
//!
//! Stage `pair` (safe, no kernel writes): create the Bamboo PAD (pid 0x318,
//! type BAMBOO_PAD) and a generic pen (pid 0x2501, 8-byte report id 3) with
//! the same phys, send a pad report with data[1] bit0 set and prove the
//! rerouted packet reached `shared->pen` by counting events on the pen
//! input node.

use crate::hid;
use crate::uhid::{self, Dev, Event};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

// Sibling matching compares the phys string split at its last '/' (same
// vid:pid) or '.' (different) — the prefix must match, so both devices
// share a slash-structured phys.
const PHYS_PAD: &str = "shark/input0";
const PHYS_PEN: &str = "shark/input1";
const O_NONBLOCK: i32 = 0o4000;

fn pump_one(pad: &mut Dev, pen: &mut Dev, stats: &mut Stats) {
    for (name, dev) in [("pad", &mut *pad), ("pen", &mut *pen)] {
        loop {
            match dev.try_read() {
                Ok(Some(ev)) => match ev.kind() {
                    uhid::UHID_START => {
                        stats.starts += 1;
                        println!("[pair] {name} START");
                    }
                    uhid::UHID_OPEN => {
                        stats.opens += 1;
                        println!("[pair] {name} OPEN");
                    }
                    uhid::UHID_GET_REPORT => {
                        stats.get_reports += 1;
                        let rnum = ev.get_report_rnum();
                        let rtype = ev.get_report_rtype();
                        println!("[pair] {name} GET_REPORT id={} num={rnum} type={rtype}", ev.id());
                        let _ = dev.send(&Event::get_report_reply(ev.id(), &[0x02, 0, 0]));
                    }
                    uhid::UHID_SET_REPORT => {
                        println!("[pair] {name} SET_REPORT id={}", ev.id());
                        let _ = dev.send(&Event::set_report_reply(ev.id()));
                    }
                    other => println!("[pair] {name} event kind={other}"),
                },
                Ok(None) | Err(_) => break,
            }
        }
    }
}

#[derive(Default)]
struct Stats {
    starts: u32,
    opens: u32,
    get_reports: u32,
}

fn find_evdev(name: &str) -> Option<String> {
    let text = match std::fs::read_to_string("/proc/bus/input/devices") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[pair] read input/devices: {e}");
            return None;
        }
    };
    eprintln!("[pair] input/devices bytes={}", text.len());
    for line in text.lines().filter(|l| l.starts_with("N: Name=")) {
        eprintln!("[pair] dev {line}");
    }
    let mut hit = false;
    let mut dev = None;
    for line in text.lines() {
        if line.starts_with("N: Name=") {
            hit = line.contains(name);
        } else if hit && line.starts_with("H: Handlers=") {
            let handlers = line.trim_start_matches("H: Handlers=");
            for tok in handlers.split_whitespace() {
                if tok.starts_with("event") {
                    dev = Some(format!("/dev/input/{tok}"));
                }
            }
            hit = false;
        }
    }
    dev
}

fn drain_evdev(f: &mut std::fs::File) -> u32 {
    let mut buf = [0u8; 24 * 32];
    let mut n_events = 0;
    while let Ok(n) = f.read(&mut buf) {
        if n == 0 {
            break;
        }
        n_events += (n / 24) as u32;
    }
    n_events
}

pub fn stage_pair() -> bool {
    let mut pad = match Dev::open() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] pad open: {e}");
            return false;
        }
    };
    let mut pen = match Dev::open() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[-] pen open: {e}");
            return false;
        }
    };

    let create_pad = Event::create2(
        "shark-pad",
        PHYS_PAD,
        "",
        &hid::bamboo_pad_descriptor(),
        uhid::BUS_USB,
        uhid::VENDOR_WACOM,
        uhid::PID_BAMBOO_PAD,
        0x0100,
        0,
    );
    let create_pen = Event::create2(
        "shark-pen",
        PHYS_PEN,
        "",
        &hid::contactmax_pen_descriptor(),
        uhid::BUS_USB,
        uhid::VENDOR_WACOM,
        uhid::PID_BAMBOO_PEN,
        0x0100,
        0,
    );
    if let Err(e) = pad.send(&create_pad) {
        eprintln!("[-] create pad: {e}");
        return false;
    }
    if let Err(e) = pen.send(&create_pen) {
        eprintln!("[-] create pen: {e}");
        return false;
    }

    let mut stats = Stats::default();
    let settle = Duration::from_millis(500);
    let t0 = Instant::now();
    while t0.elapsed() < settle {
        pump_one(&mut pad, &mut pen, &mut stats);
        std::thread::sleep(Duration::from_millis(5));
    }
    println!(
        "[pair] settle done: starts={} opens={} gets={}",
        stats.starts, stats.opens, stats.get_reports
    );

    if let Ok(ms) = std::env::var("P3_HOLD_MS") {
        let hold: u64 = ms.trim().parse().unwrap_or(0);
        if hold > 0 {
            println!("[pair] holding devices for {hold}ms (P3_HOLD_MS)");
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(hold) {
                pump_one(&mut pad, &mut pen, &mut stats);
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    let mut evfd = find_evdev("PAD Pen").and_then(|path| {
        println!("[pair] pen evdev: {path}");
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(&path)
        {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("[pair] open {path}: {e}");
                None
            }
        }
    });
    if let Some(f) = evfd.as_mut() {
        let _ = drain_evdev(f);
    }

    // Pad report id 16, len 32, data[1] bit0 = pen reroute.
    let mut rep = vec![16u8];
    rep.extend([0u8; 31]);
    rep[1] = 0x01;
    rep[2] = 0x02;
    if let Err(e) = pad.send(&Event::input2(&rep)) {
        eprintln!("[-] pad report: {e}");
        return false;
    }

    let deadline = Instant::now() + Duration::from_millis(800);
    let mut pen_events = 0u32;
    while Instant::now() < deadline {
        pump_one(&mut pad, &mut pen, &mut stats);
        if let Some(f) = evfd.as_mut() {
            pen_events += drain_evdev(f);
        }
        if pen_events > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // Control: direct pen input2 (no reroute) with in-range set.
    let direct_events;
    {
        let mut prect = vec![3u8];
        prect.extend([0u8; 7]);
        prect[1] = 0x02;
        let _ = pen.send(&Event::input2(&prect));
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut n = 0u32;
        while Instant::now() < deadline && n == 0 {
            pump_one(&mut pad, &mut pen, &mut stats);
            if let Some(f) = evfd.as_mut() {
                n += drain_evdev(f);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        direct_events = n;
        println!("[pair] direct pen input2 events={direct_events}");
    }

    println!(
        "[pair] totals: starts={} opens={} gets={} pen_evdev_events={pen_events}",
        stats.starts, stats.opens, stats.get_reports
    );
    if pen_events > 0 {
        println!("[+] bamboo pad pen reroute works: shared->pen received the packet");
        true
    } else {
        eprintln!("[-] no pen evdev events; reroute did not reach shared->pen");
        false
    }
}
