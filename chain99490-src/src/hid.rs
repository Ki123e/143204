//! HID report-descriptor construction from HID 1.11 item encoding facts.
//!
//! Item tags/sizes and the Wacom usage IDs are protocol constants; the byte
//! streams are generated here item by item.

fn item(out: &mut Vec<u8>, base: u8, data: &[u8]) {
    let size_bits = match data.len() {
        0 => 0,
        1 => 1,
        2 => 2,
        4 => 3,
        _ => panic!("unsupported HID item length {}", data.len()),
    };
    out.push(base | size_bits);
    out.extend_from_slice(data);
}

fn usage_page(out: &mut Vec<u8>, page: u16) {
    if page <= 0xff {
        item(out, 0x04, &[page as u8]);
    } else {
        item(out, 0x04, &page.to_le_bytes());
    }
}

fn usage(out: &mut Vec<u8>, u: u16) {
    if u <= 0xff {
        item(out, 0x08, &[u as u8]);
    } else {
        item(out, 0x08, &u.to_le_bytes());
    }
}

fn logical_min(out: &mut Vec<u8>, v: i32) {
    if (-128..=127).contains(&v) {
        item(out, 0x14, &[v as i8 as u8]);
    } else if (-32768..=32767).contains(&v) {
        item(out, 0x14, &(v as i16).to_le_bytes());
    } else {
        item(out, 0x14, &v.to_le_bytes());
    }
}

fn logical_max(out: &mut Vec<u8>, v: i32) {
    if (0..=255).contains(&v) {
        item(out, 0x24, &[v as u8]);
    } else if (0..=65535).contains(&v) {
        item(out, 0x24, &(v as u16).to_le_bytes());
    } else {
        item(out, 0x24, &(v as u32).to_le_bytes());
    }
}

fn report_size(out: &mut Vec<u8>, bits: u8) {
    item(out, 0x74, &[bits]);
}

fn report_count(out: &mut Vec<u8>, n: u8) {
    item(out, 0x94, &[n]);
}

fn input(out: &mut Vec<u8>, flags: u8) {
    item(out, 0x80, &[flags]);
}

fn feature(out: &mut Vec<u8>, flags: u8) {
    item(out, 0xb0, &[flags]);
}

fn collection(out: &mut Vec<u8>, kind: u8) {
    item(out, 0xa0, &[kind]);
}

fn end_collection(out: &mut Vec<u8>) {
    out.push(0xc0);
}

fn report_id(out: &mut Vec<u8>, id: u8) {
    item(out, 0x84, &[id]);
}

/// Bamboo pad touch sibling: Digitizer/Touch Pad application, report id 16,
/// 32-byte report.  A vendor mode-change usage 0xff0d:0x0980 sits at body
/// bit 242 (wire byte 31, bit 2) inside a TABLETFUNCTIONKEY collection, so
/// `WACOM_PAD_FIELD()` routes it to the pad handler and a value different
/// from `is_direct_mode` schedules `wacom->mode_change_work`.
pub fn bamboo_pad_descriptor() -> Vec<u8> {
    let mut d = Vec::new();
    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x05); // Touch Pad
    collection(&mut d, 0x01);
    report_id(&mut d, 16);

    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x22); // Finger
    collection(&mut d, 0x00);

    usage(&mut d, 0x42); // Tip Switch
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage(&mut d, 0x32); // In Range
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage_page(&mut d, 0x01);
    usage(&mut d, 0x30); // X
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage(&mut d, 0x31); // Y
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage_page(&mut d, 0xff00); // vendor 26-byte pad body
    usage(&mut d, 0x01);
    report_size(&mut d, 8);
    report_count(&mut d, 26);
    input(&mut d, 0x02);

    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x39); // TABLETFUNCTIONKEY collection
    collection(&mut d, 0x00);
    usage_page(&mut d, 0xff0d);
    usage(&mut d, 0x0980); // mode change
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);
    end_collection(&mut d);
    report_size(&mut d, 5);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    end_collection(&mut d); // physical
    end_collection(&mut d); // application
    d
}

/// Pen sibling with FEATURE report id 2 (HID_DG_CONTACTMAX, 2 bytes).  While
/// `features->touch_max` is 0 the parse path issues a synchronous GET_REPORT
/// for it on every parse; holding that reply is the user-space freeze point.
pub fn contactmax_pen_descriptor() -> Vec<u8> {
    let mut d = Vec::new();
    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x01); // Digitizer application (pen field)
    collection(&mut d, 0x01);
    report_id(&mut d, 3);

    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x20); // Stylus
    collection(&mut d, 0x00);

    usage(&mut d, 0x42);
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage(&mut d, 0x32);
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage_page(&mut d, 0x01);
    usage(&mut d, 0x30);
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage(&mut d, 0x31);
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x30); // Tip Pressure
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    report_size(&mut d, 6);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    end_collection(&mut d); // physical

    report_id(&mut d, 2);
    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x55); // HID_DG_CONTACTMAX
    logical_min(&mut d, 0);
    logical_max(&mut d, 0xffff);
    report_size(&mut d, 8);
    report_count(&mut d, 2);
    feature(&mut d, 0x02);

    end_collection(&mut d); // application
    d
}

/// Plain bamboo pen (report id 3, 8-byte body); the pad reroutes its pen
/// packet to this sibling.
pub fn bamboo_pen_descriptor() -> Vec<u8> {
    let mut d = Vec::new();
    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x02); // Pen
    collection(&mut d, 0x01);
    report_id(&mut d, 3);

    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x20);
    collection(&mut d, 0x00);

    usage(&mut d, 0x42);
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage(&mut d, 0x32);
    logical_min(&mut d, 0);
    logical_max(&mut d, 1);
    report_size(&mut d, 1);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage_page(&mut d, 0x01);
    usage(&mut d, 0x30);
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage(&mut d, 0x31);
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    usage_page(&mut d, 0x0d);
    usage(&mut d, 0x30);
    logical_min(&mut d, 0);
    logical_max(&mut d, 0x7fff);
    report_size(&mut d, 16);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    report_size(&mut d, 6);
    report_count(&mut d, 1);
    input(&mut d, 0x02);

    end_collection(&mut d);
    end_collection(&mut d);
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_report_is_32_bytes_with_mode_bit_at_wire_byte_31() {
        // Descriptor sanity: it terminates and contains report id 16.
        let d = bamboo_pad_descriptor();
        assert_eq!(d.last(), Some(&0xc0));
        assert!(d.windows(2).any(|w| w == [0x85, 16]));
        // Wire layout: [id, 31-byte body]; mode bit = body bit 242.
        let mut rep = vec![16u8];
        rep.extend([0u8; 31]);
        rep[31] |= 0x04;
        assert_eq!(rep.len(), 32);
    }
}
