//! Write-spec engine: "<off>:<size>:<count>" triples + a value template.
//!
//! One pad report can drive up to three fixed stores; each spec says where
//! inside the fake report layout the store lands, how wide it is and how many
//! elements follow.  The 8-byte value slices are taken from the template in
//! order, so race A and race B only differ in spec + template + targets.

#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub off: u64,
    pub size: u64,
    pub count: u64,
}

pub const MAX_SPECS: usize = 3;
pub const TEMPLATE_LEN: usize = 28;

#[derive(Clone, Copy, Debug)]
pub struct WritePlan {
    pub specs: [Spec; MAX_SPECS],
    pub nspecs: usize,
    pub template: [u8; TEMPLATE_LEN],
}

impl WritePlan {
    /// Parse P3_WSPECS.  Accepts "off:size:count" and "size:count" (off
    /// defaults to 0) separated by commas; "none" is allowed for a slot that
    /// race A/B leaves untouched.
    pub fn parse(specs: &str, template_hex: &str) -> Result<Self, String> {
        let mut plan = WritePlan {
            specs: [Spec { off: 0, size: 0, count: 0 }; MAX_SPECS],
            nspecs: 0,
            template: [0; TEMPLATE_LEN],
        };
        for part in specs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if plan.nspecs == MAX_SPECS {
                return Err(format!("more than {MAX_SPECS} specs"));
            }
            if part == "none" || part == "0" {
                plan.nspecs += 1;
                continue;
            }
            let nums: Vec<u64> = part
                .split(':')
                .map(|n| n.parse::<u64>().map_err(|e| format!("{n}: {e}")))
                .collect::<Result<_, _>>()?;
            let spec = match nums.as_slice() {
                [size, count] => Spec { off: 0, size: *size, count: *count },
                [off, size, count] => Spec { off: *off, size: *size, count: *count },
                _ => return Err(format!("bad spec: {part}")),
            };
            plan.specs[plan.nspecs] = spec;
            plan.nspecs += 1;
        }
        plan.fill_template(template_hex)?;
        Ok(plan)
    }

    fn fill_template(&mut self, hex: &str) -> Result<(), String> {
        let bytes = hex.trim().as_bytes();
        let mut n = 0;
        if !bytes.is_empty() {
            let nib = |c: u8| -> Result<u8, String> {
                match c {
                    b'0'..=b'9' => Ok(c - b'0'),
                    b'a'..=b'f' => Ok(c - b'a' + 10),
                    b'A'..=b'F' => Ok(c - b'A' + 10),
                    _ => Err(format!("bad hex: {}", c as char)),
                }
            };
            if bytes.len() % 2 != 0 {
                return Err("odd hex template".into());
            }
            while n < bytes.len() / 2 {
                if n == TEMPLATE_LEN {
                    return Err(format!("template too long (>{TEMPLATE_LEN}B)"));
                }
                self.template[n] = (nib(bytes[2 * n])? << 4) | nib(bytes[2 * n + 1])?;
                n += 1;
            }
        }
        Ok(())
    }

    /// Value bytes handed to spec `i`; slices the template in order.
    pub fn value_for(&self, i: usize) -> (u64, &[u8]) {
        let mut base = 0usize;
        for j in 0..i {
            base += (self.specs[j].size * self.specs[j].count) as usize;
        }
        let spec = self.specs[i];
        let len = (spec.size * spec.count) as usize;
        let start = base.min(TEMPLATE_LEN);
        let end = (base + len).min(TEMPLATE_LEN);
        (spec.off, &self.template[start..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_specs_slice_template_in_order() {
        let plan = WritePlan::parse(
            "0:8:1,16:4:4,32:8:1",
            "000000010000000102030405060708091011121314151617",
        )
        .unwrap();
        assert_eq!(plan.nspecs, 3);
        let (off, v) = plan.value_for(0);
        assert_eq!(off, 0);
        assert_eq!(v, &[0, 0, 0, 1, 0, 0, 0, 1]);
        let (off, v) = plan.value_for(1);
        assert_eq!(off, 16);
        assert_eq!(v.len(), 16);
        let (off, v) = plan.value_for(2);
        assert_eq!(off, 32);
        assert_eq!(v.len(), 4);
    }
}
