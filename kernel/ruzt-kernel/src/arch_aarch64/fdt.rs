//! Bounded FDT v17 discovery for the QEMU virt bootstrap's root bus.
//! Nested buses and interrupt maps are deliberately not interpreted.
use core::ops::Range;

pub const MAGIC: u32 = 0xd00d_feed;
const HEADER: usize = 40;
const LIMIT_DEPTH: usize = 32;

pub(super) use crate::boot_memory::Region;

pub(super) const MAX_RESERVED: usize = 32;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Reservations {
    entries: [Region; MAX_RESERVED],
    count: usize,
}
impl Reservations {
    const fn new() -> Self {
        Self {
            entries: [Region { start: 0, end: 0 }; MAX_RESERVED],
            count: 0,
        }
    }
    pub fn push(&mut self, region: Region) -> Result<(), Error> {
        let slot = self.entries.get_mut(self.count).ok_or(Error::Unsupported)?;
        if region.start >= region.end {
            return Err(Error::Bounds);
        }
        *slot = region;
        self.count += 1;
        Ok(())
    }
    pub fn as_slice(&self) -> &[Region] {
        &self.entries[..self.count]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Platform {
    pub ram: Region,
    pub uart: Region,
    pub gicd: Region,
    pub gicr: Region,
    pub virtual_timer_intid: u32,
    pub cpus: [Option<u64>; 2],
    pub reserved: Reservations,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Header,
    Bounds,
    Layout,
    Tokens,
    Duplicate,
    Missing,
    Unsupported,
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let tail = bytes.get(offset..).ok_or(Error::Bounds)?;
    Ok(u32::from_be_bytes(
        tail.first_chunk().copied().ok_or(Error::Bounds)?,
    ))
}

fn subtable(offset: usize, length: usize, total: usize) -> Result<Range<usize>, Error> {
    let end = offset.checked_add(length).ok_or(Error::Bounds)?;
    (offset >= HEADER && end <= total)
        .then_some(offset..end)
        .ok_or(Error::Bounds)
}

fn overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

struct Fdt<'a> {
    structure: &'a [u8],
    strings: &'a [u8],
    reserved: Reservations,
}

impl<'a> Fdt<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER
            || u32_at(bytes, 0)? != MAGIC
            || u32_at(bytes, 20)? < 17
            || u32_at(bytes, 24)? > 17
            || u32_at(bytes, 24)? > u32_at(bytes, 20)?
        {
            return Err(Error::Header);
        }
        let total = u32_at(bytes, 4)? as usize;
        if total < HEADER || total > bytes.len() {
            return Err(Error::Bounds);
        }
        let structure = subtable(
            u32_at(bytes, 8)? as usize,
            u32_at(bytes, 36)? as usize,
            total,
        )?;
        let strings = subtable(
            u32_at(bytes, 12)? as usize,
            u32_at(bytes, 32)? as usize,
            total,
        )?;
        let reserve_start = u32_at(bytes, 16)? as usize;
        if !structure.start.is_multiple_of(4)
            || !structure.len().is_multiple_of(4)
            || !reserve_start.is_multiple_of(8)
            || overlap(&structure, &strings)
        {
            return Err(Error::Layout);
        }

        // Require a complete terminator before another table, not merely
        // somewhere within the header's potentially padded total size.
        let mut reserved = Reservations::new();
        let mut cursor = reserve_start;
        loop {
            let block = subtable(cursor, 16, total)?;
            if overlap(&block, &structure) || overlap(&block, &strings) {
                return Err(Error::Layout);
            }
            let entry = &bytes[block.clone()];
            let address = u64::from_be_bytes(entry[..8].try_into().unwrap());
            let size = u64::from_be_bytes(entry[8..].try_into().unwrap());
            if address == 0 && size == 0 {
                break;
            }
            let end = address.checked_add(size).ok_or(Error::Bounds)?;
            reserved.push(Region {
                start: address,
                end,
            })?;
            cursor = block.end;
        }
        Ok(Self {
            structure: &bytes[structure],
            strings: &bytes[strings],
            reserved,
        })
    }
}

#[derive(Default)]
struct Node<'a> {
    device_type: Option<&'a [u8]>,
    compatible: Option<&'a [u8]>,
    reg: Option<&'a [u8]>,
    interrupts: Option<&'a [u8]>,
    interrupt_parent: Option<&'a [u8]>,
    phandle: Option<&'a [u8]>,
    status: Option<&'a [u8]>,
    enable_method: Option<&'a [u8]>,
}

fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Duplicate);
    }
    *slot = Some(value);
    Ok(())
}

fn reg_cell(cells: u32, words: &[u8], index: usize) -> Result<u64, Error> {
    let first = u64::from(u32_at(words, index)?);
    match cells {
        1 => Ok(first),
        2 => Ok((first << 32) | u64::from(u32_at(words, index + 4)?)),
        _ => Err(Error::Unsupported),
    }
}

fn regs<const N: usize>(bytes: Option<&[u8]>, addr: u32, size: u32) -> Result<[Region; N], Error> {
    let bytes = bytes.ok_or(Error::Missing)?;
    if !(1..=2).contains(&addr) || !(1..=2).contains(&size) {
        return Err(Error::Unsupported);
    }
    let width = (addr as usize + size as usize) * 4;
    if bytes.len() != N * width {
        return Err(Error::Unsupported);
    }
    let mut result = [Region { start: 0, end: 0 }; N];
    for (target, pair) in result.iter_mut().zip(bytes.chunks_exact(width)) {
        let start = reg_cell(addr, pair, 0)?;
        let length = reg_cell(size, pair, addr as usize * 4)?;
        if length == 0 {
            return Err(Error::Bounds);
        }
        *target = Region {
            start,
            end: start.checked_add(length).ok_or(Error::Bounds)?,
        };
    }
    Ok(result)
}

fn take_string(bytes: &[u8], offset: usize) -> Result<(&[u8], usize), Error> {
    let tail = bytes.get(offset..).ok_or(Error::Bounds)?;
    let end = tail.iter().position(|&b| b == 0).ok_or(Error::Tokens)?;
    Ok((&tail[..end], offset + end + 1))
}
fn round_word(len: usize) -> Result<usize, Error> {
    len.checked_next_multiple_of(4).ok_or(Error::Bounds)
}

fn word(value: &[u8]) -> Result<u32, Error> {
    if value.len() != 4 {
        return Err(Error::Layout);
    }
    u32_at(value, 0)
}

fn compatible(node: &Node<'_>, pattern: &[u8]) -> bool {
    node.compatible
        .filter(|value| value.last() == Some(&0))
        .is_some_and(|value| {
            value[..value.len() - 1]
                .split(|&b| b == 0)
                .any(|part| part == pattern)
        })
}

fn virtual_timer(node: &Node<'_>, parent: Option<u32>) -> Result<(u32, u32), Error> {
    let interrupts = node.interrupts.ok_or(Error::Missing)?;
    // The root GICv3 uses three cells: type, interrupt number, trigger.
    // The third ARMv8 timer entry is the virtual timer PPI.
    if interrupts.len() < 36 || !interrupts.len().is_multiple_of(12) {
        return Err(Error::Layout);
    }
    let kind = u32_at(interrupts, 24)?;
    let number = u32_at(interrupts, 28)?;
    let flags = u32_at(interrupts, 32)?;
    if kind != 1 || number >= 16 || !matches!(flags & 0xf, 4 | 8) {
        return Err(Error::Unsupported);
    }
    let controller = node
        .interrupt_parent
        .map(word)
        .transpose()?
        .or(parent)
        .ok_or(Error::Missing)?;
    Ok((controller, 16 + number))
}

#[derive(Default)]
struct ReservationBus {
    addr: Option<u32>,
    size: Option<u32>,
    identity: Option<bool>,
    disabled: Option<bool>,
}
impl ReservationBus {
    fn extend(&self, output: &mut Reservations, node: &Node<'_>) -> Result<(), Error> {
        if self.disabled == Some(true) {
            return Ok(());
        }
        let (a, s) = (
            self.addr.ok_or(Error::Missing)?,
            self.size.ok_or(Error::Missing)?,
        );
        if self.identity != Some(true) || !(1..=2).contains(&a) || !(1..=2).contains(&s) {
            return Err(Error::Unsupported);
        }
        let bytes = node.reg.ok_or(Error::Unsupported)?;
        let width = ((a + s) * 4) as usize;
        if bytes.is_empty() || !bytes.len().is_multiple_of(width) {
            return Err(Error::Layout);
        }
        for pair in bytes.chunks_exact(width) {
            output.push(regs::<1>(Some(pair), a, s)?[0])?;
        }
        Ok(())
    }
}

pub fn discover(bytes: &[u8]) -> Result<Platform, Error> {
    let Fdt {
        structure,
        strings,
        mut reserved,
    } = Fdt::new(bytes)?;
    let (mut addr, mut size, mut interrupt_parent) = (None, None, None);
    let (mut ram, mut uart, mut gic, mut timer) = (None, None, None, None);
    let (mut root, mut closed, mut depth, mut cursor) = (false, false, 0usize, 0usize);
    let mut node = Node::default();
    let mut root_child_seen = false;
    let mut reserved_bus: Option<ReservationBus> = None;
    let mut reserved_child = Node::default();
    let mut cpu_bus = false;
    let mut cpu_cells = None;
    let mut cpu_size_cells = None;
    let mut cpu_node = Node::default();
    let mut all_cpus_use_psci = true;
    let mut cpus = [None; 2];
    let mut psci = false;
    let mut psci_method = None;

    loop {
        let token = u32_at(structure, cursor)?;
        cursor += 4;
        match token {
            1 => {
                let (name, after) = take_string(structure, cursor)?;
                cursor = round_word(after)?;
                if depth == 0 {
                    if root || !name.is_empty() {
                        return Err(Error::Tokens);
                    }
                    root = true;
                } else if name.is_empty() {
                    return Err(Error::Tokens);
                }
                depth += 1;
                if depth > LIMIT_DEPTH {
                    return Err(Error::Tokens);
                }
                if depth == 2 {
                    node = Node::default();
                    root_child_seen = true;
                    reserved_bus = (name == b"reserved-memory").then(ReservationBus::default);
                    cpu_bus = name == b"cpus";
                    psci = name == b"psci";
                } else if cpu_bus && depth == 3 {
                    cpu_node = Node::default();
                } else if reserved_bus.is_some() {
                    if depth != 3 {
                        return Err(Error::Unsupported);
                    }
                    reserved_child = Node::default();
                }
            }
            2 => {
                if depth == 0 {
                    return Err(Error::Tokens);
                }
                if depth == 3
                    && cpu_bus
                    && cpu_node.device_type == Some(b"cpu\0")
                    && cpu_node.status != Some(b"disabled\0")
                {
                    let cells = cpu_cells.ok_or(Error::Missing)?;
                    let bytes = cpu_node.reg.ok_or(Error::Missing)?;
                    if !matches!(cells, 1 | 2)
                        || cpu_size_cells != Some(0)
                        || bytes.len() != cells as usize * 4
                    {
                        return Err(Error::Unsupported);
                    }
                    all_cpus_use_psci &= cpu_node.enable_method == Some(b"psci\0");
                    let affinity = reg_cell(cells, bytes, 0)?;
                    // PSCI AArch64 affinity fields, no unicast range-select.
                    if affinity & !0x0000_00ff_00ff_ffff != 0
                        || affinity & 0xff >= 16
                        || cpus.contains(&Some(affinity))
                    {
                        return Err(Error::Unsupported);
                    }
                    *cpus
                        .iter_mut()
                        .find(|v| v.is_none())
                        .ok_or(Error::Unsupported)? = Some(affinity);
                }
                if depth == 3 && reserved_child.status != Some(b"disabled\0") {
                    if let Some(bus) = &reserved_bus {
                        if bus.disabled != Some(true)
                            && (bus.addr != Some(addr.unwrap_or(2))
                                || bus.size != Some(size.unwrap_or(1)))
                        {
                            return Err(Error::Unsupported);
                        }
                        bus.extend(&mut reserved, &reserved_child)?;
                    }
                }
                if depth == 2 && reserved_bus.is_some() {
                    reserved_bus = None;
                } else if depth == 2
                    && matches!(node.status, None | Some(b"okay\0") | Some(b"ok\0"))
                {
                    let (a, s) = (addr.unwrap_or(2), size.unwrap_or(1));
                    if node.device_type == Some(b"memory\0") {
                        once(&mut ram, regs::<1>(node.reg, a, s)?[0])?;
                    } else if compatible(&node, b"arm,pl011") {
                        once(&mut uart, regs::<1>(node.reg, a, s)?[0])?;
                    } else if compatible(&node, b"arm,gic-v3") {
                        once(
                            &mut gic,
                            (
                                node.phandle.map(word).transpose()?.ok_or(Error::Missing)?,
                                regs::<2>(node.reg, a, s)?,
                            ),
                        )?;
                    } else if compatible(&node, b"arm,armv8-timer") {
                        once(&mut timer, virtual_timer(&node, interrupt_parent)?)?;
                    }
                }
                depth -= 1;
                closed = depth == 0;
            }
            3 => {
                if depth == 0 {
                    return Err(Error::Tokens);
                }
                let len = u32_at(structure, cursor)? as usize;
                let name_offset = u32_at(structure, cursor + 4)? as usize;
                cursor += 8;
                let limit = cursor.checked_add(len).ok_or(Error::Bounds)?;
                let value = structure.get(cursor..limit).ok_or(Error::Bounds)?;
                cursor = round_word(limit)?;
                let (name, _) = take_string(strings, name_offset)?;
                if depth == 1 {
                    if root_child_seen {
                        return Err(Error::Tokens);
                    }
                    match name {
                        b"#address-cells" => once(&mut addr, word(value)?)?,
                        b"#size-cells" => once(&mut size, word(value)?)?,
                        b"interrupt-parent" => once(&mut interrupt_parent, word(value)?)?,
                        _ => {}
                    }
                } else if depth == 2 && cpu_bus {
                    match name {
                        b"#address-cells" => once(&mut cpu_cells, word(value)?)?,
                        b"#size-cells" => once(&mut cpu_size_cells, word(value)?)?,
                        _ => {}
                    }
                } else if depth == 3 && cpu_bus {
                    match name {
                        b"device_type" => once(&mut cpu_node.device_type, value)?,
                        b"reg" => once(&mut cpu_node.reg, value)?,
                        b"status" => once(&mut cpu_node.status, value)?,
                        b"enable-method" => once(&mut cpu_node.enable_method, value)?,
                        _ => {}
                    }
                } else if depth == 2 && psci {
                    if name == b"method" {
                        once(&mut psci_method, value)?;
                    }
                } else if depth == 2 && reserved_bus.is_some() {
                    if let Some(bus) = &mut reserved_bus {
                        match name {
                            b"#address-cells" => once(&mut bus.addr, word(value)?)?,
                            b"#size-cells" => once(&mut bus.size, word(value)?)?,
                            b"ranges" => once(&mut bus.identity, value.is_empty())?,
                            b"status" => once(&mut bus.disabled, value == b"disabled\0")?,
                            _ => {}
                        }
                    }
                } else if depth == 3 && reserved_bus.is_some() {
                    match name {
                        b"reg" => once(&mut reserved_child.reg, value)?,
                        b"status" => once(&mut reserved_child.status, value)?,
                        _ => {}
                    }
                } else if depth == 2 {
                    match name {
                        b"device_type" => once(&mut node.device_type, value)?,
                        b"compatible" => once(&mut node.compatible, value)?,
                        b"reg" => once(&mut node.reg, value)?,
                        b"interrupts" => once(&mut node.interrupts, value)?,
                        b"interrupt-parent" => once(&mut node.interrupt_parent, value)?,
                        b"phandle" => once(&mut node.phandle, value)?,
                        b"status" => once(&mut node.status, value)?,
                        _ => {}
                    }
                }
            }
            4 => {}
            9 if closed && depth == 0 && cursor == structure.len() => break,
            _ => return Err(Error::Tokens),
        }
    }
    let (ram, uart) = (ram.ok_or(Error::Missing)?, uart.ok_or(Error::Missing)?);
    let (controller, [gicd, gicr]) = gic.ok_or(Error::Missing)?;
    let (timer_parent, virtual_timer_intid) = timer.ok_or(Error::Missing)?;
    if controller == 0
        || timer_parent != controller
        || cpus[0].is_none()
        || (cpus[1].is_some() && !all_cpus_use_psci)
        || psci_method != Some(b"hvc\0")
    {
        return Err(Error::Unsupported);
    }
    Ok(Platform {
        ram,
        uart,
        gicd,
        gicr,
        virtual_timer_intid,
        cpus,
        reserved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn integer(bytes: &mut Vec<u8>, word: u32) {
        bytes.extend(word.to_be_bytes());
    }

    fn padded(bytes: &mut Vec<u8>, value: &[u8]) {
        bytes.extend_from_slice(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }

    fn node(bytes: &mut Vec<u8>, name: &[u8]) {
        integer(bytes, 1);
        padded(bytes, name);
    }

    fn property(bytes: &mut Vec<u8>, strings: &mut Vec<u8>, n: &[u8], value: &[u8]) {
        integer(bytes, 3);
        integer(bytes, value.len() as u32);
        integer(bytes, strings.len() as u32);
        strings.extend_from_slice(n);
        padded(bytes, value);
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    fn fixture(timer_handle: u32, second_cpu: Option<u32>) -> Vec<u8> {
        let (mut structure, mut strings) = (Vec::new(), Vec::new());
        node(&mut structure, b"\0");
        property(
            &mut structure,
            &mut strings,
            b"#address-cells\0",
            &words(&[2]),
        );
        property(&mut structure, &mut strings, b"#size-cells\0", &words(&[2]));
        property(
            &mut structure,
            &mut strings,
            b"interrupt-parent\0",
            &words(&[3]),
        );
        node(&mut structure, b"reserved-memory\0");
        property(
            &mut structure,
            &mut strings,
            b"#address-cells\0",
            &words(&[2]),
        );
        property(&mut structure, &mut strings, b"#size-cells\0", &words(&[2]));
        property(&mut structure, &mut strings, b"ranges\0", &[]);
        node(&mut structure, b"firmware@40210000\0");
        property(&mut structure, &mut strings, b"no-map\0", &[]);
        property(
            &mut structure,
            &mut strings,
            b"reg\0",
            &words(&[0, 0x4021_0000, 0, 0x1000]),
        );
        integer(&mut structure, 2);
        integer(&mut structure, 2);
        node(&mut structure, b"psci\0");
        property(&mut structure, &mut strings, b"method\0", b"hvc\0");
        integer(&mut structure, 2);
        node(&mut structure, b"cpus\0");
        property(
            &mut structure,
            &mut strings,
            b"#address-cells\0",
            &words(&[1]),
        );
        property(&mut structure, &mut strings, b"#size-cells\0", &words(&[0]));
        node(&mut structure, b"cpu@0\0");
        property(&mut structure, &mut strings, b"device_type\0", b"cpu\0");
        property(&mut structure, &mut strings, b"reg\0", &words(&[0]));
        property(&mut structure, &mut strings, b"enable-method\0", b"psci\0");
        integer(&mut structure, 2);
        if let Some(affinity) = second_cpu {
            node(&mut structure, b"cpu@1\0");
            property(&mut structure, &mut strings, b"device_type\0", b"cpu\0");
            property(&mut structure, &mut strings, b"reg\0", &words(&[affinity]));
            property(&mut structure, &mut strings, b"enable-method\0", b"psci\0");
            integer(&mut structure, 2);
        }
        integer(&mut structure, 2);
        node(&mut structure, b"memory@40000000\0");
        property(&mut structure, &mut strings, b"device_type\0", b"memory\0");
        property(
            &mut structure,
            &mut strings,
            b"reg\0",
            &words(&[0, 0x4000_0000, 0, 0x800_0000]),
        );
        integer(&mut structure, 2);
        node(&mut structure, b"pl011@9000000\0");
        property(
            &mut structure,
            &mut strings,
            b"compatible\0",
            b"arm,pl011\0arm,primecell\0",
        );
        property(
            &mut structure,
            &mut strings,
            b"reg\0",
            &words(&[0, 0x900_0000, 0, 0x1000]),
        );
        integer(&mut structure, 2);
        node(&mut structure, b"intc@8000000\0");
        property(
            &mut structure,
            &mut strings,
            b"compatible\0",
            b"arm,gic-v3\0",
        );
        property(&mut structure, &mut strings, b"phandle\0", &words(&[3]));
        property(
            &mut structure,
            &mut strings,
            b"reg\0",
            &words(&[0, 0x800_0000, 0, 0x1_0000, 0, 0x80a_0000, 0, 0xf6_0000]),
        );
        // A nested interrupt controller is not a root-bus GIC distributor.
        node(&mut structure, b"its@8080000\0");
        property(
            &mut structure,
            &mut strings,
            b"compatible\0",
            b"arm,gic-v3-its\0",
        );
        integer(&mut structure, 2);
        integer(&mut structure, 2);
        node(&mut structure, b"timer\0");
        property(
            &mut structure,
            &mut strings,
            b"compatible\0",
            b"arm,armv8-timer\0",
        );
        property(
            &mut structure,
            &mut strings,
            b"interrupt-parent\0",
            &words(&[timer_handle]),
        );
        property(
            &mut structure,
            &mut strings,
            b"interrupts\0",
            &words(&[1, 13, 4, 1, 14, 4, 1, 11, 4]),
        );
        integer(&mut structure, 2);
        integer(&mut structure, 2);
        integer(&mut structure, 9);
        let structure_offset = HEADER + 16;
        let strings_offset = structure_offset + structure.len();
        let total = strings_offset + strings.len();
        let mut blob = words(&[
            MAGIC,
            total as u32,
            structure_offset as u32,
            strings_offset as u32,
            HEADER as u32,
            17,
            16,
            0,
            strings.len() as u32,
            structure.len() as u32,
        ]);
        blob.resize(structure_offset, 0);
        blob.extend_from_slice(&structure);
        blob.extend_from_slice(&strings);
        blob
    }

    #[test]
    fn discovers_checked_regions_and_timer_parent() {
        let result = discover(&fixture(3, None)).unwrap();
        assert_eq!(
            result.ram,
            Region {
                start: 0x4000_0000,
                end: 0x4800_0000
            }
        );
        assert_eq!(
            result.uart,
            Region {
                start: 0x0900_0000,
                end: 0x0900_1000
            }
        );
        assert_eq!(result.gicd.start, 0x0800_0000);
        assert_eq!(result.gicr.start, 0x080a_0000);
        assert_eq!(result.virtual_timer_intid, 27);
        assert_eq!(result.cpus, [Some(0), None]);
        assert_eq!(
            result.reserved.as_slice(),
            &[Region {
                start: 0x4021_0000,
                end: 0x4021_1000
            }]
        );
        assert_eq!(discover(&fixture(4, None)), Err(Error::Unsupported));
    }

    #[test]
    fn discovers_two_cpus_and_refuses_duplicate_or_unroutable_affinities() {
        let result = discover(&fixture(3, Some(1))).unwrap();
        assert_eq!(result.cpus, [Some(0), Some(1)]);
        assert_eq!(discover(&fixture(3, Some(0))), Err(Error::Unsupported));
        assert_eq!(discover(&fixture(3, Some(16))), Err(Error::Unsupported));
    }

    #[test]
    fn rejects_truncation_and_overlapping_tables() {
        let blob = fixture(3, None);
        assert!((0..blob.len()).all(|len| discover(&blob[..len]).is_err()));
        let mut overlap = blob;
        overlap[12..16].copy_from_slice(&((HEADER + 16) as u32).to_be_bytes());
        assert_eq!(discover(&overlap), Err(Error::Layout));
    }
}
