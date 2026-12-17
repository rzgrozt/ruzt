use super::*;

fn specimen(machine: Machine) -> [u8; 124] {
    let mut e = [0; 124];
    for (start, data) in [
        (0, b"\x7fELF\x02\x01\x01".as_slice()),
        (16, &2_u16.to_le_bytes()),
        (18, &(machine as u16).to_le_bytes()),
        (20, &1_u32.to_le_bytes()),
        (24, &0x2000_u64.to_le_bytes()),
        (32, &64_u64.to_le_bytes()),
        (52, &64_u16.to_le_bytes()),
        (54, &56_u16.to_le_bytes()),
        (56, &1_u16.to_le_bytes()),
        (64, &PT_LOAD.to_le_bytes()),
        (68, &(PF_X | PF_R).to_le_bytes()),
        (72, &120_u64.to_le_bytes()),
        (80, &0x2000_u64.to_le_bytes()),
        (96, &4_u64.to_le_bytes()),
        (104, &4096_u64.to_le_bytes()),
        (120, b"test"),
    ] {
        e[start..start + data.len()].copy_from_slice(data);
    }
    e
}

#[test]
fn checks_machine_and_borrows_file_bytes() {
    for machine in [Machine::X86_64, Machine::AArch64] {
        let bytes = specimen(machine);
        let other = if machine == Machine::X86_64 {
            Machine::AArch64
        } else {
            Machine::X86_64
        };
        assert!(Elf64::parse(&bytes, other, 2).is_err());
        let elf = Elf64::parse(&bytes, machine, 2).unwrap();
        let segment = elf.load_segments(4096, 0x10_0000).next().unwrap().unwrap();
        assert_eq!(elf.entry, segment.vaddr);
        assert_eq!(segment.data, b"test");
        assert_eq!(segment.mem_size, 4096);
        assert!(segment.readable && segment.executable && !segment.writable);
    }
}

#[test]
fn rejects_wx_truncation_and_address_overflow() {
    let mut bytes = specimen(Machine::AArch64);
    assert!(Elf64::parse(&bytes[..119], Machine::AArch64, 2).is_err());
    let limited = Elf64::parse(&bytes[..123], Machine::AArch64, 2).unwrap();
    assert!(limited
        .load_segments(4096, 0x10_0000)
        .next()
        .unwrap()
        .is_err());
    bytes[68..72].copy_from_slice(&(PF_X | PF_W | PF_R).to_le_bytes());
    let wx = Elf64::parse(&bytes, Machine::AArch64, 2).unwrap();
    assert!(wx.load_segments(4096, 0x10_0000).next().unwrap().is_err());
    bytes[68..72].copy_from_slice(&(PF_X | PF_R).to_le_bytes());
    let bounds = Elf64::parse(&bytes, Machine::AArch64, 2).unwrap();
    assert!(bounds.load_segments(4096, 0x2800).next().unwrap().is_err());
}
