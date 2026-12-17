//! Opt-in Q35/swtpm verification, not a TPM service or authorization API.
use ruzt_hal::boot::BootInfo;
use sha2::{Digest, Sha256};

const ACCESS: usize = 0x0000;
const STS: usize = 0x0018;
const FIFO: usize = 0x0024;
const DID_VID: usize = 0x0f00;
const ACCESS_VALID: u8 = 0x80;
const ACTIVE_LOCALITY: u8 = 0x20;
const REQUEST_USE: u8 = 0x02;
const STATUS_VALID: u32 = 0x80;
const COMMAND_READY: u32 = 0x40;
const SEND: u8 = 0x20;
const DATA_AVAILABLE: u32 = 0x10;
const EXPECT: u32 = 0x08;
const LIMIT: usize = 1 << 20;
const SHA256_BANK: u16 = 0x000b;
const FIXTURE_PCR: u32 = 9;

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Platform,
    Timeout,
    Protocol,
    Tpm(u32),
}
type Result<T> = core::result::Result<T, Error>;
struct Locality(usize);
impl Locality {
    fn read8(&self, offset: usize) -> u8 {
        #[allow(unsafe_code)]
        // SAFETY: Locality owns the uncached register page in the exclusive boot fixture.
        unsafe {
            core::ptr::read_volatile((self.0 + offset) as *const u8)
        }
    }
    fn read32(&self, offset: usize) -> u32 {
        #[allow(unsafe_code)]
        // SAFETY: Only aligned TIS register offsets are passed to this method.
        unsafe {
            core::ptr::read_volatile((self.0 + offset) as *const u32)
        }
    }
    fn write8(&self, offset: usize, value: u8) {
        #[allow(unsafe_code)]
        // SAFETY: Locality owns the uncached register page in the exclusive boot fixture.
        unsafe {
            core::ptr::write_volatile((self.0 + offset) as *mut u8, value)
        }
    }
    fn required(&self, mask: u32, equals: u32) -> Result<u32> {
        until(|| {
            let status = self.read32(STS);
            (status & mask == equals).then_some(status)
        })
    }
    fn burst(&self) -> Result<usize> {
        until(|| {
            let count = ((self.read32(STS) >> 8) & 0xffff) as usize;
            (count != 0).then_some(count)
        })
    }
    fn run<'a>(&self, command: &[u8], response: &'a mut [u8; 256]) -> Result<&'a [u8]> {
        let last = *command.last().ok_or(Error::Protocol)?;
        self.write8(STS, COMMAND_READY as u8);
        let _ = self.required(COMMAND_READY, COMMAND_READY)?;
        let mut part = &command[..command.len() - 1];
        while !part.is_empty() {
            let count = part.len().min(self.burst()?);
            for &byte in &part[..count] {
                self.write8(FIFO, byte);
            }
            part = &part[count..];
            self.required(STATUS_VALID | EXPECT, STATUS_VALID | EXPECT)?;
        }
        self.burst()?;
        self.write8(FIFO, last);
        self.required(STATUS_VALID | EXPECT, STATUS_VALID)?;
        self.write8(STS, SEND);
        self.required(STATUS_VALID | DATA_AVAILABLE, STATUS_VALID | DATA_AVAILABLE)?;

        self.read_fifo(&mut response[..10])?;
        let length =
            u32::from_be_bytes(response[2..6].try_into().map_err(|_| Error::Protocol)?) as usize;
        if !(10..=response.len()).contains(&length) {
            return Err(Error::Protocol);
        }
        self.read_fifo(&mut response[10..length])?;
        self.required(STATUS_VALID | DATA_AVAILABLE, STATUS_VALID)?;
        self.write8(STS, COMMAND_READY as u8);
        let rc = u32::from_be_bytes(response[6..10].try_into().map_err(|_| Error::Protocol)?);
        if rc != 0 {
            return Err(Error::Tpm(rc));
        }
        Ok(&response[..length])
    }

    fn read_fifo(&self, mut output: &mut [u8]) -> Result<()> {
        while !output.is_empty() {
            let count = output.len().min(self.burst()?);
            let (here, next) = output.split_at_mut(count);
            for byte in here {
                *byte = self.read8(FIFO);
            }
            output = next;
        }
        Ok(())
    }
}
impl Drop for Locality {
    fn drop(&mut self) {
        self.write8(STS, COMMAND_READY as u8);
        self.write8(ACCESS, ACTIVE_LOCALITY);
    }
}

fn until<T>(mut f: impl FnMut() -> Option<T>) -> Result<T> {
    for _ in 0..LIMIT {
        if let Some(value) = f() {
            return Ok(value);
        }
        core::hint::spin_loop();
    }
    Err(Error::Timeout)
}

fn open() -> Result<Locality> {
    let alias = crate::platform_tpm::alias().ok_or(Error::Platform)?;
    let locality = Locality(alias);
    let vendor = locality.read32(DID_VID);
    if vendor == 0 || vendor == u32::MAX || locality.read8(ACCESS) == u8::MAX {
        core::mem::forget(locality); // No asserted local interface: do not write.
        return Err(Error::Platform);
    }
    if let Err(err) = until(|| (locality.read8(ACCESS) & ACCESS_VALID != 0).then_some(())) {
        core::mem::forget(locality);
        return Err(err);
    }
    locality.write8(ACCESS, REQUEST_USE);
    if let Err(err) = until(|| {
        (locality.read8(ACCESS) & (ACCESS_VALID | ACTIVE_LOCALITY)
            == ACCESS_VALID | ACTIVE_LOCALITY)
            .then_some(())
    }) {
        core::mem::forget(locality);
        return Err(err);
    }
    Ok(locality)
}

fn command(tag: u16, code: u32, out: &mut [u8], params: &[u8]) -> Result<()> {
    if out.len() != 10 + params.len() {
        return Err(Error::Protocol);
    }
    let length = u32::try_from(out.len()).map_err(|_| Error::Protocol)?;
    out[..2].copy_from_slice(&tag.to_be_bytes());
    out[2..6].copy_from_slice(&length.to_be_bytes());
    out[6..10].copy_from_slice(&code.to_be_bytes());
    out[10..].copy_from_slice(params);
    Ok(())
}

fn random(locality: &Locality) -> Result<()> {
    let mut command_buf = [0; 12];
    command(0x8001, 0x17b, &mut command_buf, &32u16.to_be_bytes())?;
    let mut response = zeroize::Zeroizing::new([0; 256]);
    let bytes = locality.run(&command_buf, &mut response)?;
    if bytes.len() != 44
        || bytes[..2] != 0x8001u16.to_be_bytes()
        || bytes[10..12] != 32u16.to_be_bytes()
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

fn pcr_read(locality: &Locality, pcr: u32) -> Result<[u8; 32]> {
    let mut selection = [0u8; 10];
    selection[..4].copy_from_slice(&1u32.to_be_bytes()); // one TPM2 PCR selection
    selection[4..6].copy_from_slice(&SHA256_BANK.to_be_bytes());
    selection[6] = 3;
    selection[7 + (pcr / 8) as usize] = 1 << (pcr % 8);
    let mut cmd = [0u8; 20];
    command(0x8001, 0x17e, &mut cmd, &selection)?;
    let mut response = [0u8; 256];
    let bytes = locality.run(&cmd, &mut response)?;
    // + updateCounter(4), selectionOut(10), digestCount(4), digestSize(2), digest(32)
    if bytes.len() != 62
        || bytes[..2] != 0x8001u16.to_be_bytes()
        || bytes[14..24] != selection
        || bytes[24..28] != 1u32.to_be_bytes()
        || bytes[28..30] != 32u16.to_be_bytes()
    {
        return Err(Error::Protocol);
    }
    bytes[30..].try_into().map_err(|_| Error::Protocol)
}

fn pcr_extend(locality: &Locality, digest: &[u8; 32]) -> Result<()> {
    // The disposable fixture PCR uses the emulator's default zero-length TPM_RS_PW.
    // This command changes one test PCR only. It is not used for credentials or NV.
    let mut params = [0u8; 55];
    params[..4].copy_from_slice(&FIXTURE_PCR.to_be_bytes());
    params[4..8].copy_from_slice(&9u32.to_be_bytes());
    params[8..12].copy_from_slice(&0x40000009u32.to_be_bytes()); // TPM_RS_PW
    params[17..21].copy_from_slice(&1u32.to_be_bytes());
    params[21..23].copy_from_slice(&SHA256_BANK.to_be_bytes());
    params[23..].copy_from_slice(digest);
    let mut cmd = [0u8; 65];
    command(0x8002, 0x182, &mut cmd, &params)?;
    let mut response = [0u8; 256];
    let bytes = locality.run(&cmd, &mut response)?;
    if bytes.len() != 19 || bytes[..2] != 0x8002u16.to_be_bytes() || bytes[10..14] != [0; 4] {
        return Err(Error::Protocol);
    }
    Ok(())
}

pub(crate) fn verify(boot: &BootInfo) {
    let run = || {
        let locality = open()?;
        random(&locality)?;
        #[cfg(feature = "qemu-tpm-read-boot-pcrs")]
        for index in [4, 7] {
            let value = pcr_read(&locality, index)?;
            crate::serial_print!("TPM fixture PCR{index} SHA-256: ");
            for byte in value {
                crate::serial_print!("{byte:02x}");
            }
            crate::serial_println!();
        }
        let before = pcr_read(&locality, FIXTURE_PCR)?;
        // The test has no authenticated loader. Bind the exact fixture initrd; no trusted
        // credential or protection is inferred merely from extending a measured byte string.
        let initrd = boot
            .initrd
            .filter(|i| !i.is_empty() && i.len() <= 64 << 20)
            .ok_or(Error::Protocol)?;
        let measurement: [u8; 32] = Sha256::digest(initrd).into();
        pcr_extend(&locality, &measurement)?;
        let expected: [u8; 32] = Sha256::new()
            .chain_update(before)
            .chain_update(measurement)
            .finalize()
            .into();
        if pcr_read(&locality, FIXTURE_PCR)? != expected {
            return Err(Error::Protocol);
        }
        crate::serial_print!("TPM fixture initrd SHA-256: ");
        for byte in measurement {
            crate::serial_print!("{byte:02x}");
        }
        crate::serial_println!();
        crate::serial_print!("TPM fixture PCR9 SHA-256: ");
        for byte in expected {
            crate::serial_print!("{byte:02x}");
        }
        crate::serial_println!();
        Ok::<_, Error>(())
    };
    run().expect("real Q35 TPM2 fixture");
    crate::serial_println!("TPM fixture: GetRandom and measured initrd PCR9 verified");
}
