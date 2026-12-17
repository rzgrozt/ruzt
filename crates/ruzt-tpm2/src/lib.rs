//! Bounded TIS locality access for boot-authorized trust services. No raw command ABI.
#![no_std]

const ACCESS: usize = 0x0000;
const STS: usize = 0x0018;
const FIFO: usize = 0x0024;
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

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Transport,
    Timeout,
    Protocol,
    Tpm(u32),
}
pub type Result<T> = core::result::Result<T, Error>;
use ruzt_driver_sdk::MmioRegion;
use zeroize::Zeroizing;

pub struct Locality(MmioRegion, bool);
impl Locality {
    pub fn acquire(regs: MmioRegion) -> Result<Self> {
        let mut loc = Self(regs, false);
        until(|| (loc.read8(ACCESS).ok()? & ACCESS_VALID != 0).then_some(()))?;
        loc.write8(ACCESS, REQUEST_USE)?;
        until(|| {
            (loc.read8(ACCESS).ok()? & (ACCESS_VALID | ACTIVE_LOCALITY)
                == ACCESS_VALID | ACTIVE_LOCALITY)
                .then_some(())
        })?;
        loc.1 = true;
        Ok(loc)
    }
    fn read8(&self, offset: usize) -> Result<u8> {
        // SAFETY: The supervisor delegated the TIS locality; only fixed TIS registers are read.
        unsafe { self.0.read_u8(offset as u64) }.map_err(|_| Error::Transport)
    }
    fn read32(&self, offset: usize) -> Result<u32> {
        // SAFETY: STS is naturally aligned and only uses one register page.
        unsafe { self.0.read_u32(offset as u64) }.map_err(|_| Error::Transport)
    }
    fn write8(&self, offset: usize, value: u8) -> Result<()> {
        // SAFETY: The process owns the single TIS interface via its boot lease.
        unsafe { self.0.write_u8(offset as u64, value) }.map_err(|_| Error::Transport)
    }
    fn required(&self, mask: u32, equals: u32) -> Result<u32> {
        until(|| {
            let status = self.read32(STS).ok()?;
            (status & mask == equals).then_some(status)
        })
    }
    fn burst(&self) -> Result<usize> {
        until(|| {
            let count = ((self.read32(STS).ok()? >> 8) & 0xffff) as usize;
            (count != 0).then_some(count)
        })
    }
    fn run<'a>(&self, command: &[u8], response: &'a mut [u8; 256]) -> Result<&'a [u8]> {
        let last = *command.last().ok_or(Error::Protocol)?;
        self.write8(STS, COMMAND_READY as u8)?;
        let _ = self.required(COMMAND_READY, COMMAND_READY)?;
        let mut part = &command[..command.len() - 1];
        while !part.is_empty() {
            let count = part.len().min(self.burst()?);
            for &byte in &part[..count] {
                self.write8(FIFO, byte)?;
            }
            part = &part[count..];
            self.required(STATUS_VALID | EXPECT, STATUS_VALID | EXPECT)?;
        }
        self.burst()?;
        self.write8(FIFO, last)?;
        self.required(STATUS_VALID | EXPECT, STATUS_VALID)?;
        self.write8(STS, SEND)?;
        self.required(STATUS_VALID | DATA_AVAILABLE, STATUS_VALID | DATA_AVAILABLE)?;

        self.read_fifo(&mut response[..10])?;
        let length =
            u32::from_be_bytes(response[2..6].try_into().map_err(|_| Error::Protocol)?) as usize;
        if !(10..=response.len()).contains(&length) {
            return Err(Error::Protocol);
        }
        self.read_fifo(&mut response[10..length])?;
        self.required(STATUS_VALID | DATA_AVAILABLE, STATUS_VALID)?;
        self.write8(STS, COMMAND_READY as u8)?;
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
                *byte = self.read8(FIFO)?;
            }
            output = next;
        }
        Ok(())
    }
}
impl Drop for Locality {
    fn drop(&mut self) {
        if !self.1 {
            return;
        }
        let _ = self.write8(STS, COMMAND_READY as u8);
        let _ = self.write8(ACCESS, ACTIVE_LOCALITY);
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

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const TPM_NONE: u32 = 0x4000_0007;
const ROOT_BYTES: usize = ruzt_abi::trust::COMMITMENT_BYTES;
pub type AnchorBytes = [u8; ROOT_BYTES];

/// Provisioned application NV pages only, not arbitrary TPM object access.
pub fn allowed_index(index: u32) -> bool {
    (0x0150_0020..0x0150_0030).contains(&index)
}

fn command(tag: u16, code: u32, buf: &mut [u8], params: &[u8]) {
    let length = buf.len() as u32;
    buf[..2].copy_from_slice(&tag.to_be_bytes());
    buf[2..6].copy_from_slice(&length.to_be_bytes());
    buf[6..10].copy_from_slice(&code.to_be_bytes());
    buf[10..].copy_from_slice(params);
}

fn field<const N: usize>(bytes: &[u8], index: usize) -> Result<[u8; N]> {
    bytes
        .get(index..index + N)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Protocol)
}

fn code(bytes: &[u8]) -> Result<u16> {
    field(bytes, 0).map(u16::from_be_bytes)
}

struct Policy<'a> {
    device: &'a Locality,
    handle: u32,
}

impl Drop for Policy<'_> {
    fn drop(&mut self) {
        // A successful single-use policy authorization already flushes this
        // session. FlushContext is safe to attempt after failure too.
        let mut req = [0u8; 14];
        command(NO_SESSIONS, 0x165, &mut req, &self.handle.to_be_bytes());
        let _ = self.device.run(&req, &mut [0; 256]);
    }
}

impl Locality {
    fn policy(&self, pcr: [u8; 3]) -> Result<Policy<'_>> {
        let mut params = Zeroizing::new([0u8; 47]);
        params[..4].copy_from_slice(&TPM_NONE.to_be_bytes()); // tpmKey
        params[4..8].copy_from_slice(&TPM_NONE.to_be_bytes()); // bind
        params[8..10].copy_from_slice(&32u16.to_be_bytes());
        ruzt_runtime::syscall::random_bytes(&mut params[10..42]).map_err(|_| Error::Transport)?;
        params[42..44].copy_from_slice(&0u16.to_be_bytes()); // no encrypted salt
        params[44] = 1; // TPM_SE_POLICY
        params[45..47].copy_from_slice(&0x0010u16.to_be_bytes()); // TPM_ALG_NULL symmetric
        let mut payload = Zeroizing::new([0u8; 49]);
        payload[..47].copy_from_slice(params.as_ref());
        payload[47..49].copy_from_slice(&SHA256_BANK.to_be_bytes());
        let mut req = Zeroizing::new([0u8; 59]);
        command(NO_SESSIONS, 0x176, req.as_mut(), payload.as_ref()); // StartAuthSession
        let mut response = Zeroizing::new([0u8; 256]);
        let result = self.run(req.as_ref(), &mut response)?;
        if result.len() != 48
            || code(result)? != NO_SESSIONS
            || field::<2>(result, 14)? != 32u16.to_be_bytes()
        {
            return Err(Error::Protocol);
        }
        let handle = u32::from_be_bytes(field(result, 10)?);
        if handle >> 24 != 3 {
            return Err(Error::Protocol);
        }
        let policy = Policy {
            device: self,
            handle,
        };

        let mut cp = [0u8; 16];
        cp[..4].copy_from_slice(&handle.to_be_bytes());
        // A zero-length digest requests comparison with the TPM's actual PCRs.
        cp[6..10].copy_from_slice(&1u32.to_be_bytes());
        cp[10..12].copy_from_slice(&SHA256_BANK.to_be_bytes());
        cp[12] = 3;
        cp[13..16].copy_from_slice(&pcr);
        let mut request = [0u8; 26];
        command(NO_SESSIONS, 0x17f, &mut request, &cp); // PolicyPCR
        let result = self.run(&request, &mut response)?;
        if result.len() != 10 || code(result)? != NO_SESSIONS {
            return Err(Error::Protocol);
        }
        Ok(policy)
    }

    pub fn verify_index(&self, index: u32, expected_policy: Option<&[u8; 32]>) -> Result<()> {
        if !allowed_index(index) {
            return Err(Error::Protocol);
        }
        let mut req = [0u8; 14];
        command(NO_SESSIONS, 0x169, &mut req, &index.to_be_bytes()); // NV_ReadPublic
        let mut response = [0u8; 256];
        let r = self.run(&req, &mut response)?;
        // TPMS_nv_public contains identifying fields plus its TPM-authenticated name.
        // Accept SHA-256, ordinary NV, policy read/write, WRITEALL, and a 48-byte payload.
        const DEFINING_ATTRS: u32 = (1 << 3) | (1 << 12) | (1 << 19); // POLICYWRITE, WRITEALL, POLICYREAD
        const WRITTEN: u32 = 1 << 29;
        let attrs = u32::from_be_bytes(field(r, 18)?);
        if code(r)? != NO_SESSIONS
            || r.len() != 94
            || field::<2>(r, 10)? != 46u16.to_be_bytes()
            || field::<4>(r, 12)? != index.to_be_bytes()
            || field::<2>(r, 16)? != SHA256_BANK.to_be_bytes()
            || attrs != DEFINING_ATTRS | WRITTEN
            || field::<2>(r, 22)? != 32u16.to_be_bytes()
            || field::<2>(r, 56)? != (ROOT_BYTES as u16).to_be_bytes()
            || field::<2>(r, 58)? != 34u16.to_be_bytes()
            || field::<2>(r, 60)? != SHA256_BANK.to_be_bytes()
        {
            return Err(Error::Protocol);
        }
        if let Some(policy) = expected_policy {
            if field::<32>(r, 24)? != *policy {
                return Err(Error::Protocol);
            }
        }
        Ok(())
    }

    /// Recover a pre-provisioned platform seed via an actual PCR policy session.
    /// This is never a user RPC; the process needs delegated hardware locality.
    pub fn unseal_platform_seed(&self, handle: u32, pcr: [u8; 3]) -> Result<Zeroizing<[u8; 32]>> {
        if !(0x8100_0020..0x8100_0030).contains(&handle) {
            return Err(Error::Protocol);
        }
        let session = self.policy(pcr)?;
        let mut parameters = [0u8; 17];
        parameters[..4].copy_from_slice(&handle.to_be_bytes());
        parameters[4..8].copy_from_slice(&9u32.to_be_bytes());
        parameters[8..12].copy_from_slice(&session.handle.to_be_bytes());
        let mut request = [0u8; 27];
        command(SESSIONS, 0x15e, &mut request, &parameters);
        let mut response = Zeroizing::new([0u8; 256]);
        let raw = self.run(&request, &mut response)?;
        if code(raw)? != SESSIONS
            || field::<4>(raw, 10)? != 34u32.to_be_bytes()
            || field::<2>(raw, 14)? != 32u16.to_be_bytes()
        {
            return Err(Error::Protocol);
        }
        check_auth_response(raw, 48)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(raw.get(16..48).ok_or(Error::Protocol)?);
        Ok(seed)
    }

    fn auth_params(index: u32, session: u32, buf: &mut [u8]) {
        buf[..4].copy_from_slice(&index.to_be_bytes());
        buf[4..8].copy_from_slice(&index.to_be_bytes());
        buf[8..12].copy_from_slice(&9u32.to_be_bytes());
        buf[12..16].copy_from_slice(&session.to_be_bytes());
        // Empty caller nonce and HMAC, continueSession clear for pure PCR authorization.
        buf[16..21].fill(0);
    }

    pub fn read_anchor(&self, index: u32, pcr: [u8; 3]) -> Result<AnchorBytes> {
        if !allowed_index(index) {
            return Err(Error::Protocol);
        }
        let session = self.policy(pcr)?;
        let mut p = [0u8; 25];
        Self::auth_params(index, session.handle, &mut p);
        p[21..23].copy_from_slice(&(ROOT_BYTES as u16).to_be_bytes());
        let mut req = [0u8; 35];
        command(SESSIONS, 0x14e, &mut req, &p); // NV_Read
        let mut response = [0; 256];
        let r = self.run(&req, &mut response)?;
        let expected = (2 + ROOT_BYTES) as u32;
        if code(r)? != SESSIONS
            || field::<4>(r, 10)? != expected.to_be_bytes()
            || field::<2>(r, 14)? != (ROOT_BYTES as u16).to_be_bytes()
        {
            return Err(Error::Protocol);
        }
        check_auth_response(r, 14 + expected as usize)?;
        field(r, 16)
    }

    pub fn write_anchor(&self, index: u32, pcr: [u8; 3], value: &AnchorBytes) -> Result<()> {
        if !allowed_index(index) {
            return Err(Error::Protocol);
        }
        let session = self.policy(pcr)?;
        let mut p = [0u8; 25 + ROOT_BYTES];
        Self::auth_params(index, session.handle, &mut p);
        p[21..23].copy_from_slice(&(ROOT_BYTES as u16).to_be_bytes());
        p[23..23 + ROOT_BYTES].copy_from_slice(value);
        let mut req = [0u8; 35 + ROOT_BYTES];
        command(SESSIONS, 0x137, &mut req, &p); // NV_Write
        let mut response = [0u8; 256];
        let r = self.run(&req, &mut response)?;
        if code(r)? != SESSIONS || field::<4>(r, 10)? != [0; 4] {
            return Err(Error::Protocol);
        }
        check_auth_response(r, 14)
    }
}

fn check_auth_response(bytes: &[u8], start: usize) -> Result<()> {
    let nonce = usize::from(u16::from_be_bytes(field(bytes, start)?));
    let attrs = start + 2 + nonce;
    // No continued policy session, no unexpected additional HMAC or trailing bytes.
    if !matches!(nonce, 0 | 32)
        || bytes.len() != attrs + 3
        || *bytes.get(attrs).ok_or(Error::Protocol)? != 0
        || field::<2>(bytes, attrs + 1)? != [0; 2]
    {
        return Err(Error::Protocol);
    }
    Ok(())
}
