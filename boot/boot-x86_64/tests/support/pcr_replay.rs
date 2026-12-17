//! Replay only authenticated boot's successful TPM2 PCR_Extend inputs, from a
//! disposable swtpm preflight with no disk secrets. The caller independently
//! compares the real PCR_Read values after replay; the transcript is not a
//! trusted PCR quote and is never used after keys have been provisioned.
use std::iter::Peekable;
use std::str::Lines;

pub(super) const SELECTED: [u8; 3] = [4, 7, 9];
pub(super) const BANK: &str = "sha256:4,7,9";
const MAX_FRAME: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Extend {
    pub index: u8,
    pub digest: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Frame,
    Command,
    Response,
    Missing,
}

fn frame(lines: &mut Peekable<Lines<'_>>, rest: &str) -> Result<Vec<u8>, Error> {
    let len = rest.trim().parse().map_err(|_| Error::Frame)?;
    if !(10..=MAX_FRAME).contains(&len) {
        return Err(Error::Frame);
    }
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        let line = lines.next().ok_or(Error::Frame)?;
        for word in line.split_whitespace() {
            if word.len() != 2 || bytes.len() >= len {
                return Err(Error::Frame);
            }
            bytes.push(u8::from_str_radix(word, 16).map_err(|_| Error::Frame)?);
        }
    }
    if word(&bytes, 2) != Some(len as u32) {
        return Err(Error::Frame);
    }
    Ok(bytes)
}

fn word(b: &[u8], n: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(n..n + 4)?.try_into().ok()?))
}

fn command(bytes: &[u8]) -> Result<Option<Extend>, Error> {
    if word(bytes, 6) != Some(0x0000_0182) {
        return Ok(None);
    }
    let index = word(bytes, 10)
        .and_then(|value| u8::try_from(value).ok())
        .ok_or(Error::Command)?;
    if !SELECTED.contains(&index) {
        return Ok(None);
    }
    if bytes.get(..2) != Some(&[0x80, 0x02]) {
        return Err(Error::Command);
    }
    let auth = word(bytes, 14).ok_or(Error::Command)? as usize;
    let mut cursor = 18usize.checked_add(auth).ok_or(Error::Command)?;
    let count = word(bytes, cursor)
        .filter(|n| (1..=16).contains(n))
        .ok_or(Error::Command)?;
    cursor += 4;
    let mut sha256 = None;
    for _ in 0..count {
        let id = u16::from_be_bytes(
            bytes
                .get(cursor..cursor + 2)
                .ok_or(Error::Command)?
                .try_into()
                .unwrap(),
        );
        let len = match id {
            0x0004 => 20,                   // SHA-1
            0x000b | 0x0012 | 0x0027 => 32, // SHA-256, SM3-256, SHA3-256
            0x000c | 0x0028 => 48,          // SHA-384, SHA3-384
            0x000d | 0x0029 => 64,          // SHA-512, SHA3-512
            _ => return Err(Error::Command),
        };
        let digest = bytes
            .get(cursor + 2..cursor + 2 + len)
            .ok_or(Error::Command)?;
        cursor += len + 2;
        if id == 0x000b && sha256.replace(digest.try_into().unwrap()).is_some() {
            return Err(Error::Command);
        }
    }
    if cursor != bytes.len() {
        return Err(Error::Command);
    }
    Ok(sha256.map(|digest| Extend { index, digest }))
}

pub(super) fn decode(trace: &str) -> Result<Vec<Extend>, Error> {
    let mut lines = trace.lines().peekable();
    let mut output = Vec::new();
    let mut pending = None;
    while let Some(line) = lines.next() {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("SWTPM_IO_Read: length ") {
            if pending.is_some() {
                return Err(Error::Response);
            }
            // Tiny asynchronous/control-channel reads are not TPM frames.
            if rest.trim().parse::<usize>().is_ok_and(|len| len < 10) {
                continue;
            }
            pending = command(&frame(&mut lines, rest)?)?;
        } else if let Some(rest) = line.strip_prefix("SWTPM_IO_Write: length ") {
            if let Some(ext) = pending.take() {
                let response = frame(&mut lines, rest)?;
                if !matches!(response.get(..2), Some([0x80, 0x01 | 0x02])) {
                    return Err(Error::Response);
                }
                if word(&response, 6) == Some(0) {
                    output.push(ext);
                }
            }
        }
    }
    if pending.is_some() {
        return Err(Error::Response);
    }
    if !SELECTED
        .iter()
        .all(|index| output.iter().any(|ext| ext.index == *index))
    {
        return Err(Error::Missing);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    fn append(out: &mut String, mode: &str, bytes: &[u8]) {
        writeln!(out, " SWTPM_IO_{mode}: length {}", bytes.len()).unwrap();
        for chunk in bytes.chunks(16) {
            for byte in chunk {
                write!(out, " {byte:02x}").unwrap();
            }
            out.push('\n');
        }
    }

    fn extend(out: &mut String, index: u8, sha256: u8, response: u8) {
        let mut request = vec![0x80, 2, 0, 0, 0, 0, 0, 0, 1, 0x82, 0, 0, 0, index];
        // One password session. The TPM2 command can also extend another bank.
        request.extend([0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]);
        request.extend([0, 0, 0, 2, 0, 4]);
        request.extend([0xab; 20]);
        request.extend([0, 0x0b]);
        request.extend([sha256; 32]);
        let len = (request.len() as u32).to_be_bytes();
        request[2..6].copy_from_slice(&len);
        append(out, "Read", &request);
        append(out, "Write", &[0x80, 1, 0, 0, 0, 10, 0, 0, 0, response]);
    }

    #[test]
    fn selected_bank_replay_preserves_order_and_ignores_failed_extensions() {
        let mut trace = String::new();
        extend(&mut trace, 7, 0x07, 0);
        extend(&mut trace, 7, 0x77, 1);
        extend(&mut trace, 4, 0x04, 0);
        extend(&mut trace, 5, 0x05, 0);
        extend(&mut trace, 7, 0x71, 0);
        extend(&mut trace, 9, 0x09, 0);
        let input: Vec<_> = decode(&trace)
            .unwrap()
            .into_iter()
            .map(|e| (e.index, e.digest[0]))
            .collect();
        assert_eq!(input, [(7, 0x07), (4, 0x04), (7, 0x71), (9, 0x09)]);
    }

    #[test]
    fn damaged_or_incomplete_trace_does_not_supply_release_policy() {
        let mut trace = String::new();
        extend(&mut trace, 7, 1, 0);
        assert_eq!(decode(&trace), Err(Error::Missing));
        assert_eq!(
            decode(" SWTPM_IO_Read: length 21\n 80 01"),
            Err(Error::Frame)
        );
        trace.truncate(trace.find("SWTPM_IO_Write").unwrap());
        assert_eq!(decode(&trace), Err(Error::Response));
    }
}
