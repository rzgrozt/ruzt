//! Explicit key custody transfer across a previously authorized, private RAM-only channel.
use super::*;

/// Volume ID and master secret in a fixed private handoff frame. Not an on-disk format.
pub const AUTHORIZED_HANDOFF_BYTES: usize = 16 + KEY;

impl MasterKey {
    /// Consume this master, exposing it only within a callback that writes one private RAM
    /// frame to the already authorized recipient. The callback must not log, store, return
    /// or forward the private material. The copy and original key are cleared on return.
    /// The caller must arrange prompt clearing and disposal of the receiving frame.
    pub fn with_authorized_handoff<R>(
        self,
        send: impl FnOnce(&[u8; AUTHORIZED_HANDOFF_BYTES]) -> R,
    ) -> R {
        let mut bytes = Zeroizing::new([0u8; AUTHORIZED_HANDOFF_BYTES]);
        bytes[..16].copy_from_slice(&self.id);
        bytes[16..].copy_from_slice(self.key.as_ref());
        send(&bytes)
    }

    /// Import an exact one-shot handoff previously granted by trusted boot custody.
    /// Parse shape only; the caller must verify IPC authority, use exclusive secret RAM
    /// and bind the result to an independently trusted volume anchor. Clears the caller's
    /// entire temporary handoff on both success and rejection. A zeroed frame cannot replay.
    pub fn from_authorized_handoff(bytes: &mut [u8]) -> Result<Self, Error> {
        let result =
            if bytes.len() == AUTHORIZED_HANDOFF_BYTES && bytes[16..].iter().any(|&b| b != 0) {
                let mut id = [0; 16];
                id.copy_from_slice(&bytes[..16]);
                let mut key = Zeroizing::new([0; KEY]);
                key.copy_from_slice(&bytes[16..]);
                Ok(Self { id, key })
            } else {
                Err(Error::Bounds)
            };
        bytes.zeroize();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn one_shot_ram_handoff_preserves_identity_and_wipes_receive_buffer() {
        let master = MasterKey::generate(&mut OsRng).unwrap();
        let id = master.volume_id();
        let (_, wrapped) = master.create_file_key(NonZeroU64::MIN, &mut OsRng).unwrap();
        let mut receive = Zeroizing::new([0u8; AUTHORIZED_HANDOFF_BYTES]);
        master.with_authorized_handoff(|bytes| receive.copy_from_slice(bytes));
        let received = MasterKey::from_authorized_handoff(receive.as_mut()).unwrap();
        assert_eq!(received.volume_id(), id);
        assert!(received.open_file_key(NonZeroU64::MIN, &wrapped).is_ok());
        assert!(receive.iter().all(|&b| b == 0));
        assert!(MasterKey::from_authorized_handoff(receive.as_mut()).is_err());
        let mut excess = [1; AUTHORIZED_HANDOFF_BYTES + 1];
        assert!(MasterKey::from_authorized_handoff(&mut excess).is_err());
        assert!(excess.iter().all(|&b| b == 0));
    }
}
