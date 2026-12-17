//! Supervised filesrv admission and explicit reentry. The caller must obtain
//! a fresh operator credential and verify provisioning before each mount.
//! This module is intentionally not wired to default boot or a generic RPC.
use rootsrv::{
    admission::Floor,
    custody::{self, AdmittedBroker, FreshCredentialFrame},
};
use ruzt_abi::ErrorCode;
use ruzt_enrollment::VerifiedEnrollment;

use super::file_service::{self, BrokeredSession, RetiredBrokeredMount};

#[must_use = "keep the authority token to revoke a retired mount"]
pub(super) struct ActiveMount(AdmittedBroker);

#[must_use = "reentry needs a new explicit credential; otherwise storage stays offline"]
pub(super) struct ClosedMount {
    floor: Floor,
    previous: RetiredBrokeredMount,
}

pub(super) fn start(
    verified: &VerifiedEnrollment,
    credential: FreshCredentialFrame,
) -> Result<ActiveMount, ErrorCode> {
    attach(verified, credential, None)
}

fn attach(
    verified: &VerifiedEnrollment,
    credential: FreshCredentialFrame,
    old: Option<ClosedMount>,
) -> Result<ActiveMount, ErrorCode> {
    let mut authority = custody::authenticate_mount(
        verified,
        credential,
        old.as_ref().map(|closed| closed.floor),
    )?;
    let (request, reply, publish, custody, anchored) = authority.take_mount_grants()?.into_parts();
    let parts = BrokeredSession {
        request,
        reply,
        publish,
        custody,
        anchored: Some(anchored),
    };
    let installed = if let Some(closed) = old {
        closed.previous.reopen(parts)
    } else {
        file_service::start_brokered(parts)
    };
    if let Err(error) = installed {
        // Never recycle the broker or TPM after an unresolved filesrv launch.
        // If we can prove reaping, fully withdraw the unused session now.
        if file_service::abort_failed_authorized_start().is_ok() {
            let _ = authority.retire_after_filesrv();
        }
        return Err(error);
    }
    Ok(ActiveMount(authority))
}

impl ActiveMount {
    #[cfg(feature = "qemu-strict-storage-reentry-test")]
    pub(super) fn initial_commitment(&self) -> ruzt_abi::trust::Commitment {
        self.0.observed_commitment()
    }

    /// An authenticated supervisor calls this after seeing filesrv exit.
    /// Closing old channels comes before releasing any TPM/custody ownership.
    /// If retirement fails, do not guess that another mount is safe.
    #[allow(
        dead_code,
        reason = "operator-controlled caller; never an automatic retry"
    )]
    pub(super) fn retire_after_exit(self) -> Result<ClosedMount, ErrorCode> {
        let previous = file_service::retire_brokered_for_controlled_reopen()?;
        let floor = self.0.retire_after_filesrv()?;
        Ok(ClosedMount { floor, previous })
    }
}
impl ClosedMount {
    /// A fresh signed descriptor and new one-shot credential are mandatory.
    /// No operator credentials, TPM seed or master survive in this token.
    #[allow(
        dead_code,
        reason = "requires an explicitly authorized fresh operator flow"
    )]
    pub(super) fn reenter(
        self,
        verified: &VerifiedEnrollment,
        credential: FreshCredentialFrame,
    ) -> Result<ActiveMount, ErrorCode> {
        attach(verified, credential, Some(self))
    }
}
