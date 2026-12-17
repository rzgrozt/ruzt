//! Capabilities granted by the boot policy.

use ruzt_abi::{
    CapRights, ROOTSRV_CONSOLE_PROGRAM, ROOTSRV_IRQ_CONTROL, ROOTSRV_KEYBOARD_DATA,
    ROOTSRV_PCI_CONTROL, ROOTSRV_UART_DATA, ROOTSRV_UART_IRQ_ENABLE, ROOTSRV_UART_IRQ_IDENTIFY,
    ROOTSRV_UART_STATUS, ROOTSRV_UNTYPED,
};
use ruzt_cap::{CapSlot, CapType};

use crate::cap::{cspace::CSpace, object};
use crate::{keyboard, serial};

const ROOTSRV_UNTYPED_BITS: u8 = 25;

pub(super) fn root_space(console_image: &'static [u8]) -> CSpace {
    let mut rootsrv = CSpace::new(6);
    grant(
        &mut rootsrv,
        ROOTSRV_PCI_CONTROL,
        CapType::PciControl,
        CapRights::READ.union(CapRights::WRITE).union(CapRights::GRANT),
    );
    grant(
        &mut rootsrv,
        ruzt_abi::ROOTSRV_BOOT_PROGRAMS,
        CapType::BootPrograms,
        CapRights::WRITE,
    );
    grant(
        &mut rootsrv,
        ROOTSRV_IRQ_CONTROL,
        CapType::IrqControl,
        CapRights::WRITE,
    );
    grant(
        &mut rootsrv,
        ROOTSRV_KEYBOARD_DATA,
        CapType::IoPort {
            port: keyboard::DATA_PORT,
        },
        CapRights::READ,
    );
    rootsrv
        .provision_untyped(ROOTSRV_UNTYPED, ROOTSRV_UNTYPED_BITS)
        .expect("reserve the root server RAM budget");
    #[cfg(feature = "unlock-memory")]
    if let Err(error) = rootsrv.provision_untyped(ruzt_abi::ROOTSRV_UNLOCK_UNTYPED, 27) {
        // Preserve the ordinary system on small or fragmented guests. A
        // consumer must see a missing capability rather than a fallback key.
        crate::serial_println!("boot: private unlock budget unavailable: {:?}", error);
    }

    let program =
        object::allocate_program("consoled", console_image).expect("register console executable");
    grant(
        &mut rootsrv,
        ROOTSRV_CONSOLE_PROGRAM,
        CapType::Program(program.0),
        CapRights::WRITE.union(CapRights::GRANT),
    );
    grant(
        &mut rootsrv,
        ROOTSRV_UART_DATA,
        CapType::IoPort { port: serial::COM1 },
        CapRights::WRITE.union(CapRights::GRANT),
    );
    grant(
        &mut rootsrv,
        ROOTSRV_UART_STATUS,
        CapType::IoPort {
            port: serial::COM1 + 5,
        },
        CapRights::READ.union(CapRights::GRANT),
    );
    #[cfg(feature = "platform-tpm")]
    if crate::platform_tpm::ready() {
        let locality = object::allocate_tpm_locality().expect("register reserved platform TPM locality");
        grant(
            &mut rootsrv,
            ruzt_abi::trust::BOOT_TPM_LOCALITY,
            CapType::Mmio(locality.0),
            CapRights::READ.union(CapRights::WRITE).union(CapRights::GRANT),
        );
    }
    if cfg!(feature = "qemu-rootsrv-test") {
        grant(
            &mut rootsrv,
            ROOTSRV_UART_IRQ_ENABLE,
            CapType::IoPort {
                port: serial::COM1 + 1,
            },
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::GRANT),
        );
        grant(
            &mut rootsrv,
            ROOTSRV_UART_IRQ_IDENTIFY,
            CapType::IoPort {
                port: serial::COM1 + 2,
            },
            CapRights::READ.union(CapRights::GRANT),
        );
    }
    rootsrv
}

pub(super) fn grant(cspace: &mut CSpace, index: u64, cap_type: CapType, rights: CapRights) {
    cspace
        .insert(
            index,
            CapSlot {
                cap_type,
                rights,
                badge: 0,
            },
        )
        .expect("grant boot service capability");
}
