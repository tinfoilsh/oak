//
// Copyright 2025 The Project Oak Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

//! MCH (Memory Controller Hub) initialization for the q35 chipset.

use crate::pci::{config_access::ConfigAccess, device::Bdf};

const MCH_BUS: u8 = 0;
const MCH_DEV: u8 = 0;
const MCH_FN: u8 = 0;

/// PCIEXBAR is 64-bit at byte offset 0x60. `ConfigAccess` uses DWORD
/// addressing, so the low 32 bits live at DWORD index 0x18 and the
/// high 32 bits at 0x19.
const MCH_PCIEXBAR_LO_DWORD: u8 = 0x18;
const MCH_PCIEXBAR_HI_DWORD: u8 = 0x19;

/// PCIEXBAR layout (Intel 5500/3400/q35 chipset family):
///   bit  0     : PCIEXBAREN (enable)
///   bits 2:1   : LENGTH (00 = 256 MiB, 01 = 128 MiB, 10 = 64 MiB)
///   bits 38:28 : base address (256-MiB-aligned for the 256 MiB size)
///   others     : reserved
const MCH_PCIEXBAR_ENABLE: u32 = 1 << 0;
const MCH_PCIEXBAR_SIZE_256M: u32 = 0b00 << 1;

/// Enables PCIe ECAM on the q35 MCH at `ecam_base` with a 256 MiB window,
/// covering PCI bus 0-255.
///
/// Pair with an MCFG ACPI table at the same base: without MCFG the kernel
/// ignores ECAM, and without this register write the chipset does not claim
/// the range and ECAM reads return 0xFF.
pub fn enable_ecam(
    config_access: &mut dyn ConfigAccess,
    ecam_base: u64,
) -> Result<(), &'static str> {
    if ecam_base & 0x0FFF_FFFF != 0 {
        return Err("PCIEXBAR base must be 256 MiB-aligned");
    }
    if ecam_base > u32::MAX as u64 {
        return Err("PCIEXBAR base must fit in 32 bits");
    }

    let mch_bdf = Bdf::new(MCH_BUS, MCH_DEV, MCH_FN)?;

    let vendor_device = config_access.read(mch_bdf, 0x00)?;
    let vendor_id = (vendor_device & 0xFFFF) as u16;
    if vendor_id == 0xFFFF || vendor_id == 0x0000 {
        return Err("q35 MCH not found at 00:00.0");
    }

    let pciexbar_lo = (ecam_base as u32) | MCH_PCIEXBAR_SIZE_256M | MCH_PCIEXBAR_ENABLE;
    config_access.write(mch_bdf, MCH_PCIEXBAR_LO_DWORD, pciexbar_lo)?;
    config_access.write(mch_bdf, MCH_PCIEXBAR_HI_DWORD, 0)?;

    log::info!("MCH: PCIEXBAR enabled at {:#x} (256 MiB, bus 0-255)", ecam_base);

    Ok(())
}
