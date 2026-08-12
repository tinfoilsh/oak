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

use core::ffi::CStr;

use strum::FromRepr;

use crate::{
    acpi::{files::Files, AcpiInputs},
    fw_cfg::Firmware,
    pci::PciWindows,
};

mod add_checksum;
mod add_pci_holes;
mod add_pci_root_stage1;
mod add_pci_root_stage2;
mod add_pointer;
mod allocate;

pub const ROMFILE_LOADER_FILESZ: usize = 56;
pub type RomfileName = [u8; ROMFILE_LOADER_FILESZ];

pub use add_checksum::AddChecksum;
pub use add_pci_holes::AddPciHoles;
pub use add_pci_root_stage1::AddPciRootStage1;
pub use add_pci_root_stage2::AddPciRootStage2;
pub use add_pointer::AddPointer;
pub use allocate::Allocate;

#[repr(u32)]
#[derive(Debug, Eq, FromRepr, Ord, PartialEq, PartialOrd)]
pub enum CommandTag {
    Allocate = 1,
    AddPointer = 2,
    AddChecksum = 3,

    // Extended VMM-specific commands
    AddPciHoles = 0x80000001,
    AddPciRootStage1 = 0x80000003,
    AddPciRootStage2 = 0x80000004,
}

impl CommandTag {
    /// VMM-specific commands that are not supported by QEMU should have the
    /// highest bit set.
    pub const VMM_SPECIFIC: u32 = 0x80000000;
}

pub trait Invoke<FW: Firmware, F: Files> {
    fn invoke(
        &self,
        files: &mut F,
        fwcfg: &mut FW,
        pci_windows: Option<&PciWindows>,
        inputs: &mut AcpiInputs,
    ) -> Result<(), &'static str>;
}

type Pad = [u8; 124];

#[repr(C)]
union Body {
    allocate: Allocate,
    pointer: AddPointer,
    checksum: AddChecksum,
    pci_holes: AddPciHoles,
    pci_root_stage1: AddPciRootStage1,
    pci_root_stage2: AddPciRootStage2,
    padding: Pad,
}

impl Default for Body {
    fn default() -> Self {
        Body { padding: [Default::default(); 124] }
    }
}

impl PartialEq for Body {
    fn eq(&self, other: &Self) -> bool {
        // Compare raw bytes.
        // Safety: every byte sequence is valid as a u8 array.
        unsafe { self.padding == other.padding }
    }
}

#[repr(C)]
#[derive(Default, PartialEq)]
pub struct RomfileCommand {
    tag: u32,
    body: Body,
}

impl From<Allocate> for RomfileCommand {
    fn from(allocate: allocate::Allocate) -> Self {
        RomfileCommand { tag: CommandTag::Allocate as u32, body: Body { allocate } }
    }
}

impl From<AddPointer> for RomfileCommand {
    fn from(pointer: add_pointer::AddPointer) -> Self {
        RomfileCommand { tag: CommandTag::AddPointer as u32, body: Body { pointer } }
    }
}

impl From<AddChecksum> for RomfileCommand {
    fn from(checksum: add_checksum::AddChecksum) -> Self {
        RomfileCommand { tag: CommandTag::AddChecksum as u32, body: Body { checksum } }
    }
}

impl core::fmt::Debug for RomfileCommand {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Safety: we check the tags; if a tag is not recognized, you get the padding
        // which accepts all values.
        f.debug_struct("RomfileCommand")
            .field("tag", &self.tag)
            .field(
                "body",
                match self.tag() {
                    Some(CommandTag::Allocate) => unsafe { &self.body.allocate },
                    Some(CommandTag::AddPointer) => unsafe { &self.body.pointer },
                    Some(CommandTag::AddChecksum) => unsafe { &self.body.checksum },
                    Some(CommandTag::AddPciHoles) => unsafe { &self.body.pci_holes },
                    Some(CommandTag::AddPciRootStage1) => unsafe { &self.body.pci_root_stage1 },
                    Some(CommandTag::AddPciRootStage2) => unsafe { &self.body.pci_root_stage2 },
                    _ => unsafe { &self.body.padding },
                },
            )
            .finish()
    }
}

impl RomfileCommand {
    fn tag(&self) -> Option<CommandTag> {
        CommandTag::from_repr(self.tag)
    }

    /// Checks one command against the command set and file set the profile
    /// defines.
    fn check_profile(&self) -> Result<(), &'static str> {
        // Safety: we extract the value out of the union based on the tag value,
        // which is safe to do.
        match self.tag() {
            Some(CommandTag::Allocate) => check_profile_file(unsafe { &self.body.allocate }.file()),
            Some(CommandTag::AddPointer) => {
                let pointer = unsafe { &self.body.pointer };
                check_profile_file(pointer.dest_file())?;
                check_profile_file(pointer.src_file())
            }
            Some(CommandTag::AddChecksum) => {
                check_profile_file(unsafe { &self.body.checksum }.file())
            }
            _ => Err("'etc/table-loader' uses a command the measurement profile does not define"),
        }
    }
}

#[cfg(test)]
impl RomfileCommand {
    /// Testing only: a command with an arbitrary tag and a zeroed body.
    pub fn with_tag(tag: u32) -> Self {
        RomfileCommand { tag, body: Default::default() }
    }

    /// Testing only: sets one byte of the command body.
    pub fn set_body_byte(&mut self, index: usize, value: u8) {
        // Safety: every byte sequence is valid as a u8 array.
        let mut padding = unsafe { self.body.padding };
        padding[index] = value;
        self.body = Body { padding };
    }
}

/// The only files a profile-restricted `etc/table-loader` script may name.
///
/// Matched exactly rather than by suffix: the point is to bound what this
/// firmware is willing to load, and a suffix match would accept a file the
/// profile does not define.
const PROFILE_FILES: [&CStr; 2] = [c"etc/acpi/rsdp", c"etc/acpi/tables"];

fn check_profile_file(name: &CStr) -> Result<(), &'static str> {
    if PROFILE_FILES.contains(&name) {
        Ok(())
    } else {
        Err("'etc/table-loader' names a file the measurement profile does not define")
    }
}

/// Checks a whole `etc/table-loader` script against the command set and file
/// set the measurement profile defines, before any of it is executed.
///
/// Permitted commands are `ALLOCATE`, `ADD_POINTER` and `ADD_CHECKSUM`;
/// permitted files are `etc/acpi/rsdp` and `etc/acpi/tables`; and a zero
/// command word terminates the script, after which every remaining byte must
/// be zero. Everything else, including `WRITE_POINTER`, aborts the boot.
///
/// This is not validation of values that the measurement already covers —
/// zones, alignments, offsets and table contents are still the verifier's
/// business. It is a refusal to execute instructions or load files the profile
/// does not define. Ignoring them instead would be worse than either
/// alternative: the effect QEMU expected silently never happens, leaving a
/// structure holding its placeholder.
pub fn validate_profile(commands: &[RomfileCommand]) -> Result<(), &'static str> {
    let mut terminated = false;
    for command in commands {
        if !terminated {
            if command.tag != 0 {
                command.check_profile()?;
                continue;
            }
            terminated = true;
        }
        // Safety: interpreting the union as a byte array is safe, as it makes no
        // assumptions about the meaning of any of the bytes.
        if command.tag != 0 || unsafe { command.body.padding } != [0u8; 124] {
            return Err("'etc/table-loader' has a non-zero byte after its terminator");
        }
    }
    Ok(())
}

impl<FW: Firmware, F: Files> Invoke<FW, F> for RomfileCommand {
    fn invoke(
        &self,
        files: &mut F,
        fwcfg: &mut FW,
        pci_windows: Option<&PciWindows>,
        inputs: &mut AcpiInputs,
    ) -> Result<(), &'static str> {
        // A zero command word is the VMM's padding, and a proprietary
        // VMM-specific command this build does not implement is ignorable;
        // any other unknown tag means the script is not one stage0 can run.
        let Some(tag) = self.tag() else {
            if self.tag == 0 {
                return Ok(());
            }
            if self.tag > CommandTag::VMM_SPECIFIC {
                log::warn!("ignoring proprietary ACPI linker command with tag {:#x}", self.tag);
                return Ok(());
            }
            return Err("Invalid command tag in table-loader");
        };

        // Safety: we extract the value out of the union based on the tag value, which
        // is safe to do.
        let command: &dyn Invoke<FW, F> = match tag {
            CommandTag::Allocate => unsafe { &self.body.allocate },
            CommandTag::AddPointer => unsafe { &self.body.pointer },
            CommandTag::AddChecksum => unsafe { &self.body.checksum },
            CommandTag::AddPciHoles => unsafe { &self.body.pci_holes },
            CommandTag::AddPciRootStage1 => unsafe { &self.body.pci_root_stage1 },
            CommandTag::AddPciRootStage2 => unsafe { &self.body.pci_root_stage2 },
        };
        command.invoke(files, fwcfg, pci_windows, inputs)
    }
}
