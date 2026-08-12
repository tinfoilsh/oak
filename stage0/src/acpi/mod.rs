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

//! This module provides functions to build ACPI tables content from commands
//! received from the VMM.

// These data structures (and constants) are derived from
// qemu/hw/acpi/bios-linker-loader.c that defines the interface.

use core::{ffi::CStr, mem::MaybeUninit, ops::Deref};

use oak_linux_boot_params::{BootE820Entry, E820EntryType};
use sha2::{Digest, Sha256};
use strum::FromRepr;

use crate::{
    acpi_tables::{
        DescriptionHeader, MultiprocessorWakeup, ProcessorLocalApic, ProcessorLocalX2Apic, Rsdp,
    },
    fw_cfg::FwCfg,
    hal::MeasuredInput,
    pci::PciWindows,
    Madt, ZeroPage,
};

mod commands;
mod files;
use commands::{Invoke, RomfileCommand};
use files::{Files, MemFiles};

type LowMemoryAllocator = linked_list_allocator::LockedHeap;
/// Allocator for low memory in the EBDA: 128K of memory (where the RSDP will be
/// loaded).
static LOW_MEMORY_ALLOCATOR: LowMemoryAllocator = LowMemoryAllocator::empty();

/// EDBA is 128 KiB (0x2_0000).
#[link_section = ".ebda"]
static mut EBDA: [MaybeUninit<u8>; 0x2_0000] = [MaybeUninit::uninit(); 0x2_0000];

/// How much memory to reserve for ACPI tables in "high" memory.
const HIGH_MEM_SIZE: usize = 0x10_0000;

// Not using BumpAllocator here because we don't statically know where the
// memory backing the allocator will go.
type HighMemoryAllocator = linked_list_allocator::LockedHeap;
/// Allocator for high memory (where the ACPI tables themselves will go).
pub static HIGH_MEMORY_ALLOCATOR: HighMemoryAllocator = HighMemoryAllocator::empty();

const TABLE_LOADER_FILE_NAME: &CStr = c"etc/table-loader";

/// The ACPI inputs stage0 obtains from the VMM, as they are loaded.
///
/// Feeds both the combined SHA2-256 digest behind `Stage0Measurements` and
/// `acpi_hash=`, and the platform measurement hook.
pub struct AcpiInputs {
    combined_sha256: Sha256,
    measure: fn(MeasuredInput, &[u8]),
}

impl AcpiInputs {
    pub fn new<P: crate::Platform>() -> Self {
        AcpiInputs { combined_sha256: Sha256::default(), measure: P::measure_input }
    }

    fn add_table_loader(&mut self, contents: &[u8]) {
        self.combined_sha256.update(contents);
        (self.measure)(MeasuredInput::TableLoader, contents);
    }

    /// Records a file loaded by an `ALLOCATE` command, before any later
    /// command patches it. Names are matched by suffix because the prefix
    /// (`etc/` under QEMU) varies by VMM.
    fn add_file(&mut self, name: &CStr, contents: &[u8]) {
        self.combined_sha256.update(contents);
        let name = name.to_bytes();
        if name.ends_with(b"acpi/rsdp") {
            (self.measure)(MeasuredInput::AcpiRsdp, contents);
        } else if name.ends_with(b"acpi/tables") {
            (self.measure)(MeasuredInput::AcpiTables, contents);
        }
    }

    /// The SHA2-256 digest over every ACPI input, in load order.
    pub fn finalize(self) -> [u8; 32] {
        self.combined_sha256.finalize().into()
    }
}

#[repr(u8)]
#[derive(Debug, FromRepr)]
pub enum Zone {
    High = 1,
    FSeg = 2,
}

pub fn setup_low_allocator(zero_page: &mut ZeroPage) -> Result<(), &'static str> {
    // Safety: Access is safe since we don't support threads, so there is no
    // concurrent access.
    let edba_slice = unsafe { EBDA.as_mut_slice() };
    // Reserve the memory for ACPI tables.
    zero_page.insert_e820_entry(BootE820Entry::new(
        edba_slice.as_ptr() as usize,
        edba_slice.len(),
        E820EntryType::ACPI,
    ));
    LOW_MEMORY_ALLOCATOR.lock().init_from_slice(edba_slice);
    Ok(())
}

pub fn setup_high_allocator(zero_page: &mut ZeroPage) -> Result<(), &'static str> {
    let mem_start = {
        // Find a suitable 1M gap: we want it to be as close to the 1G mark as possible,
        // but we may have less memory than that.
        let entry = zero_page
            .e820_table()
            .iter()
            .filter(|&entry| {
                // We're only interested in (a) entries that are regular memory and (b) that
                // start below the 1G mark, with enough space for a 1M chunk.
                entry.entry_type() == Some(E820EntryType::RAM)
                    && entry.addr() < (0x4000_0000 - HIGH_MEM_SIZE)
                    && entry.size() >= HIGH_MEM_SIZE
            })
            .next_back()
            .ok_or("could not find memory for ACPI tables")?;
        let mem_end = core::cmp::min(0x4000_0000, entry.addr() + entry.size());
        mem_end - HIGH_MEM_SIZE
    };
    // reserve the memory for ACPI tables
    zero_page.insert_e820_entry(BootE820Entry::new(mem_start, HIGH_MEM_SIZE, E820EntryType::ACPI));

    // Safety: the pointer is not null, we've reserved the 'static memory for
    // ourselves.
    unsafe {
        HIGH_MEMORY_ALLOCATOR.lock().init(mem_start as *mut u8, HIGH_MEM_SIZE);
    }
    Ok(())
}

/// Populates the ACPI tables per linking instructions in `etc/table-loader`.
///
/// Returns the address of the RSDP table.
pub fn build_acpi_tables<P: crate::Platform>(
    fwcfg: &mut FwCfg<P>,
    inputs: &mut AcpiInputs,
    pci_windows: Option<PciWindows>,
) -> Result<&'static Rsdp, &'static str> {
    let mut files = MemFiles::new(&LOW_MEMORY_ALLOCATOR, &HIGH_MEMORY_ALLOCATOR);

    let file =
        fwcfg.find(TABLE_LOADER_FILE_NAME).ok_or("Could not find 'etc/table-loader' in fw_cfg")?;

    if file.size() % core::mem::size_of::<RomfileCommand>() != 0 {
        return Err("length of 'etc/table-loader' is not a multiple of command struct size");
    }

    // Read once into private memory and execute only that copy: rereading
    // mutable input after measuring it would let the host hand stage0
    // something other than what it committed to.
    let buf = fwcfg.read_file_vec(&file)?;
    inputs.add_table_loader(&buf);

    // We can't use zerocopy::FromBytes/IntoBytes here, as the fields of the structs
    // have padding that zerocopy doesn't support.
    // Safety: we're using `size_of` here to ensure that we don't go over the
    // boundaries of the original array.
    let commands = unsafe {
        core::slice::from_raw_parts(
            buf.as_ptr() as *const _ as *const RomfileCommand,
            buf.len() / core::mem::size_of::<RomfileCommand>(),
        )
    };

    // Executing exactly the command set and file set the profile defines is a
    // statement about what this firmware is willing to do, so the whole script
    // is checked before any of it runs.
    if P::restricts_table_loader() {
        commands::validate_profile(commands)?;
    }

    for command in commands {
        command.invoke(&mut files, fwcfg, pci_windows.as_ref(), inputs)?;
    }

    // Strictly speaking we should search through the low memory to find the RSDP,
    // but for practical purposes we know that the VMs we care about end the file
    // that contains the file with `acpi/rsdp` (the prefix may vary), so let's look
    // up just that file.
    let rsdp = files.find_file_suffix(c"acpi/rsdp").ok_or("RSDP file not found")?;

    // Safety: we ensure that the RSDP is valid before returning a reference to it.
    let rsdp = unsafe { &mut *(rsdp.as_ptr() as *mut Rsdp) };
    rsdp.validate::<P>()?;

    // Workaround: QEMU's TDX path places the RSDT at a non-4-aligned
    // offset inside etc/acpi/tables but our Rsdt struct requires
    // 4-byte alignment. To fix, copy the table into a new, aligned
    // buffer. Can be removed if QEMU upstream fixes the misalignment
    // or stage0 parsing switches to zerocopy with Unaligned support.
    if rsdp.rsdt_address != 0 && (rsdp.rsdt_address as usize) % 4 != 0 {
        relocate_rsdt_to_aligned(rsdp)?;
    }

    log::info!("ACPI tables before finalizing:");
    debug_print_acpi_tables(rsdp)?;

    log::info!("Finalizing RSDP");
    P::finalize_acpi_tables(rsdp)?;
    rsdp.validate::<P>()?;
    log::info!("ACPI tables after finalizing:");
    debug_print_acpi_tables(rsdp)?;

    // Ensure the tables stick around by leaking the memory holding them.
    files.leak();

    Ok(rsdp)
}

/// Copies the RSDT into a 4-byte-aligned buffer in `HIGH_MEMORY_ALLOCATOR`
/// and rewrites the RSDP to point at the copy. Needed when the producer
/// (QEMU's `etc/acpi/tables` bundle) lays out the RSDT at a non-aligned
/// offset, which trips the `slice::from_raw_parts::<u32>` alignment check
/// in `Rsdt::entries_arr`.
fn relocate_rsdt_to_aligned(rsdp: &mut Rsdp) -> Result<(), &'static str> {
    let old_addr = rsdp.rsdt_address as usize;
    log::info!("RSDT_RELOCATE: misaligned source={:#x}", old_addr);

    // DescriptionHeader::length is at offset 4 (right after the 4-byte
    // signature). Use unaligned read since the source RSDT is misaligned.
    let length = unsafe { ((old_addr + 4) as *const u32).read_unaligned() } as usize;
    log::info!("RSDT_RELOCATE: source length={}", length);

    // Allocate a Vec<u32> whose backing storage is guaranteed to be at least
    // 4-byte aligned (the alignment of u32), then memcpy the RSDT into it.
    let word_count = length.div_ceil(core::mem::size_of::<u32>());
    let mut new_buf: alloc::vec::Vec<u32, _> =
        alloc::vec::Vec::with_capacity_in(word_count, &HIGH_MEMORY_ALLOCATOR);
    new_buf.resize(word_count, 0);
    unsafe {
        core::ptr::copy_nonoverlapping(
            old_addr as *const u8,
            new_buf.as_mut_ptr() as *mut u8,
            length,
        );
    }

    let new_ptr = new_buf.as_ptr() as usize;
    debug_assert_eq!(new_ptr % 4, 0, "Vec<u32> base must be 4-byte aligned");
    log::info!("RSDT_RELOCATE: relocated to {:#x}", new_ptr);

    // Leak the Vec so the buffer outlives this function; the RSDP now owns
    // the pointer logically and downstream code never frees ACPI memory.
    core::mem::forget(new_buf);

    rsdp.rsdt_address = new_ptr as u32;
    rsdp.update_checksum();

    Ok(())
}

/// Prints ACPI metadata including RSDP, RSDT and XSDT (if present).
fn debug_print_acpi_tables(rsdp: &Rsdp) -> Result<(), &'static str> {
    log::info!("RSDP location: {:#018x}", rsdp as *const _ as u64);
    log::info!("RSDP: {:?}", rsdp);

    if let Some(rsdt) = rsdp.rsdt() {
        let rsdt = rsdt?;
        log::info!("RSDT: {:?}", rsdt);
        log::info!("RSDT entry count: {}", rsdt.entry_headers().count());
        print_system_data_table_entries(rsdt.entry_headers())?;
    } else {
        log::info!("No RSDT present");
    }

    if let Some(xsdt) = rsdp.xsdt() {
        let xsdt = xsdt?;
        log::info!(
            "XSDT ({:#x}-{:#x}): {:?}",
            xsdt.addr_range().start,
            xsdt.addr_range().end,
            xsdt
        );
        log::info!("XSDT entry count: {}", xsdt.entry_ptrs().count());
        print_system_data_table_entries(
            xsdt.entry_ptrs()
                .map(|entry_ptr_or_err| entry_ptr_or_err.map(|entry_ptr| entry_ptr.deref())),
        )?;
    } else {
        log::info!("No XSDT present");
    }
    Ok(())
}

/// Prints RSDT or XSDT entries. Prints extra detail for MADT entry.
fn print_system_data_table_entries<'a>(
    entries: impl Iterator<Item = Result<&'a DescriptionHeader, &'static str>>,
) -> Result<(), &'static str> {
    for header in entries {
        let header = header?;
        log::info!("{}", header);
        if header.signature == *Madt::SIGNATURE {
            log::info!("    Entry APIC - It is a MADT, Interrupt Controller Structures:");
            let madt = Madt::new(header)?;
            for madt_entry in madt.controller_struct_headers() {
                match madt_entry.structure_type {
                    ProcessorLocalApic::STRUCTURE_TYPE => {
                        log::info!("    -> Local APIC: {:?}", ProcessorLocalApic::new(madt_entry)?);
                    }
                    ProcessorLocalX2Apic::STRUCTURE_TYPE => {
                        log::info!(
                            "    -> Local X2APIC: {:?}",
                            ProcessorLocalX2Apic::new(madt_entry)?
                        );
                    }
                    MultiprocessorWakeup::STRUCTURE_TYPE => {
                        log::info!(
                            "    -> MultiprocessorWakeup: {:?}",
                            MultiprocessorWakeup::from_header_cast(madt_entry)?
                        );
                    }
                    _ => {
                        log::info!(
                            "    -> Unknown structure, type = {}",
                            madt_entry.structure_type
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ptr::NonNull;

    use googletest::prelude::*;
    use zeroize::Zeroize;

    use super::{commands::*, *};
    use crate::fw_cfg::{DirEntry, Firmware};

    struct TestFirmware;

    impl Firmware for TestFirmware {
        fn find(&mut self, _name: &CStr) -> Option<DirEntry> {
            unimplemented!()
        }

        fn read_file(
            &mut self,
            _file: &DirEntry,
            _buf: &mut [u8],
        ) -> core::result::Result<usize, &'static str> {
            unimplemented!()
        }
    }

    type TestFiles = MemFiles<std::alloc::Global, std::alloc::Global>;

    static MEASURED: std::sync::Mutex<Vec<(MeasuredInput, Vec<u8>)>> =
        std::sync::Mutex::new(Vec::new());

    fn record_measurement(input: MeasuredInput, data: &[u8]) {
        MEASURED.lock().unwrap().push((input, data.to_vec()));
    }

    #[gtest]
    pub fn acpi_inputs_are_measured_whole_and_in_load_order() {
        MEASURED.lock().unwrap().clear();
        let mut inputs =
            AcpiInputs { combined_sha256: Sha256::default(), measure: record_measurement };

        inputs.add_table_loader(b"loader-bytes-including-padding\0\0\0\0");
        inputs.add_file(c"etc/acpi/rsdp", b"rsdp-bytes");
        inputs.add_file(c"etc/acpi/tables", b"tables-bytes");
        inputs.add_file(c"etc/table-loader", b"not-an-acpi-file");

        expect_that!(
            *MEASURED.lock().unwrap(),
            eq(&vec![
                (MeasuredInput::TableLoader, b"loader-bytes-including-padding\0\0\0\0".to_vec()),
                (MeasuredInput::AcpiRsdp, b"rsdp-bytes".to_vec()),
                (MeasuredInput::AcpiTables, b"tables-bytes".to_vec()),
            ])
        );
    }

    #[gtest]
    pub fn acpi_files_are_matched_by_suffix() {
        MEASURED.lock().unwrap().clear();
        let mut inputs =
            AcpiInputs { combined_sha256: Sha256::default(), measure: record_measurement };

        inputs.add_file(c"vmm/acpi/rsdp", b"rsdp-bytes");

        expect_that!(
            *MEASURED.lock().unwrap(),
            eq(&vec![(MeasuredInput::AcpiRsdp, b"rsdp-bytes".to_vec())])
        );
    }

    #[test]
    pub fn test_table_loader_interpretation() {
        let raw = std::fs::read(oak_file_utils::data_path("stage0/testdata/table_loader"))
            .expect("failed to read test data");
        let commands = unsafe {
            core::slice::from_raw_parts(
                raw.as_ptr() as *const _ as *const RomfileCommand,
                raw.len() / core::mem::size_of::<RomfileCommand>(),
            )
        };

        let expected_commands: [RomfileCommand; 20] = [
            Allocate::new("etc/acpi/rsdp", 16, Zone::FSeg).into(),
            Allocate::new("etc/acpi/tables", 64, Zone::High).into(),
            AddChecksum::new("etc/acpi/tables", 73, 64, 8293).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8393, 4).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8397, 4).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8497, 8).into(),
            AddChecksum::new("etc/acpi/tables", 8366, 8357, 244).into(),
            AddChecksum::new("etc/acpi/tables", 8610, 8601, 120).into(),
            AddChecksum::new("etc/acpi/tables", 8730, 8721, 56).into(),
            AddChecksum::new("etc/acpi/tables", 8786, 8777, 60).into(),
            AddChecksum::new("etc/acpi/tables", 8846, 8837, 40).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8913, 4).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8917, 4).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8921, 4).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8925, 4).into(),
            AddPointer::new("etc/acpi/tables", "etc/acpi/tables", 8929, 4).into(),
            AddChecksum::new("etc/acpi/tables", 8886, 8877, 56).into(),
            AddPointer::new("etc/acpi/rsdp", "etc/acpi/tables", 16, 4).into(),
            AddChecksum::new("etc/acpi/rsdp", 8, 0, 20).into(),
            RomfileCommand::default(),
        ];

        println!(" COMMAND 0: {:?}", commands[0]);
        println!("ECOMMAND 0: {:?}", &expected_commands[0]);
        assert_that!(&commands[0], eq(&expected_commands[0]));
        assert_that!(commands, container_eq(expected_commands));
    }

    /// A minimal but well-formed profile script: allocate both permitted
    /// files, patch and checksum them, then the zero terminator and padding.
    fn profile_script() -> Vec<RomfileCommand> {
        vec![
            Allocate::new("etc/acpi/rsdp", 16, Zone::FSeg).into(),
            Allocate::new("etc/acpi/tables", 64, Zone::High).into(),
            AddPointer::new("etc/acpi/rsdp", "etc/acpi/tables", 16, 4).into(),
            AddChecksum::new("etc/acpi/rsdp", 8, 0, 20).into(),
            RomfileCommand::default(),
            RomfileCommand::default(),
        ]
    }

    #[gtest]
    pub fn table_loader_profile_accepts_permitted_commands_and_a_zero_terminator() {
        expect_that!(validate_profile(&profile_script()), ok(()));
    }

    #[gtest]
    pub fn table_loader_profile_accepts_the_recorded_qemu_script() {
        let raw = std::fs::read(oak_file_utils::data_path("stage0/testdata/table_loader"))
            .expect("failed to read test data");
        // Safety: `size_of` bounds the slice to the original array.
        let commands = unsafe {
            core::slice::from_raw_parts(
                raw.as_ptr() as *const _ as *const RomfileCommand,
                raw.len() / core::mem::size_of::<RomfileCommand>(),
            )
        };

        expect_that!(validate_profile(commands), ok(()));
    }

    #[gtest]
    pub fn table_loader_profile_rejects_write_pointer() {
        let mut script = profile_script();
        script.insert(4, RomfileCommand::with_tag(4));

        expect_that!(validate_profile(&script), err(anything()));
    }

    #[gtest]
    pub fn table_loader_profile_rejects_an_unknown_command() {
        let mut script = profile_script();
        script.insert(4, RomfileCommand::with_tag(42));
        expect_that!(validate_profile(&script), err(anything()));

        // Including the VMM-specific commands, which read an unmeasured file.
        script[4] = RomfileCommand::with_tag(CommandTag::AddPciHoles as u32);
        expect_that!(validate_profile(&script), err(anything()));
    }

    #[gtest]
    pub fn table_loader_profile_rejects_allocating_a_third_file() {
        let mut script = profile_script();
        script.insert(2, Allocate::new("etc/acpi/dsdt", 16, Zone::High).into());

        expect_that!(validate_profile(&script), err(anything()));
    }

    #[gtest]
    pub fn table_loader_profile_rejects_a_command_naming_another_file() {
        let mut script = profile_script();
        script.insert(3, AddPointer::new("etc/acpi/tables", "etc/vmgenid", 0, 8).into());
        expect_that!(validate_profile(&script), err(anything()));

        let mut script = profile_script();
        script.insert(3, AddChecksum::new("etc/table-loader", 0, 0, 4).into());
        expect_that!(validate_profile(&script), err(anything()));
    }

    #[gtest]
    pub fn table_loader_profile_rejects_a_non_zero_byte_after_the_terminator() {
        // A command that follows the terminator.
        let mut script = profile_script();
        script[5] = AddChecksum::new("etc/acpi/rsdp", 8, 0, 20).into();
        expect_that!(validate_profile(&script), err(anything()));

        // A non-zero payload in the terminator itself.
        let mut script = profile_script();
        script[4].set_body_byte(0, 1);
        expect_that!(validate_profile(&script), err(anything()));

        // A single non-zero byte in the padding beyond it.
        let mut script = profile_script();
        script[5].set_body_byte(123, 0xff);
        expect_that!(validate_profile(&script), err(anything()));
    }

    #[gtest]
    pub fn unknown_command_tags_make_the_script_invalid() {
        let mut files = TestFiles::default();
        let mut inputs = AcpiInputs::new::<crate::hal::Base>();

        // Padding and proprietary VMM-specific commands stay ignorable on
        // platforms that do not restrict the script. Any other unknown tag is
        // an invalid script, as it was before `WRITE_POINTER` was dropped.
        expect_that!(
            RomfileCommand::default().invoke(&mut files, &mut TestFirmware, None, &mut inputs),
            ok(())
        );
        expect_that!(
            RomfileCommand::with_tag(0x8000_0002).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            ok(())
        );
        expect_that!(
            RomfileCommand::with_tag(4).invoke(&mut files, &mut TestFirmware, None, &mut inputs),
            err(anything())
        );
    }

    #[test]
    pub fn test_add_checksum() {
        let mut files = TestFiles::default();
        let mut inputs = AcpiInputs::new::<crate::hal::Base>();

        files.new_file(
            c"test",
            &[0xD4, 0x0A, 0x1B, 0x73, 0x0F, 0x3A, 0x0F, 0x41, 0x00, 0xA7, 0x0A, 0x14, 0x00],
        );

        AddChecksum::new("test", 12, 0, 12)
            .invoke(&mut files, &mut TestFirmware, None, &mut inputs)
            .expect("failed to compute checksum");

        assert_that!(
            files.get_file(c"test"),
            ok(eq(&[0xD4, 0x0A, 0x1B, 0x73, 0x0F, 0x3A, 0x0F, 0x41, 0x00, 0xA7, 0x0A, 0x14, 0x36]))
        );
    }

    #[gtest]
    pub fn test_add_checksum_simple() {
        let mut files = TestFiles::default();
        let mut inputs = AcpiInputs::new::<crate::hal::Base>();

        // File does not exist.
        expect_that!(
            AddChecksum::new("test", 12, 0, 12).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            err(anything())
        );

        files.new_file(c"test", &[0x00, 0x00, 0x00, 0x00]);

        // Offset past the end of file.
        expect_that!(
            AddChecksum::new("test", 4, 0, 3).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            err(anything())
        );

        // Start past the end of file.
        expect_that!(
            AddChecksum::new("test", 3, 4, 1).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            err(anything())
        );

        // Offset would read beyond the file.
        expect_that!(
            AddChecksum::new("test", 0, 3, 2).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            err(anything())
        );

        // Finally, a basic success test (although we don't check the result)
        expect_that!(
            AddChecksum::new("test", 0, 1, 3).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            ok(())
        );

        expect_that!(
            AddChecksum::new("test", 3, 0, 3).invoke(
                &mut files,
                &mut TestFirmware,
                None,
                &mut inputs
            ),
            ok(())
        );
    }

    #[gtest]
    pub fn test_add_pointer() {
        let mut files = TestFiles::default();
        let mut inputs = AcpiInputs::new::<crate::hal::Base>();

        // Obviously we have no idea where exactly that file lands so we need to
        // dynamically determine its location.
        // The file size is 8 bytes, so it'll fit any 64-bit address.
        files.new_file(c"test", &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let address = files.get_file(c"test").unwrap().as_ptr() as usize;

        // Check 1: can we just write our own address?
        AddPointer::new("test", "test", 0, 8)
            .invoke(&mut files, &mut TestFirmware, None, &mut inputs)
            .expect("failed to add pointer");

        let expected = address.to_le_bytes();
        expect_that!(files.get_file(c"test"), ok(eq(&expected[..])));

        // Check 2: are offsets respected?
        let offset: usize = 0x030201;
        files.get_file_mut(c"test").unwrap().copy_from_slice(&offset.to_le_bytes());

        let expected = (address + offset).to_le_bytes();
        AddPointer::new("test", "test", 0, 8)
            .invoke(&mut files, &mut TestFirmware, None, &mut inputs)
            .expect("failed to add pointer");
        expect_that!(files.get_file(c"test"), ok(eq(&expected[..])));

        let address: usize = 0xAABBCCDD;
        files.new_file_ptr(c"32bit", NonNull::new(address as *mut u8).unwrap()).unwrap();

        // Check 3: store a most definitely 32-bit address and see that it works.
        files.get_file_mut(c"test").unwrap().zeroize();
        AddPointer::new("test", "32bit", 0, 8)
            .invoke(&mut files, &mut TestFirmware, None, &mut inputs)
            .expect("failed to add pointer");
        expect_that!(files.get_file(c"test"), ok(eq(&address.to_le_bytes()[..])));

        // Check 4: write that address to just 4 bytes -- the last 4 bytes to make it
        // complicated.
        files.get_file_mut(c"test").unwrap().zeroize();
        let expected: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0xDD, 0xCC, 0xBB, 0xAA];
        AddPointer::new("test", "32bit", 4, 4)
            .invoke(&mut files, &mut TestFirmware, None, &mut inputs)
            .expect("failed to add pointer");
        expect_that!(files.get_file(c"test"), ok(eq(&expected[..])));
    }
}
