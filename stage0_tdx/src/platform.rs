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

extern crate alloc;

use alloc::boxed::Box;
use core::{
    mem::size_of,
    ops::{DerefMut, Index, IndexMut},
    pin::pin,
    ptr::addr_of,
    sync::atomic::Ordering,
};

use log::info;
use oak_linux_boot_params::{BootE820Entry, E820EntryType};
use oak_stage0::{
    acpi::AcpiDigestsFinalized,
    hal::PortFactory,
    mailbox::{FirmwareMailbox, OsMailbox},
    paging,
    paging::PageTableRefs,
    Madt, Rsdp, RsdtEntryPairMut, BOOT_ALLOC,
};
use oak_tdx_guest::{
    tdcall::{extend_rtmr, get_td_info, ExtensionBuffer, RtmrIndex},
    vmcall::{call_cpuid, msr_read, msr_write, tdvmcall_wbinvd},
};
use serial::Debug;
use sha2::{Digest, Sha384};
use x86_64::{
    instructions::tlb,
    registers::control::Cr3,
    structures::paging::{
        OffsetPageTable, Page, PageSize, PageTable, PageTableFlags, PageTableIndex, PhysFrame,
        Size1GiB, Size2MiB, Size4KiB,
    },
    PhysAddr, VirtAddr,
};
use zerocopy::{FromBytes, IntoBytes};
use zeroize::Zeroize;

use crate::{
    accept_memory::{accept_memory_range, counters, TdAcceptPage},
    hob::{self, ResourceDescription},
    mmio::Mmio,
    serial,
};

/// Firmware Mailbox.
///
/// This structure is part of the firmware, it's declared in layout.ld .
/// This mailbox is used for communication between BSP and APs (CPUs) while
/// still running firmware (stage0) code. The OS will not have access to it.
/// In order to hand APs off to the OS, the BSP needs to create a second
/// mailbox (OS mailbox). It uses the firmware mailbox to tell APs where the
/// OS mailbox is.
#[link_section = ".tdx.td_mailbox"]
static mut TD_MAILBOX: FirmwareMailbox = FirmwareMailbox::new();
const TD_MAILBOX_LOCATION: u64 = 0x102000; // Keep in sync with layout.ld.

#[no_mangle]
static mut GPAW: u32 = 0;

#[no_mangle]
static mut AP_IN_64BIT_COUNT: i32 = 0;

static HELLO_OAK: &str = "Hello from stage0_bin_tdx!";

fn get_tdx_shared_bit() -> usize {
    unsafe { GPAW as usize - 1 }
}
// Inspired by TD-shim and credits to TD-shim
fn offset_pt() -> OffsetPageTable<'static> {
    let cr3 = Cr3::read().0.start_address().as_u64();
    unsafe { OffsetPageTable::new(&mut *(cr3 as *mut _), VirtAddr::new(0)) }
}

fn pt_entry_set_shared_bit(page_table: &mut PageTable, index: PageTableIndex, shared: bool) {
    let entry = page_table.index(index);
    let shared_bit = 1 << get_tdx_shared_bit();

    let addr = if shared {
        entry.addr().as_u64() | shared_bit
    } else {
        entry.addr().as_u64() & !shared_bit
    };
    let flags = entry.flags();

    page_table.index_mut(index).set_addr(PhysAddr::new(addr), flags);
}

// TODO: b/360129756 - simplify this function. consider merging it into stage0
fn pt_set_shared_bit(pt: &mut OffsetPageTable, page: &Page, shared: bool) {
    let p4 = pt.level_4_table();
    let p3 = unsafe { &mut *(p4.index(page.p4_index()).addr().as_u64() as *mut PageTable) };

    if page.size() == Size1GiB::SIZE {
        pt_entry_set_shared_bit(p3, page.p3_index(), shared);
    }

    let p2 = unsafe { &mut *(p3.index(page.p3_index()).addr().as_u64() as *mut PageTable) };
    if page.size() == Size2MiB::SIZE {
        pt_entry_set_shared_bit(p2, page.p2_index(), shared);
    }

    let p1 = unsafe { &mut *(p2.index(page.p2_index()).addr().as_u64() as *mut PageTable) };
    if page.size() == Size4KiB::SIZE {
        pt_entry_set_shared_bit(p1, page.p1_index(), shared);
    }
}

/// Prints debug messages of the raw contents of the memory where
/// TD_MAILBOX_START is. (See: [`stage0::mailbox::FirmwareMailbox`])
///
/// Given the firmware mailbox is processed from assembly code (tdx.s,
/// _ap_poll_firmware_mailbox), we are interested in seeing the exact raw
/// contents, not what Rust might interpret of them.
fn debug_print_td_mailbox() {
    serial::debug!("ADDR_OF_TD_MAILBOX: ", addr_of!(TD_MAILBOX) as u64);
    // Safety: TD_MAILBOX_START points to valid TEMPMEM memory as defined
    // in layout.ld. The VMM allocates this temporary memory for us.
    // Safe because we are only reading the first 16 bytes out of TD_MAILBOX_SIZE
    // (4k).
    serial::debug!("TD_MAILBOX FIRST QUAD (is_address_set): ", unsafe {
        *(addr_of!(TD_MAILBOX) as *const u64)
    });
    serial::debug!("TD_MAILBOX SECOND QUAD (os_mailbox_address): ", unsafe {
        *(addr_of!(TD_MAILBOX).byte_add(8) as *const u64)
    });
}

fn show_td_info() {
    serial::init_tdx_serial_port();
    serial::debug!(HELLO_OAK);
    serial::debug!("GPAW: ", unsafe { GPAW });
    assert!(unsafe { GPAW == 48 || GPAW == 52 });

    let td_info = get_td_info();
    serial::debug!("td_info.gpa_width: ", td_info.gpa_width as u64);
    serial::debug!("td_info.gpa_width: ", td_info.gpa_width as u64);
    serial::debug!("td_info.attributes: ", td_info.attributes.bits());
    serial::debug!("td_info.max_vcpus: ", td_info.max_vcpus);
    serial::debug!("td_info.num_vcpus: ", td_info.num_vcpus);
    serial::debug!("AP_IN_64BIT_COUNT: ", unsafe { AP_IN_64BIT_COUNT as u32 });
    debug_print_td_mailbox();
}

fn setup_mailbox() {
    assert!(addr_of!(TD_MAILBOX) as u64 == TD_MAILBOX_LOCATION, "TD Mailbox is misplaced");
    info!("Creating OS Mailbox");
    let os_mailbox = Box::new_in(OsMailbox::default(), &BOOT_ALLOC);
    let os_mailbox_ptr = Box::leak(os_mailbox) as *const OsMailbox; // Let the allocator forget about it so it never deallocates it.

    // Use the firmware mailbox to tell APs where the OS mailbox is.
    // Safety: this is the only access to the structure at TD_MAILBOX_START.
    unsafe { TD_MAILBOX.set_os_mailbox_address(os_mailbox_ptr as u64) };

    info!("OS Mailbox created and its address passed to APs via TD Mailbox");
    debug_print_td_mailbox();
}

fn init_tdx_page_tables() -> lock_api::MutexGuard<'static, spinning_top::RawSpinlock, PageTableRefs>
{
    let mut page_tables = paging::PAGE_TABLE_REFS.get().unwrap().lock();
    let accept_pd_pt = pin!(oak_stage0::paging::PageTable::new());
    if page_tables.pdpt[1].flags().contains(PageTableFlags::PRESENT) {
        panic!("PDPT[1] is in use");
    }

    page_tables.pdpt[1]
        .set_lower_level_table::<Tdx>(accept_pd_pt.as_ref(), PageTableFlags::PRESENT);
    info!("added pdpt[1]");

    info!("adding pd_0[1]");
    let accept_pt_pt = pin!(oak_stage0::paging::PageTable::new());
    if page_tables.pd_0[1].flags().contains(PageTableFlags::PRESENT) {
        panic!("PD_0[1] is in use");
    }
    page_tables.pd_0[1]
        .set_lower_level_table::<Tdx>(accept_pt_pt.as_ref(), PageTableFlags::PRESENT);
    info!("added pd_0[1]");
    page_tables
}

fn accept_tdx_memory(e820_table: &[oak_linux_boot_params::BootE820Entry]) {
    info!("starting TDX memory acceptance");
    // Initialize page tables for TDX memory acceptance.
    let mut page_tables = init_tdx_page_tables();
    let min_addr = 0xA0000;

    // TODO: b/360256588 - use TD-HoB to replace the e820_table here
    for entry in e820_table {
        if entry.entry_type() != Some(E820EntryType::RAM) || entry.addr() < min_addr {
            continue;
        }

        let start_address = PhysAddr::new(entry.addr() as u64).align_up(Size4KiB::SIZE);
        let limit_address =
            PhysAddr::new((entry.addr() + entry.size()) as u64).align_down(Size4KiB::SIZE);

        if start_address > limit_address {
            log::error!(
                "nonsensical entry in E820 table: [{}, {})",
                entry.addr(),
                entry.addr() + entry.size()
            );
            continue;
        }
        accept_memory_range(start_address, limit_address);
    }

    page_tables.pd_0[1].set_unused();
    page_tables.pdpt[1].set_unused();
    tlb::flush_all();

    log::info!("TDX memory acceptance complete.");
    log::info!("  Accepted using 2 MiB pages: {}", counters::ACCEPTED_2M.load(Ordering::SeqCst));
    log::info!("  Accepted using 4 KiB pages: {}", counters::ACCEPTED_4K.load(Ordering::SeqCst));
    log::info!(
        "  TDX page size mismatch errors (fallback to 4K): {}",
        counters::ERROR_FAIL_SIZE_MISMATCH.load(Ordering::SeqCst)
    );
}

/// Accepts the legacy MMIO window [0xA0000, 0xF0000) so the kernel's
/// `probe_roms()` can scan for option-ROM signatures at fixed addresses
/// without faulting on unaccepted pages. The BIOS-ROM range [0xF0000,
/// 0x100000) is accepted separately by `handle_legacy_smbios`.
fn accept_legacy_rom_area() {
    let range = PhysFrame::<Size4KiB>::range(
        PhysFrame::from_start_address(PhysAddr::new(0xA_0000)).unwrap(),
        PhysFrame::from_start_address(PhysAddr::new(0xF_0000)).unwrap(),
    );
    range.accept_page().expect("failed to accept legacy ROM area");
}

fn handle_legacy_smbios(e820_table: &[oak_linux_boot_params::BootE820Entry]) {
    // Locate the legacy SMBIOS range [0xF_0000, 0x10_0000) in the E820 table.
    // Unwrap() will panic if entry not found with expected start, size, and type.
    let legacy_smbios_range_entry = e820_table
        .iter()
        .find(|entry| {
            entry.addr() == 0xF_0000
                && entry.size() == 0x1_0000
                && entry.entry_type() == Some(E820EntryType::RESERVED)
        })
        .expect("couldn't find legacy SMBIOS memory range");

    // Accept the legacy SMBIOS range since legacy code may scan this range for
    // the SMBIOS entry point table, even if the range is marked as reserved.
    let range = PhysFrame::<Size4KiB>::range(
        PhysFrame::from_start_address(PhysAddr::new(legacy_smbios_range_entry.addr() as u64))
            .unwrap(),
        PhysFrame::from_start_address(PhysAddr::new(
            (legacy_smbios_range_entry.addr() + legacy_smbios_range_entry.size()) as u64,
        ))
        .unwrap(),
    );
    range.accept_page().expect("failed to accept SMBIOS memory");

    // Safety: the E820 table indicates that this is the correct memory segment.
    let legacy_smbios_range_bytes = unsafe {
        core::slice::from_raw_parts_mut::<u8>(
            legacy_smbios_range_entry.addr() as *mut u8,
            legacy_smbios_range_entry.size(),
        )
    };
    // Zeroize the legacy SMBIOS range bytes to avoid legacy code reading garbage.
    legacy_smbios_range_bytes.zeroize();
}

pub struct Tdx {}

impl oak_stage0::Platform for Tdx {
    type Mmio<S: x86_64::structures::paging::page::PageSize> = Mmio;
    type Attester = crate::attestation::RtmrAttester;

    fn cpuid(leaf: u32) -> core::arch::x86_64::CpuidResult {
        call_cpuid(leaf, 0).unwrap()
    }

    unsafe fn mmio<S>(_: x86_64::addr::PhysAddr) -> <Self as oak_stage0::Platform>::Mmio<S>
    where
        S: x86_64::structures::paging::page::PageSize,
    {
        todo!()
    }

    fn port_factory() -> PortFactory {
        serial::port_factory()
    }

    fn early_initialize_platform() {
        show_td_info();
        serial::debug!("early_initialize_platform completed");
    }

    #[allow(clippy::if_same_then_else)]
    fn prefill_e820_table<T: IntoBytes + FromBytes>(dest: &mut T) -> Result<usize, &'static str> {
        serial::debug!("Prefill e820 table from TDHOB");

        let hit = hob::get_hit()?;
        let mut index = 0;

        for curr_ptr in hit.into_iter() {
            let curr_hdr = unsafe { *curr_ptr };
            // Every HoB entry starts with a Header struct
            serial::debug!("==================");
            serial::debug!("HOB PTR: ", curr_ptr as u32);
            serial::debug!("HOB TYPE: ", curr_hdr.hob_type as u32);
            serial::debug!("HOB LENGTH: ", curr_hdr.hob_length as u32);

            // We only care the resource descriptor entries
            if curr_hdr.is_resource_descriptor() {
                let curr_src = unsafe { *(curr_ptr as *const ResourceDescription) };
                serial::debug!("Resource type: ", curr_src.resource_type);
                serial::debug!("Resource attribute: ", curr_src.resource_attribute);
                serial::debug!("Physical start: ", curr_src.physical_start);
                serial::debug!("Resource length: ", curr_src.resource_length);

                // Figure out the location of the next E820 entry
                let new_entry_ptr: *mut BootE820Entry = unsafe {
                    dest.as_mut_bytes().as_mut_ptr().byte_add(index) as *mut BootE820Entry
                };

                let entry_type = if curr_src.physical_start == hob::get_hob_start() as u64 {
                    E820EntryType::NVS // is this correct?
                } else if curr_src.physical_start == (addr_of!(TD_MAILBOX) as u64) {
                    E820EntryType::NVS // ditto
                } else if curr_src.physical_start == 0 {
                    // [0x0, 512KB) is usable
                    E820EntryType::RAM
                } else if curr_src.resource_type == 0 {
                    // [0xF_0000, 0x10_0000)
                    E820EntryType::RESERVED
                } else {
                    E820EntryType::RAM
                };

                unsafe {
                    *new_entry_ptr = BootE820Entry::new(
                        curr_src.physical_start as usize,
                        curr_src.resource_length as usize,
                        entry_type,
                    );
                }
                index += size_of::<BootE820Entry>();
            } else if curr_hdr.is_end_of_hob_list() {
                // reached at the end
            } else {
                return Err("Unknown resource type found in TD HoB");
            }
        }
        if index == 0 {
            Err("no valid TD HoB found")
        } else {
            Ok(index)
        }
    }

    fn initialize_platform(e820_table: &[oak_linux_boot_params::BootE820Entry]) {
        // logger is initialized starting from here
        info!("initialize platform");
        info!("{:?}", e820_table);

        setup_mailbox();
        accept_tdx_memory(e820_table);
        accept_legacy_rom_area();
        handle_legacy_smbios(e820_table);

        // Extend RTMR0 with SHA-384 of the TD-HOB bytes. Hash spans the
        // PHIT + resource HOBs and excludes the trailing EndOfHobList HOB
        let hit = hob::get_hit().expect("TD-HOB available at initialize_platform");
        let hob_base = hob::get_hob_start() as u64;
        let td_hob_len = (hit.end_of_hob_list - hob_base - 8) as usize;
        // Safety: TD_HOB_START is mapped by layout.ld and populated by the
        // VMM at TD launch; the iterator in `accept_tdx_memory` has already
        // walked this same range to derive the E820 table, so the bytes
        // are present and the length is sane.
        let td_hob_bytes =
            unsafe { core::slice::from_raw_parts(hob_base as *const u8, td_hob_len) };
        let td_hob_digest = Sha384::digest(td_hob_bytes);
        // Use encode_to_slice to avoid heap allocation - BOOT_ALLOC is
        // tight at this point in boot and a 96-byte alloc panics here
        let mut hex_buf = [0u8; 96];
        hex::encode_to_slice(td_hob_digest.as_slice(), &mut hex_buf)
            .expect("hex buf sized for 48-byte digest");
        let hex_str = core::str::from_utf8(&hex_buf).expect("hex output is ASCII");
        info!("RTMR0[0] TD-HOB len={} sha2-384:{}", td_hob_len, hex_str);
        extend_rtmr(RtmrIndex::Rtmr0, &ExtensionBuffer { data: td_hob_digest.into() })
            .expect("TD-HOB RTMR0 extend failed");

        // EV_SEPARATOR between platform-firmware events (TD-HOB above) and
        // configuration events (ACPI extends to follow). TDVF convention
        // is SHA-384 of four zero bytes.
        let separator_digest = Sha384::digest([0u8; 4]);
        let mut sep_hex = [0u8; 96];
        hex::encode_to_slice(separator_digest.as_slice(), &mut sep_hex)
            .expect("hex buf sized for 48-byte digest");
        let sep_hex_str = core::str::from_utf8(&sep_hex).expect("hex output is ASCII");
        info!("RTMR0[1] Separator sha2-384:{}", sep_hex_str);
        extend_rtmr(RtmrIndex::Rtmr0, &ExtensionBuffer { data: separator_digest.into() })
            .expect("Separator RTMR0 extend failed");

        info!("initialize platform completed");
    }

    fn finalize_acpi_tables(rsdp: &mut Rsdp) -> Result<(), &'static str> {
        // In TDX, we need add a MultiprocessorWakeupStructure (ACPI specification table
        // 5.43) entry with the OS Mailbox Address to the MADT table. If
        // the MADT is not the last structure, then we need to move it down so
        // that it is the last one, where it has space to grow.

        // We assume that TD_MAILBOX has been initialized by `initialize_platform`.
        // Safety: Only BSP writes to mailbox and uses atomics.
        let os_mailbox_address = unsafe {
            TD_MAILBOX
                .get_os_mailbox_address()
                .expect("Expected TD_MAILBOX to contain OS Mailbox address")
        };

        // # Safety: only one ref to RSDT is created.
        if let Some(rsdt) = unsafe { rsdp.rsdt_mut() } {
            let rsdt = rsdt?;
            info!("Finalize ACPI: Found an RSDT, checking for MADT.");
            let maybe_madt_entry: Option<RsdtEntryPairMut> =
                rsdt.get_entry_pair_mut(Madt::SIGNATURE)?;

            if let Some((madt_entry_addr, madt_header)) = maybe_madt_entry {
                info!("Finalize ACPI: Found a MADT in RSDT.");
                let madt: &mut Madt = Madt::from_header_mut(madt_header)?;
                info!("Finalize ACPI: Found a MADT at {:?}", madt.as_byte_slice()?.as_ptr_range());
                let new_madt = madt.set_or_append_mp_wakeup(os_mailbox_address)?;

                *madt_entry_addr = new_madt as *const _ as u32;
                rsdt.update_checksum();

                return Ok(());
            } // else: there is an RSDT but it has no MADT.
        } // else: there is no RSDT.

        // # Safety: only one ref to XSDT is created.
        if let Some(xsdt) = unsafe { rsdp.xsdt_mut() } {
            let xsdt = xsdt?;
            info!("Finalize ACPI: Found an XSDT, checking for MADT.");
            let maybe_madt_entry = xsdt.get_entry_mut(Madt::SIGNATURE)?;

            if let Some(madt_entry) = maybe_madt_entry {
                info!("Finalize ACPI: Found a MADT in XSDT.");
                let madt: &mut Madt = Madt::from_header_mut(madt_entry.deref_mut())?;
                info!("Finalize ACPI: Found a MADT at {:?}", madt.as_byte_slice()?.as_ptr_range());
                let new_madt = madt.set_or_append_mp_wakeup(os_mailbox_address)?;
                madt_entry.set_addr(new_madt as *const _ as u64);
                //xsdt.entries_mut()[1].set_addr(new_madt as *const _ as u64);
                xsdt.update_checksum();

                return Ok(());
            } // else: there is an XSDT but it has no MADT.
        } // else: there is no XSDT.

        Err("Could not find a MADT where to update or add a Multiprocessor Wakeup structure.")
    }

    fn measure_acpi_tables(digests: &AcpiDigestsFinalized) {
        // Extend RTMR0 with per-file SHA-384 of table_loader, RSDP, and
        // acpi_tables in TDVF order, completing the stage0 RTMR0 sequence
        // (TD-HOB → Separator → table_loader → RSDP → ACPI tables).
        for (label, digest) in [
            ("table_loader", &digests.table_loader_sha384),
            ("rsdp", &digests.rsdp_sha384),
            ("acpi_tables", &digests.tables_sha384),
        ] {
            info!("RTMR0[{}] sha2-384:{}", label, hex::encode(digest));
            extend_rtmr(RtmrIndex::Rtmr0, &ExtensionBuffer { data: *digest })
                .expect("ACPI RTMR0 extend failed");
        }
    }

    fn measure_workload_rtmr2(
        cmdline_sha384: &[u8; 48],
        initrd_sha384: Option<&[u8; 48]>,
    ) {
        // Extend RTMR2 with SHA-384 of the workload's cmdline and initrd,
        // matching TDVF (cmdline then initrd with no trailing separator).
        info!("RTMR2[cmdline] sha2-384:{}", hex::encode(cmdline_sha384));
        extend_rtmr(RtmrIndex::Rtmr2, &ExtensionBuffer { data: *cmdline_sha384 })
            .expect("cmdline RTMR2 extend failed");

        if let Some(initrd) = initrd_sha384 {
            info!("RTMR2[initrd] sha2-384:{}", hex::encode(initrd));
            extend_rtmr(RtmrIndex::Rtmr2, &ExtensionBuffer { data: *initrd })
                .expect("initrd RTMR2 extend failed");
        } else {
            info!("RTMR2[initrd] no initrd loaded; skipping extension");
        }
    }

    fn measure_workload_rtmr1(
        kernel_sha384: &[u8; 48],
        e820_sha384: &[u8; 48],
        setup_data_sha384: Option<&[u8; 48]>,
    ) {
        // Extend RTMR1 with the system-spec digests. Order: kernel -> E820
        //  -> setup_data (setup_data conditional on presence in fw_cfg).
        // Plain SHA-384 of the kernel bytes - no PE/COFF Authenticode.
        info!("RTMR1[kernel] sha2-384:{}", hex::encode(kernel_sha384));
        extend_rtmr(RtmrIndex::Rtmr1, &ExtensionBuffer { data: *kernel_sha384 })
            .expect("kernel RTMR1 extend failed");

        info!("RTMR1[e820] sha2-384:{}", hex::encode(e820_sha384));
        extend_rtmr(RtmrIndex::Rtmr1, &ExtensionBuffer { data: *e820_sha384 })
            .expect("e820 RTMR1 extend failed");

        if let Some(sd) = setup_data_sha384 {
            info!("RTMR1[setup_data] sha2-384:{}", hex::encode(sd));
            extend_rtmr(RtmrIndex::Rtmr1, &ExtensionBuffer { data: *sd })
                .expect("setup_data RTMR1 extend failed");
        } else {
            info!("RTMR1[setup_data] no setup_data loaded; skipping extension");
        }
    }

    fn deinit_platform() {
        //TODO: b/360488922 - impl deinit_platform
    }
    fn populate_zero_page(_: &mut oak_stage0::ZeroPage) {
        info!("populate_zero_page start");
        info!("populate_zero_page completed");
    }
    fn get_attester() -> Result<Self::Attester, &'static str> {
        Ok(crate::attestation::RtmrAttester::default())
    }
    fn get_derived_key() -> Result<[u8; 32], &'static str> {
        // TODO: b/360488668 - impl get_derived_key
        Ok([0; 32])
    }
    fn change_page_state(
        page: x86_64::structures::paging::Page,
        attr: oak_stage0::hal::PageAssignment,
    ) {
        let shared: bool = match attr {
            oak_stage0::hal::PageAssignment::Shared => true,
            oak_stage0::hal::PageAssignment::Private => false,
        };
        let mut pt = offset_pt();
        pt_set_shared_bit(&mut pt, &page, shared);
    }
    fn revalidate_page(_: x86_64::structures::paging::Page) {
        // TODO: b/360488924 - impl revalidate_page
    }
    fn page_table_mask(enc: oak_stage0::paging::PageEncryption) -> u64 {
        // a. When 4-level EPT is active, the SHARED bit position would
        // always be bit 47.
        // b. When 5-level EPT is active, the SHARED bit position would
        // be bit 47 if GPAW is 0. Otherwise, else it would be bit 51.
        match enc {
            oak_stage0::paging::PageEncryption::Unset => 0,
            oak_stage0::paging::PageEncryption::Encrypted => 0,
            oak_stage0::paging::PageEncryption::Unencrypted => 1 << get_tdx_shared_bit(),
        }
    }
    fn encrypted() -> u64 {
        // stage0_bin_tdx does not support regular VM
        1 << get_tdx_shared_bit()
    }
    fn tee_platform() -> oak_dice::evidence::TeePlatform {
        oak_dice::evidence::TeePlatform::IntelTdx
    }
    unsafe fn read_msr(msr: u32) -> u64 {
        msr_read(msr).unwrap()
    }
    unsafe fn write_msr(msr: u32, value: u64) {
        msr_write(msr, value).unwrap()
    }

    fn wbvind() {
        tdvmcall_wbinvd().unwrap()
    }

    // TDX has multiple measurement registers (MRTD + RTMR0..3) compared 
    // to SEV's single launch measurement, so we don't need to validate 
    // the workload here. The client checks the MRTD/RTMRs in the TDQUOTE.
    fn validate_measured_boot(
        _cmdline: &[u8],
        _initrd_digest: &[u8],
        _kernel_setup_data: &[u8],
        _kernel_bytes: &[u8],
    ) -> bool {
        true
    }
}
