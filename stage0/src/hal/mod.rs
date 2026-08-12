//
// Copyright 2024 The Project Oak Authors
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

pub mod base;

use core::arch::x86_64::CpuidResult;

pub use base::Base;
#[cfg(test)]
use mockall;
use oak_attestation_types::{attester::Attester, util::Serializable};
use oak_dice::evidence::TeePlatform;
use oak_linux_boot_params::BootE820Entry;
use oak_sev_guest::io::{IoPortFactory, PortReader, PortWriter};
use oak_stage0_dice::DerivedKey;
use x86_64::{
    structures::{
        paging::{Page, PageSize, Size4KiB},
        port::{PortRead, PortWrite},
    },
    PhysAddr,
};
use zerocopy::{FromBytes, IntoBytes};

use crate::{acpi_tables::Rsdp, paging::PageEncryption, zero_page::ZeroPage};

/// Abstraction around MMIO (memory-mapped I/O) read/write access.
///
/// Normally you can just access the memory directly via
/// `read_volatile`/`write_volatile`, but for SEV-ES and above we need to go via
/// the GHCB to do MMIO.
pub trait Mmio<S: PageSize> {
    /// Reads an u32 from the MMIO memory region.
    ///
    /// The offset is the number of u32-s (not byte offsets); that is, to read
    /// bytes at [base_address+4, base_address+8) the offset needs to be 1.
    ///
    /// Panics if the read would go outside the memory range.
    fn read_u32(&self, offset: usize) -> u32;

    /// Write an u32 from the MMIO memory region.
    ///
    /// The offset is the number of u32-s (not byte offsets); that is, to read
    /// bytes at [base_address+4, base_address+8) the offset needs to be 1.
    ///
    /// Panics if the read would go outside the memory range.
    ///
    /// # Safety
    ///
    /// The caller needs to guarantee that the value is valid for the register
    /// it is written to.
    unsafe fn write_u32(&mut self, offset: usize, value: u32);
}

/// Whether a memory page is private to the guest or shared with the hypervisor.
#[derive(Copy, Clone, Debug)]
pub enum PageAssignment {
    Shared,
    Private,
}

/// A VMM-supplied boot-policy input that stage0 measures before it uses it.
///
/// The variants are the frozen event set of the measured-boot profile a
/// platform implements. No event is conditional: a verifier cannot tell a
/// skipped extension apart from a different input.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MeasuredInput {
    /// The complete TD Hand-Off Block, including the eight-byte
    /// `EndOfHobList` terminator.
    TdHob,
    /// The whole blob as the VMM supplies it, including the zero padding the
    /// VMM appends.
    TableLoader,
    /// The whole file as loaded, before any linker command patches it.
    AcpiRsdp,
    /// The whole file as loaded, before any linker command patches it.
    AcpiTables,
    /// The protected-mode kernel only, hashed as an ordinary byte string
    /// rather than with PE/COFF Authenticode rules.
    Kernel,
    /// The whole bzImage setup region, after normalization.
    SetupData,
    /// The command line exactly as handed to Linux, including its single
    /// trailing NUL byte.
    Cmdline,
    Initrd,
}

#[cfg_attr(test, mockall::automock(
    type Mmio<S: PageSize> = <Base as Platform>::Mmio<S>;
    type Attester = <Base as Platform>::Attester;
))]
pub trait Platform {
    type Mmio<S: PageSize>: Mmio<S>;
    type Attester: Attester + Serializable;

    /// Performs the CPUID instruction.
    fn cpuid(leaf: u32) -> CpuidResult;

    /// # Safety
    //   - base_address is aligned to u32
    //   - we've checked it's within the page size
    //   - we were promised that he memory is valid
    unsafe fn mmio<S: PageSize + 'static>(base_address: PhysAddr) -> Self::Mmio<S>;

    fn port_factory() -> PortFactory;

    /// Platform-specific early initialization.
    ///
    /// This sets up the bare minimum to get things going; for example, under
    /// SEV-ES and above, we set up the GHCB here, but nothing more.
    ///
    /// This gets executed very soon after stage0 starts and comes with many
    /// restrictions:
    ///   - You do not have access to logging.
    ///   - You do not have access to heap allocator (BOOT_ALLOCATOR will still
    ///     work).
    fn early_initialize_platform();

    /// Prefill E820 Table using platform specific features.
    ///
    /// Intel TDX requires the virtual firmware to consume inputs from TD HoB
    /// and measure them. This gets executed before asking the fw_cfg device
    /// for E820 table. It should populate the inner E820 table. If this
    /// function returns Ok, stage0 will not ask fw_cfg for E820 table.
    fn prefill_e820_table<T: IntoBytes + FromBytes + 'static>(
        input: &mut T,
    ) -> Result<usize, &'static str>;

    /// Platform-specific intialization.
    ///
    /// This gets executed after `early_initalize_platform()` and some other
    /// auxiliary services, such as logging, have been set up; the main purpose
    /// is to accept all guest memory so that we can set up a heap
    /// allocator.
    ///
    /// This does mean you do not have access to the heap allocator
    /// (BOOT_ALLOCATOR will still work).
    fn initialize_platform(e820_table: &[BootE820Entry]);

    /// Platform-specific modifications and validations of ACPI tables, starting
    /// from RSDP, including RSDT, XSDT, APIC aka MADT.
    fn finalize_acpi_tables(rsdp: &mut Rsdp) -> Result<(), &'static str>;

    /// Measures `data` as `input`.
    ///
    /// Stage0 calls this immediately before it uses `data`, never batched at a
    /// later point in boot: when stage0 touches input *N*, inputs 1..*N* are
    /// then already committed to an append-only register, and an attacker who
    /// takes over at that point can only append.
    ///
    /// Platforms without runtime measurement registers do nothing here.
    fn measure_input(input: MeasuredInput, data: &[u8]);

    /// Whether stage0 performs the Oak DICE and event-log handoff.
    ///
    /// A platform that measures the command line into a register must not:
    /// the handoff appends `--dice-data` and friends to the command line
    /// after it was measured.
    fn dice_handoff() -> bool {
        true
    }

    /// Whether stage0 interprets an `acpi_hash=` kernel command-line
    /// parameter as an expected digest of the ACPI inputs.
    ///
    /// It is a bridge for platforms with no measurement register to bind ACPI
    /// content to. Reading it would mean interpreting a command-line
    /// parameter before the command line has been measured.
    fn interprets_acpi_hash_parameter() -> bool {
        true
    }

    /// Whether the QEMU direct-boot inputs — setup data, kernel command line
    /// and a nonempty initial RAM disk — are all required.
    ///
    /// A platform that measures them must require them: an input that could
    /// be legitimately absent would make its event conditional.
    fn requires_direct_boot_inputs() -> bool {
        false
    }

    /// Whether stage0 executes only the `etc/table-loader` command set and file
    /// set that the platform's measurement profile defines, aborting on
    /// anything else.
    ///
    /// A platform that measures the blob must not run instructions or load
    /// files its profile does not define, and must not silently skip them
    /// either: a skipped `WRITE_POINTER` leaves the structure QEMU expected to
    /// be patched holding its placeholder.
    fn restricts_table_loader() -> bool {
        false
    }

    /// Platform-specific cleanups just before stage0 jumps to the kernel.
    ///
    /// The assumption is that after this operation there will no longer be any
    /// memory allocations or uses of the logging interface.
    fn deinit_platform();

    /// Populates platform-specific information in the zero page.
    ///
    /// Example: locations of the SEV Secrets and CPUID pages.
    fn populate_zero_page(zero_page: &mut ZeroPage);

    /// Returns an attester that can be used to extend the attestation
    /// information with an event log entry and serialize the attestation data
    /// so that it can be passed to the next boot stage.
    fn get_attester() -> Result<Self::Attester, &'static str>;

    /// Requests a derived key.
    ///
    /// The key is derived from the VCEK. The key derivation mixes in the VM
    /// launch measurement and guest policy and uses VMPL0.
    ///
    /// We use this key as the unique device secret for deriving compound
    /// devices identifiers for each layer, and eventually a sealing key in
    /// the last layer.
    fn get_derived_key() -> Result<DerivedKey, &'static str>;

    /// Ask for the page state to be changed by the hypervisor.
    fn change_page_state(page: Page<Size4KiB>, state: PageAssignment);

    /// Validate one page of memory.
    ///
    /// This operation is required for SEV after going from a SHARED state to a
    /// PRIVATE state.
    fn revalidate_page(page: Page<Size4KiB>);

    /// Mask to use in the page tables for the given encrypion state.
    ///
    /// SEV and TDX have opposite behaviours: for SEV, encrypted pages are
    /// marked; for TDX, unencrypted pages are marked.
    fn page_table_mask(encryption_state: PageEncryption) -> u64;

    /// Encrypted/shared bit mask irrespective of its semantics.
    fn encrypted() -> u64;

    fn tee_platform() -> TeePlatform;

    /// Read a MSR.
    ///
    /// ## Safety
    ///
    /// The caller must guarantee that the MSR is valid.
    unsafe fn read_msr(msr: u32) -> u64;

    /// Write to a MSR.
    ///
    /// ## Safety
    ///
    /// The caller must guarantee that the MSR is valid.
    unsafe fn write_msr(msr: u32, value: u64);

    /// Write Back and Invalidate Cache
    ///
    /// Writes back all modified cache lines in the processor’s internal cache
    /// to main memory and invalidates (flushes) the internal caches.
    fn wbvind();

    /// Returns the number of bits in use in guest physical memory addresses.
    ///
    /// This is dependent on both the (real physical) CPU on the machine and the
    /// VMM.
    fn guest_phys_addr_size() -> u8 {
        let cpuid = Self::cpuid(0x8000_0008); // Long Mode Size Identifiers

        // EDK2 treads carefully here as sometimes QEMU can report more physical bits
        // than the CPU actually supports. We'll just assume these are correct and the
        // CPUs *have* at least 40 physical address bits. We don't need to support
        // particularly old machines, after all.

        // First, see if GuestPhysAddrSize is set (bits 23:16):
        let addr_size = ((cpuid.eax >> 16) & 0xFF) as u8;
        if addr_size == 0 {
            // not specified, it's the same as PhysAddrSize (bits 7:0)
            (cpuid.eax & 0xFF) as u8
        } else {
            addr_size
        }
    }

    // Validate required components for measured boot. In SEV-SNP, these launch
    // primitives are found in the kernel hashes table
    fn validate_measured_boot(
        cmdline: &[u8],
        initrd_digest: &[u8],
        kernel_setup_data: &[u8],
        kernel_bytes: &[u8],
    ) -> bool;
}

/// Wrapper that can access a MSR either directly or through the GHCB, depending
/// on the environment.
pub struct Msr {
    msr_id: u32,
}

impl Msr {
    pub const fn new(reg: u32) -> Self {
        Self { msr_id: reg }
    }

    /// Read the MSR.
    ///
    /// ## Safety
    ///
    /// The caller must guarantee that the MSR is valid.
    pub unsafe fn read<P: Platform>(&self) -> u64 {
        P::read_msr(self.msr_id)
    }

    /// Write the MSR.
    ///
    /// ## Safety
    ///
    /// The caller must guarantee that the MSR is valid.
    pub unsafe fn write<P: Platform>(&mut self, val: u64) {
        P::write_msr(self.msr_id, val);
    }
}

/// Holder for port-based IO functions.
///
/// This is not a trait on purpose: `PortFactory` gets stored in a static, so it
/// needs to be Sized.
#[derive(Clone)]
pub struct PortFactory {
    pub read_u8: unsafe fn(u16) -> Result<u8, &'static str>,
    pub read_u16: unsafe fn(u16) -> Result<u16, &'static str>,
    pub read_u32: unsafe fn(u16) -> Result<u32, &'static str>,
    pub write_u8: unsafe fn(u16, u8) -> Result<(), &'static str>,
    pub write_u16: unsafe fn(u16, u16) -> Result<(), &'static str>,
    pub write_u32: unsafe fn(u16, u32) -> Result<(), &'static str>,
}

impl IoPortFactory<'_, u8, Port<u8>, Port<u8>> for PortFactory {
    fn new_reader(&self, port: u16) -> Port<u8> {
        Port::new(port, self.read_u8, self.write_u8)
    }

    fn new_writer(&self, port: u16) -> Port<u8> {
        Port::new(port, self.read_u8, self.write_u8)
    }
}

impl IoPortFactory<'_, u16, Port<u16>, Port<u16>> for PortFactory {
    fn new_reader(&self, port: u16) -> Port<u16> {
        Port::new(port, self.read_u16, self.write_u16)
    }

    fn new_writer(&self, port: u16) -> Port<u16> {
        Port::new(port, self.read_u16, self.write_u16)
    }
}

impl IoPortFactory<'_, u32, Port<u32>, Port<u32>> for PortFactory {
    fn new_reader(&self, port: u16) -> Port<u32> {
        Port::new(port, self.read_u32, self.write_u32)
    }

    fn new_writer(&self, port: u16) -> Port<u32> {
        Port::new(port, self.read_u32, self.write_u32)
    }
}

pub struct Port<T: PortRead + PortWrite> {
    port: u16,
    read: unsafe fn(u16) -> Result<T, &'static str>,
    write: unsafe fn(u16, T) -> Result<(), &'static str>,
}

impl<T: PortRead + PortWrite> Port<T> {
    fn new(
        port: u16,
        read: unsafe fn(u16) -> Result<T, &'static str>,
        write: unsafe fn(u16, T) -> Result<(), &'static str>,
    ) -> Self {
        Self { port, read, write }
    }
}

impl<T: PortRead + PortWrite> PortReader<T> for Port<T> {
    unsafe fn try_read(&mut self) -> Result<T, &'static str> {
        (self.read)(self.port)
    }
}

impl<T: PortRead + PortWrite> PortWriter<T> for Port<T> {
    unsafe fn try_write(&mut self, value: T) -> Result<(), &'static str> {
        (self.write)(self.port, value)
    }
}
