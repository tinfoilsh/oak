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

//! The TD Hand-Off Block (TDHOB), the VMM's description of the machine's
//! memory resources.
//!
//! The measured byte range is the complete list, from the PHIT HOB to the end
//! of the eight-byte `EndOfHobList` HOB that the PHIT's `end_of_hob_list`
//! field points past. Parsing stays inside those bounds and anything that
//! would read outside them is fatal: a measurer that can be steered before it
//! measures can forge its own measurements.

use core::mem::MaybeUninit;

#[no_mangle]
static mut TD_HOB_START: MaybeUninit<HandoffInfoTable> = MaybeUninit::uninit(); // Keep named as in layout.ld

/// Size of the TD HOB region. Keep in sync with `TD_HOB_SIZE` in layout.ld.
const TD_HOB_REGION_SIZE: usize = 0x2000;

const EFI_HOB_TYPE_HANDOFF: u16 = 0x0001;
const EFI_HOB_TYPE_RESOURCE_DESCRIPTOR: u16 = 0x0003;
const EFI_HOB_TYPE_END_OF_HOB_LIST: u16 = 0xFFFF;

/// Length of a HOB header: `hob_type`, `hob_length`, `reserved`.
const HEADER_LENGTH: usize = 8;
/// Length of the PHIT HOB, whose `end_of_hob_list` field sits at 48..56.
const PHIT_LENGTH: usize = 56;
const RESOURCE_DESCRIPTOR_LENGTH: usize = 48;
const END_OF_HOB_LIST_LENGTH: usize = 8;

/// UEFI Standard Handoff Info Table (PHIT HOB).
///
/// Only its size and alignment matter: the list is parsed out of the raw
/// bytes, and this type exists so that `TD_HOB_START` reserves the same 56
/// eight-byte-aligned bytes the linker script expects.
///
/// See UEFI Platform Initialization Specification, section 5.3.
/// <https://uefi.org/sites/default/files/resources/PI_Spec_1_6.pdf>
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[allow(dead_code)]
pub struct HandoffInfoTable {
    hob_type: u16,
    hob_length: u16,
    reserved: u32,
    version: u32,
    boot_mode: u32,
    memory_top: u64,
    memory_bottom: u64,
    free_memory_top: u64,
    free_memory_bottom: u64,
    end_of_hob_list: u64,
}

const _: () = assert!(core::mem::size_of::<HandoffInfoTable>() == PHIT_LENGTH);

/// A resource descriptor HOB: one range of the machine's memory map. See UEFI
/// Platform Initialization Specification, section 5.5.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ResourceDescription {
    pub resource_type: u32,
    pub resource_attribute: u32,
    pub physical_start: u64,
    pub resource_length: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Hob {
    Resource(ResourceDescription),
    EndOfHobList,
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4-byte slice"))
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8-byte slice"))
}

/// Validates the PHIT of a HOB list placed at `base` inside `region` and
/// returns the complete list, terminator included.
///
/// This is the byte range measured into RTMR0, and the only range [`hobs`] is
/// allowed to walk.
pub fn hob_list(region: &[u8], base: u64) -> Result<&[u8], &'static str> {
    if region.len() < PHIT_LENGTH {
        return Err("TD HOB region is smaller than a PHIT HOB");
    }
    if le_u16(region, 0) != EFI_HOB_TYPE_HANDOFF {
        return Err("TD HOB list does not start with a PHIT HOB");
    }
    if le_u16(region, 2) as usize != PHIT_LENGTH {
        return Err("TD HOB PHIT has an unexpected length");
    }

    let end_of_hob_list = le_u64(region, 48);
    // Points past the terminator, so nothing is subtracted for it here.
    let length = end_of_hob_list
        .checked_sub(base)
        .ok_or("TD HOB end_of_hob_list is below the start of the list")?;
    let length = usize::try_from(length).map_err(|_| "TD HOB list length does not fit in usize")?;
    if length > region.len() {
        return Err("TD HOB end_of_hob_list points outside the TD HOB region");
    }
    if length < PHIT_LENGTH + END_OF_HOB_LIST_LENGTH {
        return Err("TD HOB list is too short to hold a PHIT and a terminator");
    }
    Ok(&region[..length])
}

/// Iterates the HOBs that follow the PHIT in a list returned by [`hob_list`].
///
/// The first malformed header yields an error and ends the iteration, so a
/// caller that propagates the error never acts on a partially parsed list.
pub fn hobs(list: &[u8]) -> Hobs<'_> {
    Hobs { list, offset: PHIT_LENGTH, done: false }
}

pub struct Hobs<'a> {
    list: &'a [u8],
    offset: usize,
    done: bool,
}

impl Iterator for Hobs<'_> {
    type Item = Result<Hob, &'static str>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if self.offset == self.list.len() {
            self.done = true;
            return Some(Err("TD HOB list ends without an EndOfHobList terminator"));
        }
        // Any failure below ends the iteration.
        self.done = true;

        if self.offset + HEADER_LENGTH > self.list.len() {
            return Some(Err("TD HOB header extends past the end of the HOB list"));
        }
        let hob_type = le_u16(self.list, self.offset);
        let hob_length = le_u16(self.list, self.offset + 2) as usize;
        if hob_length < HEADER_LENGTH {
            return Some(Err("TD HOB header declares a length shorter than a header"));
        }
        if self.offset + hob_length > self.list.len() {
            return Some(Err("TD HOB entry extends past the end of the HOB list"));
        }
        let body = &self.list[self.offset..self.offset + hob_length];
        let next_offset = self.offset + hob_length;

        match hob_type {
            EFI_HOB_TYPE_RESOURCE_DESCRIPTOR => {
                if hob_length != RESOURCE_DESCRIPTOR_LENGTH {
                    return Some(Err("TD HOB resource descriptor has an unexpected length"));
                }
                // Layout: header (8), owner GUID (16), resource_type,
                // resource_attribute, physical_start, resource_length.
                let resource = ResourceDescription {
                    resource_type: le_u32(body, 24),
                    resource_attribute: le_u32(body, 28),
                    physical_start: le_u64(body, 32),
                    resource_length: le_u64(body, 40),
                };
                self.offset = next_offset;
                self.done = false;
                Some(Ok(Hob::Resource(resource)))
            }
            EFI_HOB_TYPE_END_OF_HOB_LIST => {
                if next_offset != self.list.len() {
                    return Some(Err("TD HOB list continues past its EndOfHobList terminator"));
                }
                self.offset = next_offset;
                Some(Ok(Hob::EndOfHobList))
            }
            _ => Some(Err("unsupported HOB type in the TD HOB list")),
        }
    }
}

/// The complete TD HOB list the VMM placed at the `TD_HOB` section.
///
/// The returned slice is the only copy stage0 subsequently reads: the VMM must
/// not get a second chance to supply different bytes after the measurement.
pub fn td_hob_list() -> Result<&'static [u8], &'static str> {
    let base = core::ptr::addr_of!(TD_HOB_START) as *const u8;
    // Safety: layout.ld reserves TD_HOB_SIZE bytes at TD_HOB_START, and the
    // TDVF section table marks that range as a TD_HOB section, so the VMM has
    // populated it and the TDX module has accepted it before stage0 runs.
    let region = unsafe { core::slice::from_raw_parts(base, TD_HOB_REGION_SIZE) };
    hob_list(region, base as u64)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    const BASE: u64 = 0x100000;

    fn phit(end_of_hob_list: u64) -> Vec<u8> {
        let mut phit = vec![0u8; PHIT_LENGTH];
        phit[0..2].copy_from_slice(&EFI_HOB_TYPE_HANDOFF.to_le_bytes());
        phit[2..4].copy_from_slice(&(PHIT_LENGTH as u16).to_le_bytes());
        phit[48..56].copy_from_slice(&end_of_hob_list.to_le_bytes());
        phit
    }

    fn resource(physical_start: u64, resource_length: u64, resource_type: u32) -> Vec<u8> {
        let mut hob = vec![0u8; RESOURCE_DESCRIPTOR_LENGTH];
        hob[0..2].copy_from_slice(&EFI_HOB_TYPE_RESOURCE_DESCRIPTOR.to_le_bytes());
        hob[2..4].copy_from_slice(&(RESOURCE_DESCRIPTOR_LENGTH as u16).to_le_bytes());
        hob[24..28].copy_from_slice(&resource_type.to_le_bytes());
        hob[32..40].copy_from_slice(&physical_start.to_le_bytes());
        hob[40..48].copy_from_slice(&resource_length.to_le_bytes());
        hob
    }

    fn terminator() -> Vec<u8> {
        let mut hob = vec![0u8; END_OF_HOB_LIST_LENGTH];
        hob[0..2].copy_from_slice(&EFI_HOB_TYPE_END_OF_HOB_LIST.to_le_bytes());
        hob[2..4].copy_from_slice(&(END_OF_HOB_LIST_LENGTH as u16).to_le_bytes());
        hob
    }

    fn region(list: &[u8]) -> Vec<u8> {
        let mut region = list.to_vec();
        region.resize(TD_HOB_REGION_SIZE, 0);
        region
    }

    fn two_resource_list() -> Vec<u8> {
        let length = PHIT_LENGTH + 2 * RESOURCE_DESCRIPTOR_LENGTH + END_OF_HOB_LIST_LENGTH;
        let mut list = phit(BASE + length as u64);
        list.extend_from_slice(&resource(0, 0x8_0000, 0));
        list.extend_from_slice(&resource(0x10_0000, 0x1000_0000, 7));
        list.extend_from_slice(&terminator());
        list
    }

    #[test]
    fn measured_range_includes_the_end_of_hob_list_terminator() {
        let list = two_resource_list();
        let region = region(&list);
        let measured = hob_list(&region, BASE).expect("well-formed HOB list");

        assert_eq!(measured.len(), list.len());
        assert_eq!(measured.len(), PHIT_LENGTH + 2 * RESOURCE_DESCRIPTOR_LENGTH + 8);
        assert_eq!(measured, &list[..]);
        // The last eight bytes are the terminator itself.
        assert_eq!(&measured[measured.len() - 8..], &terminator()[..]);
    }

    #[test]
    fn parses_every_resource_descriptor_in_bounds() {
        let list = two_resource_list();
        let region = region(&list);
        let measured = hob_list(&region, BASE).unwrap();
        let parsed: Vec<Hob> = hobs(measured).map(|hob| hob.unwrap()).collect();

        assert_eq!(
            parsed,
            vec![
                Hob::Resource(ResourceDescription {
                    resource_type: 0,
                    resource_attribute: 0,
                    physical_start: 0,
                    resource_length: 0x8_0000,
                }),
                Hob::Resource(ResourceDescription {
                    resource_type: 7,
                    resource_attribute: 0,
                    physical_start: 0x10_0000,
                    resource_length: 0x1000_0000,
                }),
                Hob::EndOfHobList,
            ]
        );
    }

    #[test]
    fn rejects_an_end_of_hob_list_outside_the_region() {
        let list = phit(BASE + TD_HOB_REGION_SIZE as u64 + 8);
        assert_eq!(
            hob_list(&region(&list), BASE),
            Err("TD HOB end_of_hob_list points outside the TD HOB region")
        );
    }

    #[test]
    fn rejects_an_end_of_hob_list_below_the_base() {
        let list = phit(BASE - 8);
        assert_eq!(
            hob_list(&region(&list), BASE),
            Err("TD HOB end_of_hob_list is below the start of the list")
        );
    }

    #[test]
    fn rejects_a_list_with_no_room_for_a_terminator() {
        let list = phit(BASE + PHIT_LENGTH as u64);
        assert_eq!(
            hob_list(&region(&list), BASE),
            Err("TD HOB list is too short to hold a PHIT and a terminator")
        );
    }

    #[test]
    fn rejects_a_non_phit_first_hob() {
        let mut list = two_resource_list();
        list[0..2].copy_from_slice(&EFI_HOB_TYPE_RESOURCE_DESCRIPTOR.to_le_bytes());
        assert_eq!(
            hob_list(&region(&list), BASE),
            Err("TD HOB list does not start with a PHIT HOB")
        );
    }

    #[test]
    fn rejects_a_hob_that_extends_past_the_list() {
        let mut list = two_resource_list();
        // Claim the first resource descriptor is far longer than the list.
        list[PHIT_LENGTH + 2..PHIT_LENGTH + 4].copy_from_slice(&4096u16.to_le_bytes());
        let region = region(&list);
        let measured = hob_list(&region, BASE).unwrap();
        let parsed: Vec<Result<Hob, &'static str>> = hobs(measured).collect();

        assert_eq!(parsed, vec![Err("TD HOB entry extends past the end of the HOB list")]);
    }

    /// A zero-length header would otherwise make the walk loop forever.
    #[test]
    fn rejects_a_zero_length_hob_header() {
        let mut list = two_resource_list();
        list[PHIT_LENGTH + 2..PHIT_LENGTH + 4].copy_from_slice(&0u16.to_le_bytes());
        let region = region(&list);
        let measured = hob_list(&region, BASE).unwrap();
        let parsed: Vec<Result<Hob, &'static str>> = hobs(measured).collect();

        assert_eq!(parsed, vec![Err("TD HOB header declares a length shorter than a header")]);
    }

    #[test]
    fn rejects_an_unsupported_hob_type() {
        let mut list = two_resource_list();
        list[PHIT_LENGTH..PHIT_LENGTH + 2].copy_from_slice(&0x0002u16.to_le_bytes());
        let region = region(&list);
        let measured = hob_list(&region, BASE).unwrap();
        let parsed: Vec<Result<Hob, &'static str>> = hobs(measured).collect();

        assert_eq!(parsed, vec![Err("unsupported HOB type in the TD HOB list")]);
    }

    /// Bytes after the terminator would be measured but never parsed.
    #[test]
    fn rejects_entries_after_the_terminator() {
        let length = PHIT_LENGTH + END_OF_HOB_LIST_LENGTH + RESOURCE_DESCRIPTOR_LENGTH;
        let mut list = phit(BASE + length as u64);
        list.extend_from_slice(&terminator());
        list.extend_from_slice(&resource(0, 0x1000, 0));
        let region = region(&list);
        let measured = hob_list(&region, BASE).unwrap();
        let parsed: Vec<Result<Hob, &'static str>> = hobs(measured).collect();

        assert_eq!(parsed, vec![Err("TD HOB list continues past its EndOfHobList terminator")]);
    }
}
