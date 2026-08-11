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

//! The `stage0-tdx/v1` measurement profile.
//!
//! Each digest is extended immediately before stage0 uses the input, so that
//! when stage0 touches input *N*, inputs 1..*N* are already committed to an
//! append-only register: an attacker who takes over at that point can only
//! append, and any append changes the final register value.
//!
//! The transcript line printed alongside each extension is a debugging aid,
//! not evidence: it reaches the operator over a console the host controls.

use oak_stage0::hal::MeasuredInput;
use oak_tdx_guest::tdcall::{extend_rtmr, ExtensionBuffer, RtmrIndex};
use sha2::{Digest, Sha384};
use spinning_top::Spinlock;

pub const PROFILE: &str = "stage0-tdx/v1";

const DIGEST_LEN: usize = 48;

type Digest48 = [u8; DIGEST_LEN];

/// The events each register must see, in order. Order within a register is the
/// frozen contract; order across registers is not, since each register is an
/// independent hash chain. RTMR3 is reserved and never extended.
const SEQUENCE: [&[MeasuredInput]; 3] = [
    &[
        MeasuredInput::TdHob,
        MeasuredInput::TableLoader,
        MeasuredInput::AcpiRsdp,
        MeasuredInput::AcpiTables,
    ],
    &[MeasuredInput::Kernel, MeasuredInput::SetupData],
    &[MeasuredInput::Cmdline, MeasuredInput::Initrd],
];

/// Returns the register that owns `input` and its canonical event name.
const fn event(input: MeasuredInput) -> (usize, &'static str) {
    match input {
        MeasuredInput::TdHob => (0, "td-hob"),
        MeasuredInput::TableLoader => (0, "etc/table-loader"),
        MeasuredInput::AcpiRsdp => (0, "etc/acpi/rsdp"),
        MeasuredInput::AcpiTables => (0, "etc/acpi/tables"),
        MeasuredInput::Kernel => (1, "kernel"),
        MeasuredInput::SetupData => (1, "setup-data"),
        MeasuredInput::Cmdline => (2, "cmdline"),
        MeasuredInput::Initrd => (2, "initrd"),
    }
}

fn rtmr_index(register: usize) -> RtmrIndex {
    match register {
        0 => RtmrIndex::Rtmr0,
        1 => RtmrIndex::Rtmr1,
        2 => RtmrIndex::Rtmr2,
        _ => panic!("the {PROFILE} profile only writes RTMR0..RTMR2"),
    }
}

/// Stage0's own model of the RTMR chains. `TDG.MR.RTMR.EXTEND` returns
/// nothing, so the transcript's `reg` field is computed here rather than read
/// back: if this model later disagrees with a TDREPORT, the bug is in stage0's
/// chaining rather than in any input.
struct Chain {
    registers: [Digest48; SEQUENCE.len()],
    next: [usize; SEQUENCE.len()],
}

impl Chain {
    fn extend(&mut self, register: usize, input: MeasuredInput, digest: &Digest48) -> usize {
        let index = self.next[register];
        assert_eq!(
            SEQUENCE[register].get(index).copied(),
            Some(input),
            "RTMR{register} event {index} does not follow the {PROFILE} order"
        );
        self.next[register] = index + 1;

        let mut chained = Sha384::new();
        chained.update(self.registers[register]);
        chained.update(digest);
        self.registers[register] = chained.finalize().into();
        index
    }

    fn assert_complete(&self) {
        for (register, sequence) in SEQUENCE.iter().enumerate() {
            assert_eq!(
                self.next[register],
                sequence.len(),
                "RTMR{register} saw {} of its {} {PROFILE} events",
                self.next[register],
                sequence.len()
            );
        }
    }
}

static CHAIN: Spinlock<Chain> = Spinlock::new(Chain {
    registers: [[0u8; DIGEST_LEN]; SEQUENCE.len()],
    next: [0; SEQUENCE.len()],
});

struct Hex<'a>(&'a Digest48);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// Hashes `data` and extends the digest into the register that owns `input`.
///
/// Call this immediately before using `data`, never batched later.
pub fn measure(input: MeasuredInput, data: &[u8]) {
    let (register, name) = event(input);
    let digest: Digest48 = Sha384::digest(data).into();

    // Extend the hardware register first, so the transcript can never claim a
    // value the register does not have.
    extend_rtmr(rtmr_index(register), &ExtensionBuffer { data: digest })
        .expect("TDG.MR.RTMR.EXTEND failed");

    let mut chain = CHAIN.lock();
    let index = chain.extend(register, input, &digest);
    log::info!(
        "MEASURE {PROFILE} RTMR{register}[{index}] {name} len={} digest={} reg={}",
        data.len(),
        Hex(&digest),
        Hex(&chain.registers[register])
    );
}

/// Aborts the boot unless every register saw its complete event sequence.
///
/// A missing or duplicated required input shows up here. Call it before
/// handing control to the kernel: a short sequence would produce a register
/// set that no verifier can interpret.
pub fn assert_profile_complete() {
    CHAIN.lock().assert_complete();
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    fn new_chain() -> Chain {
        Chain { registers: [[0u8; DIGEST_LEN]; SEQUENCE.len()], next: [0; SEQUENCE.len()] }
    }

    const GOLDEN: [(MeasuredInput, &[u8]); 8] = [
        (MeasuredInput::TdHob, b"td-hob"),
        (MeasuredInput::TableLoader, b"table-loader"),
        (MeasuredInput::AcpiRsdp, b"rsdp"),
        (MeasuredInput::AcpiTables, b"tables"),
        (MeasuredInput::Kernel, b"kernel"),
        (MeasuredInput::SetupData, b"setup-data"),
        (MeasuredInput::Cmdline, b"console=ttyS0\0"),
        (MeasuredInput::Initrd, b"initrd"),
    ];

    fn replay_golden(events: usize) -> Chain {
        let mut chain = new_chain();
        for (input, data) in GOLDEN.iter().take(events) {
            let (register, _) = event(*input);
            chain.extend(register, *input, &Sha384::digest(data).into());
        }
        chain
    }

    /// Golden vector: replaying the events from 48 zero bytes must reproduce
    /// these register values. Computed from the profile definition, not from
    /// this implementation.
    #[test]
    fn golden_vector_replays_each_register_from_48_zero_bytes() {
        let chain = replay_golden(GOLDEN.len());

        assert_eq!(
            format!("{}", Hex(&chain.registers[0])),
            "c711af246ff7a18c568217a98c36e23f3d8e88ec1f957208b60533a16c5e6506ee7bc5b1a484c57f7dfea5f777c4b695"
        );
        assert_eq!(
            format!("{}", Hex(&chain.registers[1])),
            "e8169e6a6baea9daa24bccba38458ab666ec7ab64f75a6dce513b682e1b39b9ab08fd31fecb83ceaeb0877be4d55751d"
        );
        assert_eq!(
            format!("{}", Hex(&chain.registers[2])),
            "a4808e5bae56634f92410ffd3ebe1e102fcd5e55f918dc7821659c855514a824f7e9d1cc78b2ba0fb237f016a16f7437"
        );
    }

    #[test]
    fn a_complete_sequence_passes_the_profile_check() {
        replay_golden(GOLDEN.len()).assert_complete();
    }

    #[test]
    #[should_panic(expected = "RTMR2 saw 1 of its 2")]
    fn a_missing_required_input_fails_the_profile_check() {
        replay_golden(GOLDEN.len() - 1).assert_complete();
    }

    #[test]
    #[should_panic(expected = "does not follow the stage0-tdx/v1 order")]
    fn an_out_of_order_event_fails_within_its_register() {
        let mut chain = new_chain();
        chain.extend(1, MeasuredInput::SetupData, &[0u8; DIGEST_LEN]);
    }

    #[test]
    fn every_event_belongs_to_the_register_that_lists_it() {
        for (register, sequence) in SEQUENCE.iter().enumerate() {
            for input in *sequence {
                assert_eq!(event(*input).0, register);
            }
        }
    }
}
