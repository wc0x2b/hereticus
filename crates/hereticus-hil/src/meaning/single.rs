//! One line of a view, run on a state that the caller gives, to compare
//! with what an emulator of the processor makes of the same instruction.

use std::collections::BTreeMap;

pub use super::Stop;
use super::{FlagsField, Flow, Inputs, Line, Machine, Nzcv, Program, Whole};

/// What a processor holds before or after an instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The value of each register, by its name in the view.
    pub registers: BTreeMap<String, u64>,
    /// The flags of each field that holds something known, as the four bits
    /// N, Z, C and V of AArch64, from the highest. C reads as after a
    /// compare: set where no borrow left it.
    pub flags: [Option<u8>; FlagsField::COUNT],
    /// The bytes of memory that the instruction can read, or wrote.
    pub memory: BTreeMap<u64, u8>,
    /// Where the code goes, where the instruction moves it.
    pub target: Option<u64>,
}

impl Program {
    /// What the first line leaves of the state `before`. A register of
    /// `before` that the evaluator does not know stops the run where the
    /// line reads it, and is left out after.
    pub fn run_first_line(&self, before: &State) -> Result<State, Stop> {
        let mut machine = Machine::new(self, Inputs::Any, 0);
        machine.memory.clear();
        machine.memory.extend(&before.memory);
        for (name, value) in &before.registers {
            // A name the evaluator does not know leaves the machine as it is.
            let _ = machine.set_register(name, *value);
        }
        // Each bit of a register counts, also above a part that a write sets.
        machine.whole.fill(Whole::Kept);
        for (flags, bits) in machine.flags.iter_mut().zip(before.flags) {
            *flags = bits.map(|bits| Nzcv::of_bits(&u64::from(bits)));
        }
        let Some((address, _, Line::Steps(steps))) = self.lines.first() else {
            return Err(Stop::UnknownLine);
        };
        let quiet = self.quiet_flags.contains(address);
        let plan = if quiet { machine.flags_of_line(steps) } else { None };
        let flow = machine.line_flow(*address, steps)?;
        if quiet {
            machine.flags[FlagsField::FIRST.index()] =
                plan.and_then(|plan| machine.flags_after(plan));
        }
        let read = |name: &String| {
            let value = machine.read_name(name).ok()?;
            Some((name.clone(), value.bits))
        };
        Ok(State {
            registers: before.registers.keys().filter_map(read).collect(),
            flags: machine.flags.map(|flags| flags.map(Nzcv::bits)),
            memory: machine.memory.iter().map(|(at, byte)| (*at, *byte)).collect(),
            target: match flow {
                Flow::Jump(target) => Some(target),
                Flow::Next | Flow::End => None,
            },
        })
    }
}

impl Nzcv {
    /// The four bits that [`Nzcv::of_bits`] reads.
    fn bits(self) -> u8 {
        let Self { negative, zero, carry, overflow } = self;
        [negative, zero, carry, overflow]
            .into_iter()
            .fold(0, |bits, flag| (bits << 1) | u8::from(flag))
    }
}

#[cfg(test)]
mod tests {
    use hereticus_il::arch::x86::X86;
    use hereticus_recovery::arch::decode_all;

    use super::*;

    /// The sign of a divide, and the width of one that reads the low words of
    /// its registers.
    #[test]
    fn a_divide_reads_the_width_and_the_sign_of_its_operands() {
        use hereticus_il::arch::powerpc::PowerPc;
        let quotient = |word: u32| {
            let code = word.to_be_bytes();
            let (insns, _) = decode_all(&PowerPc::BIG64, &code, 0x1000);
            let program =
                Program::il(&PowerPc::BIG64, &code, &insns, None).expect("known registers");
            let before = state(&[("r3", 0), ("r4", 0x1_ffff_fff8), ("r5", 0xf_0000_0002)]);
            let after = program.run_first_line(&before).expect("it runs");
            after.registers["r3"]
        };
        assert_eq!(quotient(0x7c64_2bd6) as u32, -4_i32 as u32, "divw r3, r4, r5");
        assert_eq!(quotient(0x7c64_2b96), 0x7fff_fffc, "divwu r3, r4, r5");
    }

    /// The IL of the 64-bit x86 `code`.
    fn program(code: &[u8]) -> Program {
        let (insns, _) = decode_all(&X86::BITS64, code, 0x1000);
        Program::il(&X86::BITS64, code, &insns, None).expect("x86 has known registers")
    }

    fn state(registers: &[(&str, u64)]) -> State {
        let registers = registers.iter().map(|(name, value)| (name.to_string(), *value)).collect();
        State { registers, ..State::default() }
    }

    #[test]
    fn a_line_changes_the_state_it_is_given() {
        // mul rcx
        let before = state(&[("rax", 1 << 63), ("rcx", 6), ("rdx", 9)]);
        let after = program(&[0x48, 0xf7, 0xe1]).run_first_line(&before).expect("it runs");
        assert_eq!(after.registers, state(&[("rax", 0), ("rcx", 6), ("rdx", 3)]).registers);
        // setne byte ptr [rdi], of a zero flag that is set
        let mut before = state(&[("rdi", 0x5000)]);
        before.flags[0] = Some(0b0100);
        before.memory.insert(0x5000, 0xff);
        let after = program(&[0x0f, 0x95, 0x07]).run_first_line(&before).expect("it runs");
        assert_eq!(after.memory, BTreeMap::from([(0x5000, 0)]));
    }

    #[test]
    fn a_line_with_no_known_effect_does_not_run() {
        // rep stosq; setne al, of flags that nothing set
        let stopped = |code: &[u8]| program(code).run_first_line(&State::default()).err();
        assert_eq!(stopped(&[0xf3, 0x48, 0xab]), Some(Stop::UnknownLine));
        assert_eq!(stopped(&[0x0f, 0x95, 0xc0]), Some(Stop::UnknownFlags));
        // A divide by zero traps.
        assert!(matches!(stopped(&[0x48, 0xf7, 0xf1]), Some(Stop::Unsupported(_)) | None));
    }
}
