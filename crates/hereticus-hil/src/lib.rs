//! The statements of the IL and the high IL.
//!
//! The IL names what an instruction computes the same way on every
//! architecture, as p-code and the IL of Binary Ninja do, so `--diff` can
//! show `w0 = w1 + 0x10` where the code says `add w0, w1, #0x10` on one
//! architecture and `addiu a0, a1, 0x10` on another. A branch on the flags
//! names the compare before it, as `if (w0 <= 0x3f) goto $+0x40`.
//!
//! The IL keeps no register names and no targets, so each statement takes
//! them from the names the lift gives each operand, as [`Named`] holds
//! them. An instruction the IL does not name shows as the decoder prints
//! it. Each line is a [`tree::Line`], and prints once at the end. The high
//! IL names the registers that hold arguments and the result by their
//! roles, as `arg1` and `ret`, names the places on the stack, as `var_8`,
//! and folds the statements into one another on the tree. [`meaning`] runs
//! the IL and the high IL of a function on the same random inputs, and
//! checks that the two compute the same.
//!
//! # Example
//!
//! Show AArch64 code as the IL and as the high IL:
//!
//! ```
//! use hereticus_hil::{hil_statements_in, il_lines};
//! use hereticus_il::arch::aarch64::Aarch64;
//! use hereticus_recovery::arch::decode_all;
//!
//! let code: Vec<u8> = [0x1100_4020_u32, 0xd65f_03c0] // add w0, w1, #0x10; ret
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
//! assert_eq!(il_lines(&Aarch64, &code, &insns), ["w0 = w1 + 0x10", "return"]);
//! let high: Vec<String> =
//!     hil_statements_in(&Aarch64, &code, &insns, None).into_iter().map(|line| line.text).collect();
//! assert_eq!(high, ["w0 = arg2.32 + 0x10", "return"]);
//! ```

mod arch;
mod arity;
mod build;
mod hil;
pub mod ioctls;
#[cfg(test)]
mod make;
pub mod meaning;
mod words;
pub use hereticus_il::tree;

pub use hil::{call_facts, hil_statements_in, hil_trees_in};

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use compact_str::CompactString;
use hereticus_arch::Arch;
use hereticus_il::arch::Insn;
use hereticus_il::{AccessKind, Comparison, Cond, Lifted, Named, Op, Operand, Reg, RegSet, Test};
use hereticus_image::Links;
use hereticus_memory::{AddressSpace, Function};

use crate::tree::{
    BinaryOp, ConditionCode, Constant, Expr, FlagsField, Line, Relation, SelectCond, Shift,
    ShiftSpelling, Signedness, Statement as TreeStatement, StoreTarget, Symbol, UnaryOp,
};

use crate::arch::{Reading, rules_of};

/// The label of each stripped function of the later binary of a diff, by
/// address, as its pair in the earlier binary names it.
///
/// The address of a stripped function moves, so where each side names a
/// callee by its own `sub_<hex>`, every call to it reads as a change.
#[derive(Clone, Debug, Default)]
pub struct PairedLabels {
    by_address: HashMap<u64, String>,
    /// The addresses that take each label, from the lowest.
    by_label: HashMap<String, Vec<u64>>,
}

impl PairedLabels {
    /// The labels of `pairs`, each a function of the earlier binary and its
    /// pair in the later one. Only a stripped later function takes a label.
    pub fn of_pairs<'f, Pairs: IntoIterator<Item = (&'f Function, &'f Function)>>(
        pairs: Pairs,
    ) -> Self {
        let by_address: HashMap<u64, String> = pairs
            .into_iter()
            .filter(|(_, later)| later.name.is_empty())
            .map(|(earlier, later)| (later.address, earlier.label()))
            .collect();
        let mut by_label: HashMap<String, Vec<u64>> = HashMap::new();
        for (&address, label) in &by_address {
            by_label.entry(label.clone()).or_default().push(address);
        }
        for addresses in by_label.values_mut() {
            addresses.sort_unstable();
        }
        Self { by_address, by_label }
    }

    /// The label that the function at `address` takes from its pair.
    fn of(&self, address: u64) -> Option<&String> {
        self.by_address.get(&address)
    }
}

/// What the binary around the code says, to name what the code points at.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub links: &'a Links,
    pub space: &'a AddressSpace,
    /// The functions of the binary, sorted by address, to name a callee.
    pub functions: &'a [hereticus_image::Function],
    /// The labels the functions take from their pairs in the other binary
    /// of a diff.
    pub paired: Option<&'a PairedLabels>,
    /// The family of ABIs the binary keeps, which says where a call passes
    /// its arguments.
    pub abi: hereticus_arch::Abi,
    /// What the calls of the binary tell of their callees, as
    /// [`call_facts`] works it out, where the view knows it.
    pub calls: Option<&'a hereticus_image::CallFacts>,
}

impl Context<'_> {
    /// The name of the function at `address`: the callee of the PLT stub
    /// there, its symbol, the label of its pair, or `sub_<hex>`.
    fn callee_at(&self, arch: &dyn Arch, address: u64) -> Option<String> {
        if let Some(name) = self.links.stub_callee(arch, address) {
            return Some(name.to_string());
        }
        let at = |address: u64| {
            self.functions.binary_search_by_key(&address, |function| function.address).ok()
        };
        let index = at(address).or_else(|| self.local_entry_of(arch, address, at))?;
        let function = &self.functions[index];
        let paired = self.paired.and_then(|paired| paired.of(address));
        Some(paired.cloned().unwrap_or_else(|| function.label()))
    }

    /// The index of the function whose local entry is at `address`: an
    /// ELFv2 function of 64-bit PowerPC opens with two instructions that
    /// make the TOC, which a call from the same module jumps over.
    fn local_entry_of<At: Fn(u64) -> Option<usize>>(
        &self,
        arch: &dyn Arch,
        address: u64,
        at: At,
    ) -> Option<usize> {
        /// The bytes of the two instructions of a global entry.
        const GLOBAL_ENTRY: u64 = 8;
        let index = at(address.checked_sub(GLOBAL_ENTRY)?)?;
        let function = &self.functions[index];
        let opening = function.code.get(..GLOBAL_ENTRY as usize)?;
        let (insns, _) = hereticus_recovery::arch::decode_all(arch, opening, function.address);
        arch.is_function_entry(&insns).then_some(index)
    }

    /// The name of the callee a call target reaches.
    fn callee_of(
        &self,
        arch: &dyn Arch,
        target: hereticus_recovery::arch::CallTarget,
    ) -> Option<String> {
        use hereticus_recovery::arch::CallTarget;
        match target {
            CallTarget::Address(address) => self.callee_at(arch, address),
            CallTarget::Slot(slot) => self.links.slot_name(slot).map(str::to_string),
            CallTarget::PageOffset { .. } => None,
        }
    }
}

/// One line of the IL view, and the address of the instruction it shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub address: u64,
    pub text: String,
}

/// The IL statements of `insns`, which were decoded from `code`: one for
/// each instruction, but where an idiom of several instructions shows as
/// one, as the making of the global pointer on MIPS, and an `it`, whose
/// condition sits on each instruction it covers, and a word of data show
/// as none.
pub fn il_lines(arch: &dyn Arch, code: &[u8], insns: &[Insn]) -> Vec<String> {
    il_lines_in(arch, code, insns, None)
}

/// [`il_lines`], where `context` names the addresses the code forms: a text
/// as `&"usage"`, a slot of the global offset table by its symbol, as
/// `@malloc`, and any other address as `@0x57c6`. An address moves when
/// code or data before it grows, so a diff aligns on `@` alone.
pub fn il_lines_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<String> {
    il_statements_in(arch, code, insns, context).into_iter().map(|line| line.text).collect()
}

/// [`il_lines_in`], with the address of each line.
pub fn il_statements_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<Statement> {
    il_trees_in(arch, code, insns, context)
        .into_iter()
        .map(|(address, line)| Statement { address, text: line.to_string() })
        .collect()
}

/// [`il_statements_in`] as trees: the statement of each line, which prints
/// as the text of that line. The making of the global pointer on MIPS
/// shows as one line, as `gp = _gp`.
pub fn il_trees_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<(u64, Line)> {
    insns
        .iter()
        .zip(instruction_trees(arch, code, insns, context))
        .zip(folds(arch, insns))
        .filter_map(|((insn, line), fold)| {
            let line = match fold {
                Fold::Own => line,
                Fold::Hidden => return None,
                Fold::GlobalPointer(register) => build::one(global_pointer_line(&register)),
            };
            Some((insn.address, line))
        })
        .collect()
}

/// Whether each instruction of `insns` shows a line of the IL view, as
/// [`il_statements_in`] gives them: the making of the global pointer on
/// MIPS shows as one line, and a word of data as none.
pub fn shows_a_line(arch: &dyn Arch, insns: &[Insn]) -> Vec<bool> {
    folds(arch, insns).into_iter().map(|fold| fold != Fold::Hidden).collect()
}

/// How the IL view shows an instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fold {
    /// On a line of its own.
    Own,
    /// Not at all: another line shows what it does.
    Hidden,
    /// As the last part of the making of the global pointer, which it
    /// leaves in this register.
    GlobalPointer(Expr),
}

/// `gp = _gp`, the making of the global pointer in `register`.
fn global_pointer_line(register: &Expr) -> TreeStatement {
    build::assign(register, Expr::Name("_gp".to_string()))
}

/// Whether `insn` pads the code and does nothing, so the IL view shows no
/// line for it: a `nop` of any length, `xchg ax, ax`, which is the `nop` of
/// two bytes on x86, and `mov r0, r0`, which GCC pads A32 code with before
/// ARMv6K. An assembler puts such padding before a loop to align it, so it
/// comes and goes wherever the code before it changes size: about 4% of the
/// lines that the IL diffs of Assemblage show as removed or added.
///
/// A trap that pads code still shows, as `int3` or a zero word of AArch64:
/// where it runs, the program stops.
fn is_padding_that_does_nothing(arch: &dyn Arch, insn: &Insn) -> bool {
    if !arch.is_padding(insn) || arch.is_trap_fill(insn) {
        return false;
    }
    let text = insn.to_string();
    text.starts_with("nop") || text == "xchg ax, ax" || text == "mov r0, r0"
}

/// How the IL view shows each instruction of `insns`.
fn folds(arch: &dyn Arch, insns: &[Insn]) -> Vec<Fold> {
    let mut folds = vec![Fold::Own; insns.len()];
    for index in 0..insns.len() {
        // A word of a literal pool is data: the load of it shows what it
        // holds.
        if rules_of(&insns[index]).hides(&insns[index])
            || insns[index].opcode == hereticus_il::arch::Opcode::Data
            || is_padding_that_does_nothing(arch, &insns[index])
        {
            folds[index] = Fold::Hidden;
        }
        let Some(setup) = hereticus_arch::Arch::global_pointer_setup(arch, &insns[index..]) else {
            continue;
        };
        let Some((last, earlier)) = setup.parts.split_last() else { continue };
        for part in earlier {
            folds[index + part] = Fold::Hidden;
        }
        folds[index + last] =
            Fold::GlobalPointer(build::register(&insns[index + last], &setup.register));
    }
    // The second half of an access to a word shows the whole of it.
    for word in arch::unaligned_words(insns) {
        folds[word.first] = Fold::Hidden;
    }
    folds
}

/// Whether the instruction lifted as `named` moves or aligns the stack
/// pointer by a constant, as the x86 `add rsp, 0x2038` does. The constant
/// is the size of a frame, which can fall inside the image of a library
/// that loads at 0. A push stores its constant, which can be an address.
fn sizes_frame(named: &Named) -> bool {
    matches!(named.lifted.op, Op::Add | Op::Subtract | Op::And)
        && matches!(named.lifted.operands.first(), Some(Operand::Reg(Reg::Stack)))
}

/// The whole address that each instruction of `insns`, decoded from `code`,
/// forms or reads at, or loads from a literal pool.
///
/// An instruction that forms only the upper part of an address, as `adrp`
/// does, gives none: the instruction that completes it gives the address.
/// In an unlinked object, each address comes from the relocation there.
pub fn formed_addresses_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Context<'_>,
) -> Vec<Option<u64>> {
    let Relocated { mut formed, named_fields, .. } =
        Relocated::of(arch, code, insns, Some(context));
    for (index, target) in named_fields {
        formed[index] = Some(target);
    }
    for (insn, formed) in insns.iter().zip(&mut formed).filter(|(_, formed)| formed.is_some()) {
        if rules_of(insn).forms_upper_part(insn)
            || hereticus_il::arch::lift_named(insn).as_ref().is_some_and(sizes_frame)
        {
            *formed = None;
        }
    }
    formed
}

/// The IL statement of each instruction of `insns`, one to one.
fn instruction_trees(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<Line> {
    trees_of_lifts(arch, code, insns, context, &lifts_in(arch, code, insns, context))
}

/// [`instruction_trees`] where the caller has `lifts`, which [`lifts_in`]
/// gives.
fn trees_of_lifts(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
    lifts: &[Option<Named>],
) -> Vec<Line> {
    if insns.is_empty() {
        return Vec::new();
    }
    // The constants that are part of an address, which move with what
    // they reach.
    let mut moving: Vec<bool> = match context {
        Some(context) => arch
            .constant_kinds(code, insns, context.space)
            .into_iter()
            .map(|kind| kind != hereticus_memory::ConstantKind::Value)
            .collect(),
        None => vec![false; insns.len()],
    };
    let Relocated { mut formed, high_parts, .. } = Relocated::of(arch, code, insns, context);
    for ((formed, moving), named) in formed.iter_mut().zip(&mut moving).zip(lifts) {
        if named.as_ref().is_some_and(sizes_frame) {
            *formed = None;
            *moving = false;
        }
    }
    let pages = page_loads(insns, lifts, &formed);
    let branches_to = branches_to(insns);
    // The architecture gives the callee of each call, such as through a slot on
    // MIPS.
    //
    // A 32-bit PowerPC stub reads its slot from the table that its caller
    // holds. It takes the address that the last write of that register before
    // the call forms. A restore of the register forms no address.
    let table_at = |call: usize| {
        let reg = arch.stub_table_register()?;
        (0..call).rev().find_map(|index| {
            let writes =
                lifts[index].as_ref().is_some_and(|named| named.lifted.writes.contains(reg));
            if writes { formed[index] } else { None }
        })
    };
    let named_calls: HashMap<usize, String> = match context {
        Some(context) => arch
            .call_targets(insns)
            .into_iter()
            .filter_map(|(index, target)| {
                let target = target?;
                let through_table = || match (target, table_at(index)) {
                    (hereticus_recovery::arch::CallTarget::Address(stub), Some(table)) => {
                        context.links.stub_callee_through(arch, stub, table).map(str::to_string)
                    }
                    _ => None,
                };
                Some((index, context.callee_of(arch, target).or_else(through_table)?))
            })
            .collect(),
        None => HashMap::new(),
    };
    let pointed: Vec<Option<Pointed>> = formed
        .into_iter()
        .map(|formed| formed.zip(context).map(|(address, context)| Pointed::of(address, context)))
        .collect();
    let writes: Vec<Write> = insns
        .iter()
        .enumerate()
        .map(|(index, insn)| {
            let relocated = context.and_then(|context| {
                context.links.site_name_in(insn.address, insn.address + insn.bytes_len as u64)
            });
            Write::of(insn, &shown_names(lifts[index].as_ref()), &pointed[index], relocated)
        })
        .collect();
    let held = callees_held(arch, insns, &writes);
    // Each second half of an access to a word, with the statement of both.
    let words: HashMap<usize, Line> =
        arch::unaligned_words(insns).into_iter().map(|word| (word.second, word.line)).collect();
    // One pass over the function. `later` holds what a pass before found
    // each instruction to test, for the branches that come from below.
    let pass = |later: Option<&[Compares]>| {
        let mut last_compare = Compares::default();
        let mut entering: Vec<Compares> = Vec::with_capacity(insns.len());
        let mut loops: Vec<LoopEntry> = Vec::new();
        let mut reading = Reading::default();
        let lines = insns
            .iter()
            .zip(pointed.iter().cloned())
            .enumerate()
            .map(|(index, (insn, address))| {
                let named = lifts[index].as_ref();
                let names: &[CompactString] = named.map_or(&[], |named| &named.names);
                let tokens: Vec<&str> = names.iter().map(CompactString::as_str).collect();
                // The operands the instruction shows, with no name for one it
                // leaves out.
                let shown: Vec<&str> =
                    tokens.iter().copied().filter(|token| !token.is_empty()).collect();
                last_compare.forget_changed_by(insn, named.map(|named| &named.lifted));
                // Code after a jump or a return runs only from a branch to it. It thus
                // tests the flags of the compare before each such branch. Other code
                // can also follow the instruction before it, so that compare counts
                // too.
                //
                // The compare names the test only if each branch comes earlier and each
                // path follows the same compare.
                let falls_in =
                    index.checked_sub(1).is_none_or(|previous| !insns[previous].kind.ends_flow());
                let sources = &branches_to[index];
                if !falls_in || !sources.is_empty() {
                    let (above, below): (Vec<usize>, Vec<usize>) =
                        sources.iter().partition(|&&from| from < index);
                    let known = falls_in
                        .then_some(&last_compare)
                        .into_iter()
                        .chain(above.iter().map(|&from| &entering[from]))
                        .chain(
                            later
                                .into_iter()
                                .flat_map(|later| below.iter().map(|&from| &later[from])),
                        );
                    let shared = Compares::shared(known);
                    last_compare = shared;
                    // The branch at the end of a loop can test what the code
                    // before the loop tests, as `cmp w3, #7` in both.
                    if !below.is_empty() {
                        if !tests_flags_first(&insns[index..], &lifts[index..]) {
                            last_compare.forget(FlagsField::FIRST);
                        }
                        loops.push(LoopEntry { branches: below, compares: last_compare.clone() });
                    }
                    // The compare of a branch that goes here can name a
                    // register that this instruction writes, as `x0 = &page`
                    // where the code before the branch compared `w0`.
                    last_compare.forget_changed_by(insn, named.map(|named| &named.lifted));
                }
                let rules = rules_of(insn);
                let trees = shown_trees(named);
                if let Some(named) = named {
                    forget_overwritten_flags(insn, &named.lifted, &trees, &mut last_compare);
                }
                entering.push(last_compare.clone());
                // A call can run on a condition, as `blne` does.
                let conditional = |line: Line, op| match (rules.condition(insn, op), line) {
                    (None, line) => line,
                    // A jump on a condition tests the code, as `if (ne) goto
                    // $+0x8`.
                    (Some(cond), Line::Statements(ref body))
                        if let [TreeStatement::Goto(target)] = body.as_slice() =>
                    {
                        let cond = Expr::Name(cond.to_string());
                        build::one(TreeStatement::Branch { cond, target: target.clone() })
                    }
                    (Some(cond), Line::Statements(body))
                        if let Some(code) = ConditionCode::named(cond) =>
                    {
                        build::one(TreeStatement::Conditional { code, body })
                    }
                    (Some(cond), line) => Line::Raw(format!("if ({cond}) {line}")),
                };
                let call =
                    |callee: &str| build::one(TreeStatement::CallRegisters(callee_tree(callee)));
                let page = |dest: &Expr| {
                    let value = Expr::AddressOf(Symbol::Named("page".to_string()));
                    build::one(build::assign(dest, value))
                };
                // In an unlinked object a call holds no target yet: the
                // relocation at it names the callee.
                let relocated = context.and_then(|context| {
                    context.links.site_name_in(insn.address, insn.address + insn.bytes_len as u64)
                });
                match (relocated, insn.kind) {
                    (Some(name), hereticus_il::arch::InsnKind::Call { .. }) => {
                        return conditional(call(name), None);
                    }
                    (Some(name), hereticus_il::arch::InsnKind::Jump { .. }) => {
                        let target = callee_tree(name);
                        return conditional(build::one(TreeStatement::Goto(target)), None);
                    }
                    _ => {}
                }
                if let Some(name) = named_calls.get(&index)
                    && insn.kind.is_call()
                {
                    return conditional(call(name), None);
                }
                if let Some(line) = named_line(arch, insn, &shown, context, &held[index]) {
                    return conditional(line, None);
                }
                // An A32 or T32 load of a pool word that holds an address
                // gives the address itself, as `r1 = &"GET /"`.
                if named.is_some_and(|named| rules.loads_pool_word(insn, named))
                    && let (Some(address), Some(dest)) = (&address, trees.first())
                {
                    let line = build::one(build::assign(dest, address.as_value()));
                    return conditional(line, None);
                }
                // A pool word that holds no address gives its value, as `r1 =
                // -0x2710`: the code does not change its pool.
                if let Some(named) = named.filter(|named| rules.loads_pool_word(insn, named))
                    && let Some(value) = pool_word(arch, code, insns, insn, named, context)
                    && let Some(dest) = trees.first()
                {
                    let line = build::one(build::assign(dest, hereticus_il::constant_tree(value)));
                    return conditional(line, None);
                }
                if pages.contains(&index)
                    && matches!(address, Some(Pointed::Address(_)))
                    && let Some(dest) = trees.first()
                {
                    return page(dest);
                }
                if high_parts.contains(&index)
                    && let Some(dest) = trees.first()
                {
                    return conditional(page(dest), None);
                }
                if let Some(line) = words.get(&index) {
                    return line.clone();
                }
                // An operand in memory shows as the place that its address
                // names.
                let place = address.as_ref().map(Pointed::as_place);
                let placed: Vec<&Expr> = trees
                    .iter()
                    .map(|&tree| match &place {
                        Some(place) if matches!(tree, Expr::Memory(_)) => place,
                        _ => tree,
                    })
                    .collect();
                if let Some(line) = rules.own_statement(insn, &placed, &mut reading) {
                    return build::text_if_raw(line);
                }
                let position = match moving.get(index) {
                    Some(true) => Position::Moves,
                    Some(false) | None => Position::Fixed,
                };
                // A lift the IL holds as a plainer operation than the code does, for
                // the matching, reads as the code prints it.
                if rules.reads_as_printed(insn) {
                    return Line::Raw(insn.to_string());
                }
                let shown = named.and_then(|named| {
                    let line = statement(insn, named, address, position, &mut last_compare)?;
                    let line = rules.finished(insn, line);
                    Some((named.lifted.op, line))
                });
                match shown {
                    Some((op, line)) => conditional(line, Some(op)),
                    // An instruction the IL does not name shows as the decoder
                    // prints it.
                    None => Line::Raw(insn.to_string()),
                }
            })
            .zip(insns)
            .map(|(line, insn)| match relocated_branch(insn, context) {
                Some(name) => with_target(line, name),
                None => line,
            })
            .collect::<Vec<Line>>();
        (lines, entering, loops)
    };
    let (mut lines, mut entering, mut loops) = pass(None);
    for _ in 1..MOST_COMPARE_PASSES {
        if loops.iter().all(|entry| entry.holds(&entering)) {
            return lines;
        }
        (lines, entering, loops) = pass(Some(&entering));
    }
    if loops.iter().all(|entry| entry.holds(&entering)) {
        return lines;
    }
    // Where the passes do not settle, a branch from below shares nothing.
    pass(Some(&vec![Compares::default(); insns.len()])).0
}

/// How many times [`instruction_trees`] goes over a function to find the
/// compares that hold at the start of each loop.
const MOST_COMPARE_PASSES: usize = 4;

/// The start of a loop that tests the flags of the code before it.
struct LoopEntry {
    /// The branches from below that go to it.
    branches: Vec<usize>,
    /// The compares that the pass took to hold there.
    compares: Compares,
}

impl LoopEntry {
    /// Whether each branch from below follows the same compares, where
    /// `entering` holds those that each instruction tests.
    fn holds(&self, entering: &[Compares]) -> bool {
        self.branches.iter().all(|&from| {
            Compares::shared([&self.compares, &entering[from]].into_iter()) == self.compares
        })
    }
}

/// Whether the code of `insns`, lifted as `lifts`, reads the first field of
/// the flags before it writes it. A compiler tests a compare soon after it,
/// so a read far down counts as none, and the branch there names no
/// compare.
fn tests_flags_first(insns: &[Insn], lifts: &[Option<Named>]) -> bool {
    const LOOK_AHEAD: usize = 32;
    insns
        .iter()
        .zip(lifts)
        .take(LOOK_AHEAD)
        .filter_map(|(insn, named)| Some((insn, &named.as_ref()?.lifted)))
        .find(|(insn, lifted)| {
            (lifted.reads.contains(Reg::Flags) || lifted.writes.contains(Reg::Flags))
                && rules_of(insn).flags_field(insn) == FlagsField::FIRST
        })
        .is_some_and(|(_, lifted)| lifted.reads.contains(Reg::Flags))
}

/// The names of the operands that the instruction lifted as `named` shows.
fn shown_names(named: Option<&Named>) -> Vec<&str> {
    let names = named.map_or(&[][..], |named| &named.names);
    names.iter().map(CompactString::as_str).filter(|name| !name.is_empty()).collect()
}

/// The word of a literal pool that `insn`, lifted as `named`, loads, where
/// the pool lies in `code`, which starts with `insns`. A word of an
/// unlinked object can take a relocation, so it gives none.
fn pool_word(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    insn: &Insn,
    named: &Named,
    context: Option<Context<'_>>,
) -> Option<u64> {
    if context.is_some_and(|context| context.links.unlinked().is_some()) {
        return None;
    }
    let offset = named.lifted.operands.iter().find_map(|operand| match *operand {
        Operand::Memory { base: Some(Reg::ProgramCounter), offset, .. } => {
            Some(offset.unwrap_or(0))
        }
        Operand::Reg(_)
        | Operand::Zero
        | Operand::Const(_)
        | Operand::Shifted { .. }
        | Operand::Memory { .. }
        | Operand::Target(_)
        | Operand::RegisterList(_)
        | Operand::Other => None,
    })?;
    let width = named.lifted.memory?.width?;
    if width != hereticus_il::Width::Bits32 {
        return None;
    }
    let pool = rules_of(insn).pool_address(insn, offset)?;
    let at = usize::try_from(pool.checked_sub(insns.first()?.address)?).ok()?;
    let bytes: [u8; 4] = code.get(at..at + 4)?.try_into().ok()?;
    let word = match arch.data_order() {
        hereticus_il::arch::ByteOrder::Little => u32::from_le_bytes(bytes),
        hereticus_il::arch::ByteOrder::Big => u32::from_be_bytes(bytes),
    };
    Some(word.into())
}

/// The function that the branch `insn` of an unlinked object goes to, as a
/// tail call on a condition does.
fn relocated_branch<'a>(insn: &Insn, context: Option<Context<'a>>) -> Option<&'a str> {
    let end = insn.address + insn.bytes_len as u64;
    context.filter(|_| insn.kind.is_branch())?.links.site_name_in(insn.address, end)
}

/// The branch `line`, with the function `name` as its target.
fn with_target(line: Line, name: &str) -> Line {
    match &line {
        Line::Statements(body) => match body.as_slice() {
            [TreeStatement::Branch { cond, .. }] => {
                let target = callee_tree(name);
                build::one(TreeStatement::Branch { cond: cond.clone(), target })
            }
            _ => line,
        },
        Line::Raw(_) => line,
    }
}

/// The tree of the function `name` that a call or jump goes to, as
/// `strlen` or `sub_1040`.
fn callee_tree(name: &str) -> Expr {
    Expr::Name(name.to_string())
}

/// The MIPS loads of a page from the global offset table: each `lw` whose
/// register an `addiu` or `ori` after it joins the low half to, to form an
/// address, as
///
/// ```text
/// lw    v0, %got(local)(gp)
/// addiu v0, v0, %lo(local)
/// ```
///
/// The slot the `lw` reads moves with the table, but the `addiu` names what
/// the two point at, as the `add` after `adrp` does.
/// `lifts` holds the lift of each instruction, with its names.
fn page_loads(insns: &[Insn], lifts: &[Option<Named>], formed: &[Option<u64>]) -> HashSet<usize> {
    /// How far back the `lw` can be, as a compiler schedules others between.
    const LOOK_BACK: usize = 16;
    insns
        .iter()
        .enumerate()
        .filter(|&(index, insn)| rules_of(insn).joins_page_offset(insn) && formed[index].is_some())
        .filter_map(|(index, _)| {
            // The MIPS16e `addiu v0, 0x10` adds to the register it writes.
            let source = match shown_names(lifts[index].as_ref()).as_slice() {
                [_, source, _] => *source,
                [dest, _] => *dest,
                _ => return None,
            };
            let at = (index.saturating_sub(LOOK_BACK)..index).rev().find(|&at| {
                let earlier = &insns[at];
                earlier.kind.is_call() || shown_names(lifts[at].as_ref()).first() == Some(&source)
            })?;
            let loads = rules_of(&insns[at]).loads_page(&insns[at]);
            (loads && formed[at].is_some()).then_some(at)
        })
        .collect()
}

/// What the relocations of an unlinked object say of the instructions of
/// one function, as the view reads them.
struct Relocated {
    /// The address each instruction forms, as the architecture reads it,
    /// with the address each relocation names at the instruction that
    /// completes it.
    formed: Vec<Option<u64>>,
    /// The instructions that form the upper part of an address a
    /// relocation names, as `lui` and `adrp`.
    high_parts: HashSet<usize>,
    /// The instructions that add the lower half of an address whose upper
    /// half shows it whole, as a MIPS `lw` after `lui`.
    lower_parts: HashSet<usize>,
    /// The x86 instructions whose operand holds the address a relocation
    /// names in one field, as `[4*rdi + table]`, and that address.
    named_fields: Vec<(usize, u64)>,
}

impl Relocated {
    fn of(arch: &dyn Arch, code: &[u8], insns: &[Insn], context: Option<Context<'_>>) -> Self {
        let mut relocated = Self {
            formed: vec![None; insns.len()],
            high_parts: HashSet::new(),
            lower_parts: HashSet::new(),
            named_fields: Vec::new(),
        };
        let Some(context) = context else { return relocated };
        let unlinked = context.links.unlinked();
        let start = insns.first().map_or(0, |insn| insn.address);
        let code: std::borrow::Cow<'_, [u8]> = match unlinked {
            Some(unlinked) => std::borrow::Cow::Owned(with_words(arch, code, start, unlinked)),
            None => std::borrow::Cow::Borrowed(code),
        };
        let mut regions = context.links.regions();
        if unlinked.is_some() {
            regions.insert(0, (start, &code));
        }
        let memory = hereticus_recovery::arch::Memory::new(&regions);
        relocated.formed = arch.formed_addresses(&code, insns, context.space, &memory);
        if let Some(unlinked) = unlinked {
            relocated_addresses(insns, unlinked, &mut relocated);
        }
        relocated
    }
}

/// Each of `insns` lifted, with its names, where the relocations of an
/// unlinked object, as `context` holds them, name what its fields hold.
pub(crate) fn lifts_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<Option<Named>> {
    let mut lifts: Vec<Option<Named>> = insns.iter().map(hereticus_il::arch::lift_named).collect();
    let Some(context) = context.filter(|context| context.links.unlinked().is_some()) else {
        return lifts;
    };
    let relocated = Relocated::of(arch, code, insns, Some(context));
    for &index in &relocated.lower_parts {
        if let Some(named) = lifts[index].as_mut() {
            without_immediate(named);
        }
    }
    for &(index, target) in &relocated.named_fields {
        if let Some(named) = lifts[index].as_mut() {
            with_named_field(named, &Pointed::of(target, context));
        }
    }
    lifts
}

/// `code`, which starts at `start`, with each word that a relocation of an
/// unlinked object fills holding the address it names, as a word of a
/// literal pool does once linked. No instruction changes.
fn with_words(
    arch: &dyn Arch,
    code: &[u8],
    start: u64,
    unlinked: &hereticus_image::unlinked::Unlinked,
) -> Vec<u8> {
    let mut code = code.to_vec();
    for (site, target, width) in unlinked.words() {
        let Some(at) = site.checked_sub(start).and_then(|at| usize::try_from(at).ok()) else {
            continue;
        };
        let width = width.bytes();
        let Some(word) = code.get_mut(at..at + width) else { continue };
        let bytes = target.to_le_bytes();
        match arch.data_order() {
            hereticus_il::arch::ByteOrder::Little => word.copy_from_slice(&bytes[..width]),
            hereticus_il::arch::ByteOrder::Big => {
                word.iter_mut().zip(bytes[..width].iter().rev()).for_each(|(to, &byte)| *to = byte);
            }
        }
    }
    code
}

/// `named`, with the field of its operand that a relocation fills named as
/// what it points at: a memory operand that adds registers, as
/// `[table + 4*rdi]`, or else a constant, as `&"text"`.
fn with_named_field(named: &mut Named, pointed: &Pointed) {
    let mut constant = None;
    for (index, operand) in named.lifted.operands.iter().enumerate() {
        match operand {
            Operand::Memory { base, index: scaled, .. } if base.is_some() || scaled.is_some() => {
                // The displacement is part of the address the relocation
                // names, as the addend of a 32-bit x86 one is.
                let Some(Expr::Memory(address)) = named.trees.get(index) else { return };
                let mut registers = Vec::new();
                terms_of(address, &mut registers);
                registers.retain(|term| term.signed_constant().is_none());
                let symbol = match pointed.as_place() {
                    Expr::Memory(symbol) => *symbol,
                    Expr::Raw(text) => {
                        Expr::Raw(text.trim_start_matches('[').trim_end_matches(']').to_string())
                    }
                    other @ (Expr::Const(_)
                    | Expr::Name(_)
                    | Expr::Register(_)
                    | Expr::Role(..)
                    | Expr::Stack(_)
                    | Expr::AddressOf(_)
                    | Expr::Absolute(_)
                    | Expr::Slot(_)
                    | Expr::Relative(_)
                    | Expr::Load { .. }
                    | Expr::LoadPlace { .. }
                    | Expr::AddressOfMemory(_)
                    | Expr::Unary(..)
                    | Expr::Binary(..)
                    | Expr::Extend { .. }
                    | Expr::Select { .. }
                    | Expr::Choose { .. }
                    | Expr::Flags(..)
                    | Expr::Apply(..)
                    | Expr::Group(_)
                    | Expr::AtWidth { .. }
                    | Expr::Immediate(_)
                    | Expr::Float(_)
                    | Expr::Pair { .. }
                    | Expr::Lane { .. }
                    | Expr::Aligned { .. }
                    | Expr::Object(_)
                    | Expr::LoadList(_)
                    | Expr::SizedMemory { .. }) => other,
                };
                let address = registers
                    .into_iter()
                    .fold(symbol, |sum, term| build::binary(BinaryOp::Add, sum, term));
                named.set_tree(index, Expr::Memory(Box::new(address)));
                return;
            }
            Operand::Const(_) if constant.is_none() => constant = Some(index),
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => {}
        }
    }
    // The constant keeps its value, and shows by its name, which starts
    // with `&` as no number does.
    if let Some(index) = constant {
        named.set_tree(index, pointed.as_value());
    }
}

/// The terms that `address` adds, as `rbx`, `4*rdi` and `0x10` of `rbx +
/// 4*rdi + 0x10`, in order.
fn terms_of(address: &Expr, terms: &mut Vec<Expr>) {
    match address {
        Expr::Binary(BinaryOp::Add, left, right) => {
            terms_of(left, terms);
            terms_of(right, terms);
        }
        term @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => terms.push(term.clone()),
    }
}

/// `named`, with its constant and the offset of its memory operand as 0:
/// the instruction before it that a relocation names shows the whole
/// address, so what this adds is part of that.
fn without_immediate(named: &mut Named) {
    let operands = named.lifted.operands.clone();
    for (index, operand) in operands.iter().enumerate() {
        match operand {
            Operand::Const(_) => {
                named.lifted.operands[index] = Operand::Const(0);
                named.set_tree(index, Expr::Const(Constant::decimal(0)));
            }
            Operand::Memory { base, offset, .. } if offset.is_some() => {
                if let Operand::Memory { offset, .. } = &mut named.lifted.operands[index] {
                    *offset = None;
                }
                if base.is_some()
                    && let Some(Expr::Memory(address)) = named.trees.get(index)
                {
                    let base = build::leftmost(address).clone();
                    named.set_tree(index, Expr::Memory(Box::new(base)));
                }
            }
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => {}
        }
    }
}

/// `relocated`, with the address that each relocation of `unlinked` names
/// at the instruction that completes it, as an AArch64 `add` does after
/// `adrp`, and each instruction that forms only the upper part, as `adrp`
/// does, the lower half of a MIPS pair, or an x86 field, in its set.
fn relocated_addresses(
    insns: &[Insn],
    unlinked: &hereticus_image::unlinked::Unlinked,
    relocated: &mut Relocated,
) {
    let Relocated { formed, high_parts, lower_parts, named_fields } = relocated;
    // A load of a word of a literal pool, as `ldr r3, [pc, #0x14]`, gives
    // the address that a relocation of the word names.
    for (index, insn) in insns.iter().enumerate() {
        let Some(named) = hereticus_il::arch::lift_named(insn) else { continue };
        let pool = named.lifted.operands.iter().find_map(|operand| match *operand {
            Operand::Memory {
                base: Some(Reg::ProgramCounter),
                offset,
                index: None,
                update: hereticus_il::Update::None,
            } if named.lifted.op == Op::Load => {
                rules_of(insn).pool_address(insn, offset.unwrap_or(0))
            }
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => None,
        });
        if let Some(pool) = pool
            && let Some((site, reference)) = unlinked.reference_in(pool, pool + 1)
            && site == pool
            && matches!(reference.part, hereticus_image::unlinked::Part::Word(_))
        {
            formed[index] = Some(reference.target);
        }
    }
    use hereticus_image::unlinked::Part;
    for (index, insn) in insns.iter().enumerate() {
        // A call names its callee by the relocation at it.
        if insn.kind.is_call() {
            continue;
        }
        let end = insn.address + insn.bytes_len as u64;
        let Some((site, reference)) = unlinked.reference_in(insn.address, end) else { continue };
        // An x86 instruction holds the address in one field of an operand
        // that can add registers, as `[4*rdi + table]`, or as a constant
        // it pushes: that field takes the name.
        let in_field = reference.part == Part::Low
            && rules_of(insn).names_field()
            && hereticus_il::arch::lift_named(insn).is_some_and(|named| {
                named.lifted.operands.iter().any(|operand| match operand {
                    Operand::Memory { base, index, .. } => base.is_some() || index.is_some(),
                    Operand::Const(_) => true,
                    Operand::Reg(_)
                    | Operand::Zero
                    | Operand::Shifted { .. }
                    | Operand::Target(_)
                    | Operand::RegisterList(_)
                    | Operand::Other => false,
                })
            });
        if in_field {
            named_fields.push((index, reference.target));
            formed[index] = None;
            continue;
        }
        match reference.part {
            Part::High => {
                high_parts.insert(index);
                formed[index] = None;
            }
            Part::Low => formed[index] = Some(reference.target),
            Part::UpperOfPair => formed[index] = Some(reference.target),
            Part::LowerOfPair => {
                lower_parts.insert(index);
                formed[index] = None;
            }
            Part::FromEnd => formed[index] = Some(reference.target.wrapping_add(end - site)),
            Part::Word(_) => {}
        }
    }
}

/// The line of a call that a name can say better than an address.
///
/// `held` is the callee each register holds before `insn` on every path
/// that reaches it, as [`callees_held`] finds it.
fn named_line(
    arch: &dyn Arch,
    insn: &Insn,
    operands: &[&str],
    context: Option<Context<'_>>,
    held: &HashMap<String, String>,
) -> Option<Line> {
    let statement = match insn.kind {
        hereticus_il::arch::InsnKind::Call { target: Some(target) } => {
            TreeStatement::CallRegisters(callee_tree(&context?.callee_at(arch, target)?))
        }
        // A jump to a function is a tail call.
        hereticus_il::arch::InsnKind::Jump { target: Some(target) } => {
            TreeStatement::Goto(callee_tree(&context?.callee_at(arch, target)?))
        }
        hereticus_il::arch::InsnKind::Call { target: None } => {
            let register = operands.last()?;
            TreeStatement::CallRegisters(callee_tree(held.get(*register)?))
        }
        hereticus_il::arch::InsnKind::Normal
        | hereticus_il::arch::InsnKind::Unknown
        | hereticus_il::arch::InsnKind::Jump { .. }
        | hereticus_il::arch::InsnKind::Branch { .. }
        | hereticus_il::arch::InsnKind::Return => return None,
    };
    Some(build::one(statement))
}

/// What an instruction leaves in the register it writes, for a call
/// through that register later.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Write {
    /// The address of a callee, by its name.
    Callee { register: String, name: String },
    /// Any other value.
    Other { register: String },
    /// No register a call can name.
    Nothing,
}

impl Write {
    /// The write of `insn`, which shows `operands`, points at `address`,
    /// and has the relocation of `relocated` where it is unlinked.
    fn of(
        insn: &Insn,
        operands: &[&str],
        address: &Option<Pointed>,
        relocated: Option<&str>,
    ) -> Self {
        use hereticus_il::arch::InsnKind;
        if matches!(insn.kind, InsnKind::Call { .. } | InsnKind::Jump { .. }) {
            return Self::Nothing;
        }
        let Some(register) = operands.first().map(|first| first.to_string()) else {
            return Self::Nothing;
        };
        // The register a relocated `lui` or `addiu` writes holds the
        // address of the symbol.
        if let Some(name) = relocated {
            return Self::Callee { register, name: name.to_string() };
        }
        match address {
            Some(Pointed::Slot(name)) if rules_of(insn).is_named_load(insn) => {
                Self::Callee { register, name: name.clone() }
            }
            _ => Self::Other { register },
        }
    }

    /// Apply the write to `held`.
    fn apply(&self, held: &mut HashMap<String, String>) {
        match self {
            Self::Callee { register, name } => {
                held.insert(register.clone(), name.clone());
            }
            Self::Other { register } => {
                held.remove(register);
            }
            Self::Nothing => {}
        }
    }
}

/// The callee each register holds before each instruction of `insns`, on
/// every path that reaches it.
fn callees_held(arch: &dyn Arch, insns: &[Insn], writes: &[Write]) -> Vec<HashMap<String, String>> {
    hereticus_il::flow::held_on_every_path(
        insns,
        |insn| arch.delay_slots(insn),
        |index, held| writes[index].apply(held),
    )
}

/// What an address the code forms points at.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pointed {
    /// A text, which it shows in quotes.
    Text(String),
    /// A byte inside a text, past its start, which it shows as `"text"[3]`.
    InText { text: String, offset: u64 },
    /// A slot of the global offset table, by the symbol it holds.
    Slot(String),
    /// A symbol or a data section of an unlinked object, by its name, and
    /// how far into it the address is, as `table + 0x44`.
    Symbol { name: String, offset: u64 },
    /// Anything else, by its address.
    Address(u64),
}

impl Pointed {
    fn of(address: u64, context: Context<'_>) -> Self {
        /// More of a text than a line shows.
        const LONGEST: usize = 40;
        // A slot that a relocation names holds the address of its symbol
        // once loaded. Its bytes in the file can read as a short text, as
        // the `6c 2f 00 00` of a MIPS slot of `lua_settop` reads `"l/"`.
        if let Some(name) = context.links.slot_name(address) {
            return Self::Slot(name.to_string());
        }
        let unlinked = context.links.unlinked();
        let text: Option<(std::borrow::Cow<'_, str>, u64)> =
            match unlinked.and_then(|unlinked| unlinked.text_holding(address)) {
                Some((text, offset)) => Some((text.into(), offset)),
                None => context
                    .links
                    .text_holding(address)
                    .filter(|(text, offset)| context.links.is_sure_text(address - offset, text))
                    .map(|(text, offset)| (text.into(), offset)),
            };
        if text.is_none()
            && let Some((name, offset)) =
                unlinked.and_then(|unlinked| unlinked.name_holding(address))
        {
            return Self::Symbol { name: name.to_string(), offset };
        }
        if let Some((text, offset)) = text {
            let mut shown: String = text.chars().take(LONGEST).collect();
            if text.len() > LONGEST {
                shown.push_str("...");
            }
            // The level of a message of the Linux kernel reads as C writes
            // it, as `\x01` and `3`.
            let text = shown.escape_debug().to_string().replace("\\u{1}", "\\x01");
            return match offset {
                0 => Self::Text(text),
                offset => Self::InText { text, offset },
            };
        }
        Self::Address(address)
    }

    /// As a value an instruction forms: `&"text"` or `@name`.
    fn as_value(&self) -> Expr {
        match self {
            Self::Text(text) => Expr::AddressOf(Symbol::Text(text.clone())),
            Self::InText { text, offset } => {
                Expr::AddressOf(Symbol::TextAt { text: text.clone(), offset: *offset })
            }
            Self::Slot(name) => Expr::AddressOf(Symbol::Named(format!("@{name}"))),
            Self::Symbol { name, offset: 0 } => Expr::AddressOf(Symbol::Named(name.clone())),
            Self::Symbol { name, offset } => build::binary(
                BinaryOp::Add,
                Expr::AddressOf(Symbol::Named(name.clone())),
                hereticus_il::constant_tree(*offset),
            ),
            Self::Address(address) => Expr::Absolute(Constant::hex(*address)),
        }
    }

    /// As a place an instruction reads or writes: `[@name]`, or `["text"]`.
    fn as_place(&self) -> Expr {
        let memory = |address| Expr::Memory(Box::new(address));
        match self {
            Self::Text(text) => memory(Expr::Object(Symbol::Text(text.clone()))),
            Self::InText { text, offset } => {
                memory(Expr::Object(Symbol::TextAt { text: text.clone(), offset: *offset }))
            }
            Self::Slot(name) => memory(Expr::Slot(name.clone())),
            Self::Symbol { name, offset: 0 } => memory(Expr::Name(name.clone())),
            Self::Symbol { name, offset } => memory(build::binary(
                BinaryOp::Add,
                Expr::Name(name.clone()),
                hereticus_il::constant_tree(*offset),
            )),
            Self::Address(address) => memory(Expr::Absolute(Constant::hex(*address))),
        }
    }
}

/// The branches and jumps that go to each of `insns`, by index.
fn branches_to(insns: &[Insn]) -> Vec<Vec<usize>> {
    use hereticus_il::arch::InsnKind;
    let index_at: HashMap<u64, usize> =
        insns.iter().enumerate().map(|(index, insn)| (insn.address, index)).collect();
    let mut sources = vec![Vec::new(); insns.len()];
    for (from, insn) in insns.iter().enumerate() {
        if let InsnKind::Branch { target: Some(target) } | InsnKind::Jump { target: Some(target) } =
            insn.kind
            && let Some(&to) = index_at.get(&target)
        {
            sources[to].push(from);
        }
    }
    sources
}

/// What the last compare compared, for the branches that follow it.
#[derive(Clone, Debug, PartialEq)]
struct Compared {
    left: Expr,
    right: Expr,
    kind: CompareKind,
    /// The registers that `left` and `right` name. A write of one between
    /// the compare and its branch makes the names false, though the flags
    /// stay.
    reads: RegSet,
    /// Whether the compare reads memory, which a store can change.
    loads: bool,
    /// The field of the flags that the compare writes, as `cr7` of the
    /// PowerPC `cmpwi cr7, r3, 0`.
    field: FlagsField,
}

/// The last compare that wrote each field of the flags, where a branch can
/// still name it. Only PowerPC has more than the first field. A pass keeps
/// one of these for each instruction, so they share the compares.
#[derive(Clone, Debug, Default, PartialEq)]
struct Compares([Option<Rc<Compared>>; FlagsField::COUNT]);

impl Compares {
    /// The compare that wrote `field`.
    fn of(&self, field: FlagsField) -> Option<&Compared> {
        self.0[field.index()].as_deref()
    }

    /// Keep `compared` as the last compare of its field.
    fn set(&mut self, compared: Compared) {
        let index = compared.field.index();
        self.0[index] = Some(Rc::new(compared));
    }

    /// Forget the compare of `field`, whose flags no compare names now.
    fn forget(&mut self, field: FlagsField) {
        self.0[field.index()] = None;
    }

    /// Forget each compare, as after a write of all the flags.
    fn forget_all(&mut self) {
        *self = Self::default();
    }

    /// Forget each compare whose values `lifted` changes.
    fn forget_changed_by(&mut self, insn: &Insn, lifted: Option<&Lifted>) {
        for slot in &mut self.0 {
            if slot.as_ref().is_some_and(|compared| compared.is_changed_by(insn, lifted)) {
                *slot = None;
            }
        }
    }

    /// The compares that each of `all` holds the same, field by field, as
    /// where branches from several places meet.
    fn shared<'a, All: Iterator<Item = &'a Self>>(mut all: All) -> Self {
        let Some(first) = all.next() else { return Self::default() };
        let mut shared = first.clone();
        for other in all {
            for (slot, theirs) in shared.0.iter_mut().zip(&other.0) {
                if slot != theirs {
                    *slot = None;
                }
            }
        }
        shared
    }
}

impl Compared {
    /// Whether `lifted` changes a value that the compare names.
    fn is_changed_by(&self, insn: &Insn, lifted: Option<&Lifted>) -> bool {
        let Some(lifted) = lifted else { return true };
        let stores = lifted.memory.is_some_and(|access| match access.kind {
            AccessKind::Store | AccessKind::LoadStore => true,
            AccessKind::Load => false,
        });
        insn.kind.is_call()
            || !lifted.writes.intersection(self.reads).is_empty()
            || (self.loads && stores)
    }
}

/// Which condition on the flags reads a carry out of a sum: the order of
/// unsigned values that a compare would leave with the carry flag set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CarryFlag {
    /// x86 sets the carry flag where a compare finds `left < right`, the
    /// borrow of the subtract.
    SetBelow,
    /// A32, T32 and AArch64 set it where a compare finds `left >= right`:
    /// a subtract sets it where it does not borrow.
    SetAtOrAbove,
}

impl CarryFlag {
    /// The condition that tests that the carry flag is set.
    fn set(self) -> Cond {
        match self {
            Self::SetBelow => Cond::UnsignedLess,
            Self::SetAtOrAbove => Cond::UnsignedGreaterOrEqual,
        }
    }
}

/// What the flags of an operation that writes them say of its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultFlags {
    /// The flags that an add or a subtract leaves, with its carry and its
    /// overflow, as on x86, A32 and AArch64.
    OfOperation,
    /// The result compared with zero as a signed value, whatever made it,
    /// as a record form of PowerPC, as `mr.` or `add.`, sets `cr0`.
    ComparedWithZero,
}

/// What made the result whose flags a branch tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultOf {
    /// An add, whose carry says that the sum of unsigned values overflowed.
    Sum(CarryFlag),
    /// A subtract, whose carry says that it borrowed.
    Difference,
    /// Another operation, whose flags say only whether the result is zero
    /// and whether it is negative.
    Other,
    /// Any operation whose flags compare its result with zero as a signed
    /// value: see [`ResultFlags::ComparedWithZero`].
    ComparedWithZero,
}

/// How a compare combined its two values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompareKind {
    Subtract,
    /// An order of unsigned values, as the PowerPC `cmplw` writes it: see
    /// [`Comparison::Unsigned`].
    Unsigned,
    Add,
    And,
    /// The flags of the result of an operation, as `subs x0, x0, #1` or
    /// the x86 `sub` leaves them, held in `left`. They tell whether the
    /// result is zero and whether it is negative, and for an add or a
    /// subtract whether it carried and overflowed: the values before the
    /// operation are gone.
    Result(ResultOf),
}

/// What the flags hold after `lifted`, where it writes them and is no
/// compare: the result of an `add`, `sub`, `and`, `or`, `xor`, or of a
/// shift by a constant that is not 0, that runs always, or else nothing a
/// branch can name. A shift by a register can shift by 0 and keep the
/// flags, and a rotate of x86 writes only the carry.
///
/// A compare sets `last_compare` where its statement is made.
fn forget_overwritten_flags(
    insn: &Insn,
    lifted: &Lifted,
    shown: &[&Expr],
    last_compare: &mut Compares,
) {
    if !lifted.writes.contains(Reg::Flags) || lifted.op == Op::Compare {
        return;
    }
    let rules = rules_of(insn);
    // The PowerPC `cror` and its kind write one bit of a field, and compare
    // nothing.
    if let Some(Expr::Name(dest)) = shown.first()
        && SelectCond::bit_named(dest).is_some()
    {
        last_compare.forget(rules.flags_field(insn));
        return;
    }
    // A compare of floats, a record form of a vector compare, and a move of
    // fields of the condition register leave no result to compare.
    if matches!(lifted.op, Op::Float | Op::Vector) && !lifted.operands.is_empty() {
        last_compare.forget(rules.flags_field(insn));
        return;
    }
    if matches!(lifted.op, Op::Move | Op::Vector)
        && !matches!(lifted.operands.first(), Some(Operand::Reg(_)))
    {
        last_compare.forget_all();
        return;
    }
    let keeps_carry = || rules.keeps_carry(insn);
    let carry = rules.carry_flag();
    let shifts_by_constant = matches!(lifted.operands.last(), Some(Operand::Const(1..)));
    let result_of = match (rules.result_flags(), lifted.op) {
        (ResultFlags::ComparedWithZero, _) => Some(ResultOf::ComparedWithZero),
        (ResultFlags::OfOperation, op) => {
            result_of_operation(op, keeps_carry, carry, shifts_by_constant)
        }
    };
    let runs_always = rules.condition(insn, Some(lifted.op)).is_none();
    match (result_of.filter(|_| runs_always), shown.first()) {
        (Some(result_of), Some(dest)) => last_compare.set(Compared {
            left: (*dest).clone(),
            right: Expr::Const(Constant::decimal(0)),
            kind: CompareKind::Result(result_of),
            reads: lifted.writes.difference(RegSet::from_iter([Reg::Flags])),
            loads: lifted.memory.is_some(),
            field: rules.flags_field(insn),
        }),
        // The IL does not say which field such a write changes.
        _ => last_compare.forget_all(),
    }
}

/// What the flags that `op` writes say of its result, where it is an add,
/// a subtract, a logical operation, or a shift by a constant that is not
/// 0, as [`forget_overwritten_flags`] reads them.
fn result_of_operation<KeepsCarry: Fn() -> bool>(
    op: Op,
    keeps_carry: KeepsCarry,
    carry: CarryFlag,
    shifts_by_constant: bool,
) -> Option<ResultOf> {
    match op {
        Op::Add if !keeps_carry() => Some(ResultOf::Sum(carry)),
        Op::Subtract if !keeps_carry() => Some(ResultOf::Difference),
        Op::Add | Op::Subtract | Op::And | Op::Or | Op::Xor => Some(ResultOf::Other),
        Op::ShiftLeft | Op::ShiftRight | Op::ShiftRightArithmetic if shifts_by_constant => {
            Some(ResultOf::Other)
        }
        Op::Move
        | Op::Address
        | Op::Multiply
        | Op::MultiplyAdd
        | Op::Divide
        | Op::AndNot
        | Op::OrNot
        | Op::Not
        | Op::Negate
        | Op::ShiftLeft
        | Op::ShiftRight
        | Op::ShiftRightArithmetic
        | Op::Rotate
        | Op::Extend
        | Op::BitField
        | Op::Bits
        | Op::Select
        | Op::Load
        | Op::Store
        | Op::Atomic
        | Op::Compare
        | Op::Branch
        | Op::Jump
        | Op::Call
        | Op::Return
        | Op::FloatAdd
        | Op::FloatSubtract
        | Op::FloatMultiply
        | Op::FloatMultiplyAdd
        | Op::FloatDivide
        | Op::FloatSign
        | Op::FloatSquareRoot
        | Op::FloatConvert
        | Op::FloatRoundDown
        | Op::FloatRoundUp
        | Op::FloatRoundNearest
        | Op::FloatRoundTowardZero
        | Op::FloatMinMax
        | Op::Float
        | Op::Vector
        | Op::System
        | Op::Other
        | Op::AddCarry
        | Op::SubtractBorrow
        | Op::MultiplyPart => None,
    }
}

/// The size of `value` where it is a negative number as [`constant_text`]
/// names one, or one of 32 bits held in 64: `-0x20000` is `0x20000`.
fn negative_magnitude(value: u64) -> Option<u64> {
    let signed = value as i64;
    if (-0x8000_0000..0).contains(&signed) {
        return Some(signed.unsigned_abs());
    }
    (0xffff_0000..=0xffff_ffff).contains(&value).then(|| 0x1_0000_0000 - value)
}

/// The negative of the operand `value`, as `-1`, `1` for `-1`, and
/// `-(r1 lsl 2)`.
fn negated(value: &Expr) -> Expr {
    match value {
        Expr::Unary(UnaryOp::Negate, positive) => (**positive).clone(),
        value if value.to_string().contains(' ') => {
            Expr::Unary(UnaryOp::Negate, Box::new(build::group(value.clone())))
        }
        value @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => Expr::Unary(UnaryOp::Negate, Box::new(value.clone())),
    }
}

/// The relation a condition tests.
fn relation(cond: Cond) -> Option<Relation> {
    Some(match cond {
        Cond::Equal => Relation::Equal,
        Cond::NotEqual => Relation::NotEqual,
        Cond::UnsignedGreaterOrEqual => Relation::UnsignedGreaterOrEqual,
        Cond::UnsignedLess => Relation::UnsignedLess,
        Cond::UnsignedGreater => Relation::UnsignedGreater,
        Cond::UnsignedLessOrEqual => Relation::UnsignedLessOrEqual,
        Cond::SignedGreaterOrEqual => Relation::GreaterOrEqual,
        Cond::SignedLess => Relation::Less,
        Cond::SignedGreater => Relation::Greater,
        Cond::SignedLessOrEqual => Relation::LessOrEqual,
        Cond::Negative
        | Cond::NotNegative
        | Cond::Overflow
        | Cond::NoOverflow
        | Cond::Always
        | Cond::BitsClear
        | Cond::BitsSet => return None,
    })
}

/// The test of a condition on what a compare compared.
fn condition_tree(field: FlagsField, cond: Cond, compared: Option<&Compared>) -> Expr {
    let Some(compared) = compared else { return Expr::Flags(field, cond) };
    let (left, right) = (&compared.left, &compared.right);
    let zero = || Expr::Const(Constant::decimal(0));
    let test =
        |relation, left: Expr, right: Expr| build::binary(BinaryOp::Compare(relation), left, right);
    let masked = || build::group(build::binary(BinaryOp::And, left.clone(), right.clone()));
    let difference = || build::binary(BinaryOp::Subtract, left.clone(), right.clone());
    let word = |name: &str| Expr::Name(name.to_string());
    let not = |name: &str| Expr::Unary(UnaryOp::LogicalNot, Box::new(word(name)));
    match (compared.kind, cond) {
        (CompareKind::And, Cond::Equal | Cond::BitsClear) => {
            test(Relation::Equal, masked(), zero())
        }
        (CompareKind::And, Cond::NotEqual | Cond::BitsSet) => {
            test(Relation::NotEqual, masked(), zero())
        }
        (CompareKind::Subtract, Cond::Negative) => test(Relation::Less, difference(), zero()),
        (CompareKind::Subtract, Cond::NotNegative) => {
            test(Relation::GreaterOrEqual, difference(), zero())
        }
        (CompareKind::Subtract, cond) => match relation(cond) {
            Some(relation) => test(relation, left.clone(), right.clone()),
            None => Expr::Flags(field, cond),
        },
        (CompareKind::Unsigned, cond) => match relation(cond.unsigned()) {
            Some(relation) => test(relation, left.clone(), right.clone()),
            None => Expr::Flags(field, cond),
        },
        (CompareKind::Add, cond) => match relation(cond) {
            Some(relation) => {
                let negative = Expr::Unary(UnaryOp::Negate, Box::new(right.clone()));
                test(relation, left.clone(), negative)
            }
            None => Expr::Flags(field, cond),
        },
        (CompareKind::And, cond) => Expr::Flags(field, cond),
        (CompareKind::Result(_), Cond::Equal) => test(Relation::Equal, left.clone(), zero()),
        (CompareKind::Result(_), Cond::NotEqual) => test(Relation::NotEqual, left.clone(), zero()),
        (CompareKind::Result(_), Cond::Negative) => test(Relation::Less, left.clone(), zero()),
        (CompareKind::Result(ResultOf::ComparedWithZero), Cond::SignedLess) => {
            test(Relation::Less, left.clone(), zero())
        }
        (CompareKind::Result(ResultOf::ComparedWithZero), Cond::SignedLessOrEqual) => {
            test(Relation::LessOrEqual, left.clone(), zero())
        }
        (CompareKind::Result(ResultOf::ComparedWithZero), Cond::SignedGreater) => {
            test(Relation::Greater, left.clone(), zero())
        }
        (CompareKind::Result(ResultOf::ComparedWithZero), Cond::SignedGreaterOrEqual) => {
            test(Relation::GreaterOrEqual, left.clone(), zero())
        }
        (CompareKind::Result(_), Cond::NotNegative) => {
            test(Relation::GreaterOrEqual, left.clone(), zero())
        }
        (
            CompareKind::Result(ResultOf::Sum(_) | ResultOf::Difference),
            Cond::Overflow | Cond::NoOverflow,
        ) => match cond == Cond::Overflow {
            true => word("overflow"),
            false => not("overflow"),
        },
        (
            CompareKind::Result(ResultOf::Sum(carry)),
            Cond::UnsignedLess | Cond::UnsignedGreaterOrEqual,
        ) => match cond == carry.set() {
            true => word("carry"),
            false => not("carry"),
        },
        // A compare finds `left < right`, unsigned, where the subtract
        // borrows, on every architecture.
        (CompareKind::Result(ResultOf::Difference), Cond::UnsignedLess) => word("borrow"),
        (CompareKind::Result(ResultOf::Difference), Cond::UnsignedGreaterOrEqual) => not("borrow"),
        (CompareKind::Result(_), cond) => Expr::Flags(field, cond),
    }
}

/// Report whether an operand reads as zero.
fn is_zero(operand: &Operand) -> bool {
    match operand {
        Operand::Zero | Operand::Const(0) => true,
        Operand::Reg(_)
        | Operand::Const(_)
        | Operand::Shifted { .. }
        | Operand::Memory { .. }
        | Operand::Target(_)
        | Operand::RegisterList(_)
        | Operand::Other => false,
    }
}

/// The width a memory access names, as `.32`.
fn width_text(lifted: &Lifted) -> String {
    lifted
        .memory
        .and_then(|memory| memory.width)
        .map(|width| format!(".{}", width.bits()))
        .unwrap_or_default()
}

/// Whether `tree` stands for an operand that the instruction leaves out,
/// which prints as nothing.
fn is_left_out(tree: &Expr) -> bool {
    matches!(tree, Expr::Raw(text) if text.is_empty())
}

/// The tree of an operand that the instruction leaves out.
fn left_out() -> Expr {
    Expr::Raw(String::new())
}

/// The trees of the operands that the instruction lifted as `named` shows.
fn shown_trees(named: Option<&Named>) -> Vec<&Expr> {
    let trees = named.map_or(&[][..], |named| &named.trees);
    trees.iter().filter(|tree| !is_left_out(tree)).collect()
}

/// Whether `tree` prints as a memory operand, as `[x1 + 0x10]`: a place
/// the tree holds, or one it holds only as text, as `["text"]`.
fn is_memory(tree: &Expr) -> bool {
    match tree {
        Expr::Memory(_) => true,
        Expr::Raw(text) => text.starts_with('['),
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. } => false,
    }
}

/// Whether `tree` prints with `&` first, as the address of a symbol that a
/// relocation names does, as `&table + 0x10`.
fn is_address_of(tree: &Expr) -> bool {
    match tree {
        Expr::AddressOf(_) | Expr::AddressOfMemory(_) => true,
        Expr::Binary(_, left, _) => is_address_of(left),
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::Unary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => false,
    }
}

/// The value that a load of `width` from the memory operand `operand`
/// gives, as `load.32 [x1]`, or `operand` where it is no memory operand.
fn loaded(width: hereticus_il::Width, operand: &Expr) -> Expr {
    match operand {
        Expr::Memory(address) => {
            Expr::Load { width, signed: Signedness::Unsigned, address: address.clone() }
        }
        Expr::Raw(text) if text.starts_with('[') => {
            Expr::Raw(format!("load.{} {text}", width.bits()))
        }
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => operand.clone(),
    }
}

/// The trees of each lifted operand: its tree from the lift. An operand
/// that the instruction leaves out reads as what it holds: zero, or the
/// register it repeats, as the `x1` that `cinc x0, x1, ne` names once for
/// two operands. `None` where the trees do not match the operands.
fn operand_trees(lifted: &[Operand], trees: &[Expr]) -> Option<Vec<Expr>> {
    if lifted.len() != trees.len() {
        return None;
    }
    let paired = lifted.iter().zip(trees).map(|(operand, tree)| {
        if !is_left_out(tree) {
            return tree.clone();
        }
        let repeated = lifted
            .iter()
            .zip(trees)
            .find(|(other, other_tree)| *other == operand && !is_left_out(other_tree))
            .map(|(_, other_tree)| other_tree.clone());
        match (operand, repeated) {
            (Operand::Zero | Operand::Const(0), _) => Expr::Const(Constant::decimal(0)),
            (_, tree) => tree.unwrap_or_else(left_out),
        }
    });
    Some(paired.collect())
}

/// Whether a constant is part of an address that moves with the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Position {
    Moves,
    Fixed,
}

/// The statement of one instruction, or `None` where the IL does not name
/// it well enough to show.
fn statement(
    insn: &Insn,
    named: &Named,
    address: Option<Pointed>,
    position: Position,
    last_compare: &mut Compares,
) -> Option<Line> {
    // A constant that is part of an address shows as one, as `@0x20000`.
    let constant = |value: u64| {
        // A mask reads in plain hex: `& 0xffffffff` keeps the low half of a
        // 64-bit register, which `& -0x1` does not say.
        let bitwise = match named.lifted.op {
            Op::And | Op::Or | Op::Xor | Op::AndNot | Op::OrNot => true,
            Op::Move
            | Op::Address
            | Op::Add
            | Op::Subtract
            | Op::Multiply
            | Op::MultiplyAdd
            | Op::Divide
            | Op::Not
            | Op::Negate
            | Op::ShiftLeft
            | Op::ShiftRight
            | Op::ShiftRightArithmetic
            | Op::Rotate
            | Op::Extend
            | Op::BitField
            | Op::Bits
            | Op::Select
            | Op::Load
            | Op::Store
            | Op::Atomic
            | Op::Branch
            | Op::Jump
            | Op::Call
            | Op::Return
            | Op::FloatAdd
            | Op::FloatSubtract
            | Op::FloatMultiply
            | Op::FloatMultiplyAdd
            | Op::FloatDivide
            | Op::FloatSign
            | Op::FloatSquareRoot
            | Op::FloatConvert
            | Op::FloatRoundDown
            | Op::FloatRoundUp
            | Op::FloatRoundNearest
            | Op::FloatRoundTowardZero
            | Op::FloatMinMax
            | Op::Float
            | Op::Vector
            | Op::System
            | Op::Other
            | Op::AddCarry
            | Op::SubtractBorrow
            | Op::MultiplyPart => false,
            // `tst` reads a mask, and `cmp` a number.
            Op::Compare => matches!(
                named.lifted.test,
                Some(Test::Compare { comparison: Comparison::And { .. }, .. })
            ),
        };
        let is_mask = bitwise && (0x8000_0000..=0xffff_ffff).contains(&value);
        match (position, is_mask) {
            (Position::Moves, _) => Expr::Absolute(Constant::hex(value)),
            (Position::Fixed, true) => Expr::Const(Constant::hex(value)),
            (Position::Fixed, false) => hereticus_il::constant_tree(value),
        }
    };
    let lifted = &named.lifted;
    // One tree for each lifted operand; an operand the instruction shows no
    // name for prints as nothing.
    let lift_trees: &[Expr] = &named.trees;
    // The operands as the instruction shows them.
    let tokens: Vec<&Expr> = lift_trees.iter().filter(|tree| !is_left_out(tree)).collect();
    let target = tokens
        .iter()
        .rev()
        .find(|token| match token {
            Expr::Relative(_) => true,
            Expr::Const(_)
            | Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => false,
        })
        .copied();
    // A call or jump through a register names it last, as `blr x1` and the
    // MIPS16e `jalr ra, v0` do.
    match lifted.op {
        Op::Return => {
            // `beqlr` of PowerPC tests a field of the flags. `bdnzlr` counts
            // too, so it reads as the decoder prints it.
            return match (lifted.test, insn.kind) {
                (Some(Test::OnFlags(cond)), _) => {
                    let field = rules_of(insn).flags_field(insn);
                    let cond = condition_tree(field, cond, last_compare.of(field));
                    Some(build::one(TreeStatement::ReturnIf(cond)))
                }
                // The view adds the condition of A32, as `ne` of `bxne lr`.
                (_, hereticus_il::arch::InsnKind::Branch { .. })
                    if rules_of(insn).condition(insn, None).is_none() =>
                {
                    None
                }
                _ => Some(build::one(TreeStatement::Return)),
            };
        }
        Op::Load | Op::Store => {
            if let Some(line) = rules_of(insn).list_statement(insn, &tokens, lifted) {
                return Some(build::text_if_raw(line));
            }
        }
        Op::Call => {
            let callee = target.or(tokens.last().copied())?.clone();
            return Some(build::one(TreeStatement::CallRegisters(callee)));
        }
        // `brk` traps, and ends the code as a jump does, but goes nowhere it
        // names.
        Op::Jump if rules_of(insn).traps(insn) => return None,
        Op::Jump => {
            let target = target.or(tokens.last().copied())?.clone();
            return Some(build::one(TreeStatement::Goto(target)));
        }
        Op::Move
        | Op::Address
        | Op::Add
        | Op::Subtract
        | Op::Multiply
        | Op::MultiplyAdd
        | Op::Divide
        | Op::And
        | Op::Or
        | Op::Xor
        | Op::AndNot
        | Op::OrNot
        | Op::Not
        | Op::Negate
        | Op::ShiftLeft
        | Op::ShiftRight
        | Op::ShiftRightArithmetic
        | Op::Rotate
        | Op::Extend
        | Op::BitField
        | Op::Bits
        | Op::Select
        | Op::Atomic
        | Op::Compare
        | Op::Branch
        | Op::FloatAdd
        | Op::FloatSubtract
        | Op::FloatMultiply
        | Op::FloatMultiplyAdd
        | Op::FloatDivide
        | Op::FloatSign
        | Op::FloatSquareRoot
        | Op::FloatConvert
        | Op::FloatRoundDown
        | Op::FloatRoundUp
        | Op::FloatRoundNearest
        | Op::FloatRoundTowardZero
        | Op::FloatMinMax
        | Op::Float
        | Op::Vector
        | Op::System
        | Op::Other
        | Op::AddCarry
        | Op::SubtractBorrow
        | Op::MultiplyPart => {}
    }
    if let Some(line) = rules_of(insn).operand_statement(insn, &tokens, last_compare) {
        return Some(build::text_if_raw(line));
    }
    // `lsl` and `lsr` of AArch64 are aliases of a field move, which the IL
    // holds with the two field bounds; the printed amount is the shift.
    let shift = match lifted.op {
        Op::ShiftLeft => Some(Shift::Left),
        Op::ShiftRight => Some(Shift::Right),
        Op::ShiftRightArithmetic => Some(Shift::RightArithmetic),
        Op::Move
        | Op::Address
        | Op::Add
        | Op::Subtract
        | Op::Multiply
        | Op::MultiplyAdd
        | Op::Divide
        | Op::And
        | Op::Or
        | Op::Xor
        | Op::AndNot
        | Op::OrNot
        | Op::Not
        | Op::Negate
        | Op::Rotate
        | Op::Extend
        | Op::BitField
        | Op::Bits
        | Op::Select
        | Op::Load
        | Op::Store
        | Op::Atomic
        | Op::Compare
        | Op::Branch
        | Op::Jump
        | Op::Call
        | Op::Return
        | Op::FloatAdd
        | Op::FloatSubtract
        | Op::FloatMultiply
        | Op::FloatMultiplyAdd
        | Op::FloatDivide
        | Op::FloatSign
        | Op::FloatSquareRoot
        | Op::FloatConvert
        | Op::FloatRoundDown
        | Op::FloatRoundUp
        | Op::FloatRoundNearest
        | Op::FloatRoundTowardZero
        | Op::FloatMinMax
        | Op::Float
        | Op::Vector
        | Op::System
        | Op::Other
        | Op::AddCarry
        | Op::SubtractBorrow
        | Op::MultiplyPart => None,
    };
    if let (Some(shift), [dest, source, amount], 4) =
        (shift, tokens.as_slice(), lifted.operands.len())
    {
        let op = BinaryOp::Shift(shift, ShiftSpelling::Operator);
        let value = build::binary(op, (*source).clone(), (*amount).clone().without_mark());
        return Some(build::one(build::assign(dest, value)));
    }
    // What the IL names but has no operator for reads as a function of its
    // sources, named and spelled as the code prints them: `x1 = sxtw(w1)`.
    // Many are aliases, whose IL operands do not pair with the printed ones.
    let functional = matches!(
        lifted.op,
        Op::Extend
            | Op::BitField
            | Op::Bits
            | Op::FloatConvert
            | Op::FloatRoundDown
            | Op::FloatRoundUp
            | Op::FloatRoundNearest
            | Op::FloatRoundTowardZero
            | Op::FloatSign
            | Op::FloatSquareRoot
            | Op::FloatMinMax
            | Op::FloatMultiplyAdd
            | Op::MultiplyPart
    ) && !rules_of(insn).sets_upper_half(insn);
    // A result of two registers, as `umull r0, r1, r2, r3` gives, reads as
    // the instruction: a function gives one.
    let one_result = lifted.writes.difference(RegSet::from_iter([Reg::Flags])).len() <= 1;
    if functional
        && one_result
        && !lifted.writes.is_empty()
        && let Some((dest, sources)) = tokens.split_first()
        && !sources.is_empty()
    {
        // Without the size: `vsqrt` of `vsqrt.f64`. The condition of an A32
        // instruction shows before it, so `clzeq` reads as `clz`.
        let printed_name = hereticus_il::arch::printed_name(insn).to_string();
        let rules = rules_of(insn);
        let printed_name = match rules.condition(insn, None) {
            Some(_) => rules.without_condition(&printed_name).to_string(),
            None => printed_name,
        };
        let name = printed_name.split('.').next().unwrap_or(&printed_name);
        // A source in memory, as in `cvttsd2si rax, qword ptr [rax]`, is a
        // load of the width of the access.
        let strip = |source: &&Expr| match lifted.memory.and_then(|access| access.width) {
            Some(width) => loaded(width, source),
            None => (*source).clone().without_mark(),
        };
        let apply = |arguments| Expr::Apply(Box::new(Expr::Name(name.to_string())), arguments);
        // An operation that writes only the flags, as `bt rdx, rcx`, reads
        // each operand it names.
        if lifted.writes.iter().all(|reg| reg == Reg::Flags) {
            let operands: Vec<Expr> = tokens.iter().map(strip).collect();
            return Some(build::one(build::assign_named("flags", apply(operands))));
        }
        let mut sources: Vec<Expr> = sources.iter().map(strip).collect();
        // An insert or an accumulate, such as `bfi` and `vmla.f64`, also reads
        // its destination. This is true for an insert whose source is the same
        // register, as `rldimi r4, r4, 0x20, 0`. `fcvt d0, s0` reads its
        // source, which the IL gives the same name.
        let reads_dest = match lifted.operands.split_first() {
            Some((Operand::Reg(reg), rest)) => {
                // `cvttsd2si rax, [rax]` reads `rax` as the base alone.
                let names = |operand: &Operand| match operand {
                    Operand::Memory { base, index, .. } => {
                        *base == Some(*reg) || index.is_some_and(|(index, _)| index == *reg)
                    }
                    operand @ (Operand::Reg(_)
                    | Operand::Zero
                    | Operand::Const(_)
                    | Operand::Shifted { .. }
                    | Operand::Target(_)
                    | Operand::RegisterList(_)
                    | Operand::Other) => *operand == Operand::Reg(*reg),
                };
                lifted.reads.contains(*reg) && (rules.inserts(insn) || !rest.iter().any(names))
            }
            _ => false,
        };
        if reads_dest {
            sources.insert(0, (*dest).clone());
        }
        return Some(build::one(build::assign(dest, apply(sources))));
    }
    let paired = operand_trees(&lifted.operands, lift_trees)?;
    // A post-index access writes its base after it, as `ldp x29, x30, [sp],
    // #0x20` does.
    let mut after: Option<TreeStatement> = None;
    let post_index = lifted.operands.iter().zip(lift_trees).find_map(|(operand, tree)| {
        matches!(operand, Operand::Memory { update: hereticus_il::Update::After, .. })
            .then_some(tree)
    });
    if let Some((Expr::Memory(base), amount)) = post_index.zip(named.write_back.as_ref()) {
        let value = build::binary(BinaryOp::Add, (**base).clone(), amount.clone());
        after = Some(build::assign(base, value));
    }
    // A pre-index access, as `ldr x0, [x1, #8]!` and the PowerPC `lwzu`,
    // writes the address it reads back to its base.
    let pre_index = lifted.operands.iter().zip(lift_trees).find_map(|(operand, tree)| {
        let moves = |offset: &Option<i64>, index: &Option<(Reg, u8)>| {
            offset.is_some_and(|offset| offset != 0) || index.is_some()
        };
        match operand {
            Operand::Memory {
                base: Some(_),
                offset,
                index,
                update: hereticus_il::Update::Before,
            } if moves(offset, index) => Some(tree),
            Operand::Reg(_)
            | Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => None,
        }
    });
    if let Some(Expr::Memory(address)) = pre_index
        && let Expr::Binary(..) = address.as_ref()
    {
        after = Some(build::assign(build::leftmost(address), (**address).clone()));
    }

    // The idioms `canonical` reads plainly rewrite the operands, so their
    // registers are named by what each was paired with.
    let names: HashMap<Reg, &Expr> = lifted
        .operands
        .iter()
        .zip(&paired)
        .filter_map(|(operand, tree)| match operand {
            Operand::Reg(reg) => Some((*reg, tree)),
            Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => None,
        })
        .collect();
    let memory = tokens.iter().copied().find(|token| {
        let text = token.to_string();
        text.starts_with('[') || text.contains('(')
    });
    let canonical = lifted.clone().canonical();
    let operands: Vec<Expr> = if canonical.operands == lifted.operands {
        lifted
            .operands
            .iter()
            .zip(paired)
            .map(|(operand, tree)| match operand {
                // A relocation names what the constant points at.
                Operand::Const(_) if is_address_of(&tree) => tree,
                Operand::Const(value) => constant(*value),
                Operand::Reg(_)
                | Operand::Zero
                | Operand::Shifted { .. }
                | Operand::Memory { .. }
                | Operand::Target(_)
                | Operand::RegisterList(_)
                | Operand::Other => tree,
            })
            .collect()
    } else {
        let tree = |operand: &Operand| -> Option<Expr> {
            Some(match operand {
                Operand::Reg(Reg::ProgramCounter) => return None,
                Operand::Reg(reg) | Operand::Shifted { reg, .. } => (*names.get(reg)?).clone(),
                Operand::Zero => Expr::Const(Constant::decimal(0)),
                Operand::Const(value) => constant(*value),
                Operand::Memory { .. } => memory?.clone(),
                Operand::Target(_) => target?.clone(),
                Operand::RegisterList(_) | Operand::Other => return None,
            })
        };
        canonical.operands.iter().map(tree).collect::<Option<_>>()?
    };
    // An operation on a place the code names, as `add esi, [rip + x]`,
    // reads the place there: it forms no address of its own.
    let reads_place = canonical.memory.is_some()
        && !matches!(canonical.op, Op::Load | Op::Store | Op::Atomic | Op::Address);
    // `token`, or the place that its address names.
    let place = address.as_ref().filter(|_| reads_place).map(Pointed::as_place);
    let placed = |token: &Expr| match &place {
        Some(place) if is_memory(token) => place.clone(),
        _ => token.clone(),
    };
    let (operands, address) = match (&address, reads_place) {
        (Some(pointed), true) => {
            let place = pointed.as_place();
            let named = operands
                .into_iter()
                .map(|operand| if is_memory(&operand) { place.clone() } else { operand })
                .collect::<Vec<_>>();
            (named, None)
        }
        _ => (operands, address),
    };

    // `dest = left op right`, or `dest = dest op right` if the code names two
    // operands. `wrap` takes the right operand, as `~` does for `and-not`. A
    // place that the operation reads is a load of the access width, and a place
    // that it writes stays a place.
    let width = canonical.memory.and_then(|access| access.width).filter(|_| reads_place);
    let read = |operand: &Expr| match width {
        Some(width) => loaded(width, operand),
        None => operand.clone(),
    };
    let binary_with = |op: BinaryOp, wrap: fn(Expr) -> Expr| -> Option<Line> {
        let (dest, left, right) = match operands.as_slice() {
            [dest, left, right] => (dest, left, right),
            [dest, right] => (dest, dest, right),
            _ => return None,
        };
        let shown = |left, right| build::binary(op, left, wrap(right));
        let at_width = |width, value| Expr::AtWidth { width, value: Box::new(value) };
        // The text of a shift or a divide names no width, but the tree keeps
        // it, and that zeros fill the register above the result.
        let value = match (op, rules_of(insn).operand_width(insn)) {
            (BinaryOp::Shift(..), Some(width)) => {
                let shifted = shown(at_width(width, read(left)), read(right));
                at_width(hereticus_il::Width::Bits64, shifted)
            }
            (BinaryOp::Divide | BinaryOp::UnsignedDivide, Some(width)) => {
                let divided = shown(at_width(width, read(left)), at_width(width, read(right)));
                at_width(hereticus_il::Width::Bits64, divided)
            }
            _ => shown(read(left), read(right)),
        };
        Some(build::one(build::assign(dest, value)))
    };
    let binary = |op: BinaryOp| binary_with(op, |right| right);
    let shifted = |shift| BinaryOp::Shift(shift, ShiftSpelling::Operator);
    let not = |value| Expr::Unary(UnaryOp::Not, Box::new(value));
    let set = |dest: &Expr, value: Expr| build::one(build::assign(dest, value));

    let upper_half_shift = rules_of(insn).upper_half_shift(insn);
    let line = match canonical.op {
        // A move can hold a zero it does not use, as `mov x0, x1` is
        // `orr x0, xzr, x1` and `mov x29, sp` adds 0.
        Op::Move => match operands.as_slice() {
            // An add of 0 that completes an address, as the `addiu` of a MIPS
            // object after `lui`, and a move of a constant that is one.
            [dest, ..]
                if let Some(pointed) = &address
                    && (lifted.op == Op::Add
                        || matches!(canonical.operands.last(), Some(Operand::Const(_)))) =>
            {
                set(dest, pointed.as_value())
            }
            [dest, source] | [dest, source, _]
                if canonical.operands.get(2).is_some_and(is_zero) =>
            {
                set(dest, source.clone())
            }
            [dest, _, source] if canonical.operands.get(1).is_some_and(is_zero) => {
                set(dest, source.clone())
            }
            [dest, source] => set(dest, source.clone()),
            _ => return None,
        },
        // A page is half an address: the instruction that joins the offset
        // to it names what the two point at.
        Op::Address => match (operands.as_slice(), &address) {
            ([dest, _], Some(_)) if rules_of(insn).forms_page(insn) => {
                set(dest, Expr::AddressOf(Symbol::Named("page".to_string())))
            }
            // `lui` puts its constant in the upper half.
            ([dest, _], None) if upper_half_shift.is_some() => {
                match (canonical.operands.get(1), upper_half_shift) {
                    (Some(Operand::Const(high)), Some(shift)) => set(dest, constant(high << shift)),
                    _ => return None,
                }
            }
            ([dest, _], Some(pointed)) => set(dest, pointed.as_value()),
            ([dest, source], None) => set(dest, address_of(source, position)),
            _ => return None,
        },
        Op::Add => match (operands.as_slice(), &address) {
            ([dest, ..], Some(pointed)) => set(dest, pointed.as_value()),
            // An add of a negative constant reads as a subtract, as
            // `addiu sp, sp, -0x20` is `sp = sp - 0x20`.
            ([dest, left, _], None)
                if position == Position::Fixed
                    && let Some(Operand::Const(value)) = canonical.operands.get(2)
                    && let Some(magnitude) = negative_magnitude(*value) =>
            {
                let magnitude = hereticus_il::constant_tree(magnitude);
                set(dest, build::binary(BinaryOp::Subtract, left.clone(), magnitude))
            }
            // The x86 `lea` adds the parts of its memory operand and reads
            // no memory.
            ([dest, formed], None)
                if matches!(canonical.operands.get(1), Some(Operand::Memory { .. })) =>
            {
                set(dest, address_of(formed, Position::Fixed))
            }
            _ => binary(BinaryOp::Add)?,
        },
        Op::Subtract => binary(BinaryOp::Subtract)?,
        // A form of two operands, as the T16 `adcs r6, r7`, adds to its
        // destination.
        Op::AddCarry | Op::SubtractBorrow => {
            let (op, flag) = match canonical.op {
                Op::AddCarry => (BinaryOp::Add, "carry"),
                Op::Move
                | Op::Address
                | Op::Add
                | Op::Subtract
                | Op::Multiply
                | Op::MultiplyAdd
                | Op::Divide
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::AndNot
                | Op::OrNot
                | Op::Not
                | Op::Negate
                | Op::ShiftLeft
                | Op::ShiftRight
                | Op::ShiftRightArithmetic
                | Op::Rotate
                | Op::Extend
                | Op::BitField
                | Op::Bits
                | Op::Select
                | Op::Load
                | Op::Store
                | Op::Atomic
                | Op::Compare
                | Op::Branch
                | Op::Jump
                | Op::Call
                | Op::Return
                | Op::FloatAdd
                | Op::FloatSubtract
                | Op::FloatMultiply
                | Op::FloatMultiplyAdd
                | Op::FloatDivide
                | Op::FloatSign
                | Op::FloatSquareRoot
                | Op::FloatConvert
                | Op::FloatRoundDown
                | Op::FloatRoundUp
                | Op::FloatRoundNearest
                | Op::FloatRoundTowardZero
                | Op::FloatMinMax
                | Op::Float
                | Op::Vector
                | Op::System
                | Op::Other
                | Op::SubtractBorrow
                | Op::MultiplyPart => (BinaryOp::Subtract, "borrow"),
            };
            let (dest, left, right) = match operands.as_slice() {
                [dest, left, right] => (dest, left, right),
                [dest, right] => (dest, dest, right),
                _ => return None,
            };
            let sum = build::binary(op, left.clone(), right.clone());
            set(dest, build::binary(op, sum, Expr::Name(flag.to_string())))
        }
        // `mul` is a multiply-add of zero on AArch64, and `mneg` a
        // multiply-subtract of it.
        Op::Multiply | Op::MultiplyAdd
            if operands.len() == 4 && canonical.operands.get(3).is_some_and(is_zero) =>
        {
            let product =
                build::binary(BinaryOp::Multiply, operands[1].clone(), operands[2].clone());
            match rules_of(insn).subtracts_product(insn) {
                true => {
                    set(&operands[0], Expr::Unary(UnaryOp::Negate, Box::new(build::group(product))))
                }
                false => set(&operands[0], product),
            }
        }
        Op::Multiply => binary(BinaryOp::Multiply)?,
        Op::FloatAdd => binary(BinaryOp::Add)?,
        Op::FloatSubtract => binary(BinaryOp::Subtract)?,
        Op::FloatMultiply => binary(BinaryOp::Multiply)?,
        Op::FloatDivide => binary(BinaryOp::Divide)?,
        Op::Divide => match rules_of(insn).divides_unsigned(insn) {
            true => binary(BinaryOp::UnsignedDivide)?,
            false => binary(BinaryOp::Divide)?,
        },
        Op::And => binary(BinaryOp::And)?,
        Op::Or => binary(BinaryOp::Or)?,
        Op::Xor => binary(BinaryOp::Xor)?,
        Op::AndNot => binary_with(BinaryOp::And, not)?,
        Op::OrNot => binary_with(BinaryOp::Or, not)?,
        Op::ShiftLeft => binary(shifted(Shift::Left))?,
        Op::ShiftRight => binary(shifted(Shift::Right))?,
        Op::ShiftRightArithmetic => binary(shifted(Shift::RightArithmetic))?,
        // `cset w0, ne` picks 1 or 0, and `csetm` all ones or 0.
        Op::Select
            if operands.len() == 4
                && canonical.operands.get(1).is_some_and(is_zero)
                && canonical.operands.get(2).is_some_and(is_zero) =>
        {
            let one = rules_of(insn).select_constant(insn);
            match ConditionCode::named(&operands[3].to_string()) {
                Some(code) => set(
                    &operands[0],
                    Expr::Select {
                        code: SelectCond::Code(code),
                        then: Box::new(one),
                        otherwise: Box::new(Expr::Const(Constant::decimal(0))),
                    },
                ),
                None => Line::Raw(format!("{} = {} ? {one} : 0", operands[0], operands[3])),
            }
        }
        // `csel x0, x1, x2, ls` picks on the condition it names last.
        Op::Select => match operands.as_slice() {
            [dest, chosen, other, cond]
                if !canonical.operands.get(1).is_some_and(is_zero)
                    || !canonical.operands.get(2).is_some_and(is_zero) =>
            {
                let other_is_zero = canonical.operands.get(2).is_some_and(is_zero);
                let operands = [dest, chosen, other, cond];
                build::text_if_raw(rules_of(insn).select_statement(insn, operands, other_is_zero))
            }
            _ => return None,
        },
        Op::Rotate => binary(BinaryOp::Shift(Shift::RotateRight, ShiftSpelling::Word))?,
        Op::MultiplyAdd => match operands.as_slice() {
            [dest, left, right, add] => {
                let product = build::binary(BinaryOp::Multiply, left.clone(), right.clone());
                let value = match rules_of(insn).subtracts_product(insn) {
                    true => build::binary(BinaryOp::Subtract, add.clone(), product),
                    false => build::binary(BinaryOp::Add, product, add.clone()),
                };
                set(dest, value)
            }
            _ => return None,
        },
        // `mvn` of AArch64 is `orn` with the zero register.
        Op::Not => match operands.as_slice() {
            [dest, source] => set(dest, not(source.clone())),
            [dest, _, source] if canonical.operands.get(1).is_some_and(is_zero) => {
                set(dest, not(source.clone()))
            }
            _ => return None,
        },
        // `neg` of AArch64 is `sub` from the zero register.
        Op::Negate => match operands.as_slice() {
            [dest, source] | [dest, _, source]
                if operands.len() == 2 || canonical.operands.get(1).is_some_and(is_zero) =>
            {
                set(dest, Expr::Unary(UnaryOp::Negate, Box::new(source.clone())))
            }
            _ => return None,
        },
        Op::Load | Op::Store | Op::Atomic => {
            let access = canonical.memory?;
            let place = match &address {
                Some(pointed) => pointed.as_place(),
                None => memory?.clone(),
            };
            let values: Vec<&Expr> =
                operands.iter().filter(|operand| !is_memory(operand)).collect();
            // `sload` widens the value with its sign, as `ldrsb` does.
            let signed = match access.extension {
                hereticus_il::Extension::Sign => Signedness::Signed,
                hereticus_il::Extension::Zero => Signedness::Unsigned,
            };
            // `ldr r2, [r5, r2]!` writes `r2`, which the address reads, so
            // the base moves first and the load goes through it.
            let overwrites_index = access.kind == AccessKind::Load
                && canonical.operands.iter().any(|operand| match operand {
                    Operand::Memory {
                        index: Some((index, _)),
                        update: hereticus_il::Update::Before,
                        ..
                    } => canonical.writes.contains(*index),
                    Operand::Reg(_)
                    | Operand::Zero
                    | Operand::Const(_)
                    | Operand::Shifted { .. }
                    | Operand::Memory { .. }
                    | Operand::Target(_)
                    | Operand::RegisterList(_)
                    | Operand::Other => false,
                });
            let (before, place, after) = match (after, &place) {
                (Some(moved), Expr::Memory(formed)) if overwrites_index => {
                    let base = build::leftmost(formed).clone();
                    (Some(moved), Expr::Memory(Box::new(base)), None)
                }
                (after, _) => (None, place, after),
            };
            let accessed = match (access.kind, access.width, &place) {
                (AccessKind::Load, Some(width), Expr::Memory(address)) => {
                    let value = Expr::Load { width, signed, address: address.clone() };
                    Some(build::assign_all(&values, value))
                }
                (AccessKind::Store, Some(width), Expr::Memory(address)) => {
                    Some(TreeStatement::Store {
                        width,
                        target: StoreTarget::Memory((**address).clone()),
                        values: values.iter().map(|value| (*value).clone()).collect(),
                    })
                }
                // A load of a list of vectors, as `ld4`, names no width.
                (AccessKind::Load, None, Expr::Memory(address))
                    if signed == Signedness::Unsigned =>
                {
                    Some(build::assign_all(&values, Expr::LoadList(address.clone())))
                }
                (AccessKind::LoadStore, ..) => return None,
                _ => None,
            };
            match accessed {
                Some(accessed) => Line::Statements(
                    [before, Some(accessed), after].into_iter().flatten().collect(),
                ),
                // A store with no width, or a place the tree does not hold,
                // reads as text.
                None => {
                    let values = values.iter().map(ToString::to_string).collect::<Vec<_>>();
                    let values = values.join(", ");
                    let after = after.map_or(String::new(), |after| format!("; {after}"));
                    let width = width_text(&canonical);
                    let text = match (access.kind, signed) {
                        (AccessKind::Store, _) => format!("store{width} {place} = {values}{after}"),
                        (_, Signedness::Signed) => {
                            format!("{values} = sload{width} {place}{after}")
                        }
                        (_, Signedness::Unsigned) => {
                            format!("{values} = load{width} {place}{after}")
                        }
                    };
                    Line::Raw(text)
                }
            }
        }
        Op::Compare => match canonical.test {
            Some(Test::Compare { comparison, .. }) => {
                let kind = match comparison {
                    Comparison::Subtract { .. } => CompareKind::Subtract,
                    Comparison::Unsigned { .. } => CompareKind::Unsigned,
                    Comparison::Add { .. } => CompareKind::Add,
                    Comparison::And { .. } => CompareKind::And,
                };
                // `cmp` writes the zero register, which comes first.
                let [.., left, right] = operands.as_slice() else { return None };
                // A place in memory, as the x86 `test byte ptr [rsi + 9], 3`
                // reads, is a load of the width the access names.
                let read = |operand: &Expr| match canonical.memory.and_then(|access| access.width) {
                    Some(width) => loaded(width, operand),
                    None => operand.clone(),
                };
                let (left, right) = (read(left), read(right));
                // `cmn r1, #1` adds 1, and so compares with -1. The lifter
                // reads it as a subtract of -1, where the code names 1.
                let adds = rules_of(insn).compares_by_adding(insn);
                let right = match (comparison, adds) {
                    (Comparison::Subtract { .. }, true) => negated(&right),
                    _ => right,
                };
                let field = rules_of(insn).flags_field(insn);
                let place = field.to_string();
                let line = match comparison {
                    Comparison::And { .. } => build::one(build::assign_named(
                        &place,
                        build::binary(BinaryOp::And, left.clone(), right.clone()),
                    )),
                    Comparison::Subtract { .. } | Comparison::Unsigned { .. } => {
                        build::one(build::assign_named(&place, compare(&left, &right)))
                    }
                    Comparison::Add { .. } => {
                        build::one(build::assign_named(&place, compare(&left, &negated(&right))))
                    }
                };
                last_compare.set(Compared {
                    left,
                    right,
                    kind,
                    reads: canonical.reads.difference(RegSet::from_iter([Reg::Flags])),
                    loads: canonical.memory.is_some(),
                    field,
                });
                line
            }
            Some(Test::SetOnCompare { cond, .. }) => {
                let [dest, left, right] = operands.as_slice() else { return None };
                let relation = relation(cond)?;
                let value = build::binary(BinaryOp::Compare(relation), left.clone(), right.clone());
                set(dest, value)
            }
            // A conditional compare, as `cmpne`, leaves the flags of the
            // compare before it where its condition fails, so a branch after
            // it tests the flags, not one compare.
            None => {
                last_compare.forget(rules_of(insn).flags_field(insn));
                let [left, right] = operands.as_slice() else { return None };
                build::text_if_raw(rules_of(insn).conditional_compare(insn, left, right))
            }
            _ => return None,
        },
        Op::Branch => {
            let target = target?.clone();
            match canonical.test {
                Some(Test::OnFlags(cond)) => {
                    // A branch names the compare that wrote the field of
                    // the flags it tests, as `ble cr2` tests `cmpwi cr2,
                    // r29, 0` and not a later `cmpldi r3, 0`.
                    let field = rules_of(insn).flags_field(insn);
                    build::one(TreeStatement::Branch {
                        cond: condition_tree(field, cond, last_compare.of(field)),
                        target,
                    })
                }
                Some(Test::Guard(guard)) => {
                    let left = operands.first()?.clone();
                    // `tbz x0, #31` names the bit it tests, and the guard
                    // holds the mask of it.
                    let mask = match (guard.cond, guard.right) {
                        (Cond::BitsClear | Cond::BitsSet, hereticus_il::Value::Const(mask)) => {
                            Some(hereticus_il::constant_tree(mask))
                        }
                        _ => None,
                    };
                    let right = match (mask, operands.as_slice()) {
                        (Some(mask), _) => mask,
                        (None, [_, right, _]) => right.clone(),
                        (None, _) => match guard.right {
                            hereticus_il::Value::Const(value) => hereticus_il::constant_tree(value),
                            hereticus_il::Value::Reg(_) | hereticus_il::Value::Other => {
                                return None;
                            }
                        },
                    };
                    // The top bit of a value is its sign.
                    let sign = match guard.width {
                        hereticus_il::Width::Bits32 => Some(1 << 31),
                        hereticus_il::Width::Bits64 => Some(1 << 63),
                        hereticus_il::Width::Bits8
                        | hereticus_il::Width::Bits16
                        | hereticus_il::Width::Bits128 => None,
                    };
                    let tests_sign =
                        sign.is_some_and(|sign| guard.right == hereticus_il::Value::Const(sign));
                    let zero = || Expr::Const(Constant::decimal(0));
                    let compare = |relation| BinaryOp::Compare(relation);
                    let masked =
                        || build::group(build::binary(BinaryOp::And, left.clone(), right.clone()));
                    let test = match (guard.cond, relation(guard.cond)) {
                        (Cond::BitsClear, _) if tests_sign => {
                            build::binary(compare(Relation::GreaterOrEqual), left.clone(), zero())
                        }
                        (Cond::BitsSet, _) if tests_sign => {
                            build::binary(compare(Relation::Less), left.clone(), zero())
                        }
                        (Cond::BitsClear, _) => {
                            build::binary(compare(Relation::Equal), masked(), zero())
                        }
                        (Cond::BitsSet, _) => {
                            build::binary(compare(Relation::NotEqual), masked(), zero())
                        }
                        (_, Some(relation)) => {
                            build::binary(compare(relation), left.clone(), right.clone())
                        }
                        (_, None) => return None,
                    };
                    build::one(TreeStatement::Branch { cond: test, target })
                }
                _ => return None,
            }
        }
        // `movt` sets the upper half and keeps the lower.
        Op::BitField if rules_of(insn).sets_upper_half(insn) => match operands.as_slice() {
            [dest, high] => {
                let low =
                    build::binary(BinaryOp::And, dest.clone(), Expr::Const(Constant::hex(0xffff)));
                let high = build::binary(
                    shifted(Shift::Left),
                    high.clone(),
                    Expr::Const(Constant::decimal(16)),
                );
                set(dest, build::binary(BinaryOp::Or, low, high))
            }
            _ => return None,
        },
        // `umull r0, r1, r2, r3` puts the low half in `r0` and the high half
        // in `r1`, as `r1:r0 = r2 u* r3`.
        Op::MultiplyPart => match operands.as_slice() {
            [low, high, left, right] => {
                let name = hereticus_il::arch::printed_name(insn);
                let op = match name.as_str() {
                    name if name.starts_with("umull") => BinaryOp::UnsignedMultiply,
                    name if name.starts_with("smull") => BinaryOp::Multiply,
                    _ => return None,
                };
                let product = build::binary(op, left.clone(), right.clone());
                set(&build::pair(high, low), product)
            }
            _ => return None,
        },
        Op::Vector => {
            let shown: Vec<Expr> = tokens.iter().map(|token| placed(token)).collect();
            arch::vectors::statement(insn, lifted, &shown)?
        }
        // A compare of two floats, as `ucomisd xmm0, xmm1` or `fcmpu cr7,
        // f1, f0`, which names the field it writes.
        Op::Float if lifted.writes == RegSet::from_iter([Reg::Flags]) => {
            let [.., left, right] = tokens.as_slice() else { return None };
            let right = placed(right);
            let right = match lifted.memory.and_then(|access| access.width) {
                Some(width) => loaded(width, &right),
                None => right,
            };
            let field = rules_of(insn).flags_field(insn).to_string();
            build::one(build::assign_named(&field, compare(left, &right)))
        }
        Op::Extend
        | Op::BitField
        | Op::Bits
        | Op::Jump
        | Op::Call
        | Op::Return
        | Op::FloatMultiplyAdd
        | Op::FloatSign
        | Op::FloatSquareRoot
        | Op::FloatConvert
        | Op::FloatRoundDown
        | Op::FloatRoundUp
        | Op::FloatRoundNearest
        | Op::FloatRoundTowardZero
        | Op::FloatMinMax
        | Op::Float
        | Op::System
        | Op::Other => return None,
    };
    Some(line)
}

/// `dest = cond ? then : otherwise`, where `cond` names a condition code,
/// as `x0 = ne ? x1 : x2`, or a bit of the PowerPC condition register, as
/// `r4 = cr0.lt ? r4 : r5`. Another condition reads as text.
fn select_line(dest: &Expr, cond: &Expr, then: Expr, otherwise: Expr) -> Line {
    let name = cond.to_string();
    let code =
        ConditionCode::named(&name).map(SelectCond::Code).or_else(|| SelectCond::bit_named(&name));
    match code {
        Some(code) => build::one(build::assign(
            dest,
            Expr::Select { code, then: Box::new(then), otherwise: Box::new(otherwise) },
        )),
        None => Line::Raw(format!("{dest} = {cond} ? {then} : {otherwise}")),
    }
}

/// `compare(left, right)`, the flags of a compare.
fn compare(left: &Expr, right: &Expr) -> Expr {
    Expr::Apply(Box::new(Expr::Name("compare".to_string())), vec![left.clone(), right.clone()])
}

/// The address that `source` names, as `&[x1 + 0x10]`, `&page` or, where
/// it is part of an address that moves, `@page`.
fn address_of(source: &Expr, position: Position) -> Expr {
    match (source, position) {
        (Expr::Memory(address), Position::Fixed) => Expr::AddressOfMemory(address.clone()),
        (Expr::Name(name), Position::Fixed) => Expr::AddressOf(Symbol::Named(name.clone())),
        (Expr::Name(name), Position::Moves) => Expr::Slot(name.clone()),
        (Expr::Const(constant), Position::Moves) => Expr::Absolute(*constant),
        (Expr::Const(constant), Position::Fixed) => Expr::AddressOf(Symbol::Number(*constant)),
        (_, Position::Moves) => Expr::Raw(format!("@{source}")),
        (_, Position::Fixed) => Expr::Raw(format!("&{source}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_il::arch::Decoder as _;
    use hereticus_il::arch::aarch64::Aarch64;
    use hereticus_recovery::arch::decode_all;
    use std::collections::BTreeMap;

    fn lines(words: &[u32]) -> Vec<String> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        il_lines(&Aarch64, &code, &insns)
    }

    /// `movk` sets 16 bits of its register and keeps the others.
    #[test]
    fn a_movk_keeps_the_other_bits() {
        assert_eq!(
            lines(&[
                0x5290_a3e4, // mov w4, #0x851f
                0x72aa_3d64, // movk w4, #0x51eb, lsl #16
                0xf2ed_8451, // movk x17, #0x6c22, lsl #48
            ]),
            [
                "w4 = 0x851f",
                "w4 = (w4 & 0xffff) | 0x51eb0000",
                "x17 = (x17 & 0xffffffffffff) | 0x6c22000000000000",
            ]
        );
    }

    /// A long multiply widens its 32-bit registers, so the product keeps
    /// its high half.
    #[test]
    fn a_long_multiply_widens_its_registers() {
        assert_eq!(
            lines(&[
                0x9ba4_7c44, // umull x4, w2, w4
                0x9b22_7c20, // smull x0, w1, w2
                0x9ba2_0c20, // umaddl x0, w1, w2, x3
            ]),
            [
                "x4 = (w2 uxtw) * (w4 uxtw)",
                "x0 = (w1 sxtw) * (w2 sxtw)",
                "x0 = (w1 uxtw) * (w2 uxtw) + x3",
            ]
        );
    }

    /// The high IL of `code`, which `context` names the addresses of.
    fn high_in(arch: &dyn Arch, code: &[u8], context: Option<Context<'_>>) -> Vec<String> {
        let (insns, _) = decode_all(arch, code, 0x1000);
        hil_statements_in(arch, code, &insns, context).into_iter().map(|line| line.text).collect()
    }

    /// The high IL of the AArch64 `words`, as [`lines`] gives the IL.
    fn high(words: &[u32]) -> Vec<String> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        high_in(&Aarch64, &code, None)
    }

    /// A constant that moves the stack pointer is the size of a frame,
    /// though it falls inside the image, where a text starts there.
    #[test]
    fn a_constant_that_moves_the_stack_is_no_address() {
        use hereticus_il::arch::x86::X86;
        let data = b"\0luaL_addlstring\0luaL_buffinit\0".to_vec();
        let links = Links::of_parts(vec![(0x2036, data)], BTreeMap::new());
        let space = hereticus_memory::AddressSpace::from_ranges(core::iter::once(0x1000..0x3000));
        let context = Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let code = [
            0x48, 0x81, 0xc4, 0x37, 0x20, 0x00, 0x00, // add rsp, 0x2037
            0xbe, 0x37, 0x20, 0x00, 0x00, // mov esi, 0x2037
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let shown = il_lines_in(&X86::BITS64, &code, &insns, Some(context));
        assert_eq!(shown[0], "rsp = rsp + 0x2037");
        assert_eq!(shown[1], "esi = &\"luaL_addlstring\"");
    }

    /// A slot that a relocation names reads as the slot, though its bytes
    /// in the file read as a short text, as the `6c 2f 00 00` of a MIPS
    /// slot reads `"l/"`.
    #[test]
    fn a_named_slot_is_no_text() {
        let memory = vec![(0x2fff, vec![0, b'l', b'/', 0, 0, b'%', b'd', 0])];
        let named = BTreeMap::from([(0x3000, "lua_settop".to_string())]);
        let pointed = |slots: BTreeMap<u64, String>| {
            let links = Links::of_parts(memory.clone(), slots);
            let space = hereticus_memory::AddressSpace::default();
            let context = Context {
                links: &links,
                space: &space,
                functions: &[],
                paired: None,
                abi: hereticus_arch::Abi::Unix,
                calls: None,
            };
            Pointed::of(0x3000, context).as_value().to_string()
        };
        assert_eq!(pointed(named), "&@lua_settop");
        assert_eq!(pointed(BTreeMap::new()), "&\"l/\"");
    }

    /// A record form of PowerPC, as `mr.`, compares its result with zero,
    /// so a branch after it names that test.
    #[test]
    fn a_branch_after_a_record_form_tests_its_result() {
        use hereticus_il::arch::powerpc::PowerPc;
        let shown = |words: &[u32]| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
            let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
            il_lines(&PowerPc::BIG, &code, &insns)
        };
        // mr. r31, r4; beq $+0x8; blr
        assert_eq!(shown(&[0x7c9f_2379, 0x4182_0008, 0x4e80_0020])[1], "if (r31 == 0) goto $+0x8");
        // mr. r31, r4; blt $+0x8; blr
        assert_eq!(shown(&[0x7c9f_2379, 0x4180_0008, 0x4e80_0020])[1], "if (r31 < 0) goto $+0x8");
        // mr r31, r4; beq $+0x8; blr: the flags of no compare.
        assert_eq!(
            shown(&[0x7c9f_2378, 0x4182_0008, 0x4e80_0020])[1],
            "if (flags.Equal) goto $+0x8"
        );
    }

    /// A call of 64-bit PowerPC to the local entry of an ELFv2 function,
    /// past the two instructions that make the TOC, names the function.
    #[test]
    fn a_call_to_a_local_entry_names_its_function() {
        use hereticus_il::arch::powerpc::PowerPc;
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        // bl 0x2008; blr
        let code = words(&[0x4800_1009, 0x4e80_0020]);
        let called = |opening: &[u32]| {
            let callee = hereticus_image::Function {
                name: "callee".into(),
                address: 0x2000,
                code: words(opening),
            };
            let functions = [callee];
            let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
            let context = Context {
                links: &links,
                space: &space,
                functions: &functions,
                paired: None,
                abi: hereticus_arch::Abi::Unix,
                calls: None,
            };
            let (insns, _) = decode_all(&PowerPc::LITTLE64, &code, 0x1000);
            il_lines_in(&PowerPc::LITTLE64, &code, &insns, Some(context)).remove(0)
        };
        // addis r2, r12, 2; addi r2, r2, 0x7f00; blr
        assert_eq!(called(&[0x3c4c_0002, 0x3842_7f00, 0x4e80_0020]), "call callee");
        // nop; nop; blr: no global entry, so 0x2008 is no entry of it.
        assert_eq!(called(&[0x6000_0000, 0x6000_0000, 0x4e80_0020]), "call $+0x1008");
    }

    /// A word of 4 bytes in AArch64 code, as `R_AARCH64_ABS32` fills, gets
    /// its address in those 4 bytes, and the instruction after it keeps its
    /// own.
    #[test]
    fn a_word_of_4_bytes_keeps_the_code_after_it() {
        use object::write::{Object as Written, Relocation, StandardSection};
        const NOP: u32 = 0xd503_201f;
        let mut written = Written::new(
            object::BinaryFormat::Elf,
            object::Architecture::Aarch64,
            object::Endianness::Little,
        );
        let text = written.section_id(StandardSection::Text);
        let code: Vec<u8> = [0, NOP].iter().flat_map(|word: &u32| word.to_le_bytes()).collect();
        written.append_section_data(text, &code, 8);
        let rodata = written.section_id(StandardSection::ReadOnlyData);
        written.append_section_data(rodata, &[0; 16], 8);
        let symbol = written.section_symbol(rodata);
        let flags = object::RelocationFlags::Elf { r_type: object::elf::R_AARCH64_ABS32 };
        let relocation = Relocation { offset: 0, symbol, addend: 4, flags };
        written.add_relocation(text, relocation).expect("the relocation adds");
        let bytes = written.write().expect("the object writes");
        let file = object::File::parse(bytes.as_slice()).expect("parses");
        let links = hereticus_image::Links::of_object(&file);
        let unlinked = links.unlinked().expect("a word");
        let [(0, target, _)] = unlinked.words().collect::<Vec<_>>()[..] else {
            panic!("one word at 0");
        };
        let filled = with_words(&Aarch64, &code, 0, unlinked);
        let target = u32::try_from(target).expect("in 32 bits");
        assert_eq!(filled[..4], target.to_le_bytes());
        assert_eq!(filled[4..], NOP.to_le_bytes());
    }

    #[test]
    fn a_constant_reads_as_code_writes_it() {
        assert_eq!(hereticus_il::constant_name(3), "3");
        assert_eq!(hereticus_il::constant_name(0x40), "0x40");
        assert_eq!(hereticus_il::constant_name(u64::MAX), "-0x1");
        assert_eq!(hereticus_il::constant_name(0xffff_fffc), "-0x4", "in a 32-bit register");
        assert_eq!(hereticus_il::constant_name(0x8000_0000), "0x80000000");
    }

    /// A write of a register that a compare read, between the compare and
    /// its branch, leaves the branch on the flags: the register no longer
    /// holds the value compared.
    #[test]
    fn a_branch_after_a_write_of_a_compared_register_tests_the_flags() {
        let shown = lines(&[
            0x7100_041f, // cmp w0, #1
            0x1280_0000, // mov w0, #-1
            0x5400_012c, // b.gt $+0x24
        ]);
        assert_eq!(shown[2], "if (flags.SignedGreater) goto $+0x24");
        let shown = lines(&[
            0x7100_0400, // subs w0, w0, #1
            0x2a05_03e0, // mov w0, w5
            0x5400_0040, // b.eq $+0x8
        ]);
        assert_eq!(shown[2], "if (flags.Equal) goto $+0x8");
        // A write of another register keeps the test.
        let shown = lines(&[
            0x7100_041f, // cmp w0, #1
            0x1280_0001, // mov w1, #-1
            0x5400_012c, // b.gt $+0x24
        ]);
        assert_eq!(shown[2], "if (w0 > 1) goto $+0x24");
    }

    #[test]
    fn a_compare_and_its_branch_read_as_one_test() {
        let shown = lines(&[
            0x7100_fc5f, // cmp w2, #0x3f
            0x5400_0208, // b.hi $+0x40
            0x8b02_0020, // add x0, x1, x2
            0xb940_1020, // ldr w0, [x1, #0x10]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            shown,
            [
                "flags = compare(w2, 0x3f)",
                "if (w2 u> 0x3f) goto $+0x40",
                "x0 = x1 + x2",
                "w0 = load.32 [x1 + 0x10]",
                "return",
            ]
        );
        // `w2` and `x1` hold the third and the second argument, and the
        // branch names what the compare compared.
        assert_eq!(
            high(&[0x7100_fc5f, 0x5400_0208, 0x8b02_0020, 0xb940_1020, 0xd65f_03c0]),
            [
                "if (arg3.32 u> 0x3f) goto $+0x40",
                "x0 = arg2 + arg3",
                "w0 = load.32 [arg2 + 0x10]",
                "return",
            ]
        );
    }

    #[test]
    fn aliases_and_forms_of_aarch64_read_plainly() {
        let shown = lines(&[
            0xa8c2_7bfd, // ldp x29, x30, [sp], #0x20
            0x9a80_9020, // csel x0, x1, x0, ls
            0x531c_6c23, // lsl w3, w1, #4
            0xd63f_0020, // blr x1
        ]);
        assert_eq!(
            shown,
            [
                "x29, x30 = load.64 [sp]; sp = sp + 0x20",
                "x0 = ls ? x1 : x0",
                "w3 = w1 << 0x4",
                "call x1",
            ]
        );
        // The call goes through `x1`, the second argument, so it passes
        // no argument in `x1` or after it: it takes the setting of `x0`.
        assert_eq!(
            high(&[0xa8c2_7bfd, 0x9a80_9020, 0x531c_6c23, 0xd63f_0020]),
            ["x29, x30 = load.64 arg_0", "w3 = arg2.32 << 0x4", "arg2(ls ? arg2 : arg1)"]
        );
    }

    #[test]
    fn more_forms_of_aarch64_read_as_statements() {
        let shown = lines(&[
            0x1a9f_07e0, // cset w0, ne
            0x2a33_03e1, // mvn w1, w19
            0x9b02_7c20, // mul x0, x1, x2
            0x9340_7c21, // sxtw x1, w1
            0x5ac0_1020, // clz w0, w1
        ]);
        assert_eq!(
            shown,
            ["w0 = ne ? 1 : 0", "w1 = ~w19", "x0 = x1 * x2", "x1 = sxtw(w1)", "w0 = clz(w1)"]
        );
        // After `mvn w1, w19`, `w1` holds no argument; `x2` still does.
        assert_eq!(
            high(&[0x1a9f_07e0, 0x2a33_03e1, 0x9b02_7c20, 0x9340_7c21, 0x5ac0_1020]),
            ["w0 = ne ? 1 : 0", "w1 = ~w19", "x0 = x1 * arg3", "x1 = sxtw(w1)", "w0 = clz(w1)"]
        );
    }

    /// In an unlinked object, the relocation at a call names its callee,
    /// and those at a `lui` and `addiu` name what a call through the
    /// register they write reaches.
    #[test]
    fn a_relocation_names_the_callee_of_an_unlinked_call() {
        use hereticus_il::arch::mips::Mips32;
        let words = [
            0x0c00_0000_u32, // jal 0, a relocation names capable
            0x0000_0000,     // nop
            0x3c01_0000,     // lui at, 0
            0x2421_0000,     // addiu at, at, 0
            0x0020_f809,     // jalr at
            0x0000_0000,     // nop
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0);
        let sites = [(0, "capable"), (8, "__raw_copy_to_user"), (0xc, "__raw_copy_to_user")];
        let links = Links::default()
            .with_sites(sites.iter().map(|&(at, name)| (at, name.to_string())).collect());
        let space = AddressSpace::none();
        let context = Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let shown = il_lines_in(&Mips32::BIG, &code, &insns, Some(context));
        assert!(shown.contains(&"call capable".to_string()), "{shown:?}");
        assert!(shown.contains(&"call __raw_copy_to_user".to_string()), "{shown:?}");
        // The relocated callee takes the place of `at`, the register the
        // call goes through, so the `addiu` that ends its making folds away.
        // Each callee takes the count of arguments of its prototype; after
        // `capable`, the argument registers hold nothing known.
        let high: Vec<String> = hil_statements_in(&Mips32::BIG, &code, &insns, Some(context))
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(high, ["capable(arg1)", "at = 0", "__raw_copy_to_user(a0, a1, a2)"]);
    }

    /// An add and a subtract name the carry they read, a test of one bit
    /// writes the flags alone, a conditional function drops the condition
    /// from its name, and a multiply into two registers reads as itself.
    #[test]
    fn a_carry_a_bit_test_and_a_wide_multiply_read_plainly() {
        use hereticus_il::arch::arm32::Arm32;
        use hereticus_il::arch::x86::X86;
        let code = [
            0x48, 0x11, 0xd8, // adc rax, rbx
            0x19, 0xf6, // sbb esi, esi
            0x48, 0x0f, 0xa3, 0xca, // bt rdx, rcx
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        assert_eq!(
            il_lines(&X86::BITS64, &code, &insns),
            ["rax = rax + rbx + carry", "esi = esi - esi - borrow", "flags = bt(rdx, rcx)"]
        );
        let code: Vec<u8> = [0x016f_0f10_u32, 0xe081_0392] // clzeq r0, r0; umull r0, r1, r2, r3
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(il_lines(&Arm32, &code, &insns), ["if (eq) r0 = clz(r0)", "r1:r0 = r2 u* r3"]);
        // The T16 `adcs r6, r7` adds to its destination.
        use hereticus_il::arch::thumb::Thumb2;
        let code = 0x417e_u16.to_le_bytes();
        let (insns, _) = decode_all(&Thumb2, &code, 0x1000);
        assert_eq!(il_lines(&Thumb2, &code, &insns), ["r6 = r6 + r7 + carry"]);
    }

    /// A multiply-subtract subtracts the product, and a conditional select
    /// that changes what it picks names the change.
    #[test]
    fn a_multiply_subtract_and_the_conditional_selects_read_what_they_do() {
        let shown = lines(&[
            0x1b08_a548, // msub w8, w10, w8, w9
            0x1a88_0508, // cinc w8, w8, ne
            0x1a9f_1662, // csinc w2, w19, wzr, ne
        ]);
        assert_eq!(shown, ["w8 = w9 - w10 * w8", "w8 = ne ? w8 + 1 : w8", "w2 = ne ? w19 : 1"]);
    }

    /// An insert reads its destination, and names it first; a conversion
    /// reads only its source, which the IL holds in the same register.
    #[test]
    fn a_function_of_its_destination_names_it() {
        let shown = lines(&[
            0x3312_46a8, // bfi w8, w21, #14, #18
            0x1e22_c000, // fcvt d0, s0
        ]);
        assert_eq!(shown, ["w8 = bfi(w8, w21, 0xe, 0x12)", "d0 = fcvt(s0)"]);
    }

    /// A load that widens with the sign says so.
    #[test]
    fn a_signed_load_reads_as_one() {
        let shown = lines(&[
            0x3980_0020, // ldrsb x0, [x1]
            0x3940_0020, // ldrb w0, [x1]
            0xb980_0020, // ldrsw x0, [x1]
        ]);
        assert_eq!(shown, ["x0 = sload.8 [x1]", "w0 = load.8 [x1]", "x0 = sload.32 [x1]"]);
    }

    /// `cmn` compares with the negative of its operand.
    #[test]
    fn a_compare_of_a_negative_reads_with_its_sign() {
        let shown = lines(&[
            0x3100_043f, // cmn w1, #1
            0x5400_0040, // b.eq $+0x8
        ]);
        assert_eq!(shown, ["flags = compare(w1, -1)", "if (w1 == -1) goto $+0x8"]);
        // brk #1
        assert_eq!(lines(&[0xd420_0020]), ["brk #0x1"]);
    }

    /// A mask reads in plain hex, where a number of 32 bits with its top bit
    /// set reads as a small negative number.
    #[test]
    fn a_mask_reads_in_plain_hex() {
        let shown = lines(&[0x9240_7c00]); // and x0, x0, #0xffffffff
        assert_eq!(shown[0], "x0 = x0 & 0xffffffff");
    }

    /// A test of one bit reads with the mask of that bit, not its number,
    /// and a test of the top bit reads as a test of the sign.
    #[test]
    fn a_test_of_one_bit_reads_as_its_mask() {
        let shown = lines(&[
            0x3618_0080, // tbz w0, #3, $+0x10
            0x36f8_0060, // tbz w0, #31, $+0xc
            0xb7f8_0041, // tbnz x1, #63, $+0x8
        ]);
        assert_eq!(
            shown,
            ["if ((w0 & 8) == 0) goto $+0x10", "if (w0 >= 0) goto $+0xc", "if (x1 < 0) goto $+0x8"]
        );
        assert_eq!(
            high(&[0x3618_0080, 0x36f8_0060, 0xb7f8_0041]),
            [
                "if ((arg1.32 & 8) == 0) goto $+0x10",
                "if (arg1.32 >= 0) goto $+0xc",
                "if (arg2 < 0) goto $+0x8"
            ]
        );
    }

    /// A load of a word of a literal pool shows the word, as Lua loads
    /// `LUA_GLOBALSINDEX`.
    #[test]
    fn a_pool_word_shows_its_value() {
        use hereticus_il::arch::arm32::Arm32;
        let words = [
            0xe59f_1000_u32, // ldr r1, [pc]
            0xe12f_ff1e,     // bx lr
            0xffff_d8ed,     // the word -0x2713
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(
            il_lines(&Arm32, &code, &insns).first().map(String::as_str),
            Some("r1 = -0x2713")
        );
        // A word past the code is none the view reads.
        let (insns, _) = decode_all(&Arm32, &code[..8], 0x1000);
        assert_eq!(
            il_lines(&Arm32, &code[..8], &insns).first().map(String::as_str),
            Some("r1 = load.32 [pc]")
        );
    }

    #[test]
    fn a_shifted_register_reads_as_one_operand() {
        use hereticus_il::arch::arm32::Arm32;
        let code = 0xe081_3204_u32.to_le_bytes(); // add r3, r1, r4, lsl #4
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(il_lines(&Arm32, &code, &insns), ["r3 = r1 + (r4 lsl 4)"]);
        assert_eq!(high_in(&Arm32, &code, None), ["r3 = arg2 + (r4 lsl 4)"]);
    }

    #[test]
    fn a_list_of_registers_reads_as_one_access() {
        use hereticus_il::arch::arm32::Arm32;
        let words = [
            0xe92d_4010_u32, // push {r4, lr}
            0xe890_0006,     // ldm r0, {r1, r2}
            0xe830_0002,     // ldmda r0!, {r1}
            0xe990_0006,     // ldmib r0, {r1, r2}
            0x1890_0002,     // ldmne r0, {r1}
            0xed2d_8b02,     // vpush {d8}
            0xecb0_8b04,     // vldmia r0!, {d8, d9}
            0xe49d_0004,     // pop {r0}
            0xe8b0_0001,     // ldm r0!, {r0}
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(
            il_lines(&Arm32, &code, &insns),
            [
                "store.32 [sp - 8] = r4, lr; sp = sp - 8",
                "r1, r2 = load.32 [r0]",
                "r1 = load.32 [r0]; r0 = r0 - 4",
                "r1, r2 = load.32 [r0 + 4]",
                "if (ne) r1 = load.32 [r0]",
                "store.64 [sp - 8] = d8; sp = sp - 8",
                "d8, d9 = load.64 [r0]; r0 = r0 + 0x10",
                "r0 = load.32 [sp]; sp = sp + 4",
                "r0 = load.32 [r0]",
            ]
        );
        // The `push` saves, so it shows no line. The write-back of `ldmda`
        // writes `r0`, which keeps its name to the left of its `=`; after
        // it, `r0` holds no argument.
        assert_eq!(
            high_in(&Arm32, &code, None),
            [
                "r1, r2 = load.32 [arg1]",
                "r1 = load.32 [arg1]; r0 = arg1 - 4",
                "r1, r2 = load.32 [r0 + 4]",
                "if (ne) r1 = load.32 [r0]",
                "store.64 [sp - 8] = d8; sp = sp - 8",
                "d8, d9 = load.64 [r0]; r0 = r0 + 0x10",
                "r0 = load.32 [sp]; sp = sp + 4",
                "r0 = load.32 [r0]",
            ]
        );
    }

    /// The little-endian MIPS32 `word`, decoded.
    fn mips(word: u32) -> Insn {
        use hereticus_il::arch::mips::Mips32;
        Mips32::LITTLE.decode(&word.to_le_bytes(), 0, 0).expect("the word decodes")
    }

    #[test]
    fn a_load_of_a_page_is_found_by_the_addiu_after_it() {
        let lifts = |insns: &[Insn]| -> Vec<Option<Named>> {
            insns.iter().map(hereticus_il::arch::lift_named).collect()
        };
        use hereticus_il::arch::mips16::Mips16;
        let insns = [
            mips(0x8f82_8020), // lw v0, -0x7fe0(gp)
            mips(0x8f86_8020), // lw a2, -0x7fe0(gp)
            mips(0x8f99_8100), // lw t9, -0x7f00(gp)
            mips(0x2442_0010), // addiu v0, v0, 0x10
            mips(0x24c6_0020), // addiu a2, a2, 0x20
        ];
        let formed = [Some(0x1000), Some(0x1000), Some(0x1004), Some(0x2010), Some(0x2020)];
        assert_eq!(page_loads(&insns, &lifts(&insns), &formed), HashSet::from([0, 1]));

        // MIPS16e adds to the register it writes.
        let mips16 = |halfword: u16| {
            Mips16::LITTLE.decode(&halfword.to_le_bytes(), 0, 0).expect("the halfword decodes")
        };
        let insns = [mips16(0x9844), mips16(0x4a10)]; // lw v0, 0x10(s0); addiu v0, 0x10
        assert_eq!(insns[1].to_string(), "addiu v0, v0, 0x10", "as the MIPS32 twin");
        assert_eq!(
            page_loads(&insns, &lifts(&insns), &[Some(0x1000), Some(0x2010)]),
            HashSet::from([0])
        );

        // A write or a call between them leaves the register holding
        // something else.
        let insns = [
            mips(0x8f82_8020), // lw v0, -0x7fe0(gp)
            mips(0x0080_1025), // or v0, a0, zero
            mips(0x2442_0010), // addiu v0, v0, 0x10
        ];
        assert!(page_loads(&insns, &lifts(&insns), &[Some(0x1000), None, Some(0x2010)]).is_empty());
        let insns = [
            mips(0x8f82_8020), // lw v0, -0x7fe0(gp)
            mips(0x0320_f809), // jalr t9
            mips(0x2442_0010), // addiu v0, v0, 0x10
        ];
        assert!(page_loads(&insns, &lifts(&insns), &[Some(0x1000), None, Some(0x2010)]).is_empty());

        // An `addiu` that forms no address joins no page.
        let insns = [mips(0x8f82_8020), mips(0x2442_0001)]; // lw v0, ...; addiu v0, v0, 1
        assert!(page_loads(&insns, &lifts(&insns), &[Some(0x1000), None]).is_empty());
    }

    #[test]
    fn mips_hi_and_lo_read_as_registers() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 7] = [
            0x0085_0018, // mult a0, a1
            0x0000_1012, // mflo v0
            0x0085_001b, // divu zero, a0, a1
            0x0000_1810, // mfhi v1
            0x0080_0013, // mtlo a0
            0x7085_0000, // madd a0, a1
            0x7085_1002, // mul v0, a0, a1
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        assert_eq!(
            il_lines(&Mips32::BIG, &code, &insns),
            [
                "hi:lo = a0 * a1",
                "v0 = lo",
                "lo = a0 u/ a1; hi = a0 u% a1",
                "v1 = hi",
                "lo = a0",
                "hi:lo = hi:lo + a0 * a1",
                "v0 = a0 * a1",
            ]
        );
        let trees = il_trees_in(&Mips32::BIG, &code, &insns, None);
        assert!(trees.iter().all(|(_, tree)| tree.raw_parts() == 0), "{trees:?}");
    }

    #[test]
    fn a_mips_float_compare_and_its_branch_read_as_one_test() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 6] = [
            0x4622_003c, // c.lt.d fv0, fv1
            0x4501_0002, // bc1t $+0xc
            0x4500_0002, // bc1f $+0xc
            0x4622_0035, // c.ult.d fv0, fv1
            0x4501_0002, // bc1t $+0xc
            0x0000_0000, // nop
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        let shown = il_lines(&Mips32::BIG, &code, &insns);
        assert_eq!(
            shown[..3],
            ["fcc = fv0 < fv1", "if (fv0 < fv1) goto $+0xc", "if (!(fv0 < fv1)) goto $+0xc"]
        );
        assert_eq!(shown[3], "fcc = !(fv0 >= fv1)", "true on a NaN");
        assert_eq!(shown[4], "if (!(fv0 >= fv1)) goto $+0xc");
    }

    #[test]
    fn every_mips_float_compare_reads_as_a_test() {
        use hereticus_il::arch::mips::Mips32;
        let expected = [
            "fcc = 0",
            "fcc = unordered(fv0, fv1)",
            "fcc = fv0 == fv1",
            "fcc = !(fv0 < fv1 || fv0 > fv1)",
            "fcc = fv0 < fv1",
            "fcc = !(fv0 >= fv1)",
            "fcc = fv0 <= fv1",
            "fcc = !(fv0 > fv1)",
        ];
        // c.f.d to c.ngt.d: the signaling eight test as the quiet eight do.
        let words: Vec<u32> = (0..16).map(|cond| 0x4622_0030 | cond).collect();
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        let shown = il_lines(&Mips32::BIG, &code, &insns);
        assert_eq!(shown[..8], expected);
        assert_eq!(shown[8..], expected);
    }

    #[test]
    fn each_float_condition_code_keeps_its_own_test() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 7] = [
            0x4622_0032, // c.eq.d fv0, fv1
            0x4620_113c, // c.lt.d fcc1, fv1, fv0
            0x4501_0002, // bc1t $+0xc
            0x4504_0002, // bc1f fcc1, $+0xc
            0x4505_0002, // bc1t fcc1, $+0xc
            0x4509_0002, // bc1t fcc2, $+0xc
            0x4508_0002, // bc1f fcc2, $+0xc
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        assert_eq!(
            il_lines(&Mips32::BIG, &code, &insns),
            [
                "fcc = fv0 == fv1",
                "fcc1 = fv1 < fv0",
                "if (fv0 == fv1) goto $+0xc",
                "if (!(fv1 < fv0)) goto $+0xc",
                "if (fv1 < fv0) goto $+0xc",
                "if (fcc2) goto $+0xc",
                "if (!fcc2) goto $+0xc",
            ]
        );
    }

    #[test]
    fn a_signaling_compare_into_another_code_tests_as_its_quiet_twin() {
        use hereticus_il::arch::mips::Mips32;
        // c.ngt.s fcc3, fa0, fa1: true on a NaN.
        let code: Vec<u8> = 0x460e_633f_u32.to_be_bytes().to_vec();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        assert_eq!(il_lines(&Mips32::BIG, &code, &insns), ["fcc3 = !(fa0 > fa1)"]);
    }

    #[test]
    fn a_branch_on_false_negates_the_float_compare() {
        use hereticus_il::arch::mips::Mips32;
        let words: [u32; 3] = [
            0x4622_0035, // c.ult.d fv0, fv1
            0x4500_0002, // bc1f $+0xc
            0x0000_0000, // nop
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        let shown = il_lines(&Mips32::BIG, &code, &insns);
        assert_eq!(shown[1], "if (fv0 >= fv1) goto $+0xc");
    }

    #[test]
    fn a_conditional_compare_leaves_the_branch_on_the_flags() {
        use hereticus_il::arch::arm32::Arm32;
        // cmp r2, r3; cmpne r6, r3; beq
        let code: Vec<u8> = [0xe152_0003_u32, 0x1156_0003, 0x0a00_0002]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown = il_lines(&Arm32, &code, &insns);
        assert_eq!(shown[1], "if (ne) flags = compare(r6, r3)");
        assert!(shown[2].starts_with("if (flags.Equal) goto"), "{shown:?}");
        assert_eq!(high_in(&Arm32, &code, None)[1], "if (ne) flags = compare(r6, arg4)");
    }

    #[test]
    fn a_conditional_a32_instruction_names_its_condition() {
        use hereticus_il::arch::arm32::Arm32;
        // cmp r2, r3; addne r6, r4, #1
        let code: Vec<u8> =
            [0xe152_0003_u32, 0x1284_6001].iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown = il_lines(&Arm32, &code, &insns);
        assert_eq!(shown[1], "if (ne) r6 = r4 + 1");
        assert_eq!(high_in(&Arm32, &code, None)[0], "flags = compare(arg3, arg4)");
        let a32_condition = |insn: &Insn, op| rules_of(insn).condition(insn, op);
        assert_eq!(a32_condition(&insns[0], Some(Op::Compare)), None, "a compare that always runs");
        assert_eq!(a32_condition(&insns[1], Some(Op::Add)), Some("ne"));
        // mls r0, r1, r2, r3 ends in the letters of a condition.
        let mls = Arm32.decode(&0xe060_3291_u32.to_le_bytes(), 0, 0).expect("the word decodes");
        assert_eq!(hereticus_il::arch::printed_name(&mls), "mls");
        assert_eq!(a32_condition(&mls, Some(Op::MultiplyAdd)), None, "a multiply-subtract");
        // adcs r0, r0, r1 ends in `cs` too, and runs always.
        let adcs = Arm32.decode(&0xe0b0_0001_u32.to_le_bytes(), 0, 0).expect("the word decodes");
        assert_eq!(hereticus_il::arch::printed_name(&adcs), "adcs");
        assert_eq!(a32_condition(&adcs, Some(Op::Add)), None, "an add with carry");
    }

    #[test]
    fn conditional_compares_and_vector_moves_read_plainly() {
        let shown = lines(&[
            0x7a43_1800, // ccmp w0, #3, #0, ne
            0x5400_0040, // b.eq $+0x8
            0x3a41_b862, // ccmn w3, #1, #2, lt
            0x1e21_1400, // fccmp s0, s1, #0, ne
            0x6f00_e400, // movi v0.2d, #0
            0x4f00_2600, // movi v0.4s, #16, lsl #8
            0x6f00_8441, // mvni v1.8h, #2
            0x6f00_d462, // mvni v2.4s, #3, msl #16
            0x0e0c_3c20, // mov w0, v1.s[1]
            0x0e07_3ca4, // umov w4, v5.b[3]
            0x4e0a_2ce6, // smov x6, v7.h[2]
            0x4e0c_1c83, // mov v3.s[1], w4
            0x4e04_0d07, // dup v7.4s, w8
        ]);
        assert_eq!(
            shown,
            [
                "flags = ne ? compare(w0, 3) : nzcv(0)",
                "if (flags.Equal) goto $+0x8",
                "flags = lt ? compare(w3, -1) : nzcv(2)",
                "flags = ne ? compare(s0, s1) : nzcv(0)",
                "v0.2d = 0",
                "v0.4s = 0x10 << 8",
                "v1.8h = ~2",
                "v2.4s = ~(3 msl 16)",
                "w0 = v1.s[1]",
                "w4 = v5.b[3]",
                "x6 = smov(v7.h[2])",
                "v3.s[1] = w4",
                "v7.4s = dup(w8)",
            ]
        );
    }

    #[test]
    fn a_vfp_compare_and_its_moves_read_plainly() {
        use hereticus_il::arch::arm32::Arm32;
        let words: [u32; 8] = [
            0xe150_0001, // cmp r0, r1
            0xeeb4_0b41, // vcmp.f64 d0, d1
            0xeeb5_0ac0, // vcmpe.f32 s0, #0
            0xeef1_fa10, // vmrs APSR_nzcv, fpscr
            0xca00_0000, // bgt $+0x8
            0xec51_0b12, // vmov r0, r1, d2
            0xec43_2b13, // vmov d3, r2, r3
            0xee02_5a10, // vmov s4, r5
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(
            il_lines(&Arm32, &code, &insns)[1..],
            [
                "fpscr = compare(d0, d1)",
                "fpscr = compare(s0, 0)",
                "flags = fpscr",
                "if (flags.SignedGreater) goto $+0x8",
                "r1:r0 = d2",
                "d3 = r3:r2",
                "s4 = r5",
            ]
        );
        let high = high_in(&Arm32, &code, None);
        assert_eq!(high[0], "flags = compare(arg1, arg2)");
        assert_eq!(high[6], "d3 = arg4:arg3", "the pair reads the third and fourth arguments");
        let trees = il_trees_in(&Arm32, &code, &insns, None);
        assert!(trees.iter().all(|(_, tree)| tree.raw_parts() == 0), "{trees:?}");
    }

    /// `deflate_fast` of zlib compares different registers on two paths
    /// that meet at one branch, so the branch names neither compare. Where
    /// both paths follow one compare, the branch names it.
    #[test]
    fn a_branch_where_paths_meet_names_only_a_compare_they_share() {
        let il = |words: &[u32]| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
            il_lines(&Aarch64, &code, &insns)
        };
        let differ = il(&[
            0xb400_0060, // cbz x0, $+0xc
            0x6b02_003f, // cmp w1, w2
            0x1400_0002, // b $+0x8
            0x6b04_007f, // cmp w3, w4
            0x5400_0040, // b.eq $+0x8
            0xd503_201f, // nop
            0xd65f_03c0, // ret
        ]);
        assert_eq!(differ[4], "if (flags.Equal) goto $+0x8", "{differ:?}");
        let same = il(&[
            0x6b02_003f, // cmp w1, w2
            0xb400_0040, // cbz x0, $+0x8
            0xaa05_03e6, // mov x6, x5
            0x5400_0040, // b.eq $+0x8
            0xd503_201f, // nop
            0xd65f_03c0, // ret
        ]);
        assert_eq!(same[3], "if (w1 == w2) goto $+0x8", "{same:?}");
    }

    /// The end of a loop can hold a copy of the compare before the loop,
    /// as in `lua_topointer` of Lua. The test of the loop names it where
    /// both compare the same, and names none where they differ.
    #[test]
    fn the_start_of_a_loop_names_only_a_compare_its_end_shares() {
        let il = |compare_at_the_end: u32| {
            let words = [
                0x7100_1c7f_u32,    // cmp w3, #7
                0x5400_008c,        // b.gt $+0x10
                0xb940_0043,        // ldr w3, [x2]
                compare_at_the_end, // cmp w3, #7
                0x54ff_ffa1,        // b.ne $-0xc
                0xd65f_03c0,        // ret
            ];
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
            il_lines(&Aarch64, &code, &insns)[1].clone()
        };
        assert_eq!(il(0x7100_1c7f), "if (w3 > 7) goto $+0x10");
        // cmp w3, #8
        assert_eq!(il(0x7100_207f), "if (flags.SignedGreater) goto $+0x10");
    }

    /// `isel` picks one of two registers by a bit of the condition
    /// register, and `r0` as the first reads as 0.
    #[test]
    fn a_powerpc_isel_reads_as_a_select_on_its_bit() {
        use hereticus_il::arch::powerpc::PowerPc;
        let words: [u32; 3] = [
            0x7c84_281e, // isel r4, r4, r5, lt
            0x7f7d_c51e, // isel r27, r29, r24, 4*cr5+lt
            0x7c60_189e, // isel r3, 0, r3, eq
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        assert_eq!(
            il_lines(&PowerPc::BIG, &code, &insns),
            ["r4 = cr0.lt ? r4 : r5", "r27 = cr5.lt ? r29 : r24", "r3 = cr0.eq ? 0 : r3"]
        );
        let trees = il_trees_in(&PowerPc::BIG, &code, &insns, None);
        assert!(trees.iter().all(|(_, tree)| tree.raw_parts() == 0), "{trees:?}");
    }

    /// `cror` writes one bit of its field: a branch on the field names no
    /// compare, and a branch on another field still names its own.
    #[test]
    fn a_write_of_a_powerpc_condition_bit_is_no_compare() {
        use hereticus_il::arch::powerpc::PowerPc;
        let words: [u32; 5] = [
            0x2c03_0000, // cmpwi r3, 0
            0x2e84_0000, // cmpwi cr5, r4, 0
            0x4e81_0b82, // cror 4*cr5+lt, gt, gt
            0x4194_0008, // blt cr5, $+0x8
            0x4182_0004, // beq $+0x4
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let lines = il_lines(&PowerPc::BIG, &code, &insns);
        assert_eq!(
            lines[3..],
            ["if (cr5.SignedLess) goto $+0x8", "if (r3 == 0) goto $+0x4"],
            "{lines:?}"
        );
    }

    #[test]
    fn a_mips16e_frame_reads_as_its_stores_and_loads() {
        use hereticus_il::arch::mips16::Mips16;
        // save a0,32,ra,s0; restore 32,ra,s0; save 128; restore 32,ra,s0-s1,a2-a3
        let halfwords: [u16; 7] = [0xf004, 0x64e4, 0x6464, 0x6480, 0xf002, 0x6474, 0x6500];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips16::BIG, &code, 0x1000);
        assert_eq!(
            il_lines(&Mips16::BIG, &code, &insns)[..4],
            [
                "store.32 [sp] = a0; store.32 [sp - 8] = s0, ra; sp = sp - 0x20",
                "s0, ra = load.32 [sp + 0x18]; sp = sp + 0x20",
                "sp = sp - 0x80",
                "a2, a3, s0, s1, ra = load.32 [sp + 0xc]; sp = sp + 0x20",
            ]
        );
        assert!(high_in(&Mips16::BIG, &code, None).is_empty(), "each makes or drops the frame");
    }

    #[test]
    fn a_callee_takes_its_symbol_its_pair_or_its_address() {
        let function = |name: &str, address| hereticus_image::Function {
            name: name.into(),
            address,
            code: Vec::new(),
        };
        let functions = [function("main", 0x100), function("", 0x200), function("", 0x300)];
        let earlier = function("", 0x1f0);
        let paired = PairedLabels::of_pairs([(&earlier, &functions[1])]);
        let (links, space) = (Links::default(), AddressSpace::default());
        let context = |paired| Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let arch = &hereticus_il::arch::aarch64::Aarch64;
        let named = |paired, address| context(paired).callee_at(arch, address);
        assert_eq!(named(None, 0x100).as_deref(), Some("main"));
        assert_eq!(named(None, 0x200).as_deref(), Some("sub_200"));
        assert_eq!(named(Some(&paired), 0x200).as_deref(), Some("sub_1f0"));
        assert_eq!(named(Some(&paired), 0x300).as_deref(), Some("sub_300"), "with no pair");
        assert_eq!(named(Some(&paired), 0x204), None, "inside a function");
    }

    #[test]
    fn a_conditional_return_names_its_condition() {
        use hereticus_il::arch::arm32::Arm32;
        // cmp r1, r3; bxne lr; popne {r11, pc}; bxne r3; bne $+0x8
        let code: Vec<u8> = [0xe151_0003_u32, 0x112f_ff1e, 0x18bd_8800, 0x112f_ff13, 0x1a00_0000]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown = il_lines(&Arm32, &code, &insns);
        assert_eq!(shown[1], "if (ne) return");
        assert!(shown[2].starts_with("if (ne) "), "{shown:?}");
        assert!(shown[2].ends_with("return"), "{shown:?}");
        assert_eq!(shown[3], "if (ne) goto r3");
        assert!(shown[4].starts_with("if (r1 != r3) goto"), "{shown:?}");
        let high = high_in(&Arm32, &code, None);
        assert_eq!(high[1..4], ["if (ne) return", "if (ne) return", "if (ne) goto arg4"]);
    }

    /// A function that calls a named one, `foo`, at `foo` from its start.
    fn calling_foo(arch: &dyn Arch, code: &[u8], foo: u64) -> Vec<String> {
        let functions = [hereticus_image::Function {
            name: "foo".into(),
            address: 0x1000 + foo,
            code: Vec::new(),
        }];
        let (links, space) = (Links::default(), AddressSpace::default());
        let context = Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(arch, code, 0x1000);
        il_lines_in(arch, code, &insns, Some(context))
    }

    /// A call through a register names the callee it holds on every path
    /// that reaches the call, not the callee loaded last in the code.
    #[test]
    fn a_call_through_a_register_names_what_every_path_loads() {
        let words: [u32; 9] = [
            0xf000_001a, // 0x1000 adrp x26, 0x4000
            0xf940_075a, // 0x1004 ldr x26, [x26, #8]: strcmp
            0xb400_00a0, // 0x1008 cbz x0, 0x101c
            0xf000_001a, // 0x100c adrp x26, 0x4000
            0xf940_0b5a, // 0x1010 ldr x26, [x26, #16]: free
            0xd63f_0340, // 0x1014 blr x26, from 0x1010 and 0x1020
            0xd65f_03c0, // 0x1018 ret
            0xd63f_0340, // 0x101c blr x26, from 0x1008 only
            0x17ff_fffd, // 0x1020 b 0x1014
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let links = Links::of_parts(
            vec![(0x4000, vec![0; 0x18])],
            BTreeMap::from([(0x4008, "strcmp".to_string()), (0x4010, "free".to_string())]),
        );
        let space = AddressSpace::default();
        let context = Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        let shown = il_lines_in(&Aarch64, &code, &insns, Some(context));
        assert_eq!(shown[5], "call x26", "strcmp on one path, free on the other");
        assert_eq!(shown[7], "call strcmp");
        // The pages fold into the loads, and `x26` keeps its name where two
        // paths load two callees into it.
        assert_eq!(
            hil_statements_in(&Aarch64, &code, &insns, Some(context))
                .into_iter()
                .map(|line| line.text)
                .collect::<Vec<_>>(),
            [
                "x26 = load.64 [@strcmp]",
                "if (arg1 == 0) goto $+0x14",
                "x26 = load.64 [@free]",
                "ret = x26()",
                "return",
                "ret = strcmp(arg1, arg2)",
                "goto $-0xc",
            ]
        );
    }

    /// An A32 load of a pool word that holds the address of a text, in an
    /// image linked high, reads as the address of the text.
    #[test]
    fn a_pool_word_of_a_text_reads_as_its_address() {
        use hereticus_il::arch::arm32::Arm32;
        let base = 0x8000;
        // ldr r1, [pc, -0x4]: the word after it holds the text's address.
        let words = [0xe51f_1004_u32, base + 0x100];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut image = code.clone();
        image.resize(0x100, 0);
        image.extend(b"GET /tmui\0next\0");
        let links = Links::of_parts(vec![(u64::from(base), image)], BTreeMap::new());
        let space = AddressSpace::of_raw_image(u64::from(base), 0x200);
        let context = Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&Arm32, &code, u64::from(base));
        let shown = il_lines_in(&Arm32, &code, &insns, Some(context));
        assert_eq!(shown[0], "r1 = &\"GET /tmui\"");
    }

    #[test]
    fn an_it_shows_no_line_and_its_call_keeps_the_condition() {
        use hereticus_il::arch::thumb::Thumb2;
        // cmp r0, #0; it ne; blne foo; bx lr; foo: bx lr
        let halfwords: [u16; 6] = [0x2800, 0xbf18, 0xf000, 0xf801, 0x4770, 0x4770];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_le_bytes()).collect();
        assert_eq!(
            calling_foo(&Thumb2, &code, 0xa),
            ["flags = compare(r0, 0)", "if (ne) call foo", "return", "return"]
        );
        assert_eq!(high_in(&Thumb2, &code, None)[0], "flags = compare(arg1, 0)");
    }

    #[test]
    fn a_conditional_a32_call_keeps_its_condition() {
        use hereticus_il::arch::arm32::Arm32;
        // cmp r0, #0; blne foo; bx lr; foo: bx lr
        let words: [u32; 4] = [0xe350_0000, 0x1b00_0000, 0xe12f_ff1e, 0xe12f_ff1e];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(calling_foo(&Arm32, &code, 0xc)[1], "if (ne) call foo");
    }

    #[test]
    fn the_mips16e_global_pointer_reads_as_one_line() {
        use hereticus_il::arch::mips16::Mips16;
        // The opening of `adler32_combine_` in zlib, by GCC 14 at `-Os`.
        let halfwords: [u16; 7] = [0xf000, 0x6a02, 0xf0a8, 0x0b0c, 0xf400, 0x3240, 0xe269];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips16::BIG, &code, 0x1000);
        assert_eq!(il_lines(&Mips16::BIG, &code, &insns), ["v0 = _gp"]);
        assert_eq!(high_in(&Mips16::BIG, &code, None), ["v0 = _gp"]);
    }

    #[test]
    fn a_constant_built_alone_is_no_global_pointer() {
        use hereticus_il::arch::mips::Mips32;
        // lui gp, 0x2; addiu gp, gp, 0x59ec; with no `addu` of `t9`
        let words: [u32; 2] = [0x3c1c_0002, 0x279c_59ec];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        assert_eq!(il_lines(&Mips32::BIG, &code, &insns).len(), 2);
    }

    #[test]
    fn what_the_il_does_not_name_reads_as_the_decoder_printed_it() {
        let shown = lines(&[0xd503_3fdf]); // isb
        assert_eq!(shown, ["isb"]);
    }

    /// Each operand reads by its name from the lift, so an operand that
    /// prints as two words, as a shifted register, still pairs with the
    /// operand it is, and an `rsb` reads its values the way it subtracts.
    #[test]
    fn each_operand_reads_by_its_name_from_the_lift() {
        use hereticus_il::arch::arm32::Arm32;
        use hereticus_il::arch::mips::Mips32;
        let words = |words: &[u32], order: fn(u32) -> [u8; 4]| -> Vec<u8> {
            words.iter().flat_map(|&word| order(word)).collect()
        };
        let shown = |arch: &dyn Arch, code: Vec<u8>| {
            let (insns, _) = decode_all(arch, &code, 0x1000);
            il_lines(arch, &code, &insns)
        };
        assert_eq!(
            lines(&[
                0x1b00_7c21, // mul w1, w1, w0
                0xeb23_c05f, // cmp x2, w3, sxtw
                0x4cc8_7000, // ld1 {v0.16b}, [x0], x8
            ]),
            [
                "w1 = w1 * w0",
                "flags = compare(x2, (w3 sxtw))",
                "{v0.16b} = load [x0]; x0 = x0 + x8",
            ]
        );
        let a32 = [
            0xe265_5001, // rsb r5, r5, #1
            0xe1a0_0110, // lsl r0, r0, r1
            0xe151_0203, // cmp r1, r3, lsl #4
            0xe52d_e004, // push {lr}, as str lr, [sp, #-4]!
            0xe262_2000, // neg r2, r2
            0xe49d_f004, // pop {pc}, as ldr pc, [sp], #4
        ];
        assert_eq!(
            shown(&Arm32, words(&a32, u32::to_le_bytes)),
            [
                "r5 = 1 - r5",
                "r0 = r0 << r1",
                "flags = compare(r1, (r3 lsl 4))",
                "store.32 [sp - 4] = lr; sp = sp - 4",
                "r2 = -r2",
                "pc = load.32 [sp]; sp = sp + 4",
            ]
        );
        // `push {lr}` saves, and nothing reads the flags of the compare, so
        // neither shows a line.
        assert_eq!(
            high_in(&Arm32, &words(&a32, u32::to_le_bytes), None),
            ["r5 = 1 - r5", "r0 = arg1 << arg2", "r2 = -arg3", "pc = load.32 [sp]; sp = sp + 4",]
        );
        // mthi v0, ac1; mthi writes ac1, and ac0 is hi and lo.
        let mips = [0x0040_0811, 0x0040_0013];
        assert_eq!(shown(&Mips32::BIG, words(&mips, u32::to_be_bytes)), ["ac1 = v0", "lo = v0"]);
    }

    #[test]
    fn an_operand_left_out_reads_as_what_it_holds() {
        let x = |number| Operand::Reg(Reg::General(number));
        let name = |text: &str| match text {
            "" => left_out(),
            text => Expr::Name(text.to_string()),
        };
        let trees = |names: &[&str]| names.iter().map(|text| name(text)).collect::<Vec<_>>();
        let zero = Expr::Const(Constant::decimal(0));
        // cset w0, ne: a csinc of the zero register twice.
        assert_eq!(
            operand_trees(
                &[x(0), Operand::Zero, Operand::Zero, Operand::Other],
                &trees(&["w0", "", "", "ne"])
            ),
            Some(vec![name("w0"), zero.clone(), zero, name("ne")])
        );
        // cneg x0, x1, ne names x1 once for two operands.
        assert_eq!(
            operand_trees(&[x(0), x(1), x(1), Operand::Other], &trees(&["x0", "", "x1", "eq"])),
            Some(trees(&["x0", "x1", "x1", "eq"]))
        );
        assert_eq!(
            operand_trees(&[x(0)], &[left_out()]),
            Some(vec![left_out()]),
            "nothing to read"
        );
        assert_eq!(operand_trees(&[x(0)], &[]), None, "the trees do not match the operands");
    }

    #[test]
    fn a_tree_names_what_it_is() {
        let memory = Expr::Memory(Box::new(Expr::Name("x1".to_string())));
        assert!(is_memory(&memory));
        assert!(is_memory(&Expr::Raw("[\"text\"]".to_string())));
        assert!(!is_memory(&Expr::Name("x1".to_string())));
        let symbol = Expr::AddressOf(Symbol::Named("table".to_string()));
        let sum = build::binary(BinaryOp::Add, symbol.clone(), Expr::Const(Constant::hex(4)));
        assert!(is_address_of(&symbol) && is_address_of(&sum));
        assert!(!is_address_of(&Expr::Const(Constant::hex(4))));
        let width = hereticus_il::Width::Bits32;
        assert_eq!(loaded(width, &memory).to_string(), "load.32 [x1]");
        assert_eq!(loaded(width, &Expr::Name("x1".to_string())).to_string(), "x1");
        let negative = Expr::Unary(UnaryOp::Negate, Box::new(Expr::Const(Constant::hex(4))));
        assert_eq!(negated(&negative).to_string(), "0x4");
        assert_eq!(negated(&loaded(width, &memory)).to_string(), "-(load.32 [x1])");
        assert_eq!(negated(&Expr::Name("r1".to_string())).to_string(), "-r1");
        assert_eq!(address_of(&memory, Position::Fixed).to_string(), "&[x1]");
        assert_eq!(
            address_of(&Expr::Name("page".to_string()), Position::Moves).to_string(),
            "@page"
        );
        assert_eq!(address_of(&Expr::Relative(8), Position::Fixed).to_string(), "&$+0x8");
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("a hex byte"))
            .collect()
    }

    // Each test below shows a loop in an `if`, as `llvm-mc` assembles it:
    // the body of the loop sits two levels deep, and the branch back one.

    /// x86 code from `llvm-mc --triple=x86_64 -x86-asm-syntax=intel`.
    fn x86_lines(code: &str) -> Vec<String> {
        use hereticus_il::arch::x86::X86;
        let code = hex(code);
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        il_lines(&X86::BITS64, &code, &insns)
    }

    /// A call of the next instruction pushes its own address, which the
    /// `pop` after it reads, as 32-bit PIC code finds its table. It calls
    /// nothing.
    #[test]
    fn a_call_of_the_next_instruction_pushes_its_address() {
        use hereticus_il::arch::x86::X86;
        // call $+5; pop ebx
        let code = hex("e8000000005b");
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        assert_eq!(
            il_lines(&X86::BITS32, &code, &insns),
            [
                "store.32 [esp - 0x4] = @0x1005; esp = esp - 0x4",
                "ebx = load.32 [esp]; esp = esp + 0x4"
            ]
        );
        // call $+0x15 calls a function.
        let code = hex("e810000000");
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        assert_eq!(il_lines(&X86::BITS32, &code, &insns), ["call $+0x15"]);
    }

    /// A `lea` reads no memory: it puts the address of its operand in the
    /// register, as `&` does.
    #[test]
    fn a_lea_names_the_address_it_forms() {
        // lea rdi, [rdx + 0x7f]; lea rax, [rsp + 0xa0]; lea rdx, [r13 + 4*r13]
        let shown = x86_lines("488d7a7f488d8424a00000004b8d54ad00");
        assert_eq!(shown, ["rdi = &[rdx + 0x7f]", "rax = &[rsp + 0xa0]", "rdx = &[r13 + 4*r13]"]);
    }

    /// An operation that sets the flags from its result replaces the
    /// compare before it: the branch tests the result against zero.
    #[test]
    fn a_branch_after_a_sub_tests_its_result_on_x86() {
        // loop: test rdi, rdi; sub rdi, 1; jne loop
        let shown = x86_lines("4885ff4883ef0175f7");
        assert_eq!(shown[2], "if (rdi != 0) goto $-0x7", "{shown:?}");
        // cmp rdi, 5; and rsi, rax; je $+0x2
        let shown = x86_lines("4883ff054821c67400");
        assert_eq!(shown[2], "if (rsi == 0) goto $+0x2", "{shown:?}");
        // cmp rdi, 5; sub rsi, 1; jl $+0x2: a signed less needs the value
        // before the sub.
        let shown = x86_lines("4883ff054883ee017c00");
        assert_eq!(shown[2], "if (flags.SignedLess) goto $+0x2", "{shown:?}");
    }

    /// A shift by a constant that is not 0 sets the zero flag from its
    /// result. A shift by a register can shift by 0 and keep the flags, and
    /// a rotate writes only the carry, so a branch after either tests only
    /// the flags.
    #[test]
    fn a_branch_after_a_shift_tests_its_result_where_it_can_on_x86() {
        // cmp rdi, 5; shl rsi, 1; jne $+0x2
        let shown = x86_lines("4883ff0548d1e67500");
        assert_eq!(shown[2], "if (rsi != 0) goto $+0x2", "{shown:?}");
        // cmp rdi, 5; shl rsi, cl; jne; cmp rdi, 5; rol rsi, 3; jne
        let shown = x86_lines("4883ff0548d3e675004883ff0548c1c6037500");
        assert_eq!(shown[2], "if (flags.NotEqual) goto $+0x2", "{shown:?}");
        assert_eq!(shown[5], "if (flags.NotEqual) goto $+0x2", "{shown:?}");
        // cmp rdi, 5; mov rsi, rax; jne $+0x2: a move keeps the flags.
        let shown = x86_lines("4883ff054889c67500");
        assert_eq!(shown[2], "if (rdi != 5) goto $+0x2", "{shown:?}");
    }

    /// The carry after an add says that the sum overflowed, and after a
    /// subtract that it borrowed. x86 sets the carry flag on a borrow, and
    /// ARM clears it.
    #[test]
    fn a_branch_on_the_carry_after_an_add_or_a_subtract_names_it() {
        let tests = |lines: Vec<String>| -> Vec<String> {
            lines
                .iter()
                .filter_map(|line| line.strip_prefix("if (")?.split(") goto").next())
                .map(str::to_string)
                .collect()
        };
        // add eax, edx; jb; jae; jo
        assert_eq!(tests(x86_lines("01d0720473027000")), ["carry", "!carry", "overflow"]);
        // sub eax, edx; jb; jae
        assert_eq!(tests(x86_lines("29d072027300")), ["borrow", "!borrow"]);
        // cmp rdi, 5; inc eax; jb; je: `inc` keeps the carry of the code
        // before it, and sets the zero flag.
        assert_eq!(tests(x86_lines("4883ff05ffc072027400")), ["flags.UnsignedLess", "eax == 0"]);
        // adds r1, r4, r6; bhs; blo; subs r2, r2, #1; blo; bvs
        use hereticus_il::arch::arm32::Arm32;
        let code = hex("061094e00300002a0200003a012052e20000003affffff6a");
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let arm = tests(il_lines(&Arm32, &code, &insns));
        assert_eq!(arm, ["carry", "!carry", "borrow", "overflow"]);
        // adds x1, x1, x2; b.cs; b.cc
        let code = hex("210002ab4200005423000054");
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        assert_eq!(tests(il_lines(&Aarch64, &code, &insns)), ["carry", "!carry"]);
    }

    #[test]
    fn a_branch_after_adds_tests_its_result_on_aarch64() {
        let shown = lines(&[
            0xf100_0c1f, // cmp x0, #3
            0xb100_0421, // adds x1, x1, #1
            0x5400_0040, // b.eq $+0x8
            0x5400_002b, // b.lt $+0x4
        ]);
        assert_eq!(shown[2], "if (x1 == 0) goto $+0x8");
        assert_eq!(shown[3], "if (flags.SignedLess) goto $+0x4");
    }

    /// A conditional `addsne` sets the flags only where it runs, so the
    /// branch after it names neither compare.
    #[test]
    fn a_branch_after_a_conditional_adds_tests_only_the_flags_on_a32() {
        use hereticus_il::arch::arm32::Arm32;
        let words: [u32; 3] = [
            0xe350_0003, // cmp r0, #3
            0x1291_1001, // addsne r1, r1, #1
            0x0a00_0000, // beq $+0x8
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown = il_lines(&Arm32, &code, &insns);
        assert_eq!(shown[2], "if (flags.Equal) goto $+0x8", "{shown:?}");
    }
}
