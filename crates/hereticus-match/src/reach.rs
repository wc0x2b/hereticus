//! What reaches a place in a binary, and what a function reaches, through any
//! number of calls.
//!
//! [`xrefs_to`](crate::xrefs::xrefs_to) and
//! [`call_sites_of`](crate::references::call_sites_of) give one level. This
//! module asks again for each function that they give.
//!
//! # Example
//!
//! Find the callers of a function, and their callers:
//!
//! ```
//! use hereticus_image::{Binary, Isa};
//! use hereticus_match::reach::{Depth, Next, callers_of};
//!
//! // bl 0x1008; ret; bl 0x1010; ret; ret
//! let code: Vec<u8> = [0x9400_0002_u32, 0xd65f_03c0, 0x9400_0002, 0xd65f_03c0, 0xd65f_03c0]
//!     .iter()
//!     .flat_map(|word| word.to_le_bytes())
//!     .collect();
//! let binary = Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads");
//! let steps = callers_of(&binary, 0x1010, Depth::All).expect("the address is loaded");
//! let found: Vec<_> = steps.iter().map(|step| (step.depth, step.edge.from, step.next)).collect();
//! assert_eq!(found, [(1, 0x1008, Next::Listed), (2, 0x1000, Next::End)]);
//! ```

use core::num::NonZeroUsize;
use core::ops::Range;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};

use hereticus_image::{Binary, Function};
use rayon::prelude::*;

use crate::references::{Destination, Reference, calls_from, references_of};
use crate::xrefs::{Reader, Targets, Xref, XrefError, XrefKind, code_address, function_at};

/// How many levels of calls to follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    Levels(NonZeroUsize),
    All,
}

impl Depth {
    fn ends_at(self, level: usize) -> bool {
        match self {
            Self::Levels(levels) => level >= levels.get(),
            Self::All => false,
        }
    }
}

/// One reference or call on the way from the place that was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step<Edge> {
    pub edge: Edge,
    /// 1 for a step from the place that was asked for.
    pub depth: usize,
    pub next: Next,
}

/// What follows a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Nothing that the code shows.
    End,
    /// The steps after this one that are one level deeper.
    Listed,
    /// The steps that follow another step to the same function, or that start
    /// the list.
    Elsewhere,
    /// Steps that the [`Depth`] leaves out.
    Cut,
}

/// The references to `address` in `binary`, and the references to each
/// function that holds one, as far as `depth`.
///
/// Each step comes before the steps that follow it. The steps of a function
/// are listed once, at the least depth that it has.
///
/// A function follows where it calls or jumps to the place, or where it uses
/// an `address` of data. Code that only forms the address of a function, and
/// data that holds it, can pass it to any caller, so nothing follows them.
pub fn callers_of(
    binary: &Binary,
    address: u64,
    depth: Depth,
) -> Result<Vec<Step<Xref>>, XrefError> {
    let reader = Reader::new(binary)?;
    let address = reader.loaded_address(address)?;
    let functions = &binary.functions;
    let wanted = functions.iter().map(|function| function.address).chain([address]).collect();
    let references = Targets::new(reader, wanted).references();
    let steps_to = |address: u64, is_code: bool| -> Vec<(Xref, Option<usize>)> {
        let found = references.get(&address).into_iter().flatten();
        found.map(|&xref| (xref, user_of(&xref, is_code))).collect()
    };
    let is_code = function_at(functions, address).is_some();
    let root = Root {
        function: functions.iter().position(|function| function.address == address),
        edges: steps_to(address, is_code),
    };
    Ok(walk(functions, root, depth, |index| steps_to(functions[index].address, true)))
}

/// The function that reaches a place through `xref`, where the place is code
/// or data.
fn user_of(xref: &Xref, is_code: bool) -> Option<usize> {
    match xref.kind {
        XrefKind::Call | XrefKind::Jump | XrefKind::Branch => xref.function,
        XrefKind::Address => xref.function.filter(|_| !is_code),
        XrefKind::Pointer => None,
    }
}

/// The calls of the function `index` of `binary`, and the calls of each
/// function that they reach, as far as `depth`.
///
/// Each step comes before the steps that follow it. The steps of a function
/// are listed once, at the least depth that it has.
///
/// # Panics
///
/// Panics if `binary` has no function `index`.
pub fn callees_of(
    binary: &Binary,
    index: usize,
    depth: Depth,
) -> Result<Vec<Step<Reference>>, XrefError> {
    let reader = Reader::new(binary)?;
    let steps_from = |index: usize| -> Vec<(Reference, Option<usize>)> {
        let calls = calls_from(reader, index).into_iter();
        calls
            .map(|call| {
                let callee = match call.to {
                    Destination::Function(callee) => Some(callee),
                    Destination::Import(_) | Destination::Address(_) => None,
                };
                (call, callee)
            })
            .collect()
    };
    let root = Root { function: Some(index), edges: steps_from(index) };
    Ok(walk(&binary.functions, root, depth, steps_from))
}

/// The nearest way from a set of functions to each function that they reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routes {
    /// What calls the function at each address on the way to it, and `None`
    /// for one that a route starts at.
    callers: HashMap<u64, Option<usize>>,
}

impl Routes {
    /// Follow the calls of the functions `starts` of `binary`, the calls of
    /// their callees, and so on.
    ///
    /// A call through a pointer whose value the code does not show is not
    /// followed, so a function with no route can still be reached.
    ///
    /// # Panics
    ///
    /// Panics if `binary` has no function at one of the indexes `starts`.
    pub fn from_functions(binary: &Binary, starts: &[usize]) -> Result<Self, XrefError> {
        let reader = Reader::new(binary)?;
        let address_of = |index: usize| binary.functions[index].address;
        let mut callers = HashMap::new();
        let mut level: Vec<usize> = Vec::new();
        for &start in starts {
            if callers.insert(address_of(start), None).is_none() {
                level.push(start);
            }
        }
        while !level.is_empty() {
            let calls: Vec<(usize, Vec<Reference>)> =
                level.par_iter().map(|&caller| (caller, calls_from(reader, caller))).collect();
            level.clear();
            for (caller, call) in calls
                .into_iter()
                .flat_map(|(caller, calls)| calls.into_iter().map(move |call| (caller, call)))
            {
                let Destination::Function(callee) = call.to else { continue };
                if let Entry::Vacant(vacant) = callers.entry(address_of(callee)) {
                    vacant.insert(Some(caller));
                    level.push(callee);
                }
            }
        }
        Ok(Self { callers })
    }

    /// The functions of `binary` on the nearest route to the one at
    /// `address`, from the start of the route on. `binary` is the one that
    /// the routes are of.
    pub fn to(&self, binary: &Binary, address: u64) -> Option<Vec<usize>> {
        let mut caller = *self.callers.get(&address)?;
        let last = binary.functions.partition_point(|function| function.address < address);
        let mut route = vec![last];
        while let Some(index) = caller {
            route.push(index);
            caller = self.callers[&binary.functions[index].address];
        }
        route.reverse();
        Some(route)
    }
}

/// The most function pointers a struct may hold for a route to follow it. The
/// kallsyms and the export tables of a kernel list most of its functions, so to
/// follow one would reach nearly everything, which tells a user nothing.
const LARGEST_TABLE: usize = 256;

/// The most bytes from the base of a struct to a function pointer that belongs
/// to it. A kernel struct of function pointers, as `file_operations`, is a few
/// hundred bytes. A pointer further than this belongs to a later struct.
const LARGEST_STRUCT: u64 = 0x800;

/// How a route goes from one function to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hop {
    /// A call that the code shows.
    Call,
    /// A function pointer in a struct whose base the function before forms. The
    /// code that reads the struct at run time does the call, so the route is
    /// likely but not sure.
    Table,
}

/// One function on a route, and how the route reaches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waypoint {
    pub function: usize,
    /// How the route reaches `function`, or `None` at the start of the route.
    pub hop: Option<Hop>,
}

/// What a set of functions reaches, by calls and by the function pointers of the
/// structs that the reached code forms the address of.
///
/// [`Routes`] follows calls alone. This also follows a struct: when reached
/// code forms the base of a struct of data, the functions that the struct holds
/// as pointers are reached too. A kernel calls most of its code that way, as
/// through `file_operations`, so this reaches far more of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    /// For each reached function, by its address, the function before it on the
    /// nearest route and the hop to it, or `None` before a start.
    via: HashMap<u64, Option<(usize, Hop)>>,
    /// The functions that a struct holds as a pointer, reached or not. Untrusted
    /// input may reach one, because code that the init wires calls it.
    in_struct: HashSet<usize>,
    /// The functions that form, read or write the data at each address, reached
    /// or not.
    touch: HashMap<u64, Vec<usize>>,
}

impl Reach {
    /// Follow the calls and the structs of the functions `starts` of `binary`,
    /// and so on from each function that they reach.
    ///
    /// # Panics
    ///
    /// Panics if `binary` has no function at one of the indexes `starts`.
    pub fn from_functions(binary: &Binary, starts: &[usize]) -> Result<Self, XrefError> {
        let reader = Reader::new(binary)?;
        let formed = formed_addresses(binary);
        let structs = struct_members(binary, &formed);
        let in_struct = structs.values().flatten().copied().collect();
        let address_of = |index: usize| binary.functions[index].address;

        let mut via: HashMap<u64, Option<(usize, Hop)>> = HashMap::new();
        let mut level: Vec<usize> = Vec::new();
        for &start in starts {
            if via.insert(address_of(start), None).is_none() {
                level.push(start);
            }
        }
        while !level.is_empty() {
            let calls: Vec<(usize, Vec<Reference>)> =
                level.par_iter().map(|&from| (from, calls_from(reader, from))).collect();
            level.clear();
            for (from, references) in calls {
                let mut reach = |to: usize, hop: Hop, level: &mut Vec<usize>| {
                    if let Entry::Vacant(vacant) = via.entry(address_of(to)) {
                        vacant.insert(Some((from, hop)));
                        level.push(to);
                    }
                };
                for reference in references {
                    if let Destination::Function(callee) = reference.to {
                        reach(callee, Hop::Call, &mut level);
                    }
                }
                for base in &formed[from] {
                    let members =
                        structs.get(base).filter(|members| members.len() <= LARGEST_TABLE);
                    for &member in members.into_iter().flatten() {
                        reach(member, Hop::Table, &mut level);
                    }
                }
            }
        }
        let mut touch: HashMap<u64, Vec<usize>> = HashMap::new();
        for (index, addresses) in formed.iter().enumerate() {
            for &address in addresses {
                touch.entry(address).or_default().push(index);
            }
        }
        Ok(Self { via, in_struct, touch })
    }

    /// The functions on the nearest route to the one at `address`, from the
    /// start of the route on, with the hop to each. `binary` is the one that the
    /// reach is of. `None` where no route reaches there.
    pub fn route_to(&self, binary: &Binary, address: u64) -> Option<Vec<Waypoint>> {
        let mut step = *self.via.get(&address)?;
        let at = binary.functions.partition_point(|function| function.address < address);
        let mut route = vec![Waypoint { function: at, hop: None }];
        while let Some((from, hop)) = step {
            route.last_mut().expect("the route has the reached function").hop = Some(hop);
            route.push(Waypoint { function: from, hop: None });
            step = self.via[&binary.functions[from].address];
        }
        route.reverse();
        Some(route)
    }

    /// Whether a struct of the binary holds the function `index` as a pointer.
    /// Untrusted input may reach such a function even where no route does.
    pub fn in_struct(&self, index: usize) -> bool {
        self.in_struct.contains(&index)
    }

    /// The nearest route to code that forms, reads or writes the data at
    /// `address`. The route ends at the function that does. `None` where no
    /// reached function touches the address.
    pub fn route_to_data(&self, binary: &Binary, address: u64) -> Option<Vec<Waypoint>> {
        self.touch
            .get(&address)?
            .iter()
            .filter_map(|&index| self.route_to(binary, binary.functions[index].address))
            .min_by_key(Vec::len)
    }

    /// Whether any code of the binary forms, reads or writes the data at
    /// `address`, reached or not.
    pub fn touches(&self, address: u64) -> bool {
        self.touch.contains_key(&address)
    }
}

/// For each function of `binary`, the addresses that its code forms. A function
/// that forms the base of a struct is a table hop from it.
fn formed_addresses(binary: &Binary) -> Vec<Vec<u64>> {
    (0..binary.functions.len())
        .into_par_iter()
        .map(|index| {
            references_of(binary, index)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|reference| match reference.to {
                    Destination::Address(address) => Some(address),
                    _ => None,
                })
                .collect()
        })
        .collect()
}

/// The functions that each struct of `binary` holds as a pointer, by the base
/// address of the struct. A base is an address that some function forms; a
/// pointer belongs to the nearest base at or before it, within
/// [`LARGEST_STRUCT`] bytes.
fn struct_members(binary: &Binary, formed: &[Vec<u64>]) -> HashMap<u64, Vec<usize>> {
    let bases: Vec<u64> =
        formed.iter().flatten().copied().collect::<BTreeSet<_>>().into_iter().collect();
    let width = binary.isa.address_width();
    let at_start = |value: u64| {
        let address = code_address(binary, value);
        function_at(&binary.functions, address).filter(|&i| binary.functions[i].address == address)
    };
    let mut members: HashMap<u64, Vec<usize>> = HashMap::new();
    for (address, value) in binary.links.words(width, binary.isa.byte_order()) {
        let Some(index) = at_start(value) else { continue };
        let before = bases.partition_point(|&base| base <= address);
        let Some(&base) = before.checked_sub(1).map(|last| &bases[last]) else { continue };
        if address - base < LARGEST_STRUCT {
            members.entry(base).or_default().push(index);
        }
    }
    members
}

/// Where a walk starts.
struct Root<Edge> {
    /// The function there, where one starts there.
    function: Option<usize>,
    /// Each edge from there, with the function that it leads to.
    edges: Vec<(Edge, Option<usize>)>,
}

/// Follow the edges from `root`, where `edges_of` gives those of a function.
///
/// The walk takes one level after the other. With depth first, a function met
/// at the last level would hide the callers that it has room for at a lower
/// one.
fn walk<Edge, EdgesOf>(
    functions: &[Function],
    root: Root<Edge>,
    depth: Depth,
    edges_of: EdgesOf,
) -> Vec<Step<Edge>>
where
    EdgesOf: Fn(usize) -> Vec<(Edge, Option<usize>)>,
{
    // Aliases start at one address, so the address names the function. What
    // is kept is what follows the next step to it.
    let mut met: HashMap<u64, Next> = HashMap::new();
    if let Some(index) = root.function {
        met.insert(functions[index].address, Next::Elsewhere);
    }
    let mut nodes: Vec<Node<Edge>> = Vec::new();
    let top = add_level(&mut nodes, root.edges, 1);
    let mut at = 0;
    while at < nodes.len() {
        if let Some(index) = nodes[at].leads_to {
            let address = functions[index].address;
            let level = nodes[at].step.depth;
            nodes[at].step.next = match met.get(&address) {
                Some(&next) => next,
                None => {
                    let edges = edges_of(index);
                    let (next, next_time) = match edges.is_empty() {
                        true => (Next::End, Next::End),
                        false if depth.ends_at(level) => (Next::Cut, Next::Cut),
                        false => {
                            nodes[at].below = add_level(&mut nodes, edges, level + 1);
                            (Next::Listed, Next::Elsewhere)
                        }
                    };
                    met.insert(address, next_time);
                    next
                }
            };
        }
        at += 1;
    }
    in_reading_order(nodes, top)
}

/// A step, before the steps that follow it are put after it.
struct Node<Edge> {
    step: Step<Edge>,
    leads_to: Option<usize>,
    /// Where the nodes that follow this one are.
    below: Range<usize>,
}

/// Add a node for each of `edges`, and give where they are.
fn add_level<Edge>(
    nodes: &mut Vec<Node<Edge>>,
    edges: Vec<(Edge, Option<usize>)>,
    depth: usize,
) -> Range<usize> {
    let first = nodes.len();
    nodes.extend(edges.into_iter().map(|(edge, leads_to)| Node {
        step: Step { edge, depth, next: Next::End },
        leads_to,
        below: 0..0,
    }));
    first..nodes.len()
}

/// The steps of `nodes` from those at `top` on, each before the steps that
/// follow it.
fn in_reading_order<Edge>(nodes: Vec<Node<Edge>>, top: Range<usize>) -> Vec<Step<Edge>> {
    let mut nodes: Vec<Option<Node<Edge>>> = nodes.into_iter().map(Some).collect();
    let mut steps = Vec::with_capacity(nodes.len());
    let mut ahead: Vec<usize> = top.rev().collect();
    while let Some(at) = ahead.pop() {
        let node = nodes[at].take().expect("each node follows one other");
        ahead.extend(node.below.rev());
        steps.push(node.step);
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use Next::{Cut, Elsewhere, End, Listed};
    use hereticus_image::Isa;

    const BASE: u64 = 0x1000;
    const RET: u32 = 0xd65f_03c0;

    /// A raw AArch64 image of `functions`, one after the other from `BASE`.
    fn image(functions: &[&[u32]]) -> Binary {
        let bytes = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let binary = Binary::parse_raw(&bytes(&functions.concat()), BASE, Isa::Aarch64)
            .expect("the code reads");
        let mut address = BASE;
        let functions = functions.iter().map(|words| {
            let code = bytes(words);
            let function = Function { name: String::new(), address, code };
            address += function.code.len() as u64;
            function
        });
        Binary { functions: functions.collect(), ..binary }
    }

    fn levels(levels: usize) -> Depth {
        Depth::Levels(NonZeroUsize::new(levels).expect("a depth is at least 1"))
    }

    fn callers(binary: &Binary, address: u64, depth: Depth) -> Vec<(usize, u64, Next)> {
        let steps = callers_of(binary, address, depth).expect("the address is loaded");
        steps.iter().map(|step| (step.depth, step.edge.from, step.next)).collect()
    }

    fn callees(binary: &Binary, index: usize, depth: Depth) -> Vec<(usize, u64, Next)> {
        let steps = callees_of(binary, index, depth).expect("each address names one place");
        steps.iter().map(|step| (step.depth, step.edge.from, step.next)).collect()
    }

    /// `a` calls `b` and `d`, `b` calls `c`, and `c` calls `d`, so `d` is one
    /// call and three calls from `a`. `d` calls `e`.
    fn diamond() -> Binary {
        image(&[
            &[0x9400_0003, 0x9400_0006, RET], // a, 0x1000: bl 0x100c; bl 0x101c
            &[0x9400_0002, RET],              // b, 0x100c: bl 0x1014
            &[0x9400_0002, RET],              // c, 0x1014: bl 0x101c
            &[0x9400_0002, RET],              // d, 0x101c: bl 0x1024
            &[RET],                           // e, 0x1024
        ])
    }

    #[test]
    fn a_function_is_followed_where_it_is_nearest() {
        let expected = [
            (1, 0x1000, Listed),
            (2, 0x100c, Listed),
            (3, 0x1014, Elsewhere),
            (1, 0x1004, Listed),
            (2, 0x101c, End),
        ];
        assert_eq!(callees(&diamond(), 0, Depth::All), expected);
    }

    #[test]
    fn the_depth_cuts_only_what_has_more() {
        let binary = diamond();
        assert_eq!(callees(&binary, 0, levels(1)), [(1, 0x1000, Cut), (1, 0x1004, Cut)]);
        let two = [(1, 0x1000, Listed), (2, 0x100c, Cut), (1, 0x1004, Listed), (2, 0x101c, End)];
        assert_eq!(callees(&binary, 0, levels(2)), two);
        let up = [(1, 0x101c, Listed), (2, 0x1004, End), (2, 0x1014, Cut)];
        assert_eq!(callers(&binary, 0x1024, levels(2)), up);
    }

    #[test]
    fn a_cycle_ends() {
        let binary = image(&[
            &[0x9400_0002, RET], // 0x1000: bl 0x1008
            &[0x97ff_fffe, RET], // 0x1008: bl 0x1000
        ]);
        let expected = [(1, 0x1000, Listed), (2, 0x1008, Elsewhere)];
        assert_eq!(callees(&binary, 0, Depth::All), expected);
        let expected = [(1, 0x1008, Listed), (2, 0x1000, Elsewhere)];
        assert_eq!(callers(&binary, BASE, Depth::All), expected);
    }

    /// A function that forms the address of another does not call it, but a
    /// function that forms the address of data uses the data.
    #[test]
    fn an_address_is_followed_from_data_alone() {
        let form = |offset: u32| [0x9000_0000, 0x9100_0000 | offset << 10, RET]; // adrp; add x0
        let caller: &[u32] = &[0x97ff_fffd, RET]; // 0x100c: bl 0x1000
        let binary = image(&[&form(0x14), caller, &[RET]]);
        assert_eq!(callers(&binary, 0x1014, Depth::All), [(1, 0x1004, End)]);

        let mut binary = image(&[&form(0x14), caller, &[0]]);
        binary.functions.pop();
        let expected = [(1, 0x1004, Listed), (2, 0x100c, End)];
        assert_eq!(callers(&binary, 0x1014, Depth::All), expected);
    }

    fn route(binary: &Binary, starts: &[usize], address: u64) -> Option<Vec<usize>> {
        let routes = Routes::from_functions(binary, starts).expect("each address names one place");
        routes.to(binary, address)
    }

    /// `former` forms the address of a struct in data that holds a pointer to
    /// `target`; `isolated` forms nothing and calls nothing. The pointer is the
    /// only way to `target`.
    ///
    /// Indexes: 0 `isolated`, 1 `former`, 2 `target`. A 64-bit pointer must sit
    /// on an 8-byte boundary, so each function holds an even number of words.
    fn struct_image() -> Binary {
        // adrp x0, page of BASE; add x0, x0, #off: forms BASE + off.
        let form = |off: u32| [0x9000_0000, 0x9100_0000 | off << 10, RET, RET];
        let pointer = 0x1018u32; // the address of `target`
        let mut binary = image(&[
            &[RET, RET],   // isolated, 0x1000
            &form(0x20),   // former,   0x1008: forms 0x1020, the struct base
            &[RET, RET],   // target,   0x1018
            &[pointer, 0], // struct,   0x1020: a pointer to `target`
        ]);
        binary.functions.pop(); // the struct is data, not a function
        binary
    }

    fn hops(route: &[Waypoint]) -> Vec<(usize, Option<Hop>)> {
        route.iter().map(|point| (point.function, point.hop)).collect()
    }

    #[test]
    fn a_struct_pointer_reaches_a_function_that_no_call_does() {
        let binary = struct_image();
        let reach = Reach::from_functions(&binary, &[1]).expect("a start names one place");
        let route = reach.route_to(&binary, 0x1018).expect("the struct reaches the target");
        assert_eq!(hops(&route), [(1, None), (2, Some(Hop::Table))]);
        assert!(reach.in_struct(2), "the target is a pointer in a struct");
    }

    #[test]
    fn a_call_route_has_only_call_hops() {
        let binary = diamond();
        let reach = Reach::from_functions(&binary, &[0]).expect("a start names one place");
        let route = reach.route_to(&binary, 0x1024).expect("a calls e through d");
        assert_eq!(hops(&route), [(0, None), (3, Some(Hop::Call)), (4, Some(Hop::Call))]);
    }

    #[test]
    fn a_function_in_a_struct_is_possible_even_with_no_route() {
        let binary = struct_image();
        let reach = Reach::from_functions(&binary, &[0]).expect("a start names one place");
        assert_eq!(reach.route_to(&binary, 0x1018), None, "nothing reachable forms the struct");
        assert!(reach.in_struct(2), "but the target is still a pointer in a struct");
    }

    #[test]
    fn a_data_address_is_reached_by_the_code_that_forms_it() {
        let binary = struct_image();
        // `former` (1) forms 0x1020, the base of the struct.
        let reach = Reach::from_functions(&binary, &[1]).expect("a start names one place");
        assert!(reach.touches(0x1020), "the former forms the struct base");
        let route = reach.route_to_data(&binary, 0x1020).expect("the former is a start");
        assert_eq!(hops(&route), [(1, None)]);
        assert_eq!(reach.route_to_data(&binary, 0x1018), None, "nothing forms the target itself");

        let from_isolated = Reach::from_functions(&binary, &[0]).expect("a start names one place");
        assert!(from_isolated.touches(0x1020), "a former exists, reached or not");
        assert_eq!(from_isolated.route_to_data(&binary, 0x1020), None, "but no route reaches it");
    }

    #[test]
    fn a_route_is_the_shortest_from_any_start() {
        let binary = diamond();
        assert_eq!(route(&binary, &[0], 0x1024), Some(vec![0, 3, 4]), "not through b and c");
        assert_eq!(route(&binary, &[0, 2], 0x101c), Some(vec![0, 3]), "the first start wins a tie");
        assert_eq!(route(&binary, &[1, 3, 3], 0x1024), Some(vec![3, 4]));
        assert_eq!(route(&binary, &[0, 3], 0x101c), Some(vec![3]), "a start is its own route");
    }

    #[test]
    fn what_no_start_reaches_has_no_route() {
        let binary = diamond();
        assert_eq!(route(&binary, &[1], BASE), None, "a caller of the start");
        assert_eq!(route(&binary, &[0], 0x1004), None, "the middle of a function");
        assert_eq!(route(&binary, &[], BASE), None);
    }

    #[test]
    fn a_route_through_a_cycle_ends() {
        let binary = image(&[
            &[0x9400_0002, RET], // 0x1000: bl 0x1008
            &[0x97ff_fffe, RET], // 0x1008: bl 0x1000
        ]);
        assert_eq!(route(&binary, &[1], BASE), Some(vec![1, 0]));
    }

    #[test]
    fn a_place_that_nothing_loads_is_an_error() {
        let error = callers_of(&diamond(), 0x9000_0000, Depth::All);
        assert_eq!(error, Err(XrefError::NotLoaded(0x9000_0000)));
    }
}
