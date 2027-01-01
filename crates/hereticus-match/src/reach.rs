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
use std::collections::HashMap;
use std::collections::hash_map::Entry;

use hereticus_image::{Binary, Function};
use rayon::prelude::*;

use crate::references::{Destination, Reference, calls_from};
use crate::xrefs::{Reader, Targets, Xref, XrefError, XrefKind, function_at};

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
