//! Measure how precisely we can resolve vtable/ops-struct indirect calls to
//! their candidate callees, to decide whether table-following is worth it.
use hereticus::hil::il_trees_in;
use hereticus::il::tree::{Expr, Line, Place, Statement};
use hereticus::obj::{Binary, Isa};
use hereticus::recovery::arch::decode_all;
use hereticus::xrefs::{code_address, function_at};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[global_allocator]
static A: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A maximal run of aligned words in data, with the function at each offset.
struct Table {
    funcs: BTreeMap<u64, usize>,
} // offset -> function index

/// Pull `base + off` out of a load address like `load.W [reg + 0x60]`.
fn load_field(value: &Expr) -> Option<(&Expr, u64)> {
    let Expr::Load { address, .. } = value else { return None };
    match &**address {
        Expr::Binary(op, base, off) if format!("{op:?}").contains("Add") => {
            if let Expr::Const(c) = &**off { Some((base, c.value)) } else { None }
        }
        _ => None,
    }
}

fn reg_name(e: &Expr) -> Option<String> {
    match e {
        Expr::Register(r) => r.reg().map(|_| r.name().to_string()),
        _ => None,
    }
}

fn main() {
    for dir in std::env::args().skip(1) {
        let name = dir.rsplit('/').next().unwrap().to_string();
        let isas = [
            ("aarch64", Isa::Aarch64),
            ("arm32-be", Isa::Arm32Be32),
            ("arm32", Isa::Arm32),
            ("mips32-be", Isa::Mips32Be),
            ("mips32", Isa::Mips32),
            ("powerpc", Isa::PowerPc),
            ("x86-64", Isa::X86_64),
            ("x86", Isa::X86),
        ];
        let bare = name.trim_start_matches("openwrt-");
        let isa = isas.iter().find(|(p, _)| bare.starts_with(p)).unwrap().1;
        let read = |f: &str| std::fs::read(format!("{dir}/{f}")).unwrap();
        let base = u64::from_str_radix(
            String::from_utf8(read("base")).unwrap().trim().trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let binary = Binary::parse_raw(&read("image.bin"), base, isa).unwrap();
        let fat = |a: u64| function_at(&binary.functions, code_address(&binary, a));

        // 1. Pointer tables: runs of aligned words pointing to functions.
        let width = binary.isa.address_width().bytes() as u64;
        let words: Vec<(u64, u64)> =
            binary.links.words(binary.isa.address_width(), binary.isa.byte_order()).collect();
        let mut tables: Vec<(u64, Table)> = Vec::new(); // base addr, table
        let mut cur_base: Option<u64> = None;
        let mut cur: BTreeMap<u64, usize> = BTreeMap::new();
        let mut last_addr = 0u64;
        let flush =
            |b: &mut Option<u64>, c: &mut BTreeMap<u64, usize>, out: &mut Vec<(u64, Table)>| {
                if let Some(base) = b.take() {
                    if c.len() >= 3 {
                        out.push((base, Table { funcs: std::mem::take(c) }));
                    }
                    c.clear();
                }
            };
        for &(addr, val) in &words {
            let is_func = fat(val)
                .map(|i| binary.functions[i].address == code_address(&binary, val))
                .unwrap_or(false);
            let contiguous = cur_base.is_some() && addr == last_addr + width;
            if is_func && contiguous {
                let b = cur_base.unwrap();
                cur.insert(addr - b, fat(val).unwrap());
            } else {
                flush(&mut cur_base, &mut cur, &mut tables);
                if is_func {
                    cur_base = Some(addr);
                    cur.insert(0, fat(val).unwrap());
                }
            }
            last_addr = addr;
        }
        flush(&mut cur_base, &mut cur, &mut tables);
        // offset -> set of function indices, across all tables
        let mut by_offset: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();
        for (_, t) in &tables {
            for (&off, &fi) in &t.funcs {
                by_offset.entry(off).or_default().insert(fi);
            }
        }
        let table_bases: BTreeMap<u64, usize> =
            tables.iter().enumerate().map(|(i, (b, _))| (*b, i)).collect();

        // 2+3. Scan every function: collect table stores (field -> tables) and
        // vtable call sites (field, offset).
        let mut field_tables: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();
        let mut sites: Vec<(u64, Option<u64>)> = Vec::new(); // (table offset, field of table-ptr load)
        for function in &binary.functions {
            if function.code.len() > 0x20000 {
                continue;
            }
            let arch = binary.isa_of(function).arch();
            let (insns, _) = decode_all(arch, &function.code, function.address);
            if insns.is_empty() {
                continue;
            }
            let trees = il_trees_in(arch, &function.code, &insns, None);
            // last definition of each register in address order (linear, block-local-ish)
            let mut def_load: HashMap<String, (Option<String>, u64)> = HashMap::new(); // reg -> (base reg, field)
            let mut def_tableptr: HashMap<String, u64> = HashMap::new(); // reg -> field it was loaded from
            for (_, line) in &trees {
                let Line::Statements(stmts) = line else { continue };
                for st in stmts {
                    match st {
                        Statement::Assign { places, value } if places.len() == 1 => {
                            let Place::Register(r) = &places[0] else { continue };
                            let Some(dst) = r.reg().map(|_| r.name().to_string()) else { continue };
                            match load_field(value) {
                                Some((b, off)) => {
                                    def_load.insert(dst.clone(), (reg_name(b), off));
                                    def_tableptr.insert(dst, off);
                                }
                                None => {
                                    def_load.remove(&dst);
                                    def_tableptr.remove(&dst);
                                }
                            }
                        }
                        // store [reg + F] = &table
                        Statement::Store { target, values, .. } => {
                            if let (Some((_, f)), Some(tb)) = (
                                store_field(target),
                                values.first().and_then(addr_of_table(&table_bases)),
                            ) {
                                field_tables.entry(f).or_default().insert(tb);
                            }
                        }
                        Statement::CallRegisters(e) | Statement::Goto(e) => {
                            if let Some(rn) = reg_name(e) {
                                if let Some((base, off)) = def_load.get(&rn) {
                                    // vtable call: the base reg was itself a loaded table ptr
                                    let field =
                                        base.as_ref().and_then(|b| def_tableptr.get(b)).copied();
                                    if by_offset.contains_key(off) {
                                        sites.push((*off, field));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        // Measure candidate counts.
        let mut off_only = Vec::new();
        let mut with_field = Vec::new();
        for &(off, field) in &sites {
            let base = by_offset.get(&off).map(|s| s.len()).unwrap_or(0);
            off_only.push(base);
            if let Some(f) = field {
                if let Some(tbs) = field_tables.get(&f) {
                    let cands: BTreeSet<usize> = tbs
                        .iter()
                        .filter_map(|&ti| tables[ti].1.funcs.get(&off).copied())
                        .collect();
                    if !cands.is_empty() {
                        with_field.push(cands.len());
                        continue;
                    }
                }
                with_field.push(base); // no field info -> fall back
            } else {
                with_field.push(base);
            }
        }
        let mean = |v: &[usize]| {
            if v.is_empty() { 0.0 } else { v.iter().sum::<usize>() as f64 / v.len() as f64 }
        };
        let med = |v: &mut Vec<usize>| {
            v.sort();
            if v.is_empty() { 0 } else { v[v.len() / 2] }
        };
        let fielded = sites.iter().filter(|(_, f)| f.is_some()).count();
        println!(
            "{name}: tables {} | vtable sites {} (with field {}) | candidates/site off-only mean {:.1} med {} | with field mean {:.1} med {}",
            tables.len(),
            sites.len(),
            fielded,
            mean(&off_only),
            med(&mut off_only.clone()),
            mean(&with_field),
            med(&mut with_field.clone())
        );
    }
}
fn store_field(t: &hereticus::il::tree::StoreTarget) -> Option<((), u64)> {
    use hereticus::il::tree::StoreTarget;
    let e = match t {
        StoreTarget::Memory(e) => e,
        _ => return None,
    };
    match e {
        Expr::Binary(op, _b, off) if format!("{op:?}").contains("Add") => {
            if let Expr::Const(c) = &**off { Some(((), c.value)) } else { None }
        }
        _ => None,
    }
}
fn addr_of_table(bases: &BTreeMap<u64, usize>) -> impl Fn(&Expr) -> Option<usize> + '_ {
    move |e: &Expr| match e {
        Expr::AddressOf(_) => None,
        Expr::Absolute(c) => bases.get(&c.value).copied(),
        _ => None,
    }
}
