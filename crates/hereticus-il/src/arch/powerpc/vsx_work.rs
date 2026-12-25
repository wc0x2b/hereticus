//! The work of primary opcode 60, which reads and writes VSX registers
//! alone, as the Power ISA 3.0 encodes it.
//!
//! The matching reads such an instruction as its word. This module names
//! what the word does for the views. Its names are those of LLVM.

/// What a word of primary opcode 60 does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    /// The name of the operation, as `xsadddp`. The record form of a
    /// compare, which writes `cr6` too, ends with a point.
    pub name: &'static str,
    /// What it writes.
    pub dest: Dest,
    /// The numbers of the VSX registers it reads, in the order that the
    /// assembler names them. An operation that reads its destination names
    /// it first.
    pub sources: Vec<u8>,
    /// The constant that ends the operands.
    pub constant: Option<u8>,
}

/// What a [`Work`] writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dest {
    /// A VSX register, from 0 to 63.
    Vector(u8),
    /// A field of the condition register, from 0 to 7.
    Field(u8),
}

/// What `word` does, or `None` where this module does not read it.
pub fn decode(word: u32) -> Option<Work> {
    const PRIMARY: u32 = 60;
    if word >> 26 != PRIMARY {
        return None;
    }
    let field = |shift: u32| ((word >> shift) & 0x1f) as u8;
    // Each register takes its high bit from a bit near the end of the word.
    let high = |shift: u32| (((word >> shift) & 1) as u8) << 5;
    let target = high(0) | field(21);
    let (a, b, c) = (high(2) | field(16), high(1) | field(11), high(3) | field(6));
    let of = |name, sources: &[u8], constant| {
        Some(Work { name, dest: Dest::Vector(target), sources: sources.to_vec(), constant })
    };
    if (word >> 4) & 3 == 3 {
        return of("xxsel", &[a, b, c], None);
    }
    let one_source = (word >> 2) & 0x1ff;
    match one_source {
        164 if field(16) < 4 => return of("xxspltw", &[b], Some(field(16))),
        180 if field(16) < 8 && word & 2 == 0 => {
            return of("xxspltib", &[], Some(((word >> 11) & 0xff) as u8));
        }
        _ => {}
    }
    if let Some(name) = one_source_name(one_source).filter(|_| field(16) == 0) {
        return of(name, &[b], None);
    }
    let two_sources = (word >> 3) & 0xff;
    let part = ((two_sources >> 5) & 3) as u8;
    match two_sources & 0x9f {
        2 => return of("xxsldwi", &[a, b], Some(part)),
        10 => {
            return match part {
                0 if a == b => of("xxspltd", &[a], Some(0)),
                3 if a == b => of("xxspltd", &[a], Some(1)),
                2 if a == b => of("xxswapd", &[a], None),
                0 => of("xxmrghd", &[a, b], None),
                3 => of("xxmrgld", &[a, b], None),
                _ => of("xxpermdi", &[a, b], Some(part)),
            };
        }
        _ => {}
    }
    let name = two_source_name(two_sources)?;
    if matches!(name, "xscmpudp" | "xscmpodp") {
        let dest = Dest::Field(((word >> 23) & 7) as u8);
        return Some(Work { name, dest, sources: vec![a, b], constant: None });
    }
    let reads_target = name.contains("madd") || name.contains("msub") || name.starts_with("xxperm");
    match reads_target {
        true => of(name, &[target, a, b], None),
        false => of(name, &[a, b], None),
    }
}

/// The name of the operation on two registers whose extended opcode is
/// `extended`.
fn two_source_name(extended: u32) -> Option<&'static str> {
    Some(match extended {
        0 => "xsaddsp",
        1 => "xsmaddasp",
        3 => "xscmpeqdp",
        8 => "xssubsp",
        9 => "xsmaddmsp",
        11 => "xscmpgtdp",
        16 => "xsmulsp",
        17 => "xsmsubasp",
        18 => "xxmrghw",
        19 => "xscmpgedp",
        24 => "xsdivsp",
        25 => "xsmsubmsp",
        26 => "xxperm",
        32 => "xsadddp",
        33 => "xsmaddadp",
        35 => "xscmpudp",
        40 => "xssubdp",
        41 => "xsmaddmdp",
        43 => "xscmpodp",
        48 => "xsmuldp",
        49 => "xsmsubadp",
        50 => "xxmrglw",
        56 => "xsdivdp",
        57 => "xsmsubmdp",
        58 => "xxpermr",
        64 => "xvaddsp",
        65 => "xvmaddasp",
        67 => "xvcmpeqsp",
        72 => "xvsubsp",
        73 => "xvmaddmsp",
        75 => "xvcmpgtsp",
        80 => "xvmulsp",
        81 => "xvmsubasp",
        83 => "xvcmpgesp",
        88 => "xvdivsp",
        89 => "xvmsubmsp",
        96 => "xvadddp",
        97 => "xvmaddadp",
        99 => "xvcmpeqdp",
        104 => "xvsubdp",
        105 => "xvmaddmdp",
        107 => "xvcmpgtdp",
        112 => "xvmuldp",
        113 => "xvmsubadp",
        115 => "xvcmpgedp",
        120 => "xvdivdp",
        121 => "xvmsubmdp",
        129 => "xsnmaddasp",
        130 => "xxland",
        137 => "xsnmaddmsp",
        138 => "xxlandc",
        144 => "xsmaxjdp",
        145 => "xsnmsubasp",
        146 => "xxlor",
        152 => "xsminjdp",
        153 => "xsnmsubmsp",
        154 => "xxlxor",
        160 => "xsmaxdp",
        161 => "xsnmaddadp",
        162 => "xxlnor",
        168 => "xsmindp",
        169 => "xsnmaddmdp",
        170 => "xxlorc",
        176 => "xscpsgndp",
        177 => "xsnmsubadp",
        178 => "xxlnand",
        185 => "xsnmsubmdp",
        186 => "xxleqv",
        192 => "xvmaxsp",
        193 => "xvnmaddasp",
        195 => "xvcmpeqsp.",
        200 => "xvminsp",
        201 => "xvnmaddmsp",
        203 => "xvcmpgtsp.",
        208 => "xvcpsgnsp",
        209 => "xvnmsubasp",
        211 => "xvcmpgesp.",
        216 => "xviexpsp",
        217 => "xvnmsubmsp",
        224 => "xvmaxdp",
        225 => "xvnmaddadp",
        227 => "xvcmpeqdp.",
        232 => "xvmindp",
        233 => "xvnmaddmdp",
        235 => "xvcmpgtdp.",
        240 => "xvcpsgndp",
        241 => "xvnmsubadp",
        243 => "xvcmpgedp.",
        248 => "xviexpdp",
        249 => "xvnmsubmdp",
        _ => return None,
    })
}

/// The name of the operation on one register whose extended opcode is
/// `extended`.
fn one_source_name(extended: u32) -> Option<&'static str> {
    Some(match extended {
        10 => "xsrsqrtesp",
        11 => "xssqrtsp",
        26 => "xsresp",
        72 => "xscvdpuxws",
        73 => "xsrdpi",
        74 => "xsrsqrtedp",
        75 => "xssqrtdp",
        88 => "xscvdpsxws",
        89 => "xsrdpiz",
        90 => "xsredp",
        105 => "xsrdpip",
        107 => "xsrdpic",
        121 => "xsrdpim",
        136 => "xvcvspuxws",
        137 => "xvrspi",
        138 => "xvrsqrtesp",
        139 => "xvsqrtsp",
        152 => "xvcvspsxws",
        153 => "xvrspiz",
        154 => "xvresp",
        168 => "xvcvuxwsp",
        169 => "xvrspip",
        171 => "xvrspic",
        184 => "xvcvsxwsp",
        185 => "xvrspim",
        200 => "xvcvdpuxws",
        201 => "xvrdpi",
        202 => "xvrsqrtedp",
        203 => "xvsqrtdp",
        216 => "xvcvdpsxws",
        217 => "xvrdpiz",
        218 => "xvredp",
        232 => "xvcvuxwdp",
        233 => "xvrdpip",
        235 => "xvrdpic",
        248 => "xvcvsxwdp",
        249 => "xvrdpim",
        265 => "xscvdpsp",
        267 => "xscvdpspn",
        281 => "xsrsp",
        296 => "xscvuxdsp",
        312 => "xscvsxdsp",
        328 => "xscvdpuxds",
        329 => "xscvspdp",
        331 => "xscvspdpn",
        344 => "xscvdpsxds",
        345 => "xsabsdp",
        347 => "xsxexpdp",
        360 => "xscvuxddp",
        361 => "xsnabsdp",
        376 => "xscvsxddp",
        377 => "xsnegdp",
        392 => "xvcvspuxds",
        393 => "xvcvdpsp",
        408 => "xvcvspsxds",
        409 => "xvabssp",
        424 => "xvcvuxdsp",
        425 => "xvnabssp",
        440 => "xvcvsxdsp",
        441 => "xvnegsp",
        456 => "xvcvdpuxds",
        457 => "xvcvspdp",
        472 => "xvcvdpsxds",
        473 => "xvabsdp",
        475 => "xvxexpdp",
        488 => "xvcvuxddp",
        489 => "xvnabsdp",
        504 => "xvcvsxddp",
        505 => "xvnegdp",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    /// Each expected reading is that of `llvm-mc`.
    #[rstest]
    #[case::add(0xf022_1900, "xsadddp", Dest::Vector(1), &[2, 3], None)]
    #[case::exclusive_or(0xf021_0cd0, "xxlxor", Dest::Vector(1), &[1, 1], None)]
    #[case::one_source(0xf000_05e0, "xscvsxddp", Dest::Vector(0), &[0], None)]
    fn a_word_reads_as_llvm_reads_it(
        #[case] word: u32,
        #[case] name: &str,
        #[case] dest: Dest,
        #[case] sources: &[u8],
        #[case] constant: Option<u8>,
    ) {
        let work = decode(word).expect("the word is VSX work");
        assert_eq!(
            (work.name, work.dest, work.sources.as_slice(), work.constant),
            (name, dest, sources, constant)
        );
    }

    #[rstest]
    #[case::another_primary_opcode(0x7c25_0066)]
    #[case::no_operation(0xf000_03a8)]
    fn a_word_of_no_work_reads_as_none(#[case] word: u32) {
        assert_eq!(decode(word), None);
    }

    #[test]
    fn any_word_names_registers_that_exist() {
        bolero::check!().with_type::<u32>().for_each(|word| {
            let Some(work) = decode(word | 0xf000_0000) else { return };
            assert!(work.sources.iter().all(|&source| source < 64));
            match work.dest {
                Dest::Vector(vector) => assert!(vector < 64),
                Dest::Field(field) => assert!(field < 8),
            }
        });
    }
}
