# Research

Published work that can make `hereticus` match functions better and find the
important changes faster. Each entry gives the source, the idea, and where it
applies in `hereticus`. When code applies an idea, the doc comment of that
function names the source from this file.

Survey date: 2026-10-04, with entry 13 and more sources added on
2026-10-07, entries 16 to 18 on 2026-10-19, with more sources added
on 2026-10-19, entry 19 on 2026-10-20, and entries 20 and 21 on 2026-10-23. The entries are in order of value for the effort.
The results of each entry, as applied and measured, are in
[Results](#results).

## Techniques already in hereticus

What `hereticus` did before this survey, with the name each technique
has in other tools and papers. Each entry names the code that does it,
and that code names the entry back, as `RESEARCH.md, A1`; change both
together. `tests/research.rs` fails where one side names what the other
lacks. The tools: [BinDiff manual](https://www.zynamics.com/bindiff/manual/index.html), [Ghidra Version Tracking correlators](https://ghidradocs.com/11.1_PUBLIC/help/VersionTracking/help/topics/VersionTrackingPlugin/VT_Correlators.html), [Diaphora heuristics](https://github.com/joxeankoret/diaphora/blob/master/diaphora_heuristics.py), and Ghidra BSim
([explained by Quarkslab](https://blog.quarkslab.com/bsim-explained-once-and-for-all.html)).

The stages of the matcher run as a cascade, most reliable first, and a
stage only sees what the stages before it left free. BinDiff and Ghidra
Version Tracking work the same way; BinDiff calls the later rounds
"drilling down".

### A1. Identical bytes

Code: `Cascade::match_identical_code` in `matching/cascade.rs`.

Pair two functions whose machine code is byte for byte the same, where
each is the only one of its bytes. BinDiff: *hash matching*. Ghidra:
*Exact Function Bytes Match*. Diaphora: *Bytes hash*, *Function Hash*.

### A2. Identical normalized shape

Code: `Cascade::match_identical_shape` in `matching/cascade.rs`;
`normalize_body_in` in `norm.rs`; `AddressSpace` in `crates/hereticus-memory`.

Normalize each instruction to its operation and the kinds of its
operands, without registers, branch targets, addresses or constants, and
pair two functions whose normalized bodies are equal. Ghidra: *Exact
Function Instructions Match*, which masks the operands. Diaphora: *Same
cleaned assembly*. The papers call this instruction normalization; Asm2Vec
and SAFE do the same before they learn.

### A3. Names

Code: `Cascade::match_by_name` in `matching/cascade.rs`.

BinDiff: *name hash matching*. Ghidra: *Symbol Name Match*. Diaphora:
*Same name* and its *Perfect match, same name*.

### A4. Twins in address order

Code: `Cascade::match_twins_in_order` in `matching/cascade.rs`.

Several functions with one normalized body pair first with first, where
both sides hold as many. BinDiff: *address sequence*, which "matches
functions in order based on their entry point addresses". Diaphora: *Same
order and hash*. Ghidra finds such groups with *Duplicate Function
Instructions Match* but leaves the choice to the user. Entry 7 extends
this to functions that are not twins.

### A5. Stubs aligned in order

Code: `Cascade::align_stubs` in `matching/cascade.rs`.

The PLT stubs, which are all one code but for their slot, align as two
ordered lists, with the calls of matched callers as votes: a weighted
longest common subsequence. This joins BinDiff's *address sequence* with
its *call reference matching*.

### A6. Twins told apart by what they reach

Code: `Cascade::pair_leftover_twins` and `Cascade::repair_twins_by_callees`
in `matching/cascade.rs`; `group_by_shape_and_references` in
`matching/score.rs`.

Functions of one shape pair where their constants, callees and texts
single one out. Diaphora: *Same constants*, *Same KOKA hash and
constants*, *Import names hash*.

### A7. Bag of normalized instructions

Code: `Cascade::match_by_similarity` in `matching/cascade.rs`;
`similarity_of_symbols`, `keep_best_candidates` and `CLOSE_SIMILARITY` in
`matching/score.rs`.

The score of two functions is the Jaccard similarity of their normalized
instructions as multisets, so order does not count. The free pairs above
the threshold are taken best first, in two passes: the close pairs first,
whose callees then tell the rest apart. BinDiff's *prime signature
matching*, which multiplies one prime for each mnemonic, is the form of
this that pairs only on equal bags; Diaphora: *Mnemonics small-primes-
product*. Taking candidates best first is the greedy assignment of
Diaphora; entry 9 measured the optimal one, which did worse.

### A8. References as a tie-breaker

Code: `reference_agreement` and `REFERENCE_WEIGHT` in `matching/score.rs`;
`Cascade::reference_keys` in `matching/cascade.rs`.

What a function calls and the texts it points at rank its candidates.
BinDiff: *string references* and *call reference matching*. Diaphora:
*Import names hash*. Ghidra: *Combined Function and Data Reference Match*.

### A9. Data-flow features

Code: `flow_features` in `crates/hereticus-il`; `FLOW_RESCUE` in
`matching/score.rs`.

Each value hashes with the operation that defines it and the values that
operation reads, for two rounds, and a pair whose code scores under the
threshold still pairs where these features agree. This is the feature
vector of Ghidra BSim, over the IL of A15 in place of p-code, and it is
a Weisfeiler-Lehman hash of the data-flow graph (entry 11).

### A10. Callers vote

Code: `Cascade::pair_by_callers` and `Cascade::uncross_by_callees` in
`matching/cascade.rs`.

The calls of a matched pair whose code agrees line up one for one, and
each votes that its two callees are one function: weak pairs swap or move
where the votes say so. BinDiff: *call graph expansion* and *call sequence
matching*. Ghidra: *Implied Match*, which proposes the callees of an
accepted pair. QBinDiff and entry 2 make the same evidence a term of one
objective.

### A11. A call or a text that changed

Code: `Cascade::compare_callees` and `Cascade::compare_texts` in
`matching/cascade.rs`; `differ_only_by_build_path` in `matching/score.rs`;
`callees_in` in `crates/hereticus-callees`.

Normalizing hides a call target, so a call to another function, the most
common shape of a fix (`strcpy` to `strlcpy`), is found by resolving each
callee through the PLT, the GOT, Mach-O stubs or relocations, and
comparing the callees once the pairs are known. Texts compare the same
way, without the random build directory a build path holds. Diaphora
compares callees as *Import names hash*; the patch-presence papers of
entry 4 compare the arguments of calls.

### A12. Kinds of change

Code: `classify_change` and `count_edits` in `matching/change.rs`;
`Changed` and `EditKind` in `matching.rs`.

A pair is unchanged, reordered, changed in data, changed in a value,
changed where the decoder cannot read, or changed in its instructions,
and each edit is a branch, a call, a jump, a memory access or other work.
BinDiff tells structural changes from instruction changes in its
similarity and confidence; this splits them further, as a reader triages.

### A13. Instruction diff

Code: `count_edits` and `difference` in `matching/change.rs`;
`longest_common_subsequence` and `lines_from_alignment` in
`matching/align.rs`; `instruction_diff` in `matching/lines.rs`.

The two bodies align as a longest common subsequence, the diff of Hunt
and McIlroy, and a removal next to an addition of the same shape folds
into one changed line. Entry 3 aligns a body too large for the table.

### A14. Near misses

Code: `Cascade::near_misses` in `matching/near_miss.rs`; `NearMiss` in
`matching.rs`.

Each function left unpaired names its closest candidate and the score.
Ghidra Version Tracking lists every candidate with its score in the same
way; BinDiff lists unmatched functions without one.

### A15. Lifting to an IL, and guards

Code: `Lifted`, `Lifted::canonical` and `find_guards` in `crates/hereticus-il`;
`crates/hereticus-view`.

Each instruction lifts to what it reads, writes and tests, the same on
every architecture, and a compare and the branch on it read as one guard.
Ghidra: p-code. Binary Ninja: LLIL. BAP: BIL. angr: VEX. This IL is much
smaller than those: it has no full semantics.

### A16. Function recovery

Code: `recover_functions` and `recover_in_memory` in `scan.rs`;
`function_ranges` in `unwind.rs`.

In a stripped binary, functions come from the dynamic symbols, the
unwind index and `.eh_frame`, call targets, and code after a return.
Papers: Andriesse et al., *Compiler-Agnostic Function Detection in
Binaries* (Nucleus), EuroS&P 2017,
<https://www.vusec.net/projects/function-detection/>; Pang et al., *Towards
Optimal Use of Exception Handling Information for Function Detection*
(FETCH), DSN 2021, <https://arxiv.org/abs/2104.03168>.

### A17. Load address of a raw image

Code: `check_base` and `suggest_base` in `raw.rs`.

Words of data that hold absolute addresses, as vector tables and pointer
tables do, fall inside the image only at the right base. Tools: rbasefind
and basefind match pointers against the offsets of strings. Papers:
*Determining image base of firmware for ARM devices by matching literal
pools* (DBMLP), and Zhu, *Determining the base address of MIPS firmware
based on absolute address statistics and string reference matching*,
Computers & Security 88, 2020. Entry 20 finds the base itself, on every
architecture.

### A18. Unpacking firmware

Code: `unpack` in `crates/hereticus-unpack`.

zImage, FIT, uImage, sysupgrade, lzma-loader and TP-Link containers. Tool:
binwalk, which finds such containers by their signatures.

## 1. Match functions by their matched neighbors

Source: *Enhancing Binary Code Similarity Analysis for Software Updates: A
Contextual Diffing Framework*, ASIA CCS 2025.
<https://dl.acm.org/doi/10.1145/3708821.3736207>

Idea: match functions recursively through the call graph of each version.
After a sure pair, the callers and callees of that pair become candidates of
each other. This makes Asm2Vec and SAFE up to 38.66% more accurate across
versions.

Applies to: twins that no instruction separates. Two byte-identical
functions get different callers, and the callers often pair first.
`Cascade::pair_by_callers` in `matching/cascade.rs` already does a part of
this.

Code: `Cascade::realign_by_context` and `Cascade::paired_callers` in
`matching/cascade.rs`; `sorted_shared`, `common_keys` and
`MOST_HOLDERS_OF_AN_EDGE` in `matching/score.rs`.

## 2. Diff as network alignment

Source: Mengin and Rossi, *Binary Diffing as a Network Alignment Problem via
Belief Propagation*, ASE 2021 (QBinDiff).
<https://arxiv.org/abs/2112.15337>. Faster solver:
<https://arxiv.org/abs/2112.15336>.

Idea: score a full mapping on two terms together: the similarity of each pair
and the number of call edges that the mapping keeps. Solve it with max-product
belief propagation. Greedy matchers, as BinDiff and Diaphora, solve easy
cases well but fail when the two programs differ more.

Applies to: the last scoring stage of the cascade, where pairs are chosen
greedily by score.

Code: the count of kept edges in `Cascade::realign_by_context`, in
`matching/cascade.rs`. The swap of entry 2 was measured and not kept.

## 3. Seed, chain, extend

Source: Li, *Minimap2: pairwise alignment for nucleotide sequences*,
Bioinformatics 2018. <https://arxiv.org/abs/1708.01492>

Idea: from genomics. Find short exact matches that are unique on both sides
(anchors). Keep the longest chain of anchors that is in order on both sides.
Align only the gaps between the anchors. Patience diff uses the same idea.

Applies to: `instruction_diff` in `matching/lines.rs` and
`longest_common_subsequence` in `matching/align.rs`. Fewer bad alignments in long functions, and less time.

Code: `align`, `align_within`, `chain_of_unique_items`,
`longest_increasing_chain` and `steps_by_position` in `matching/align.rs`.

## 4. Constants as anchors for the fix

Source: Dong et al., *Fine-Grained 1-Day Vulnerability Detection in Binaries
via Patch Code Localization*, 2025 (PLocator).
<https://arxiv.org/abs/2501.17413>. Published in TOSEM, 2026, as
*PLocator: Fine-Grained Patch Presence Test in Binaries via Patch Code
Localization*, <https://dl.acm.org/doi/10.1145/3770079>. Of 73 CVEs,
17.7% hold *patch-similar code* in the function of the fix: code that
looks like the patch and is not. PLocator checks the control logic
between the patch and its context to tell the two apart.

Idea: scalar constants stay stable across compilers and optimization levels.
Use them as anchors in the control-flow graph to find the code of the patch.
88.2% true positive rate, 12.9% false positive rate, 0.14 s for each case.

Applies to: show *where* in a changed function the fix is.

Code: `CONSTANT_WEIGHT`, `constant_agreement` and `LARGEST_PLAIN_CONSTANT`
in `matching/score.rs`; `Prepared::shares_an_anchor_with` in `matching.rs`;
`constant_signature` in `norm.rs`.

## 5. Rank changes by security features

Sources: Wang et al., *GraphSPD: Graph-Based Security Patch Detection with
Enriched Code Semantics*, IEEE S&P 2023.
<https://par.nsf.gov/biblio/10426263>. *StriderSPD: Structure-Guided Joint
Representation Learning for Binary Security Patch Detection*, 2026.
<https://arxiv.org/abs/2601.05772>

Idea: a security fix has typical features: a new compare and a branch to an
error path, a new bounds check, or a change in the calls to memory, string or
lock functions. These features need no machine learning.

Applies to: the sort order of the report. A new guard is the strongest sign
of a fix.

Code: none; measured in `examples/research_bench.rs` and not kept.

## 6. Weight an edit by how rare it is

Source: *Sift or Get Off the PoC: Applying Information Retrieval to
Vulnerability Research with SiftRank*, 2025.
<https://arxiv.org/abs/2512.06155>. The weight is inverse document
frequency (IDF) from information retrieval.

Idea: an edit that occurs in 200 functions, as a moved global, is noise from
the build. An edit that occurs in one function is a signal.

Applies to: the sort order of the report, as a weight on each edit.

Code: `Match::rarity` in `matching.rs`; `Cascade::weigh_additions` in
`matching/cascade.rs`; `sorted_only_in` in `matching/score.rs`; `Sort::Rare` in `hereticus-cli/src/main.rs`.

## 7. Conserved order (synteny)

Source: comparative genomics. Genes that sit in the same order in two
genomes (synteny) tell orthologs from paralogs that sequence similarity
alone confuses; see OrthoRefine, which looks for orthologs in a window of
neighbors, and the survey of synteny tools in
<https://bmcbioinformatics.biomedcentral.com/articles/10.1186/s12859-024-05786-7>.

BScout (*Recall-Oriented Precise Binary-to-Source Function Matching*,
2026, <https://arxiv.org/abs/2610.23546>) does the same for binary to
source. A run of functions between two anchors of one source file is an
*interval*; it scores the source functions near the anchors as
candidates for each unmatched function in it, by name, callees,
signature, length and position. That step alone adds 5.41 points of
recall on stripped binaries.

Prior art in binary diffing: BinDiff's *address sequence* pairs
functions in the order of their addresses, its *propagation (size==1)*
pairs the single unmatched child of matched basic blocks, and Diaphora's
*Same order and hash* and *Same compilation unit* use the order of the
functions. A4 already paired twins in order. New here: the gaps are those
of the longest chain of pairs in order, a weak pair off that chain is
undone, and the order counts only where enough of the binary pairs in it.

Idea: a linker places the
functions of one object in source order, and a new release keeps most of
that order. A function that sits between two pairs pairs with the one that
sits between their partners, even where its code changed too much to
score. A pair that breaks the order is more likely wrong.

Applies to: `Cascade::pair_by_layout`.

Code: `Cascade::pair_by_layout` and `Cascade::same_places` in
`matching/cascade.rs`; `LOWEST_LAYOUT_SIMILARITY` and `LEAST_ANCHORED_SHARE`
in `matching/score.rs`; `Confidence::SameLayout` and `NearMiss::in_place`
in `matching.rs`.

## 8. Saturate repeated evidence (BM25)

Source: Robertson and Zaragoza, *The Probabilistic Relevance Framework:
BM25 and Beyond*, Foundations and Trends in Information Retrieval, 2009.

Idea: the first occurrences of a term are strong evidence, and each more
occurrence adds less. The term frequency saturates as
`tf · (k1 + 1) / (tf + k1)`.

Applies to: `Match::rarity`, so that forty copies of one moved instruction
do not outrank three rare ones.

Code: `saturated` and `SATURATION` in `matching/score.rs`.

## 9. Optimal assignment

Source: Kuhn, *The Hungarian Method for the Assignment Problem*, Naval
Research Logistics Quarterly, 1955.

Idea: choose the pairs whose scores sum highest, in place of best first,
which is a ½-approximation of that sum.

Applies to: the similarity stage, which takes candidates best first.

Code: none; measured and not kept.

## 10. Reciprocal best hits

Source: ortholog detection, where two genes are orthologs if each is the
other's best match. Known to fail on duplicated genes:
<https://arxiv.org/abs/0706.0117>.

Idea: pair two functions only where each is the other's best candidate.

Code: none; measured and not kept.

## 11. Weisfeiler-Lehman graph hashing

Source: Shervashidze et al., *Weisfeiler-Lehman Graph Kernels*, JMLR 12,
2011. <https://www.jmlr.org/papers/v12/shervashidze11a.html>

Idea: label each node with its own label and the multiset of its
neighbors' labels, and repeat. The labels hash the structure around each
node in linear time.

Code: none; `flow_features` in `crates/hereticus-il` (A9) hashes the data flow this way.

## 12. Outliers among the changes

Source: anomaly detection; distance from the centroid of a population.

Idea, not found in the binary diffing work above: another compiler or
flag makes the same kind of edit in many functions, so their edits point
the same way as vectors of added instructions. A fix is an edit unlike
the others. Score each pair by one minus the cosine of its edit against
the sum of all edits.

Code: none; measured in `examples/research_bench.rs` and not kept.

## 13. Unique references

Sources: BinDiff's *string references* matcher, which pairs two functions
that point at the same string, and its *call graph propagation*, which
pairs the one unmatched caller left on each side; Diaphora's *Same rare
constant* and *Import names hash* heuristics ([Diaphora heuristics](https://github.com/joxeankoret/diaphora/blob/master/diaphora_heuristics.py)).
Both are much older than this survey; the new part here is where in the
cascade they run, and that they may break a weaker pair.

Idea: a message, a magic number or a call comes from the source. Where
one function alone holds it in each binary, the two are one function,
however far their code moved apart. A call counts where it reaches an
import or a function already paired, and so does the whole set of paired
functions a function calls: many functions call `kmalloc`, but few call
exactly the same three functions. This is the same evidence as entry 4, but
used to choose a partner, not only to break a tie.

Applies to: functions that a fix or another build rewrote past the
similarity threshold, and pairs by similarity with a look-alike that lacks
the text.

Code: `Cascade::pair_by_unique_references` and
`Cascade::pair_by_unique_references_until_settled` in `matching/cascade.rs`;
`unique_reference_holders`, `paired_callee_set`, `UniqueReference`,
`LOWEST_UNIQUE_REFERENCE_SIMILARITY`, `MOST_UNIQUE_REFERENCE_ROUNDS` and
`FEWEST_CALLEES_IN_A_SET` in `matching/score.rs`;
`Confidence::SameReferences` in `matching.rs`.

## 14. Ratio test

Source: Lowe, *Distinctive Image Features from Scale-Invariant
Keypoints*, IJCV 60(2), 2004, section 7.1. To match a point of one image
with one of another, SIFT accepts the nearest neighbour only where it is
clearly nearer than the second nearest; the ratio of the two distances
rejects most false matches and few right ones.

Idea: where a function has two candidates the code ranks alike, best
first picks one by index. Take neither, and leave the function to the
stages that look past its code: its place, its references and its
callers.

Applies to: the similarity stage. A kernel holds many small functions
alike in shape, as `return 2;` or a getter of one field, which paired
with each other at a score of 1.00.

Code: `Cascade::match_by_similarity` in `matching/cascade.rs`;
`RIVAL_MARGIN` in `matching/score.rs`.

## 15. Slots of a table of functions

Source: Pawlowski et al., *Marx: Uncovering Class Hierarchies in C++
Programs*, NDSS 2017, which finds the vtables of a binary as runs of
addresses of functions in its data. No paper found pairs functions by
their slot in such a table; this entry applies the order of a vtable
the way entry 7 applies the order of the code.

Idea: a C++ vtable lists the virtual functions of a class in the order
the source declares them, whatever the compiler, and a C table of
handlers keeps the order of its fields. Where a firm pair joins two
tables, the functions in the same slot of each are partners, even twins
that no instruction separates.

Applies to: twins that pair in address order (A4), and free functions
the code alone leaves unpaired.

Code: `Binary::function_tables` in `crates/hereticus-image`;
`Links::words` in `crates/hereticus-image`; `Cascade::pair_by_tables`
in `matching/tables.rs`.

## 16. Source files, guessed

Source: Karande et al., *BCD: Decomposing Binary Code Into Components
Using Graph-Based Clustering*, AsiaCCS 2018.
<https://personal.utdallas.edu/~hamlen/karande18asiaccs.pdf> BCD joins
the functions of a binary by three edges: they sit near each other, they
point at the same data, and one calls the other. Community detection on
that graph then splits the binary into its source files. BScout
(entry 7) undoes a match the same way: an anchor inside an interval of
anchors from another file loses its match.

Idea: a compiler emits the functions of one source file together, so a
run of functions in address order that calls and rare texts hold together
is one guessed file. The pairs join the files of one binary to those of
the other. A weak pair whose two files the other pairs join elsewhere is
wrong. This needs no community detection: a file ends where no edge of at
most `MOST_FILE_SPAN` places spans the gap.

Applies to: a function deleted in an upgrade that pairs with one of
similar code from another file, with no paired caller or callee to judge
it (entry 1). Entry 7 judges such a pair by the order of the pairs around
it; this entry judges it by the whole file.

Code: `Cascade::unpair_across_files` in `matching/cascade.rs`;
`source_files`, `file_edges`, `FileVotes`, `MOST_FILE_SPAN` and
`FEWEST_FILE_VOTES` in `matching/files.rs`.

## 17. Code moved into a callee, or inlined

Sources: Jia et al., *1-to-1 or 1-to-n? Investigating the effect of
function inlining on binary similarity analysis*, TOSEM 2023
<https://arxiv.org/abs/2112.12928>, and its O2NMatcher, *Comparing One
with Many: Solving Binary2source Function Matching Under Function
Inlining* <https://arxiv.org/abs/2210.15159>; N2NMatcher,
<https://arxiv.org/abs/2608.10043>. They match one binary function with a
source function and the functions inlined into it, not one with one.

Idea: a release moves the body of a function into a new callee and leaves
a wrapper with the old name, or it inlines a callee into its caller. The
old code then matches the moved code, and a stage pairs the two. Read the
wrapper and its new callee as one function, or the inlining caller and
its old callee; where that matches the other side clearly better than the
pair alone, and the free function shares a paired caller with the other
side, pair it in place of the moved code.

Applies to: the wrong pairs by similarity, callers and references that
`TODO.md` named, which follow code into a new function and leave the old
name on a wrapper.

Code: `Cascade::pair_moved_code`, `joined` and `MOVED_CODE_MARGIN` in
`matching/moved.rs`; `Confidence::is_weak` in `matching.rs`.

## 18. Scores against chance (E-values)

Source: Karlin and Altschul, *Methods for assessing the statistical
significance of molecular sequence features by using general scoring
schemes*, PNAS 87(6), 1990.
<https://www.pnas.org/doi/10.1073/pnas.87.6.2264> BLAST reports the
number of hits of a score that chance gives in a database of a given
size, not the score alone.

Idea: two unrelated small functions often score 0.8, and two large ones
almost never do. Sample the scores of random pairs of the same size on
the two sides, and undo a weak pair where the number of functions
expected to score as high by chance is above a cut-off.

Code: none; measured and not kept.

## 19. Texts in the record of a function

Source: entry 13 reads the texts that the code of a function reaches.
Ghidra's *Data Reference Match* correlator ([Ghidra Version Tracking
correlators](https://ghidradocs.com/11.1_PUBLIC/help/VersionTracking/help/topics/VersionTrackingPlugin/VT_Correlators.html))
pairs functions by the data their code reads. This survey found no tool
that reads it the other way: the record of the data that holds the
address of a function, and the text beside it. Found on the versions of
Assemblage-DeepHistory (see [Other sources](#other-sources)), where nng's
option getters were the most common wrong pair.

Idea: a C table of options, commands or methods holds a record for each,
as `{"recv-size-max", get, set}` in nng or `{"sin", math_sin}` in Lua's
`luaL_Reg`. The text names the function where its code cannot: two
getters of nng are the same instructions, and nng 1.5 placed them in
another order, so A4 paired them the wrong way round. A text a few words
from the address of a function, in one record with no gap, labels it,
together with how many words away it sits.

Applies to: twins, before A4 pairs them in order, and every function as
one more unique reference of entry 13.

Code: `Binary::row_texts`, `RowText` and `ROW_REACH` in
`crates/hereticus-image`; `Cascade::twins_by_rows` and `row_holders` in
`matching/cascade.rs`; `Confidence::SameRowText` in `matching.rs`.

## 20. Targets that vote for a load address

Source: rbasefind and basefind (A17) try every base that is a multiple of
4 KiB, and count the words that point at a string at each one. The papers
of A17 do the same with literal pools, and with the absolute addresses of
MIPS. Each gives the base with the most hits, whatever the count.

Idea: a target is the start of a string or of a function. A word `v`
that points at the target `t` says the base is `v - t`, so the targets
vote, and no base needs to be tried. Two ways to vote cover the cases. A
few anchor targets take a vote from every word, which finds any base,
aligned or not. And every word votes with every target whose offset into
a page agrees with its own, which finds a base on a page where few targets
are pointed at at all, as in PIC code. Words that are not addresses hit
by chance, and they hit as often a few bytes off; the right base is a peak
there, so the hits above the median of the bases nearby are the evidence.
Three traps give a base with many hits that is wrong: dense A32 opcodes,
offsets from the global offset table of i686 and ARM PIC, and the low
halves of addresses in MIPS `addiu`. The peak test, the end of the address
space and a window of 64 KiB catch each. Where no base has twice the
evidence of the next, there is no answer.

Applies to: `--find-base`, `--base auto`, the error for a missing `--base`,
and the base check.

Code: `rank_bases`, `clear_winner`, `measure_base` and `BaseCandidate` in
`crates/hereticus-recovery/src/raw/find.rs`; `check_targets` and
`suggest_base` in `raw.rs`; `print_bases` in `hereticus-cli/src/bases.rs`.

## 21. The class of a vtable

Source: the Itanium C++ ABI
(<https://itanium-cxx-abi.github.io/cxx-abi/abi.html>, "Virtual Table
Layout" and "Run-Time Type Information"), which GCC and clang follow on
each target here. Entry 15 reads the vtables as runs of addresses, as
Marx does; Ghidra's `RecoverClassesFromRTTIScript` reads their type
information to recover the classes.

Idea: a vtable starts with the offset of its object and the address of
the type information of its class, which holds the address of the name
of the class, as `N8tinyxml27XMLNodeE`. Stripping keeps that name. So
each slot of a vtable has a label, the class and the place in it, that
holds across releases where the code cannot tell twins apart: template
copies and destructors, as `MemPoolT<52>::Free` and `MemPoolT<60>::Free`
of tinyxml2. A slot of a vtable that grew is another slot, as a new
virtual function moves the slots after it.

Applies to: twins, before A4 pairs them in order, and every function as
one more unique reference of entry 13.

Code: `Binary::virtual_slots`, `VirtualSlot`, `is_type_name` and
`is_object_offset` in `crates/hereticus-image`; `Cascade::twins_by_classes`
and `class_slot_holders` in `matching/cascade.rs`;
`unique_reference_holders` in `matching/score.rs`;
`Confidence::SameClassSlot` in `matching.rs`.

## Lower fit

- Ye, Zhou and Zhang, *Enhancing Semantic-Aware Binary Diffing with
  High-Confidence Dynamic Instruction Alignment*, NDSS 2026 (BARRACUDA).
  <https://www.ndss-symposium.org/ndss-paper/enhancing-semantic-aware-binary-diffing-with-high-confidence-dynamic-instruction-alignment/>
  Forced execution finds 24% more instruction anchors at 92.1% precision.
  It needs an emulator.
- LLM ranking of changed functions against the text of an advisory:
  <https://bishopfox.com/blog/vulnerability-discovery-with-llm-powered-patch-diffing>,
  SA2Pat <https://link.springer.com/article/10.1007/s10664-026-10942-z>,
  <https://arxiv.org/abs/2509.23970>. This fits a tool that reads
  `--format json`, not `hereticus` itself.
- Ren et al., *RevDecode: Enhancing Binary Function Matching with
  Context-Aware Graph Representations and Relevance Decoding*, USENIX
  Security 2025.
  <https://www.usenix.org/system/files/usenixsecurity25-ren.pdf> It
  ranks the candidates of each function along the address order with a
  variant of Viterbi decoding, and adds an *uncertain* state to each
  layer, so a function with no candidate that its neighbors support
  stays unmatched. Entry 7 already pairs by order; the uncertain state
  is what entry 7 lacks where the counts of a gap differ. It matches
  against a corpus of libraries, not one release against the next.
- Rimsa et al., *Binary Diffing via Library Signatures*, CGO 2026.
  <https://homepages.dcc.ufmg.br/~fernando/publications/papers/CGO26_Rimsa.pdf>
  It compares whole programs by the sequence of library calls they make
  when they run. It needs to run the program, and it answers whether two
  programs are one, not which function is which.
- fnprint 0.6.1, <https://github.com/1rhino2/fnprint> (commit
  `135079f`): Rust, MIT, with Unicorn built from C source. It runs each
  x86-64 or aarch64 function in an emulator on junk inputs, stubs each
  call, records the reads, writes, calls, branches and the return value,
  and compares MinHash signatures of that record. A 1:1 assignment with
  a call-graph term pairs the functions, as entry 1 does. Its README
  gives 87% to 98% of functions named right across levels and across
  the two architectures, on zlib 1.3.1 and Lua 5.4.6.

  On the stripped backport pairs it can read (aarch64 and x86-64, O2 of
  clang and of gcc, 14 pairs), `fnprint match` reported the function of
  the fix in none. `hereticus` reports it in each. Junk inputs do not
  get past the first check of a function: in zlib, `inflate` returns
  after 27 instructions, 1% of its code, and the record is the same
  before and after CVE-2022-37434. On the x86-64 clang pairs it also
  reported 7, 5 and 28 functions that the fix does not touch (zlib,
  Lua, tinyxml2), such as `gz_error`, whose instructions are the same
  in both builds. In
  name mode it compares only the exported functions: 99 of zlib, where
  `hereticus` pairs 171. A pair took 0.2 s to 2.2 s, and `hereticus`
  took 0.04 s on zlib.

  So a fix behind a check of the state, which is the usual fix, does
  not change its print. Only the call-graph term would apply here, and
  entry 1 already does that.
- Benkraouda, Diwan and Wang, *You Can't Judge a Binary by Its Header:
  Data-Code Separation for Non-Standard ARM Binaries Using Pseudo
  Labels* (Loadstar).
  <https://par.nsf.gov/biblio/10594582-you-cant-judge-binary-its-header-data-code-separation-non-standard-arm-binaries-using-pseudo-labels>
  It tells code from data in PLC firmware with no standard header, which
  is the problem of A16 on a raw image. It is a classifier trained on
  standard binaries; only its rules that correct the pseudo-labels could
  apply here.
- LLM features: *Beyond Embeddings: Interpretable Feature Extraction for
  Binary Code Similarity*, <https://arxiv.org/abs/2509.23449>. An LLM
  writes a JSON record of each function (signature, constants, side
  effects, purpose), compared by Jaccard similarity. 56.8% recall@1
  across levels, with no training, but a model call for each function.
- *What Do They Fix? LLM-Aided Categorization of Security Patches*,
  NDSS 2026.
  <https://www.ndss-symposium.org/wp-content/uploads/2026-s328-paper.pdf>
  Like the LLM ranking above, this fits a tool that reads
  `--format json`.
- MinHash and LSH for a fast search of similar functions:
  <https://arxiv.org/abs/2112.05492>. Use it only if the scoring of all pairs
  becomes too slow.

## Other sources

- VERIBIN, NDSS 2025:
  <https://www.ndss-symposium.org/wp-content/uploads/2025-359-paper.pdf>
- Cross-Inlining Binary Function Similarity Detection:
  <https://arxiv.org/abs/2401.05739>
- BinEGA, SANER 2025:
  <https://conf.researchr.org/details/saner-2025/saner-2025-papers/32/BinEGA-Enhancing-DNN-based-Binary-Code-Similarity-Detection-through-Efficient-Graph->
- RefactoringMiner AST diff: <https://arxiv.org/abs/2403.05939>
- Code LLMs for binary security patches: <https://arxiv.org/abs/2509.06052>
- Bifrost, a Binary Ninja plugin in the BinDiff and Diaphora mold:
  <https://github.com/mutinylaboratories/bifrost>. Among its stages is
  BinDiff's MD-index, a hash of the control-flow graph by the
  topological order and the degrees of each edge's ends (the formula is
  in [QBinDiff](https://diffing.quarkslab.com/_modules/qbindiff/features/graph.html)).
  `hereticus` builds no control-flow graph yet, so it cannot use it.
- Patch2Vuln, <https://arxiv.org/abs/2605.06601>: an agent reads the
  ghidriff diff of 20 Ubuntu security updates and finds the function of
  the fix in 10. In 6 of the others the diff or its ranking lost the
  function before the agent saw it. See
  [Patch2Vuln's pairs](#patch2vulns-pairs) in the results.
- Assemblage-DeepHistory, <https://arxiv.org/abs/2605.21615>, data at
  <https://huggingface.co/datasets/changliu8541/assemblage-deephistory>:
  73,610 x86 and x64 binaries of 248 projects, many versions of each,
  with debug information and the vulnerable functions marked. A larger
  set of versions than the backports, but x86 only.
- fission-diff, <https://github.com/fission-systems/Fission/issues/260>:
  a planned Rust crate with the passes of BinDiff and BSim. Not
  released.
- Diaphora MCP server and ghidriff, both updated in 2026, wrap the
  existing heuristics of Diaphora and of Ghidra Version Tracking.

## Results

Measured with `cargo run --release --example research_bench -p hereticus`;
`just test-research` runs these and the other sets of this file.
It reads three sets:

- **Backports**: zlib, Lua, tinyxml2 and smallvec, each built two ways
  (another level or another compiler) with one upstream fix in between,
  130 comparisons on 5 architectures. The pairs of the stripped builds
  are checked against the symbols, as `tests/cross_build.rs` does, and
  the rank is where the first function of the fix sits.
- **Published fixes** (`--cves`): the fixes of `real-life-reports/` whose
  binaries are cached in `~/.cache`.
- **Ubuntu security updates** (`--ubuntu`): every consecutive pair of
  security releases of 15 C libraries for Ubuntu 22.04, arm64 and armhf,
  fetched by `fixtures/ubuntu_cves.py`. The `-dbgsym` symbols are the
  answer for the pairs, and the patches the update added name the fix.

### Summary

The pairs of stripped builds, checked against the symbols, before the
work of this file (commit `feaee43`) and after:

| Set | Right | Wrong | Gone | New |
|---|---|---|---|---|
| Backports, before | 25260 | 956 | 6282 | 8295 |
| Backports, entries 1 to 6 | 26408 (+1148) | 993 (+37) | 5097 | 7110 |
| Backports, entry 7 too | 28904 (+3644) | 810 (−146) | 2781 | 4794 |
| Ubuntu, before | 264724 | 282 | 612 | 678 |
| Ubuntu, entries 1 to 6 | 264757 (+33) | 287 (+5) | 574 | 640 |
| Ubuntu, entry 7 too | 264862 (+138) | 248 (−34) | 228 | 294 |
| Backports, before entry 13 (commit `65c9eb6`) | 28902 | 809 | 2784 | 4797 |
| Backports, entry 13 too | 29449 (+547) | 674 (−135) | 2371 | 4384 |
| Ubuntu, before entry 13 (commit `65c9eb6`) | 264863 | 248 | 227 | 293 |
| Ubuntu, entry 13 too | 264861 (−2) | 254 (+6) | 223 | 289 |

The backports are where another build rewrites the code, which is where
context, constants and order help. An Ubuntu update keeps the compiler
and the flags, so nearly every function already paired. Entry 7, the
order of the functions, is the one change that pairs more right *and*
fewer wrong on both sets. Most of what it pairs in the Ubuntu set is code
no debug symbol covers, such as the PLT, so it counts as neither.

The rank of the fix under `--sort added` (the default) and `--sort rare`,
lower is better:

| Set | Order | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|---|
| Backports, 130 | added | 2731 | 69 | 82 | 0.582 |
| Backports, 130 | rare | 1821 | 56 | 82 | 0.522 |
| Ubuntu, 170 with a fix found | added | 384 | 114 | 164 | 0.794 |
| Ubuntu, 170 with a fix found | rare | 328 | 113 | 165 | 0.793 |

| Published fix | Rows | added | rare |
|---|---|---|---|
| CVE-2025-24257, IOGPUFamily | 370 | 19 | 8 |
| CVE-2026-28825, smbfs | 458 | 9 | 9 |
| CVE-2025-62526, ubusd | 8 | 5 | 6 |
| CVE-2021-30883, kernel | 331 | 1 | 1 |

`rare` cuts the worst ranks (the Lua backport from row 100 to row 36,
libssh from row 66 to row 9, IOGPUFamily from row 19 to row 8) but moves
some fixes from row 1 to row 2, and one gnutls fix from row 17 to row 42.
On average it is no better, so `added` stays the default.

### By entry

Before any change, on the backports: 25260 right, 956 wrong, 6282 gone,
8295 new.

| Entry | Code | Backports, pairs | Result |
|---|---|---|---|
| 1. Matched neighbors | `Cascade::realign_by_context` | +957 right, +92 wrong | Kept |
| 2. Network alignment | swap two weak pairs for more kept edges | +1 right, −5 wrong | Not kept |
| 4. Constant anchors | `CONSTANT_WEIGHT`, `Prepared::shares_an_anchor_with` | +193 right, −54 wrong | Kept |
| 3. Seed, chain, extend | `align` | no change: no backport function is that large | Kept |
| 6. IDF of additions | `Match::rarity`, `--sort rare` | see below | Kept, not the default |
| 5. Security features | added branches, calls and returns | see below | Not kept |
| 7. Conserved order | `Cascade::pair_by_layout` | +2496 right, −183 wrong | Kept |
| 8. BM25 saturation | `saturated` in `Match::rarity` | see below | Kept |
| 9. Optimal assignment | Hungarian method per group of candidates | −50 right, +78 wrong | Not kept |
| 10. Reciprocal best hits | only mutual best candidates pair | −81 right, −94 wrong | Not kept: a trade |
| 11. WL hashing of the CFG | — | not built | Not kept: `il::flow_features` already hashes the data flow this way |
| 12. Outliers among changes | cosine against the centroid | see below | see below |
| 13. Unique references | `Cascade::pair_by_unique_references` | +547 right, −135 wrong | Kept |
| 14. Ratio test | `RIVAL_MARGIN` in `Cascade::match_by_similarity` | −24 right, −159 wrong | Kept |
| 15. Slots of a table | `Cascade::pair_by_tables` | +275 right, −54 wrong | Kept |
| 21. The class of a vtable | `Cascade::twins_by_classes` | +30 right, −15 wrong | Kept |

### 1 and 2: context

572 wrong pairs had their true partner left free, and 358 of those
partners scored under 0.5 on code alone. The code cannot find them, but
their callers, callees and texts can. Pairing on 3 shared edges and a
code score of 0.3 or more gave the best balance: 2 edges paired 228 more
right but 139 more wrong.

Weighing the callers in the order of the similarity stage did nothing
(+2 right, +1 wrong), at any weight from 0.05 to 0.4. A swap of two weak
pairs for more kept edges, as one step of local search on the QBinDiff
objective, did nothing either: `pair_by_callers` already swaps. For the
wrong pairs left, the context of the wrong partner is often as large as
that of the true one, so no more search on this objective helps.

The release comparisons of `tests/versions.rs` paired 57 more right and
15 more wrong. The OpenWrt kernels, which have no symbols to check
against, pair 59 to 981 more functions each.

Context also says where a pair is wrong. Across a kernel upgrade, a
function deleted pairs with a new one of similar code, and nothing around
the two agrees. Over the kernels, of the pairs by similarity or by place
where each side has two or more callers and callees that paired, and no
two of them are a pair, 26 were right and 482 wrong. Undoing those pairs
last, once all context has paired, cut the kernels from 1.64% wrong to
1.45%, and moved the backports by 1 right and 1 wrong. With one paired
neighbour each, it undid 276 right and 919 wrong on the kernels and
ranked the backport fixes lower; with three, it undid less of both.

A pair that scores under 0.4 has little but its place for it, and one
paired neighbour each is enough to undo it. Checked against the source
files in the DWARF, that undid 16 right and 103 wrong pairs over the
kernels, and 1 right and 7 wrong over the backports, with the fixes
ranked a little higher; tinyxml2 8 to 9, read as raw images, lost 8 right
pairs. Undoing pairs by references, by callers, by twin order or by
identical shape the same way moved fewer than 15 pairs. Moving a weak
pair to a free function that scores 0.25 more cost 79 right and 79 more
wrong on the backports, and more wrong on the kernels.

Code that stays in its source file stays between the same pairs, and a
function deleted and paired with a look-alike of another file does not.
A pair is out of place where its second side does not sit between the
partners of the pairs around its first side. Out of place, the pairs by
similarity with one paired neighbour each, and none that agree, were
right 53 times and wrong 266 over the kernels; in place, 86 and 15. One
neighbour each is now enough to undo a pair out of place: 57 right and
269 wrong pairs undone over the kernels, from 1.31% wrong to 1.20%, and 5
wrong over the backports. Out of place and with no paired neighbour,
447 pairs were right and 201 wrong, so place alone undoes nothing.

The pairs by callers out of place are wrong 20% of the time, and how much
of their context agrees tells which: where under 0.3 of their paired
callers and callees agree, 20 were right and 156 wrong. Undoing those
undid 17 right and 159 wrong over the kernels, to 1.14%, and 2 right and
11 wrong over the backports, with the fixes ranked a little higher. At
0.4 the backport fixes ranked lower. In place, no share told the two
apart, and the pairs by references out of place split too evenly to undo.

### 4: constants

`norm::constant_signature` had measured pairing on constants alone as
worse. As one part of the order of the similarity stage it helps: weight
0.1 paired 94 more right and 77 fewer wrong. One shared constant above
0xfff as one edge of context paired 99 more right and 23 more wrong.
Every shared constant as an edge paired more (+361) but at 67% precision.

### 3: alignment

A pair that fits the 16M-cell table aligns exactly as before, so nothing
changed on the backports. On the OpenWrt kernels, each leaves 1 to 13
fewer pairs reported unchanged whose bytes differ, and a large function
shows its real edit, not a whole rewrite.

### 5 and 6: ranking

Ranks of the fix, lower is better. "added" is the default order.

| Order | Backports, rank sum | Top 1 | Top 5 | MRR | IOGPU | smbfs | ubusd | kernel |
|---|---|---|---|---|---|---|---|---|
| added | 2731 | 69 | 82 | 0.582 | 19 | 9 | 5 | 1 |
| rare (added + IDF) | 1821 | 56 | 82 | 0.522 | 8 | 9 | 6 | 1 |
| IDF alone | 1459 | 52 | 80 | 0.488 | 3 | 32 | 8 | 1 |
| added + 2 × guards | 2370 | 60 | 82 | 0.533 | 18 | 7 | 5 | 1 |
| guards | 1926 | 31 | 59 | 0.341 | 19 | 3 | 6 | 1 |

The fixes of the backports, built at another level, are where `rare`
helps most: the Lua fix, a new guard of three instructions, rose from row
100 to row 36 at most. But eight large fixes fell from row 1 to row 2,
which is why the mean reciprocal rank is lower. The guard features of
entry 5 (added branches, calls and returns) helped the Lua fix and
smbfs, but put the large fixes far down, so they are not kept.

### 7: conserved order

Pairing the free functions of a gap in order, where both sides hold as
many, paired 1996 more right and 59 more wrong at a floor of 0.1. Two
safeguards came from cases the fixtures showed:

- Two unrelated objects of eight functions each paired three functions
  by place alone, with no pair around them. Now the order counts only
  where a quarter of the smaller binary pairs in order; this cost 4 right
  pairs on the backports.
- A gap whose counts differ means a function went or came. Aligning such
  a gap by its scores (Needleman-Wunsch) paired at 70% precision at
  best, and at no better when a pair had to share call edges too, so
  these gaps are left alone.

Then the order repairs: a weak pair off the chain of pairs in order is
undone, its functions pair by place where they can, and it comes back
where they do not. This paired 504 more right and 242 fewer wrong.
Leaving the undone pairs unpaired lost 927 right pairs to save 207 wrong.

Across a kernel upgrade, the undoing also broke right pairs. Code moves to
another file or another place in its file, so its pair breaks the order;
undone, its function paired by place with what sat in its old slot. Of
the wrong pairs by place, 346 had left their true partner unpaired at a
higher score, most more than five functions away: `put_mtd_device` lost
its partner at 1.00 to `mtd_read` at 0.35. An undone pair that scores 0.8
or more, and 0.2 more than the pair by place, now comes back in its
place. This paired 401 more right and 160 fewer wrong over the kernels,
and 26 more right and 2 fewer wrong over the backports. Protecting every
undone pair that scores more paired 368 more right and 89 fewer wrong on
the kernels, but 70 fewer right and 96 more wrong on the backports,
where the undoing mostly fixes look-alikes.

Keeping only the pairs of a gap of equal counts that the alignment by
scores also makes, on top of that, saved 87 more wrong kernel pairs and
7 wrong backport pairs, but cost 53 right backport pairs.

The fixture tests that showed a function as gone and new, such as
`factorial` from `-O1` to `-O2`, or `check_header` and `dispatch` in the
MIPS firmware, now show it as changed, which the symbols confirm.

A gap whose counts differ still says where a function went, as a hint
and not a pair. Each function gone or new names the one in its place:
in a gap with equal counts the one opposite, and in a gap whose counts
differ the one the alignment by scores gives it. Of the 18 backport
comparisons where no changed pair holds the fix, 13 name a function of
the fix in its place; 888 of the hints are right and 564 wrong. Aligning
the gaps of equal counts by scores too named 38 fewer right and 5 fewer
wrong, and a floor of 0.1 to 0.3 on the scores lost more right hints
than wrong ones.

### 9 and 10: assignment

Choosing the pairs whose scores sum highest paired 50 fewer right and 78
more wrong than best first: the sum trades one sure pair for two weak
ones. Best first takes a pair only when it is the best that remains for
both of its functions, which is already a weak form of reciprocal best
hits. The strict form, the best of all candidates for both, drops pairs
that are right in about half the cases, so it trades recall for
precision and is not kept.

### 8 and 12: ranking, again

After entry 7 pairs more functions, more rows hold a change, so the ranks
below are not comparable with the table above. `rare` is entry 6 with the
BM25 saturation of entry 8.

| Order | Backports MRR | Top 1 | Ubuntu MRR | Top 1 | IOGPU | smbfs | ubusd | kernel |
|---|---|---|---|---|---|---|---|---|
| added | 0.546 | 63 | 0.798 | 115 | 19 | 9 | 5 | 1 |
| rare, entry 6 alone | 0.481 | 51 | 0.792 | 112 | 9 | 9 | 6 | 1 |
| rare, with BM25 | 0.510 | 57 | 0.795 | 113 | 6 | 8 | 6 | 1 |
| rare × (0.5 + outlier) | 0.503 | 55 | 0.778 | 108 | 2 | 6 | 6 | 1 |

BM25 makes `rare` better on every set, and it is kept. The outlier score
of entry 12 ranks the four published fixes best of all, but it is worse
on the 300 backports and Ubuntu updates, and four fixes are too few to
trust over them, so it is not kept. `added` stays the default: no order
beats it on the mean reciprocal rank of any large set.

### Eight published fixes

`--cves` now holds eight cases: the four above, CVE-2024-23265 in
AppleDiskImages2, and the `ubusd` fix of CVE-2025-62526 for A32 and for
MIPS16e in both byte orders. The rank of the fix:

| Order | DiskImages2 | IOGPU | smbfs | ubusd A64 | A32 | MIPS16e BE | LE | kernel |
|---|---|---|---|---|---|---|---|---|
| added | 1 | 19 | 9 | 5 | 4 | 7 | 7 | 1 |
| rare, with BM25 | 1 | 6 | 8 | 6 | 5 | 7 | 7 | 1 |
| rare × (0.5 + outlier) | 1 | 2 | 6 | 6 | 3 | 7 | 7 | 1 |
| rare × outlier | 1 | 2 | 7 | 4 | 2 | 4 | 4 | 1 |

The three `ubusd` cases follow the first: `rare × outlier` ranks the fix
best there too. But the four builds of `ubusd` are one fix, not four, so
the set holds five independent fixes, still too few to trust over the
backports and the Ubuntu updates.

### Sixteen published fixes

`--cves` now holds the `dropbear` fix of CVE-2025-14282 too, from
OpenWrt 24.10.4 to 24.10.5, for AArch64, A32 and MIPS32 in both byte
orders. The rank of the fix:

| Order | AArch64 | A32 | MIPS32 BE | MIPS32 LE |
|---|---|---|---|---|
| added | 2 | 1 | 2 | 2 |
| rare | 2 | 1 | 2 | 2 |
| rare × (0.5 + outlier) | 2 | 1 | 2 | 2 |
| rare × outlier | 6 | 1 | 5 | 4 |

The function of the fix scores 0.21 to 0.28 on its code, since the
compiler inlined the new `svr_switch_user` into it, and pairs by its
place (entry 7). The outlier orders rank it lower: its edit is large
and like the other large edits.

The `uhttpd` fix of CVE-2026-55614, from OpenWrt 24.10.7 to 24.10.8,
for AArch64, A32 and MIPS16e in both byte orders, the same way:

| Order | AArch64 | A32 | MIPS16e BE | MIPS16e LE |
|---|---|---|---|---|
| added | 5 | 3 | 5 | 5 |
| rare | 3 | 3 | 5 | 5 |
| rare × (0.5 + outlier) | 5 | 4 | 6 | 6 |
| rare × outlier | 5 | 5 | 5 | 7 |

The update holds 17 patches, and the larger ones rank above the fix
under `added`.

Over all sixteen cases of seven fixes, no order wins:

| Order | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|
| added | 78 | 3 | 12 | 0.396 |
| rare | 64 | 3 | 11 | 0.407 |
| rare × (0.5 + outlier) | 61 | 3 | 10 | 0.421 |
| rare × outlier | 63 | 3 | 13 | 0.391 |
| added × outlier | 66 | 3 | 13 | 0.383 |

The outlier score ranked the first eight cases best of all, but ranks
the eight OpenWrt cases added here worse than `added` does, so `added`
stays the default.

The OpenWrt cases cover A32, MIPS32 and MIPS16e; OpenWrt builds no user
space as Thumb-2. Ubuntu builds armhf as Thumb-2, so the 109 armhf
updates of `tests/truth_ubuntu.rs` are the published fixes on Thumb-2.

### Published fixes, again

`--cves` now holds the `odhcpd` fix of CVE-2026-53921 too, from OpenWrt
24.10.7 to 24.10.8, for AArch64, A32 and MIPS16e in both byte orders:

| Order | AArch64 | A32 | MIPS16e BE | MIPS16e LE |
|---|---|---|---|---|
| added | 5 | 1 | 1 | 1 |
| rare | 5 | 1 | 1 | 1 |
| rare × (0.5 + outlier) | 4 | 1 | 1 | 1 |
| rare × outlier | 6 | 2 | 1 | 1 |
| added × outlier | 5 | 3 | 1 | 1 |

Over all twenty cases of eight fixes:

| Order | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|
| added | 84 | 6 | 16 | 0.479 |
| rare | 70 | 6 | 15 | 0.488 |
| rare × (0.5 + outlier) | 62 | 6 | 18 | 0.508 |
| rare × outlier | 69 | 5 | 16 | 0.458 |
| added × outlier | 72 | 5 | 17 | 0.444 |

`rare × (0.5 + outlier)` leads by a little here, but ranks the
backports and the Ubuntu updates lower (see "8 and 12: ranking,
again"), so `added` stays the default.

With the `scp` fix of CVE-2026-35385 in `dropbear`, OpenWrt 24.10.7 to
24.10.8, on the same four builds, the fix ranks 1, 1, 1 and 2 under
`added`. Over all twenty-four cases of nine fixes:

| Order | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|
| added | 89 | 9 | 20 | 0.545 |
| rare | 74 | 10 | 19 | 0.573 |
| rare × (0.5 + outlier) | 70 | 8 | 22 | 0.535 |
| rare × outlier | 88 | 5 | 19 | 0.420 |
| added × outlier | 88 | 5 | 20 | 0.418 |

`rare` now leads on the published fixes, by a little, as it did on the
Ubuntu updates at first; it also ranks the backports lower (top 1 from
64 to 60), so `added` stays.

The `ltq-ptm` fix of CVE-2025-62525, from OpenWrt 24.10.3 to 24.10.4, is
in a kernel module for MIPS32 big endian, and ranks 1 of 1 under every
order. Over all twenty-five cases of ten fixes, `added` has a rank sum
of 90, 10 first, 21 in the top 5 and an MRR of 0.563, and `rare` 75, 11,
20 and 0.590.

OpenWrt's `strip-kmod.sh` keeps only the symbols a module's relocations
need, and renames the local ones to numbers. Read by its symbols, the
module was 8 functions over 1.5 KiB of 12 KiB of code, named `_0` to
`_8` in each build, which paired by name with whatever had the same
number. `Binary::parse_module` now reads an unlinked object whose symbols
cover less than half its code as stripped: each code section after the
one before, the global functions as starts, and the starts that the
relocations of its data point at, but for a run of four or more words in
a row that point within 2 KiB, which is the table of a `switch`. The
`ioctl` handler, which only a `net_device_ops` table points at, was
merged into the probe function before that; with the tables of each
`switch` as starts, it split at each case.

A module for ARM keeps more symbols: `tun.ko` of OpenWrt 24.10.3 for
ARMv7 has 49, over 54% of its code, so it took the path of the symbols,
and each function paired by its number, `_41` with `_41`, whatever it
was. A module with a local renamed to a number now takes the path of a
module too, where a symbol bounds its function but only a name that is
no number names it. `tun.ko` then reads as 70 functions, and `tun`,
`nf_conntrack` and `wireguard` read as unchanged from 24.10.3 to
24.10.4 but for constants.

This case showed two kinds of noise in the report, both fixed, with no
pair moved on the backports or the Ubuntu updates:

- Two PLT stubs of one import read as unchanged. An import added moves
  every slot of the global offset table, and each A32 stub loads its slot
  at an offset from itself: 18 stubs of `odhcpd` read as changed.
- On MIPS, the lazy binding stubs (`hereticus_recovery::mips_stubs`) are
  read as MIPS32 and named for the symbol each resolves, where `sstrip`
  left no section to find them. In MIPS16e code they decoded as MIPS16e
  and ran together, and a new import moved them all: `odhcpd` showed 14
  gone and 18 new. The reports of `ubusd` on MIPS16e lost 15 rows, and
  the fix rose from row 7 to row 6; those of `dropbear` on MIPS32 lost
  24 rows each.

Two fixes of OpenWrt 24.10.6, from the audit of Trail of Bits, on the
same four builds of 24.10.5 and 24.10.6:

- CVE-2026-30873, `jsonfilter`: the lexer frees the text that
  `match_token` copies. The fix is one `if` and one call to `free`, and
  ranks 1 on all four, of 1 to 4 rows.
- CVE-2026-30874, `procd`: the filter of `hotplug-dispatch` compared
  each variable to `"PATH"` with `strcmp`, and now to `"PATH="` with
  `strncmp`. 24 commits came in the same update, and the fix ranks 20 of
  25 on AArch64 and 18 of 28 or 29 on the others under every order.

The `procd` fix is the shape no order here ranks well: one added
instruction, `x2 = 5`, and a callee and a text that changed. `added`
counts the instruction alone. A callee counts only in a pair whose code
is otherwise the same (`compare_callees`), and a text only so too. Over
all thirty-three cases of twelve fixes:

| Order | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|
| added | 165 | 15 | 27 | 0.572 |
| rare | 157 | 15 | 24 | 0.575 |
| rare × (0.5 + outlier) | 151 | 13 | 27 | 0.557 |
| rare × outlier | 163 | 10 | 26 | 0.476 |
| added × outlier | 158 | 10 | 25 | 0.474 |

The `procd` case showed four faults of the view, all fixed, with the
same pairs and ranks on the truth tests:

- `--view il` named a call through a register by the last load of the
  register in the order of the code, and a load on another path came
  first: the `strncmp` of the fix read as `avl_delete`, and `strchr` as
  `free`. `hereticus_il::flow` now names a callee only where every path
  that reaches the call loads the same one. AArch64 code of OpenWrt,
  built with `-fno-plt`, calls each import so, and the callees of the
  matcher now read these calls too (`Recovery::register_call_slots`).
- GNU `ld` merged `"PATH"` into `"DEVPATH"`, and the old side read as
  `@0x133f7`. A pointer into a text now reads as `&"DEVPATH"[3]`. GCC
  also reaches data from inside a text, as `"Unexpected character\n"[10]`
  in `jsonfilter`, so the diff aligns such a pointer as an address.
- On A32, `"PATH"` against `"PATH="` folded to one unchanged line, as the
  words of the two lines agree; the texts must now agree whole.
- The literal pool after each A32 function read as instructions, as
  `mrc2` and `andeq`, and its words move with each release. The
  assembly diff shows them as `.word`, and the IL view hides them.

### Callees and texts in a changed pair

A pair whose code changed now counts its changed callees and texts too.
A text counts as in a pair whose code agrees. A call counts where the
alignment of the two bodies keeps it in place, as the diff lines it up,
and its callee differs. Normalizing hides the callee, so the `strcmp`
and the `strncmp` of the `procd` fix align, and the row of the fix now
reads `1 callee, 1 text` where it read `-`.

The alignment alone made noise. At `-O0`, every `jal` normalizes alike,
so where an edit adds a call, the alignment can line up two calls of
functions that both builds still make: `dispatch` of the MIPS `firmware`
fixture gains a case that calls `crypto_verify`, and the object read 3
changed callees, though no call changed its callee. So a call counts
only where its earlier callee lost a call in the pair and its later
callee gained one. On `procd` for A32, that cut the other rows with a
changed callee from 7 to 2, and kept the fix.

These counts change no verdict and no rank. Each order of
`research_bench` that adds them, `r`, to `added` ranks the published
fixes better and the backports and the Ubuntu updates worse:

| Order | Backports (130) | Ubuntu (218) | Published (33) |
|---|---|---|---|
| added | 2970, 64 first | 304, 121 first | 165, 15 first |
| added + r | 3098, 64 | 318, 117 | 146, 16 |
| added + 2r | 3288, 64 | 324, 117 | 140, 16 |
| added + min(r, 2) | 3037, 64 | 311, 120 | 153, 15 |
| added + 5r | 3928, 64 | 378, 107 | 145, 17 |

Under `added + r`, the `procd` fix rises from 20, 18, 18 and 18 to 17,
17, 16 and 17. A fix in a large update shares its shape with many other
edits of the update that change a callee or a text too, so `added`
stays the default. The second alignment of each changed pair took the
MIPS kernel of the VR200 from 9.25 s to 9.4 s.

### Calls swapped for their bounded form

The `procd` fix swaps `strcmp` for `strncmp`, the form of the function
that takes a limit. Such a swap is a common shape of a fix of a memory or
parsing bug, as `sprintf` for `snprintf` and `strcpy` for `strlcpy`, and
it adds only the instruction that loads the limit. Li and Paxson ("A
Large-Scale Empirical Study of Security Patches", CCS 2017) found
security fixes smaller and more local than other fixes, which is the
case `added` ranks worst.

`matching::bounded` holds the functions of the C library that have a
bounded form, and their `_chk` forms that `_FORTIFY_SOURCE` calls. A
pair counts each changed callee of the last entry that swaps a function
for its bounded form, as `Match::bounded_calls`. The default order now
puts such a pair first, before the count of instructions added:

| Corpus | Rank sum before | Rank sum now | Rows with a swap |
|---|---|---|---|
| Backports (130) | 2970, 64 first | 2970, 64 first | none moved a fix |
| Ubuntu (218) | 304, 121 first | 304, 121 first | none moved a fix |
| Published (33) | 165, 15 first | 95, 19 first | the 4 `procd` fixes |

The `procd` fix rises from rows 20, 18, 18 and 18 to row 1 on all four
builds, and is the only row with a swap in each. No row of the backports
or the Ubuntu updates with a swap stands above a fix. One case is little
evidence that the list finds other fixes, but it costs no other fix
its rank: a swap for a bounded form is rare outside a fix.

### Checks before an early exit

Many fixes narrow what a function accepts: they add a test, and where it
fails the function returns at once, so every input the old code handled
well runs as before. SPIDER (Machiry and others, IEEE S&P 2020) finds
such a patch in source by that shape. In machine code, `matching::exits`
reads it as a conditional branch the edit added, from which one way
returns within 8 instructions, through calls and through jumps within
the function, as to a shared exit. `Match::early_exits` counts them.

First, a coarser test: an edit that adds a conditional branch and
removes or rewrites at most 4 instructions, first. It cut the rank sum
of the backports from 2970 to 1808, but raised that of the Ubuntu
updates from 304 to 315 and of the published fixes from 95 to 246: many
edits of a large update only add a branch.

With the early exit, over the rank sum and the fixes on row 1:

| Order | Backports (130) | Ubuntu (218) | Published (33) |
|---|---|---|---|
| added | 2970, 64 | 304, 121 | 95, 19 |
| exit first | 1802, 42 | 280, 136 | 111, 15 |
| exit and narrow (4) first | 1641, 60 | 293, 126 | 104, 17 |
| added + 3 if exit | 2626, 64 | 299, 121 | 96, 19 |
| added + 5 if exit | 2489, 64 | 300, 122 | 97, 19 |
| added + 7 if exit | 2387, 62 | 300, 122 | 98, 19 |
| added + 5 if exit, + 20 if narrow (4) | 1896, 65 | 297, 123 | 104, 19 |
| added + 3 if exit, + 20 if narrow (4) | 1933, 65 | 296, 122 | 103, 19 |

The backports hold four fixes, and the fix of `luaZ_fill` in Lua gives
almost all of their gain: its rank sum fell from 2486 to 2017 under
`added + 5 if exit`, and to 1419 with the more for a narrow edit. That
more sank tinyxml2, from 412 to 441, and five published fixes by one to
three rows; `added + 5 if exit` lifted tinyxml2 to 399, and moved only
the `uhttpd` fix for A32 from row 3 to row 5. So the default now counts
a check before an early exit as five instructions added, once for each
pair. No published fix has such a check, so none rose. It cost no time
measured on the MIPS kernel of the VR200, as the pass runs on every
changed pair at once.

SPIDER also asks that the way out of the check that does not exit runs
into the code it guarded, unchanged. A count of the checks whose other
way runs into code that the alignment keeps in place did no better:

| Order | Backports (130) | Ubuntu (218) | Published (33) |
|---|---|---|---|
| added + 5 if exit | 2489, 64 | 300, 122 | 97, 19 |
| added + 10 if guarded | 2323, 58 | 297, 122 | 98, 19 |
| added + 5 if exit, + 15 if guarded | 1946, 57 | 300, 123 | 101, 18 |
| guarded first | 1768, 44 | 289, 132 | 105, 16 |

Each trades fixes on row 1 for a lower rank sum, as the weights of the
plain check did, so it is not kept.

Nor did where the value a check tests comes from. A trace back from the
check, through moves, to the first write before it in address order,
reads the value as an input (nothing wrote it), a load, the result of a
call, or a computation:

| Order | Backports (130) | Ubuntu (218) | Published (33) |
|---|---|---|---|
| added + 5 if exit | 2489, 64 | 300, 122 | 97, 19 |
| + 5 if it tests a load | 2109, 64 | 298, 122 | 98, 19 |
| + 10 if it tests a load | 1864, 64 | 298, 122 | 99, 18 |
| + 10 if it tests an input | 2534, 64 | 301, 122 | 98, 19 |
| + 5 if it tests a call's result | 2482, 60 | 298, 123 | 98, 19 |
| − 5 if it tests a computation | 2458, 65 | 304, 122 | 97, 19 |

The fix of `luaZ_fill` tests a length it loads, and gives the whole gain
on the backports: 2017 to 1371 under `+ 10 if it tests a load`, while
tinyxml2 sank from 399 to 420. On the Ubuntu updates and the published
fixes, each order moves the rank sum by one or two. The ranks of the
fixes found there are near their floor: of the 176 Ubuntu fixes on a
row, 122 are on row 1 and 172 in the first five.

### Code laid out again

In the Ubuntu updates of libxml2, rows that add about as many
instructions as they remove, as 60/66 and 47/46, come before the fix,
and BinDiff and Ghidra show the fix earlier. Such a pair scores 0.97 or
more: a rebuild moved its blocks, or allocated its registers another
way. Nine orders that count less of what such a pair adds were measured
with `examples/research_bench.rs`. The best, half of what it adds where
the pair scores 0.95 or more and removes at least as much as it adds,
cut the rank sum of the backports from 2501 to 2427 and of the Ubuntu
updates from 305 to 288, and raised that of the published fixes from
108 to 110.

These are the sets that chose the order, so the order was also run on
the updates of Patch2Vuln (`fixtures/patch2vuln.py`), which it was not
chosen on. There the rank sum of the first fix found fell from 93 to 92,
and that of the CVEs the paper names rose from 208 to 216: the fix of
sqlite3 went from row 16 to row 24. The gain did not carry to other
updates, so the default order is unchanged.

### Twins told apart by their values

Over the OpenWrt kernels of 22.03.2 and 22.03.5, Ghidra makes 109 wrong
pairs and this tool 279, as `tests/truth_kernel_rivals.rs` judges them.
`research_bench --kernels` sorts the wrong pairs of the point release by
the stage that made them. 66 of the 83 by callers join a function whose
name the later release lacks, as `should_remove_suid` with
`setattr_should_drop_suidgid`: a backport of `io_uring` and of the VFS
renamed them, and the pair follows the code. 51 were twins in order, 42
of them swapped with another twin: `memory_high_show` and
`swap_high_show` hold the same instructions, and read one field each, at
0x84 and at 0xbc. A release that moves one moves the order.

The normalized body keeps an offset only by its size, so the twins of a
group are alike to it. The twin stage now reads the offsets of each
memory access outside the frame and each constant that is not part of an
address, in order, and pairs a twin with the one twin of the other side
that holds the same. The kernel of 22.03.2 to 22.03.5 chose this; the two
upgrades were left to check it. Right, then wrong, against the step
before:

| Set | Each twin that matches | All twins of a group, or none |
|---|---|---|
| 22.03.2 to 22.03.5, 6 kernels | +28, −27 | +29, −29 |
| 21.02.7 to 22.03.2, 3 kernels | −8, +13 | −2, −1 |
| 22.03.5 to 23.05.5, 3 kernels | +13, +6 | +13, −12 |

The first form did worse on the upgrades. An upgrade adds fields to a
struct and moves the offsets after them, so one twin keeps its values
and another meets the old values of its neighbour. The stage now pairs
by values only where every twin of the group finds its one match, and
else pairs in order as before. That rule came after the first form was
measured on the upgrades, so they check it less than they checked the
first. On sets that neither form was chosen on, wrong pairs fell: the
Ubuntu updates from 125 to 114, tinyxml2 9.0.0 to 10.0.0 from 22 to 12,
the BE8 and BE32 releases from 6 to 2, and the garbled Go builds for
amd64, arm64 and MIPS from 2, 1 and 3 to 0, 0 and 2. The ranks of the
backports, the Ubuntu updates and the published fixes did not move.

### What the other tools do better

The comparison with radiff2, Ghidra and BinDiff
(`book/src/comparison.md`) was read for what they do better, with the fix
read in the middle of the rows of its score. Ghidra gives most changed
pairs one score, so a rule that read the fix first put it on row 1 where
Ghidra did not rank it. What is left:

- Ghidra makes fewer wrong pairs in raw kernels. Most of the difference
  is functions that a backport renamed, as `should_remove_suid` to
  `setattr_should_drop_suidgid`, which this tool pairs by callers or by
  code and Ghidra leaves unpaired. The pair follows the code, and the
  names call it wrong. Twins swapped in order were the part that was
  wrong in truth: see "Twins told apart by their values". A report now
  counts the changed pairs that rest only on callers, references or
  place, which are wrong 2.8% to 8.3% of the time.
- BinDiff ranks a fix of one instruction higher, as `luaZ_init` of Lua,
  as one changed instruction of a small function makes it least alike.
  The rows above it in this tool hold `luaZ_fill` and its inlined copies,
  which show the fix itself.
- BinDiff ranks the fix of Lua higher where another compiler built the
  next release: on row 248 where this tool shows it on row 339, of about
  420. Neither row is one a reader reaches. `--sort rare`, made for such
  builds, ranked tinyxml2 lower there, from row 13 to 17 and from 31 to
  42, and so no order was changed.
- In 3 Ubuntu updates and 2 published fixes, BinDiff shows the fix
  earlier. An order that counts less of code laid out again did better on
  these and no better on Patch2Vuln: see "Code laid out again".

### The fixes no row shows

`research_bench --ubuntu` found no row for the fix in 42 of the 218
updates, but it reads only the symbols, and in 38 of them no symbol of
the library is a function the patches touched. Most of those patches
touch code outside the library: `tiffcrop` of libtiff, the shell of
sqlite, `bsdtar` of libarchive, the Python binding of libxml2, the test
programs of libssh and curl, and the GnuTLS backend of curl, which
`libcurl4` does not build; the rest live only as inlined copies.
`tests/truth_ubuntu.rs` reads the inlined copies too, and found the fix
in 193 of the 196 updates where a function it touched is in the library.

In each of the other 3, the fix compiled to the same code:

- sqlite, 3.37.2-2ubuntu0.3 to 0.4, for arm64 and armhf: the fix of
  CVE-2025-29088 adds two bounds to `setupLookaside` in `src/main.c`,
  but Debian builds the library from the amalgamation, which the patch
  does not change. The two libraries are of one size, and neither loads
  65528 or 0x7fff0000.
- libtiff, 4.3.0-6ubuntu0.2 to 0.3, for armhf: the fix of CVE-2022-3970
  casts each offset in `TIFFReadRGBATileExt` to `size_t`, which is 32
  bits there, as the offset is. The two libraries differ in 65 bytes, the
  build ID among them; for arm64 they differ in 205134.

So a fix counts as in the library now only where a function that holds
it, by its symbol or an inlined copy, has other bytes in the other
build. Every fix that changed the code is on a row: 193 of 193.

### Two older OpenWrt fixes

The `libubox` fix of CVE-2020-7248, from OpenWrt 19.07.0 to 19.07.1, and
the `uhttpd` fix of CVE-2019-19945, from 18.06.5 to 18.06.6, each for
`armvirt` 32 and 64, which before 21.02 ships its root file system as a
tar. The `libubox` fix turns each `sprintf` of `blobmsg_format_element`
into `snprintf`, and ranks 1 of 3 on both, as a call turned into its
bounded form. Without that rule it ranks 2, below the change to 64-bit
values in `blobmsg_add_json_element`: the second fix that the rule
lifts, and the first that it was not made on. The `uhttpd` fix adds a
test of the sign of the length to `client_parse_header` and to
`client_poll_post_data`, which rank 3 and 2 of 5 on both. Over all
thirty-seven cases of fourteen fixes, the default order has a rank sum
of 105, with 21 first.

### Tables of addresses in MIPS16e code

The MIPS16e build of `uhttpd` of OpenWrt 18.06 is not PIC. GCC puts the
table of each `switch` after its function, as the absolute address of
each case, and a function's literal pool holds the addresses it loads.
The scan read each such table, and each pool it split off, as a function
of its own, and each changed with the code it points into: 25 rows, the
fix on rows 3 and 5. The MIPS16e reading had no test of data at all.

Over the MIPS16e builds of `uhttpd`, `ubusd`, `odhcpd`, `jsonfilter` and
`libblobmsg_json`, the share of the aligned words of a function of 8
words or more that hold an address inside the image is at most 40% for
code, a short function whose pool is most of it, and at least 70% for
the tables. So such a function is data at half. A shorter one is data
where every word is an address, as a pool of 5 words that ends a
function; the top halfword of an address, as `0x0040`, reads as
`addiu s0, sp, 0x100`, which code rarely holds, and never in every word
of a run.

The report of `uhttpd` fell to 13 rows, with the fix on rows 2 and 4,
and those of `jsonfilter` for MIPS16e from 2 rows to 1. No other test
moved.

One row still lost 265 instructions to a new function in the later
build: the scan guessed a start at the pool after a `jrc ra` in one
build and not in the other, as the pool words decode as branches whose
targets move with their values. The MIPS16e reading named no word a
`lw rx, imm(pc)` loads, so no pool was data, as on Thumb-2 it is. Now
both halfwords of each such word are data to the scan, which keeps the
pool with its function, and a pool word that holds an address in the
image is a stored address to the matching, which drops it. The report
of `uhttpd` fell to 6 rows, with the fix on rows 1 and 2, as on ARM;
the fix of `jsonfilter` for MIPS16e reads 5 instructions added, as on
AArch64, where its pool made 11; `odhcpd` for MIPS16e little endian lost
a row. Over the MIPS16e backports built by GCC at `-O2` and `-Os`, 3
fewer functions went and 6 fewer came, with 2 fewer right pairs and 1
fewer wrong.

### Two builds of Mirai

Two static builds of one Mirai variant for ARM, with symbols, from
theZoo (`malware-reports/mirai-arm.md`). Paired with `--ignore-names`
and checked against the symbols, 514 of the 520 functions both builds
have pair right and none wrong; 6 stay unpaired, 3 that changed and 3
template copies, as each `*_IPGen` differs from the others only in its
callee.

The IL view showed the load of a pool word as `r1 = load.32 [pc + 0x4c]`
where the word holds the address of a text, in an image linked high.
`track_pool_words` read the word as an address for matching, but did not
give the load the address it forms. In `exploit_socket_edimax` the old
build sends an F5 BIG-IP request and the new one an Edimax request, and
the diff showed that line as unchanged. The load now reads as
`r1 = &"GET /tmui/..."`; the pairs are the same.

### Two ways MIPS loads an address

PIC code of MIPS loads the address of a static object either from the
slot of its page in the global offset table, then adds the low half with
`addiu`, or from a slot of its own. The linker picks per object, and
`dropbear` of OpenWrt 24.10.8 for MIPS32 little endian moved some
objects from one way to the other: 18 functions read as changed by that
alone. The added half is now a `ConstantKind::AddressTail`: it stays in
the normalized body as a token of its own, `Operation::AddressTail`, so
it still tells functions apart, but no edit counts it.

Dropping it from the body as well paired 22 fewer right and 10 more
wrong on the backports. Kept as a token, the backports paired 2 fewer
right and the same wrong, and the rank sum fell from 3028 to 2970; the
kernels paired 1 fewer wrong, and the Ubuntu updates did not move. The
fix of CVE-2026-35385 in `dropbear` for MIPS32 little endian rose from
row 2 to row 1, among 28 rows in place of 37, and the `ubusd` fix of
CVE-2025-62526 on MIPS16e from row 6 to row 5.

A lazy binding stub of MIPS holds the number of the symbol it resolves,
so the stub of number 5 in 24.10.3 had the same bytes as the stub of
number 5 in 24.10.4, which an added import made another function. The
stage of identical bytes paired 7 stubs of `ubusd` so, and left the
stubs of the same imports as new. `Cascade::pair_stubs_by_import` now
pairs two stubs of one import by the name the linker gives it, before
any stage reads code. No pair the symbols check moved; the backports and
the Ubuntu updates each lost one pair of stubs whose import is on one
side only.

### The Ubuntu updates, checked again

`tests/truth_ubuntu.rs` locks the counts of the 218 updates, which
`fixtures/ubuntu_cases.json` pins. Writing it showed that the check
itself counted 75 pairs wrong that are not, all on arm64:

- 39 are veneers that GNU ld adds for the Cortex-A53 erratum 843419. It
  names each by where it sits, as `e843419@015e_00003dc0_96c4`, so one
  veneer has another name in each build. They now count as neither.
- 36 are one function, named `.lto_priv.0` on one side only. Ubuntu
  builds arm64 with LTO and armhf without, and GCC adds the suffix to a
  local function it keeps under LTO. The suffix is now cut, as `.isra.`
  is.

The same cut finds the fix in 176 of the 218 updates, not 170: a patch
names `foo`, and the symbol is `foo.lto_priv.0`. With both, the Ubuntu
updates pair 264884 right and 179 wrong. The wrong pairs left are 114 on
arm64 and 65 on armhf. Three in four, 133, are twins, paired by identical
code, identical shape or their order: functions alike to the byte, as
`TIFFGetReadProc` and `TIFFGetWriteProc`, that nothing in the code can
tell apart. The counts above this section were taken before the fix.

Only 180 of the 218 updates touch a function that is in the library at
all: the others patch a tool or a test of the same source, as
`tiffcrop` of libtiff, `xmllint` of libxml2 or the test suite of libssh.
The fix shows on a changed row in 176 of those 180. Of the 4 left, one
is in liblzma on arm64: LTO inlined the patched `lzma_index_prealloc`
into `index_decode`, which the report shows second, but which no patch
names.

The test now reads the DWARF of each debug file, and counts a row as the
fix where it holds an inlined copy of a patched function too. Then 196
updates touch the library, and the fix shows on a changed row in 193 of
them: on row 1 in 161, where 121 counted before, and in the first five
in 185. In 51 of the 193, the first row holds the fix only as an inlined
copy, as `output_auth_headers` of libcurl holds `Curl_output_digest`, or
`png_process_data` of libpng holds `png_push_read_chunk`. Inlining is
common even without LTO: 23 of the 51 are on armhf.

Most rows of an arm64 update are `reordered`: LTO schedules the code of
many functions another way in each build. In the libssh update
0.9.6-2ubuntu0.22.04.5 they put the fix on row 66 of 122, where armhf
shows one row. Sorting the reordered rows after every other row put it
on row 28, and cut the rank sums from 3179 to 2921 on the backports and
from 343 to 306 on the Ubuntu updates. But a fix can be a reordering:
CVE-2023-28484 in libxml2 moves code, and fell from row 1 to row 7. The
MRR rose 0.001 on the backports and fell 0.003 on the Ubuntu updates, so
that order was not kept; the bench keeps it as `added, reordered last`.

With the names the libraries export, as the tool uses them by default,
the Ubuntu updates pair 265032 right and 51 wrong. The getters of
libtiff, `return tif->tif_readproc` and its kind, show why the names
matter: an update put a field into `struct tiff`, so each getter's new
code is the old code of the next one, and without names the stage of
identical code pairs every one of them with its neighbour. With names,
13 of the 51 wrong pairs came from entry 13; a pair by name no longer
breaks, which paired 2 more right and 1 fewer wrong.

Entry 13 also broke close pairs for one weak reference. In libexpat
2.4.7-1ubuntu0.6, `storeEntityValue` paired with itself at 0.92, until
the constant 0x1839, which only it held before and only
`appendAttributeValue` holds after, paired it at 0.73 with the wrong one;
6201 reads as the line number of an assertion, which a patch above it
moves. The callee set of `appendAttributeValue` broke its pair at 0.88
the same way. Entry 13 now keeps a pair that scores `CLOSE_SIMILARITY`
or more and more than the new pair:

| Set | Right | Wrong |
|---|---|---|
| Backports | −8 | +8 |
| OpenWrt kernels | +40 | −18 |
| Ubuntu updates | +7 | −6 |
| Ubuntu updates, with names | +5 | −5 |

The rows of an arm64 update that read `reordered` mostly move loads and
arithmetic, as a scheduler does. The fix of CVE-2023-28484 in libxml2
moves code, and with it branches. So the report now puts last a
reordered pair whose edit touches no branch, call or jump
(`is_rescheduled` in `hereticus-cli/src/main.rs`), and leaves the rest
in place. Unlike sorting every reordered pair last, this lost no fix on
any set:

| Set | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|
| Backports | 3179 → 3035 | 64 → 64 | 82 → 82 | 0.568 → 0.568 |
| Ubuntu updates | 342 → 303 | 121 → 121 | 171 → 173 | 0.812 → 0.813 |
| Ubuntu updates, with names | 343 → 304 | 121 → 121 | 171 → 173 | 0.812 → 0.813 |
| Eight published fixes | the same rows | | | |

A floor on the unique constants of entry 13, against such line numbers,
did not help: counting only constants of 32768 or more paired 38 fewer
right and 1 more wrong on the backports, and 14 fewer right and 7 more
wrong on the kernels; 65536 or more did as badly. Most constants from
0x1000 to 0xffff are masks and magic numbers, not lines.

Most of the 133 twins left wrong on the Ubuntu updates are exported
functions alike to the byte, as `archive_entry_set_gname` and
`archive_entry_copy_gname` of libarchive. Code outside the library calls
them, so inside it they have no caller to vote, and only their names
tell them apart; with names, 45 wrong pairs are left in all.

### Speed, under callgrind

A comparison of two releases of libxml2 for arm64, under callgrind:

| Change | Instructions |
|---|---|
| Before | 65.6 billion |
| `extended_register` finds a comma, not `", "` | 58.6 billion |
| The table of the instruction diff skips the shared head | 50.3 billion |
| `Cascade::assess` skips a pair of the same bytes | 49.8 billion |

The same update of libxml2 for armhf, which Ubuntu builds as Thumb-2,
ran 144.3 billion instructions, and `str::replace` alone, which took the
width suffix `.w` out of every mnemonic, 16% of them. Checking for a dot
first, and taking the suffix out by bytes, brought it to 122.0 billion.
Of what is left, the decoder of yaxpeax-arm reads its bit fields in 7%,
and the rest is spread over small string work, none of it above 5%.

On the wall clock, with the ratio tests in place too, the CLI compares
the two ARM kernels of the EX6100v2 in 28.3 seconds, from 30.0, and the
arm64 update of libxml2 in 3.9 seconds, from 4.7.

The musl build runs about as many instructions as the glibc build, 65.6
against 66.5 billion before these changes, but takes 4.7 seconds to
glibc's 3.1: musl runs its `memcmp` and the like more slowly. Of what is
left, `decode_all` takes 45%, most of it formatting each instruction as
text, which a function goes through three times: to find it, to prepare
it, and to assess each pair it is in.

### The OpenWrt kernels, against their symbols

OpenWrt publishes the `vmlinux` of each kernel it builds, with symbols
and without code, as `kernel-debug.tar.zst` beside the images.
`fixtures/openwrt_debug.py` fetches it for each kernel of
`tests/openwrt.rs`, and `examples/research_bench.rs --kernels` checks
their pairs against it. 98% to 99.7% of the functions the scan recovers
start where a symbol does, so the debug files are of the same builds.

| Kernels | Right | Wrong |
|---|---|---|
| 22.03.2 to 22.03.5, six boards | 133065 | 637 |
| 21.02.7 to 22.03.2, three boards | 50497 | 5859 |
| 22.03.5 to 23.05.5, three boards | 58962 | 3727 |

By the stage that paired them, over all twelve:

| Stage | Right | Wrong |
|---|---|---|
| identical code | 20894 | 130 |
| identical shape | 127869 | 677 |
| twins in order | 17823 | 707 |
| similar | 63262 | 5034 |
| callers, entry 1 | 7302 | 2219 |
| place, entry 7 | 5374 | 1456 |

A point release pairs under 1% wrong. Across a kernel upgrade, 6% to 12%
of the pairs are wrong, and the pairs by callers and by place are right
77% and 79% of the time, well below what the backports measured. A pair
that is wrong by the names may still be one function under a new name,
so these counts are an upper bound on the wrong pairs.

Across a kernel upgrade, the pairs by place that score under 0.4 are
mostly wrong: 643 right and 1038 wrong over the six upgrades, where the
backports chose the floor of 0.1. Many pairs wrong by the names are one
function renamed, as `mpage_readpages` to `mpage_readahead`, so the
names overstate the fault. Leaving such a pair out where its gap holds
more than one function each side cut 537 wrong pairs and 180 right from
the kernels, but 935 right and 8 wrong from the backports; more than
two, four or eight functions cut less of both. The length of the gap
does not tell the two kinds of pair apart, and the floor stays.

A wrong pair counts as proven where a name of one side lives on in the
other build, so that its true partner exists. 7927 of the 10223 wrong
pairs are proven: a rename explains about a fifth of them, not most.

A name that lives on does not prove the pair wrong, though: the code can
move to a new function and leave the old name on a wrapper, as
`sock_init_data` did to `sock_init_data_uid`. `tests/truth_kernels.rs`
now judges a pair whose names differ by two things the tool never reads.
The first is the names of its callers and callees: over the pairs that
share a name, 91% have at least half of these in common, and 1% have
none. The second is the function that holds each name on the other side,
and whether it is closer in code than the pair is. Where both say the
code went with the new name, the pair is renamed. Where that function
has the same normalized instructions as the one paired, the pair is a
twin, which only names can decide. Of the 6366 pairs wrong by the names,
1182 are renamed, 940 are twins and 4244 stay wrong: 1.70% in place of
2.56%. The pairs by callers, by place and by references keep most of the
wrong, at 9%, 12% and 10%.

The debug files hold DWARF too, which names the source file of each
function. A name alone can belong to two static functions of different
files, and code moves between files across a release: `kernel/futex.c`
became `kernel/futex/core.c`, and `net/core/ethtool.c` became
`net/ethtool/ioctl.c`. Two files correspond where two or more names that
each release holds once move from the one to the other. With that, 62
pairs that share a name come from files that do not correspond, and a
rename must stay in its file. Comparing the paths alone had flagged 1137
such pairs, nearly all moved files. A shared file alone proves too little
in a large file such as `net/ipv4/tcp.c`: of the renames it alone
supported, about one in five read as wrong to a person, so those are
counted apart as unproven. Over the kernels, 1.35% of the pairs are wrong,
and at most 1.57%.

Two more checks on the weak pairs did not help. Moving a pair by
similarity, callers or place to a free function that ranks better by
code, references and constants, once more pairs are known, cut 45 wrong
kernel pairs at a margin of 0.15, but cost the backports 332 right and
added 332 wrong. At 0.05 it was worse on both sets.

Two functions that a pair by similarity or by place joins, where each
points at texts and they share none, are often different: a kernel
function names its own messages. Undoing such pairs, each cell right
then wrong, against no rule:

| Rule | Backports | Kernels |
|---|---|---|
| one sure text or more on each side | −8, −11 | −212, −74 |
| two or more on each side | none | −58, −30 |
| one or more, under a score of 0.8 | −8, −9 | −88, −62 |

Each undoes more right pairs than wrong on the kernels: a release edits
the messages of a function it keeps. None is kept.

### 13: unique references

A text or a constant above `LARGEST_PLAIN_CONSTANT` that one function
alone holds on each side pairs the two, where their code scores 0.3 or
more. It breaks a weaker pair where that pair shares fewer such
references, but never a pair by identical code or shape. It runs after
the similarity stage and before the callers vote.

| Set | Right | Wrong |
|---|---|---|
| Backports | +547 | −135 |
| OpenWrt kernels | +704 | −575 |
| Ubuntu updates | −2 | +6 |

Each part, in the order it was added, against the step before:

| Part | Backports | Kernels | Ubuntu |
|---|---|---|---|
| Texts and constants, one run | +304, −40 | +32, −18 | +1, +3 |
| The one call to a named function | +141, −16 | none | none |
| The one call to a paired function | +28, −11 | +126, −36 | none |
| Up to four rounds | none | +7, −7 | not measured |
| Again after entry 7 | +58, −60 | +256, −270 | −3, +1 |
| The one caller of a set of paired functions | +16, −8 | +283, −244 | none, +2 |

Run after entry 7 alone, without the first run, the stage paired 102
fewer right and 12 more wrong on the backports than both runs did.

Across the kernel upgrades the wrong pairs fell from 10.40% to 9.71% and
from 5.95% to 5.64%, and over all twelve kernel comparisons from 4.04%
to 3.82%. The pairs by place (entry 7) are wrong 15.9% of the time, from
21.3%, since this stage takes the clearest of them first.

On the backports, every fix now shows on a changed row: 18 comparisons
missed it before. The rank sum rose from 2799 to 3173 because those 18
now count; top 1 rose from 63 to 64, top 5 from 78 to 82 and the MRR from
0.546 to 0.568. The ranks of the eight published fixes did not move.

Breaking only a pair that scores no better than the new one cut the 3
wrong Ubuntu pairs, but on the backports it paired 75 fewer right and
kept 48 more wrong. A pair this stage makes is still weak: entry 7 undoes
it where it breaks the order. Kept from that, the stage paired 19 more
wrong kernel pairs, not 18 fewer. Texts alone, without constants, paired
255 more right and 66 fewer wrong on the backports, and a second shared
reference as a floor only 100 more right.

A raw kernel names no function, so the call to a named function cannot
help there; the call to a paired function can. The named calls moved one
fix out of the top 5 on the backports.

A floor on the code similarity of a pair that the callers vote for (A10)
did not help: at 0.4 it paired 86 fewer right and 30 more wrong kernel
pairs, and changed nothing on the backports. The pairs it would undo are
mostly right.

The two floors of entry 1, measured again with entry 13 in place, trade
right pairs for wrong ones at every setting tried, so they stay:

| `realign_by_context` | Backports, right and wrong | Kernels, right and wrong |
|---|---|---|
| 3 shared edges, 0.3 (kept) | 29433, 682 | 242945, 9892 |
| 4 shared edges | 29340, 658 | 242220, 9343 |
| 2 shared edges | 29555, 725 | 243688, 11127 |
| similarity 0.4 | 29387, 662 | 242573, 9668 |

The pairs entry 1 joins are wrong far more often than the rest of the
label it shares with A10: on the kernels, 3300 right and 1762 wrong,
where the callers' own joins, moves and swaps paired 1957 right and 140
wrong. In a kernel, two unrelated functions easily share three edges,
when the edges are `kfree`, `mutex_lock` and `printk`. Counting no edge
that more than N functions of the second binary hold, and no caller that
calls more than N:

| N | Backports | Kernels | Ubuntu updates |
|---|---|---|---|
| 16 | −29, −34 | −951, −1153 | −1, −1 |
| 32 | −16, −8 | −669, −1050 | −1, 0 |
| 64 | 0, 0 | −503, −992 | −1, 0 |
| 128 (kept) | 0, 0 | −390, −918 | −1, 0 |
| 256 | 0, 0 | −305, −777 | 0, 0 |

Each cell is right, then wrong, against no limit. From 256 to 128 the
kernels drop 141 wrong pairs for 85 right; from 128 to 64, 74 wrong for
113 right, so the limit is 128. The wrong kernel pairs fall from 3.81%
to 3.46%. The same limit on the edges that break near ties in the
similarity stage (A8) paired 26 fewer right and 14 more wrong kernel
pairs, and was not kept.

The floor of entry 7, `LOWEST_LAYOUT_SIMILARITY`, measured the same way
with the set of paired callees in place (29449, 674 and 243228, 9648):
0.2 paired 452 fewer right on the backports for 58 fewer wrong on the
kernels; 0.05 paired 161 more right on the backports, but 12 fewer right
and 15 more wrong on the kernels, and put 2 fewer fixes on the first row.
The floor stays at 0.1.

### 14: ratio test

Half the wrong kernel pairs came from the similarity stage, and many
were small functions at a score of 1.00: `kszphy_get_sset_count` with
`irq_default_primary_handler`, both `return 2;`. The stage now takes no
pair where either function has a free rival within a margin of its rank.
Against no margin, each cell right then wrong:

| Margin | Backports | Kernels | Ubuntu updates | With names |
|---|---|---|---|---|
| a tie | −36, −111 | −182, −1922 | −1, −12 | −1, −6 |
| 0.01 | −33, −134 | −171, −2021 | −1, −12 | −1, −6 |
| 0.03 (kept) | −24, −159 | −223, −2201 | −3, −13 | −1, −5 |
| 0.05 | −105, −175 | −271, −2383 | −3, −13 | −1, −5 |
| 0.1 | −142, −233 | −521, −2690 | −3, −13 | −1, −5 |

Up to 0.03, every step is better on every set; past it, the backports
lose right pairs faster than wrong ones, and at 0.1 three fixes leave the
first row. At 0.03 the ranks of the fixes stay the same, and the wrong
kernel pairs fall from 3.46% to 2.61%. Running the similarity stage
once more at the end, when the stages after it have paired many of the
rivals, gave back more wrong pairs than right: 322 more right and 494
more wrong on the kernels, and 35 and 41 on the backports.

The context joins of entry 1 take the same test: no join where a second
candidate shares as many edges and scores within 0.03, nor where two
functions propose the same partner alike. That paired 6 more right and
11 fewer wrong over the backports, 96 fewer right and 145 fewer wrong
over the kernels, to 2.56%, and 3 fewer right and 2 fewer wrong over the
Ubuntu updates. With an exact tie in place of 0.03 it paired 2 fewer
right and 1 more wrong over the backports, and on the kernels less of
both.

The twins of A4 are now the third source of wrong kernel pairs: 710,
of which 551 have their true partner paired with another. A kernel holds
groups of hundreds of twins, as `return 0;`, whose members come and go
between releases, so equal counts no longer mean the same members.
Leaving groups larger than N alone, each cell right then wrong:

| N | Backports | Kernels | Ubuntu updates |
|---|---|---|---|
| 4 | −352, −50 | −203, −361 | −34, +2 |
| 16 | −152, −8 | +24, −234 | −18, +9 |
| 64 | 0, 0 | +10, −29 | −14, +7 |
| 256 | 0, 0 | 0, 0 | 0, 0 |

The kernels gain at every size, but the template instances of tinyxml2
and smallvec, and the wrappers of the Ubuntu libraries, form groups of 5
to 64 that order pairs right, so no limit was kept. The size of a group
does not tell a group in order from one out of it.

The pairs by place of entry 7 under a score of 0.4 are wrong about half
the time on the kernels, and most of those have their true partner free.
A ratio test for place, which took no such pair where either function
had a free rival scoring 0.1 more, cut 408 wrong kernel pairs for 7 more
right, and lifted the MRR of the backports from 0.568 to 0.579. But it
cost the backports 1267 right pairs and the Ubuntu updates 27: between
two compilers, a function with a look-alike elsewhere is still most
often the one in its place. At a margin of 0.2 it cost them 1030 and 15.
It was not kept.


### A branch condition on A32 and A64

`Arch::operation_name` kept the condition of an A32 branch and dropped it
from A64, so a `bne` that became a `beq` showed as a changed row on A32
and as no change at all on A64. The normalizer already reads a guard's
branch by its condition either way (`Operation::GuardBranch`): `eq` and
`ne` are one, since a compiler may branch on the opposite condition and
swap the code after it, but `lt` and `le` are not. So an off-by-one fix,
`b.lt` to `b.le`, was already an edit on both.

A64 now keeps the condition too, as `b.ne`. A branch on the opposite
condition shows as a row changed in detail, with no edit counted, on
both. The pairs and the ranks of every set stayed the same: backports,
published fixes and Ubuntu updates. The kernels have no A64 code.

Not kept: counting a branch on the opposite condition as an edit. A
compiler flips a branch between levels, so this would make each such
row an edit, where the normalizer reads it as a free choice.

### 15: slots of a table

All 58 twins that paired wrong between clang and GCC were virtual
functions of tinyxml2, each in a vtable with functions that differ.
`Binary::function_tables` reads the runs of addresses of functions in the
loaded data, and `Cascade::pair_by_tables` pairs by slot where a firm pair
joins two tables. Against the step before, each cell right then wrong:

| Set | Right | Wrong |
|---|---|---|
| Backports | +275 | −54 |
| OpenWrt kernels | +329 | −21 |
| Ubuntu updates | +9 | −8 |

Against the source files in the DWARF of the kernels
(`tests/truth_kernels.rs`), which count a renamed function and a twin
apart, the kernels paired 325 more right and 3 more wrong; the pairs
by slot are wrong 0.76% of the time. The ranks of the eight published
fixes did not move. On the backports the rank sum rose from 3015 to 3028 and the MRR fell from 0.568 to
0.567, as more changed functions now pair; top 1 and top 5 stayed. Of
the 58 wrong twins, 4 are left: `MemPoolT<52>::SetTracked` and
`MemPoolT<60>::SetTracked`, in two comparisons.

A shared library fills a vtable through dynamic relocations, so the
file holds zero there (RELA, as AArch64) or an addend (REL, as ARM).
`Links::words` reads each word as the loader leaves it: the address an
`ABS` or `RELATIVE` relocation stores, else the stored word.

Each part, in the order it was tried, against the step before:

| Part | Backports | Kernels |
|---|---|---|
| Twins only, after the similarity stage | +54, −54 | +179, −10 |
| Again at the end | none | +59, −8 |
| Free functions of similarity 0.5 or more too | +119, none | +147, +1 |
| Floor 0.3 in place of 0.5 (kept) | +102, none | +84, −5 |
| Floor 0.1 in place of 0.3 | +90, +5 | +52, +12 |
| Break pairs by similarity or place too (kept) | none | +12, −14 |
| Break pairs by callers or references too | none | −4, +2 |
| No two tables where a firm pair crosses a slot (kept) | none | +6, −6 |
| A null inside a table | −7, none | +17, −26 |

The Ubuntu updates paired 9 more right and 8 fewer wrong with twins
only, and moved no further.

A raw image says nothing of where its code ends. In tinyxml2 for
Thumb-2 as a raw image loaded at zero, two halfwords of code often read
as the address of a function, and such pairs of words paired four
functions wrong across the release from 9.0.0 to 10.0.0. A run inside
a function now needs three addresses. Skipping every word inside a
function lost the whole gain on the kernels, since a scan of a raw
kernel takes its data for the end of a function: 77% of the image of
the EX6100v2 lies inside one. Three addresses everywhere cost the
backports 4 right pairs. Against two everywhere, the rule of three
inside a function paired 158 fewer right and 21 more wrong on the
kernels.

Tried again with the rule of three and the recovery fixes in place, for
the kernel upgrades, each against that step: a null inside a table
paired 9 more right and 14 fewer wrong on the kernels, but 2 fewer
right on the backports; moving a pair by similarity or place to a free
function of its slot that scores as well paired 5 more right on the
kernels, but 4 fewer right and 2 more wrong on the backports. Neither
is kept.

### Function recovery, again (A16)

`tests/boundaries.rs` checks the functions the scan finds in each
stripped release against its symbols. Three causes, each fixed alone,
over 46006 functions:

| Fix | Exact | Invented | Missed |
|---|---|---|---|
| Before | 45919 | 25 | 16 |
| Step past padding after an exported function | 45921 | 11 | 13 |
| Read MIPS float branches and compares on any condition code | 45929 | 3 | 13 |
| A frame right after a pool opens a function | 45937 | 3 | 9 |

- An exported function ends where its dynamic symbol says, and the scan
  guessed that the next starts there. GCC for Thumb-2 pads with `nop`
  and zero halfwords to the next 8 bytes, so each gap became a function
  of padding, and clang's `nop`s after `crc32_combine` took in
  `crc32_combine_`. The guess now steps over the padding, and a guess
  that holds only padding makes no function.
- `rabbitizer` reads MIPS I to III, where `bc1t` and `c.lt.d` use
  condition code 0 alone. GCC puts a second compare in `$fcc1`, so
  `bc1t $fcc1` read as no branch, and the code it reaches after an
  internal return read as a new function: `math_ceil` and `math_floor`
  of Lua split in two on every MIPS build by GCC. They lift as the forms
  on code 0 do.
- An unwind entry that cannot unwind covers many functions, and the
  scan reads its range as if there were no index. There, a frame that a
  jump from the function before reaches was taken for a frame made late.
  No code falls into the word after a pool, so a frame there opens a
  function: `codebinexpval` of Lua by clang for ARM and Thumb-2.

The pairs moved little: the backports paired 1 more right, the Ubuntu
updates 29 more right with no more wrong, 27 fewer gone and 20 fewer
new, and one more fix first; the kernels did not move. In
`tests/versions.rs` a few counts of right pairs fell by 2, where the two
halves of `math_ceil` had each paired right.

### Selects as guards (A15)

`il` reads a compare and the branch on it as one guard on AArch64, A32,
Thumb-2 and MIPS32. Measured against the symbols, that paired 231 more
functions right and 61 more wrong over the cross builds, mostly twins
such as `math_max` and `math_min`. A compiler picks a branch or a select
freely, so a select should read as the branch of a guard. Measured again
against the source files in the DWARF:

- A `csel`, `cset`, `csinc` or `csneg` of A64 as the branch of the
  guard its compare starts, with or without its own token: 5 or 6 more
  right and 2 to 4 more wrong over the backports, with one fix fewer
  ranked first, and the Ubuntu fixes ranked a little higher.
- The conditional instructions of A32 the same way: 28 fewer right and
  23 more wrong over the kernels, and 10 more wrong over the backports.
- A `ccmp` as the branch of the guard before it and the compare of the
  guard after it, so that a chain reads as two guards: 3 more right and
  none wrong over the backports, and the Ubuntu fixes ranked 4 places
  lower in sum. With the A64 selects: 12 more right and 2 more wrong,
  and one fix fewer ranked first.

None of these is clearly better, so none is kept. A select reads as a
plain `select`, and the compare before it as a guard's test.

### Instructions weighed by rarity (entry 6)

Ghidra's BSim weighs each feature by how rare it is across a corpus.
Measured again against the source files in the DWARF, with each
instruction weighed by its inverse document frequency over the functions
of both binaries: weighing every code score, or only the scores the
similarity stage chooses by, at a threshold of 0.55 to 0.65, never beat
the plain score on the backports, and always ranked the fixes lower
(top 1 from 64 to 61 to 63). On the kernels, choosing by the weighed
score at 0.6 paired 223 more right and 35 more wrong, a better trade than
the plain score at 0.6 (365 and 203), but the backports paired 10 fewer
right and 26 more wrong. It would also move every score a report shows.
It is not kept. Measure it again only if a new corpus favours it.

### The kernel upgrades, checked again

Over the six kernel upgrades, 2723 pairs were wrong by
`tests/truth_kernels.rs`. A third of the wrong pairs of `mipsel-r6220`
from 21.02.7 to 22.03.2 joined init functions that score 0.95 or more,
as `ip_rt_init` with `neigh_init`, and the function of the later side
overlapped the symbols of several others. The cause is in the truth, not
in the pairs: the end of `.init.text` in the shipped ramips and lantiq
kernels sits apart from where the debug file puts it. In 22.03.2 for
`mipsel-r6220`, from 0x80863148 on, the code is 0xc8c bytes before its
symbols; 549 of the 943 functions of the section start on a symbol, and
409 do 0xc8c bytes on. The test now leaves out a function where one
shift of the addresses puts more of the 17 functions around it on a
symbol than no shift does, and half of them. That holds about 360
functions of each such kernel and none of the ARM or ath79 kernels, as a
function the scan splits into pieces lies at a different distance from
the symbols in each piece.

| Releases | Wrong before | Wrong after |
|---|---|---|
| 21.02.7 to 22.03.2 | 3.19% | 2.60% |
| 22.03.5 to 23.05.5 | 1.61% | 1.45% |
| all | 1.14% | 0.97% |

The wrong pairs of the upgrades, by the stage that paired them and by
where the true partner of each side is, show one fault of the shape
stage (A2). It asked only whether a function of
the first binary had one candidate of its shape on the second. Where a
release deletes one of two twins, the twin that comes first took the
one left, deleted or not, and the true partner then paired elsewhere by
similarity: 111 wrong pairs over the upgrades, counted before the
truth was set right. The stage now pairs only
where the second function has no other free twin on the first side that
could take it, by the same tests of names and of what the twins refer
to. Each cell right, then wrong, against the step before:

| Set | Right | Wrong |
|---|---|---|
| OpenWrt kernels | +218 | −42 |
| Backports | +23 | −30 |
| Ubuntu updates | +28 | −22 |

The wrong kernel pairs fall to 2.56% and 1.41% over the upgrades, and to
0.95% over all twelve. The ranks of the backports, the published fixes
and the Ubuntu updates did not move. Between `gcc-O2` and `gcc-Os` the
backports pair 5 fewer right: GCC folds `gzopen` and `gzopen64` of zlib
into one function at `-Os`, so both twins of `-O2` fit it, and now
neither takes it.

Not kept:

- The same test in the stage of identical code paired 10 more right and
  1 fewer wrong over the kernels, but 4 fewer right and 5 fewer wrong
  over the backports.
- The shape stage once more after the close pairs by similarity, so that
  a twin they pair stops being a rival, paired 2 more right kernel pairs
  and changed nothing else.
- Over the upgrades, neither the score nor the ratio of the sizes of the
  two bodies tells right from wrong in any weak stage: the pairs by
  callers are wrong 10% to 20% of the time at every score from 0.3 to
  0.6, and the pairs by similarity 1% to 9% at every ratio from 0.4 up.
- Before the truth was set right, of the 314 wrong pairs by similarity
  whose first side keeps its name on the second side, free, 283 score
  at least as high as that namesake does:
  the code moved into a new function and left the old name on a small
  wrapper, as `generic_file_read_iter` to `generic_file_buffered_read`.
  The pair follows the code, and the names call it wrong.

Of the wrong pairs by place (entry 7) over the upgrades, 104 have a true
partner left free that is closer in code. Most sit in a gap of equal
counts where the release deleted one function and added another, so
pairing first with first puts the functions after it one off, as
`lockref_put_or_lock` with `lockref_get`. Such a gap now pairs in order
by score, where that sums `SHIFTED_GAP_MARGIN`, 0.3, more than first
with first, each pair counted at its score less the floor of 0.1. Each
cell right, then wrong, against the step before:

| Margin | Kernels | Backports | Ubuntu updates |
|---|---|---|---|
| none | +50, −18 | −135, +90 | none |
| 0.1 | +51, −9 | −33, +23 | none |
| 0.2 | +43, −16 | −16, +15 | none |
| 0.3 (kept) | +39, −12 | +5, none | none |
| 0.5 | +30, −10 | none | none |

The ranks of every set stayed the same. A floor of 0 or 0.2 in place of
0.1 did as well or worse. Undoing the pair by place in such a gap, in
place of moving it, where another function of the gap scores 0.1 to 0.3
more with either side, cost the backports 57 to 303 right pairs: between
two compilers, the first function of a gap is most often the first
one's partner, even where another looks closer.

A gap whose counts differ paired nothing, since a function went or came
and nothing says which. But in a kernel upgrade, close code in such a
gap is often left free: the similarity stage takes no pair with a rival
elsewhere in the binary within 0.03 (entry 14), and the place tells the
two apart. Such a gap now pairs in order by score, each pair less a
floor, where the pair scores `LOWEST_UNEVEN_GAP_SIMILARITY`, 0.8, or
more, no other function of the gap scores within 0.03 of it with either
side, and the two call the same named functions. Each cell right, then
wrong, with homonyms counted wrong, against no such pairs:

| Rule | Kernels | Backports | Ubuntu updates |
|---|---|---|---|
| Floor 0.5, gaps one or two apart | +1379, +44 | +64, +81 | +2, +5 |
| Floor 0.7 | +987, +17 | −7, +26 | +3, +5 |
| Floor 0.8 | +933, +6 | +8, +17 | +3, +5 |
| Floor 0.8, one apart, no rival | +454, −5 | +8, none | +3, +5 |
| Named calls the same | the same | the same | +3, none |
| Any gap (kept) | +752, +3 | +10, none | +4, none |
| Floor 0.7, two apart, no rival, named calls | +643, −6 | +2, +5 | +3, none |

The five wrong Ubuntu pairs were wrappers of libssh that score 1.00 and
call other imports, as `md5_update` with `md5_ctx_free`. A rival margin
of 0.02 to 0.1 did the same within a few pairs. Over the upgrades the
wrong pairs fall to 2.53% and 1.39%, and the pairs by place are wrong
3.23% of the time, from 3.44%, over 1005 more of them. The ranks of every
set stayed the same.

Over the upgrades, 5725 functions stayed free where their namesake on
the other side was free too, and 673 of those pairs score 1.00: twins of
one source file, as `atomic64_add` and `atomic64_sub`, which no caller
tells apart, since a kernel calls such functions through pointers. In a
gap whose counts differ, each twin was the rival of the other, so
neither paired. A rival now counts only where the alignment of the gap
leaves it out: twins that align in order are no rivals of each other.
That paired 331 more right and 2 more wrong over the kernels, and 4 more
right over the backports. Raw zlib from 1.2.11 to 1.2.12 paired 1 more
right and 1 more wrong; the Ubuntu updates stayed the same. A floor of
0.7 in place of 0.8 then paired 83 more right kernel pairs, but 8 fewer
right and 7 more wrong over the backports. Over the upgrades the wrong
pairs fall to 2.52% and 1.39%.

The layout stage runs once, before the stages that pair by references,
by twins and by tables, so a gap they narrow to one function each side
stays free. Of the 423 pairs at 1.00 still missed over the upgrades, 61
sat in a gap of equal counts at the end. Running the whole layout stage
again before the context check paired 25 more right and 13 more wrong
over the kernels, and after it, 97 more right and 313 more wrong, as it
undoes and pairs again what that check undid. Pairing only close code,
by the rule for gaps whose counts differ, and undoing nothing, paired
34 more right and none wrong before the check, with every other set the
same; that is kept. 194 of the 423 sit out of place: the code moved.

Of the pairs still missed at 0.7 or more, 143 have no free rival within
0.03 at the end, most of them out of place. The context check undoes a
pair by similarity out of place where its one paired neighbour each side
disagrees, at any score. Keeping such pairs at 0.9 or more paired 18
more right and 20 more wrong over the kernels, and at 0.7 or more, 55
more right and 164 more wrong. The check stays as it is.

### 16 to 18: source files, moved code and chance

Measured on 2026-10-19 against the locked tests: the OpenWrt kernels
(`tests/truth_kernels.rs`), the Ubuntu updates (`tests/truth_ubuntu.rs`),
the backports built two ways (`tests/cross_build.rs`), and the ranks of
the published fixes (`tests/truth_cves.rs`). Before: 243283 right and
2281 wrong kernel pairs, 0.95%.

Entry 18 undoes far more right pairs than wrong. A kernel holds many
functions alike in shape, so a right pair seldom scores above what
chance gives in its size:

| Expected by chance | Kernels, right | Kernels, wrong | Ubuntu, right |
|---|---|---|---|
| over 1 | −4066 | −283 | −875 |
| over 30 | −1875 | −78 | −51 |
| over 300 | −81 | −38 | −7 |

At 1 the backports also lost the fix as a raw image.

Entry 16, by the span an edge may cross, with the pairs by similarity
and by place judged:

| Span | Kernels, right | Kernels, wrong |
|---|---|---|
| 8 | −307 | −106 |
| 32 | −31 | −267 |
| 64 | −24 | −303 |
| 128 | −12 | −288 |

At 128, judging the pairs by callers and by references too undid 374
wrong and 14 right, to 0.79%; at 256 only 174 wrong, as the files run
together. Calls alone, without the texts, undid 16 more wrong kernel
pairs but left 3 more Ubuntu functions free. The gain is small, and the
texts are the data edges of BCD, so they stay. The Ubuntu updates lost no right pair, and the cross
builds and the fix ranks stayed the same.

Entry 17, once entry 16 runs, with a margin of 0.1: 114 more right and
112 fewer wrong kernel pairs, to 0.75%; 2 more right and 2 fewer wrong
Ubuntu pairs; and over the backports built two ways, 42 more right and 44
fewer wrong (O2 against Os 17 more right and 18 fewer wrong; clang
against GCC 10 more right and 8 fewer wrong). The shared paired caller
matters: without it, 21 more wrong kernel pairs were undone but 68 fewer
right paired. A margin of 0.2 paired 62 more right and 61 fewer wrong.
The procd fix of CVE-2026-30874 kept row 1 and its report fell from 28
rows to 25.


### Patch2Vuln's pairs

Patch2Vuln (see [Other sources](#other-sources)) runs ghidriff on 20
Ubuntu security updates for amd64, and its agent finds the function of
the fix in 10 of them. `fixtures/patch2vuln.py` fetches the same
packages, runs `hereticus --format json` on the stripped files as Ubuntu
ships them, and prints the row where the fix sits. The `-dbgsym` package
names each address. For zlib, libjpeg-turbo and the older libxml2 the
archive no longer holds it, so only the exported functions have names.

Each pair spans many updates. *Any CVE fix* is the first row that holds a
function that any CVE patch the later release added touches, as
Patch2Vuln counts a hit. *The paper's CVEs* counts only the CVEs the
paper names for the case. *Not in the file* means no function of those
patches is in the symbols of the file: the fix is in another file, as
tiffcrop, or the compiler inlined it.

| Update | Symbols | Rows | Any CVE fix | The paper's CVEs | Patch2Vuln |
|---|---|---|---|---|---|
| tcpdump 4.9.2-3 → 4.9.3-0ubuntu0.18.04.2 | debug | 79 | not in the file | not in the file | found |
| tcpdump 4.7.4-1ubuntu1 → 4.9.3-0ubuntu0.16.04.1 | debug | 457 | 38 | 38 | missed |
| expat 2.2.5-3 → 2.2.5-3ubuntu0.9 | debug | 23 | 2 | 11 | found |
| libarchive 3.2.2-3.1 → 3.2.2-3.1ubuntu0.7 | debug | 83 | 5 | not in the file | found |
| libxml2 2.9.4+dfsg1-6.1ubuntu1 → 2.9.4+dfsg1-6.1ubuntu1.9 | dynamic | 106 | 1 | not in the file | found |
| libxml2 2.9.10+dfsg-5 → 2.9.10+dfsg-5ubuntu0.20.04.10 | debug | 70 | 1 | not in the file | found |
| tiff 4.0.9-5 → 4.0.9-5ubuntu0.10 | debug | 36 | 1 | not in the file | found |
| tiff 4.1.0+git191117-2build1 → 4.1.0+git191117-2ubuntu0.20.04.14 | debug | 38 | 1 | 2 | found |
| openssl 1.1.1f-1ubuntu2 → 1.1.1f-1ubuntu2.24 | debug | 80 | 1 | 17 | missed |
| file 1:5.32-2 → 1:5.32-2ubuntu0.4 | debug | 12 | 2 | 2 | missed |
| curl 7.58.0-2ubuntu3 → 7.58.0-2ubuntu3.24 | debug | 89 | 1 | 8 | missed |
| zlib 1:1.2.11.dfsg-0ubuntu2 → 1:1.2.11.dfsg-0ubuntu2.2 | dynamic | 13 | 8 | 9 | missed |
| freetype 2.8.1-2ubuntu2 → 2.8.1-2ubuntu2.2 | debug | 42 | 18 | 18 | missed |
| libsndfile 1.0.28-4 → 1.0.28-4ubuntu0.18.04.2 | debug | 60 | 3 | 3 | found |
| libjpeg-turbo 1.5.2-0ubuntu5 → 1.5.2-0ubuntu5.18.04.6 | dynamic | 9 | 1 | not in the file | found |
| libwebp 0.6.1-2 → 0.6.1-2ubuntu0.18.04.2 | debug | 16 | 1 | 6 | missed |
| sqlite3 3.22.0-1 → 3.22.0-1ubuntu0.7 | debug | 73 | 1 | 16 | found |
| openjpeg2 2.3.1-1ubuntu4 → 2.3.1-1ubuntu4.20.04.4 | debug | 18 | 3 | 6 | missed |
| poppler 0.62.0-2ubuntu2 → 0.62.0-2ubuntu2.14 | debug | 165 | 3 | 8 | missed |
| gnutls28 3.5.18-1ubuntu1 → 3.5.18-1ubuntu1.6 | debug | 126 | 2 | 64 | missed |

The function of the fix is in the report in every case where it is in
the file. None is unmatched or reported as unchanged. Of the 10 updates
that Patch2Vuln missed, the fix of the paper's CVEs is in row 2 to 18
in 8, and in row 38 and row 64 in the two largest reports, of tcpdump and
gnutls. The paper does not say which of its 10 misses the diff caused
and which the agent caused, other than tcpdump on xenial. Thus this shows
that the hereticus report covers the fixes, not that ghidriff lost them.
For openssl, the paper diffs `libssl`, but the fixes of its CVEs
(`OBJ_obj2txt` and the policy tree) are in `libcrypto`, which is the file
measured here.

### Assemblage-DeepHistory and entry 19

`fixtures/assemblage.py` pairs each file that GCC 13.3 built at `-O2`
for x86-64 with its next release: 8,872 pairs of 2,440 files from 168
packages, most of them C++. `research_bench --assemblage` checks the
pairs against the symbols each file keeps. A C++ name holds its
namespace, and fmt and Abseil put their version in it (`fmt::v9`,
`absl::lts_20230802`), so a pair counts only where one of its names is
in both files. Before that rule, 3.2% of the pairs of the first 2,811
read as wrong; after it, 1.8%. Only 3 pairs hold a fix that the CVE
labels of the dataset name, so the set measures pairs, not ranks.

Of the wrong pairs, most are twins with the same instructions (A4 and
A2), such as C++ destructors and template copies, which read as
unchanged however they pair. The wrong pairs a report shows, with a
score below 1, came mostly from place (entry 7), similarity, callers and
references.

Entry 19, the texts in the record of a function:

| Set | Right | Wrong |
|---|---|---|
| Assemblage, before | 5169197 | 72837 |
| Assemblage, entry 19 | 5175936 (+6739) | 68863 (−3974) |
| Backports, before | 29815 | 362 |
| Backports, entry 19 | 29960 (+145) | 357 (−5) |
| Ubuntu | no change | no change |
| OpenWrt kernels, before | 243383 | 1795 |
| OpenWrt kernels, entry 19 | 245510 (+2127) | 1658 (−137) |

nng alone paired 1,733 more right and 1,311 fewer wrong. Over the
kernels, the wrong pairs fell from 0.75% to 0.69%, and the wrong twins
from 697 to 245; on mt7628, 53 fewer pairs read as changed in detail. Over the
backports, 64% of the place hints are right, where 62% were. The rank sum
of the fixes over the backports went from 3109 to 3124; the top 1 and
top 5 counts stayed the same.

The reach, the most words between the text and the function: 1 paired
fewer right over the backports and Assemblage, and the same on Ubuntu. 2 paired 3,334 fewer right and 1,480 more wrong on
the first 2,811 pairs than 3, but 7 fewer wrong over the backports.
4 paired 43 fewer right and 7 more wrong over the backports than 3. Two
guards matter: a word that holds the address of a function is no text,
and the text must be one `Links::is_sure_text` accepts. Without them, the
addresses in a vtable of tinyxml2 for Thumb read as texts, and 31 right
pairs were lost between clang and GCC. Nor do the texts pair the rest of
a group in order where the two sides had different counts before the
texts paired some of it.

### Assemblage-DeepHistory: the wrong pairs a report shows

Measured on 2026-10-20 over all 8,872 release pairs. `BENCH_WRONG=1`
now prints, for each wrong pair, what became of the true partner of each
side: `absent` where the other file has no function of that name,
`free` with its size where that function is unpaired, and else the
reason and score of the pair that took it. Of the 10,256 wrong pairs
with a score below 1:

| Kind | Wrong | Body moved to a new name | Both partners taken | Both partners free |
|---|---|---|---|---|
| Place | 4466 | 131 | 1797 | 1101 |
| Similar code | 2487 | 1043 | 285 | 245 |
| Callers | 1765 | 434 | 270 | 209 |
| References | 1440 | 395 | 485 | 120 |

- **Body moved to a new name.** A release moved the whole body of a
  function into a new one and left a wrapper of a few instructions, as
  cJSON 1.7.13 did with `cJSON_ParseWithOpts` and
  `cJSON_ParseWithLengthOpts`, or the reverse. About 2,000 pairs, 20%.
  Entry 17 should move these pairs to the wrapper, but its test cannot
  see the move: it asks that the wrapper and the new function, read as
  one, score 0.1 above the new function alone, and a wrapper adds nearly
  nothing.
- **Both partners taken by place.** Near twins in one gap pair one slot
  off: template copies of protobuf and draco, and the `log_Z3_*` functions
  of z3, which differ only in a constant that a new API function shifts
  by one. See "C++ twins that no vtable names" in TODO.md.
- **Both partners free, by place.** 676 of the 1,101 are one change of
  nng 1.5.1, where `nng_ctx_getopt_int` became a wrapper of
  `nng_ctx_get_int`, its twin in 1.3.2, copied into about 27 test files.
- The rest are mostly a deleted function paired with a new one, while
  the true partner of one side stays free.

A thin wrapper now takes the pair, in `Cascade::thin_wrapper_of`: a free
function of at most 3 instructions, at most a third the size of the old
function, that calls the new function and no other, and that shares a
paired caller with the old function, or where neither has a caller.

| Set | Right | Wrong |
|---|---|---|
| Assemblage | +641 | −747 |
| Assemblage, each pair once | +78 | −37 |
| OpenWrt kernels | +13 | −7 |
| Backports | +5 | −5 |
| Ubuntu | −1 | +1 |

The rank sum of the fixes over the backports went from 3124 to 3119, and
the ranks of the published fixes stayed the same. Variants, over the
kernels:

| Variant | Right | Wrong |
|---|---|---|
| A third the size, no caller | −9 | +25 |
| A third the size, shared caller | −54 | +15 |
| At most 3 instructions, no caller | −2 | +5 |
| At most 3 instructions, shared caller or no caller | +13 | −7 |

The mirror, a thin old wrapper whose callee a release inlined into it,
paired 55 fewer right and 37 more wrong over Assemblage, so it is out.

Each pair once: nng links its library into about 100 tests, and many
packages build one library into several files, so `research_bench
--assemblage` now also counts each pair of names once per release. That
leaves 1,574,557 right and 42,833 wrong, 2.65% wrong, where every copy
counted gives 1.31%. The copies are mostly code that pairs right, so the
copies made the set look better than it is.

### Assemblage-DeepHistory: a new function in the place of an old one

Measured on 2026-10-23, after entry 21. Of the 8,989 wrong pairs a
report shows, 2,367 join an old function to a new one while the true
partner of the old one stays free, and 1,773 the reverse. A free partner
under 48 bytes is the case of `Cascade::thin_wrapper_of`, about 680
pairs, but 459 of those partners do not call the new function at all: a
release rewrote the old function, and the new one holds code like its
old body. Only the names tell which pair is right, so this is left as it
is. Each change tried, against entry 21, or against the row above where
it starts with "And"; each cell right then wrong:

| Change | Assemblage | Backports | Ubuntu, kernels |
|---|---|---|---|
| A thin wrapper of at most 6 instructions | +101, −115 | −8, +9 | −1, −3 on the kernels |
| And a wrapper with no caller is in the old place | −511, +382 | −18, +18 | −272, +171 on the kernels |
| A call through a PLT stub of the binary reads as a call to its export, in the whole stage | not measured | −95, +70 | no change |
| The same, for a thin wrapper only | not measured | −63, +63 | no change |
| And no wrapper where the old function had one | not measured | −59, +59 | no change |

A stripped library calls what it exports through its own PLT stub, as
`jmp ecs_modified_id@plt` in the wrapper `ecs_modified_w_entity` of flecs
2.4, so the stage cannot see such a wrapper. But where one build inlines
a wrapper, as `gzgetc_` of zlib, the other build seems to add it, and the
pair moves to the wrapper. The bench of Assemblage reads the symbols, so
it cannot measure the gain in a stripped library.

### 20: the load address of a raw image

Measured on 2026-10-23 over 54 images with a known base, as
`tests/find_base.rs` reads them: a static program for seven targets at
two bases each, zlib as Cortex-M firmware at eight builds, and the 18
kernels and 14 stubs of the OpenWrt boards. rbasefind 0.1.3, with its
progress bars taken out: as built today, they stop it before it starts.
Its first answer counts, as it gives one for every image. 16 threads.

| Set | Images | rbasefind right | rbasefind wrong | hereticus right | hereticus none | hereticus wrong |
|---|---|---|---|---|---|---|
| Static programs | 14 | 8 | 6 | 14 | 0 | 0 |
| Cortex-M zlib | 8 | 7 | 1 | 8 | 0 | 0 |
| OpenWrt kernels | 18 | 18 | 0 | 18 | 0 | 0 |
| OpenWrt stubs | 14 | 0 | 14 | 0 | 14 | 0 |
| All | 54 | 33 | 21 | 40 | 14 | 0 |

rbasefind's wrong answers are the traps of entry 20: the A32 opcodes at
`0xe5993000` on both A32 programs, the MIPS `addiu` halves at
`0x247d0000` on all four MIPS programs and at `0x24840000` on the MIPS
stubs, and one Cortex-M build where 11 words hit at `0x79000` against 8 at
the right base. The stubs are position-independent code, with a few words
that point at a string by chance, so no answer is right there.

Time, on one machine: rbasefind took 23 to 43 seconds on a kernel and
about 1.5 seconds on a static program. `hereticus` took 0.2 to 0.8 seconds
on a kernel, and 25 to 90 milliseconds on a static program, as
`examples/find_base.rs` measures.

### 21: the class of a vtable

Measured on 2026-10-23 over all 8,872 release pairs of
Assemblage-DeepHistory, then the other sets.

First a fault: `Links::words` read no x86 relocation, so on x86-64 each
word that an `R_X86_64_64` fills read as zero. GNU `ld` leaves zero there,
and such a relocation fills the vtable of each class that a shared library
exports. On tinyxml2 for x86-64, `Binary::function_tables` found 1 table
where AArch64 found 15. `address_relocations` now names the two
relocations of each architecture that store an address, as each
architecture numbers its relocations from 1.

Each part, in the order it was tried, against the step before:

| Part | Assemblage | Assemblage, each pair once | Backports |
|---|---|---|---|
| x86 relocations | +5214, −2393 | +4670, −2011 | none |
| Twins by the slots of their class | +69790, −11438 | +52709, −8097 | +4, −3 |
| Slots as unique references too | +3423, −351 | +2038, −192 | +26, −12 |
| A slot of a vtable that grew votes for nothing | −69, −1623 | +925, −1372 | none |

| Set | Right | Wrong |
|---|---|---|
| Assemblage, before | 5176577 | 68116 |
| Assemblage, entry 21 | 5254935 (+78358) | 52311 (−15805) |
| Assemblage, each pair once, before | 1574635 | 42796 |
| Assemblage, each pair once, entry 21 | 1634977 (+60342) | 31124 (−11672) |
| Backports, before | 29965 | 352 |
| Backports, entry 21 | 29995 (+30) | 337 (−15) |
| Ubuntu | no change | no change |
| OpenWrt kernels | no change | no change |

Counted each pair once, 1.87% of the pairs are wrong, where 2.65% were.
63,612 fewer functions read as gone. The wrong twins in order fell from
29,935 to 21,504, the wrong pairs by table from 4,376 to 239, and the
twins paired by the slots of their class are wrong 3 times. The wrong
pairs a report shows, with a score below 1, fell from 9,877 to 8,989, and
those by place from 4,233 to 3,510. The ranks of the fixes over the
backports went from a sum of 3119 to 3122; the top 1 and top 5 counts
stayed the same.

Without the length of the vtable in its slot, 1,392 pairs by slot were
wrong, most of them twins one slot off where a release added a virtual
function, as vsg 1.0.9 did to `vsg::Value`. The slot keeps the length,
and a class whose vtable grew pairs nothing by its slots.

Many of the wrong twins left are destructors, as those of the exceptions
of cxxopts. GCC emits the destructors `D1` and `D2` of a class as one
body, and the symbols name it twice, so the bench reads two functions at
one address, and only one of them holds the slot. A stripped file holds
one function there. Giving the slot to both paired 1,023 fewer right and
5 more wrong, as two holders of one slot vote for nothing, so it is out.

### The low half of an A64 register

`track_pages` follows each register that holds a page from `adrp`, or an
address from `adr` or `add`, and ends what it holds at a write of the
whole register. A write of the low half, as `mov w24, w0`, clears the
high half too, but the tracker keeps what `x24` held. Measured on the
nine consecutive libgnutls updates for arm64 of Ubuntu 22.04, with
`--all` and `--diff-all` in both views:

| Change | Rows that change | Truth tests |
|---|---|---|
| End the page and the address at a write of `w` | 12 | none move, as measured first |
| As above, and after an end, the page taken last first | 10 | not run |
| As above, and an address held as a page is, with the value taken last first after an end | 36 | 6 move |

The first change is right for the code it reads straight down.
`x1 = x1 + 0x17f` after `w1 = load.16 [...]` is a sum, where the tracker
read the text `"received unexpected packet: %s(%d)\n"`, and in
`_gnutls_figure_common_ciphersuite` an index that `w25 = w28` set read
as `"DHE-PSK"`. Of its 12 rows, 4 that read as changed values read as
the same, but 5 read `gnutls_priority_init` as changed where it is not:
1.1 against 1.2 in 10 texts,
as `"1.3.14.3.2.29"` against `"1.3.14.3.2.25"`, which no security update
edits. GCC keeps the address of a table in `x24`, puts `w24` to work as a
count in the blocks below, and uses `x24` again in a block that only a
branch reaches. The tracker reads a region as one body, so past an end,
the page that a register may hold comes from the earliest `adrp` into it,
mostly in a function far above. The old reading of the same block was
right only because the write of `w24` ended nothing.

Following the address on another path as the page is followed, with the
value taken last first, gave the right texts in `gnutls_priority_init`
and showed 5 fewer rows as changed over the nine updates. It also moved
these: over the Ubuntu updates, one pair of libssh for arm64 went from
right to wrong and the sum of the ranks of the fixes went from 365 to
364; on garbled Go for arm64, 9 more pairs were right, but 8 fewer
functions were found exact and 9 more starts were invented, as an
address guessed past an end read as a pointer to a function; and the
ranks of the published fixes moved. So none of these is in. To read the
low half right, the tracker must know which block a branch reaches, and
the value each path brings there, not the values of the whole region.

`track_pages` now does that for each branch forward. At a branch it keeps
what each register holds, and the code that the branch reaches takes the
values that its paths bring, the path that runs down into it first. A
write of `w24` then ends what `x24` held. Where no path brings a register
a value, as where only a branch back or a jump through a table can bring
one, code after an end still takes any page that the register took, and
what it held above. Over the nine libgnutls updates, 30 rows that read as
changed values now read as the same, and none goes the other way. One of
them is `gnutls_dh_params_export2_pkcs3`, which read `"Discarded
unexpected %s (%d) packet (exp..."` on one side and `"packet != NULL"`
on the other, and now reads `"privateValueLength"` on both. Over the 177
Ubuntu updates that the three tools read, the rows of `hereticus` went
from 6160 to 5946, with each fix on the same row or an earlier one, and
over the published fixes from 1405 to 1402. One pair of libssh for arm64
went from right to wrong: in 0.9.6-2ubuntu0.22.04.1, the fix took most
of `ssh_client_connection_callback` out into a new `dh_handshake`, and
the old callback now pairs with `dh_handshake`, at 0.63 in place of
0.43. On garbled Go for arm64, one start that was invented inside
`internal/runtime/cgroup.(*lineReader).next` is gone, and with it the
pair that it made.

### Functions of the library that never return

8 of the 9 starts that the scan misses in the stripped releases follow a
call to a function of the library that never returns: `luaM_toobig`
before `auxsetnode`, and `luaG_opinterror` before `luaV_shiftl`. The scan
knows only the imports that never return, by name. A try found the
others from the code: every function that a call reaches was taken to
never return, and each with a path from its start to a return, a jump
through a register or a jump out of the code was dropped, until none
was; a call that never returns ended a path. This finds `luaD_throw`,
which calls itself, and the error functions above it.

Read so, a call to such a function opened a function after it, as a
call to `abort` does, and invented 2,313 starts, where 3 were. Lua 5.1
declares none of its error functions as ones that never return, so the
compiler puts more of the caller after the call: an epilogue, as
`add sp, sp, 0x10` and `pop` in `luaG_typeerror` for ARM, a jump back
into the caller, as in `luaD_call`, or a block that a branch from before
the call reaches, as in `luaK_checkstack`. Taking each of these as more
of the caller, and stepping over the words that LLD fills a gap of A32
code with, which trap, left these, over the 210 builds:

| Reading | Exact | Invented | Missed |
|---|---|---|---|
| Before | 64488 | 3 | 9 |
| Library functions that never return, with the checks above | 64486 | 15 | 5 |
| As above, only where a jump from another function reaches the code after the call | 64488 | 3 | 9 |

It found 4 more starts. The 12 more invented are code that GCC puts after the call in
`luaV_execute`, a null load and `udf`, which the decoder reads as code,
and words of a pool after `nop` padding that no load names, as after
`error_expected` in `luaY_parser` for ARM. So the reading is out: it
costs more starts than it finds.

### What the IL diff shows of a change

Measured on 2026-10-27 over the 8,872 pairs of files of Assemblage and
the 240 pairs of the backports, on each pair of changed functions. These
changes do not touch the matching: the pairs of Assemblage are the same,
5,254,938 right and 52,310 wrong.

A branch on the flags named the last compare, even where an `add`, a
`sub` or another operation wrote the flags after it. Of the 10,663,104
conditional branches in the changed functions of Assemblage, 1,073,186
(10.1%) read otherwise once an operation that writes the flags replaces
the compare. Each one checked against its instructions was right after
the change: `sub rdx, fs:[0x28]` then `jne` tests `rdx != 0`, the check of
a stack canary that named the `test rax, rax` before the call, and
`sub dword ptr [rsi + 8], 1` then `jne`, the drop of a count of
references, tests `[rsi + 0x8] != 0`.

The lines of the jumps draw a jump that a change added or removed first.
With four lanes, 67.4% of those jumps of the backports, and 52.1% of 300
pairs of Assemblage, have a line. With four lanes, or as many as the
jumps of the change need up to eight, 85.1% and 65.8% do. A jump out of
the function, as to a `.cold` part, has no line in either.

A removed statement and an added one that differ only in their
registers folded into one line only where the two runs were as long. In
a run of other lengths, the statements now align on their text with the
registers left out, and then with the numbers left out too. Two names
are one register renamed only where they hold values of one width: the
fix of CVE-2021-30883 widens `mul w10, w10, w8` to `mul x10, x10, x8`.
The renaming of a run must also be one to one, and keep each register
that the statements around the run name alike: the fix of CVE-2025-14282
tests what `getuid` returned in `w0` right after `w0 = 1`, where the old
code tested a global in `w1`.

The IL view also shows no line for padding that does nothing: `nop`,
`xchg ax, ax` and `mov r0, r0`. An assembler pads with it to align a
loop, so it comes and goes wherever the code before it changes size. A
trap that pads still shows. Statements of the later function that a diff
shows as added or changed:

| Set | Before | Fold | And no padding | Change |
|---|---|---|---|---|
| Assemblage, x86-64 | 19,180,700 | 17,329,768 | 16,669,990 | −13.1% |
| Backports, A32 | 4,564 | 3,890 | 3,889 | −14.8% |
| Backports, T32 | 3,173 | 2,790 | 2,779 | −12.4% |
| Backports, AArch64 | 2,271 | 2,038 | 1,994 | −12.2% |
| Backports, x86-64 | 4,188 | 3,673 | 3,604 | −13.9% |
| Backports, i686 | 5,069 | 4,610 | 4,493 | −11.4% |
| Backports, MIPS32 | 3,270 | 3,021 | 2,883 | −11.8% |
| Backports, A32 and T32 mixed | 622 | 638 | 630 | +1.3% |
| All | 19,212,715 | 17,358,741 | 16,698,434 | −13.1% |

The two rules of the fold undo some folds that the old rule made where
the runs were as long, which is the most of the rise in the mixed builds.

A block of at least three removed lines that the other side adds whole
in another place now prints in gray, as `git diff --color-moved` shows
one. A block with a branch, a call or a return stays red and green, as a
fix can move a check before the use it guards. Of the removed and added
lines, 4.2% of the backports and 2.5% of 300 pairs of Assemblage are in
such a block.

### What the IL diff shows of a change, again

Measured on 2026-10-27 on 300 pairs of Assemblage and the 240 pairs of
the backports, after the entry above.

A slot of the stack of x86, at `[rsp + …]` or `[esp + …]`, now aligns as
one kind, as a slot of the frame of the other architectures does: 1.35%
fewer statements of the 300 pairs show as added or changed. `[rbp + …]`
stays, as code built with `-O2` keeps a value of its own in `rbp`; with it
too, the share was 1.5%.

A rename now folds into the same line only where it reads no value, under
a name that the other side does not read, that an added or removed
statement wrote. The fix of CVE-2026-28825 in `smbfs` keeps a new count in
`x8`, with a load and a store of its own, where the old code kept another
in `x9`, and `x9 = x9 + 1` folded into `x8 = x8 + 1`. The rule shows 1.3%
more statements of the 300 pairs as added or changed. To judge each
register that a statement reads, and not only the renamed ones, showed
2.5% more, as a value loaded again from the stack after a spill is the
same value.

A branch on the flags after an add, a subtract or a shift by a constant
that is not 0 now names more: `carry`, `borrow`, `overflow`, and the
result of a shift, as the bit tests of A32 and T32, `lsls r3, r2, #26`
then `bmi`. Of the conditional branches in the changed functions of the
backports, 486 read otherwise, each of 40 checked against its
instructions right.

A move between two registers, as `x0 = x19`, is 13.9% of the lines that
the IL diffs of the 300 pairs show as removed or added. Of these moves,
80.1% have no move on the other side of their run of removed and added
lines: the compiler added or dropped a move. So no fold of renamed
registers can take them, and the 19.9% that could pair are the renames
that the two rules of the fold are there to keep out.

The comparison of the iPhone kernel of CVE-2021-30883, 114,844 functions
on each side, took 46 seconds. The stage of identical shape took 20 of
them: for each function it looked through every function of the other
side. `unpair_without_context` built the callers and callees of each pair,
also of the pairs by identical code that it never judges, and of the
function that copies memory, which thousands call, and
`pair_by_unique_references` looked through every pair for the pair of
each of its candidates. With each fixed, the comparison takes 14
seconds, and the report and the pairs of Assemblage and of the backports
are the same. The rest is the preparing of the functions, 10 seconds.

### Moves that carry a value the other side already holds

Measured on 2026-11-01 on 300 pairs of Assemblage, one of each 29 of
`cases.json`, on each pair of changed functions. The IL diffs of these
pairs show 700,045 lines as removed or added. Of these, 92,878 (13.3%)
are moves into a register, from a register or of a constant.

A test followed the value of each register down the diff, on each side.
A line that both sides hold makes one value on both sides from the same
values. A line that one side holds alone makes a value of its own, and a
move copies the value of its source. A value that goes through a register
narrower than the architecture, as `eax` of x86-64, is cut, and only a
cut of the same value equals it. A call that both sides hold leaves the
same values on both sides. At the target of a branch, the values of that
side start again, as the values of the other paths are not known. A move
that one side holds alone folds where the next line that reads its
register, or that moves control, is a line that both sides hold, and the
register holds the same value on both sides there.

That folds 3,445 lines, 0.49% of those removed and added. Most of the
folds checked were one move that both sides hold in other places, as
`r8 = rbx` before a line on one side and after it on the other. To follow
a value from a store into a slot of the stack to a load of the same slot
folds 12 lines more, also where the code passes the address of its frame
to a call, which can then write the slot.

On 100 of the pairs, where each move that one side holds alone ends:

| Where the move ends | Moves | Share |
|---|---|---|
| A line that one side holds alone reads or writes the register, or moves control | 34,748 | 70.9% |
| A line that both sides hold, with another value on each side | 11,318 | 23.1% |
| A line that both sides hold, with the same value on both sides | 1,462 | 3.0% |
| The target of a branch | 1,130 | 2.3% |
| A line that both sides hold, where only one side reads the register | 338 | 0.7% |
| All | 48,996 | 100% |

So most of these moves feed a line that changed too, and are part of the
change. Many of the moves where the value differs give a call a value
that the other side keeps in another register or in a slot of the stack:
`rdi = r12` against `rdi = load.64 [rsp + 0x8]` before a call of
`_M_dispose`. Only the code on all paths into the call can tell that the
two are one value, so each path of the function must be followed. A move
next to such a load is 1,210 of the 90,844 moves that still show. The
fold is not in the tool, as it takes away 0.5% of the lines.

### The kinds of lines that the IL diff shows as removed or added

Measured on 2026-11-01 on the same 300 pairs of Assemblage as the entry
above, with their 700,045 lines that the IL diffs show as removed or
added, and 48,001 changed lines.

| Kind of line | Lines | Share |
|---|---|---|
| Load | 106,890 | 15.3% |
| Other operation, as `rax = rax + rdx` | 104,852 | 15.0% |
| Move of a register | 92,861 | 13.3% |
| Store | 79,887 | 11.4% |
| Call | 60,160 | 8.6% |
| Compare | 57,836 | 8.3% |
| Branch | 56,843 | 8.1% |
| Move of a constant | 35,917 | 5.1% |
| Address, as `rsi = &"usage"` | 35,536 | 5.1% |
| Jump | 22,615 | 3.2% |
| Other | 21,244 | 3.0% |
| Push or pop | 16,298 | 2.3% |
| Stack pointer | 4,386 | 0.6% |
| `endbr64` | 3,038 | 0.4% |
| Return | 1,682 | 0.2% |

No kind is most of the lines. But 161,141 of the lines (23.0%) have the
same text on the other side of their function, where the diff did not
pair them. Only 19,926 (2.8%) of these were gray, in a block of code that
moved. The rule of a moved block was the cause: a block of at least three
lines with no branch, call or return in it. Other rules, with each branch
target left out of the text:

| Rule of a moved block | Gray lines | Share |
|---|---|---|
| At least 3 lines, no branch, call or return | 19,940 | 2.8% |
| At least 3 lines, calls too | 34,790 | 5.0% |
| At least 3 lines, all but branches | 41,148 | 5.9% |
| At least 3 lines, anything | 57,382 | 8.2% |
| At least 6 lines, anything | 32,940 | 4.7% |
| At least 3 lines, anything where no code falls into or out of the block | 24,778 | 3.5% |

A fix can move a call of `free` after the last use, so a rule that lets
any call in can show a fix in gray. The last rule lets a branch, a call
or a return in only where a jump or a return comes before the block on
each side, and the block ends with one. Then the place of the block
changes the layout of the code, and not the order in which the code
runs. The IL diff now uses it: 24% more of the lines are gray. Where a
conditional branch also came before the block, as the end of a path, 3.8%
of the lines were gray, but code falls into the block where the branch is
not taken.

With the new rule, the removed lines and the added lines that hold one
text and are not gray were paired, each with the nearest one. Few of the
pairs are near: the two lines of a pair are at most 3 lines apart in the
diff for 3,948 lines (0.6%), at most 8 apart for 12,450 (1.8%), and at
most 16 apart for 19,634 (2.8%). So a line that a compiler moved over a
few other lines is rare, and most of the lines with the same text on the
other side are far from it, where a common line, as `rdi = rbx`, is
there by chance.

### A renamed register of an address

Measured on 2026-11-01 on the same 300 pairs of Assemblage, and on the
282 pairs of builds of the backports. Of the pairs of statements that
the fold of an IL diff aligns in a run of removed and added lines:

| What the fold did | Pairs |
|---|---|
| The same line | 75,166 |
| A changed line | 48,001 |
| No fold: the two instructions differ | 27,997 |
| No fold: it reads a value that a new statement wrote | 12,203 |
| No fold: it renames a register that the lines around the run keep | 9,273 |
| No fold: the renaming is not one to one | 1,431 |

Many pairs of the first kind of no fold differ only in the register that
an access reads its address through: `rax = load.64 [r14]` against
`rax = load.64 [r13]`. The comparison of two instructions took such a
register as no free choice, as the matcher does: an address may move,
but not the register it is read through. For the matcher that is right,
as it checks no renaming. The fold of the IL diff takes a renamed
register only where the renaming is one to one over the run, and the
registers of an address are in that check, so for the fold such a
register is now a free choice too. x86 writes `[r13]` and `[rbp]` with an
offset of 0, which is now no offset. A slot of the frame stays apart from
an access through another register.

| Set | Removed and added before | After | Change |
|---|---|---|---|
| Assemblage, 300 pairs | 700,045 | 679,871 | −2.9% |
| Backports, 282 pairs | 58,690 | 53,636 | −8.6% |

The rule of the moved blocks in the entry above took the gray lines of
the backports from 3,000 (5.1%) to 3,416 (5.8%).

The comparison of two instructions also read `rbp` and `ebp` as the base
of a slot of the frame, where the IL view reads only the stack pointer so
on x86. The fold now reads `rbp` and `ebp` as the base of a slot only
below them, where code that keeps a frame pointer there keeps its slots,
and the IL view collapses the offsets below them too. Then `rdi =
load.64 [rbp + 0x10]` against `rdi = load.64 [rbx + 0x10]` is the same
line, but `[rbp + 0x10]` against `[rbp + 0x18]` is a changed line, as two
offsets above `rbp` can be two fields of a struct. To read every offset
from `rbp` as a field showed 4,874 changed lines through `[rbp - …]` in
place of 211, which were slots that moved where the frame grew.

| Set | Removed and added | Changed |
|---|---|---|
| Assemblage, before | 679,871 | 48,001 |
| Assemblage, after | 673,081 | 48,527 |
| Backports, before | 53,636 | 645 |
| Backports, after | 53,374 | 648 |

Of the 48,527 changed lines of Assemblage, 16,241 only name another build
directory in a path, as `&"/tmp/deephistory-473fca52b4de/projects/..."`:
the builds of Assemblage each ran in a directory of their own. The rest
change a constant, a text, an offset of a field, or the size of a frame.

### The other tools in more setups, and on kernels

The comparison of `book/src/comparison.md` ran radiff2 and Ghidra only
with their default settings, on libraries that keep the names of their
exports, and on no kernel pair. Three more comparisons now run, and their
tests lock the numbers: `rivals_radare2_deeper.rs`,
`rivals_radare2_unnamed.rs`, `truth_ghidra_deeper.rs`,
`truth_ghidra_unnamed.rs` and `truth_kernel_rivals.rs`.

On the 35 backport pairs, as the reader finds each fix:

| Tool and setup | Found | Row 1 | Rows | Rows the fix did not touch |
|---|---|---|---|---|
| hereticus, with names or not | 35 | 20 | 85 | 0 |
| radiff2 `-A` | 20 | 9 | 2457 | 2418 |
| radiff2 `-AA` | 31 | 7 | 4049 | 3923 |
| radiff2 `-A`, no names | 0 | 0 | 17 | 12 |
| Ghidra, Auto Version Tracking | 33 | 18 | 759 | 629 |
| Ghidra, and BSim, mnemonics and combined references | 33 | 17 | 613 | 528 |
| Ghidra, no names | 29 | 12 | 1381 | 1258 |

With more correlators, Ghidra puts the Lua fix one or two rows before
`hereticus` on five builds. A reference correlator gives `luaZ_read`,
which changes with the fix, a score of 1, so Ghidra lists it last, and
`luaZ_init` of the fix comes up. `hereticus` ranks `luaZ_read` higher, as
more of its code changed. The test of that setup does not check the rank.

The copies with no names first showed an error of `hereticus`: on the
seven Thumb-2 pairs, it read the code as A32, as a library has no entry
point and the vote of the symbols had no symbols. It missed three fixes
and showed 350 rows that the fix did not touch. The addresses of
functions that the relocations store keep bit 0: on the Lua build at
`-O2`, 131 of 131 are odd for Thumb-2 and 131 of 131 even for A32. A vote
of these addresses fixed all seven. At first `unname.py` left the
relocations that named a removed symbol pointing at the null symbol, and
tinyxml2 then had no relocated function address. A linker writes a
relative relocation for a symbol that it does not export, so `unname.py`
now does too.

With no names, `radiff2 -C` lists the entry point, or one or two other
functions of a pair, though `aaa` on the same file finds 92 functions of
zlib for ARM.

On the raw kernels of 22.03.2 and 22.03.5 for six boards, each pair is
judged by the symbols that start at its two starts:

| Tool | Pairs | Judged | Right | Wrong |
|---|---|---|---|---|
| hereticus | 134021 | 132165 | 131896 | 269 (0.20%) |
| radiff2 | 17792 | 14138 | 13582 | 556 (3.93%) |
| Ghidra | 93202 | 91119 | 91003 | 116 (0.13%) |

radiff2 reads a raw image at zero, so each kernel goes to it in an ELF
file with one segment at its base. With `-A`, `-AA` or
`anal.in=io.maps.x`, it reads the kernel as one function. Only
`anal.hasnext=true` splits it: radare2 then finds 20103 functions of the
MT300N v2 kernel, where `aaa` alone finds 10736 and the symbols name
20988. radiff2 took 27 s to 107 s for each pair, and Ghidra about 14
minutes, three at once.

Ghidra makes fewer wrong pairs than `hereticus` on the kernels, but 40,893
fewer right ones. Of the 269 functions that `hereticus` pairs wrong,
Ghidra pairs 14 right, 32 wrong, and leaves 223. The 14 include
`tcp_v4_get_syncookie`, which `hereticus` pairs with `tcp_v4_early_demux`
on each MIPS board, and `phy_probe`, which it pairs with
`genphy_read_abilities` on both ARM boards. Of the 223, many are small
functions with almost the same code, as `memory_high_show` and
`swap_high_show`, and the `show` functions of the regulator class, where
`hereticus` takes one and Ghidra none. Others are functions of `io_uring`
that the backport in 22.03.5 renamed or moved, as `io_uring_add_task_file`
to `__io_uring_add_tctx_node`, which `truth_kernels.rs` can count as
renamed. The 14 that Ghidra pairs right are the first errors to look at.

### Hard cases for the comparison

A search for the cases where `hereticus` does worse than radiff2 or
Ghidra, on 2026-11-05.

**More architectures.** The backports for x86-64, i686, 32-bit PowerPC
and 64-bit PowerPC, 29 pairs, went into `builds.txt`, for 64 in all. Over
all 64, `hereticus` found 64 fixes, 38 on row 1, in 145 rows; radiff2 35,
18 and 4522; Ghidra 60, 32 and 4477; and Ghidra with more correlators 60,
33 and 3044. With more correlators, Ghidra puts the Lua fix earlier than
`hereticus` on each of the nine builds of Lua by clang at `-O2`, and
radiff2 `-AA` on the one for 64-bit PowerPC. On these,
`hereticus` found all 29 fixes and radiff2 15. Ghidra found 27, and showed
3718 rows: it missed the zlib fix on both 64-bit PowerPC builds by GCC, and
showed 375 to 838 rows for Lua on PowerPC. On x86-64, three `extend`
functions of smallvec show as changed because a text that they refer to
changed: the source line of a Rust panic, which the fix moved.

**No names on x86.** The copies with no names showed 44 rows that the fix
did not touch on tinyxml2 for x86-64, and 39 for i686, where the names
gave 1. `unname.py` turns a `JUMP_SLOT` relocation of an exported function
into a relative one, so its PLT stub has no name, and `hereticus` took the
stub for the callee. The stubs moved, and each caller read as changed.
A stub whose slot holds a relocated address of a function now calls that
function. This took the extras of the setup from 86 to 10. The rest are
three `.plt.sec` stubs that show as gone and as new, which a library that
exports nothing would not have, and the smallvec rows above.

**Pairs built two ways.** On 28 pairs whose sides clang and GCC built, or
`-Os` and `-O3`, `hereticus` found all fixes and radiff2 16. The fix of
zlib was on row 1 or 2, of tinyxml2 on row 2 to 31, and of Lua on row 149
to 391. `luaZ_fill` scores 0.52 between clang and GCC, as any function
the other compiler rebuilt. No `--sort` order puts it above row 141 on ARM. Ghidra also found all 28, with 9 on row 1 against 7, in
8416 rows against 7199. It put the fix of tinyxml2 on row 1 of each pair,
where `hereticus` put it on row 2 to 31, and the fix of Lua on row 111 to
231. Where the compiler changed every function, the least alike function
was the fix more often than the one that gained the most instructions.
`hereticus` was earlier on zlib and smallvec.

**Ubuntu updates.** 176 updates edit a function whose code changed:

| Tool | Found | Row 1 | First 10 rows | Rows |
|---|---|---|---|---|
| hereticus | 176 | 122 | 175 | 5972 |
| radiff2 | 105 | 30 | 50 | 80450 |
| Ghidra | 173 | 90 | 146 | 50932 |

Ghidra shows the fix earlier than `hereticus` in 27 updates, and
`hereticus` earlier than Ghidra in 84. The worst is libssh for arm64 to
0.9.6-2ubuntu0.22.04.5: row 30 against row 1. The fix adds one
normalized instruction to `ssh_make_sessionid`, at a score of 1.00, and 29
functions whose stack frames the compiler laid out anew go above it. In
`ssh_connector_fd_out_cb`, the frame of 0x1040 bytes became a push of the
frame pair and a frame of 0x1010 bytes, with a stack-clash probe, `str
xzr, [sp, #0x400]`. The normalizer drops the stores to `sp`, but not the
`mov x13, #0x1010` that `sub sp, sp, x13` reads, nor the registers that
the new layout moved, so 14 instructions count as added. A test that
read `mov x12, #size` and `sub sp, sp, x12` as frame work left the count
at 14 and the fix on row 30, so the count comes from the registers that
moved, and the rule was not kept. On
armhf, zlib to 1:1.2.11.dfsg-2ubuntu9 puts `inflateBack` first with 43
normalized instructions added and 39 removed, where the IL view shows no
changed line. The asm diff of it shows many words of a literal pool, but
the normalizer drops all 16 of them on both sides as stored addresses, so
the count comes from the instructions. Which of them the IL view folds is
not yet known. The first scorer had two errors that this work found:
it took a gone or new row of `hereticus` for no function, and it did not
strip the suffixes `.lto_priv.N` and `__internal_alias`, so the row of
`xmlXPathEvalExpr__internal_alias.part.0` did not count as the fix. It
also counted an update whose fix function kept its code, as liblzma on
arm64, where radiff2 "found" the fix in a function with the same
instructions. The answer can still be short: in libxml2 for arm64 to
2.9.13+dfsg-1ubuntu0.10, Ghidra shows the fix on row 1 and `hereticus` on
row 7, under `xmlXPathCompileExpr`, `htmlReadDoc` and `xmlReadFd`, which
gained 50, 25 and 22 instructions. The patch names 34 functions, none of
these, and under LTO a caller can hold a static helper that the patch
changed but names only in its body, which the list of fixed functions
does not hold.

**Kernels.** Of the 14 kernel functions that `hereticus` pairs wrong and
Ghidra right, 10 come from two functions that the scan joined in one
kernel: `tcp_v4_get_syncookie` and `tcp_v4_early_demux` on each MIPS board,
as nothing calls `tcp_v4_early_demux` in 22.03.2, and only the two words
of `tcp_protocol` point at it. A raw image takes no word of data as the
start of a function, as the address of a variable also falls in the code
there. Two more are `sock_init_data`, whose code moved to
`sock_init_data_uid`, one is a pair of twins, and one a real error. A
test took each run of two or more words that point into the code of a raw
image as a table of functions, where the target follows the end of a
function and no branch crosses it both ways. On the MT300N v2 kernel of
22.03.2, that found 801 more real starts of 20988, and 3940 more that are
not real, against 464 before, so it was not kept. Most such runs are the
labels of a `switch`, which the guards do not tell from a table of
functions. A narrower rule was kept: a run names new starts only where at
least half of its distinct targets start a function already, and each new
start follows a return or a jump. On the same kernel it found 257 more
real starts and no more that are not real, and over the twelve kernel
pairs it made 2213 more right pairs and 18 fewer wrong. It split
`tcp_v4_early_demux` from `tcp_v4_get_syncookie`. It also cut four more
data regions of the MIPS kernels into pieces, which the report hides, and
on the raw images of the releases it paired 28 more functions of expat
and left one or two more of zlib and Lua gone or new. The same guards on
the addresses that code forms, as a `lui` and an `addiu` do, found 208
more real starts and 130 that are not real on the MT300N v2 kernel, and
over the twelve kernel pairs 2167 more right pairs and 26 more wrong, so
they were not kept. The ARM kernels did not change: an unwind index lies
in each, and with an index the scan reads no table of functions. There,
`phy_probe` joins `genphy_read_abilities`, which ends in a literal pool,
and only `movw` and `movt` form its address. GNU `ld` merges neighbouring
entries with the same short description, so one entry covered
`genphy_read_abilities`, `phy_probe` and `genphy_c37_read_status`. The
addresses that code forms, inside the range of an entry with a
description, and where the start follows a return or a jump past a
literal pool, were kept: over the twelve kernel pairs they made 2842 more
right pairs and 15 more wrong: 18 more on the upgrades of the ARM board,
and 3 fewer on the point release of the two ARM boards. The share of
wrong pairs stayed at 0.67%. The same addresses
anywhere in a raw image with an index left 27 more functions gone on the
raw image of a BE8 release, and one to four more of zlib, Lua and expat. On the
upgrade from 21.02.7 to 22.03.2, the plain rule of `truth_kernel_rivals.rs`
calls 2450 pairs of `hereticus` wrong, 4.5%, and 534 of radiff2, 25.8% of
the 2071 that it can judge. Ghidra made 10722 pairs there, 481 of them wrong, 4.6%. On
the upgrade from 22.03.5 to 23.05.5, `hereticus` made 59637 right pairs
and 1783 wrong, 2.9%, and Ghidra 26022 right and 498 wrong, 1.9%. Of the
functions that `hereticus` pairs wrong there, Ghidra pairs 108 right.
Two runs of Ghidra on the point release gave 116 and 114 wrong pairs, so
its pairs of a large kernel are not the same on each run.

**Garbled Go.** On the two garbled releases of shfmt for seven builds,
`hereticus` made 25361 right pairs and 12 wrong, Ghidra 15547 right and 1
wrong, and radiff2, with `anal.hasnext`, 3814 right and none wrong. The
wrong pairs of `hereticus` join near twins, as `unix.mmap` and
`unix.mremap`, `os.genericWriteTo` and `os.genericReadFrom`, and two
`deferwrap` closures of `fmt.(*pp).handleMethods`; Ghidra leaves 11 of
the 12 unpaired. Four starts of Ghidra at once failed at random: each
saves the JDK it finds in a file of its settings, and a start that read
the file half written stopped to ask for the JDK. One save before the
starts fixed it.

**Published fixes.** On the 38 fixes of `real-life-reports/` but the
kernelcache, `hereticus` found each fix, 21 on row 1 and 37 in the first
10 rows; Ghidra 23, 6 and 22; radiff2 with `anal.hasnext` 10, 4 and 4,
and with `-A` alone 1. radiff2 reads no kext, and writes a blank line for
one. Ghidra shows the fix earlier than `hereticus` in ubusd, uhttpd and
odhcpd for AArch64 or A32, by one to three rows, and radiff2 in dropbear
for AArch64 and for MIPS32 little-endian, on row 1 against row 2.

**The Ubuntu updates where Ghidra ranks the fix higher.** Of the 74 rows
that `hereticus` shows above the fix in these 27 updates, the IL view
shows no changed line in 4, so a rule that moved such rows down would
change little. The others are real changes. In libcurl for arm64 to
7.81.0-1ubuntu1.3, row 1 is `Curl_http`, which gained 344 normalized
instructions and lost 307, and row 2 is `Curl_cookie_add.isra.0` of the
fix. The patches of that update name 11 functions, and not `Curl_http`.
They do: the patch of CVE-2022-32205 edits `Curl_http_cookies`, which
the compiler inlined into `Curl_http` and kept no symbol of. The scorer
counted a copy that the compiler inlined only of a fixed function that
also kept a symbol of its own. Counting a copy of any function that the
patches touched, `hereticus` shows the fix on row 1 in 151 updates in
place of 122, Ghidra in 103 in place of 90, and radiff2 in 34 in place of
30. Ghidra shows the fix earlier than `hereticus` in 15 updates in place
of 27, and `hereticus` earlier than Ghidra in 73; radiff2 is earlier in 1.

**Macros in the hunk headers.** `fixtures/ubuntu_cves.py` took the first
name before a parenthesis in the header of each hunk for the function the
hunk edits. A macro that defines a function then stood in its place:
`SSH_PACKET_CALLBACK(ssh_packet_kexinit)` of libssh gave
`SSH_PACKET_CALLBACK`, `DECLAREwriteFunc(...)` of libtiff gave
`DECLAREwriteFunc`, and zlib's `compress_block OF((...))` gave `OF`. The
name inside such a macro, or before `OF`, is now taken, and `--refix`
pinned the functions anew from the cached patches: 26 of 218 updates
changed. `hereticus` then shows the fix on row 1 in 153 updates, and
Ghidra earlier than `hereticus` in 13.

**Hunks whose header names no function.** Of the 1951 hunks of C files
in the patches of the Ubuntu updates, 349 have a header that names no
function. Many are types, as `struct XML_ParserStruct {`. Others are cut
short, as `static enum TIFFReadDirEntryErr TIFFRead` of libtiff, or have
no header, as a hunk at the top of a function. `ubuntu_cves.py` now reads
the first line of each function from the DWARF of the two debug files,
and names the function that each removed or added line of such a hunk
lies in, but for the hunks of a type. 46 updates gained 226 functions,
as `TIFFReadDirEntryArrayWithLimit`. A line between two functions counts
for the one before it, so the list can be too generous there. Then 177
updates count, `hereticus` finds each fix and shows 156 on row 1, and
Ghidra shows the fix earlier than `hereticus` in 10.

**The last updates where Ghidra ranks the fix higher.** In 8 of the 10,
row 1 of `hereticus` is a large change that the patches did not make; in
zlib for armhf, the IL view shows no changed line in it, and libssh for
arm64 to 0.9.6-2ubuntu0.22.04.5 is the fix of one instruction above. An
example of the 8: in libtiff for arm64 to 4.3.0-6ubuntu0.8, `TIFFFetchNormalTag`
gained 316 normalized instructions and lost 370 at a score of 0.98. The
fix grew `TIFFReadDirEntryArrayWithLimit` by a check of the size of the
file, and the compiler then inlined the readers that call it in other
ways in their callers. Ghidra lists the function that it scores least
alike first, and there that is the fix. Sorting by the instructions added
times one less the score, by that times its square root, or by the
instructions added plus 100 times one less the score, made the sum of
the ranks of `truth_ubuntu.rs` 366, 350 and 552 in place of 348, and put
2, 3 and 6 fewer fixes on row 1, so the sort stays as it is.

**Moved blocks in the rank.** The diff view shows a block that only moved
in gray, but the rank counts its instructions as removed and added: in
zlib for armhf to 1:1.2.11.dfsg-2ubuntu9, `inflateBack` counts 43 added
and 39 removed, where the asm view shows one changed instruction beside
words of a literal pool, and the IL view none. Ranking by the lines that
the IL diff adds outside moved blocks made the sum of the ranks of
`truth_ubuntu.rs` 378 in place of 348, with 7 fewer fixes on row 1, and
by the smaller of the two counts 347, with as many on row 1. Neither was
kept.

**The kernel pairs that Ghidra has right and `hereticus` wrong, again.**
After the two fixes of joined functions, 8 such pairs are left on the
point release. Two are `sock_init_data`, whose code moved to
`sock_init_data_uid`; one joins the twins `usb_get_maximum_speed` and
`usb_get_maximum_ssp_rate`; one swaps the near twins
`mv88e6xxx_g1_vtu_getnext` and `mv88e6xxx_g1_vtu_stu_get`. The others come
from two functions that the scan still joins. `r4k_flush_cache_mm` of MIPS
is named only by a `lui` and an `addiu`, which was measured above. In both
ARM kernels, `sched_partition_show` follows the tail call of
`cpuset_migrate_mm_workfn` in one merged unwind entry, and only one word
of a `cftype` names it. A word alone that points into such an entry, with
the same guards as an address that code forms, split the two, but it made
so many other starts on the ARM kernel of 22.03.2 for the EX6100 v2 that
fewer than 95% of its starts lay on a symbol, so it was not kept.

**The ARM fix on the upgrades.** The 18 more wrong pairs that the
careful judge of `truth_kernels.rs` counts on the upgrades of the ARM board
are small functions that the fix splits off and that pair with a look-alike
across the upgrade, as `msi_get_domain_info` with `io_wq_get_task` and
`prctl_set_seccomp` with `prctl_get_seccomp`. The plain rule of
`truth_kernel_rivals.rs` counts 1692 wrong pairs on that board with the
fix and 1747 without, as it calls a renamed function wrong, and the fix
pairs more of those right. No trait sets the new wrong pairs apart.

### Cutting the work that was done twice

A run of fixes after `7bbfb6a` cut the work that the comparison did twice.
Each report stayed the same, byte for byte:

| Input | Before | After |
|---|---|---|
| `libgnutls` for arm64 | 3.5 s, 168 MB | 1.1 s, 153 MB |
| `libarchive` for armhf | 4.2 s, 137 MB | 1.0 s, 125 MB |
| ARM kernel of the EX6100v2 | 27.8 s, 1097 MB | 10.0 s, 741 MB |
| MIPS kernel of the VR200 | 36.0 s, 977 MB | 12.0 s, 706 MB |

A decoder then printed an instruction only where `Display` asks, for the
diff and the IL view. On the raw kernels of 22.03.2 and 22.03.5, that took
the ARM kernel of the EX6100v2 from 17.0 s to 12.0 s, and the MIPS kernel
of the EAP245v3 from 11.7 s to 7.3 s.

`track_pages` of AArch64 reads typed operands decoded from the code bytes,
which took 10% off libgnutls. Keeping the decoded operands in every `Insn`
took 237 MB in place of 137 MB and saved no time, so it is out.

### Preparing the functions in parallel

The comparison of the two iPhone kernels of CVE-2021-30883, 114,844
functions each, took 13.8 s on a machine of 16 threads, and preparing the
functions of each side took 5.0 s of it, one function after another,
because they share the interner of their normalized instructions. The
work of each function is its own, so it now runs on every core, and the
interning runs after it, in the order of the functions, so each symbol is
the one a run on one thread gives. Preparing took 0.75 s for each side,
and the comparison 5.4 s, with the same report, byte for byte. The stage
of identical shape now takes the most, 1.8 s: its largest group holds
7,852 functions of one shape, and each looks through the others of its
group. Numbering what each function refers to once, in place of building
the list of its callees for each two twins, took 0.1 s off it.

The stage did not spend its time in that look, though: counting the free
functions of each group of one body, in place of looking through it, kept
every pair and took only 0.15 s off. It spent it on the pairs it takes:
two functions of one shape in a kernel still differ in their addresses,
so each of the 100,000 pairs counts its edits. The stage reads only which
functions are free, so it now finds its pairs first and then assesses
them all at once on every core. The comparison took 4.0 s, with the same
report, byte for byte. The count by groups was not kept.

### Reading a raw image in parallel

The comparison of the raw MIPS kernels of the VR200, from OpenWrt 22.03.2
and 22.03.5, took 4.5 s, and 2.7 s of it went before the first function
was prepared, on one core. Samples of the stack, taken with `eu-stack`,
put a third of that in the stack check of Go, which the MIPS kernel does
not hold: for each word of the image, the check lifted the first
instruction to read its operands, and only then read the opcodes. With
the opcodes first, for MIPS and ARM32, the comparison took 3.5 s. Of
what was left, the check of the base took about as long as the scan, and
the CLI ran both, for each image, one after the other. Neither reads
what the other finds, so the CLI now reads the two images at once and
checks each base beside its scan, and prints the notes of each image in
the order of the images. The comparison took 2.3 s, with the same report
and the same warnings, byte for byte.

The raw ARM kernels of the EX6100v2, from the same releases, took 6.6 s,
5.0 s of it before the first function was prepared. Four of five samples
there were in the lift of ARM32. The search for the words that a pool
holds lifted every instruction to follow the registers that an `adr`
set, though no register holds such an address almost everywhere, and
lifted each load a second time. The search for tables of `add pc, pc,
rX, lsl #2` lifted each instruction before it read the opcode, and the
check for the range extension thunk of LLD lifted the first two
instructions of every place a function can start, whatever the others
were. With the opcodes read first, and one lift for each instruction,
the comparison took 2.5 s, with the same report, byte for byte.

Of what was left, the stage of scores took 0.70 s, and most of it scored
each free function of one side against each of the other. The score is
the share of the two multisets of instructions that both hold, so it
can be no more than the size of the smaller over the size of the larger.
A pair whose sizes alone hold it below both bars of the stage now gets
no score, and the stage took 0.51 s, with the same report, byte for
byte. No other stage of the comparison then took more than 0.11 s.

On the iPhone kernels the stage of scores took 1.45 s, and the search for
pairs by unique references 0.55 s of it, in two calls. Each round of it
found the holders of each reference on one side and then the other, and
scored every two functions that alone share one, though most of them are
pairs by identical code, shape or name, which nothing breaks. The two
sides are now read at once, and those pairs get no score. The stage took
1.19 s, and the comparison 3.85 s, with the same report, byte for byte.

Preparing still took 1.8 s of it, and `callgrind`, on one thread, put
nine tenths of the work of `prepare` on its own thread in the interning,
and most of that in SipHash over each normalized instruction. The
interning must number the instructions in order, so it stays on one
thread, but each instruction is now hashed beforehand, on every core,
and the interner finds it by that hash. Reading the tables, the rows and
the classes of the two binaries at once took 0.1 s more off. The
comparison took 3.38 s, with the same report, byte for byte.

### What the high IL takes out of a diff

Measured on 2026-11-26 with `hereticus/examples/view_noise.rs`, which
diffs each changed pair once as IL and once as high IL, and counts the
lines and the lines that differ: removed, added or rewritten.

| Set | Changed pairs | Lines, IL | Lines, high IL | Differ, IL | Differ, high IL |
|---|---|---|---|---|---|
| The backports, 282 binaries | 651 | 269,197 | 252,139 | 54,010 | 51,718 |
| Assemblage, 300 binaries | 18,279 | 3,919,151 | 3,048,296 | 721,498 | 680,769 |

The high IL shows 6.3% fewer lines on the backports and 22.2% fewer on
Assemblage, where the saves, the restores and the moves of the stack
pointer of x86 take many lines. It shows 4.2% and 5.6% fewer lines that
differ: most of a diff stays.

`hereticus/examples/il_noise.rs` with `HIL=1` sorts what stays on the
backports. Calls fall from 1,604 removed or added lines to 150, as the
setting of each argument folds into its call. The largest share left,
19.7%, is a line whose twin in the same hunk differs only in a register
or a number: the high IL names a register by its role where it holds an
argument or a result, and leaves each temporary register as the compiler
chose it. A further layer that names each temporary by the value it
holds, and folds a value that one line uses into that line, would reach
those.

The high IL then folded each value that one later statement reads into
that statement, hid a compare that only its branch reads and a copy of
an argument, and worked out an operation on two constants. On the same
sets:

| Set | Lines, high IL | Differ, high IL | Fewer lines than the IL | Fewer that differ |
|---|---|---|---|---|
| The backports | 207,654 | 45,364 | 22.9% | 16.0% |
| Assemblage | 2,623,999 | 598,131 | 33.0% | 17.1% |

A fix often reads as one line: the fix of `luaZ_fill` in Lua is
`if ((load.32 [arg1 + 0x14]) != 0) goto …` and the store of the flag, on
A32, AArch64 and MIPS alike. A call whose callee has no known count of
arguments counts as one that reads each argument register, so that no
setting of one folds away before it; that cost 0.8 points of the 16.8%
fewer lines that differ on the backports.

Three gaps then took the most out. The diff took `var_1c` and `var_20`
for two lines, where it takes `[sp + 0x1c]` and `[sp + 0x20]` of the IL
for one: the distance now leaves the key. T32 lost its stack after each
`push`, and a function with a switch after each word of its table that
seemed to run. And 32-bit x86 had no ABI in the high IL; cdecl now names
its arguments on the stack, folds the pushes before a call into it, and
reads `[ebp - 8]` as the place 8 below `ebp`, where the lift held the
distance as `0xfffffff8`. Over zlib at `-O2` on i686, the high IL then
named 735 places on the stack and left 30 unnamed, from 871 unnamed.

| Set | Lines, high IL | Differ, high IL | Fewer lines than the IL | Fewer that differ |
|---|---|---|---|---|
| The backports | 201,003 | 42,487 | 25.3% | 21.3% |
| Assemblage | 2,566,965 | 533,066 | 34.5% | 26.1% |

### Ranking and hiding the changed rows by the high IL

Measured on 2026-12-07 with `hereticus/examples/research_bench.rs`,
which now diffs each changed row as high IL, with the pairs of the
comparison naming each call, and ranks the rows by the lines of that
diff. `BENCH_CASE=<text>` prints each row of a case, with the counts of
both views.

A row whose high IL is the same on both sides moved only registers,
stack slots or the order of its code:

| Set | Changed rows | Same high IL | Fixes only on such rows |
|---|---|---|---|
| The backports | 16,314 | 609 (3.7%) | 0 |
| The Ubuntu updates | 5,350 | 922 (17.2%) | 0 |
| Assemblage | 549,587 | 8,318 (1.5%) | 0 |

Assemblage shows a fix on a changed row in only 3 of 8,872 cases, so
it says little about the ranking. Ranking these rows last cut the rank
sum of the Ubuntu updates from 305 to 298, and left the backports and
the published fixes as they were.

A count of the lines of the high IL that differ ranks the fixes of the
backports higher: the fix is on row 1 in 85 cases, where the default
order puts it there in 66, and in the first five in 100, where it
puts 83. But the backports compare builds of other levels or another
compiler, where the high IL hides most of what the compiler changed. On
the Ubuntu updates, one compiler builds both sides, and the same order
put the fix on row 1 in 106 cases, where the default order puts it
there in 126. Two kinds of line cause this:

- A line kept in place with another constant. When a field goes into a
  structure, each access to the fields after it shows so: one
  instruction edited in `ftp_statemachine` of libcurl gave 137 such
  lines.
- A line removed and a line added that differ only in a register or a
  number, as `r1 = 0` and `r0 = 0`. A large function that the compiler
  allocated another way shows many, about as many added as removed:
  `png_do_read_transformations` of libpng shows 185 added and 201
  removed.

The order `min(a, hil new)` counts, for each row, the smaller of the
instructions added and the added lines of the high IL whose shape, with
each number as `#`, no removed line of the same row has. A row ranks
high only where both views see new code. It keeps the rules of the
default order: a bounded call first, a check before an early exit as
five more, and a rescheduled row or one with the same high IL last.

| Set | Order | Rank sum | Top 1 | Top 5 | MRR |
|---|---|---|---|---|---|
| The backports, 130 cases | added | 2501 | 66 | 83 | 0.575 |
| | `min(a, hil new)` | 2438 | 71 | 83 | 0.599 |
| | lines that differ, high IL | 4845 | 88 | 100 | 0.721 |
| The Ubuntu updates, 177 cases | added | 305 | 126 | 173 | 0.828 |
| | `min(a, hil new)` | 277 | 132 | 174 | 0.847 |
| | lines that differ, high IL | 370 | 106 | 169 | 0.749 |
| The published fixes, 39 cases | added | 108 | 22 | 37 | 0.684 |
| | `min(a, hil new)` | 126 | 23 | 37 | 0.701 |

Of the published fixes, 9 rose and 5 fell. CVE-2026-28825 in the SMB
client of macOS fell from row 9 to row 29: the update rewrote dozens of
large functions, and each shows more new lines than the fix.

The high IL costs time. Over the point release of the OpenWrt kernel
for the EX6100v2, on 16 cores, `hereticus/examples/hil_rank_time.rs`
gave:

| Step | Rows | Time |
|---|---|---|
| The comparison | | 1.2 s |
| The high IL of each row that adds an instruction | 926 | 3.4 s |
| The high IL of each changed row | 3,228 | 7.4 s |

`min(a, hil new)` needs the high IL only of the rows that add an
instruction, because the other rows rank by 0. Hiding the rows with
the same high IL needs the high IL of each changed row. `--view hil
--diff-all` diffs each row in turn and took 85 s.

Measured on 2026-12-07, after the high IL took less time. A function
found its callee by its name through a search of every function of the
binary, once for the count of arguments and once for the fewest the
calls of it set, at each call; an index of the labels gives the same
function. The count of each callee is now kept once for the binary,
the facts of the calls of a binary read each function on every core,
and the work of a join of what each register holds is built only where
the join changes it: a jump through a register in the largest function
of php-fpm, 10181 instructions, led to 1.3 million edges.

| Binary | High IL of the changed rows, before | After |
|---|---|---|
| The OpenWrt kernel for the EX6100v2, every changed row | 7.0 s | 2.1 s |
| php-fpm, the rows of the report | 4.9 s | 1.3 s |
| The facts of the calls of an iPhone kernelcache | 5.0 s | 1.1 s |

The report then counts a row with the same high IL as unchanged by
default. Two guards keep a real edit: a row that adds or removes a call
or a conditional branch, and a row whose instructions keep their place
with another constant. On MIPS firmware the high IL of a shift that
became `sll at, a0, 3` from `sll at, a0, 2` showed no line, and the diff
took `at = 0x63` and `at = 0x31` as one line. Of the 1531 rows of the
backports and the Ubuntu updates with the same high IL, the first guard
leaves out 5 and the second 24. No fix of the published fixes moved; the
report of AppleDiskImages2 went from 32 rows to 17, and that of php-fpm
from 547 to 508.

### The check of the high IL on the published binaries

`tests/truth_meaning.rs` runs the IL and the high IL of each function of
the 104 binaries of `real-life-reports/` that are not from Apple, on 32
random inputs, and locks how many functions compute the same. The compilers
of the vendors make code that the backports do not hold, so the first run
found 267 functions that differ. Most of them were faults of the high IL,
and `crates/hereticus-hil/src/meaning/faults.rs` holds a short function for
each kind. The rest were gaps of the check, as the width of the index in an
x86 address.

| source | agree, before | differ, before | undecided, before | agree | differ | undecided |
|---|--:|--:|--:|--:|--:|--:|
| Arch Linux, `sshd` | 470 | 20 | 932 | 526 | 0 | 896 |
| MikroTik | 3726 | 4 | 1802 | 4886 | 0 | 646 |
| OpenWrt | 19983 | 134 | 8151 | 23196 | 0 | 5072 |
| Teltonika | 231 | 0 | 10 | 231 | 0 | 10 |
| Ubuntu, `nginx` | 3155 | 28 | 5821 | 6136 | 0 | 2868 |
| Ubuntu, `php-fpm` | 14949 | 81 | 8091 | 17013 | 0 | 6108 |

The check decides more functions because it now reads barriers, traps,
signed pointers, the carry of a sum, and an address by its distance from
`rip`. What stays undecided is mostly vector and floating point code.

### RISC-V

Measured on 2026-12-25. The decoder was checked against `llvm-objdump`
23.1.5 on every 2-byte instruction, and on words that try each major
opcode with every `funct3` and `funct7`, for 32 and 64 bits:
`riscv_agrees_with_objdump_on_every_form` in `tests/differential.rs`. The
two differ only in how they spell hints and the numbers of control
registers.

The scan was checked on 13 binaries that Debian 13 ships for riscv64,
with the symbols of their `-dbgsym` packages, by `--example recovery`:

| Binary | Functions | Exact | Missed |
|---|---|---|---|
| libcrypto 3.5.9 | 12944 | 12932 | 0 |
| libsqlite3 3.46.1 | 2795 | 2795 | 0 |
| libssl 3.5.9 | 2534 | 2534 | 0 |
| libcurl 8.14.1 | 1727 | 1727 | 0 |
| dnsmasq 2.91 | 500 | 500 | 0 |
| libpng 1.6.48 | 460 | 460 | 0 |
| dropbear 2025.89, 4 programs | 1174 | 1174 | 0 |
| libexpat 2.9.0, 2 libraries, and `loader_attic.so` | 708 | 708 | 0 |

The 12 functions of libcrypto that end elsewhere are vector code written
by hand. The size of each symbol covers only the first part of it. The
scan also finds 4 or 5 functions in each other file that no symbol names,
which are the code that the C library links into each program, and 20 in
libcrypto. The first 8 of those 20 follow `OPENSSL_cpuid_setup`, and the
rest were not read.

Of the 60 RISC-V builds that `tests/boundaries.rs` reads, all 18342
functions are found, each with its start and end.

Three things that a build changes had to be read alike:

- The lower part of an address can be 0 in one build. `addi a2, a2, 0`
  reads as `mv a2, a2`, so a function that no fix touched was reported in
  3 of the 36 backport builds. The assembler writes a copy as the 2-byte
  `c.mv`, so an `addi` of 4 bytes after an `auipc` stays an `addi`.
- `lui` and `addi` build a constant in a shared library, where no linker
  puts an address in them. Read as an address, the 0xfff1 of `adler32`
  counted as one, and a change of it would not show.
- Clang keeps the place of the table of a `switch` in the frame where it
  runs out of registers, as in `inflateBack` of zlib.

### Libraries of the dyld shared cache

Measured on 2026-12-25 on the arm64e caches of iOS 15.3 for the iPhone 11
and 15.3.1 for the iPhone SE 2. `tests/truth_dyld_cache.rs` locks the table.
The calls are those of 15.3 to another library, or with a target that is no
function start. The pairs are of a reading with no `.symbols` file and no
pairing by name, and are right where the local symbols give both functions
one name.

| Library | Calls named | Calls with no name | Pairs | Right | Wrong | Changed |
|---|---|---|---|---|---|---|
| libobjc.A.dylib | 2715<!-- from truth_dyld_cache: libobjc.A.dylib / named --> | 1<!-- from truth_dyld_cache: libobjc.A.dylib / unknown --> | 781<!-- from truth_dyld_cache: libobjc.A.dylib / matched --> | 781<!-- from truth_dyld_cache: libobjc.A.dylib / right --> | 0<!-- from truth_dyld_cache: libobjc.A.dylib / wrong --> | 0<!-- from truth_dyld_cache: libobjc.A.dylib / changed --> |
| ImageIO | 59663<!-- from truth_dyld_cache: ImageIO / named --> | 0<!-- from truth_dyld_cache: ImageIO / unknown --> | 11645<!-- from truth_dyld_cache: ImageIO / matched --> | 11645<!-- from truth_dyld_cache: ImageIO / right --> | 0<!-- from truth_dyld_cache: ImageIO / wrong --> | 0<!-- from truth_dyld_cache: ImageIO / changed --> |
| Foundation | 66084<!-- from truth_dyld_cache: Foundation / named --> | 0<!-- from truth_dyld_cache: Foundation / unknown --> | 13414<!-- from truth_dyld_cache: Foundation / matched --> | 13412<!-- from truth_dyld_cache: Foundation / right --> | 2<!-- from truth_dyld_cache: Foundation / wrong --> | 2<!-- from truth_dyld_cache: Foundation / changed --> |
| JavaScriptCore | 239076<!-- from truth_dyld_cache: JavaScriptCore / named --> | 30<!-- from truth_dyld_cache: JavaScriptCore / unknown --> | 31716<!-- from truth_dyld_cache: JavaScriptCore / matched --> | 31716<!-- from truth_dyld_cache: JavaScriptCore / right --> | 0<!-- from truth_dyld_cache: JavaScriptCore / wrong --> | 3346<!-- from truth_dyld_cache: JavaScriptCore / changed --> |
| WebCore | 491644<!-- from truth_dyld_cache: WebCore / named --> | 0<!-- from truth_dyld_cache: WebCore / unknown --> | 87266<!-- from truth_dyld_cache: WebCore / matched --> | 86876<!-- from truth_dyld_cache: WebCore / right --> | 390<!-- from truth_dyld_cache: WebCore / wrong --> | 569<!-- from truth_dyld_cache: WebCore / changed --> |

In WebCore, 389 of the 390 wrong pairs join functions with the same code:
376 are twins paired in address order, 12 have identical code and one pair
is of twins told apart by their values. The other wrong pair is by
similarity. The changed functions of JavaScriptCore all differ only in a
text that they refer to.

All 2376 images of 15.3 were read with 4 threads. 42 give no function, and
`ipsw` 3.1 shows a `__text` of size 0 in each. In the others, 38,871,640
calls have a name and 1,838 have none. Of the calls with no name that were
checked, some were tables read as code, and the others go to the middle of
a function. The function starts of libobjc, ImageIO and WebCore are those
that `ipsw` gives, with none more and none less.

With the names of the symbols, Foundation showed 7 changed functions, 6 of
them only because `ldr x0, [x8, #0xff0]` became `ldr x0, [x8]` after an
`adrp`, where the data moved to the start of a page. An offset of zero now
counts as an address where the register holds only the page, and 2 changed
functions are left. No snapshot of the slow tests changed. The report of
`libmbedcrypto` for AArch64, OpenWrt 25.12.5 to 25.12.6, fell from 30 rows to
18<!-- from truth_cves: CVE-2026-50584 libmbedcrypto AArch64 / rows -->, and both of its fixes kept their rows. Each of the 12 functions that
left it loads from a slot that moved to or from the start of a page.

### MIPS64

Measured on 2026-12-25, on the backports and the releases that
`just backports` builds for MIPS64 release 2 in both byte orders, with the
n64 and the n32 ABI, by GCC and clang.

Code of n64 and n32 makes its global pointer in three parts: a `lui`, an
add of `t9`, and an add of the lower half. The sum of the two halves is the
distance from the start of the function to the pointer. Other work stands
between the parts, and GCC can make the pointer in a late frame, after an
early return. Each function of a library that has one global offset table
forms the same pointer. So each making of the pointer votes for the
pointers that its likely starts give, and the pointer with the most votes,
less the distance, is the exact start of each function.

| Starts of the stripped releases, 120 builds | Exact | Invented | Missed |
|---|---|---|---|
| The likeliest start before each making | not counted | 186 | 0 |
| The start that the voted pointer names | 36650 of 36652 | 2 | 0 |

The report on each backport names the functions that the fix touched and
no other, with symbols, stripped, and with no section headers. Read as a
raw image, tinyxml2 by clang at `-O3` for big-endian n64 reports one more
function, and zlib by GCC at `-O2` for big-endian n32 two more
(`KNOWN_EXTRAS` in `tests/backports.rs`).

The high IL first ran another way than the IL in 20 of the 1844 functions
of the C and C++ backports for big-endian n64 by GCC at `-O2`, and in 26 of
those for n32. No MIPS32 function did. By clang at `-O2`, 59 of 1758
differed for big-endian n32. Each came from one of five causes, and none is
left in the MIPS64 builds at `-O1`, `-O2`, `-O3` or `-Os`:

- A store of the stack pointer was left out as the link of a PowerPC
  frame. A buffer opens the frame of n64 code, so its address is `sp`.
- A call folded into a branch, past a load in the delay slot.
- `(1 << 32) - 1` showed as `-0x1`.
- The check itself read a 64-bit place on the stack at 32 bits, which in
  big-endian memory is its upper half, and gave an argument of a call the
  width of the place that the result goes to.
- The check started the stack of n32 code above 4 GB, where an
  `addiu` of `sp` cuts the address to a word. An n32 process has its stack
  below 2 GB, and the check now starts there.

### Two instruction sets in one image

A stripped library names the instruction set of what it exports alone, and
a raw image of nothing, so `hereticus_recovery::sets` tells it from the
code. Each word of 4 bytes gets a weight: the logarithm of how many times as
often T32 code holds such a word as A32 code does. It was counted on zlib,
Lua and tinyxml2 by clang and GCC, over 1,828,021 words of A32 and 616,064 of
T32. A two-state Viterbi pass cuts the words into runs with the best sum, at
a price for each cut, and each cut then moves to where a function ends. The
MIPS table is indexed by the top six bits.

| Reading, builds before each fix | Functions | Exact, one set | Exact, two sets | Missed, one set | Missed, two sets |
|---|---|---|---|---|---|
| Stripped | 5,621 | 4,185 | 5,610 | 1,101 | 0 |
| Raw, `--arch arm32`, no tinyxml2 | 3,943 | 1,678 | 3,892 | 2,129 | 17 |
| Raw, `--arch thumb2` | 5,621 | 3,589 | 5,565 | 1,699 | 17 |

"Exact" is a function with the right start, end and set. tinyxml2 is
Thumb-2 throughout in these builds, so it is not read as A32.
`tests/mixed_sets.rs` locks the counts over the builds on both sides of
each fix.

An OpenWrt user space in MIPS16e mixes the sets too: the startup code of
each program is MIPS32. The `ubusd` pair of CVE-2025-62526 for the big-endian
Malta board matched 123 functions, 105 of them unchanged, with all of it
read as MIPS16e. It matches 126 now, 109 unchanged, and reports one changed
function fewer.

**Data looks like T32.** Text, compressed data and tables of random words do,
so an image is cut only on a sign that it holds two sets. The first try took
a window of code with frames right after returns as one, and the 8 KB of CRC
tables in zlib 1.2.11 passed. The calls tell better. Of the calls in the T32
runs of the mixed builds of zlib and Lua, 90% to 97% lead to a frame
or a PLT stub. In the CRC tables of zlib 1.2.11 to 1.2.13, 1 to 5 words read
as calls and none leads to either.

**A distance reads as a pointer.** Bit 0 of a word marks a pointer to a T32
function, and a library loads near address 0, so the distance `0xab89` in an
A32 pool looked like one. The scan of each set decodes its own runs alone,
so it now gets the pool words of all the runs that code adds to `pc`.

**What is left.** An A32 function of three instructions between two runs of
T32 costs more in cuts than its words gain, and joins its neighbour. A cut
before a function that makes no frame, as `gzwrite`, can fall 2 to 8 bytes
off in a raw image. GNU `ld` writes 16 bytes for a stub from T32 to A32, and
the scan ends it before its last word, the distance. The rest are errors that
a raw image of one set has too, as a function that joins the one before it.

### The lifts of the last instructions, against an emulator

Measured on 2026-12-25. Of the 3.5 million IL lines of the backports at
-O2, 20961 held an instruction as the decoder prints it, with the words
that no decoder reads left out. After the lifts of the x87, SSE, VMX and
VSX instructions, the moves of the PowerPC condition register, the MIPS
conditional moves and unaligned words, and `adr`, 1636 do. Most of these
are NEON. The functions whose high IL computes what the IL computes:

| Level | Agree, before | Agree, after | Differ, before and after |
|---|---|---|---|
| -O1 | 19568 | 20254 | 0 |
| -O2 | 42076 | 42936 | 2 |
| -O3 | 19324 | 19922 | 0 |
| -Os | 47407 | 48095 | 0 |

A program outside this repository ran instructions of these builds in
Unicorn, up to 25 encodings of each mnemonic with 48 random states each,
and compared the registers, the flags and the memory with what the
evaluator of the IL gives:

- The x86 `cmovCC`, `setCC`, `mul`, `imul` and `bswap`, the PowerPC
  `mfcr`, `mtcrf` and `crclr`, and the MIPS `movn` and `movz` agreed on
  every encoding. The x86 `div` was not compared, because random operands
  overflow the quotient.
- The evaluator has no bits of the condition register and no carry as
  values, so a second reader took the printed text of `addze`, `addme`,
  `subfze`, `subfme` and the eight operations on condition bits: 108 of
  108 encodings agreed.
- The pairs of `lwl` and `lwr`, and of `swl` and `swr`, agreed on 84 of 84
  cases in each byte order, with either half first.
- The x87 lines agreed on 335 encodings: the value, `top`, the flags and
  the stored bytes. The other 12 that have a line are functions as `fsin`
  and constants as `fldpi`, whose values were not compared.
- For SSE, the check compared which `xmm` registers the instruction reads
  with those that its line names, and the value of `&`, `|` and `^`: 246
  of 250 encodings agreed. The other 4 read a register against itself,
  where the result does not depend on it.

Unicorn ran no 64-bit PowerPC code, and the check left out VMX and VSX.
Their lines are checked against the encodings of `llvm-mc` only.


### The time of the high IL of a kernel

The high IL of the longest function of the OpenWrt kernel 22.03.2 for
ARMv7, 1,234,608 bytes and 308,652 lines, took 13,681 million instructions
of the processor in `hil_statements_in`. It now takes 9,706 million, 29%
fewer, and the text of all 250,891 functions compared stays the same. These
are the backports of every build, two OpenWrt kernels, `libmbedcrypto` of
OpenWrt for four architectures and four libraries of Ubuntu for three.
The count comes from `perf_event_open` around the one call, because the
machine ran other work. `examples/hil_time.rs` times the same call.

| Change | Million instructions |
| --- | ---: |
| Before | 13,681 |
| Registers, roles and places with a type | 14,122 |
| One lift for the IL and the high IL, and shared compares | 12,804 |
| No text to see how a line reads, and idioms read once | 9,706 |

The types alone cost 3%: each lift looks up the names that the decoder
prints. The largest gain is the check that a line of the IL reads as the
decoder prints the instruction, which made both texts for every line. Only
a line with no ` = `, no `goto` and no `if (` can read so.

### The function table of Go

The scan read a stripped Go program from its code alone, although the
runtime keeps a list of its functions in `.gopclntab`. In
`containerd-shim-runc-v2` of Arch Linux, built by Go 1.27.2, it missed 94 of
9,645 functions and started 131 inside others. It now reads the list.

`strip` ran on a copy of each x86-64 build below, and the symbols of the
original give the answer. The marks `go:textfipsstart` and `go:textfipsend`
hold no code and are left out.

| Build | Functions | Missed, before | Inside others, before | Both, after |
|---|---:|---:|---:|---:|
| `containerd-shim-runc-v2` | 9645 | 94 | 131 | 0 |
| Go 1.27 | 6605 | 38 | 81 | 0 |
| Go 1.27, position-independent | 6605 | 28 | 544 | 0 |
| Go 1.27, cgo | 2721 | 7 | 35 | 0 |
| Go 1.27, cgo shared library | 2724 | 4 | 352 | 0 |
| Go 1.25 | 6052 | 2 | 82 | 0 |
| Go 1.25, position-independent | 6052 | 2 | 489 | 0 |
| Go 1.25, cgo | 2249 | 1 | 47 | 0 |

- garble changes the magic number of the table and nothing else that the
  reader uses, so the reader checks the layout of the header instead.
- The table holds offsets from the start of the Go code. Go 1.25 stores that
  address in the header. Go 1.27 stores it only in the section `.go.module`.
  With cgo it is not the start of `.text`, because the C linker puts its own
  code first.
- On the garbled builds for x86-64 and i386, fewer pairs are right than
  before, because pieces of one function that paired with each other were
  counted as right.
- Tables of Go 1.17 and earlier have another layout, and Windows programs have
  no section for the table. The scan still reads the code of those alone. The
  Mach-O build tried gave the same number of functions before and after.
