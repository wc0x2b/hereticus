//! The jumps of a column of a diff, drawn as lines in a gutter at the left
//! of the code, as `radare2` and Binary Ninja draw them.
//!
//! Each jump takes a lane: a column of the gutter that it holds from its
//! line to its target. An outer jump takes a lane left of the jumps inside
//! it, so a loop in a loop reads from the outside in.
//!
//! A gutter has [`FEWEST_LANES`] lanes, or as many as the jumps of a change
//! need to all pass one row, up to [`MOST_LANES`]: a large fix, as of
//! CVE-2026-28825 in `smbfs`, adds more branches than four lanes hold.
//! Where more jumps pass a row than there are lanes, the jumps of a change
//! and then the shortest are drawn, as the code must stay in sight.
//!
//! A jump takes the color of its line, so a jump that a change adds or
//! removes stands out from the jumps both sides hold.

use super::rows::{Half, Side};

/// How many jumps can pass one row of any gutter.
pub const FEWEST_LANES: usize = 4;

/// How many jumps can pass one row at most, where a change has many.
pub const MOST_LANES: usize = 8;

/// What one cell of the gutter shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Glyph {
    #[default]
    Blank,
    /// A jump passes the row.
    Vertical,
    /// A jump goes to or from its lane on this row.
    Horizontal,
    /// One jump passes the row where another goes to or from its lane.
    Cross,
    /// The first row of a jump, at its lane.
    Top,
    /// The last row of a jump, at its lane.
    Bottom,
    /// The first row of a jump, where another goes across it.
    TopCrossed,
    /// The last row of a jump, where another goes across it.
    BottomCrossed,
    /// The line the jump leaves from.
    Source,
    /// The line the jump goes to.
    Target,
}

impl Glyph {
    pub fn symbol(self) -> char {
        match self {
            Self::Blank => ' ',
            Self::Vertical => '│',
            Self::Horizontal => '─',
            Self::Cross => '┼',
            Self::Top => '┌',
            Self::Bottom => '└',
            Self::TopCrossed => '┬',
            Self::BottomCrossed => '┴',
            Self::Source => '<',
            Self::Target => '>',
        }
    }

    /// The glyph where a line across the row meets this one.
    fn crossed(self) -> Self {
        match self {
            Self::Vertical | Self::Cross => Self::Cross,
            Self::Top | Self::TopCrossed => Self::TopCrossed,
            Self::Bottom | Self::BottomCrossed => Self::BottomCrossed,
            Self::Blank | Self::Horizontal | Self::Source | Self::Target => Self::Horizontal,
        }
    }
}

/// The color a jump takes from its line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tint {
    /// A line both sides hold.
    #[default]
    Same,
    Removed,
    Added,
    Changed,
}

/// One cell of the gutter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    pub glyph: Glyph,
    pub tint: Tint,
}

/// The gutter of a column of halves, row by row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gutter {
    /// How many jumps can pass one row.
    lanes: usize,
    /// The cells of each row: one for each lane, then one for the head of
    /// the arrow.
    cells: Vec<Cell>,
    /// The cells of a row past the last.
    blank: Vec<Cell>,
}

impl Gutter {
    /// How many columns each row takes.
    pub fn width(&self) -> usize {
        self.lanes + 1
    }

    /// The cells of row `row`, blank past the last row.
    pub fn row(&self, row: usize) -> &[Cell] {
        let start = row * self.width();
        self.cells.get(start..start + self.width()).unwrap_or(&self.blank)
    }

    /// The head of the arrow on row `row`: where a jump leaves or arrives.
    #[cfg(test)]
    pub fn head(&self, row: usize) -> Cell {
        self.row(row)[self.lanes]
    }

    /// The gutter of the jumps of `halves`, which are one column of a diff
    /// from its top.
    pub fn of(halves: &[Half<'_>]) -> Self {
        let jumps = jumps_of(halves);
        let lanes = lanes_for_changes(&jumps, halves.len());
        let width = lanes + 1;
        let mut gutter = Self {
            lanes,
            cells: vec![Cell::default(); halves.len() * width],
            blank: vec![Cell::default(); width],
        };
        let mut placed = lanes_of(chosen(jumps, halves.len(), lanes), lanes);
        // A change draws over the jumps both sides hold.
        placed.sort_by_key(|(jump, _)| jump.tint != Tint::Same);
        for (jump, lane) in placed {
            gutter.draw(jump, lane);
        }
        gutter
    }

    fn draw(&mut self, jump: Jump, lane: usize) {
        let tint = jump.tint;
        let width = self.width();
        for row in jump.top() + 1..jump.bottom() {
            let cell = &mut self.cells[row * width + lane];
            let glyph = match cell.glyph {
                Glyph::Horizontal | Glyph::Cross => Glyph::Cross,
                Glyph::Blank
                | Glyph::Vertical
                | Glyph::Top
                | Glyph::Bottom
                | Glyph::TopCrossed
                | Glyph::BottomCrossed
                | Glyph::Source
                | Glyph::Target => Glyph::Vertical,
            };
            *cell = Cell { glyph, tint };
        }
        for (row, corner) in [(jump.top(), Glyph::Top), (jump.bottom(), Glyph::Bottom)] {
            let lanes = self.lanes;
            let cells = &mut self.cells[row * width..(row + 1) * width];
            let corner = match cells[lane].glyph {
                Glyph::Horizontal | Glyph::Cross => match corner {
                    Glyph::Top => Glyph::TopCrossed,
                    Glyph::Blank
                    | Glyph::Vertical
                    | Glyph::Horizontal
                    | Glyph::Cross
                    | Glyph::Bottom
                    | Glyph::TopCrossed
                    | Glyph::BottomCrossed
                    | Glyph::Source
                    | Glyph::Target => Glyph::BottomCrossed,
                },
                Glyph::Blank
                | Glyph::Vertical
                | Glyph::Top
                | Glyph::Bottom
                | Glyph::TopCrossed
                | Glyph::BottomCrossed
                | Glyph::Source
                | Glyph::Target => corner,
            };
            cells[lane] = Cell { glyph: corner, tint };
            for cell in &mut cells[lane + 1..lanes] {
                *cell = Cell { glyph: cell.glyph.crossed(), tint };
            }
            // A line that one jump leaves and another comes to shows the
            // jump it makes.
            let head = if row == jump.from { Glyph::Source } else { Glyph::Target };
            if cells[lanes].glyph != Glyph::Source {
                cells[lanes] = Cell { glyph: head, tint };
            }
        }
    }
}

/// How many lanes the jumps of a change among `jumps` need, so that each
/// is drawn: the most of them that pass one of the `rows`, from
/// [`FEWEST_LANES`] to [`MOST_LANES`].
fn lanes_for_changes(jumps: &[Jump], rows: usize) -> usize {
    let mut load = Load::new(rows);
    for jump in jumps.iter().filter(|jump| jump.tint != Tint::Same) {
        load.add(jump.top()..jump.bottom() + 1);
    }
    load.most(0..rows).clamp(FEWEST_LANES, MOST_LANES)
}

/// The jumps of `jumps` to draw, where no row of the `rows` may hold more
/// than `lanes`: first each jump of a change, as the reader looks for
/// those, then the shortest. A short jump shows the shape of the code
/// around it, and a long one, as from the top of a function to its end,
/// passes many rows that it says nothing of.
fn chosen(mut jumps: Vec<Jump>, rows: usize, lanes: usize) -> Vec<Jump> {
    jumps.sort_by_key(|jump| (jump.tint == Tint::Same, jump.bottom() - jump.top()));
    let mut load = Load::new(rows);
    jumps
        .into_iter()
        .filter(|jump| {
            let span = jump.top()..jump.bottom() + 1;
            let fits = load.most(span.clone()) < lanes;
            if fits {
                load.add(span);
            }
            fits
        })
        .collect()
}

/// A lane for each of `jumps`, which no row holds more than `lanes` of.
/// The jump that starts first takes the free lane at the left, so an outer
/// jump sits left of the jumps inside it.
fn lanes_of(mut jumps: Vec<Jump>, lanes: usize) -> Vec<(Jump, usize)> {
    jumps.sort_by_key(|jump| (jump.top(), core::cmp::Reverse(jump.bottom())));
    // The last row each lane holds.
    let mut held: Vec<Option<usize>> = vec![None; lanes];
    jumps
        .into_iter()
        .filter_map(|jump| {
            let lane = held.iter().position(|last| last.is_none_or(|last| last < jump.top()))?;
            held[lane] = Some(jump.bottom());
            Some((jump, lane))
        })
        .collect()
}

/// How many chosen jumps pass each row, in a tree of ranges: an add to a
/// range of rows, and the most of a range, each take a time that grows as
/// the log of the count of rows. A function of a kernel shows many thousand
/// rows.
struct Load {
    /// How many leaves the tree has: a power of two, at least one.
    leaves: usize,
    /// The most jumps a row under each node holds, from the adds to the
    /// node and below. Node 1 is the root, and node `n` has `2n` and
    /// `2n + 1` below it.
    most: Vec<usize>,
    /// The jumps added to the whole range of each node.
    added: Vec<usize>,
}

impl Load {
    fn new(rows: usize) -> Self {
        let leaves = rows.next_power_of_two();
        Self { leaves, most: vec![0; 2 * leaves], added: vec![0; 2 * leaves] }
    }

    fn add(&mut self, rows: core::ops::Range<usize>) {
        self.add_under(1, 0..self.leaves, &rows);
    }

    fn add_under(
        &mut self,
        node: usize,
        covers: core::ops::Range<usize>,
        rows: &core::ops::Range<usize>,
    ) {
        if covers.end <= rows.start || rows.end <= covers.start {
            return;
        }
        if rows.start <= covers.start && covers.end <= rows.end {
            self.added[node] += 1;
            self.most[node] += 1;
            return;
        }
        let middle = covers.start + covers.len() / 2;
        self.add_under(2 * node, covers.start..middle, rows);
        self.add_under(2 * node + 1, middle..covers.end, rows);
        self.most[node] = self.added[node] + self.most[2 * node].max(self.most[2 * node + 1]);
    }

    fn most(&self, rows: core::ops::Range<usize>) -> usize {
        self.most_under(1, 0..self.leaves, &rows)
    }

    fn most_under(
        &self,
        node: usize,
        covers: core::ops::Range<usize>,
        rows: &core::ops::Range<usize>,
    ) -> usize {
        if covers.end <= rows.start || rows.end <= covers.start {
            return 0;
        }
        if rows.start <= covers.start && covers.end <= rows.end {
            return self.most[node];
        }
        let middle = covers.start + covers.len() / 2;
        let below = self.most_under(2 * node, covers.start..middle, rows).max(self.most_under(
            2 * node + 1,
            middle..covers.end,
            rows,
        ));
        self.added[node] + below
    }
}

/// A jump from one row of a column to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Jump {
    from: usize,
    to: usize,
    tint: Tint,
}

impl Jump {
    fn top(self) -> usize {
        self.from.min(self.to)
    }

    fn bottom(self) -> usize {
        self.from.max(self.to)
    }
}

/// The jumps of `halves` from row to row, of each side they show.
///
/// A row of one column shows one side, or both where a unified diff shows
/// a line both sides hold. A jump goes to the first row of its side at or
/// after its target, as the IL view shows some instructions in the line of
/// another. A jump both sides hold on one row is one jump.
fn jumps_of(halves: &[Half<'_>]) -> Vec<Jump> {
    let mut jumps = Vec::new();
    for side in 0..2 {
        // The address of each row that shows this side, by address: the
        // high IL shows a delay slot before its call.
        let mut rows: Vec<(u64, usize)> = halves
            .iter()
            .enumerate()
            .filter_map(|(row, half)| Some((half.places[side]?.address, row)))
            .collect();
        rows.sort_unstable();
        for (row, half) in halves.iter().enumerate() {
            let Some(target) = half.places[side].and_then(|place| place.jump) else { continue };
            let at = rows.partition_point(|&(address, _)| address < target);
            let Some(&(_, to)) = rows.get(at) else { continue };
            if to != row {
                jumps.push(Jump { from: row, to, tint: tint_of(half.side) });
            }
        }
    }
    jumps.sort_by_key(|jump| (jump.from, jump.to));
    jumps.dedup_by_key(|jump| (jump.from, jump.to));
    jumps
}

fn tint_of(side: Side<'_>) -> Tint {
    match side {
        Side::Empty | Side::Same(_) => Tint::Same,
        Side::Removed(_) => Tint::Removed,
        Side::Added(_) => Tint::Added,
        Side::Changed(_) => Tint::Changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus::matching::LinePlace;

    /// A line both sides hold at `address`, of the later side, that jumps
    /// to `jump`.
    fn line(address: u64, jump: Option<u64>) -> Half<'static> {
        Half::shown(Side::Same("x"), [None, Some(LinePlace { address, depth: 0, jump })])
    }

    /// The gutter of `halves` as text, a row for each line.
    fn drawn(halves: &[Half<'_>]) -> Vec<String> {
        let gutter = Gutter::of(halves);
        (0..halves.len())
            .map(|row| gutter.row(row).iter().map(|cell| cell.glyph.symbol()).collect())
            .collect()
    }

    #[test]
    fn a_jump_forward_goes_from_its_line_to_its_target() {
        let halves = [line(0, Some(8)), line(4, None), line(8, None), line(12, None)];
        assert_eq!(drawn(&halves), ["┌───<", "│    ", "└───>", "     "]);
    }

    #[test]
    fn a_jump_back_points_up_to_its_target() {
        let halves = [line(0, None), line(4, None), line(8, Some(0))];
        assert_eq!(drawn(&halves), ["┌───>", "│    ", "└───<"]);
    }

    #[test]
    fn an_outer_jump_takes_the_lane_at_the_left() {
        let halves = [
            line(0, Some(16)), // outer
            line(4, None),
            line(8, Some(4)), // inner loop
            line(12, None),
            line(16, None),
        ];
        assert_eq!(drawn(&halves), ["┌───<", "│┌──>", "│└──<", "│    ", "└───>"]);
    }

    #[test]
    fn a_jump_that_crosses_a_lane_draws_a_cross() {
        let halves = [line(0, Some(8)), line(4, Some(12)), line(8, None), line(12, None)];
        assert_eq!(drawn(&halves), ["┌───<", "│┌──<", "└┼──>", " └──>"]);
    }

    /// A jump that ends on the row where the next starts goes across its
    /// corner, in either order of drawing.
    #[test]
    fn a_jump_across_a_corner_keeps_the_corner() {
        let halves = [line(0, Some(8)), line(4, None), line(8, Some(12)), line(12, None)];
        assert_eq!(drawn(&halves), ["┌───<", "│    ", "└┬──<", " └──>"]);
        let back = [line(0, None), line(4, Some(0)), line(8, Some(4))];
        assert_eq!(drawn(&back), ["┌───>", "└┬──<", " └──<"]);
    }

    #[test]
    fn a_jump_with_no_row_at_its_target_is_not_drawn() {
        let halves = [line(0, Some(0x100)), line(4, Some(4)), line(8, None)];
        assert!(drawn(&halves).iter().all(|row| row.trim().is_empty()));
        assert!(drawn(&[]).is_empty());
    }

    /// The IL view shows the making of the global pointer as one line, so
    /// a jump into it goes to the next line shown.
    #[test]
    fn a_jump_into_a_folded_line_goes_to_the_next_line() {
        let halves = [line(0, Some(6)), line(4, None), line(8, None)];
        assert_eq!(drawn(&halves), ["┌───<", "│    ", "└───>"]);
    }

    #[test]
    fn more_jumps_than_lanes_drop_the_longest() {
        let halves: Vec<Half<'_>> = (0..12)
            .map(|index| {
                let jump = (index < 6).then(|| 4 * (11 - index));
                line(4 * index, jump)
            })
            .collect();
        let gutter = Gutter::of(&halves);
        let lanes_used =
            (0..FEWEST_LANES).filter(|&lane| gutter.row(5)[lane].glyph != Glyph::Blank);
        assert_eq!(lanes_used.count(), FEWEST_LANES);
        assert_eq!(gutter.head(0).glyph, Glyph::Blank, "the longest jump has no lane");
        assert_eq!(gutter.head(1).glyph, Glyph::Blank, "nor the next");
        assert_eq!(gutter.head(5).glyph, Glyph::Source, "the shortest has one");
    }

    /// The fix of CVE-2026-28825 in `ubusd` adds a branch inside jumps that
    /// pass the whole function: the branch of the change takes a lane.
    #[test]
    fn a_jump_of_a_change_takes_a_lane_before_the_rest() {
        let place = |address, jump| Some(LinePlace { address, depth: 0, jump });
        let mut halves: Vec<Half<'_>> = (0..16)
            .map(|index| {
                let jump = (index < FEWEST_LANES as u64).then(|| 4 * (15 - index));
                Half::shown(Side::Same("x"), [None, place(4 * index, jump)])
            })
            .collect();
        halves[9] = Half::shown(Side::Added("fix"), [None, place(4 * 9, Some(4 * 7))]);
        let gutter = Gutter::of(&halves);
        assert_eq!(gutter.head(9), Cell { glyph: Glyph::Source, tint: Tint::Added });
        assert_eq!(gutter.head(7), Cell { glyph: Glyph::Target, tint: Tint::Added });
    }

    /// A fix that adds more branches than four lanes hold widens the
    /// gutter, so each branch of the change is drawn, up to the most lanes.
    #[test]
    fn the_jumps_of_a_change_widen_the_gutter() {
        let place = |address, jump| Some(LinePlace { address, depth: 0, jump });
        // Jumps from row `index` to row `19 - index`, all nested.
        let nested = |count: u64| -> Vec<Half<'static>> {
            (0..20)
                .map(|index| {
                    let jump = (index < count).then(|| 4 * (19 - index));
                    Half::shown(Side::Added("x"), [None, place(4 * index, jump)])
                })
                .collect()
        };
        assert_eq!(Gutter::of(&nested(2)).width(), FEWEST_LANES + 1);
        let six = Gutter::of(&nested(6));
        assert_eq!(six.width(), 7);
        assert!((0..6).all(|row| six.head(row).glyph == Glyph::Source), "each is drawn");
        assert_eq!(Gutter::of(&nested(10)).width(), MOST_LANES + 1);
        assert_eq!(Gutter::of(&[]).width(), FEWEST_LANES + 1);
    }

    #[test]
    fn the_load_of_a_range_is_its_most_loaded_row() {
        let mut load = Load::new(10);
        load.add(2..5);
        load.add(4..8);
        assert_eq!(load.most(0..10), 2);
        assert_eq!(load.most(0..4), 1);
        assert_eq!(load.most(5..8), 1);
        assert_eq!(load.most(8..10), 0);
        assert_eq!(Load::new(0).most(0..1), 0);
    }

    #[test]
    fn any_load_counts_as_each_row_does() {
        bolero::check!().with_type::<Vec<(u8, u8)>>().for_each(|spans| {
            let rows = 40;
            let mut load = Load::new(rows);
            let mut model = vec![0_usize; rows];
            for &(start, length) in spans {
                let start = usize::from(start) % rows;
                let end = (start + usize::from(length) % 8).min(rows);
                load.add(start..end);
                model[start..end].iter_mut().for_each(|count| *count += 1);
                for query in 0..rows {
                    let range = query..(query + 5).min(rows);
                    let most = model[range.clone()].iter().copied().max().unwrap_or(0);
                    assert_eq!(load.most(range), most);
                }
            }
        });
    }

    #[test]
    fn a_jump_takes_the_color_of_its_line_and_draws_over_the_rest() {
        let place = |address, jump| Some(LinePlace { address, depth: 0, jump });
        let halves = [
            Half::shown(Side::Same("a"), [None, place(0, Some(8))]),
            Half::shown(Side::Added("b"), [None, place(4, Some(8))]),
            Half::shown(Side::Same("c"), [None, place(8, None)]),
        ];
        let gutter = Gutter::of(&halves);
        assert_eq!(gutter.row(0)[0].tint, Tint::Same);
        assert_eq!(gutter.head(1).tint, Tint::Added);
        assert_eq!(gutter.head(2).tint, Tint::Added, "the added jump draws last");
    }

    /// A unified diff shows a line both sides hold once: its jump on each
    /// side is one jump where both go to one row.
    #[test]
    fn a_jump_both_sides_hold_is_drawn_once() {
        let place = |address, jump| Some(LinePlace { address, depth: 0, jump });
        let halves = [
            Half::shown(Side::Same("a"), [place(0x100, Some(0x108)), place(0, Some(8))]),
            Half::shown(Side::Removed("b"), [place(0x104, None), None]),
            Half::shown(Side::Same("c"), [place(0x108, None), place(8, None)]),
        ];
        assert_eq!(jumps_of(&halves).len(), 1);
        assert_eq!(drawn(&halves), ["┌───<", "│    ", "└───>"]);
    }

    #[test]
    fn any_jumps_draw_inside_the_gutter() {
        bolero::check!().with_type::<Vec<Option<u8>>>().for_each(|targets| {
            let halves: Vec<Half<'_>> = (0..)
                .zip(targets)
                .map(|(index, target)| line(4 * index, target.map(|to| 4 * u64::from(to))))
                .collect();
            let gutter = Gutter::of(&halves);
            let heads =
                (0..halves.len()).filter(|&row| gutter.head(row).glyph != Glyph::Blank).count();
            assert!(heads <= halves.len());
            for row in 0..halves.len() {
                let cells = gutter.row(row);
                // A head shows where a lane turns toward the code.
                let turns = cells[..cells.len() - 1].iter().any(|cell| {
                    matches!(
                        cell.glyph,
                        Glyph::Top | Glyph::Bottom | Glyph::TopCrossed | Glyph::BottomCrossed
                    )
                });
                assert_eq!(turns, gutter.head(row).glyph != Glyph::Blank, "row {row}: {cells:?}");
            }
            assert!(gutter.row(halves.len()).iter().all(|cell| *cell == Cell::default()));
            assert!((FEWEST_LANES + 1..=MOST_LANES + 1).contains(&gutter.width()));
        });
    }
}
