//! Draw the browser: a title with tabs, the pane of the screen, and a
//! status bar, as `heretek` lays them out.

use hereticus::matching::{Changed, Edits};
use ratatui::Frame;
use ratatui::layout::{Constraint, Flex, Layout as Split, Rect};
use ratatui::style::{Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Table, TableState, Tabs,
};

use super::columns::{self, Column, fit};
use super::flows;
use super::rows::{Half, Side, side_by_side, unified};
use super::theme::{
    ADDED, BLUE, DARK_GRAY, EDITED, Focus, GRAY, GRAY_FG, GREEN, ORANGE, PURPLE, REMOVED, YELLOW,
    pane_block, tone_of,
};
use super::{App, Changes, Entry, Layout, Order, Overlay, Prompt, Purpose, Scope, Screen, fuzzy};
use crate::marks::MARK_SIGN;
use crate::{
    DataRegions, Retouched, describe, describe_confidence, describe_kinds, name_of, name_of_kind,
    name_of_view, unmatched_word,
};
use unicode_width::UnicodeWidthStr;

/// The blank columns between two columns of the table of functions.
const COLUMN_GAP: u16 = 2;

/// Marks the selected row of the table, before its name.
const SELECTED_SIGN: &str = "▶ ";

/// The keys of each pane, at the right of its frame.
const TABLE_HINTS: &str = "⏎ open  s/S sort  t touched  f feature  / filter  m mark  w save";
const FILTER_HINTS: &str = "⏎ keep  esc clear";
const PAIR_HINTS: &str = "]/[ change  v asm/il/hil  l layout  n/p next/prev  m mark  esc back";

/// Parts the path of the earlier binary from that of the later one.
const PATH_ARROW: &str = " → ";

impl App<'_> {
    pub(super) fn draw(&mut self, frame: &mut Frame<'_>) {
        let filter_height = if matches!(self.screen, Screen::Filter) { 3 } else { 0 };
        let [title, body, filter, status] = Split::vertical([
            Constraint::Length(2),
            Constraint::Fill(1),
            Constraint::Length(filter_height),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        self.draw_title(frame, title);
        match self.screen {
            Screen::Table | Screen::Filter => self.draw_table(frame, body),
            Screen::Pair(_) => self.draw_pair(frame, body),
        }
        if matches!(self.screen, Screen::Filter) {
            self.draw_filter(frame, filter);
        }
        self.draw_status(frame, status);
        match self.overlay {
            Overlay::None => {}
            Overlay::Help => draw_help(frame),
            Overlay::Quit => draw_quit(frame, self.changes),
        }
        if let Some(prompt) = &self.prompt {
            self.draw_prompt(frame, prompt);
        }
    }

    /// The box a path or a label is typed in, with the cursor at its end.
    fn draw_prompt(&self, frame: &mut Frame<'_>, prompt: &Prompt) {
        let title = match prompt.purpose {
            Purpose::Save => "Save the project to".to_string(),
            Purpose::Label(index) => format!("Label of {}", self.entries[index].label),
        };
        let area = popup_area(frame.area(), 72, 3);
        let block = Block::bordered()
            .border_style(Style::new().fg(ORANGE))
            .title(Span::styled(title, Style::new().fg(YELLOW).bold()))
            .title_bottom(
                Line::styled("⏎ keep  esc cancel", Style::new().fg(GRAY_FG)).right_aligned(),
            );
        frame.render_widget(Clear, area);
        draw_text_box(frame, area, block, &prompt.text);
    }

    /// The name and version over the tabs of the two screens, with the two
    /// files at the right.
    fn draw_title(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let [name, tabs] =
            Split::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
        let heading = Line::from(vec![
            Span::raw(" "),
            env!("CARGO_BIN_NAME").bold(),
            Span::styled(concat!(" v", env!("CARGO_PKG_VERSION"), " "), Style::new().fg(GRAY_FG)),
        ])
        .centered();
        let rule = Block::new().borders(Borders::TOP).border_style(Style::new().fg(GRAY));
        frame.render_widget(rule.title_top(heading), name);

        let selected = match self.screen {
            Screen::Table | Screen::Filter => 0,
            Screen::Pair(_) => 1,
        };
        let tabs_widget = Tabs::new(["Functions", "Diff"])
            .highlight_style(Style::new().fg(GREEN).bold())
            .select(selected)
            .divider("|".fg(GRAY_FG));
        frame.render_widget(tabs_widget, tabs);
        // `Tabs` pads each title by one column, and a divider parts them.
        let mut x = tabs.x;
        for (region, title) in self.regions.tabs.iter_mut().zip(["Functions", "Diff"]) {
            let width = title.chars().count() as u16;
            *region = Rect { x: x.saturating_add(1), width, height: 1, ..tabs }.intersection(tabs);
            x = x.saturating_add(width + 3);
        }
        // The paths take the room the tabs leave, past one blank column.
        let room = usize::from(tabs.right().saturating_sub(x.saturating_add(1)));
        let [before, after] =
            self.source.inputs.each_ref().map(|input| input.path.display().to_string());
        let [before, after] = fit_paths([&before, &after], room);
        let files = Line::from(vec![
            Span::styled(before, Style::new().fg(GRAY_FG)),
            Span::styled(PATH_ARROW, Style::new().fg(GRAY)),
            Span::styled(after, Style::new().fg(GRAY_FG)),
            Span::raw(" "),
        ])
        .right_aligned();
        frame.render_widget(files, tabs);
    }

    fn draw_table(&mut self, frame: &mut Frame<'_>, area: Rect) {
        // The frame and the heading take a line each.
        self.page = usize::from(area.height.saturating_sub(2)).max(1);
        let (focus, hints) = match self.screen {
            Screen::Filter => (Focus::Inactive, FILTER_HINTS),
            Screen::Table | Screen::Pair(_) => (Focus::Active, TABLE_HINTS),
        };
        let context = (!self.filter.is_empty()).then(|| format!("filter: \"{}\"", self.filter));
        let block = pane_block("Functions", context, hints, focus);

        // The frame, the sign of the selected row and the gaps between
        // the columns take the rest.
        let gaps = (Column::ALL.len() as u16 - 1) * COLUMN_GAP;
        let available =
            area.width.saturating_sub(2 + Span::raw(SELECTED_SIGN).width() as u16 + gaps);
        let widths = columns::allocate(self.natural, available);
        let header = Row::new(
            Column::ALL.map(|column| fit(Line::from(column.heading()), widths[column as usize])),
        )
        .style(Style::new().fg(BLUE).bold());
        // Only the rows in sight are built: a kernel lists many thousand.
        let shown = usize::from(area.height.saturating_sub(2));
        let offset =
            visible_offset(self.table.offset(), self.table.selected(), shown, self.rows.len());
        *self.table.offset_mut() = offset;
        let rows: Vec<Row<'static>> = self.rows[offset..]
            .iter()
            .take(shown)
            .map(|&index| {
                let cells = self.cells(index);
                Row::new(Column::ALL.map(|column| {
                    let at = column as usize;
                    Cell::from(fit(cells[at].clone(), widths[at]))
                }))
            })
            .collect();
        let table = Table::new(rows, widths.map(Constraint::Length))
            .header(header)
            .block(block)
            .row_highlight_style(Style::new().fg(ORANGE).bold())
            .highlight_symbol(SELECTED_SIGN)
            .column_spacing(COLUMN_GAP);
        let selected = self.table.selected().map(|selected| selected - offset);
        frame.render_stateful_widget(
            table,
            area,
            &mut TableState::default().with_selected(selected),
        );
        // The frame and the heading take the first two lines.
        self.regions.list =
            Rect { y: area.y.saturating_add(2), height: area.height.saturating_sub(2), ..area };
        let position = self.table.selected().unwrap_or(0);
        draw_scrollbar(frame, area, self.rows.len(), position);
    }

    /// The cells of one row of the table, by [`Column::ALL`]. A function
    /// gone or new names its closest candidate where it has one, in the
    /// column of what a pair touched, and the function in its place, in the
    /// column of how a pair matched.
    pub(super) fn cells(&self, index: usize) -> [Line<'static>; Column::ALL.len()] {
        let labeled = &self.entries[index];
        let mut name = highlighted(&labeled.label, &self.filter);
        if let Some(label) = self.marks.get(&index) {
            let style = Style::new().fg(YELLOW).bold();
            name.spans.insert(0, Span::styled(MARK_SIGN, style));
            if !label.is_empty() {
                name.spans.push(Span::raw("  "));
                name.spans.extend(highlighted(&format!("[{label}]"), &self.filter).spans);
            }
        }
        let rank = Line::styled(self.rank_text(index), Style::new().fg(GRAY_FG)).right_aligned();
        let (word, color, closest_in) = match labeled.entry {
            Entry::Pair(index) => {
                let pair = &self.diff.matched[index];
                return [
                    rank,
                    name,
                    Line::styled(describe(pair.changed), Style::new().fg(tone_of(pair.changed))),
                    Line::from(format!("{:.2}", pair.score)).right_aligned(),
                    edits_line(pair.edits),
                    Line::styled(
                        describe_kinds(pair.kinds, pair.changed),
                        Style::new().fg(GRAY_FG),
                    ),
                    Line::styled(describe_confidence(pair.confidence), Style::new().fg(PURPLE)),
                ];
            }
            Entry::Gone { contents, .. } => (unmatched_word("gone", contents), REMOVED, self.after),
            Entry::New { contents, .. } => (unmatched_word("new", contents), ADDED, self.before),
        };
        let (score, note) = match self.closest(labeled.entry) {
            Some((best, score)) => {
                (format!("{score:.2}"), format!("closest {}", name_of(closest_in, best)))
            }
            None => (String::new(), "-".to_string()),
        };
        let place = match self.in_place(labeled.entry) {
            Some(place) => format!("same place as {}", name_of(closest_in, place)),
            None => "-".to_string(),
        };
        [
            rank,
            name,
            Line::styled(word, Style::new().fg(color)),
            Line::styled(score, Style::new().fg(GRAY_FG)).right_aligned(),
            Line::styled("-", Style::new().fg(GRAY_FG)),
            Line::styled(note, Style::new().fg(GRAY_FG)),
            Line::styled(place, Style::new().fg(GRAY_FG)),
        ]
    }

    /// The box the filter is typed in, with the cursor at its end.
    fn draw_filter(&self, frame: &mut Frame<'_>, area: Rect) {
        let block = Block::bordered()
            .border_style(Style::new().fg(ORANGE))
            .title(Span::styled("Filter", Style::new().fg(YELLOW).bold()));
        draw_text_box(frame, area, block, &self.filter);
    }

    fn draw_pair(&mut self, frame: &mut Frame<'_>, area: Rect) {
        // The frame takes a line.
        self.page = usize::from(area.height.saturating_sub(1)).max(1);
        let Screen::Pair(opened) = &self.screen else { return };
        let Some(index) = self.selected_entry() else { return };
        let scroll = opened.scroll;
        let label = &self.entries[index].label;
        let view = name_of_view(self.view);
        let (at, changes) = self.change_position();
        let position = match changes {
            0 => "no change".to_string(),
            changes => format!("change {at} of {changes}"),
        };
        let context = Some(match &opened.against {
            Some(against) => format!("{label}  against {against}  {view}  {position}"),
            None => format!("{label}  {view}  {position}"),
        });
        let block = pane_block("Diff", context, PAIR_HINTS, Focus::Active);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        // The scrollbar takes the last column.
        let content = Rect { width: inner.width.saturating_sub(1), ..inner };
        let places = &opened.places;
        let width =
            address_width(places.before.iter().chain(&places.after).map(|place| place.address));
        // Only the rows in sight are drawn: a long function has many
        // thousand, more than a `u16` scroll reaches.
        let shown = usize::from(content.height);
        let total = opened.changes.len();
        match self.layout {
            Layout::SideBySide => {
                let rows = side_by_side(&opened.lines, places, &opened.motions);
                let gutter = |column: usize, row: usize| {
                    opened.gutters.get(column).map_or(&[][..], |gutter| gutter.row(row))
                };
                let (left, right): (Vec<Line<'_>>, Vec<Line<'_>>) = rows
                    .iter()
                    .enumerate()
                    .skip(scroll)
                    .take(shown)
                    .map(|(at, row)| {
                        (
                            half_line(row.left, width, gutter(0, at)),
                            half_line(row.right, width, gutter(1, at)),
                        )
                    })
                    .unzip();
                let [left_area, divider, right_area] = Split::horizontal([
                    Constraint::Fill(1),
                    Constraint::Length(1),
                    Constraint::Fill(1),
                ])
                .areas(content);
                frame.render_widget(Paragraph::new(left), left_area);
                frame.render_widget(
                    Block::new().borders(Borders::LEFT).border_style(Style::new().fg(GRAY)),
                    divider,
                );
                frame.render_widget(Paragraph::new(right), right_area);
            }
            Layout::Unified => {
                let sides = unified(&opened.lines, places, &opened.motions);
                let gutter =
                    |row: usize| opened.gutters.first().map_or(&[][..], |gutter| gutter.row(row));
                let lines: Vec<Line<'_>> = sides
                    .iter()
                    .enumerate()
                    .skip(scroll)
                    .take(shown)
                    .map(|(at, half)| half_line(*half, width, gutter(at)))
                    .collect();
                frame.render_widget(Paragraph::new(lines), content);
            }
        }
        draw_scrollbar(frame, area, total, scroll);
    }

    /// The state of the browser at the left, and the totals and the key to
    /// the help at the right.
    fn draw_status(&self, frame: &mut Frame<'_>, area: Rect) {
        let separator = || Span::styled("  │  ", Style::new().fg(GRAY_FG));
        let label = |text: &'static str| Span::styled(text, Style::new().fg(GRAY_FG));
        // A notice, as the path of a save, can be long, so it shows alone
        // until the next key.
        if let Some(notice) = &self.notice {
            let line = Line::from(vec![
                Span::raw(" "),
                Span::styled(notice.as_str(), Style::new().fg(YELLOW).bold()),
            ]);
            frame.render_widget(Paragraph::new(line).style(Style::new().bg(DARK_GRAY)), area);
            return;
        }
        let mut spans = vec![
            Span::raw(" "),
            label("sort "),
            Span::styled(self.sort.name(), Style::new().fg(ORANGE).bold()),
            Span::styled(
                match self.order {
                    Order::Descending => " ↓",
                    Order::Ascending => " ↑",
                },
                Style::new().fg(ORANGE),
            ),
            separator(),
            Span::styled(
                format!("{} of {} functions", self.rows.len(), self.entries.len()),
                Style::new().fg(GREEN),
            ),
        ];
        if !self.marks.is_empty() {
            spans.extend([
                separator(),
                Span::styled(format!("{} marked", self.marks.len()), Style::new().fg(YELLOW)),
            ]);
        }
        if let Some(kind) = self.touched {
            spans.extend([
                separator(),
                label("touched "),
                Span::styled(name_of_kind(kind), Style::new().fg(YELLOW).bold()),
            ]);
        }
        if !self.only.is_empty() {
            let names: Vec<&str> = self.only.iter().map(|feature| feature.name()).collect();
            spans.extend([
                separator(),
                label("only "),
                Span::styled(names.join(", "), Style::new().fg(YELLOW).bold()),
            ]);
        }
        if let Screen::Pair(_) = self.screen {
            spans.extend([
                separator(),
                label("view "),
                Span::styled(name_of_view(self.view), Style::new().fg(PURPLE).bold()),
            ]);
        }
        match self.scope {
            Scope::All => spans.extend([separator(), Span::styled("all", Style::new().fg(BLUE))]),
            Scope::Changed => {
                let hidden: Vec<&str> = [
                    (self.hidden.retouched == Retouched::Hide).then_some("retouched"),
                    (self.hidden.data == DataRegions::Hide).then_some("data"),
                ]
                .into_iter()
                .flatten()
                .collect();
                if !hidden.is_empty() {
                    spans.extend([
                        separator(),
                        label("hidden "),
                        Span::styled(hidden.join(", "), Style::new().fg(PURPLE)),
                    ]);
                }
            }
        }
        let gone = self.diff.removed.len();
        let new = self.diff.added.len();
        let right = Line::from(vec![
            Span::styled(format!("{gone} gone"), Style::new().fg(REMOVED)),
            label("  "),
            Span::styled(format!("{new} new"), Style::new().fg(ADDED)),
            label("  "),
            Span::styled("? help", Style::new().fg(BLUE).bold()),
            Span::raw(" "),
        ])
        .right_aligned();
        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(Style::new().bg(DARK_GRAY)),
            area,
        );
        frame.render_widget(Paragraph::new(right), area);
    }
}

/// The first row a list of `rows` shows in `shown` lines: the one it showed
/// before, moved as little as keeps the selected row in sight.
fn visible_offset(before: usize, selected: Option<usize>, shown: usize, rows: usize) -> usize {
    let last_start = rows.saturating_sub(shown);
    let offset = match selected {
        Some(selected) if selected < before => selected,
        Some(selected) if shown > 0 && selected >= before + shown => selected + 1 - shown,
        _ => before,
    };
    offset.min(last_start)
}

/// A name with the letters a filter matched in bold yellow.
fn highlighted(name: &str, filter: &str) -> Line<'static> {
    let matched = fuzzy::positions(filter, name).unwrap_or_default();
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut run_matched = false;
    for (at, letter) in name.chars().enumerate() {
        let is_matched = matched.binary_search(&at).is_ok();
        if is_matched != run_matched && !run.is_empty() {
            spans.push(name_span(core::mem::take(&mut run), run_matched));
        }
        run_matched = is_matched;
        run.push(letter);
    }
    if !run.is_empty() {
        spans.push(name_span(run, run_matched));
    }
    Line::from(spans)
}

fn name_span(text: String, matched: bool) -> Span<'static> {
    match matched {
        true => Span::styled(text, Style::new().fg(YELLOW).bold()),
        false => Span::raw(text),
    }
}

/// How many hex digits the widest address takes.
pub(super) fn address_width<Addresses: Iterator<Item = u64>>(addresses: Addresses) -> usize {
    let widest = addresses.max().unwrap_or(0);
    (u64::BITS - widest.leading_zeros()).div_ceil(4).max(1) as usize
}

/// A line of a diff: the lines of the jumps that pass it, the address of
/// its instruction in gray, then the line with the sign and the color of a
/// patch, indented two spaces for each level deep it sits.
pub(super) fn half_line(half: Half<'_>, width: usize, gutter: &[flows::Cell]) -> Line<'static> {
    let moved = half.motion == hereticus::matching::Motion::Moved;
    let (sign, text, color) = match half.side {
        // A jump goes on past a row that shows no line of its side.
        Side::Empty if gutter.iter().all(|cell| cell.glyph == flows::Glyph::Blank) => {
            return Line::default();
        }
        Side::Empty => return Line::from(gutter_spans(gutter)),
        Side::Same(text) => (' ', text, None),
        // A line in a block of code that moved is the same code in another
        // place, so it is gray where a change is red or green.
        Side::Removed(text) => ('-', text, Some(if moved { GRAY_FG } else { REMOVED })),
        Side::Added(text) => ('+', text, Some(if moved { GRAY_FG } else { ADDED })),
        Side::Changed(text) => ('~', text, Some(EDITED)),
    };
    let address = match half.address() {
        Some(address) => format!("{address:>width$x} "),
        None => " ".repeat(width + 1),
    };
    let style = color.map_or_else(Style::new, |color| Style::new().fg(color));
    let indent = half.indent();
    let mut spans = gutter_spans(gutter);
    spans.extend([
        Span::styled(address, Style::new().fg(GRAY_FG)),
        Span::styled(format!("{sign} {indent}{text}"), style),
    ]);
    Line::from(spans)
}

/// The cells of the gutter, a span for each run of one color.
fn gutter_spans(gutter: &[flows::Cell]) -> Vec<Span<'static>> {
    let color = |tint| match tint {
        flows::Tint::Same => GRAY_FG,
        flows::Tint::Removed => REMOVED,
        flows::Tint::Added => ADDED,
        flows::Tint::Changed => EDITED,
    };
    let Some(first) = gutter.first() else { return Vec::new() };
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut tint = first.tint;
    for &cell in gutter {
        if cell.tint != tint && cell.glyph != flows::Glyph::Blank {
            spans.push(Span::styled(core::mem::take(&mut run), Style::new().fg(color(tint))));
            tint = cell.tint;
        }
        run.push(cell.glyph.symbol());
    }
    // One space keeps the heads of the arrows off the address.
    run.push(' ');
    spans.push(Span::styled(run, Style::new().fg(color(tint))));
    spans
}

/// The `+/-/~` cell, each count in the color of its kind.
fn edits_line(edits: Edits) -> Line<'static> {
    if edits.total() == 0 {
        return Line::styled("-", Style::new().fg(GRAY_FG));
    }
    let slash = || Span::styled("/", Style::new().fg(GRAY_FG));
    Line::from(vec![
        Span::styled(edits.added.to_string(), Style::new().fg(ADDED)),
        slash(),
        Span::styled(edits.removed.to_string(), Style::new().fg(REMOVED)),
        slash(),
        Span::styled(edits.edited.to_string(), Style::new().fg(EDITED)),
    ])
}

/// A scrollbar at the right of a pane, below its frame line, where the
/// `total` lines do not fit.
fn draw_scrollbar(frame: &mut Frame<'_>, area: Rect, total: usize, position: usize) {
    let below_frame =
        Rect { y: area.y.saturating_add(1), height: area.height.saturating_sub(1), ..area };
    let shown = usize::from(below_frame.height);
    if total <= shown {
        return;
    }
    let mut state = ScrollbarState::new(total).position(position).viewport_content_length(shown);
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .track_style(Style::new().fg(GRAY))
        .thumb_style(Style::new().fg(GRAY_FG));
    frame.render_stateful_widget(scrollbar, below_frame, &mut state);
}

fn help_header(text: &'static str) -> Line<'static> {
    Line::styled(text, Style::new().fg(BLUE).bold())
}

fn help_entry(key: &str, what: &'static str) -> Line<'static> {
    Line::from(vec![Span::styled(format!("  {key:<11}"), Style::new().fg(GREEN)), Span::raw(what)])
}

/// The keys of each screen and what the colors mean, over the middle of the
/// screen.
fn draw_help(frame: &mut Frame<'_>) {
    let swatch = |text: &'static str, color| Span::styled(text, Style::new().fg(color).bold());
    let left = vec![
        help_header("Functions"),
        help_entry("j / k", "down / up"),
        help_entry("PgDn/PgUp", "a page down / up"),
        help_entry("g / G", "first / last"),
        help_entry("⏎", "open the diff"),
        help_entry("s", "next order"),
        help_entry("S", "reverse the order"),
        help_entry("t", "next kind touched"),
        help_entry("f", "next feature"),
        help_entry("a", "every function"),
        help_entry("r", "retouched pairs"),
        help_entry("d", "data regions"),
        help_entry("/", "filter the names, fuzzy"),
        Line::default(),
        help_header("Global"),
        help_entry("?", "this help"),
        help_entry("q", "quit, after a question"),
        help_entry("wheel", "scroll"),
        help_entry("click", "select, again to open"),
    ];
    let right = vec![
        help_header("Diff"),
        help_entry("j / k", "down / up"),
        help_entry("PgDn/PgUp", "a page down / up"),
        help_entry("g / G", "top / bottom"),
        help_entry("] / [", "next / previous change"),
        help_entry("v", "assembly, IL or high IL"),
        help_entry("l", "side by side or one"),
        help_entry("n / p", "next / previous"),
        help_entry("esc", "back to the list"),
        Line::default(),
        help_header("Colors"),
        Line::from(vec![
            Span::raw("  "),
            swatch("changed ", tone_of(Changed::Yes)),
            swatch("values ", tone_of(Changed::InDetail)),
            swatch("unread", tone_of(Changed::Unreadable)),
        ]),
        Line::from(vec![
            Span::raw("  "),
            swatch("reordered ", tone_of(Changed::Reordered)),
            swatch("data ", tone_of(Changed::Data)),
            swatch("same", tone_of(Changed::No)),
        ]),
        Line::from(vec![
            Span::raw("  "),
            swatch("+ added ", ADDED),
            swatch("- removed ", REMOVED),
            swatch("~ value", EDITED),
        ]),
        Line::default(),
        help_header("Project"),
        help_entry("m / M", "mark or unmark / label"),
        help_entry("w", "save, to open again"),
    ];

    let height = u16::try_from(left.len().max(right.len()) + 2).unwrap_or(u16::MAX);
    let area = popup_area(frame.area(), 78, height);
    let block = Block::bordered()
        .border_style(Style::new().fg(ORANGE))
        .title(Span::styled("Help", Style::new().fg(YELLOW).bold()))
        .title_bottom(Line::styled("esc/q/? close", Style::new().fg(GRAY_FG)).right_aligned());
    let inner = block.inner(area);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    let [left_area, right_area] =
        Split::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(inner);
    frame.render_widget(Paragraph::new(left), left_area);
    frame.render_widget(Paragraph::new(right), right_area);
}

/// A line of typed text in `block`, which keeps the end of a long text,
/// where the cursor is, in sight.
fn draw_text_box(frame: &mut Frame<'_>, area: Rect, block: Block<'_>, text: &str) {
    let width = usize::from(area.width.saturating_sub(2));
    let length = text.chars().count();
    let shift = length.saturating_sub(width.saturating_sub(1));
    let shown: String = text.chars().skip(shift).collect();
    frame.render_widget(Paragraph::new(shown.as_str()).block(block), area);
    let column = u16::try_from(length - shift).unwrap_or(u16::MAX);
    if area.width > 2 && area.height > 2 {
        frame.set_cursor_position((area.x.saturating_add(1).saturating_add(column), area.y + 1));
    }
}

/// The question whether to quit, over the middle of the screen. It warns
/// of marks that no save kept.
fn draw_quit(frame: &mut Frame<'_>, changes: Changes) {
    let [area] = Split::vertical([Constraint::Length(3)]).flex(Flex::Center).areas(frame.area());
    let [area] = Split::horizontal([Constraint::Percentage(60)]).flex(Flex::Center).areas(area);
    let question = match changes {
        Changes::Saved => Span::raw("Are you sure you want to exit? ("),
        Changes::Unsaved => {
            Span::styled("Marks are not saved. Exit anyway? (", Style::new().fg(YELLOW))
        }
    };
    let question = Paragraph::new(Line::from(vec![
        question,
        Span::styled("Enter", Style::new().fg(GREEN)),
        Span::raw(" to confirm, "),
        Span::styled("Esc", Style::new().fg(GREEN)),
        Span::raw(" to cancel)"),
    ]))
    .block(
        Block::bordered()
            .border_style(Style::new().fg(ORANGE))
            .title(Span::styled("Quit Confirmation", Style::new().fg(YELLOW).bold())),
    );
    frame.render_widget(Clear, area);
    frame.render_widget(question, area);
}

/// The paths of the two binaries, cut at their starts so that both, the
/// arrow between them and a blank column after them fit in `room` columns.
/// A short path stays whole, and a long one takes the rest of the room.
fn fit_paths([before, after]: [&str; 2], room: usize) -> [String; 2] {
    let room = room.saturating_sub(PATH_ARROW.width() + 1);
    let after_room = after.width().min(room - before.width().min(room / 2));
    [columns::fit_start(before, room - after_room), columns::fit_start(after, after_room)]
}

/// A box of at most `width` by `height` in the middle of `area`.
fn popup_area(area: Rect, width: u16, height: u16) -> Rect {
    let [area] = Split::vertical([Constraint::Max(height)]).flex(Flex::Center).areas(area);
    let [area] = Split::horizontal([Constraint::Max(width)]).flex(Flex::Center).areas(area);
    area
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_paths_that_fit_stay_whole() {
        let paths = ["/a/before.bin", "/a/after.bin"];
        assert_eq!(fit_paths(paths, 80), paths.map(String::from));
        let exact = paths[0].len() + PATH_ARROW.width() + paths[1].len() + 1;
        assert_eq!(fit_paths(paths, exact), paths.map(String::from));
    }

    #[test]
    fn a_short_path_stays_whole_and_the_long_one_takes_the_rest() {
        let [before, after] = fit_paths(["/b.o", "/home/reader/firmware/after.bin"], 20);
        assert_eq!(before, "/b.o");
        assert_eq!(after, "…e/after.bin");
        let [before, after] = fit_paths(["/home/reader/firmware/before.bin", "/a.o"], 20);
        assert_eq!(before, "…/before.bin");
        assert_eq!(after, "/a.o");
    }

    #[test]
    fn two_long_paths_share_the_room() {
        let [before, after] =
            fit_paths(["/home/reader/old/before.bin", "/home/reader/new/after.bin"], 24);
        assert_eq!([before.as_str(), after.as_str()], ["…efore.bin", "…after.bin"]);
    }

    #[test]
    fn any_two_paths_fit_their_room() {
        bolero::check!().with_type::<(String, String, u8)>().for_each(|(before, after, room)| {
            let room = usize::from(*room);
            let [cut_before, cut_after] = fit_paths([before, after], room);
            let used = cut_before.width() + PATH_ARROW.width() + cut_after.width() + 1;
            assert!(used <= room.max(PATH_ARROW.width() + 1), "{before:?} {after:?} in {room}");
        });
    }

    #[test]
    fn the_list_moves_as_little_as_keeps_the_selection_in_sight() {
        assert_eq!(visible_offset(0, Some(3), 10, 100), 0, "in sight already");
        assert_eq!(visible_offset(0, Some(10), 10, 100), 1, "one below");
        assert_eq!(visible_offset(20, Some(5), 10, 100), 5, "above");
        assert_eq!(visible_offset(95, Some(99), 10, 100), 90, "no blank rows at the end");
        assert_eq!(visible_offset(5, None, 10, 3), 0, "fewer rows than lines");
        assert_eq!(visible_offset(5, Some(7), 0, 100), 5, "no lines");
        bolero::check!().with_type::<(u16, u16, u8, u16)>().for_each(
            |&(before, selected, shown, rows)| {
                let (before, shown, rows) =
                    (usize::from(before), usize::from(shown), usize::from(rows));
                if rows == 0 {
                    return;
                }
                let selected = usize::from(selected) % rows;
                let offset = visible_offset(before, Some(selected), shown, rows);
                assert!(offset <= rows.saturating_sub(shown));
                if shown > 0 {
                    assert!((offset..offset + shown).contains(&selected));
                }
            },
        );
    }

    #[test]
    fn a_line_that_moved_is_gray() {
        let half = Half::shown(Side::Added("x = 1"), [None, None]);
        let color =
            |half: Half<'_>| half_line(half, 2, &[]).spans.last().and_then(|span| span.style.fg);
        assert_eq!(color(half), Some(ADDED));
        assert_eq!(color(half.moving(hereticus::matching::Motion::Moved)), Some(GRAY_FG));
    }

    #[test]
    fn the_letters_a_filter_matched_stand_out() {
        let line = highlighted("dispatch", "dsp");
        let spans: Vec<(&str, bool)> = line
            .spans
            .iter()
            .map(|span| (span.content.as_ref(), span.style.fg == Some(YELLOW)))
            .collect();
        assert_eq!(spans, [("d", true), ("i", false), ("sp", true), ("atch", false)],);
        assert_eq!(highlighted("main", "").spans.len(), 1, "no filter, one plain span");
        assert_eq!(highlighted("", "x").spans.len(), 0);
    }

    #[test]
    fn a_line_of_a_diff_is_indented_by_its_depth() {
        let text = |depth| {
            let place = hereticus::matching::LinePlace { address: 0x10, depth, jump: None };
            let half = Half::shown(Side::Same("x = 1"), [None, Some(place)]);
            let line = half_line(half, 2, &[]);
            line.spans.last().expect("the text").content.to_string()
        };
        assert_eq!(text(0), "  x = 1");
        assert_eq!(text(2), "      x = 1");
        assert_eq!(
            text(super::super::rows::MOST_INDENT_LEVELS + 5),
            text(super::super::rows::MOST_INDENT_LEVELS),
            "the indent stops"
        );
        let empty = Half::shown(Side::Empty, [None, None]);
        assert!(half_line(empty, 2, &[]).spans.is_empty(), "shows nothing");
        let mut passing = [flows::Cell::default(); flows::FEWEST_LANES + 1];
        passing[0].glyph = flows::Glyph::Vertical;
        let line = half_line(empty, 2, &passing);
        let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();
        assert_eq!(text, "│     ", "a jump goes on past an empty half");
    }
}
