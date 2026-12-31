/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! The terminal widget: draws a tab's screen and turns input into application messages.
//!
//! A custom widget rather than a canvas: it needs the input method (dead keys, IME), the
//! clipboard synchronously, and keys, mouse and paste published in the order they happened.
//! A canvas has none of these in iced 0.14, and keys through a global subscription can be
//! dropped when its queue is full.

pub mod blink;
pub mod font;
pub mod highlight;
pub mod keys;
pub mod metrics;
pub mod runs;

use std::cell::RefCell;
use std::time::{Duration, Instant};

use heimdall_app::{Message as AppMessage, PointerInput, TabId};
use heimdall_term::{
    CellPoint, CursorStyle, GridSize, MouseAction, MouseButton, Rgb, Screen, ScreenCursor, Terminal,
};
use iced::advanced::clipboard::Kind;
use iced::advanced::input_method;
use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::text::{self, Renderer as _, Text};
use iced::advanced::widget::{Tree, tree};
use iced::advanced::{Clipboard, Renderer as _, Shell, Widget};
use iced::font::{Family, Style, Weight};
use iced::keyboard;
use iced::mouse;
use iced::window;
use iced::{
    Background, Border, Color, Element, Event, Font, Length, Pixels, Point, Rectangle, Size, Theme,
    alignment,
};

use crate::terminal_view::blink::{CursorBlink, blinks};
use crate::terminal_view::font::TerminalFont;
use crate::terminal_view::keys::{
    Shortcut, WindowShortcut, Zoom, committed_text, key_input, shortcut, window_shortcut,
};
use crate::terminal_view::metrics::{CellMetrics, as_f32};

/// Family name of the embedded terminal font.
pub use crate::terminal_view::font::FONT_FAMILY;

/// The four embedded faces of [`FONT_FAMILY`], to load when the application starts.
pub const FONTS: [&[u8]; 4] = [
    include_bytes!("../../assets/fonts/SourceCodePro-Regular.otf"),
    include_bytes!("../../assets/fonts/SourceCodePro-Bold.otf"),
    include_bytes!("../../assets/fonts/SourceCodePro-It.otf"),
    include_bytes!("../../assets/fonts/SourceCodePro-BoldIt.otf"),
];

/// Longest gap between presses counted as a double or triple click.
const MULTI_CLICK: Duration = Duration::from_millis(400);

/// Thickness of beam and underline cursors, and of text decorations, in pixels.
const LINE_THICKNESS: f32 = 2.0;

fn color(rgb: Rgb) -> Color {
    Color::from_rgb8(rgb.r, rgb.g, rgb.b)
}

fn font(family: &'static str, bold: bool, italic: bool) -> Font {
    Font {
        family: Family::Name(family),
        weight: if bold { Weight::Bold } else { Weight::Normal },
        style: if italic { Style::Italic } else { Style::Normal },
        ..Font::default()
    }
}

/// Per-widget state kept by iced between frames.
#[derive(Default)]
struct State {
    tab: Option<TabId>,
    focused: bool,
    grid: Option<GridSize>,
    held: Option<MouseButton>,
    last_press: Option<(Instant, usize, usize)>,
    clicks: u8,
    last_motion: Option<(usize, usize)>,
    wheel: f32,
    /// Ctrl+C copied the selection: the repeats of C are nobody's until it is released.
    /// Reset with the rest of the state when another tab takes this place: repeats of a C
    /// still held then reach that tab's session.
    swallow_c: bool,
    modifiers: keyboard::Modifiers,
    preedit: Option<String>,
    screen: RefCell<Option<Screen>>,
    /// The rows' text matched by the highlight rules last frame.
    highlight_memo: RefCell<highlight::HighlightMemo>,
    /// The window lost the focus: the cursor is drawn hollow, and steady, as xterm.js draws
    /// it in a terminal without the focus.
    window_unfocused: bool,
    blink: CursorBlink,
    /// The time of the frame being drawn, as iced gives it.
    frame: Option<Instant>,
}

/// The terminal of one tab.
pub struct TerminalView<'a, M> {
    terminal: &'a Terminal,
    tab: TabId,
    font: TerminalFont,
    metrics: CellMetrics,
    wrap: fn(AppMessage) -> M,
    interactive: bool,
    on_zoom: Option<fn(Zoom) -> M>,
    on_capture_menu: Option<fn(TabId) -> M>,
    ctrl_v: heimdall_core::settings::CtrlVPaste,
    ctrl_k: heimdall_core::settings::CtrlKTerminal,
    copy_on_select: bool,
    /// Windows asks for reduced motion: the cursor does not blink.
    reduced_motion: bool,
    /// The highlight rules matched against the rows drawn; none when off.
    highlighting: Option<highlight::Highlighting>,
}

impl<'a, M> TerminalView<'a, M> {
    /// Shows `terminal`, the terminal of `tab`; messages are wrapped with `wrap`.
    #[must_use]
    pub fn new(terminal: &'a Terminal, tab: TabId, wrap: fn(AppMessage) -> M) -> Self {
        Self {
            terminal,
            tab,
            font: TerminalFont::EMBEDDED,
            metrics: CellMetrics::default(),
            wrap,
            interactive: true,
            on_zoom: None,
            on_capture_menu: None,
            ctrl_v: heimdall_core::settings::CtrlVPaste::default(),
            ctrl_k: heimdall_core::settings::CtrlKTerminal::default(),
            copy_on_select: true,
            reduced_motion: false,
            highlighting: None,
        }
    }

    /// Draws the text `highlighting` matches in its colours, without changing the screen.
    #[must_use]
    pub fn highlighting(mut self, highlighting: Option<highlight::Highlighting>) -> Self {
        self.highlighting = highlighting;
        self
    }

    /// What Ctrl+V does: paste, or ^V for the session.
    #[must_use]
    pub fn ctrl_v(mut self, choice: heimdall_core::settings::CtrlVPaste) -> Self {
        self.ctrl_v = choice;
        self
    }

    /// What Ctrl+K does: open Quick Connect, or ^K for the session.
    #[must_use]
    pub fn ctrl_k(mut self, choice: heimdall_core::settings::CtrlKTerminal) -> Self {
        self.ctrl_k = choice;
        self
    }

    /// Whether releasing a selection copies it; off, Ctrl+C copies the selection shown
    /// rather than reach the session.
    #[must_use]
    pub fn copy_on_select(mut self, copy_on_select: bool) -> Self {
        self.copy_on_select = copy_on_select;
        self
    }

    /// Whether Windows asks for reduced motion: the cursor then stays steady, as xterm.js's
    /// with `cursorBlink` off.
    #[must_use]
    pub fn reduced_motion(mut self, reduced: bool) -> Self {
        self.reduced_motion = reduced;
        self
    }

    /// The terminal's text at `font_size`.
    #[must_use]
    pub fn font_size(mut self, font_size: f32) -> Self {
        self.metrics = CellMetrics::of(self.font.metrics, font_size);
        self
    }

    /// The terminal's text in `font`, its cells of that font's proportions.
    #[must_use]
    pub fn font(mut self, font: TerminalFont) -> Self {
        self.font = font;
        self.metrics = CellMetrics::of(font.metrics, self.metrics.font_size);
        self
    }

    /// The size of a cell, as the terminal is laid out.
    #[must_use]
    pub fn metrics(&self) -> CellMetrics {
        self.metrics
    }

    /// The family its text is drawn in.
    #[must_use]
    pub fn family(&self) -> &'static str {
        self.font.family
    }

    /// The wheel with Ctrl held asks for its text larger or smaller with `on_zoom`, as in
    /// the C# Heimdall, instead of scrolling.
    #[must_use]
    pub fn on_zoom(mut self, on_zoom: fn(Zoom) -> M) -> Self {
        self.on_zoom = Some(on_zoom);
        self
    }

    /// Shift with the right button asks for the menu that saves the selection to the command
    /// library with `on_capture_menu`, as the C# terminal page does; a right click without
    /// Shift pastes, or copies a waiting selection where selecting copies nothing. Left
    /// unset, Shift+right-click does nothing.
    #[must_use]
    pub fn on_capture_menu(mut self, on_capture_menu: fn(TabId) -> M) -> Self {
        self.on_capture_menu = Some(on_capture_menu);
        self
    }

    /// Whether the terminal takes keyboard and mouse input. A dialog over it turns it
    /// off, so the keys meant for the dialog stay uncaptured and reach the window.
    #[must_use]
    pub fn interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }

    fn pointer(&self, state: &State, at: CellPoint, action: MouseAction) -> M {
        (self.wrap)(AppMessage::Pointer {
            tab: self.tab,
            input: PointerInput {
                at,
                action,
                modifiers: heimdall_term::Modifiers {
                    shift: state.modifiers.shift(),
                    ctrl: state.modifiers.control(),
                    alt: state.modifiers.alt(),
                },
                clicks: state.clicks,
            },
        })
    }
}

fn mouse_button(button: mouse::Button) -> Option<MouseButton> {
    match button {
        mouse::Button::Left => Some(MouseButton::Left),
        mouse::Button::Middle => Some(MouseButton::Middle),
        mouse::Button::Right => Some(MouseButton::Right),
        _ => None,
    }
}

impl<M> Widget<M, Theme, iced::Renderer> for TerminalView<'_, M> {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        _tree: &mut Tree,
        _renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    #[allow(clippy::too_many_lines, reason = "one match over the input events")]
    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        _viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let state = tree.state.downcast_mut::<State>();
        if state.tab != Some(self.tab) {
            // Another tab in the same place: nothing carries over, and it gets the focus.
            *state = State {
                tab: Some(self.tab),
                focused: true,
                ..State::default()
            };
        }
        let grid = self.metrics.grid(bounds.size());
        if state.grid != Some(grid) {
            state.grid = Some(grid);
            shell.publish((self.wrap)(AppMessage::Resize {
                tab: self.tab,
                grid,
                cell: self.metrics.pixels(),
            }));
        }
        match event {
            Event::Window(window::Event::Focused) => state.window_unfocused = false,
            Event::Window(window::Event::Unfocused) => state.window_unfocused = true,
            Event::Window(window::Event::RedrawRequested(now)) => {
                state.frame = Some(*now);
                state.blink.observe(
                    *now,
                    self.terminal.cursor_position(),
                    blinks(
                        !state.window_unfocused,
                        self.terminal.cursor_blinks(),
                        self.reduced_motion,
                    ),
                );
                if let Some(next) = state.blink.next_change(*now) {
                    shell.request_redraw_at(next);
                }
            }
            _ => {}
        }
        if !self.interactive {
            state.held = None;
            return;
        }
        match event {
            Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = *modifiers;
            }
            Event::Keyboard(keyboard::Event::KeyReleased {
                key, physical_key, ..
            }) if keys::letter(key, *physical_key) == Some('c') => {
                state.swallow_c = false;
            }
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                // A click elsewhere (a tab button, the sidebar) leaves the focus here:
                // nothing else in the window takes typing while the terminal is shown.
                let Some(position) = cursor.position_over(bounds) else {
                    return;
                };
                let Some(button) = mouse_button(*button) else {
                    return;
                };
                // Shift+right-click is the capture menu's, never a paste: where the capture is
                // not offered (a detached window, a session still connecting) it does
                // nothing, so a click meant for the menu cannot type the clipboard.
                if button == MouseButton::Right && state.modifiers.shift() {
                    if let Some(open) = self.on_capture_menu {
                        shell.publish(open(self.tab));
                    }
                    shell.capture_event();
                    return;
                }
                let at = self.metrics.cell_at(bounds, grid, position);
                let now = Instant::now();
                state.clicks = match state.last_press {
                    Some((when, row, col))
                        if now.duration_since(when) < MULTI_CLICK
                            && (row, col) == (at.row, at.col) =>
                    {
                        state.clicks % 3 + 1
                    }
                    _ => 1,
                };
                state.last_press = Some((now, at.row, at.col));
                state.held = Some(button);
                state.last_motion = Some((at.row, at.col));
                shell.publish(self.pointer(state, at, MouseAction::Press(button)));
                shell.capture_event();
            }
            Event::Mouse(mouse::Event::ButtonReleased(button)) => {
                let Some(button) = mouse_button(*button).filter(|b| state.held == Some(*b)) else {
                    return;
                };
                state.held = None;
                // Without a cursor position, released where the pointer was last seen.
                let at = if let Some(position) = cursor.position() {
                    self.metrics.cell_at(bounds, grid, position)
                } else {
                    let (row, col) = state.last_motion.unwrap_or_default();
                    CellPoint {
                        row,
                        col,
                        right_half: false,
                    }
                };
                shell.publish(self.pointer(state, at, MouseAction::Release(button)));
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                // The cursor, not the raw event: a layer above hands this one no position.
                let Some(position) = cursor.position() else {
                    return;
                };
                if state.held.is_none() && !bounds.contains(position) {
                    return;
                }
                let at = self.metrics.cell_at(bounds, grid, position);
                if state.last_motion == Some((at.row, at.col)) {
                    return;
                }
                state.last_motion = Some((at.row, at.col));
                let held = state.held;
                shell.publish(self.pointer(state, at, MouseAction::Motion { held }));
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta }) => {
                let Some(position) = cursor.position_over(bounds) else {
                    return;
                };
                if let Some(on_zoom) = self.on_zoom.filter(|_| state.modifiers.control()) {
                    let up = match delta {
                        mouse::ScrollDelta::Lines { y, .. }
                        | mouse::ScrollDelta::Pixels { y, .. } => *y,
                    };
                    if up != 0.0 {
                        shell.publish(on_zoom(if up > 0.0 { Zoom::In } else { Zoom::Out }));
                    }
                    shell.capture_event();
                    return;
                }
                state.wheel += match delta {
                    mouse::ScrollDelta::Lines { y, .. } => *y,
                    mouse::ScrollDelta::Pixels { y, .. } => *y / self.metrics.height,
                };
                let at = self.metrics.cell_at(bounds, grid, position);
                while state.wheel.abs() >= 1.0 {
                    let action = if state.wheel > 0.0 {
                        state.wheel -= 1.0;
                        MouseAction::WheelUp
                    } else {
                        state.wheel += 1.0;
                        MouseAction::WheelDown
                    };
                    state.clicks = 1;
                    shell.publish(self.pointer(state, at, action));
                }
                shell.capture_event();
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                physical_key,
                location,
                modifiers,
                text,
                repeat,
                ..
            }) if state.focused => {
                // Left uncaptured: the window acts on it. Ctrl+K alone stays the session's
                // when the settings say so; F11 and Ctrl+Shift+F11, full screen, are never the shell's.
                let kept = keys::is_ctrl_k(key, *physical_key, *modifiers)
                    && !self.ctrl_k.opens_quick_connect();
                let window_key = window_shortcut(key, *physical_key, *modifiers);
                // A zoom typed on the digit row, the minus of an AZERTY 6: left to the
                // window it would read as Ctrl+6, the sixth tab, which a terminal keeps
                // as the C# does; asked for here instead, as the wheel asks.
                if let (Some(WindowShortcut::Zoom(zoom)), Some(_), Some(on_zoom)) = (
                    window_key,
                    keys::tab_ordinal(*physical_key, *modifiers),
                    self.on_zoom,
                ) {
                    shell.publish(on_zoom(zoom));
                    shell.capture_event();
                    return;
                }
                if keys::left_to_window(window_key, kept, *physical_key, *modifiers) {
                    return;
                }
                if state.preedit.is_some() {
                    // The input method is composing: the key is its, not the shell's.
                    return;
                }
                if state.swallow_c && keys::letter(key, *physical_key) == Some('c') {
                    if *repeat {
                        shell.capture_event();
                        return;
                    }
                    // A new press: the release was not seen here.
                    state.swallow_c = false;
                }
                if !self.copy_on_select
                    && !*repeat
                    && keys::is_ctrl_c(key, *physical_key, *modifiers)
                    && self.terminal.copyable_selection().is_some()
                    && let Some(input) =
                        key_input(key, *physical_key, *location, *modifiers, text.as_deref())
                {
                    state.swallow_c = true;
                    shell.publish((self.wrap)(AppMessage::CopySelection {
                        tab: self.tab,
                        input,
                    }));
                    shell.capture_event();
                    return;
                }
                // Ctrl+V pastes as chosen; otherwise it is ^V, the session's.
                let pastes = keys::is_ctrl_v(key, *physical_key, *modifiers)
                    && self
                        .ctrl_v
                        .pastes(self.terminal.input_mode().alternate_screen);
                if let Some(action) =
                    shortcut(key, *physical_key, *modifiers).or(pastes.then_some(Shortcut::Paste))
                {
                    let page = i32::try_from(grid.rows).unwrap_or(i32::MAX);
                    let message = match action {
                        Shortcut::Copy | Shortcut::Paste if *repeat => None,
                        Shortcut::Copy => Some(AppMessage::Copy(self.tab)),
                        Shortcut::Paste => Some(AppMessage::ClipboardText {
                            tab: self.tab,
                            text: clipboard.read(Kind::Standard),
                        }),
                        Shortcut::PageUp => Some(AppMessage::ScrollHistory {
                            tab: self.tab,
                            lines: page,
                        }),
                        Shortcut::PageDown => Some(AppMessage::ScrollHistory {
                            tab: self.tab,
                            lines: -page,
                        }),
                    };
                    if let Some(message) = message {
                        shell.publish((self.wrap)(message));
                    }
                    shell.capture_event();
                    return;
                }
                if let Some(input) =
                    key_input(key, *physical_key, *location, *modifiers, text.as_deref())
                {
                    shell.publish((self.wrap)(AppMessage::Key {
                        tab: self.tab,
                        input,
                    }));
                    shell.capture_event();
                }
            }
            Event::InputMethod(input_method::Event::Commit(committed)) if state.focused => {
                state.preedit = None;
                if let Some(input) = committed_text(committed) {
                    shell.publish((self.wrap)(AppMessage::Key {
                        tab: self.tab,
                        input,
                    }));
                }
                shell.capture_event();
            }
            Event::InputMethod(input_method::Event::Preedit(content, _)) if state.focused => {
                state.preedit = (!content.is_empty()).then(|| content.clone());
            }
            _ => {}
        }

        if state.focused {
            let cursor_cell = state
                .screen
                .borrow()
                .as_ref()
                .and_then(|screen| screen.cursor)
                .map_or(Rectangle::new(bounds.position(), Size::ZERO), |c| {
                    Rectangle::new(
                        self.metrics.origin(bounds, c.row, c.col),
                        Size::new(self.metrics.width, self.metrics.height),
                    )
                });
            shell.request_input_method(&input_method::InputMethod::Enabled {
                cursor: cursor_cell,
                purpose: input_method::Purpose::Terminal,
                preedit: state.preedit.as_ref().map(|content| input_method::Preedit {
                    content: content.clone(),
                    selection: None,
                    text_size: Some(Pixels(self.metrics.font_size)),
                }),
            });
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        _theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let state = tree.state.downcast_ref::<State>();
        let mut slot = state.screen.borrow_mut();
        let screen = match slot.as_mut() {
            Some(screen) => {
                self.terminal.snapshot_into(screen);
                screen
            }
            None => slot.insert(self.terminal.snapshot()),
        };
        fill(renderer, bounds, screen.background);
        let alternate = self.terminal.input_mode().alternate_screen;
        let mut memo = state.highlight_memo.borrow_mut();
        for row in 0..screen.rows {
            let cells = &screen.cells[row * screen.cols..(row + 1) * screen.cols];
            let highlighted = self.highlighting.as_ref().and_then(|highlighting| {
                memo.row(highlighting, row, cells, screen.background, alternate)
            });
            let cells = highlighted.as_deref().unwrap_or(cells);
            for run in runs::backgrounds(cells, screen.background, screen.selection) {
                fill(
                    renderer,
                    self.cells_rect(bounds, row, run.col, run.cells),
                    run.color,
                );
            }
            for run in runs::texts(cells) {
                self.text(renderer, bounds, row, &run);
            }
            for run in runs::lines(cells) {
                let area = self.cells_rect(bounds, row, run.col, run.cells);
                let y = if run.underline {
                    area.y + area.height - LINE_THICKNESS
                } else {
                    area.y + area.height / 2.0
                };
                fill(
                    renderer,
                    Rectangle::new(Point::new(area.x, y), Size::new(area.width, 1.0)),
                    run.color,
                );
            }
        }
        let shown = state.frame.is_none_or(|now| state.blink.visible(now));
        if let Some(cursor) = screen.cursor.filter(|_| shown) {
            self.cursor(
                renderer,
                bounds,
                screen,
                cursor,
                state.focused && !state.window_unfocused,
            );
        }
    }

    fn mouse_interaction(
        &self,
        _tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) {
            mouse::Interaction::Text
        } else {
            mouse::Interaction::default()
        }
    }
}

fn fill(renderer: &mut iced::Renderer, area: Rectangle, rgb: Rgb) {
    renderer.fill_quad(
        Quad {
            bounds: area,
            border: Border::default(),
            ..Quad::default()
        },
        Background::Color(color(rgb)),
    );
}

impl<M> TerminalView<'_, M> {
    fn cells_rect(&self, bounds: Rectangle, row: usize, col: usize, cells: usize) -> Rectangle {
        Rectangle::new(
            self.metrics.origin(bounds, row, col),
            Size::new(as_f32(cells) * self.metrics.width, self.metrics.height),
        )
    }

    fn text(
        &self,
        renderer: &mut iced::Renderer,
        bounds: Rectangle,
        row: usize,
        run: &runs::TextRun,
    ) {
        let area = self.cells_rect(bounds, row, run.col, run.cells);
        // A cell one more: at a size whose cell is a fraction of a pixel wide, the last glyph
        // would end past the run's box and not be drawn.
        let room = Size::new(area.width + self.metrics.width, area.height);
        renderer.fill_text(
            Text {
                content: run.content.clone(),
                bounds: room,
                size: Pixels(self.metrics.font_size),
                line_height: text::LineHeight::Absolute(Pixels(self.metrics.height)),
                font: font(self.font.family, run.bold, run.italic),
                align_x: text::Alignment::Left,
                align_y: alignment::Vertical::Top,
                shaping: if run.ascii {
                    text::Shaping::Basic
                } else {
                    text::Shaping::Advanced
                },
                wrapping: text::Wrapping::None,
            },
            area.position(),
            color(run.fg),
            bounds,
        );
    }

    fn cursor(
        &self,
        renderer: &mut iced::Renderer,
        bounds: Rectangle,
        screen: &Screen,
        cursor: ScreenCursor,
        focused: bool,
    ) {
        let cells = if cursor.wide { 2 } else { 1 };
        let area = self.cells_rect(bounds, cursor.row, cursor.col, cells);
        let style = if focused {
            cursor.style
        } else {
            CursorStyle::HollowBlock
        };
        match style {
            CursorStyle::Block => {
                fill(renderer, area, cursor.color);
                if let Some(cell) = screen.cell(cursor.row, cursor.col)
                    && cell.ch != ' '
                {
                    let mut content = String::from(cell.ch);
                    content.extend(cell.zerowidth.iter());
                    let run = runs::TextRun {
                        col: cursor.col,
                        cells,
                        content,
                        fg: screen.background,
                        bold: cell.bold,
                        italic: cell.italic,
                        ascii: cell.ch.is_ascii(),
                    };
                    self.text(renderer, bounds, cursor.row, &run);
                }
            }
            CursorStyle::Beam => fill(
                renderer,
                Rectangle::new(area.position(), Size::new(LINE_THICKNESS, area.height)),
                cursor.color,
            ),
            CursorStyle::Underline => fill(
                renderer,
                Rectangle::new(
                    Point::new(area.x, area.y + area.height - LINE_THICKNESS),
                    Size::new(area.width, LINE_THICKNESS),
                ),
                cursor.color,
            ),
            CursorStyle::HollowBlock => renderer.fill_quad(
                Quad {
                    bounds: area,
                    border: Border {
                        color: color(cursor.color),
                        width: 1.0,
                        radius: 0.0.into(),
                    },
                    ..Quad::default()
                },
                Background::Color(Color::TRANSPARENT),
            ),
        }
    }
}

impl<'a, M: 'a> From<TerminalView<'a, M>> for Element<'a, M> {
    fn from(view: TerminalView<'a, M>) -> Self {
        Element::new(view)
    }
}
