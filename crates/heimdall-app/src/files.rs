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

//! The Files tab: a local and a remote pane, and file transfers between them.
//!
//! State and decisions live here and in [`crate::App`]; the asynchronous work (listing a
//! folder, running a transfer) is in the functions at the end, which the UI layer runs for
//! the effects the application asks for.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Component, MAIN_SEPARATOR, MAIN_SEPARATOR_STR, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// What an entry that is neither a file, a folder nor a link is.
pub use heimdall_files::Special;
use heimdall_files::{
    ItemKind, LeftOut, LocalName, LocalNameError, Plan, Ready, Refusal, RemoteError, RemoteItem,
    RemotePath, RemoteSession, Root, Rules, display_bytes,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::text::server_text;
use crate::type_ahead::TypeAhead;

/// Shortest interval between two progress events of one transfer.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Transfer events buffered before the transfer waits for the UI.
const TRANSFER_QUEUE_LENGTH: usize = 16;

/// Identifies a transfer for the life of the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId(u64);

impl TransferId {
    /// A new identifier, never used before.
    #[must_use]
    pub fn fresh() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The number, for logs.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }
}

/// Identifies a listing asked for, for the life of the process: the pane shows only the
/// one asked for last, as the C# load gate (`EmbeddedSftpViewModel.LoadDirectoryCoreAsync`)
/// never applies two loads. Folders cannot tell them apart: the first remote listing asks
/// for "." and comes back as the home folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListingRequest(u64);

impl ListingRequest {
    /// A new identifier, never used before; only a pane asks for one.
    fn fresh() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// No listing: never asked for, so never the one awaited.
    const NONE: Self = Self(0);

    /// The number, for logs.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }
}

/// The listings of an FTP pane, coalesced: at most one on its way, and at most one waiting
/// for it, the one asked for last. FTP lists every folder through one control connection
/// (`heimdall_files::ftp`), one at a time: five Back clicks would otherwise run five full
/// listings in turn, the one wanted last. A listing on its way is never stopped, as
/// dropping it while it holds the connection would leave it mid-answer: the next one waits
/// for it instead. SFTP, sudo and local listings run side by side, the latest shown: one
/// slow listing never holds up the next.
#[derive(Debug)]
pub(crate) struct ListingQueue<T> {
    /// The listing started whose answer has not come yet.
    in_flight: Option<ListingRequest>,
    /// The listing asked for while another was on its way, started once that one's answer
    /// comes; a later one takes its place.
    waiting: Option<(ListingRequest, T)>,
}

impl<T> Default for ListingQueue<T> {
    fn default() -> Self {
        Self {
            in_flight: None,
            waiting: None,
        }
    }
}

impl<T> ListingQueue<T> {
    /// `listing`, asked for as `request`: handed back to start now when none is on its way;
    /// else kept, in place of any kept before, until the one on its way comes.
    pub(crate) fn ask(&mut self, request: ListingRequest, listing: T) -> Option<T> {
        if self.in_flight.is_none() {
            self.in_flight = Some(request);
            return Some(listing);
        }
        if let Some((replaced, _)) = self.waiting.replace((request, listing)) {
            log::debug!(
                "listing {} never started: {} is asked for after it",
                replaced.value(),
                request.value()
            );
        }
        None
    }

    /// The answer of `request` came: the listing waiting for it, if any, handed back to
    /// start now. An answer of a listing this queue no longer follows, started before
    /// Escape or a reconnection, changes nothing.
    pub(crate) fn came(&mut self, request: ListingRequest) -> Option<T> {
        if self.in_flight != Some(request) {
            return None;
        }
        self.in_flight = None;
        let (next, listing) = self.waiting.take()?;
        self.in_flight = Some(next);
        Some(listing)
    }

    /// Forgets the listing on its way and the one waiting: Escape gave them up, or the
    /// session they were asked of is gone.
    pub(crate) fn clear(&mut self) {
        self.in_flight = None;
        self.waiting = None;
    }
}

/// One of the two panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// This machine.
    Local,
    /// The server.
    Remote,
}

impl Side {
    /// The other pane.
    #[must_use]
    pub fn other(self) -> Self {
        match self {
            Self::Local => Self::Remote,
            Self::Remote => Self::Local,
        }
    }
}

/// Why entries of the local pane could not be dragged out of the window, to Explorer or
/// another application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DragOutFailure {
    /// They are not all in one folder, as the system drags them.
    SeveralFolders,
    /// This system, or this window, has no drag out.
    Unavailable,
    /// The system refused, in its own words.
    Refused(String),
}

/// What a key does in a Files tab; the pane it acts on is the one with the focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesKey {
    /// Select the entry above.
    Previous,
    /// Select the entry below.
    Next,
    /// Shift+Up: the selection grows to the entry above, as a Windows list's.
    ExtendPrevious,
    /// Shift+Down: the selection grows to the entry below.
    ExtendNext,
    /// Select the first entry.
    First,
    /// Select the last entry.
    Last,
    /// Open the selected folder, or send the selected file to the other side.
    Open,
    /// Show the parent folder, on Backspace as the C# `FileBrowserShortcutPolicy`; Alt+Up,
    /// which in the session tree moves the session one place up.
    Parent,
    /// Alt+Down: nothing in a Files pane; in the session tree, the session one place down.
    Lower,
    /// Show the folder shown before, as the C# Files tab's Alt+Left.
    Back,
    /// Give the focus to the other pane.
    SwitchPane,
    /// Give the focus to a pane.
    Focus(Side),
    /// Ask for a new name for the selected entry.
    Rename,
    /// Ask to delete the selected entry.
    Delete,
    /// List the folder again.
    Refresh,
    /// Copy the full path of the selected entry, as the C# Files tab's Ctrl+Shift+C.
    CopyPath,
    /// Cut the server's entries chosen, as the C# Ctrl+X.
    Cut,
    /// Copy the server's entries chosen, as the C# Ctrl+C; in the local file browser, its
    /// entries chosen.
    Copy,
    /// Paste what is held, or else the files copied in Explorer, as the C# Ctrl+V; in the
    /// local file browser, the files copied, into the folder it shows.
    Paste,
    /// Select every entry of the pane, Ctrl+A.
    SelectAll,
    /// Add the entry at the cursor to the selection, or take it out, as a Windows list's
    /// Ctrl+Space.
    ToggleMark,
    /// Ask for a new folder's name, as the C# F7.
    NewFolder,
    /// Download the server's entries chosen, as the C# Ctrl+Shift+D.
    Download,
    /// Upload this computer's entries chosen, as the C# Ctrl+Shift+U.
    Upload,
    /// Type in the pane's path bar, as the C# Alt+D and F4: the window's to do.
    FocusPath,
    /// Escape: the listing on its way given up, as the C# `CancelLoad`.
    CancelLoad,
}

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    /// A folder.
    Directory,
    /// A regular file.
    File,
    /// A symbolic link, not followed.
    Link,
    /// A device, socket, pipe or unknown.
    Other(Special),
}

/// An entry of the remote pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    /// The server's bytes.
    pub name: Vec<u8>,
    /// Text to show, made safe.
    pub label: String,
    /// Kind.
    pub kind: EntryKind,
    /// Size in bytes.
    pub size: Option<u64>,
    /// Modification time.
    pub modified: Option<SystemTime>,
    /// Permission bits.
    pub permissions: Option<u32>,
    /// The owner's user number.
    pub owner: Option<u32>,
    /// The owner's name an FTP server gave, made safe.
    pub owner_name: Option<String>,
    /// The group's number.
    pub group: Option<u32>,
    /// Its inode, when listed as root: what a delete through sudo checks again.
    pub inode: Option<u64>,
}

impl RemoteEntry {
    /// The entry for a listed item.
    #[must_use]
    pub fn from_listing(item: RemoteItem) -> Self {
        Self {
            label: server_text(&display_bytes(&item.name)),
            name: item.name,
            kind: match item.kind {
                ItemKind::Directory => EntryKind::Directory,
                ItemKind::File => EntryKind::File,
                ItemKind::Link => EntryKind::Link,
                ItemKind::Other(special) => EntryKind::Other(special),
            },
            size: item.size,
            modified: item.modified,
            permissions: item.permissions,
            owner: item.owner,
            owner_name: item.owner_name.as_deref().map(server_text),
            group: item.group,
            inode: None,
        }
    }

    /// The entry for an item listed as root, with its inode.
    #[must_use]
    pub fn from_sudo_listing(listed: heimdall_files::privileged_mode::ListedEntry) -> Self {
        Self {
            inode: Some(listed.inode),
            ..Self::from_listing(listed.item)
        }
    }
}

/// An entry of the local pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntry {
    /// The name.
    pub name: OsString,
    /// Text to show.
    pub label: String,
    /// Kind.
    pub kind: EntryKind,
    /// Size in bytes.
    pub size: Option<u64>,
    /// Modification time.
    pub modified: Option<SystemTime>,
}

/// A column a pane's entries are sorted by, as the C# Files tab's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    /// The name, whatever its case.
    #[default]
    Name,
    /// The size.
    Size,
    /// The modification time.
    Modified,
    /// The permission bits.
    Permissions,
    /// The owner.
    Owner,
}

/// How a pane's entries are sorted: folders first always, then by a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sort {
    /// The column.
    pub column: SortColumn,
    /// Largest, latest or last first.
    pub descending: bool,
}

impl Sort {
    /// The sort a click on `column`'s header asks for: the other way on the column
    /// sorted by, else that column from the smallest, as the C# header does.
    #[must_use]
    pub fn clicked(self, column: SortColumn) -> Self {
        Self {
            column,
            descending: self.column == column && !self.descending,
        }
    }
}

/// What a pane's entries are sorted by.
pub trait Listed {
    /// Kind.
    fn kind(&self) -> EntryKind;
    /// Text shown.
    fn label(&self) -> &str;
    /// Whether `other`, of a later listing of the same folder, is this entry, its size and
    /// time aside.
    fn same_entry(&self, other: &Self) -> bool {
        self.kind() == other.kind() && self.label() == other.label()
    }
    /// Size.
    fn size(&self) -> Option<u64>;
    /// Modification time.
    fn modified(&self) -> Option<SystemTime>;
    /// Permission bits.
    fn permissions(&self) -> Option<u32> {
        None
    }
    /// Owner's user number.
    fn owner(&self) -> Option<u32> {
        None
    }
    /// Owner's name, when the server gave one.
    fn owner_name(&self) -> Option<&str> {
        None
    }
}

/// The owner `entry` shows: the name the server gave, as the C# FTP listing shows it, else
/// the user number, as the C# SFTP listing shows it; nothing when neither was said.
#[must_use]
pub fn owner_text<E: Listed>(entry: &E) -> String {
    entry.owner_name().map_or_else(
        || entry.owner().map(|uid| uid.to_string()).unwrap_or_default(),
        str::to_owned,
    )
}

/// How the owner column orders `a` and `b`: those with no name first, by user number, none
/// before any; then those named, by name whatever its case, then as written, then by
/// number. A listing gives names or numbers, so each is ordered as it reads: numbers as
/// numbers, 33 before 1000, where the C# compared their texts. Nothing is allocated: a sort
/// compares many times.
fn owner_order<E: Listed>(a: &E, b: &E) -> std::cmp::Ordering {
    let by_name = match (a.owner_name(), b.owner_name()) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(a), Some(b)) => a
            .chars()
            .flat_map(char::to_lowercase)
            .cmp(b.chars().flat_map(char::to_lowercase))
            .then_with(|| a.cmp(b)),
    };
    by_name.then_with(|| a.owner().cmp(&b.owner()))
}

impl Listed for RemoteEntry {
    fn same_entry(&self, other: &Self) -> bool {
        self.kind == other.kind && self.name == other.name
    }
    fn kind(&self) -> EntryKind {
        self.kind
    }
    fn label(&self) -> &str {
        &self.label
    }
    fn size(&self) -> Option<u64> {
        self.size
    }
    fn modified(&self) -> Option<SystemTime> {
        self.modified
    }
    fn permissions(&self) -> Option<u32> {
        self.permissions
    }
    fn owner(&self) -> Option<u32> {
        self.owner
    }
    fn owner_name(&self) -> Option<&str> {
        self.owner_name.as_deref()
    }
}

impl Listed for LocalEntry {
    fn same_entry(&self, other: &Self) -> bool {
        self.kind == other.kind && self.name == other.name
    }
    fn kind(&self) -> EntryKind {
        self.kind
    }
    fn label(&self) -> &str {
        &self.label
    }
    fn size(&self) -> Option<u64> {
        self.size
    }
    fn modified(&self) -> Option<SystemTime> {
        self.modified
    }
}

/// Sorts `entries` by `sort`, folders first always; entries equal by the column keep the
/// order of their names.
pub fn sort_entries<E: Listed>(entries: &mut [E], sort: Sort) {
    entries.sort_by(|a, b| {
        let folders = (a.kind() != EntryKind::Directory).cmp(&(b.kind() != EntryKind::Directory));
        let by_column = match sort.column {
            SortColumn::Name => a.label().to_lowercase().cmp(&b.label().to_lowercase()),
            SortColumn::Size => a.size().cmp(&b.size()),
            SortColumn::Modified => a.modified().cmp(&b.modified()),
            SortColumn::Permissions => a.permissions().cmp(&b.permissions()),
            SortColumn::Owner => owner_order(a, b),
        };
        let by_column = if sort.descending {
            by_column.reverse()
        } else {
            by_column
        };
        folders
            .then(by_column)
            .then_with(|| a.label().to_lowercase().cmp(&b.label().to_lowercase()))
    });
}

/// The folders of `path`, the root first, each named as the C# breadcrumb shows it.
#[must_use]
pub fn remote_segments(path: &RemotePath) -> Vec<String> {
    let mut segments = Vec::new();
    if path.is_absolute() {
        segments.push("/".to_owned());
    }
    segments.extend(
        path.as_bytes()
            .split(|&byte| byte == b'/')
            .filter(|name| !name.is_empty())
            .map(|name| RemotePath::from_bytes(name).display()),
    );
    segments
}

/// The folders of `path`, the root first, a drive with its separator, each named as the C#
/// breadcrumb shows it.
#[must_use]
pub fn local_segments(path: &Path) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => match segments.last_mut() {
                Some(drive) => drive.push(MAIN_SEPARATOR),
                None => segments.push(MAIN_SEPARATOR_STR.to_owned()),
            },
            other => segments.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    segments
}

/// `mode`'s permission bits as the C# column shows them, `rwxr-xr-x`, the set-user,
/// set-group and sticky bits in place of the execute ones.
#[must_use]
pub fn symbolic_mode(mode: u32) -> String {
    let bit = |mask: u32, set: char| if mode & mask == 0 { '-' } else { set };
    let special = |execute: u32, flag: u32, lower: char, upper: char| match (
        mode & execute != 0,
        mode & flag != 0,
    ) {
        (true, true) => lower,
        (false, true) => upper,
        (true, false) => 'x',
        (false, false) => '-',
    };
    [
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        special(0o100, 0o4000, 's', 'S'),
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        special(0o010, 0o2000, 's', 'S'),
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        special(0o001, 0o1000, 't', 'T'),
    ]
    .into_iter()
    .collect()
}

/// A server's name as a pane says it: without control or bidi characters.
#[must_use]
pub fn shown_name(name: &[u8]) -> String {
    server_text(&heimdall_files::display_bytes(name))
}

/// A pane: where it is, what it lists, what is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pane<P, E> {
    /// Folder shown.
    pub path: P,
    /// Every entry listed, sorted.
    pub listing: Vec<E>,
    /// The entries shown: those the filter and the hidden-files toggle keep, sorted.
    pub entries: Vec<E>,
    /// Text a name must hold to be shown, whatever its case, as the C# filter.
    pub filter: String,
    /// Names starting with a dot are shown, as by default in the C# tab.
    pub show_hidden: bool,
    /// Selected entry: the one a key or a single entry's action applies to.
    pub selected: Option<usize>,
    /// The entries selected with it, with Ctrl or Shift, as in the C# Files tab.
    pub marked: BTreeSet<usize>,
    /// The moving end of a Shift+arrow range; where it started is the one selected.
    cursor: Option<usize>,
    /// A listing is on its way.
    pub loading: bool,
    /// The listing asked for last: any other that comes, one asked for before or given up
    /// with Escape, is not shown.
    request: ListingRequest,
    /// Why the last listing failed.
    pub error: Option<FilesError>,
    /// What the last listing shown left out: entries whose names are not safe to use here,
    /// never named, and lines of an FTP listing that do not read; said in the pane. Only a
    /// server's listing leaves anything out.
    pub left_out: LeftOut,
    /// The files a replace set aside and left in the folder shown, over FTP alone: said
    /// even with hidden names not shown.
    pub set_aside: Vec<heimdall_files::SetAside>,
    /// A folder typed in its path bar, not gone to yet.
    pub typed: Option<String>,
    /// How its entries are sorted.
    pub sort: Sort,
    /// A link being entered: the folder it was opened from, and its name. Its listing tells
    /// whether it points at a folder; when it does not, the pane goes back.
    pub entering_link: Option<(P, String)>,
    /// The folders left, the most recent last, as the C# Files tab's history: Back goes to
    /// the last one. At most [`HISTORY_MAX`].
    pub history: Vec<P>,
    /// The folder first shown, Home's: the server's home folder, or the local one the tab
    /// opened in.
    pub home: Option<P>,
    /// How the listing on its way was asked for.
    navigation: Option<Navigation<P>>,
    /// The folder the entries shown were listed from, once one was: the folder shown, but
    /// while another folder's listing is on its way, the one before.
    listed: Option<P>,
    /// The type-ahead going on over its entries shown.
    search: TypeAhead,
    /// What the operation running makes: a new folder, or a renamed entry.
    pub(crate) made: Option<(P, Vec<E>)>,
    /// What the next listing shown selects: what the operation that just ended made. Both
    /// with the entries selected as the operation started.
    pub(crate) select_listed: Option<(P, Vec<E>)>,
}

/// Folders a pane's history keeps; older ones are forgotten.
pub const HISTORY_MAX: usize = 100;

/// How a pane's listing was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Navigation<P> {
    /// To another folder, leaving this one: kept in the history once the other is shown.
    Away(P),
    /// Back to the last folder of the history, leaving this one: taken out of it once
    /// shown.
    Back(P),
}

impl<P: Clone + PartialEq, E> Pane<P, E> {
    /// The folder shown is about to be left for another, by `path` or by a listing: kept in
    /// the history once the other is shown. The folder whose entries are shown, as the C#
    /// pushes its `CurrentPath`: not one whose listing is still on its way.
    pub(crate) fn leave(&mut self) {
        self.navigation = Some(Navigation::Away(self.entries_folder().clone()));
    }

    /// Goes back to the last folder of the history, taken out of it once shown; `false`
    /// when there is none.
    pub(crate) fn back(&mut self) -> bool {
        let Some(previous) = self.history.last().cloned() else {
            return false;
        };
        let left = self.entries_folder().clone();
        self.path = previous;
        self.navigation = Some(Navigation::Back(left));
        true
    }

    /// Goes to Home; `false` when no folder was shown yet.
    pub(crate) fn go_home(&mut self) -> bool {
        let Some(home) = self.home.clone() else {
            return false;
        };
        self.leave();
        self.path = home;
        true
    }

    /// Whether the entries shown are those of `path`.
    pub(crate) fn shows_folder(&self, path: &P) -> bool {
        self.listed.as_ref() == Some(path)
    }

    /// `path` was listed: the history follows how it was asked for, and the first folder
    /// shown is Home.
    pub(crate) fn arrived(&mut self, path: &P) {
        self.listed = Some(path.clone());
        match self.navigation.take() {
            Some(Navigation::Away(left)) if left != *path => {
                self.history.push(left);
                if self.history.len() > HISTORY_MAX {
                    self.history.remove(0);
                }
            }
            Some(Navigation::Back(_)) => {
                self.history.pop();
            }
            _ => {}
        }
        if self.home.is_none() {
            self.home = Some(path.clone());
        }
    }

    /// Whether the folder named is not the one whose entries are shown, its listing on its
    /// way: what lands in "the folder shown" would go into a folder the user has not seen
    /// yet. A listing of the folder shown again, a refresh, is not one.
    #[must_use]
    pub fn awaits_other_folder(&self) -> bool {
        self.loading && *self.entries_folder() != self.path
    }

    /// The listing on its way failed: the history stays as it was, and the folder named goes
    /// back to the one whose entries are shown, as the C# path bar does
    /// (`EmbeddedSftpViewModel.LoadDirectoryCoreAsync`): an action on "the folder shown" never
    /// goes to a folder that could not be listed.
    pub(crate) fn not_arrived(&mut self) {
        self.navigation = None;
        self.select_listed = None;
        self.path = self.entries_folder().clone();
    }

    /// The listing awaited failed: as [`Self::not_arrived`], and the pane back in the folder
    /// a link being entered was opened from. The link's name, when it was one: it points at
    /// no folder.
    pub(crate) fn listing_failed(&mut self) -> Option<String> {
        self.answered();
        self.not_arrived();
        let (from, name) = self.entering_link.take()?;
        self.path = from;
        Some(name)
    }

    /// Stops waiting for the listing on its way, as the C# Escape: the folder shown stays
    /// shown and named, and the listing, when it comes, is not shown. Whether one was on
    /// its way.
    pub(crate) fn cancel_listing(&mut self) -> bool {
        if !self.loading {
            return false;
        }
        self.loading = false;
        // The listing on its way is no longer the one awaited.
        self.request = ListingRequest::NONE;
        self.select_listed = None;
        match self.navigation.take() {
            Some(Navigation::Away(left) | Navigation::Back(left)) => self.path = left,
            None => {}
        }
        if let Some((from, _)) = self.entering_link.take() {
            self.path = from;
        }
        true
    }
}

impl<P, E> Pane<P, E> {
    fn new(path: P) -> Self {
        Self {
            path,
            listing: Vec::new(),
            entries: Vec::new(),
            filter: String::new(),
            show_hidden: true,
            selected: None,
            marked: BTreeSet::new(),
            cursor: None,
            made: None,
            select_listed: None,
            loading: true,
            request: ListingRequest::NONE,
            error: None,
            left_out: LeftOut::default(),
            set_aside: Vec::new(),
            typed: None,
            sort: Sort::default(),
            entering_link: None,
            history: Vec::new(),
            home: None,
            navigation: None,
            listed: None,
            search: TypeAhead::default(),
        }
    }

    /// The folder the entries shown are in: the one they were listed from, which is not
    /// the folder named while another's listing is on its way; the folder named before any
    /// listing.
    #[must_use]
    pub fn entries_folder(&self) -> &P {
        self.listed.as_ref().unwrap_or(&self.path)
    }

    /// A listing is asked for: the pane waits for it, and for no other one asked before. A
    /// link being entered is the listing asked for before: forgotten.
    pub(crate) fn ask_listing(&mut self) -> ListingRequest {
        self.loading = true;
        self.entering_link = None;
        self.request = ListingRequest::fresh();
        self.request
    }

    /// The listing awaited arrived: none is awaited any more, and the same one coming again
    /// is not shown.
    pub(crate) fn answered(&mut self) {
        self.loading = false;
        self.request = ListingRequest::NONE;
    }

    /// The listing asked for last, the only one shown when it comes.
    #[must_use]
    pub fn listing_request(&self) -> ListingRequest {
        self.request
    }

    /// Whether `request` is the listing awaited; one that is not is left unshown, and said
    /// in the log.
    pub(crate) fn awaits(&self, request: ListingRequest) -> bool {
        let awaited = request != ListingRequest::NONE && request == self.request;
        if !awaited {
            log::debug!(
                "listing {} dropped: {} is the one awaited",
                request.value(),
                self.request.value()
            );
        }
        awaited
    }

    /// Whether Back has a folder to go to.
    #[must_use]
    pub fn can_go_back(&self) -> bool {
        !self.history.is_empty()
    }

    /// Selects `index` alone, or nothing.
    pub fn select_only(&mut self, index: Option<usize>) {
        self.selected = index;
        self.marked.clear();
        self.cursor = None;
    }

    /// Shift+Up (`up`) or Shift+Down: the selection grows to the entry above or below the
    /// moving end of the range, the one selected staying where it started.
    pub fn extend_by_one(&mut self, up: bool) {
        let last = self.entries.len().checked_sub(1);
        let Some(last) = last else {
            return;
        };
        let to = match (self.cursor.or(self.selected), up) {
            (Some(at), true) => at.saturating_sub(1),
            (Some(at), false) => (at + 1).min(last),
            (None, _) => 0,
        };
        self.extend_to(to);
        self.cursor = Some(to);
    }

    /// The entry the keyboard is on: the moving end of a Shift range, else the one selected.
    #[must_use]
    pub fn cursor(&self) -> Option<usize> {
        self.cursor.or(self.selected)
    }

    /// The entries selected, the one selected and those with it, in their order.
    #[must_use]
    pub fn chosen(&self) -> Vec<usize> {
        let mut chosen: BTreeSet<usize> = self.marked.clone();
        chosen.extend(self.selected);
        chosen
            .into_iter()
            .filter(|index| *index < self.entries.len())
            .collect()
    }

    /// Ctrl+A: every entry chosen, the one selected staying where it was, or the first.
    pub fn select_all(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let anchor = self.selected.unwrap_or(0);
        self.selected = Some(anchor);
        self.marked = (0..self.entries.len()).filter(|at| *at != anchor).collect();
    }

    /// Ctrl+click on `index`: selected with the others, or no longer.
    pub fn toggle(&mut self, index: usize) {
        if self.selected == Some(index) {
            self.selected = self.marked.pop_first();
        } else if !self.marked.remove(&index) {
            self.marked.extend(self.selected);
            self.selected = Some(index);
        }
    }

    /// Shift+click on `index`: every entry from the one selected to it, the one selected
    /// staying where the range started.
    pub fn extend_to(&mut self, index: usize) {
        let Some(anchor) = self.selected else {
            self.select_only(Some(index));
            return;
        };
        self.marked = (anchor.min(index)..=anchor.max(index))
            .filter(|at| *at != anchor)
            .collect();
    }
}

impl<P, E: Listed + PartialEq + Clone> Pane<P, E> {
    /// How many entries the listing has, and how many once hidden names are left out unless
    /// they show.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (self.listing.len(), self.unhidden_count())
    }

    /// How many entries the listing has once the names starting with a dot are left out,
    /// unless they show, as the C# counts them for its empty states.
    #[must_use]
    pub fn unhidden_count(&self) -> usize {
        self.listing
            .iter()
            .filter(|entry| self.show_hidden || !entry.label().starts_with('.'))
            .count()
    }

    /// Shows `entries`, a new listing, sorted and filtered as the pane is.
    pub fn show(&mut self, entries: Vec<E>) {
        self.listing = entries;
        sort_entries(&mut self.listing, self.sort);
        self.select_only(None);
        self.refresh();
    }

    /// Shows `entries`, a listing that followed another: `wanted`, what an operation just
    /// made, is selected alone when listed, and nothing when the filter hides it; else, the
    /// folder being the `same_folder`, the entries selected stay so. The keyboard's moving
    /// end is given up: the entries it pointed among are others.
    pub(crate) fn show_again(
        &mut self,
        entries: Vec<E>,
        same_folder: bool,
        wanted: Option<&dyn Fn(&E) -> bool>,
    ) {
        let entry = |index: &usize| self.entries.get(*index).filter(|_| same_folder).cloned();
        let chosen = self.selected.as_ref().and_then(entry);
        let marked: Vec<E> = self.marked.iter().filter_map(entry).collect();
        self.show(entries);
        if let Some(wanted) = wanted
            && self.listing.iter().any(wanted)
        {
            self.selected = self.entries.iter().position(wanted);
            return;
        }
        let place = |held: &E| self.entries.iter().position(|e| held.same_entry(e));
        self.selected = chosen.as_ref().and_then(place);
        self.marked = marked.iter().filter_map(place).collect();
        if self.selected.is_none() {
            self.selected = self.marked.pop_first();
        }
    }

    /// The entries selected, the one selected and those with it.
    fn held(&self) -> Vec<E> {
        self.selected
            .iter()
            .chain(&self.marked)
            .filter_map(|&index| self.entries.get(index).cloned())
            .collect()
    }

    /// An operation starts, making `made`.
    pub(crate) fn expect_made(&mut self, made: P) {
        self.made = Some((made, self.held()));
    }

    /// The operation ended: what it made is selected once listed, only when it was made.
    pub(crate) fn operation_ended(&mut self, done: bool) {
        self.select_listed = self.made.take().filter(|_| done);
    }

    /// What the listing about to show selects, unless the selection changed since the
    /// operation that made it started.
    pub(crate) fn take_wanted(&mut self) -> Option<P> {
        let (made, before) = self.select_listed.take()?;
        let now = self.held();
        let unchanged = now.len() == before.len()
            && before
                .iter()
                .all(|entry| now.iter().any(|other| entry.same_entry(other)));
        unchanged.then_some(made)
    }

    /// Sorts the entries by `sort`; the entries selected stay selected.
    pub fn sort_by(&mut self, sort: Sort) {
        self.sort = sort;
        sort_entries(&mut self.listing, sort);
        self.refresh();
    }

    /// Shows only the entries whose name holds `text`, whatever its case.
    pub fn filter_by(&mut self, text: String) {
        self.filter = text;
        self.refresh();
    }

    /// Shows the names starting with a dot, or no longer.
    pub fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
        self.refresh();
    }

    /// `typed` over the list at `now`, as the C# lists' WPF `TextSearch` on the name
    /// (`EmbeddedSftpView.xaml:568-569`, `LocalFileBrowserView.xaml:110-111`): the entry
    /// whose name starts with what was typed is selected alone.
    pub fn type_ahead(&mut self, typed: &str, now: Instant) {
        let names: Vec<&str> = self.entries.iter().map(Listed::label).collect();
        if let Some(index) = self.search.typed(typed, now, &names) {
            self.select_only(Some(index));
        }
    }

    /// Whether `entry` is shown.
    fn shows(&self, entry: &E) -> bool {
        let wanted = self.filter.trim().to_lowercase();
        (self.show_hidden || !entry.label().starts_with('.'))
            && entry.label().to_lowercase().contains(&wanted)
    }

    /// The entries shown again from the listing; those selected and still shown stay
    /// selected.
    fn refresh(&mut self) {
        let entry = |index: &usize| self.entries.get(*index).cloned();
        let chosen = self.selected.as_ref().and_then(entry);
        let marked: Vec<E> = self.marked.iter().filter_map(entry).collect();
        let shown: Vec<E> = self
            .listing
            .iter()
            .filter(|entry| self.shows(entry))
            .cloned()
            .collect();
        self.entries = shown;
        // Other entries, or in another order: the entry matched last is no longer known.
        self.search = TypeAhead::default();
        let place = |wanted: &E| self.entries.iter().position(|e| e == wanted);
        self.selected = chosen.as_ref().and_then(place);
        self.marked = marked.iter().filter_map(place).collect();
        if self.selected.is_none() {
            // The one selected hidden: another selected takes its place.
            self.selected = self.marked.pop_first();
        }
    }
}

/// The remote pane.
pub type RemotePane = Pane<RemotePath, RemoteEntry>;

/// The local pane.
pub type LocalPane = Pane<PathBuf, LocalEntry>;

/// Which way a transfer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Server to this machine.
    Download,
    /// This machine to the server.
    Upload,
}

/// Where a transfer stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferState {
    /// Waiting for the transfer before it in this tab to end: one runs at a time, as the
    /// C# transfer queue.
    Queued,
    /// Its turn came: what it would write is checked against what is there, and asked
    /// about, before it runs.
    Preparing,
    /// Running.
    Running,
    /// Complete.
    Done,
    /// A folder transfer finished with entries left out (links, unusable names, failures).
    Incomplete {
        /// Entries left out.
        skipped: usize,
    },
    /// Stopped by the user; a download can be resumed by starting it again.
    Cancelled,
    /// Failed.
    Failed(FilesError),
}

impl TransferState {
    /// Whether it has ended, whatever the outcome.
    #[must_use]
    pub fn ended(&self) -> bool {
        !matches!(self, Self::Queued | Self::Preparing | Self::Running)
    }

    /// Whether Retry runs it again: it failed or was stopped, as the C# `CanRetry`.
    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(self, Self::Cancelled | Self::Failed(_))
    }
}

/// How often a transfer's speed is measured at most, as the C# `TransferProgressTracker`.
const RATE_SAMPLE: Duration = Duration::from_millis(250);

/// How much a new measure counts against the speed so far, as the C#.
const RATE_SMOOTHING: f64 = 0.3;

/// How fast a transfer goes, measured as the C# `TransferProgressTracker` measures it: at
/// most every quarter second, each measure smoothed into the speed so far.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rate {
    /// The bytes done at the last measure, and when.
    last: Option<(u64, Instant)>,
    bytes_per_second: f64,
}

impl Rate {
    /// `bytes` were done at `now`.
    pub fn sample(&mut self, bytes: u64, now: Instant) {
        let Some((before, then)) = self.last else {
            self.last = Some((bytes, now));
            return;
        };
        let elapsed = now.saturating_duration_since(then);
        if elapsed < RATE_SAMPLE {
            return;
        }
        #[expect(clippy::cast_precision_loss, reason = "a speed shown to three digits")]
        let measured = bytes.saturating_sub(before) as f64 / elapsed.as_secs_f64();
        self.bytes_per_second = if self.bytes_per_second <= 0.0 {
            measured
        } else {
            RATE_SMOOTHING * measured + (1.0 - RATE_SMOOTHING) * self.bytes_per_second
        };
        self.last = Some((bytes, now));
    }

    /// Bytes a second, once measured.
    #[must_use]
    pub fn bytes_per_second(&self) -> Option<f64> {
        (self.bytes_per_second > 0.0).then_some(self.bytes_per_second)
    }

    /// The time left to go from `done` to `total` at this speed; `None` until measured, or
    /// when the size is not known.
    #[must_use]
    pub fn remaining(&self, done: u64, total: Option<u64>) -> Option<Duration> {
        let speed = self.bytes_per_second()?;
        #[expect(clippy::cast_precision_loss, reason = "a time shown to the second")]
        let left = total?.saturating_sub(done) as f64;
        Duration::try_from_secs_f64(left / speed).ok()
    }
}

/// A transfer shown in the tab.
#[derive(Debug, Clone)]
pub struct Transfer {
    /// Identifier.
    pub id: TransferId,
    /// Direction.
    pub direction: Direction,
    /// The file's name, made safe.
    pub label: String,
    /// Bytes done.
    pub bytes: u64,
    /// Size, when known.
    pub total: Option<u64>,
    /// How fast it goes.
    pub rate: Rate,
    /// State.
    pub state: TransferState,
    /// The entry picked, planned again by Retry; none for what could not be picked at all.
    pub picked: Option<PlannedRoot>,
    /// How many entries the walk of a download being prepared found so far, as the C#
    /// "Scanning folders" says it; none before the first report.
    pub scanned: Option<usize>,
    pub(crate) cancel: CancellationToken,
}

/// Why a Files operation failed; shown in the user's language by the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesError {
    /// The server refused, with its own message (made safe).
    Server {
        /// What was refused.
        refusal: Refusal,
        /// The server's message, made safe; may be empty.
        message: String,
    },
    /// The session with the server is over.
    SessionClosed,
    /// The server sent a name that cannot be read, so cannot be sent back.
    NameNotSendable {
        /// Some entries of the folder being deleted may already be gone.
        started: bool,
    },
    /// The server refused another session on the connection: the command did not run.
    SessionRefused,
    /// An FTP replace was interrupted: the old file may be only under this hidden name.
    LeftAside {
        /// The backup's name, made safe.
        name: String,
        /// The server is known to have moved the file there.
        moved: bool,
    },
    /// The transfer stopped short, for no reason it could tell.
    Interrupted,
    /// The file looks like a program, an image or an archive: not opened as text.
    LooksBinary,
    /// The file is larger than the integrated editor opens: the external editor takes it.
    TooLargeForEditor,
    /// The file's byte order mark names an encoding its bytes do not follow.
    NotText,
    /// The local file system failed.
    Local {
        /// Operating system message.
        detail: String,
    },
    /// The local disk is full, as the C# `SftpErrorLocalDiskFull` says it.
    LocalDiskFull,
    /// The server's name cannot be a local file name.
    UnsafeName {
        /// The name, made safe.
        name: String,
        /// Why.
        reason: LocalNameError,
    },
    /// Not a regular file or a folder: a link, a device.
    NotAFile,
    /// A symbolic link: its permissions are not changed, the server would change those of
    /// what it points to.
    IsLink,
    /// The file an upload would replace is not a regular file; it was left as it is.
    DestinationNotAFile,
    /// The file an upload would replace was left as it is.
    ReplaceNotSafe,
    /// A folder holds more entries than a transfer or a delete walks.
    TooLarge,
    /// The name typed cannot be used.
    InvalidName,
    /// An entry of that name exists already.
    Exists,
    /// The permissions typed are not an octal mode, 755 or 4755.
    InvalidPermissions,
    /// The server did not carry out a server-side copy: it runs no POSIX shell with GNU
    /// tools for this account, or the copy failed there. Nothing is copied any other way.
    CopyRefused,
    /// The file changed on the server since it was opened: it was left as it is.
    ChangedOnServer,
    /// The file is larger than what is edited: it is downloaded instead.
    FileTooLarge,
    /// The folder a file is edited in could not be kept the user's own: the file was not
    /// opened, as the C# refuses it.
    WorkingFolderUnprotected,
    /// The external editor could not be started.
    EditorFailed {
        /// What the system said, or the path set.
        detail: String,
    },
    /// The external editor set is a shell, a script host or an interpreter: it would run
    /// the file, not show it.
    EditorRunsFiles,
    /// The system's file manager, or the default program of a file of this computer, could
    /// not be started to open it.
    OpenFailed {
        /// What the system said.
        detail: String,
    },
    /// A script was not run from the local file browser: its path holds a character its
    /// interpreter's command line would read as more than part of the path.
    ScriptPathCharacter {
        /// The character, every invisible one written out.
        character: String,
    },
    /// A script was not run from the local file browser: its path is not Unicode text,
    /// which its interpreter could not be handed as it is.
    ScriptPathNotText,
    /// sudo asks for a password and none was given.
    SudoPasswordNeeded,
    /// sudo refused the password.
    SudoPasswordRejected,
    /// sudo on the server wants a terminal (`requiretty`), which is not given to it.
    SudoNeedsTerminal,
    /// The `sudo` found on the server is not the system's: nothing ran as root.
    SudoUntrusted,
    /// The server lacks a GNU coreutils tool the privileged script needs.
    SudoToolingMissing,
    /// sudo did not do it, for a reason it gave in the log.
    SudoFailed,
    /// The account is not allowed to use sudo on the server (not in the sudoers file, not
    /// allowed to authenticate as root).
    SudoNotPermitted,
    /// sudo was not found on the server: not installed, or not on the account's path.
    SudoMissing,
    /// The account is locked out on the server (PAM says its account is locked): no password
    /// would help.
    SudoLockedOut,
    /// Not deleted as root: `/`, a top-level system folder, a home folder itself, or a path
    /// that is not absolute or goes up with `..`.
    SudoProtected,
    /// Not deleted: the entry changed on the server since the delete was confirmed, or is
    /// gone; it was left as it is.
    ChangedSinceConfirmed,
    /// Nothing ran as root on this entry: a symbolic link on the way to it is not trusted (not
    /// owned by root or by the account, or in a folder others can write to).
    SudoPathLink,
    /// Nothing ran as root on this file: it has another hard link, in a folder others can
    /// write to.
    SudoHardLink,
    /// Nothing ran as root on this entry: a pipe, a socket or a device.
    SudoSpecialFile,
    /// Not deleted as root: the entry is a mount point, or a folder holding one.
    SudoMountPoint,
    /// Nothing was changed as root: a folder on the way or the entry itself was swapped while
    /// the script checked it.
    SudoChangedDuring,
    /// Nothing was replaced as root: the content reached the server incomplete or with extra
    /// data; the file was left as it is.
    SudoIncompleteContent,
    /// Nothing ran as root on this file: the server would not link it for the check.
    SudoPinFailed,
    /// A folder pasted into itself or one of its own folders.
    PasteIntoItself {
        /// The folder's name, made safe.
        name: String,
    },
    /// A link or a junction of this computer pasted: not copied through, as the C# refuses
    /// it.
    PasteLink {
        /// Its name, made safe.
        name: String,
    },
}

impl FilesError {
    /// Whether sudo's refusal is about the password: one is wanted, or the one given
    /// refused. Nothing ran as root.
    #[must_use]
    pub fn is_sudo_password(&self) -> bool {
        matches!(self, Self::SudoPasswordNeeded | Self::SudoPasswordRejected)
    }

    /// What the local file system said, `error`: a full disk told apart from the rest, as
    /// the C# `IsLocalDiskFull`.
    #[must_use]
    pub fn local(error: &std::io::Error) -> Self {
        Self::from(&RemoteError::local(error))
    }

    /// Whether no other entry of the same run could do better as root: sudo's password was
    /// refused or is missing, sudo wants a terminal, is not the system's, or lacks its
    /// tooling. The run then stops trying as root instead of asking again for each entry, as
    /// the C# 2026.111601 does (its stop list: not permitted, sudo missing, password refused or
    /// unavailable, tooling missing). A timeout or a refused command stays per entry.
    #[must_use]
    pub const fn stops_sudo(&self) -> bool {
        matches!(
            self,
            Self::SudoPasswordNeeded
                | Self::SudoPasswordRejected
                | Self::SudoNeedsTerminal
                | Self::SudoUntrusted
                | Self::SudoToolingMissing
                | Self::SudoNotPermitted
                | Self::SudoMissing
                | Self::SudoLockedOut
                | Self::SessionRefused
        )
    }
}

impl From<&RemoteError> for FilesError {
    fn from(error: &RemoteError) -> Self {
        match error {
            RemoteError::Refused { refusal, message } => Self::Server {
                refusal: *refusal,
                message: server_text(&String::from_utf8_lossy(message)),
            },
            RemoteError::Local { detail } => Self::Local {
                detail: detail.clone(),
            },
            RemoteError::LocalDiskFull => Self::LocalDiskFull,
            RemoteError::NotAFile => Self::NotAFile,
            RemoteError::IsLink => Self::IsLink,
            RemoteError::LocalExists => Self::Exists,
            RemoteError::DestinationNotAFile => Self::DestinationNotAFile,
            RemoteError::ReplaceNotSafe => Self::ReplaceNotSafe,
            RemoteError::NameNotSendable { started } => Self::NameNotSendable { started: *started },
            RemoteError::LeftAside { backup, moved } => Self::LeftAside {
                name: server_text(&heimdall_files::display_bytes(backup)),
                moved: *moved,
            },
            RemoteError::Changed => Self::ChangedOnServer,
            RemoteError::FileTooLarge => Self::FileTooLarge,
            RemoteError::TooLarge => Self::TooLarge,
            // A cancel is a state of the transfer, not a failure: callers handle it first.
            RemoteError::SessionClosed | RemoteError::Cancelled => Self::SessionClosed,
        }
    }
}

/// The Files tab's state.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per state of its own: panes shown, a look running, the sudo mode"
)]
pub struct FilesPane {
    /// The session with the server, once open.
    pub client: Option<RemoteSession>,
    /// The SSH connection under an SFTP session, to run commands on the server; none for
    /// FTP.
    pub shell: Option<heimdall_ssh::Connection>,
    /// Server side.
    pub remote: RemotePane,
    /// Local side.
    pub local: LocalPane,
    /// Transfers, oldest first.
    pub transfers: Vec<Transfer>,
    /// What waits its turn, in order.
    pub(crate) queue: VecDeque<Waiting>,
    /// The pane keys act on: the last one clicked or chosen.
    pub focus: Side,
    /// This computer's pane is hidden, the server's alone shown, as the C# SFTP pane docked
    /// beside a shell shows it; shown again with its toggle.
    pub local_hidden: bool,
    /// This computer's pane alone, with no server behind it: the local file browser docked
    /// beside a local shell, as the C# `LocalFileBrowserView`. Its server pane is never
    /// shown nor given the keys.
    pub local_only: bool,
    /// The server's folders bookmarked in this tab, in the order they were, as the C#
    /// Files tab keeps them: for the session.
    pub bookmarks: Vec<RemotePath>,
    /// What stops the server-side copy running, while one runs: one at a time.
    pub copying: Option<CancellationToken>,
    /// The server's files being edited with an external editor; kept while the tab is
    /// open, connected or not.
    pub edits: Vec<crate::external_edit::EditSession>,
    /// A look at the files being edited runs: one at a time.
    pub checking_edits: bool,
    /// The password sudo took for this tab, kept until the tab's session ends, sudo
    /// refuses it or the sudo mode is turned off, as the user chose; never shown, wiped
    /// when dropped.
    pub sudo_password: Option<crate::sudo_edit::SudoPassword>,
    /// The server pane's sudo mode, as the C# "sudo" toggle: its folders listed as root, its
    /// entries deleted as root once confirmed, permissions changed as root when refused.
    /// Only ever turned on by the user, and only over SSH: unlike the C#, which escalates a
    /// listing, a delete or a change refused for permissions by itself, nothing here runs
    /// as root unless asked for. Off with the session.
    pub sudo_mode: bool,
    /// What this pane did as root, behind its badge: kept when the sudo mode is turned off
    /// and when the tab connects again.
    pub root_log: crate::root_log::RootLog,
    /// The edits of the look running, as it started: the local copy, the server's file and
    /// whether it was privileged, so its save runs as root.
    pub(crate) root_checks: Vec<(PathBuf, RemotePath, bool)>,
    /// The saves sent with sudo and not answered yet, likewise.
    pub(crate) root_saves: Vec<(PathBuf, RemotePath)>,
    /// The server's file open in the integrated editor, shown in place of the lists: one
    /// at a time, as the C#.
    pub editor: Option<crate::integrated_edit::IntegratedEdit>,
    /// What saving over each file opened in an editor loses, when something is known to be:
    /// asked as it was opened.
    pub losses: std::collections::HashMap<RemotePath, heimdall_files::loss_probe::Losses>,
    /// The delete or the change of permissions running over several entries, one at a
    /// time: one per tab.
    pub batch: Option<Batch>,
    /// Following the working folder of the SSH shell beside it, as the C# "cwd" toggle of
    /// an SFTP pane; none over FTP, which the C# never lets follow. The local file browser
    /// has one too, following the local shell it is docked beside.
    pub follow: Option<ShellFollow>,
    /// The server pane's listings over FTP, one on its way at most.
    pub(crate) remote_listings: ListingQueue<crate::Effect>,
}

/// An SFTP pane following the working folder its SSH shell reports (OSC 7), as the C#
/// `SftpFollowSshDirectory` of a pane, or the local file browser following its local
/// shell's: on or off for this pane alone, seeded from the setting when the pane opens, its
/// toggle never changing the setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellFollow {
    /// The pane goes where the shell reports it is.
    pub on: bool,
    /// The folder the pane last went to after the shell: the same folder reported again,
    /// at each prompt, is not listed again, and the user browsing elsewhere stays there
    /// until the shell moves. Forgotten when the toggle is turned on, the next report then
    /// followed whatever it names.
    pub followed: Option<String>,
}

impl ShellFollow {
    /// Following, or not, as the setting says, nothing followed yet.
    #[must_use]
    pub fn seeded(on: bool) -> Self {
        Self { on, followed: None }
    }
}

/// What a run of entries goes through, one after another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchKind {
    /// Each is deleted, a folder with all it holds.
    Delete,
    /// Each is given the same permission bits.
    Permissions,
}

/// A delete or a change of permissions of entries of one pane, carried out one entry at a
/// time, as the C# deletes them: what it is at, what failed, and whether it was stopped.
#[derive(Debug)]
pub struct Batch {
    /// The pane.
    pub side: Side,
    /// What is done to each.
    pub kind: BatchKind,
    /// How many entries in all.
    pub total: usize,
    /// How many are done, those that failed included.
    pub done: usize,
    /// The entry being worked on, as the pane names it.
    pub current: String,
    /// Those that failed, with why, in order.
    pub failures: Vec<(String, FilesError)>,
    /// Stop asked: the entry being worked on finishes, no other starts.
    pub stopping: bool,
    /// A sudo failure no later entry can change was met (see [`FilesError::stops_sudo`]):
    /// no entry is tried as root any more in this run, as the C# stops asking per file.
    pub sudo_stopped: bool,
    /// The failure that stopped sudo, said again for each root-only entry not tried.
    sudo_stop_reason: Option<FilesError>,
    /// How many entries that needed root were not tried as root once sudo was stopped.
    pub not_tried_as_root: usize,
    /// The entries left, in order, each with its name.
    left: VecDeque<(String, FileOperation)>,
}

impl Batch {
    /// A run of `kind` over `entries`, the first one being worked on, handed back to start;
    /// `None` for none.
    #[must_use]
    pub fn start(
        side: Side,
        kind: BatchKind,
        entries: Vec<(String, FileOperation)>,
    ) -> Option<(Self, FileOperation)> {
        let total = entries.len();
        let mut left: VecDeque<(String, FileOperation)> = entries.into();
        let (current, first) = left.pop_front()?;
        Some((
            Self {
                side,
                kind,
                total,
                done: 0,
                current,
                failures: Vec::new(),
                stopping: false,
                sudo_stopped: false,
                sudo_stop_reason: None,
                not_tried_as_root: 0,
                left,
            },
            first,
        ))
    }

    /// The entry being worked on ended with `result`: the next one to start, unless none
    /// is left or a stop was asked.
    pub fn step(&mut self, result: Result<(), FilesError>) -> Option<FileOperation> {
        self.done += 1;
        if let Err(error) = result {
            if error.stops_sudo() && self.sudo_stop_reason.is_none() {
                self.sudo_stopped = true;
                self.sudo_stop_reason = Some(error.clone());
            }
            self.failures.push((self.current.clone(), error));
        }
        if self.stopping {
            return None;
        }
        loop {
            let (name, next) = self.left.pop_front()?;
            if !self.sudo_stopped {
                self.current = name;
                return Some(next);
            }
            match next {
                // Only root was asked for: root is not tried again, as the C# does; the entry
                // is tried once with the account's own rights when the operation carries its
                // session, and says why root was not tried when it cannot.
                FileOperation::RemoteSudoRemove { client, path, .. } => {
                    self.not_tried_as_root += 1;
                    if let Some(client) = client {
                        self.current = name;
                        return Some(FileOperation::RemoteRemove { client, path });
                    }
                    let reason = self
                        .sudo_stop_reason
                        .clone()
                        .unwrap_or(FilesError::SudoFailed);
                    self.done += 1;
                    self.failures.push((name, reason));
                }
                // Tried with the account's own rights, as the C# does for the rest.
                FileOperation::RemoteSetPermissions {
                    client,
                    path,
                    mode,
                    sudo: Some(_),
                } => {
                    self.not_tried_as_root += 1;
                    self.current = name;
                    return Some(FileOperation::RemoteSetPermissions {
                        client,
                        path,
                        mode,
                        sudo: None,
                    });
                }
                other => {
                    self.current = name;
                    return Some(other);
                }
            }
        }
    }

    /// What the run comes to, once over: nothing to say when every entry was done.
    #[must_use]
    pub fn outcome(&self) -> Option<BatchOutcome> {
        if self.done < self.total {
            return Some(BatchOutcome::Stopped {
                kind: self.kind,
                done: self.done - self.failures.len(),
                total: self.total,
            });
        }
        let (name, reason) = self.failures.first()?;
        Some(BatchOutcome::Failed {
            kind: self.kind,
            failed: self.failures.len(),
            total: self.total,
            first: name.clone(),
            reason: reason.clone(),
            not_tried_as_root: self.not_tried_as_root,
        })
    }
}

/// What a delete or a change of permissions of several entries came to, when not all went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOutcome {
    /// Some entries could not be done: the first one, and why, named.
    Failed {
        /// What was done to them.
        kind: BatchKind,
        /// How many failed.
        failed: usize,
        /// How many there were.
        total: usize,
        /// The first that failed, as the pane names it.
        first: String,
        /// Why it failed.
        reason: FilesError,
        /// How many entries were not tried as root again after sudo failed for a reason no
        /// entry could change, as the C# says.
        not_tried_as_root: usize,
    },
    /// The user stopped it.
    Stopped {
        /// What was done to them.
        kind: BatchKind,
        /// How many were done.
        done: usize,
        /// How many there were.
        total: usize,
    },
}

impl FilesPane {
    /// A pane starting locally in `local`, remotely in the server's starting folder.
    #[must_use]
    pub fn new(local: PathBuf) -> Self {
        Self {
            client: None,
            shell: None,
            remote: Pane::new(RemotePath::from(".")),
            local: Pane::new(local),
            transfers: Vec::new(),
            queue: VecDeque::new(),
            focus: Side::Local,
            local_hidden: false,
            local_only: false,
            bookmarks: Vec::new(),
            copying: None,
            edits: Vec::new(),
            checking_edits: false,
            sudo_password: None,
            sudo_mode: false,
            root_log: crate::root_log::RootLog::default(),
            root_checks: Vec::new(),
            root_saves: Vec::new(),
            losses: std::collections::HashMap::new(),
            editor: None,
            batch: None,
            follow: None,
            remote_listings: ListingQueue::default(),
        }
    }

    /// The local file browser docked beside a local shell: this computer's pane alone,
    /// starting in `local`, with the keys.
    #[must_use]
    pub fn local_browser(local: PathBuf) -> Self {
        Self {
            local_only: true,
            ..Self::new(local)
        }
    }

    /// Shows this computer's pane beside the server's, or hides it: the keys then act on the
    /// server's. The local file browser, having no server pane, keeps its own.
    pub fn show_local(&mut self, shown: bool) {
        if self.local_only {
            return;
        }
        self.local_hidden = !shown;
        if !shown {
            self.focus = Side::Remote;
        }
    }

    /// The selected entry of the focused pane, and how many entries it holds.
    #[must_use]
    pub fn focused(&self) -> (Option<usize>, usize) {
        match self.focus {
            Side::Remote => (self.remote.selected, self.remote.entries.len()),
            Side::Local => (self.local.selected, self.local.entries.len()),
        }
    }

    /// Cancels every running transfer and drops the session.
    pub(crate) fn stop(&mut self) {
        self.stop_transfers();
        if let Some(copying) = self.copying.take() {
            copying.cancel();
        }
        self.client = None;
        self.shell = None;
        self.sudo_password = None;
        self.sudo_mode = false;
        self.remote_listings.clear();
    }

    /// Transfers still running, waiting their turn or prepared again.
    #[must_use]
    pub fn running(&self) -> usize {
        self.transfers
            .iter()
            .filter(|transfer| !transfer.state.ended())
            .count()
    }

    /// Stops every transfer: those not ended are said cancelled, so Retry can run them.
    fn stop_transfers(&mut self) {
        self.queue.clear();
        for transfer in &mut self.transfers {
            transfer.cancel.cancel();
            if !transfer.state.ended() {
                transfer.state = TransferState::Cancelled;
            }
        }
    }

    /// The transfers listed, every one stopped, for the pane of the connection opened again
    /// in this one's place: Retry runs them there.
    pub(crate) fn hand_over_transfers(&mut self) -> Vec<Transfer> {
        self.stop_transfers();
        std::mem::take(&mut self.transfers)
    }

    /// Stops what waits, the session being over: what is planned stops, what waits is said
    /// cancelled, to be retried; what runs ends by itself.
    pub(crate) fn cancel_waiting(&mut self) {
        self.queue.clear();
        for transfer in &mut self.transfers {
            if matches!(
                transfer.state,
                TransferState::Queued | TransferState::Preparing
            ) {
                transfer.cancel.cancel();
                transfer.state = TransferState::Cancelled;
            }
        }
    }

    /// Stops transfer `id`: a waiting one never starts, one being planned stops with the
    /// entries planned with it, as the C# job, and a running one stops where it stands.
    pub(crate) fn cancel_transfer(&mut self, id: TransferId) {
        let Some(transfer) = self.transfers.iter_mut().find(|t| t.id == id) else {
            return;
        };
        match transfer.state {
            TransferState::Queued => {
                transfer.state = TransferState::Cancelled;
                self.queue
                    .retain(|waiting| !matches!(waiting, Waiting::Run(queued, _) if *queued == id));
            }
            TransferState::Preparing => {
                transfer.cancel.cancel();
                // One plan at a time: every entry being planned is this one's.
                for transfer in &mut self.transfers {
                    if transfer.state == TransferState::Preparing {
                        transfer.state = TransferState::Cancelled;
                    }
                }
            }
            _ => transfer.cancel.cancel(),
        }
    }

    /// Whether `id` is listed and being planned.
    pub(crate) fn preparing(&self, id: TransferId) -> bool {
        self.transfers
            .iter()
            .any(|transfer| transfer.id == id && transfer.state == TransferState::Preparing)
    }

    /// What comes next, once nothing runs or is planned: a transfer to run, said running, or
    /// entries to plan, said being planned. What was cancelled while waiting is left out.
    pub(crate) fn next_waiting(&mut self) -> Option<Waiting> {
        if self.transfers.iter().any(|transfer| {
            matches!(
                transfer.state,
                TransferState::Running | TransferState::Preparing
            )
        }) {
            return None;
        }
        while let Some(waiting) = self.queue.pop_front() {
            match waiting {
                Waiting::Run(id, request) => {
                    if let Some(transfer) = self
                        .transfers
                        .iter_mut()
                        .find(|t| t.id == id && t.state == TransferState::Queued)
                    {
                        transfer.state = TransferState::Running;
                        return Some(Waiting::Run(id, request));
                    }
                }
                Waiting::Plan(mut request) => {
                    let mut roots = Vec::new();
                    let mut rows = Vec::new();
                    for (mut picked, id) in request.roots.drain(..).zip(request.rows.drain(..)) {
                        let Some(transfer) = self
                            .transfers
                            .iter_mut()
                            .find(|t| t.id == id && t.state == TransferState::Queued)
                        else {
                            continue;
                        };
                        if request.direction == Direction::Upload {
                            picked.read_again();
                            transfer.total = picked.total;
                        }
                        transfer.state = TransferState::Preparing;
                        transfer.cancel = request.cancel.clone();
                        roots.push(picked);
                        rows.push(id);
                    }
                    if !rows.is_empty() {
                        request.roots = roots;
                        request.rows = rows;
                        return Some(Waiting::Plan(request));
                    }
                }
            }
        }
        None
    }
}

/// What waits its turn in a Files tab, one thing at a time, as the C# transfer queue.
#[derive(Debug)]
pub enum Waiting {
    /// Entries picked, planned and asked about once their turn comes, as the C# job: what
    /// is in the way is what is there then.
    Plan(Box<PlanRequest>),
    /// One entry planned and answered, to run.
    Run(TransferId, Box<TransferRequest>),
}

/// Folders first, then by name, ignoring case.
pub fn sort_remote(entries: &mut [RemoteEntry]) {
    sort_entries(entries, Sort::default());
}

/// Folders first, then by name, ignoring case.
pub fn sort_local(entries: &mut [LocalEntry]) {
    sort_entries(entries, Sort::default());
}

/// The local name a download of `remote_name` gets.
///
/// # Errors
///
/// [`FilesError::UnsafeName`] when the name cannot be used here.
pub fn download_name(remote_name: &[u8]) -> Result<LocalName, FilesError> {
    LocalName::from_remote(remote_name, Rules::native()).map_err(|reason| FilesError::UnsafeName {
        name: server_text(&display_bytes(remote_name)),
        reason,
    })
}

// ---- the work the UI runs for the application's effects -------------------------------

/// A remote folder listed: the folder, absolute; its entries, sorted; and what was left out.
pub type RemoteListing = (RemotePath, Vec<RemoteEntry>, LeftOut);

/// Lists remote folder `path`, first resolved to its absolute form.
///
/// # Errors
///
/// [`FilesError`] from the server.
pub async fn list_remote(
    client: RemoteSession,
    path: RemotePath,
) -> Result<RemoteListing, FilesError> {
    let absolute = client
        .canonical(&path)
        .await
        .map_err(|e| FilesError::from(&e))?;
    let listed = client
        .list_counted(&absolute)
        .await
        .map_err(|e| FilesError::from(&e))?;
    let mut entries: Vec<RemoteEntry> = listed
        .items
        .into_iter()
        .map(RemoteEntry::from_listing)
        .collect();
    sort_remote(&mut entries);
    Ok((absolute, entries, listed.left_out))
}

/// The kind of a local entry of `file_type`, a link not followed.
pub(crate) fn local_kind(file_type: std::fs::FileType) -> EntryKind {
    if file_type.is_symlink() {
        EntryKind::Link
    } else if file_type.is_dir() {
        EntryKind::Directory
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other(local_special(file_type))
    }
}

/// What a local entry that is neither a file, a folder nor a link is.
#[cfg(unix)]
fn local_special(file_type: std::fs::FileType) -> Special {
    use std::os::unix::fs::FileTypeExt as _;
    if file_type.is_fifo() {
        Special::Pipe
    } else if file_type.is_socket() {
        Special::Socket
    } else if file_type.is_char_device() || file_type.is_block_device() {
        Special::Device
    } else {
        Special::Unknown
    }
}

/// What a local entry that is neither a file, a folder nor a link is: Windows says none.
#[cfg(not(unix))]
fn local_special(_file_type: std::fs::FileType) -> Special {
    Special::Unknown
}

fn list_local_now(path: &Path) -> Result<Vec<LocalEntry>, FilesError> {
    let local = |error: std::io::Error| FilesError::Local {
        detail: error.to_string(),
    };
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(path).map_err(local)? {
        let entry = entry.map_err(local)?;
        // Links are shown as links, never followed.
        let Ok(metadata) = entry.path().symlink_metadata() else {
            continue;
        };
        let name = entry.file_name();
        entries.push(LocalEntry {
            label: name.to_string_lossy().into_owned(),
            name,
            kind: local_kind(metadata.file_type()),
            size: metadata.is_file().then_some(metadata.len()),
            modified: metadata.modified().ok(),
        });
    }
    sort_local(&mut entries);
    Ok(entries)
}

/// Lists local folder `path`.
///
/// # Errors
///
/// [`FilesError::Local`].
pub async fn list_local(path: PathBuf) -> Result<(PathBuf, Vec<LocalEntry>), FilesError> {
    tokio::task::spawn_blocking(move || list_local_now(&path).map(|entries| (path, entries)))
        .await
        .unwrap_or_else(|error| {
            Err(FilesError::Local {
                detail: error.to_string(),
            })
        })
}

/// What a running transfer reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    /// Bytes done so far.
    Progress(u64),
    /// Finished: `Ok` when complete, [`TransferState::Cancelled`] or a failure otherwise.
    Finished(TransferState),
}

/// A transfer to run.
#[derive(Debug, Clone)]
pub struct TransferRequest {
    /// Session.
    pub client: RemoteSession,
    /// Direction.
    pub direction: Direction,
    /// Remote file.
    pub remote: RemotePath,
    /// Local file.
    pub local: PathBuf,
    /// Replace an existing target, the user having confirmed; without it a target found at
    /// the end of a file transfer is left as it is.
    pub replace: bool,
    /// A folder with everything in it, rather than one file.
    pub folder: bool,
    /// A folder's files and folders, in order, as planned and answered.
    pub steps: Vec<Ready>,
    /// Entries the folder's plan left out: links, special files, unusable names.
    pub left_out: usize,
    /// Stops it.
    pub cancel: CancellationToken,
}

/// The entries a transfer is planned for, before anything is written.
#[derive(Debug, Clone)]
pub struct PlanRequest {
    /// Session.
    pub client: RemoteSession,
    /// Direction.
    pub direction: Direction,
    /// The entries picked, both ends, with what the transfers list shows of each.
    pub roots: Vec<PlannedRoot>,
    /// The transfers listing the entries, in the same order.
    pub rows: Vec<TransferId>,
    /// The SSH connection under an SFTP session, to ask what an upload over a file there
    /// would lose; none over FTP.
    pub shell: Option<heimdall_ssh::Connection>,
    /// Stops the plan.
    pub cancel: CancellationToken,
}

/// One entry picked for a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRoot {
    /// Both ends.
    pub root: Root,
    /// Its name, made safe.
    pub label: String,
    /// Its size when known: a file's, never a folder's.
    pub total: Option<u64>,
}

impl PlannedRoot {
    /// What is uploaded read as it is now, its turn come: its size and time.
    fn read_again(&mut self) {
        let Ok(metadata) = self.root.local.metadata() else {
            return;
        };
        self.root.stamp.modified = metadata.modified().ok();
        if self.root.kind == heimdall_files::conflict::Kind::File {
            self.root.stamp.size = Some(metadata.len());
            self.total = Some(metadata.len());
        }
    }
}

/// Plans `request` whole: every file and folder it would write, checked against what the
/// destination holds.
///
/// # Errors
///
/// [`FilesError`] when the session ends or the walk is too large.
pub async fn plan_transfer(request: PlanRequest) -> Result<Plan, FilesError> {
    plan_transfer_reporting(request, &mut |_| {}).await
}

/// Plans `request` as [`plan_transfer`] does, a download's walk saying to `scanned` how
/// many entries it found so far.
async fn plan_transfer_reporting(
    request: PlanRequest,
    scanned: &mut (dyn FnMut(usize) + Send),
) -> Result<Plan, FilesError> {
    let roots: Vec<Root> = request
        .roots
        .into_iter()
        .map(|planned| planned.root)
        .collect();
    let plan = match request.direction {
        Direction::Download => {
            request
                .client
                .plan_download_reporting(&roots, &request.cancel, scanned)
                .await
        }
        Direction::Upload => request.client.plan_upload(&roots, &request.cancel).await,
    };
    let mut plan = plan.map_err(|error| FilesError::from(&error))?;
    if request.direction == Direction::Upload
        && let Some(shell) = &request.shell
    {
        ask_losses(shell, &mut plan, &request.cancel).await;
    }
    Ok(plan)
}

/// What replacing each file in the way of an upload would lose, asked once for them all.
async fn ask_losses(shell: &heimdall_ssh::Connection, plan: &mut Plan, cancel: &CancellationToken) {
    let (indices, files): (Vec<usize>, Vec<crate::loss::Replaced>) = plan
        .conflicts()
        .filter(|(_, step, checked)| {
            step.kind == heimdall_files::conflict::Kind::File
                && checked.in_the_way == Some(heimdall_files::conflict::Kind::File)
        })
        .map(|(index, step, _)| {
            let there = plan.existing(index);
            let file = crate::loss::Replaced {
                path: step.remote.clone(),
                size: there.and_then(|stamp| stamp.size),
                modified: there
                    .and_then(|stamp| stamp.modified)
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|since| since.as_secs()),
            };
            (index, file)
        })
        .unzip();
    let found = crate::loss::probe_losses(shell, &files, cancel).await;
    plan.set_losses(indices.into_iter().zip(found).collect());
}

/// What planning a transfer reports.
#[derive(Debug)]
pub enum PlanEvent {
    /// A download's walk found this many entries so far, as the C# `ReportDownloadScan`.
    Scanned(usize),
    /// The plan, or why there is none. Last event.
    Planned(Result<Plan, FilesError>),
}

/// Plans `request` on the current tokio runtime; what it reports arrives on the stream,
/// which ends after [`PlanEvent::Planned`].
#[must_use]
pub fn plan_events(request: PlanRequest) -> ReceiverStream<PlanEvent> {
    let (events, receiver) = mpsc::channel(TRANSFER_QUEUE_LENGTH);
    tokio::spawn(async move {
        let reports = events.clone();
        // A report the window has not read yet is passed over: the next one says more.
        let mut scanned = move |entries| {
            let _ = reports.try_send(PlanEvent::Scanned(entries));
        };
        let result = plan_transfer_reporting(request, &mut scanned).await;
        let _ = events.send(PlanEvent::Planned(result)).await;
    });
    ReceiverStream::new(receiver)
}

/// Runs a transfer on the current tokio runtime; its events arrive on the stream, which
/// ends after [`TransferEvent::Finished`]. Progress comes at most ten times a second.
#[must_use]
pub fn transfer_events(request: TransferRequest) -> ReceiverStream<TransferEvent> {
    let (events, receiver) = mpsc::channel(TRANSFER_QUEUE_LENGTH);
    let reports = events.clone();
    let work = tokio::spawn(async move {
        let events = reports;
        let mut last: Option<Instant> = None;
        let progress = |bytes: u64| {
            if last.is_none_or(|sent| sent.elapsed() >= PROGRESS_INTERVAL) {
                last = Some(Instant::now());
                let _ = events.try_send(TransferEvent::Progress(bytes));
            }
        };
        if request.folder {
            match run_folder(&request, progress).await {
                Ok(0) => TransferState::Done,
                Ok(skipped) => TransferState::Incomplete { skipped },
                Err(error) => failed(&error),
            }
        } else {
            let result = match request.direction {
                Direction::Download => {
                    request
                        .client
                        .download_with(
                            &request.remote,
                            &request.local,
                            request.replace,
                            &request.cancel,
                            progress,
                        )
                        .await
                }
                Direction::Upload => {
                    request
                        .client
                        .upload(
                            &request.local,
                            &request.remote,
                            request.replace,
                            &request.cancel,
                            progress,
                        )
                        .await
                }
            };
            match result {
                Ok(bytes) => {
                    let _ = events.send(TransferEvent::Progress(bytes)).await;
                    TransferState::Done
                }
                Err(error) => failed(&error),
            }
        }
    });
    tokio::spawn(async move {
        // A transfer that stopped short still ends: the transfers waiting behind it run.
        let state = work
            .await
            .unwrap_or(TransferState::Failed(FilesError::Interrupted));
        let _ = events.send(TransferEvent::Finished(state)).await;
    });
    ReceiverStream::new(receiver)
}

/// How a transfer that did not complete ended: a cancel is a state, not a failure.
fn failed(error: &RemoteError) -> TransferState {
    match error {
        RemoteError::Cancelled => TransferState::Cancelled,
        other => TransferState::Failed(FilesError::from(other)),
    }
}

/// Runs a folder transfer's planned steps; returns how many entries it left out.
async fn run_folder(
    request: &TransferRequest,
    progress: impl FnMut(u64) + Send,
) -> Result<usize, RemoteError> {
    let download = request.direction == Direction::Download;
    let report = request
        .client
        .run(download, &request.steps, &request.cancel, progress)
        .await?;
    Ok(report.skipped + request.left_out)
}

/// A change to a folder's entries.
#[derive(Debug, Clone)]
pub enum FileOperation {
    /// Create a folder on the server.
    RemoteMakeFolder {
        /// Session.
        client: RemoteSession,
        /// Folder to create.
        path: RemotePath,
    },
    /// Rename on the server; an existing target makes it fail.
    RemoteRename {
        /// Session.
        client: RemoteSession,
        /// Current path.
        from: RemotePath,
        /// New path.
        to: RemotePath,
    },
    /// Delete on the server, a folder with everything in it, never following a link.
    RemoteRemove {
        /// Session.
        client: RemoteSession,
        /// What to delete.
        path: RemotePath,
    },
    /// Create a folder on this computer.
    LocalMakeFolder {
        /// Folder to create.
        path: PathBuf,
    },
    /// Rename on this computer; an existing target makes it fail.
    LocalRename {
        /// Current path.
        from: PathBuf,
        /// New path.
        to: PathBuf,
    },
    /// Delete on this computer, a folder with everything in it, never following a link.
    LocalRemove {
        /// What to delete.
        path: PathBuf,
    },
    /// Copy files and folders of this computer into a folder of it, as
    /// [`crate::local_paste::paste`] does: the local file browser's "Paste".
    LocalPaste {
        /// What to copy, each by its full path.
        sources: Vec<PathBuf>,
        /// The folder they go into.
        folder: PathBuf,
    },
    /// Give an entry on the server new permission bits.
    RemoteSetPermissions {
        /// Session.
        client: RemoteSession,
        /// The entry.
        path: RemotePath,
        /// The bits.
        mode: u32,
        /// While the sudo mode is on: given as root when the server refuses them to the
        /// account, as the C# chmod fallback.
        sudo: Option<crate::sudo_mode::SudoAccess>,
    },
    /// Delete on the server as root, as the sudo mode's delete: only while the entry is
    /// still of the kind and inode it had when the delete was confirmed; a folder with
    /// everything in it on its own file system, never following a link.
    RemoteSudoRemove {
        /// The session of the account itself, for the entry to be tried with the account's
        /// own rights when root is no longer tried in its run.
        client: Option<RemoteSession>,
        /// The connection and the password.
        access: crate::sudo_mode::SudoAccess,
        /// What to delete.
        path: RemotePath,
        /// Its kind, as confirmed.
        kind: EntryKind,
        /// Its inode, as listed when confirmed; none when not listed as root.
        inode: Option<u64>,
        /// The account's home folder, never deleted itself.
        home: Option<RemotePath>,
    },
}

/// The permission bits typed as the C# dialog asks for them, octal: 755, or 4755 with the
/// set-user, set-group and sticky bits.
///
/// # Errors
///
/// [`FilesError::InvalidPermissions`] for anything but one to four octal digits.
pub fn octal_mode(typed: &str) -> Result<u32, FilesError> {
    let typed = typed.trim();
    if typed.is_empty() || typed.len() > 4 || !typed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(FilesError::InvalidPermissions);
    }
    u32::from_str_radix(typed, 8).map_err(|_| FilesError::InvalidPermissions)
}

/// What an entry of the server's pane is, as the C# Properties dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProperties {
    /// Its name, made safe.
    pub name: String,
    /// Its kind.
    pub kind: EntryKind,
    /// Its size.
    pub size: Option<u64>,
    /// Its modification time.
    pub modified: Option<SystemTime>,
    /// Its permission bits.
    pub permissions: Option<u32>,
    /// Its owner's user number.
    pub owner: Option<u32>,
    /// Its owner's name an FTP server gave, made safe.
    pub owner_name: Option<String>,
    /// Its group's number.
    pub group: Option<u32>,
    /// Its whole path, made safe.
    pub path: String,
}

fn local_failure(error: &std::io::Error) -> FilesError {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        FilesError::Exists
    } else {
        FilesError::local(error)
    }
}

fn local_operation(operation: &FileOperation) -> Result<(), FilesError> {
    match operation {
        FileOperation::LocalMakeFolder { path } => {
            std::fs::create_dir(path).map_err(|e| local_failure(&e))
        }
        FileOperation::LocalRename { from, to } => {
            // Renaming never replaces: the check and the rename are two steps, the window
            // between them is the user's own.
            if to.symlink_metadata().is_ok() {
                return Err(FilesError::Exists);
            }
            std::fs::rename(from, to).map_err(|e| local_failure(&e))
        }
        FileOperation::LocalRemove { path } => {
            let metadata = path.symlink_metadata().map_err(|e| local_failure(&e))?;
            // remove_dir_all does not follow links (Rust 1.58 and later); a link itself is
            // removed as a file.
            if metadata.is_dir() {
                std::fs::remove_dir_all(path).map_err(|e| local_failure(&e))
            } else {
                std::fs::remove_file(path).map_err(|e| local_failure(&e))
            }
        }
        FileOperation::LocalPaste { sources, folder } => crate::local_paste::paste(sources, folder),
        _ => Ok(()),
    }
}

impl FileOperation {
    /// What this operation is and on which path, should it run as root: a change of
    /// permissions or a delete of the server.
    #[must_use]
    pub fn root_target(&self) -> Option<(crate::root_log::RootAction, &RemotePath)> {
        use crate::root_log::RootAction;
        match self {
            Self::RemoteSetPermissions { path, .. } => Some((RootAction::Permissions, path)),
            Self::RemoteSudoRemove { path, .. } => Some((RootAction::Delete, path)),
            _ => None,
        }
    }
}

/// Carries out a file operation.
///
/// # Errors
///
/// [`FilesError`] from the server or this computer.
pub async fn file_operation(operation: FileOperation) -> Result<(), FilesError> {
    file_operation_rooted(operation).await.0
}

/// [`file_operation`], also saying whether it ran as root.
pub async fn file_operation_rooted(operation: FileOperation) -> (Result<(), FilesError>, bool) {
    match operation {
        FileOperation::RemoteSetPermissions {
            client,
            path,
            mode,
            sudo,
        } => {
            crate::sudo_mode::chmod_or_sudo_rooted(
                &client,
                sudo.as_ref(),
                &path,
                mode,
                heimdall_files::privileged::Sudo::System,
            )
            .await
        }
        FileOperation::RemoteSudoRemove {
            access,
            path,
            kind,
            inode,
            home,
            ..
        } => {
            crate::sudo_mode::sudo_remove_rooted(
                &access,
                &path,
                (kind, inode),
                home.as_ref(),
                heimdall_files::privileged::Sudo::System,
            )
            .await
        }
        operation => (carry_out(operation).await, false),
    }
}

/// Every operation that never runs as root.
async fn carry_out(operation: FileOperation) -> Result<(), FilesError> {
    match operation {
        FileOperation::RemoteMakeFolder { client, path } => client
            .make_folder(&path)
            .await
            .map_err(|e| FilesError::from(&e)),
        FileOperation::RemoteRename { client, from, to } => client
            .rename(&from, &to)
            .await
            .map_err(|e| FilesError::from(&e)),
        FileOperation::RemoteRemove { client, path } => {
            client.remove(&path).await.map_err(|e| FilesError::from(&e))
        }
        local => tokio::task::spawn_blocking(move || local_operation(&local))
            .await
            .unwrap_or_else(|error| {
                Err(FilesError::Local {
                    detail: error.to_string(),
                })
            }),
    }
}

/// Moves each entry of the server to its new path, one after another, by a rename that
/// never replaces what is there; one failing leaves the others to go on.
pub async fn move_remote(
    client: RemoteSession,
    moves: Vec<(RemotePath, RemotePath)>,
) -> Vec<(RemotePath, Result<(), FilesError>)> {
    crate::session_log::move_remote_recorded(client, moves, None).await
}

/// An entry of the server to copy on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopySource {
    /// Its full path.
    pub path: RemotePath,
    /// A folder, copied whole; otherwise a regular file.
    pub folder: bool,
}

/// Longest one server-side copy may run, as the C# allows.
pub const COPY_TIMEOUT: Duration = Duration::from_mins(10);

/// What a copy script is given to: a POSIX shell reading it on its input, whatever the
/// account's login shell.
const COPY_SHELL: &str = "sh -s";

/// Copies each of `sources` into `folder` on the server itself, one after another, under
/// its own name or, taken, its first free copy name ("a (copy).txt"); the first failure
/// stops the rest, as the C# does. Each result names the copy made.
pub async fn copy_remote(
    client: RemoteSession,
    shell: Option<heimdall_ssh::Connection>,
    sources: Vec<CopySource>,
    folder: RemotePath,
    cancel: CancellationToken,
) -> Vec<(RemotePath, Result<RemotePath, FilesError>)> {
    crate::session_log::copy_remote_recorded(client, shell, sources, folder, cancel, None).await
}

/// Copies `source` into `folder` on the server itself, as [`copy_remote`] does each entry.
pub(crate) async fn copy_one(
    client: &RemoteSession,
    shell: Option<&heimdall_ssh::Connection>,
    source: &CopySource,
    folder: &RemotePath,
    cancel: &CancellationToken,
) -> Result<RemotePath, FilesError> {
    use heimdall_files::server_copy::{CopyKind, copy_script, is_same_or_inside, random_token};

    let shell = shell.ok_or(FilesError::CopyRefused)?;
    let name = source.path.file_name().ok_or(FilesError::NotAFile)?;
    if source.folder && is_same_or_inside(source.path.as_bytes(), folder.as_bytes()) {
        return Err(FilesError::PasteIntoItself {
            name: server_text(&display_bytes(name)),
        });
    }
    let listed = |items: Vec<RemoteItem>| -> Vec<(Vec<u8>, ItemKind)> {
        items
            .into_iter()
            .map(|item| (item.name, item.kind))
            .collect()
    };
    let taken = listed(
        client
            .list(folder)
            .await
            .map_err(|e| FilesError::from(&e))?,
    );
    let is_taken = |name: &[u8]| taken.iter().any(|(found, _)| found == name);
    let free = if is_taken(name) {
        heimdall_files::conflict::copy_names(name)
            .find(|candidate| !is_taken(candidate))
            .ok_or(FilesError::Exists)?
    } else {
        name.to_vec()
    };
    let destination = folder.join(&free);
    let (kind, expected) = if source.folder {
        (CopyKind::Folder, ItemKind::Directory)
    } else {
        (CopyKind::File, ItemKind::File)
    };
    let marker = random_token().ok_or(FilesError::CopyRefused)?;
    let script = copy_script(source.path.as_bytes(), destination.as_bytes(), kind, marker)
        .map_err(|_| FilesError::InvalidName)?;
    let ended = shell
        .run_command(COPY_SHELL, &script.script, COPY_TIMEOUT, cancel.clone())
        .await
        .map_err(|error| match error {
            heimdall_ssh::ConnectError::CommandRefused | heimdall_ssh::ConnectError::Timeout => {
                FilesError::CopyRefused
            }
            heimdall_ssh::ConnectError::ChannelRefused(_) => FilesError::SessionRefused,
            _ => FilesError::SessionClosed,
        })?;
    if ended.status != Some(0) || ended.stdout != script.done {
        log::warn!(
            "server-side copy refused: status {:?}, {}",
            ended.status,
            String::from_utf8_lossy(&ended.stderr).trim()
        );
        return Err(FilesError::CopyRefused);
    }
    // The script's word is checked against the server's listing: the copy is there, and is
    // what it should be.
    let listed = listed(
        client
            .list(folder)
            .await
            .map_err(|e| FilesError::from(&e))?,
    );
    if listed.contains(&(free, expected)) {
        Ok(destination)
    } else {
        Err(FilesError::CopyRefused)
    }
}

/// Copies each of `sources`, on `from`'s server, into `folder` on `to`'s, as the C#
/// cross-server paste: each file read into `staging` on this computer, then written where
/// nothing is, under its own name or, taken, its first free copy name; a folder copied whole,
/// its links and special files left out. Nothing on `to` is ever replaced: the write fails
/// instead. The first failure stops the rest. Each result names the copy made.
pub async fn copy_across(
    from: RemoteSession,
    to: RemoteSession,
    sources: Vec<CopySource>,
    folder: RemotePath,
    staging: PathBuf,
    cancel: CancellationToken,
) -> Vec<(RemotePath, Result<RemotePath, FilesError>)> {
    copy_across_counted(from, to, sources, folder, staging, cancel)
        .await
        .results
}

/// What a copy from another server did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Across {
    /// Each source, and the copy made or why not.
    pub results: Vec<(RemotePath, Result<RemotePath, FilesError>)>,
    /// Entries inside the folders copied that were not: links, special files, and names or
    /// listing lines that cannot be used.
    pub left_out: usize,
}

/// As [`copy_across`], counting what a folder held that was not copied.
pub async fn copy_across_counted(
    from: RemoteSession,
    to: RemoteSession,
    sources: Vec<CopySource>,
    folder: RemotePath,
    staging: PathBuf,
    cancel: CancellationToken,
) -> Across {
    let mut results = Vec::with_capacity(sources.len());
    let mut left_out = 0;
    for source in sources {
        let result = copy_across_one(
            &from,
            &to,
            &source,
            &folder,
            &staging,
            &cancel,
            &mut left_out,
        )
        .await;
        let failed = result.is_err();
        results.push((source.path, result));
        if failed {
            break;
        }
    }
    Across { results, left_out }
}

async fn copy_across_one(
    from: &RemoteSession,
    to: &RemoteSession,
    source: &CopySource,
    folder: &RemotePath,
    staging: &Path,
    cancel: &CancellationToken,
    left_out: &mut usize,
) -> Result<RemotePath, FilesError> {
    let remote = |error: RemoteError| FilesError::from(&error);
    let name = source.path.file_name().ok_or(FilesError::NotAFile)?;
    let taken: Vec<Vec<u8>> = to
        .list(folder)
        .await
        .map_err(remote)?
        .into_iter()
        .map(|item| item.name)
        .collect();
    let is_taken = |name: &[u8]| taken.iter().any(|found| found == name);
    let free = if is_taken(name) {
        heimdall_files::conflict::copy_names(name)
            .find(|candidate| !is_taken(candidate))
            .ok_or(FilesError::Exists)?
    } else {
        name.to_vec()
    };
    let destination = folder.join(&free);
    tokio::fs::create_dir_all(staging)
        .await
        .map_err(|error| FilesError::Local {
            detail: error.to_string(),
        })?;
    if !source.folder {
        copy_file_across(from, to, &source.path, &destination, staging, cancel).await?;
        return Ok(destination);
    }
    // A folder: made, then what it holds, folder by folder, as many entries as a transfer
    // walks at most.
    to.make_folder(&destination).await.map_err(remote)?;
    let mut pending = vec![(source.path.clone(), destination.clone())];
    let mut walked = 0;
    while let Some((from_folder, to_folder)) = pending.pop() {
        let listing = from.list_counted(&from_folder).await.map_err(remote)?;
        *left_out += listing.left_out.unsafe_names + listing.left_out.unread_lines;
        for item in listing.items {
            walked += 1;
            if walked > heimdall_sftp::tree::MAX_ENTRIES {
                return Err(FilesError::TooLarge);
            }
            let (inside, target) = (from_folder.join(&item.name), to_folder.join(&item.name));
            match item.kind {
                ItemKind::Directory => {
                    to.make_folder(&target).await.map_err(remote)?;
                    pending.push((inside, target));
                }
                ItemKind::File => {
                    copy_file_across(from, to, &inside, &target, staging, cancel).await?;
                }
                // Links and special files are not copied, as a folder transfer leaves them.
                ItemKind::Link | ItemKind::Other(_) => *left_out += 1,
            }
        }
    }
    Ok(destination)
}

/// The file `source` on `from`'s server read into `staging`, then written at `target` on
/// `to`'s, where nothing may be; the file read is removed whatever happened.
async fn copy_file_across(
    from: &RemoteSession,
    to: &RemoteSession,
    source: &RemotePath,
    target: &RemotePath,
    staging: &Path,
    cancel: &CancellationToken,
) -> Result<(), FilesError> {
    let token = heimdall_files::server_copy::random_token().ok_or(FilesError::Local {
        detail: "no random source".to_owned(),
    })?;
    let local = staging.join(token.iter().fold(String::new(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    }));
    let copied = async {
        from.download_with(source, &local, true, cancel, |_| {})
            .await?;
        to.upload(&local, target, false, cancel, |_| {}).await
    }
    .await;
    let _ = tokio::fs::remove_file(&local).await;
    copied.map(drop).map_err(|error| FilesError::from(&error))
}

/// A name typed for a new or renamed entry, checked for `side`.
///
/// # Errors
///
/// [`FilesError::InvalidName`] for an empty name, `.`, `..`, a separator or a control
/// character, and on this computer anything [`LocalName`] refuses.
pub fn typed_name(side: Side, typed: &str) -> Result<LocalName, FilesError> {
    let typed = typed.trim_matches(|c: char| c == '\n' || c == '\r');
    // Refused on both sides: a Unix file system takes a tab or an escape in a name, and a
    // name typed by hand never needs one.
    if typed.is_empty()
        || typed == "."
        || typed == ".."
        || typed.contains('/')
        || typed.chars().any(char::is_control)
    {
        return Err(FilesError::InvalidName);
    }
    match side {
        Side::Local => LocalName::from_remote(typed.as_bytes(), Rules::native())
            .map_err(|_| FilesError::InvalidName),
        Side::Remote => Ok(LocalName {
            name: OsString::from(typed),
            escaped: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn transfers_handed_over_to_a_new_connection_are_stopped_to_be_retried() {
        let mut pane = super::FilesPane::new(std::path::PathBuf::from("."));
        let transfer = |state| super::Transfer {
            id: super::TransferId::fresh(),
            direction: super::Direction::Download,
            label: "file".to_owned(),
            bytes: 0,
            total: None,
            rate: super::Rate::default(),
            state,
            picked: None,
            scanned: None,
            cancel: tokio_util::sync::CancellationToken::new(),
        };
        pane.transfers = vec![
            transfer(super::TransferState::Done),
            transfer(super::TransferState::Running),
            transfer(super::TransferState::Queued),
        ];
        let handed = pane.hand_over_transfers();
        assert!(pane.transfers.is_empty());
        assert_eq!(
            handed
                .iter()
                .map(|transfer| transfer.state.clone())
                .collect::<Vec<_>>(),
            [
                super::TransferState::Done,
                super::TransferState::Cancelled,
                super::TransferState::Cancelled
            ]
        );
        assert!(handed[1].cancel.is_cancelled(), "the run stops");
        assert_eq!(pane.running(), 0);
    }

    #[test]
    fn a_sudo_failure_no_entry_can_change_stops_the_run_asking_root_but_not_the_others() {
        let local = |name: &str| {
            (
                name.to_owned(),
                super::FileOperation::LocalRemove {
                    path: std::path::PathBuf::from(name),
                },
            )
        };
        let (mut batch, _) = super::Batch::start(
            super::Side::Remote,
            super::BatchKind::Delete,
            vec![local("a"), local("b"), local("c")],
        )
        .expect("a run");
        assert!(!batch.sudo_stopped);
        let next = batch.step(Err(super::FilesError::SudoPasswordRejected));
        assert!(batch.sudo_stopped, "the refused password is remembered");
        assert!(
            matches!(next, Some(super::FileOperation::LocalRemove { .. })),
            "an entry that never needed root goes on"
        );
        assert_eq!(batch.current, "b");
        for refused in [
            super::FilesError::SudoPasswordNeeded,
            super::FilesError::SudoPasswordRejected,
            super::FilesError::SudoNeedsTerminal,
            super::FilesError::SudoUntrusted,
            super::FilesError::SudoToolingMissing,
        ] {
            assert!(refused.stops_sudo(), "{refused:?}");
        }
        assert!(
            !super::FilesError::SudoFailed.stops_sudo(),
            "that one is per entry"
        );
        assert!(!super::FilesError::SudoProtected.stops_sudo());
    }

    #[test]
    fn a_transfers_speed_is_measured_every_quarter_second_and_smoothed_as_the_csharp() {
        use std::time::{Duration, Instant};

        let start = Instant::now();
        let mut rate = super::Rate::default();
        rate.sample(0, start);
        assert_eq!(rate.bytes_per_second(), None, "one point is no speed");
        rate.sample(1_000, start + Duration::from_millis(100));
        assert_eq!(rate.bytes_per_second(), None, "too soon to measure");
        rate.sample(1_000_000, start + Duration::from_secs(1));
        assert!((rate.bytes_per_second().expect("measured") - 1_000_000.0).abs() < 1.0);
        // Half as fast for a second: 30% of the new measure, 70% of the speed so far.
        rate.sample(1_500_000, start + Duration::from_secs(2));
        assert!((rate.bytes_per_second().expect("measured") - 850_000.0).abs() < 1.0);
        let left = rate
            .remaining(1_500_000, Some(3_200_000))
            .expect("a time left");
        assert_eq!(left.as_secs(), 2);
        assert_eq!(rate.remaining(0, None), None, "no size, no time left");
    }

    use heimdall_files::{ItemKind, RemoteItem};

    use std::time::{Duration, UNIX_EPOCH};

    use super::{
        EntryKind, ListingQueue, ListingRequest, Pane, RemoteEntry, Sort, SortColumn, owner_text,
        sort_entries, sort_remote, symbolic_mode,
    };

    /// A file listed with its size, time, mode and owner.
    fn file(name: &str, size: u64, at: u64, mode: u32, owner: u32) -> RemoteEntry {
        RemoteEntry::from_listing(RemoteItem {
            name: name.as_bytes().to_vec(),
            kind: ItemKind::File,
            size: Some(size),
            modified: Some(UNIX_EPOCH + Duration::from_secs(at)),
            permissions: Some(mode),
            owner: Some(owner),
            owner_name: None,
            group: None,
        })
    }

    /// A file an FTP server listed with its owner's name and maybe a user number.
    fn owned_by(name: &str, owner: Option<&str>, uid: Option<u32>) -> RemoteEntry {
        RemoteEntry::from_listing(RemoteItem {
            name: name.as_bytes().to_vec(),
            kind: ItemKind::File,
            size: None,
            modified: None,
            permissions: None,
            owner: uid,
            owner_name: owner.map(str::to_owned),
            group: None,
        })
    }

    fn labels(entries: &[RemoteEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.label.as_str()).collect()
    }

    #[test]
    fn a_mode_is_shown_as_the_csharp_column_shows_it() {
        assert_eq!(symbolic_mode(0o755), "rwxr-xr-x");
        assert_eq!(symbolic_mode(0o640), "rw-r-----");
        assert_eq!(symbolic_mode(0), "---------");
        assert_eq!(symbolic_mode(0o4755), "rwsr-xr-x");
        assert_eq!(symbolic_mode(0o4644), "rwSr--r--");
        assert_eq!(symbolic_mode(0o2711), "rwx--s--x");
        assert_eq!(symbolic_mode(0o2600), "rw---S---");
        assert_eq!(symbolic_mode(0o1777), "rwxrwxrwt");
        assert_eq!(symbolic_mode(0o1776), "rwxrwxrwT");
    }

    #[test]
    fn a_header_clicked_sorts_by_it_then_the_other_way() {
        let name = Sort::default();
        assert_eq!(
            name.clicked(SortColumn::Name),
            Sort {
                column: SortColumn::Name,
                descending: true
            }
        );
        let size = name.clicked(SortColumn::Size);
        assert_eq!(
            size,
            Sort {
                column: SortColumn::Size,
                descending: false
            },
            "another column: from the smallest"
        );
        assert!(size.clicked(SortColumn::Size).descending);
        assert!(
            !size
                .clicked(SortColumn::Size)
                .clicked(SortColumn::Size)
                .descending
        );
    }

    #[test]
    fn each_column_sorts_after_the_folders_and_equal_ones_by_name() {
        let mut entries = vec![
            file("b", 30, 100, 0o644, 1000),
            file("a", 10, 300, 0o600, 0),
            entry(b"dir", ItemKind::Directory),
            file("C", 20, 200, 0o755, 33),
            file("d", 20, 200, 0o644, 1000),
        ];
        let by = |entries: &mut Vec<RemoteEntry>, column, descending| {
            sort_entries(entries, Sort { column, descending });
            labels(entries).join(" ")
        };
        assert_eq!(by(&mut entries, SortColumn::Name, false), "dir a b C d");
        assert_eq!(by(&mut entries, SortColumn::Name, true), "dir d C b a");
        assert_eq!(
            by(&mut entries, SortColumn::Size, false),
            "dir a C d b",
            "20 and 20 by name"
        );
        assert_eq!(by(&mut entries, SortColumn::Size, true), "dir b C d a");
        assert_eq!(by(&mut entries, SortColumn::Modified, false), "dir b C d a");
        assert_eq!(by(&mut entries, SortColumn::Modified, true), "dir a C d b");
        assert_eq!(
            by(&mut entries, SortColumn::Permissions, false),
            "dir a b d C"
        );
        assert_eq!(by(&mut entries, SortColumn::Owner, false), "dir a C b d");
        assert_eq!(
            by(&mut entries, SortColumn::Owner, true),
            "dir b d C a",
            "the folder first, the other way too"
        );
    }

    #[test]
    fn the_owner_shown_is_the_name_given_else_the_user_number() {
        assert_eq!(
            owner_text(&owned_by("a", Some("www-data"), Some(33))),
            "www-data"
        );
        assert_eq!(owner_text(&owned_by("b", None, Some(1000))), "1000");
        assert_eq!(owner_text(&owned_by("c", None, None)), "");
        // A name from the server is made safe before it is shown.
        assert_eq!(
            owner_text(&owned_by("d", Some("ev\u{202e}il\n"), None)),
            "evil"
        );
    }

    #[test]
    fn owners_sort_by_number_unnamed_first_then_by_name_whatever_its_case() {
        let mut entries = vec![
            owned_by("named-bob", Some("bob"), None),
            owned_by("uid-1000", None, Some(1000)),
            owned_by("named-Alice", Some("Alice"), None),
            owned_by("unknown", None, None),
            owned_by("named-alice", Some("alice"), Some(7)),
            owned_by("uid-33", None, Some(33)),
        ];
        sort_entries(
            &mut entries,
            Sort {
                column: SortColumn::Owner,
                descending: false,
            },
        );
        assert_eq!(
            labels(&entries),
            [
                "unknown",
                "uid-33",
                "uid-1000",
                "named-Alice",
                "named-alice",
                "named-bob"
            ],
            "numbers as numbers, 33 before 1000; Alice before alice as written"
        );
        sort_entries(
            &mut entries,
            Sort {
                column: SortColumn::Owner,
                descending: true,
            },
        );
        assert_eq!(labels(&entries)[0], "named-bob");
    }

    fn pane(names: &[&str]) -> Pane<(), RemoteEntry> {
        let mut pane = Pane::new(());
        pane.show(
            names
                .iter()
                .enumerate()
                .map(|(size, name)| file(name, size as u64, 0, 0o644, 0))
                .collect(),
        );
        pane
    }

    #[test]
    fn ctrl_adds_and_removes_and_shift_takes_a_range_from_the_one_selected() {
        let mut pane = pane(&["a", "b", "c", "d", "e"]);
        pane.toggle(1);
        assert_eq!(pane.chosen(), [1], "nothing before: selected alone");
        pane.toggle(3);
        assert_eq!((pane.selected, pane.chosen()), (Some(3), vec![1, 3]));
        pane.toggle(1);
        assert_eq!(pane.chosen(), [3], "unmarked");
        pane.toggle(0);
        pane.toggle(0);
        assert_eq!(
            (pane.selected, pane.chosen()),
            (Some(3), vec![3]),
            "the one selected unselected: another takes its place"
        );
        pane.toggle(3);
        assert_eq!((pane.selected, pane.chosen()), (None, vec![]));

        pane.select_only(Some(1));
        pane.extend_to(3);
        assert_eq!((pane.selected, pane.chosen()), (Some(1), vec![1, 2, 3]));
        pane.extend_to(0);
        assert_eq!(pane.chosen(), [0, 1], "the range from where it started");
        pane.extend_to(3);
        pane.toggle(1);
        assert_eq!(
            pane.chosen(),
            [2, 3],
            "where it started, unselected with Ctrl, leaves the rest"
        );
        pane.select_only(None);
        pane.extend_to(4);
        assert_eq!((pane.selected, pane.chosen()), (Some(4), vec![4]));
        pane.select_only(Some(2));
        assert_eq!(pane.chosen(), [2], "a plain selection alone");
    }

    #[test]
    fn the_filter_and_the_hidden_toggle_narrow_what_is_shown_not_what_is_listed() {
        let mut pane = pane(&[".profile", "Makefile", "main.rs", ".git"]);
        assert_eq!(
            labels(&pane.entries),
            [".git", ".profile", "main.rs", "Makefile"],
            "hidden names shown by default, as the C# tab"
        );
        pane.select_only(Some(2));
        pane.toggle(3);
        pane.filter_by(" MA ".to_owned());
        assert_eq!(
            labels(&pane.entries),
            ["main.rs", "Makefile"],
            "whatever the case"
        );
        assert_eq!(pane.chosen(), [0, 1], "still selected");
        pane.filter_by("main".to_owned());
        assert_eq!(labels(&pane.entries), ["main.rs"]);
        assert_eq!(
            (pane.selected, pane.chosen()),
            (Some(0), vec![0]),
            "the one selected no longer shown: the other takes its place"
        );
        pane.filter_by(String::new());
        pane.toggle_hidden();
        assert_eq!(labels(&pane.entries), ["main.rs", "Makefile"]);
        assert_eq!(pane.listing.len(), 4, "every entry still listed");
        pane.show(vec![
            file(".env", 1, 0, 0o600, 0),
            file("x", 1, 0, 0o644, 0),
        ]);
        assert_eq!(
            labels(&pane.entries),
            ["x"],
            "a new listing, narrowed the same"
        );
        pane.toggle_hidden();
        assert_eq!(labels(&pane.entries), [".env", "x"]);
    }

    #[test]
    fn marks_follow_their_entries_through_a_resort_and_a_listing_clears_them() {
        let mut pane = pane(&["a", "b", "c"]);
        pane.select_only(Some(0));
        pane.toggle(2);
        pane.sort_by(Sort {
            column: SortColumn::Name,
            descending: true,
        });
        assert_eq!(labels(&pane.entries), ["c", "b", "a"]);
        assert_eq!(
            (pane.selected, pane.chosen()),
            (Some(0), vec![0, 2]),
            "c, the one clicked, selected; a marked; both moved"
        );
        pane.toggle(1);
        assert_eq!(pane.marked.len(), 2);
        pane.show(vec![file("x", 1, 0, 0o644, 0)]);
        assert_eq!((pane.selected, pane.chosen()), (None, vec![]));
        pane.marked.insert(5);
        assert!(pane.chosen().is_empty(), "no mark beyond what is listed");
    }

    #[test]
    fn a_resort_keeps_the_entry_selected_and_a_new_listing_its_sort() {
        let mut pane: Pane<(), RemoteEntry> = Pane::new(());
        pane.show(vec![
            file("big", 90, 0, 0o644, 0),
            file("small", 1, 0, 0o644, 0),
        ]);
        assert_eq!(labels(&pane.entries), ["big", "small"]);
        pane.selected = Some(0);
        pane.sort_by(Sort {
            column: SortColumn::Size,
            descending: false,
        });
        assert_eq!(labels(&pane.entries), ["small", "big"]);
        assert_eq!(pane.selected, Some(1), "big, still");
        pane.show(vec![file("x", 50, 0, 0o644, 0), file("y", 5, 0, 0o644, 0)]);
        assert_eq!(labels(&pane.entries), ["y", "x"], "listed again, by size");
        assert_eq!(pane.selected, None);
    }

    #[test]
    fn the_entries_stay_in_the_folder_listed_while_another_is_on_its_way() {
        let (first, second) = (
            std::path::PathBuf::from("first"),
            std::path::PathBuf::from("second"),
        );
        let mut pane: Pane<std::path::PathBuf, RemoteEntry> = Pane::new(first.clone());
        assert_eq!(
            pane.entries_folder(),
            &first,
            "the folder shown, before any listing"
        );
        pane.arrived(&first);
        pane.leave();
        pane.path = second.clone();
        assert_eq!(pane.entries_folder(), &first, "the other one on its way");
        pane.not_arrived();
        assert_eq!(pane.entries_folder(), &first, "nor after it failed");
        assert_eq!(
            pane.path, first,
            "the folder named again, as the entries shown"
        );
        pane.leave();
        pane.path = second.clone();
        pane.arrived(&second);
        assert_eq!(pane.entries_folder(), &second, "listed");
    }

    #[test]
    fn the_history_keeps_the_folder_shown_never_one_still_on_its_way() {
        let [first, second, third] = ["first", "second", "third"].map(std::path::PathBuf::from);
        let mut pane: Pane<std::path::PathBuf, RemoteEntry> = Pane::new(first.clone());
        pane.arrived(&first);
        pane.leave();
        pane.path = second.clone();
        // Left again before "second" came: "first" is still the folder shown.
        pane.leave();
        pane.path = third.clone();
        pane.arrived(&third);
        assert_eq!(pane.history, std::slice::from_ref(&first));
        // Back while another listing is on its way, given up: the folder shown, "third",
        // is named again, not the one that never came.
        pane.leave();
        pane.path = second;
        assert!(pane.back());
        assert_eq!(pane.path, first);
        pane.loading = true;
        assert!(pane.cancel_listing());
        assert_eq!(pane.path, third);
    }

    #[test]
    fn only_the_listing_asked_for_last_is_awaited() {
        let mut pane: Pane<std::path::PathBuf, RemoteEntry> =
            Pane::new(std::path::PathBuf::from("first"));
        assert!(!pane.awaits(pane.listing_request()), "none asked for yet");
        let first = pane.ask_listing();
        let second = pane.ask_listing();
        assert!(pane.loading);
        assert!(!pane.awaits(first), "asked for before another");
        assert!(pane.awaits(second));
        assert!(pane.cancel_listing());
        assert!(!pane.awaits(second), "given up");
        let third = pane.ask_listing();
        assert!(
            !pane.awaits(second),
            "given up, even with another on its way"
        );
        assert!(pane.awaits(third));
        pane.answered();
        assert!(!pane.loading);
        assert!(!pane.awaits(third), "answered once");
    }

    #[test]
    fn one_listing_runs_at_a_time_and_only_the_last_one_asked_for_waits() {
        let mut queue: ListingQueue<&str> = ListingQueue::default();
        let [first, second, third, fourth] = [(); 4].map(|()| ListingRequest::fresh());
        assert_eq!(queue.ask(first, "first"), Some("first"), "none on its way");
        assert_eq!(queue.ask(second, "second"), None, "waits for the first");
        assert_eq!(queue.ask(third, "third"), None, "takes the second's place");
        assert_eq!(
            queue.came(second),
            None,
            "never started: no answer of its own"
        );
        assert_eq!(queue.came(first), Some("third"), "the last one asked for");
        assert_eq!(queue.came(first), None, "the same answer twice");
        assert_eq!(queue.ask(fourth, "fourth"), None, "the third is on its way");
        assert_eq!(queue.came(third), Some("fourth"));
        assert_eq!(queue.came(fourth), None, "nothing waits");
        assert_eq!(
            queue.ask(first, "again"),
            Some("again"),
            "nothing on its way"
        );
    }

    #[test]
    fn a_cleared_queue_starts_the_next_listing_at_once() {
        let mut queue: ListingQueue<&str> = ListingQueue::default();
        let [first, second, third] = [(); 3].map(|()| ListingRequest::fresh());
        assert!(queue.ask(first, "first").is_some());
        assert!(queue.ask(second, "second").is_none());
        queue.clear();
        assert_eq!(queue.ask(third, "third"), Some("third"));
        assert_eq!(queue.came(first), None, "given up: the third goes on");
        assert_eq!(queue.ask(second, "second"), None, "the third is on its way");
    }

    fn entry(name: &[u8], kind: ItemKind) -> RemoteEntry {
        RemoteEntry::from_listing(RemoteItem {
            name: name.to_vec(),
            kind,
            size: None,
            modified: None,
            permissions: None,
            owner: None,
            owner_name: None,
            group: None,
        })
    }

    #[test]
    fn folders_come_first_then_names_ignoring_case() {
        let mut entries = vec![
            entry(b"b.txt", ItemKind::File),
            entry(b"Zeta", ItemKind::Directory),
            entry(b"a.txt", ItemKind::File),
            entry(b"alpha", ItemKind::Directory),
            entry(b"link", ItemKind::Link),
        ];
        sort_remote(&mut entries);
        let labels: Vec<&str> = entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, ["alpha", "Zeta", "a.txt", "b.txt", "link"]);
        assert_eq!(entries[4].kind, EntryKind::Link);
    }

    #[test]
    fn a_hostile_name_is_shown_escaped_and_safe() {
        let shown = entry(b"caf\xE9\x1b[2J\xE2\x80\xAE.txt", ItemKind::File);
        assert!(!shown.label.contains('\u{1b}'));
        assert!(!shown.label.contains('\u{202e}'));
        assert!(shown.label.contains("\\xE9"), "{}", shown.label);
        assert_eq!(
            shown.name, b"caf\xE9\x1b[2J\xE2\x80\xAE.txt",
            "the exact bytes are kept"
        );
    }
}
