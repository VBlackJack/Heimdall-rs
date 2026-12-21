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

//! The tunnels drawn headless, as the C# ones: the "New tunnel" dialog, what it says without a
//! gateway and the check it says while something is missing; the status bar's count, and the
//! panel under the sessions with its rows, their menu and their closing.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use heimdall_app::tunnel::{TunnelEvent, TunnelField, TunnelId};
use heimdall_app::{App, AppConfig, Message as AppMessage, TunnelMessage};
use heimdall_core::profile::{ProfileId, SshGateway};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::shell::{Message, Shell, tunnels_toggle_id};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tree_view::TreeMenu;
use iced::{Settings, Size};

const WINDOW: Size = Size::new(1200.0, 720.0);

fn shell(dir: &Path, gateways: Vec<SshGateway>) -> Shell {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways(gateways);
    store.save().expect("save");
    Shell::with_app(App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    }))
}

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    common::simulator(settings, WINDOW, shell.view())
}

fn tunnel(message: TunnelMessage) -> Message {
    Message::App(AppMessage::Tunnel(message))
}

fn bastion() -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new("bastion"),
        name: "Bastion".to_owned(),
        host: "bastion.lab".to_owned(),
        port: 2222,
        username: Some("jump".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

#[test]
fn without_a_gateway_the_dialog_says_to_add_one_as_the_csharp() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), Vec::new());
    let _ = shell.update(tunnel(TunnelMessage::New));
    let mut ui = simulator(&shell);
    ui.find("New tunnel").expect("title");
    ui.find("No SSH gateway configured. Add one in Settings before creating a tunnel.")
        .expect("the C# notice");
    assert!(ui.find("Remote host").is_err(), "no field to fill");
}

#[test]
fn the_dialog_names_its_gateway_and_says_what_is_missing_until_nothing_is() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    let _ = shell.update(tunnel(TunnelMessage::New));
    {
        let mut ui = simulator(&shell);
        ui.find(
            "Create a session-scoped local port forward through one of your configured SSH \
             gateways.",
        )
        .expect("the C# description");
        // The gateway list's value is not a text to find: its label is tested in the view.
        ui.find("Gateway").expect("its list");
        for label in [
            "Remote host",
            "Remote port",
            "Local port",
            "Label (optional)",
        ] {
            ui.find(label).expect(label);
        }
        ui.find("Remote host is required.").expect("said at once");
    }
    let _ = shell.update(tunnel(TunnelMessage::Field {
        field: TunnelField::RemoteHost,
        value: "wiki.lab".to_owned(),
    }));
    let _ = shell.update(tunnel(TunnelMessage::Field {
        field: TunnelField::LocalPort,
        value: "80".to_owned(),
    }));
    {
        let mut ui = simulator(&shell);
        ui.find("Local port must be between 1024 and 65535.")
            .expect("the C# range");
    }
    let _ = shell.update(tunnel(TunnelMessage::Field {
        field: TunnelField::LocalPort,
        value: "9090".to_owned(),
    }));
    {
        let mut ui = simulator(&shell);
        assert!(
            ui.find("Local port must be between 1024 and 65535.")
                .is_err()
        );
        ui.click("Open tunnel")
            .expect("offered once nothing is missing");
    }
    // Opened from the window's thread: the attempt starts once its task runs, on the
    // runtime, and the dialog has closed.
    let _ = shell.update(Message::App(AppMessage::ConfirmDialog));
    let mut ui = simulator(&shell);
    assert!(ui.find("New tunnel").is_err(), "closed on Open tunnel");
}

/// Opens a tunnel to `wiki.lab:443` on local port 9443, labelled "wiki", through `bastion`,
/// as the dialog then the attempt would: the first tunnel of the run.
fn opened_tunnel(shell: &mut Shell) -> TunnelId {
    labelled_tunnel(shell, "wiki")
}

/// A tunnel opened through the bastion, named `label`.
fn labelled_tunnel(shell: &mut Shell, label: &str) -> TunnelId {
    let _ = shell.update(tunnel(TunnelMessage::New));
    for (field, value) in [
        (TunnelField::RemoteHost, "wiki.lab"),
        (TunnelField::RemotePort, "443"),
        (TunnelField::LocalPort, "9443"),
        (TunnelField::Label, label),
    ] {
        let _ = shell.update(tunnel(TunnelMessage::Field {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::App(AppMessage::ConfirmDialog));
    let id = TunnelId::default();
    let _ = shell.update(tunnel(TunnelMessage::Event {
        id,
        event: TunnelEvent::Opened(SocketAddr::from((Ipv4Addr::LOCALHOST, 9443))),
    }));
    id
}

#[test]
fn the_status_bar_counts_the_tunnels_and_opens_the_panel_which_says_when_there_is_none() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    {
        let mut ui = simulator(&shell);
        assert!(ui.find("Tunnels (0)").is_err(), "closed to begin with");
        // As the C# bar: the count said at its right, the button a bolt and a number.
        ui.find("0 tunnels").expect("the bar's count");
        ui.click(tunnels_toggle_id()).expect("the bar's button");
    }
    let _ = shell.update(tunnel(TunnelMessage::TogglePanel));
    {
        let mut ui = simulator(&shell);
        ui.find("Tunnels (0)").expect("the C# header");
        ui.find("No active tunnels").expect("the C# empty state");
        ui.click("+ New").expect("New");
    }
    let _ = shell.update(tunnel(TunnelMessage::New));
    {
        let mut ui = simulator(&shell);
        ui.find("New tunnel").expect("the dialog");
    }
    let _ = shell.update(Message::App(AppMessage::DismissDialog));
    let _ = shell.update(tunnel(TunnelMessage::TogglePanel));
    let mut ui = simulator(&shell);
    assert!(ui.find("Tunnels (0)").is_err(), "collapsed");
}

#[test]
fn an_open_tunnel_is_a_row_with_the_csharp_columns_its_menu_and_its_close_button() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    let id = opened_tunnel(&mut shell);
    let _ = shell.update(tunnel(TunnelMessage::TogglePanel));
    {
        let mut ui = simulator(&shell);
        ui.find("1 tunnel").expect("counted, in the singular");
        ui.find("Tunnels (1)").expect("header");
        for cell in ["Bastion", "wiki", "9443", "wiki.lab", "443"] {
            ui.find(cell).expect(cell);
        }
        for title in ["Gateway", "Label", "Local", "Remote", "Port"] {
            ui.find(title).expect(title);
        }
    }
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::Tunnel(id)));
    {
        let mut ui = simulator(&shell);
        for entry in ["Close Tunnel", "Copy Local Port", "Close All Tunnels"] {
            ui.find(entry).expect(entry);
        }
    }
    let _ = shell.update(Message::CloseTreeMenu);
    let _ = shell.update(tunnel(TunnelMessage::Close(id)));
    let mut ui = simulator(&shell);
    ui.find("No active tunnels").expect("closed");
    ui.find("Tunnel on port 9443 closed.")
        .expect("the C# status line");
}

#[test]
fn a_long_label_stays_on_one_line_cut_by_its_column_as_a_csharp_grid_cell() {
    use heimdall_ui::shell::Destination;

    const LABEL: &str = "TestEnv Linux A (SSH, admin via gateway)";
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    labelled_tunnel(&mut shell, LABEL);
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    let mut ui = simulator(&shell);
    // Read whole, as a C# `TextBlock`'s `Text`, though drawn cut.
    let label = ui.find(LABEL).expect("the whole label").bounds();
    let port = ui.find("9443").expect("a one-line cell").bounds();
    assert!(
        (label.height - port.height).abs() < 1.0,
        "one line: {label:?} against {port:?}"
    );
    assert!(label.width <= 90.0 + 1.0, "within its column: {label:?}");
}

#[test]
fn a_text_cell_opens_a_tooltip_under_the_pointer_a_port_cell_none() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    opened_tunnel(&mut shell);
    // The panel's rows light nothing under the pointer: only a tooltip changes the frame.
    let _ = shell.update(tunnel(TunnelMessage::TogglePanel));
    let mut ui = simulator(&shell);
    let theme = iced::Theme::Dark;
    let moved = |ui: &mut common::Drawn<'_>, at: iced::Point| {
        ui.point_at(at);
        let _ = ui.simulate([iced::Event::Mouse(iced::mouse::Event::CursorMoved {
            position: at,
        })]);
    };
    let frame = |ui: &mut common::Drawn<'_>, name: &str| {
        ui.snapshot(&theme)
            .expect("drawn")
            .matches_image(dir.path().join(name))
            .expect("compared")
    };
    let (label, port) = (
        ui.find("wiki").expect("the label").bounds().center(),
        ui.find("9443").expect("the local port").bounds().center(),
    );
    moved(&mut ui, iced::Point::ORIGIN);
    assert!(frame(&mut ui, "plain.png"), "the plain window, written");
    moved(&mut ui, port);
    assert!(frame(&mut ui, "plain.png"), "a port says nothing more");
    moved(&mut ui, iced::Point::ORIGIN);
    moved(&mut ui, label);
    assert!(!frame(&mut ui, "plain.png"), "the label's tooltip shown");
}

#[test]
fn the_tunnels_page_says_when_each_started_and_leads_to_the_gateways() {
    use heimdall_ui::shell::Destination;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    opened_tunnel(&mut shell);
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    {
        let mut ui = simulator(&shell);
        ui.find("Started").expect("the C# page's column");
        ui.click("Manage gateways in Settings...")
            .expect("the C# page's link");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::ManageGateways))
        );
    }
    let _ = shell.update(Message::ManageGateways);
    let mut ui = simulator(&shell);
    ui.find("Bastion")
        .expect("the Gateways tab of the settings");
    assert!(ui.find("Manage gateways in Settings...").is_err());
}

#[test]
fn an_empty_tunnels_page_is_the_shared_card_with_the_gateways_link_and_new() {
    use heimdall_ui::shell::Destination;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    {
        let mut ui = simulator(&shell);
        ui.find("No active tunnels").expect("the card's title");
        // As the C# grid: its column titles stay over the card.
        for title in ["Gateway", "Label", "Local", "Remote", "Port", "Started"] {
            ui.find(title).expect(title);
        }
        ui.click("Manage gateways in Settings...")
            .expect("the card's hint, the gateways link");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::ManageGateways))
        );
    }
    {
        let mut ui = simulator(&shell);
        ui.click("+ New")
            .expect("the card's action, beside the header's");
    }
    opened_tunnel(&mut shell);
    let mut ui = simulator(&shell);
    assert!(
        ui.find("No active tunnels").is_err(),
        "a tunnel replaces the card"
    );
    ui.find("Started").expect("the grid is still there");
}

#[test]
fn a_session_through_a_gateway_says_so_on_its_tab_and_is_a_row_of_its_own_in_the_panel() {
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([heimdall_core::profile::SshProfile {
        certificate_path: None,
        id: ProfileId::new("inner"),
        name: "Inner".to_owned(),
        group: None,
        host: "inner.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: Some(ProfileId::new("bastion")),
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let mut shell = shell(dir.path(), vec![bastion()]);
    let _ = shell.update(Message::App(AppMessage::ConnectProfile(ProfileId::new(
        "inner",
    ))));
    let tab = shell.app().active.expect("a tab");
    {
        let mut ui = simulator(&shell);
        ui.find("via").expect("the tab's mark, the panel closed");
    }
    let _ = shell.update(tunnel(TunnelMessage::TogglePanel));
    let mut ui = simulator(&shell);
    assert!(ui.find("via").is_err(), "the panel lists it: no mark");
    ui.find("Tunnels (0)").expect("the hand-opened ones only");
    ui.find("Sessions through a gateway (1)")
        .expect("a group of their own");
    ui.click("Bastion").expect("the route's row");
    let messages: Vec<Message> = ui.into_messages().collect();
    assert!(
        messages.iter().any(|message| matches!(
            message,
            Message::App(AppMessage::SelectTab(selected)) if *selected == tab
        )),
        "{messages:?}"
    );
}

#[test]
fn a_row_of_the_tunnels_page_is_selected_by_a_click_and_closed_by_close_selected() {
    use heimdall_ui::shell::Destination;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), vec![bastion()]);
    let id = opened_tunnel(&mut shell);
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    {
        let mut ui = simulator(&shell);
        ui.click("Close Selected").expect("the C# page's button");
        assert!(
            ui.into_messages().next().is_none(),
            "nothing selected: nothing to close"
        );
    }
    {
        let mut ui = simulator(&shell);
        ui.click("wiki.lab").expect("the row");
        let messages: Vec<Message> = ui.into_messages().collect();
        assert!(
            messages.iter().any(|message| matches!(
                message,
                Message::App(AppMessage::Tunnel(TunnelMessage::Select(selected))) if *selected == id
            )),
            "{messages:?}"
        );
    }
    let _ = shell.update(tunnel(TunnelMessage::Select(id)));
    {
        let mut ui = simulator(&shell);
        ui.click("Close Selected").expect("offered");
        let messages: Vec<Message> = ui.into_messages().collect();
        assert!(
            messages.iter().any(|message| matches!(
                message,
                Message::App(AppMessage::Tunnel(TunnelMessage::CloseSelected))
            )),
            "{messages:?}"
        );
    }
    let _ = shell.update(tunnel(TunnelMessage::CloseSelected));
    let mut ui = simulator(&shell);
    ui.find("No active tunnels").expect("closed");
    ui.find("Tunnel on port 9443 closed.")
        .expect("the C# status line");
}

/// A session forward of the tab shown: a -L to `db:5432` on 8080, and a -D on 1080.
fn forward_rows(shell: &mut Shell) -> Vec<heimdall_app::session_forward::SessionForwardRow> {
    use heimdall_app::session_forward::{ForwardId, ForwardSpec, SessionForwardRow};

    let _ = shell.update(Message::App(AppMessage::ConnectProfile(ProfileId::new(
        "inner",
    ))));
    let tab = shell.app().active.expect("a tab");
    let title = shell
        .app()
        .tab(tab)
        .expect("tab")
        .display_title()
        .to_owned();
    vec![
        SessionForwardRow {
            tab,
            title: title.clone(),
            id: ForwardId::new(1),
            spec: ForwardSpec::Local {
                local_port: 8080,
                remote_host: "db.lab".to_owned(),
                remote_port: 5432,
            },
            label: None,
            savable: false,
        },
        SessionForwardRow {
            tab,
            title,
            id: ForwardId::new(2),
            spec: ForwardSpec::Socks { local_port: 1080 },
            label: None,
            savable: false,
        },
    ]
}

#[test]
fn the_tunnels_page_lists_the_forwards_of_sessions_with_their_tab_and_a_close_button() {
    use heimdall_app::ForwardMessage;

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([heimdall_core::profile::SshProfile {
        certificate_path: None,
        id: ProfileId::new("inner"),
        name: "Inner".to_owned(),
        group: None,
        host: "inner.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let mut shell = shell(dir.path(), Vec::new());
    let rows = forward_rows(&mut shell);
    assert!(!heimdall_ui::tunnels_view::page_is_empty(&[], &[], &rows));
    assert!(heimdall_ui::tunnels_view::page_is_empty(&[], &[], &[]));
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    let mut ui = common::simulator(
        settings,
        WINDOW,
        heimdall_ui::tunnels_view::page(&[], &[], &rows, None),
    );
    ui.find("Session port forwards (2)")
        .expect("their own group");
    ui.find("db.lab").expect("the -L target");
    ui.find("-D").expect("the SOCKS kind");
    ui.click("db.lab").expect("the row");
    assert!(
        ui.into_messages().next().is_none(),
        "a row of a session forward is neither selected nor edited"
    );

    // The close button closes it in its tab: the message of the panel's own button.
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    let mut ui = common::simulator(
        settings,
        WINDOW,
        heimdall_ui::tunnels_view::page(&[], &[], &rows, None),
    );
    ui.click("\u{2715}").expect("the close button");
    let messages: Vec<Message> = ui.into_messages().collect();
    assert!(
        messages.iter().any(|message| matches!(
            message,
            Message::App(AppMessage::Forward(ForwardMessage::Remove { tab, id }))
                if *tab == rows[0].tab && *id == rows[0].id
        )),
        "{messages:?}"
    );
}

#[test]
fn a_remote_forward_row_names_its_kind_and_ports_and_only_a_savable_one_offers_to_be_saved() {
    use heimdall_app::ForwardMessage;
    use heimdall_app::session_forward::{ForwardId, ForwardSpec, SessionForwardRow};

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([heimdall_core::profile::SshProfile {
        certificate_path: None,
        id: ProfileId::new("inner"),
        name: "Inner".to_owned(),
        group: None,
        host: "inner.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let mut shell = shell(dir.path(), Vec::new());
    let local = forward_rows(&mut shell);
    let tab = local[0].tab;
    let remote = SessionForwardRow {
        tab,
        title: local[0].title.clone(),
        id: ForwardId::new(3),
        spec: ForwardSpec::Remote {
            remote_port: 9000,
            local_port: 8080,
        },
        label: None,
        savable: true,
    };
    let page = |rows: &[SessionForwardRow]| {
        let settings = Settings {
            fonts: FONTS.iter().map(|face| (*face).into()).collect(),
            ..Settings::default()
        };
        common::simulator(
            settings,
            WINDOW,
            heimdall_ui::tunnels_view::page(&[], &[], rows, None),
        )
    };

    // A -L alone has no field in the profile: nothing to save.
    let mut ui = page(&local[..1]);
    ui.find("-L").expect("the local kind");
    assert!(ui.find("Save as preset / profile").is_err());

    // A -R whose profile goes through no gateway cannot be kept: no save action.
    let direct = SessionForwardRow {
        savable: false,
        ..remote.clone()
    };
    let mut ui = page(std::slice::from_ref(&direct));
    ui.find("-R").expect("the remote kind");
    assert!(ui.find("Save as preset / profile").is_err());

    // A -R: its kind, its target here and the server's port, and the save action.
    let rows = [local[0].clone(), remote.clone()];
    let mut ui = page(&rows);
    ui.find("-R").expect("the remote kind");
    ui.find("9000").expect("the server's port");
    ui.click("Save as preset / profile")
        .expect("the save action");
    let messages: Vec<Message> = ui.into_messages().collect();
    assert!(
        messages.iter().any(|message| matches!(
            message,
            Message::App(AppMessage::Forward(ForwardMessage::SaveToProfile { tab: t, id }))
                if *t == tab && *id == remote.id
        )),
        "{messages:?}"
    );
}
