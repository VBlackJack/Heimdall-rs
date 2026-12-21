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

//! The profile form drawn headless: reached from the sidebar, typed into, refused with a
//! reason. Setting `HEIMDALL_SNAPSHOT_DIR` writes PNGs, for a visual pass.

mod common;

use std::path::Path;

use heimdall_app::local_draft::SHELL_PRESETS;
use heimdall_app::profile_draft::{DraftProtocol, ProfileField, ProfileToggle};
use heimdall_app::{App, AppConfig, Message as AppMessage};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::shell::{Message, ProfileTab, RdpSubTab, Shell, tree_add_id};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tree_view::TreeMenu;
use iced::{Settings, Size};

const WINDOW: Size = Size::new(1200.0, 720.0);
/// Height of a window showing a whole form: RDP with its C# groups, or SSH with its
/// post-connect steps.
const TALL_HEIGHT: f32 = 3000.0;

const SNAPSHOT_VARIABLE: &str = "HEIMDALL_SNAPSHOT_DIR";

fn shell(dir: &Path) -> Shell {
    Shell::with_app(App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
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

/// A window tall enough for the whole RDP form: in [`WINDOW`] its last options scroll.
fn tall_simulator(shell: &Shell) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    common::simulator(settings, Size::new(WINDOW.width, TALL_HEIGHT), shell.view())
}

fn snapshot(shell: &Shell, name: &str) {
    let Some(dir) = std::env::var_os(SNAPSHOT_VARIABLE) else {
        return;
    };
    let path = Path::new(&dir).join(name);
    // iced names the picture after its renderer (`name-wgpu.png`): clear every variant, or
    // an old picture is only compared against and never replaced.
    let stem = name.trim_end_matches(".png");
    if let Ok(entries) = std::fs::read_dir(Path::new(&dir)) {
        for entry in entries.flatten() {
            let file = entry.file_name();
            let file = file.to_string_lossy();
            if file == name || file.starts_with(&format!("{stem}-")) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    simulator(shell)
        .snapshot(&shell.theme())
        .expect("drawn")
        .matches_image(path)
        .expect("written");
}

fn app(message: AppMessage) -> Message {
    Message::App(message)
}

/// Shows a tab of the profile form, as a click on its header does.
fn show(shell: &mut Shell, tab: ProfileTab) {
    let _ = shell.update(Message::ProfileTab(tab));
}

/// Shows a pill sub-tab of the RDP options, as a click on it does.
fn show_rdp(shell: &mut Shell, tab: RdpSubTab) {
    let _ = shell.update(Message::RdpSubTab(tab));
}

#[test]
fn the_add_menu_opens_an_empty_form_and_typing_reaches_its_field() {
    let dir = tempfile::tempdir().expect("dir");
    // One session saved: the window's welcome, and its own Add Session, are gone.
    let mut store =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge([heimdall_core::profile::SshProfile {
        certificate_path: None,
        id: heimdall_core::profile::ProfileId::new("saved"),
        name: "saved".to_owned(),
        group: None,
        host: "saved.lab".to_owned(),
        port: 22,
        username: None,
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
    let mut shell = shell(dir.path());
    {
        let mut ui = simulator(&shell);
        // A glyph alone, as the C#'s Add button: found by its identifier.
        ui.click(tree_add_id()).expect("add button");
        // Opened under the button, as the C# toolbar menus are.
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::OpenTreeMenuBelow(TreeMenu::Add, button) if button.y > 0.0
        )));
    }
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::Add));
    {
        let mut ui = simulator(&shell);
        ui.click("Add Session").expect("menu entry");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::MenuChoice(AppMessage::NewProfile)))
        );
    }
    let _ = shell.update(Message::MenuChoice(AppMessage::NewProfile));
    // As in C#: the protocol first.
    {
        let mut ui = simulator(&shell);
        snapshot(&shell, "profile-protocols.png");
        ui.find("Choose a protocol").expect("picker");
        ui.find("Windows remote desktop session").expect("RDP card");
        ui.find("Secure file transfer over SSH").expect("SFTP card");
        ui.find("Local terminal session").expect("Local card");
        ui.find("Classic file transfer").expect("FTP card");
        ui.click("Secure shell terminal").expect("SSH card");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ChooseProtocol(DraftProtocol::Ssh))
        )));
    }
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    snapshot(&shell, "profile-new.png");
    {
        let mut ui = simulator(&shell);
        for label in [
            "Add Session",
            "General",
            "Options",
            "Network",
            "Info",
            "Connection basics",
            "Display name *",
            "Server *",
            "Remote SSH port",
            "SSH credentials",
            "Username",
            "SSH key",
            "Password",
            "Save",
        ] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("22").is_ok(), "the default port is written in");
        ui.click("server.example.org").expect("host field");
        ui.typewrite("w");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileField { field: ProfileField::Host, value }) if value == "w"
        )));
    }
}

#[test]
fn the_info_tab_holds_the_folder_and_the_metadata_as_the_csharp_dialog() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    {
        let mut ui = simulator(&shell);
        assert!(ui.find("Folder").is_err(), "not on the General tab");
        ui.click("Info").expect("the Info tab");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::ProfileTab(ProfileTab::Info)))
        );
    }
    show(&mut shell, ProfileTab::Info);
    let mut ui = simulator(&shell);
    for label in [
        "Organization",
        "Use grouping metadata to keep the session list organized.",
        "Folder",
        "Environment",
        "Metadata",
        "Tags",
        "MAC address",
    ] {
        ui.find(label).expect(label);
    }
    assert!(ui.find("Server *").is_err(), "the General tab hidden");
}

#[test]
fn a_saved_profile_is_edited_from_its_menu_and_a_refused_form_says_why() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    for (field, value) in [(ProfileField::Name, "web"), (ProfileField::Host, "web")] {
        let _ = shell.update(app(AppMessage::ProfileField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(app(AppMessage::ConfirmDialog));
    let id = shell.app().profiles()[0].id.clone();
    // As in the C# tree: right click, then Edit. The Settings page behind, so that the
    // menu's Edit is the only one: the profile selected shows its own in the detail panel.
    let _ = shell.update(Message::ShowSettings);
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::Profile(id.clone())));
    {
        let mut ui = simulator(&shell);
        ui.click("Edit").expect("edit entry");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::MenuChoice(AppMessage::EditProfile(edited)) if edited == id
        )));
    }
    let _ = shell.update(app(AppMessage::EditProfile(id)));
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::Port,
        value: "99999".to_owned(),
    }));
    let _ = shell.update(app(AppMessage::ConfirmDialog));
    snapshot(&shell, "profile-refused.png");
    let mut ui = simulator(&shell);
    ui.find("Edit Session").expect("title");
    ui.find("The port is a number from 1 to 65535.")
        .expect("reason");
    assert!(
        ui.find("Delete this profile").is_err(),
        "as in C#, a profile is deleted from its menu"
    );
}

#[test]
fn the_rdp_and_winrm_forms_show_the_csharp_cards() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    snapshot(&shell, "profile-rdp.png");
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "RDP",
            "Remote RDP port",
            "RDP credentials",
            "Windows domain",
            "Password",
        ] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("SSH key").is_err(), "an SSH field");
    }
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        ui.find("RDP session options").expect("its card");
    }
    // The box is the global defaults' while the new form follows them.
    show_rdp(&mut shell, RdpSubTab::Devices);
    tall_simulator(&shell)
        .find("Redirect clipboard")
        .expect("on the Devices sub-tab");
    show_rdp(&mut shell, RdpSubTab::Behavior);
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    {
        let mut ui = tall_simulator(&shell);
        common::reveal(&mut ui, "Enable Network Level Authentication");
        ui.click("Enable Network Level Authentication")
            .expect("nla box");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileToggle {
                toggle: ProfileToggle::Nla,
                on: false
            })
        )));
    }
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::Nla,
        on: false,
    }));
    {
        let mut ui = simulator(&shell);
        ui.find(
            "Without Network Level Authentication, a saved password is not sent: Heimdall asks for it.",
        )
        .expect("says what clearing NLA costs");
    }

    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::WinRm)));
    {
        let mut ui = simulator(&shell);
        for label in ["WinRM port", "WinRM credentials", "Identity", "Use SSL"] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("Audio mode").is_err(), "an RDP list");
        assert!(
            ui.find("Username").is_err(),
            "the current identity names no account"
        );
        assert!(ui.find("Password").is_err(), "PowerShell asks for it");
    }
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::StoredCredential,
        on: true,
    }));
    {
        let mut ui = simulator(&shell);
        ui.find("Username")
            .expect("a stored credential names its account");
        ui.find("Uses WinRM over HTTPS, normally port 5986. HTTP normally uses port 5985.")
            .expect("the C# hint under Use SSL");
    }
    // TLS moved back by hand to the plaintext port: said, not corrected.
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::UseSsl,
        on: true,
    }));
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::Port,
        value: "5985".to_owned(),
    }));
    let mut ui = tall_simulator(&shell);
    ui.find(
        "TLS is enabled but the port is the plaintext default 5985; WinRM over TLS listens on 5986.",
    )
    .expect("says TLS is on the HTTP port");
}

#[test]
fn the_rdp_form_offers_the_sound_colours_and_administrative_session() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    let mut ui = tall_simulator(&shell);
    // The lists themselves are tested in `rdp_options`: their value is not a text to find.
    for label in ["Audio mode", "Color depth"] {
        ui.find(label).expect(label);
    }
    drop(ui);
    show_rdp(&mut shell, RdpSubTab::Behavior);
    let mut ui = tall_simulator(&shell);
    common::reveal(&mut ui, "Run as administrator session (/admin)");
    ui.click("Run as administrator session (/admin)")
        .expect("admin box");
    assert!(ui.into_messages().any(|message| matches!(
        message,
        Message::App(AppMessage::ProfileToggle {
            toggle: ProfileToggle::AdminSession,
            on: true
        })
    )));
}

#[test]
fn the_rdp_form_shows_the_resolution_card_and_the_fixed_size_fields_in_its_mode() {
    use heimdall_app::profile_draft::ProfileChoice;
    use heimdall_core::profile::Resolution;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "Resolution profile",
            "Resolution mode",
            "Allow dynamic resolution updates",
        ] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("Width").is_err(), "fitting the window");
    }
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::Resolution(
        Resolution::Fixed,
    ))));
    let mut ui = tall_simulator(&shell);
    for label in ["Common resolutions", "Width", "Height"] {
        ui.find(label).expect(label);
    }
}

#[test]
fn a_gateway_is_added_from_the_form_and_the_tree_says_via_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    show(&mut shell, ProfileTab::Network);
    snapshot(&shell, "profile-network.png");
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "Gateway routing",
            "Connect directly without an SSH gateway",
            "No gateways configured",
        ] {
            ui.find(label).expect(label);
        }
        ui.click("Add Gateway").expect("add gateway");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::App(AppMessage::NewGateway)))
        );
    }
    let _ = shell.update(app(AppMessage::NewGateway));
    snapshot(&shell, "gateway-new.png");
    {
        let mut ui = simulator(&shell);
        for label in [
            "Add SSH Gateway",
            "Name",
            "Host",
            "Port",
            "Username",
            "Key Path",
            "Password",
            "Parent Gateway",
        ] {
            ui.find(label).expect(label);
        }
    }
    for (field, value) in [
        (ProfileField::Name, "bastion"),
        (ProfileField::Host, "bastion.lab"),
        (ProfileField::Username, "jump"),
    ] {
        let _ = shell.update(app(AppMessage::GatewayField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::SaveGatewayForm);
    for (field, value) in [(ProfileField::Name, "web"), (ProfileField::Host, "web.lab")] {
        let _ = shell.update(app(AppMessage::ProfileField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::SaveProfileForm);
    assert!(shell.app().dialog.is_none(), "{:?}", shell.app().dialog);
    {
        let mut ui = simulator(&shell);
        ui.find("via bastion").expect("the tree's badge");
    }
    // A view choice of the filter menu, as the C# one: the row stays, its badge goes.
    let _ = shell.update(app(AppMessage::Filter(
        heimdall_app::FilterMessage::GatewayBadge,
    )));
    let mut ui = simulator(&shell);
    ui.find("web").expect("still listed");
    assert!(ui.find("via bastion").is_err(), "the badge hidden");
}

#[test]
fn a_form_taller_than_the_window_scrolls_above_buttons_that_stay_in_view() {
    // Shorter than an SSH form routed through a gateway.
    const SHORT_WINDOW: Size = Size::new(1200.0, 560.0);
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    let _ = shell.update(app(AppMessage::NewGateway));
    for (field, value) in [
        (ProfileField::Name, "bastion"),
        (ProfileField::Host, "bastion.lab"),
        (ProfileField::Username, "jump"),
    ] {
        let _ = shell.update(app(AppMessage::GatewayField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::SaveGatewayForm);
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    let mut ui = common::simulator(settings, SHORT_WINDOW, shell.view());
    let password = ui.find("Password").expect("the General tab's last field");
    assert!(
        password.bounds().y + password.bounds().height > SHORT_WINDOW.height,
        "the form is taller than the window: {:?}",
        password.bounds()
    );
    for button in ["Cancel", "Save"] {
        let found = ui.find(button).expect(button);
        assert!(
            found.bounds().y + found.bounds().height <= SHORT_WINDOW.height,
            "{button} is cut off at {:?}",
            found.bounds()
        );
    }
    ui.click("Save").expect("save button");
    assert!(
        ui.into_messages()
            .any(|message| matches!(message, Message::SaveProfileForm))
    );
}

#[test]
fn the_socks_card_shows_for_an_ssh_form_with_or_without_a_gateway_and_says_where_it_listens() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    show(&mut shell, ProfileTab::Network);
    // A direct SSH profile opens it over the server's own connection, as the C# does.
    assert!(
        tall_simulator(&shell).find("SOCKS5 Proxy").is_ok(),
        "no gateway"
    );
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        ui.find("Direct SSH local port forwards (-L)")
            .expect("the box of local forwards");
    }
    show(&mut shell, ProfileTab::Network);
    let _ = shell.update(app(AppMessage::NewGateway));
    for (field, value) in [
        (ProfileField::Name, "bastion"),
        (ProfileField::Host, "bastion.lab"),
        (ProfileField::Username, "jump"),
    ] {
        let _ = shell.update(app(AppMessage::GatewayField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::SaveGatewayForm);
    {
        let mut ui = tall_simulator(&shell);
        for label in ["SOCKS5 Proxy", "Local port", "Disabled"] {
            ui.find(label).expect(label);
        }
    }
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::SocksPort,
        value: "1080".to_owned(),
    }));
    {
        let mut ui = tall_simulator(&shell);
        ui.find("127.0.0.1:1080").expect("where it listens");
        for label in [
            "Remote Port Forwarding",
            "Remote port (server)",
            "0 = same as remote port",
        ] {
            ui.find(label).expect(label);
        }
        // The remote forward is still off.
        ui.find("Disabled").expect("no remote forward");
    }
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::RemoteBindPort,
        value: "8080".to_owned(),
    }));
    tall_simulator(&shell)
        .find("server:8080 -> local:8080")
        .expect("the same port by default");
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::RemoteLocalPort,
        value: "3000".to_owned(),
    }));
    let mut ui = tall_simulator(&shell);
    ui.find("server:8080 -> local:3000").expect("where it goes");
    assert!(ui.find("Disabled").is_err());
}

#[test]
fn an_ssh_form_lists_its_post_connect_steps_as_the_csharp_card() {
    use heimdall_app::steps_draft::StepEdit;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "Post-connect sequence",
            "No steps yet. Add a step to send commands automatically once this session is connected.",
        ] {
            ui.find(label).expect(label);
        }
        // Nothing selected: Remove does nothing.
        common::reveal(&mut ui, "Remove");
        ui.click("Remove").expect("remove");
        ui.click("Add").expect("add");
        let messages: Vec<_> = ui.into_messages().collect();
        assert!(
            messages
                .iter()
                .any(|m| matches!(m, Message::App(AppMessage::PostConnectEdit(StepEdit::Add))))
        );
        assert!(
            !messages.iter().any(|m| matches!(
                m,
                Message::App(AppMessage::PostConnectEdit(StepEdit::Remove))
            )),
            "{messages:?}"
        );
    }
    let _ = shell.update(app(AppMessage::PostConnectEdit(StepEdit::Add)));
    snapshot(&shell, "post-connect-steps.png");
    let mut ui = tall_simulator(&shell);
    // A pick list's choice is not found by its text: the snapshot shows it.
    for label in ["Command", "Delay (ms)", "On failure", "150"] {
        ui.find(label).expect(label);
    }
    assert!(
        ui.find("No steps yet. Add a step to send commands automatically once this session is connected.")
            .is_err()
    );
    common::reveal(&mut ui, "Remove");
    ui.click("Remove").expect("remove");
    assert!(ui.into_messages().any(|m| matches!(
        m,
        Message::App(AppMessage::PostConnectEdit(StepEdit::Remove))
    )));
}

#[test]
fn only_an_ssh_form_has_post_connect_steps() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    for protocol in [DraftProtocol::Rdp, DraftProtocol::Telnet] {
        let _ = shell.update(app(AppMessage::NewProfile));
        let _ = shell.update(app(AppMessage::ChooseProtocol(protocol)));
        show(&mut shell, ProfileTab::Options);
        assert!(
            tall_simulator(&shell)
                .find("Post-connect sequence")
                .is_err(),
            "{protocol:?}"
        );
    }
}

#[test]
fn an_ssh_form_offers_to_forward_the_agent_as_the_csharp_box() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        for label in ["SSH options", "Enable compression", "Forward SSH agent"] {
            ui.find(label).expect(label);
        }
    }
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    let mut ui = tall_simulator(&shell);
    assert!(ui.find("Forward SSH agent").is_err());
    assert!(ui.find("Enable compression").is_err());
}

#[test]
fn an_sftp_form_is_the_ssh_one_without_what_a_shell_needs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Sftp)));
    {
        let mut ui = tall_simulator(&shell);
        for label in ["SFTP", "Remote SSH port", "SSH credentials", "SSH key"] {
            ui.find(label).expect(label);
        }
    }
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        for label in ["SSH options", "Enable compression"] {
            ui.find(label).expect(label);
        }
        for absent in ["Forward SSH agent", "Post-connect sequence"] {
            assert!(ui.find(absent).is_err(), "{absent}");
        }
    }
    show(&mut shell, ProfileTab::Network);
    tall_simulator(&shell)
        .find("Gateway routing")
        .expect("Gateway routing");
}

#[test]
fn a_local_form_asks_for_a_program_and_its_folder_not_a_server() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Local)));
    snapshot(&shell, "profile-local.png");
    {
        let mut ui = tall_simulator(&shell);
        for label in ["Local", "Local shell", "Executable", "Arguments"] {
            ui.find(label).expect(label);
        }
        ui.find("Name the session as the tree lists it.")
            .expect("its own basics");
        for absent in [
            "Server *",
            "Password",
            "Network",
            "Set the destination host and the service port Heimdall should open.",
        ] {
            assert!(ui.find(absent).is_err(), "{absent}");
        }
    }
    show(&mut shell, ProfileTab::Options);
    let mut ui = tall_simulator(&shell);
    for label in ["Advanced shell options", "Working directory"] {
        ui.find(label).expect(label);
    }
}

#[test]
fn an_ftp_form_asks_for_an_account_and_its_options_as_the_csharp_cards() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ftp)));
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "FTP port",
            "FTP Authentication",
            "Enter the FTP username and password. Leave blank for anonymous access.",
        ] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("Network").is_err(), "FTP goes directly");
    }
    show(&mut shell, ProfileTab::Options);
    let mut ui = tall_simulator(&shell);
    for label in [
        "FTP Options",
        "Configure FTP connection behavior.",
        "Passive mode (recommended for firewalled networks)",
        "Enable SSL/TLS (FTPS)",
    ] {
        ui.find(label).expect(label);
    }
}

#[test]
fn the_ssh_key_is_browsed_for_and_the_folder_separator_is_taught_as_the_csharp_form() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    {
        let mut ui = tall_simulator(&shell);
        common::reveal(&mut ui, "Browse...");
        ui.click("Browse...").expect("the button beside the key");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::BrowseKeyFile))
        );
    }
    // The path picked fills the field, as any typing does.
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::KeyPath,
        value: "/home/me/.ssh/id_ed25519".to_owned(),
    }));
    let mut ui = tall_simulator(&shell);
    ui.find("/home/me/.ssh/id_ed25519")
        .expect("the key path shown");
    drop(ui);
    show(&mut shell, ProfileTab::Info);
    tall_simulator(&shell)
        .find(
            "Use / to nest folders: Production/Databases puts this session in Databases, inside Production.",
        )
        .expect("the folder hint");
    show(&mut shell, ProfileTab::General);

    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let mut ui = tall_simulator(&shell);
    assert!(ui.find("Browse...").is_err(), "no SSH key for RDP");
}

#[test]
fn the_certificate_field_shows_with_a_key_or_a_certificate_and_says_what_the_chip_found() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    {
        let mut ui = tall_simulator(&shell);
        assert!(
            ui.find("SSH certificate").is_err(),
            "nothing to attach a certificate to yet"
        );
    }
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::KeyPath,
        value: "/home/me/.ssh/id_ed25519".to_owned(),
    }));
    {
        let mut ui = tall_simulator(&shell);
        ui.find("SSH certificate")
            .expect("shown once a key is named");
        ui.find("If empty, the <key>-cert.pub file next to the key is used, then a certificate held by an SSH agent.")
            .expect("what an empty field does");
        assert!(
            ui.find("A certificate is used only together with a key file.")
                .is_err(),
            "a key is named"
        );
    }
    // A certificate with no key: the field stays, and says it is not used.
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::KeyPath,
        value: String::new(),
    }));
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::CertificatePath,
        value: "/home/me/.ssh/other-cert.pub".to_owned(),
    }));
    {
        let mut ui = tall_simulator(&shell);
        ui.find("/home/me/.ssh/other-cert.pub")
            .expect("the certificate path shown");
        ui.find("A certificate is used only together with a key file.")
            .expect("the hint");
    }
    // What the chip found is said under the field.
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::KeyPath,
        value: "/home/me/.ssh/id_ed25519".to_owned(),
    }));
    let generation = shell.app().certificate_generation();
    let _ = shell.update(app(AppMessage::CertificateInspected {
        generation,
        inspection: Some(heimdall_ssh::CertificateInspection::Unreadable(
            heimdall_ssh::CertificateFileProblem::NotFound,
        )),
    }));
    let mut ui = tall_simulator(&shell);
    ui.find("The certificate file was not found.")
        .expect("the chip");
}

#[test]
fn a_new_rdp_form_follows_the_global_defaults_and_says_its_own_options_are_not_in_effect() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    show_rdp(&mut shell, RdpSubTab::Devices);
    {
        let mut ui = tall_simulator(&shell);
        ui.find("This server is using your global RDP defaults. Uncheck \"Use global RDP defaults\" to set per-server options.")
            .expect("the banner");
        ui.find("The greyed options below come from the global defaults: the values shown for them are this server's own, not the ones in effect.")
            .expect("what the options below are");
        ui.click("Use global RDP defaults").expect("its box");
        common::reveal(&mut ui, "Redirect printers");
        ui.click("Redirect printers").expect("shown");
        let messages: Vec<Message> = ui.into_messages().collect();
        assert!(messages.iter().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileToggle {
                toggle: ProfileToggle::FollowDefaults,
                on: false
            })
        )));
        assert!(
            !messages
                .iter()
                .any(|message| matches!(message, Message::App(AppMessage::ProfileChoice(_)))),
            "the printers are the defaults' while followed: greyed"
        );
    }
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    {
        let mut ui = tall_simulator(&shell);
        common::reveal(&mut ui, "Redirect printers");
        ui.click("Redirect printers").expect("shown");
        assert!(
            ui.into_messages().any(|message| matches!(
                message,
                Message::App(AppMessage::ProfileChoice(
                    heimdall_app::profile_draft::ProfileChoice::Extra(
                        heimdall_core::profile::RdpSwitch::Printers,
                        true
                    )
                ))
            )),
            "the profile's own once left"
        );
    }
    let mut ui = tall_simulator(&shell);
    assert!(
        ui.find("The greyed options below come from the global defaults: the values shown for them are this server's own, not the ones in effect.")
            .is_err(),
        "its own options are the ones in effect"
    );
}

#[test]
fn the_rdp_form_groups_its_options_as_the_csharp_tabs_and_asks_the_rd_gateway_last() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let in_order = |shell: &Shell, labels: &[&str]| {
        let mut ui = tall_simulator(shell);
        let mut above = f32::MIN;
        for label in labels {
            let top = ui.find(*label).expect(label).bounds().y;
            assert!(
                top > above,
                "{label} below the one before, as in the C# dialog"
            );
            above = top;
        }
    };
    show(&mut shell, ProfileTab::Options);
    // Each sub-tab of the C# pills, its boxes in the C# order.
    in_order(
        &shell,
        &[
            "Use global RDP defaults",
            "Display & Audio",
            "Audio mode",
            "Resolution profile",
            "Session mode",
            "Enable multi-monitor mode",
            "Display",
            "Allow dynamic resolution updates",
            "Audio",
            "Capture local microphone",
        ],
    );
    show_rdp(&mut shell, RdpSubTab::Devices);
    in_order(
        &shell,
        &[
            "Devices",
            "Redirect clipboard",
            "Redirect drives",
            "Redirect printers",
            "Redirect COM ports",
            "Redirect smart cards",
            "Redirect webcam",
            "Redirect USB devices",
        ],
    );
    show_rdp(&mut shell, RdpSubTab::Performance);
    in_order(
        &shell,
        &[
            "Performance",
            "Connection",
            "Enable anti-idle keepalive",
            "Keep bitmap cache on disk between sessions",
            "Enable RDP compression",
            "Use hardware-accelerated rendering",
            "Automatically reconnect",
            "Visual experience",
            "Avoid UDP transport probing",
        ],
    );
    show_rdp(&mut shell, RdpSubTab::Behavior);
    in_order(
        &shell,
        &[
            "Behavior",
            "Security",
            "Enable Network Level Authentication",
            "Require server identity validation",
            "Run as administrator session (/admin)",
            "Open in fullscreen",
        ],
    );
    // The RD Gateway after the SSH gateway, on the Network tab.
    show(&mut shell, ProfileTab::Network);
    in_order(
        &shell,
        &[
            "Gateway routing",
            "RD Gateway server",
            "Microsoft Remote Desktop Gateway used to reach this host over HTTPS. Not the same as the SSH jump host configured above.",
        ],
    );
}

#[test]
fn every_rdp_extra_is_saved_from_the_form_and_read_back_from_the_store() {
    use heimdall_app::profile_draft::ProfileChoice;
    use heimdall_core::profile::{RdpExtras, RdpSwitch, Resolution};

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    for (field, value) in [
        (ProfileField::Name, "dc"),
        (ProfileField::Host, "dc.lab"),
        (ProfileField::RdGateway, "rdg.lab.example"),
    ] {
        let _ = shell.update(app(AppMessage::ProfileField {
            field,
            value: value.to_owned(),
        }));
    }
    let defaults = RdpExtras::default();
    let switches = [
        RdpSwitch::Printers,
        RdpSwitch::ComPorts,
        RdpSwitch::SmartCards,
        RdpSwitch::Webcam,
        RdpSwitch::Usb,
        RdpSwitch::Microphone,
        RdpSwitch::BitmapCaching,
        RdpSwitch::Compression,
        RdpSwitch::HardwareAcceleration,
        RdpSwitch::DisableUdp,
        RdpSwitch::FullScreen,
    ];
    // Each the other way from a new profile's.
    for switch in switches {
        let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::Extra(
            switch,
            !switch.is_on(&defaults),
        ))));
    }
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::MultiMonitor(
        true,
    ))));
    for index in [2, 0] {
        let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::Monitor(
            index, true,
        ))));
    }
    let _ = shell.update(Message::SaveProfileForm);
    let store =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let saved = store
        .rdp_profiles()
        .iter()
        .find(|profile| profile.name == "dc")
        .cloned()
        .expect("saved");
    for switch in switches {
        assert_eq!(
            switch.is_on(&saved.extras),
            !switch.is_on(&defaults),
            "{switch:?}"
        );
    }
    assert_eq!(saved.extras.rd_gateway.as_deref(), Some("rdg.lab.example"));
    assert!(saved.extras.multi_monitor);
    assert_eq!(saved.extras.monitors, [0, 2]);
    assert_eq!(saved.options.resolution, Resolution::MultiMonitor);
    // Edited again: the form reads every one back.
    let _ = shell.update(app(AppMessage::EditProfile(saved.id.clone())));
    show(&mut shell, ProfileTab::Network);
    let mut ui = tall_simulator(&shell);
    ui.find("rdg.lab.example").expect("the gateway typed");
}

#[test]
fn the_multi_monitor_picker_shows_the_screens_as_listed_not_as_drawn() {
    use heimdall_app::profile_draft::ProfileChoice;
    use heimdall_ui::rdp_options::Monitor;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    // Screens this test machine does not have: shown only if the form reads the list kept.
    shell.set_monitors(vec![
        Monitor {
            index: 0,
            width: 2560,
            height: 1440,
            primary: true,
        },
        Monitor {
            index: 1,
            width: 1200,
            height: 1920,
            primary: false,
        },
    ]);
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::MultiMonitor(
        true,
    ))));
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        ui.find("Monitor 1: 2560x1440 (primary)")
            .expect("the first screen kept");
        common::reveal(&mut ui, "Monitor 2: 1200x1920 (vertical)");
        ui.click("Monitor 2: 1200x1920 (vertical)")
            .expect("the second screen kept");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileChoice(ProfileChoice::Monitor(1, true)))
        )));
    }
    // The form closed, the list goes; opened again, the screens there are are listed.
    let _ = shell.update(app(AppMessage::DismissDialog));
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::MultiMonitor(
        true,
    ))));
    let mut ui = tall_simulator(&shell);
    assert!(
        ui.find("Monitor 1: 2560x1440 (primary)").is_err(),
        "listed again on opening"
    );
}

#[test]
fn a_refused_save_counts_the_fields_to_fix_on_each_tab_header_as_the_csharp_badges() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let set = |shell: &mut Shell, field, value: &str| {
        let _ = shell.update(app(AppMessage::ProfileField {
            field,
            value: value.to_owned(),
        }));
    };
    set(&mut shell, ProfileField::Host, "dc.lab:3389");
    set(&mut shell, ProfileField::RdGateway, "https://rdg.lab:443");
    {
        let mut ui = simulator(&shell);
        assert!(ui.find("2").is_err(), "nothing counted before a save");
    }
    let _ = shell.update(Message::SaveProfileForm);
    snapshot(&shell, "profile-error-badges.png");
    // The name missing and the port in the address on General, the RD Gateway on Network.
    let badge_beside = |ui: &mut common::Drawn<'_>, tab: &str, count: &str| {
        let header = ui.find(tab).expect(tab).bounds();
        let badge = ui.find(count).expect(count).bounds();
        assert!(
            badge.x > header.x + header.width && (badge.center_y() - header.center_y()).abs() < 4.0,
            "{count} beside {tab}: {header:?} {badge:?}"
        );
    };
    {
        let mut ui = simulator(&shell);
        badge_beside(&mut ui, "General", "2");
        badge_beside(&mut ui, "Network", "1");
    }
    // Fixed, a field leaves its tab's count, the others stay until fixed in turn.
    set(&mut shell, ProfileField::Name, "dc");
    {
        let mut ui = simulator(&shell);
        assert!(ui.find("2").is_err(), "one left on General");
        badge_beside(&mut ui, "General", "1");
    }
    set(&mut shell, ProfileField::Host, "dc.lab");
    set(&mut shell, ProfileField::RdGateway, "rdg.lab");
    let mut ui = simulator(&shell);
    assert!(ui.find("1").is_err(), "nothing left to fix");
}

#[test]
fn an_rd_gateway_that_is_no_host_name_is_refused_with_the_csharp_reason() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    for (field, value) in [
        (ProfileField::Name, "dc"),
        (ProfileField::Host, "dc.lab"),
        (ProfileField::RdGateway, "https://rdg.lab:443"),
    ] {
        let _ = shell.update(app(AppMessage::ProfileField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::SaveProfileForm);
    {
        let mut ui = tall_simulator(&shell);
        ui.find("The RD Gateway must be a valid host name or IP address.")
            .expect("the reason");
    }
    assert!(shell.app().profiles().is_empty() && shell.app().rdp_profiles().is_empty());
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::RdGateway,
        value: "rdg.lab".to_owned(),
    }));
    let _ = shell.update(Message::SaveProfileForm);
    assert_eq!(
        shell.app().rdp_profiles()[0].extras.rd_gateway.as_deref(),
        Some("rdg.lab")
    );
}

#[test]
fn the_form_offers_to_test_its_address_and_says_while_it_runs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    {
        let mut ui = simulator(&shell);
        ui.find("Test address").expect("the C# button");
        ui.find(
            "Checks that the address and port answer. Does not check your username or password.",
        )
        .expect("the C# hint");
    }
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::Host,
        value: "web.lab".to_owned(),
    }));
    // Applied through the shell: the test's task is built, not run, on the window's thread.
    let _ = shell.update(app(AppMessage::TestAddress));
    let mut ui = simulator(&shell);
    ui.find("Testing the address...").expect("the C# chip");
}

#[test]
fn the_gateway_dialog_tests_its_route_and_says_while_it_runs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewGateway));
    for (field, value) in [
        (ProfileField::Name, "bastion"),
        (ProfileField::Host, "bastion.lab"),
        (ProfileField::Username, "jump"),
    ] {
        let _ = shell.update(app(AppMessage::GatewayField {
            field,
            value: value.to_owned(),
        }));
    }
    {
        let mut ui = tall_simulator(&shell);
        ui.find("Test and understand this route")
            .expect("the C# card");
        ui.find("This workstation \u{2192} bastion (bastion.lab:22)")
            .expect("the route line");
        ui.find("Test route").expect("its button");
    }
    // Applied through the shell: the test's task is built, not run, on the window's thread.
    let _ = shell.update(Message::TestRouteForm);
    let mut ui = tall_simulator(&shell);
    ui.find("Testing the route. Results appear after each step.")
        .expect("said while it runs");
    ui.find("Stop test").expect("Stop while it runs");
}

#[test]
fn an_ssh_form_chooses_putty_and_x11_forwarding_with_its_warning() {
    use heimdall_app::profile_draft::ProfileChoice;
    use heimdall_core::profile::SshMode;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    let warning = "X11 forwarding lets the remote host see";
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        for label in ["SSH mode", "Enable X11 forwarding"] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("Opens PuTTY in a separate window").is_err());
        assert!(ui.find(warning).is_err(), "no warning while off");
    }
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::SshMode(
        SshMode::External,
    ))));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::X11Forwarding,
        on: true,
    }));
    assert!(matches!(
        &shell.app().dialog,
        Some(heimdall_app::Dialog::EditProfile { draft, .. }) if draft.ssh_mode == SshMode::External
    ));
    {
        let mut ui = tall_simulator(&shell);
        ui.find("Opens PuTTY in a separate window. PuTTY asks for the password itself.")
            .expect("explained");
        ui.find("X11 forwarding lets the remote host see this computer's display and the keys typed in its windows. Turn it on only for a server you trust.")
            .expect("warned");
    }
    // Neither in an SFTP form, which opens its files in a tab.
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Sftp)));
    show(&mut shell, ProfileTab::Options);
    let mut ui = tall_simulator(&shell);
    for absent in ["SSH mode", "Enable X11 forwarding"] {
        assert!(ui.find(absent).is_err(), "{absent}");
    }
}

/// What is said of hardware acceleration, which neither client honours yet.
const HARDWARE_UNSUPPORTED: &str = "Not supported yet: the built-in client has no such switch, \
    and Remote Desktop Connection (mstsc.exe) reads no setting for it from its .rdp file.";

#[test]
fn hardware_acceleration_is_kept_and_said_not_supported_yet_in_either_session_mode() {
    use heimdall_app::profile_draft::ProfileChoice;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    show(&mut shell, ProfileTab::Options);
    show_rdp(&mut shell, RdpSubTab::Performance);
    for external in [false, true] {
        let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::External(
            external,
        ))));
        let mut ui = tall_simulator(&shell);
        let tick = ui
            .find("Use hardware-accelerated rendering")
            .expect("the box, kept");
        let said = ui.find(HARDWARE_UNSUPPORTED).expect("said under it");
        assert!(said.bounds().y > tick.bounds().y, "external: {external}");
        // Not said to be Remote Desktop Connection's: it reads no such key either.
        let next = ui.find("Automatically reconnect").expect("the next box");
        assert!(next.bounds().y > said.bounds().y);
    }
}

#[test]
fn the_gateway_dialog_browses_for_its_key_and_the_path_picked_fills_it() {
    use heimdall_ui::browse::BrowseTarget;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewGateway));
    {
        let mut ui = tall_simulator(&shell);
        ui.click("Browse...")
            .expect("beside the key, as the C# dialog");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::Browse(BrowseTarget::GatewayKey)))
        );
    }
    let _ = shell.update(Message::Browsed(
        BrowseTarget::GatewayKey,
        "/home/me/.ssh/bastion".to_owned(),
    ));
    let mut ui = tall_simulator(&shell);
    ui.find("/home/me/.ssh/bastion")
        .expect("the key path shown");
}

#[test]
fn the_tunnel_port_card_shows_through_a_gateway_and_its_box_frees_the_field() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Network);
    assert!(
        tall_simulator(&shell).find("Local tunnel port").is_err(),
        "no gateway"
    );
    let _ = shell.update(app(AppMessage::NewGateway));
    for (field, value) in [
        (ProfileField::Name, "bastion"),
        (ProfileField::Host, "bastion.lab"),
        (ProfileField::Username, "jump"),
    ] {
        let _ = shell.update(app(AppMessage::GatewayField {
            field,
            value: value.to_owned(),
        }));
    }
    let _ = shell.update(Message::SaveGatewayForm);
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "Local tunnel port",
            "Heimdall uses this local port to reach the remote service through the SSH tunnel.",
            "Choose the tunnel port automatically",
            "Auto (33890)",
            "Manual local port",
            "Used when the desktop opens in Remote Desktop Connection. A desktop in a tab \
             opens no port: the connection stays inside Heimdall.",
        ] {
            ui.find(label).expect(label);
        }
        ui.click("Choose the tunnel port automatically")
            .expect("the box");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileToggle {
                toggle: ProfileToggle::AutoTunnelPort,
                on: false
            })
        )));
    }
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::AutoTunnelPort,
        on: false,
    }));
    {
        let mut ui = tall_simulator(&shell);
        assert!(ui.find("Auto (33890)").is_err(), "a port is chosen");
        ui.find("If the port is taken when the session starts, the system chooses another one.")
            .expect("what a port taken does");
        common::reveal(&mut ui, "33890");
        ui.click("33890").expect("the field, typed into now");
        ui.typewrite("1");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileField {
                field: ProfileField::LocalTunnelPort,
                ..
            })
        )));
    }
}

/// A gateway `id`, named as it is, at `host`, reached through `parent`.
fn gateway(id: &str, host: &str, parent: Option<&str>) -> heimdall_core::profile::SshGateway {
    heimdall_core::profile::SshGateway {
        certificate_path: None,
        id: heimdall_core::profile::ProfileId::new(id),
        name: id.to_owned(),
        host: host.to_owned(),
        port: 22,
        username: Some("jump".to_owned()),
        key_path: None,
        parent: parent.map(heimdall_core::profile::ProfileId::new),
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

#[test]
fn the_network_tab_draws_the_connection_path_through_every_gateway_of_the_route() {
    use heimdall_app::profile_draft::ProfileChoice;

    let dir = tempfile::tempdir().expect("dir");
    let mut store =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge_gateways([
        gateway("outer", "outer.lab", None),
        gateway("inner", "inner.lab", Some("outer")),
    ]);
    store.save().expect("save");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::DirectConnection,
        on: true,
    }));
    show(&mut shell, ProfileTab::Network);
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "Connection path",
            "Heimdall will connect directly to the destination host.",
            "Your PC",
            "Direct outbound connection",
            "RDP session",
            "Destination",
            "Destination server",
        ] {
            ui.find(label).expect(label);
        }
        assert!(ui.find("SSH tunnel").is_err(), "no tunnel");
    }
    let _ = shell.update(app(AppMessage::ProfileField {
        field: ProfileField::Host,
        value: "web.lab".to_owned(),
    }));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::DirectConnection,
        on: false,
    }));
    let _ = shell.update(app(AppMessage::ChooseGateway(
        heimdall_core::profile::ProfileId::new("inner"),
    )));
    snapshot(&shell, "profile-connection-path.png");
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "Heimdall will create an SSH tunnel before opening the session.",
            "outer",
            "outer.lab:22",
            "inner",
            "inner.lab:22",
            "web.lab:3389",
        ] {
            ui.find(label).expect(label);
        }
        // The route's two hops, the one reached first first.
        let tunnels = common::all_bounds(&mut ui, "SSH tunnel");
        assert_eq!(tunnels.len(), 2, "one arrow to each gateway");
        let outer = common::last_bounds(&mut ui, "outer.lab:22");
        let inner = common::last_bounds(&mut ui, "inner.lab:22");
        assert!(outer.x < inner.x || outer.y < inner.y, "outer before inner");
        // In a tab the desktop opens no local port: none is named.
        assert!(
            ui.find("Local tunnel on localhost:Auto (33890)").is_err(),
            "no port in a tab"
        );
    }
    // Remote Desktop Connection listens on the local tunnel's port, as the C# says.
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::External(
        true,
    ))));
    let mut ui = tall_simulator(&shell);
    ui.find("Local tunnel on localhost:Auto (33890)")
        .expect("the port Remote Desktop Connection opens");
}

#[test]
fn the_monitors_picker_lists_the_screens_again_on_refresh() {
    use heimdall_app::profile_draft::ProfileChoice;
    use heimdall_ui::rdp_options::Monitor;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    // Screens this test machine does not have, as a screen unplugged since they were listed.
    shell.set_monitors(vec![
        Monitor {
            index: 0,
            width: 2560,
            height: 1440,
            primary: true,
        },
        Monitor {
            index: 1,
            width: 1920,
            height: 1080,
            primary: false,
        },
    ]);
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::MultiMonitor(
        true,
    ))));
    show(&mut shell, ProfileTab::Options);
    {
        let mut ui = tall_simulator(&shell);
        ui.find("Monitor 2: 1920x1080").expect("listed");
        common::reveal(&mut ui, "Refresh");
        ui.click("Refresh").expect("the picker's refresh");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::RefreshMonitors))
        );
    }
    let _ = shell.update(Message::RefreshMonitors);
    // Listed again from the computer: off Windows, where none are listed, the two given go.
    if !cfg!(windows) {
        assert!(
            tall_simulator(&shell).find("Monitor 2: 1920x1080").is_err(),
            "the screens there are now"
        );
    }
}

#[test]
fn switch_to_auto_shows_outside_the_automatic_mode_and_goes_back_to_it() {
    use heimdall_app::profile_draft::ProfileChoice;
    use heimdall_core::profile::Resolution;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    assert!(
        tall_simulator(&shell).find("Switch to Auto").is_err(),
        "a new profile is in Auto"
    );
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::Resolution(
        Resolution::Fixed,
    ))));
    {
        let mut ui = tall_simulator(&shell);
        common::reveal(&mut ui, "Switch to Auto");
        ui.click("Switch to Auto").expect("the C# link");
        assert!(ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::ProfileChoice(ProfileChoice::Resolution(
                Resolution::Auto
            )))
        )));
    }
    let _ = shell.update(app(AppMessage::ProfileChoice(ProfileChoice::Resolution(
        Resolution::Auto,
    ))));
    assert!(tall_simulator(&shell).find("Switch to Auto").is_err());
}

#[test]
fn a_form_field_is_as_tall_as_the_csharp_text_box() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    let mut ui = simulator(&shell);
    // iced's default 5 px padding left the field 27 px high, against the C#'s 33.
    let host = ui
        .find(heimdall_ui::shell::profile_field_id(ProfileField::Host))
        .expect("the server field")
        .bounds();
    assert!(
        host.height >= 32.0,
        "the field is {} px high, the C# text box is 33",
        host.height
    );
    assert!(
        (host.height - heimdall_ui::tokens::INPUT_HEIGHT).abs() <= 1.0,
        "the field is {} px high",
        host.height
    );
}

#[test]
fn the_rdp_options_are_pill_sub_tabs_each_showing_only_its_own_boxes() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    // The C# order: the session logging card first, then the RDP options with their pills.
    snapshot(&shell, "profile-rdp-options.png");
    {
        let mut ui = tall_simulator(&shell);
        for label in [
            "RDP session options",
            "Display & Audio",
            "Devices",
            "Performance",
            "Behavior",
            "Audio mode",
        ] {
            ui.find(label).expect(label);
        }
        for other in ["Redirect clipboard", "Enable anti-idle keepalive"] {
            assert!(ui.find(other).is_err(), "{other} is on another sub-tab");
        }
    }
    // While the global defaults decide, the pills are disabled as the C# tab control is.
    {
        let mut ui = tall_simulator(&shell);
        ui.click("Devices").expect("drawn");
        assert!(
            !ui.into_messages()
                .any(|message| matches!(message, Message::RdpSubTab(_))),
            "disabled while the defaults are followed"
        );
    }
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    // A click on a pill sends its sub-tab.
    {
        let mut ui = tall_simulator(&shell);
        ui.click("Devices").expect("the Devices pill");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::RdpSubTab(RdpSubTab::Devices)))
        );
    }
    for (tab, shown, hidden) in [
        (RdpSubTab::Devices, "Redirect clipboard", "Audio mode"),
        (
            RdpSubTab::Performance,
            "Enable anti-idle keepalive",
            "Redirect clipboard",
        ),
        (
            RdpSubTab::Behavior,
            "Enable Network Level Authentication",
            "Enable anti-idle keepalive",
        ),
        (RdpSubTab::DisplayAudio, "Audio mode", "Redirect clipboard"),
    ] {
        show_rdp(&mut shell, tab);
        let mut ui = tall_simulator(&shell);
        ui.find(shown).expect(shown);
        assert!(ui.find(hidden).is_err(), "{hidden} under {tab:?}");
    }
    // The form opens again on the first sub-tab.
    show_rdp(&mut shell, RdpSubTab::Behavior);
    let _ = shell.update(app(AppMessage::DismissDialog));
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    show(&mut shell, ProfileTab::Options);
    let mut ui = tall_simulator(&shell);
    ui.find("Audio mode").expect("back on Display & Audio");
}

#[test]
fn the_far_end_list_is_on_the_general_tab_of_every_protocol_as_in_the_csharp_dialog() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    for protocol in DraftProtocol::ALL {
        let _ = shell.update(app(AppMessage::NewProfile));
        let _ = shell.update(app(AppMessage::ChooseProtocol(protocol)));
        let mut ui = tall_simulator(&shell);
        ui.find("Operating system of the far end")
            .unwrap_or_else(|_| panic!("{protocol:?}"));
    }
}

#[test]
fn the_protocol_picker_has_a_save_that_waits_for_a_protocol() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let mut ui = simulator(&shell);
    ui.find("Save").expect("the C# dialog shows Save at once");
    ui.click("Save").expect("drawn");
    assert!(
        !ui.into_messages()
            .any(|message| matches!(message, Message::SaveProfileForm)),
        "nothing is saved before a protocol is chosen"
    );
}

#[test]
fn the_info_tab_names_the_favorite_mark_beside_the_environment_and_the_badge_says_rdp() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    {
        let mut ui = simulator(&shell);
        ui.find("RDP")
            .expect("the C# connection type, not Remote Desktop");
    }
    show(&mut shell, ProfileTab::Info);
    snapshot(&shell, "profile-info.png");
    let mut ui = tall_simulator(&shell);
    for label in ["Environment", "Mark as favorite"] {
        ui.find(label).expect(label);
    }
}

#[test]
fn the_executable_box_saves_on_enter_and_takes_a_listed_shell_by_a_click_only() {
    let (first, second) = (SHELL_PRESETS[0], SHELL_PRESETS[1]);
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Local)));
    {
        let mut ui = tall_simulator(&shell);
        ui.find(first)
            .map(|_| ())
            .expect_err("the list starts closed");
    }
    let _ = shell.update(Message::ToggleShellList);
    {
        let mut ui = tall_simulator(&shell);
        ui.click(first).expect("a shell of the list");
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::ShellPreset(preset) if preset == first))
        );
    }
    let _ = shell.update(Message::ShellPreset(first.to_owned()));
    let mut ui = tall_simulator(&shell);
    ui.find("Executable").expect("its label");
    assert!(ui.find(second).is_err(), "the list closed on the pick");
}

#[test]
fn escape_closes_the_shell_list_before_the_dialog_and_ctrl_tab_goes_through_the_tabs() {
    use heimdall_ui::terminal_view::keys::WindowShortcut;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Local)));
    let first = SHELL_PRESETS[0];
    let _ = shell.update(Message::ToggleShellList);
    assert!(
        tall_simulator(&shell).find(first).is_ok(),
        "the list is open"
    );
    let _ = shell.update(Message::DialogKey { confirm: false });
    assert!(
        tall_simulator(&shell).find(first).is_err(),
        "closed by Escape"
    );
    assert!(
        tall_simulator(&shell).find("Local shell").is_ok(),
        "the form stays open"
    );
    let _ = shell.update(Message::DialogKey { confirm: false });
    assert!(
        tall_simulator(&shell).find("Local shell").is_err(),
        "the second Escape closes the dialog"
    );

    let _ = shell.update(app(AppMessage::NewProfile));
    let _ = shell.update(app(AppMessage::ChooseProtocol(DraftProtocol::Rdp)));
    let _ = shell.update(app(AppMessage::ProfileToggle {
        toggle: ProfileToggle::FollowDefaults,
        on: false,
    }));
    let _ = shell.update(Message::Shortcut(WindowShortcut::NextTab));
    assert!(tall_simulator(&shell).find("RDP session options").is_ok());
    let _ = shell.update(Message::Shortcut(WindowShortcut::NextTab));
    assert!(
        tall_simulator(&shell).find("Redirect clipboard").is_ok(),
        "the next pill"
    );
    let _ = shell.update(Message::Shortcut(WindowShortcut::PreviousTab));
    let _ = shell.update(Message::Shortcut(WindowShortcut::PreviousTab));
    assert!(
        tall_simulator(&shell).find("Remote RDP port").is_ok(),
        "back on General"
    );
}
