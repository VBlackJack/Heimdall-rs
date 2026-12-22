[English version](THIRD-PARTY-NOTICES.md)

# Mentions des composants tiers

Heimdall-rs embarque les oeuvres suivantes dans ses exécutables. Leurs licences accompagnent
chaque paquet publié.

## Source Code Pro

La police du terminal : les styles normal, gras, italique et gras italique, embarqués dans
l'exécutable `heimdall-rs`.

- Copyright 2010, 2012 Adobe Systems Incorporated (http://www.adobe.com/), avec le nom de
  police réservé "Source".
- Sous licence SIL Open Font License, version 1.1. Le texte complet est dans
  [`crates/heimdall-ui/assets/fonts/SourceCodePro-LICENSE.txt`](crates/heimdall-ui/assets/fonts/SourceCodePro-LICENSE.txt).

## Fira Sans

La police du texte de la fenêtre, style normal, version 4.203, embarquée par la
fonctionnalité `fira-sans` d'iced.

- Digitized data copyright 2012-2016, The Mozilla Foundation and Telefonica S.A.
- Sous licence SIL Open Font License, version 1.1. Le texte complet est dans
  [`crates/heimdall-ui/assets/fonts/FiraSans-LICENSE.txt`](crates/heimdall-ui/assets/fonts/FiraSans-LICENSE.txt).

## ironrdp-connector 0.14.0, modifié

Une copie modifiée de la crate est compilée dans les exécutables à la place de celle
publiée : [`vendor/ironrdp-connector`](vendor/ironrdp-connector).

- Copyright Devolutions Inc. et les contributeurs d'IronRDP.
- Sous licence MIT ou Apache, version 2.0, au choix ; les deux textes sont dans ce
  répertoire.
- Les modifications et leur raison sont décrites dans
  [`vendor/PATCHES.md`](vendor/PATCHES.md) (en anglais).

## ironrdp-pdu 0.12.0, modifié

Une copie modifiée de la crate est compilée dans les exécutables à la place de celle
publiée : [`vendor/ironrdp-pdu`](vendor/ironrdp-pdu).

- Copyright Devolutions Inc. et les contributeurs d'IronRDP.
- Sous licence MIT ou Apache, version 2.0, au choix ; les deux textes sont dans ce
  répertoire.
- La modification et sa raison sont décrites dans
  [`vendor/PATCHES.md`](vendor/PATCHES.md) (en anglais).

## ironrdp-session 0.15.0, modifié

Une copie modifiée de la crate est compilée dans les exécutables à la place de celle
publiée : [`vendor/ironrdp-session`](vendor/ironrdp-session).

- Copyright Devolutions Inc. et les contributeurs d'IronRDP.
- Sous licence MIT ou Apache, version 2.0, au choix ; les deux textes sont dans ce
  répertoire.
- La modification et sa raison sont décrites dans [`vendor/PATCHES.md`](vendor/PATCHES.md)
  (en anglais).

## iced_widget 0.14.2, éditeur de texte, modifié

Le widget de texte de l'éditeur intégré,
[`crates/heimdall-ui/src/code_editor.rs`](crates/heimdall-ui/src/code_editor.rs), est
dérivé de l'éditeur de texte d'iced (`src/text_editor.rs` d'iced_widget 0.14.2), avec une
marge de numéros de ligne et un défilement horizontal ajoutés.

- Copyright 2019 Héctor Ramón, Iced contributors.
- Sous licence MIT ; son texte complet ouvre ce fichier et décrit les modifications (en
  anglais).

## Palette Dracula Theme

Les couleurs du thème Dracula de la fenêtre et de la palette Dracula des terminaux,
reproduites dans [`crates/heimdall-ui/src/themes.rs`](crates/heimdall-ui/src/themes.rs) et
[`crates/heimdall-term/src/palette.rs`](crates/heimdall-term/src/palette.rs). Le thème
Drakul en est dérivé, sa couleur de commentaire éclaircie pour rester lisible.

- Copyright Zeno Rocha, [Dracula Theme](https://github.com/dracula/dracula-theme).
- Sous licence MIT.

## Palettes ThemeForge

Les dix-sept thèmes de la fenêtre sont les palettes de ThemeForge 2.1.0, de Julien Bombled,
sous licence Apache, version 2.0, comme Heimdall-rs ; Dracula mis à part, comme dit
ci-dessus. Le thème Magellan reprend la teinte de fond et la couleur d'accent de
l'identité visuelle de Magellan : "Magellan" et ses couleurs sont des marques de leur
propriétaire, sur lesquelles rien n'est revendiqué.

Les crates Rust liées aux exécutables sont listées avec leurs licences par
`cargo deny list` ; `deny.toml` contient les licences acceptées par le projet.
