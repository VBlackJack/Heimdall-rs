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

## ironrdp-connector 0.10.0, modifié

Une copie modifiée de la crate est compilée dans les exécutables à la place de celle
publiée : [`vendor/ironrdp-connector`](vendor/ironrdp-connector).

- Copyright Devolutions Inc. et les contributeurs d'IronRDP.
- Sous licence MIT ou Apache, version 2.0, au choix ; les deux textes sont dans ce
  répertoire.
- Les modifications et leurs raisons sont décrites dans [`vendor/PATCHES.md`](vendor/PATCHES.md)
  (en anglais).

## ironrdp-rdpdr 0.7.0, modifié

Une copie modifiée de la crate est compilée dans les exécutables à la place de celle
publiée : [`vendor/ironrdp-rdpdr`](vendor/ironrdp-rdpdr).

- Copyright Devolutions Inc. et les contributeurs d'IronRDP.
- Sous licence MIT ou Apache, version 2.0, au choix ; les deux textes sont dans ce
  répertoire.
- Les modifications et leurs raisons sont décrites dans [`vendor/PATCHES.md`](vendor/PATCHES.md)
  (en anglais).

## ironrdp-session 0.11.0, modifié

Une copie modifiée de la crate est compilée dans les exécutables à la place de celle
publiée : [`vendor/ironrdp-session`](vendor/ironrdp-session).

- Copyright Devolutions Inc. et les contributeurs d'IronRDP.
- Sous licence MIT ou Apache, version 2.0, au choix ; les deux textes sont dans ce
  répertoire.
- Les modifications et leurs raisons sont décrites dans [`vendor/PATCHES.md`](vendor/PATCHES.md)
  (en anglais).

## iced_widget 0.14.2, éditeur de texte, modifié

Le widget de texte de l'éditeur intégré,
[`crates/heimdall-ui/src/code_editor.rs`](crates/heimdall-ui/src/code_editor.rs), est
dérivé de l'éditeur de texte d'iced (`src/text_editor.rs` d'iced_widget 0.14.2), avec une
marge de numéros de ligne et un défilement horizontal ajoutés.

- Copyright 2019 Héctor Ramón, Iced contributors.
- Sous licence MIT ; son texte complet ouvre ce fichier et décrit les modifications (en
  anglais).

## two-face 0.4.5 et 0.5.2, définitions de syntaxe

Les définitions de syntaxe de la coloration de l'éditeur intégré viennent de two-face et sont
compilées dans les exécutables. Elles sont sous les licences de leurs auteurs, reproduites
dans les remerciements de two-face (en anglais) :

- [`vendor/two-face/acknowledgements-0.4.5.md`](vendor/two-face/acknowledgements-0.4.5.md)
- [`vendor/two-face/acknowledgements-0.5.2.md`](vendor/two-face/acknowledgements-0.5.2.md)

## option-ext 0.2.0

Compilé dans les exécutables, sans modification.

- Sous licence Mozilla Public License, version 2.0 (MPL-2.0).
- Ses sources sont à l'adresse <https://crates.io/crates/option-ext/0.2.0>.

## Palette Dracula Theme

Les couleurs du thème Dracula de la fenêtre et de la palette Dracula des terminaux,
reproduites dans [`crates/heimdall-ui/src/themes.rs`](crates/heimdall-ui/src/themes.rs) et
[`crates/heimdall-term/src/palette.rs`](crates/heimdall-term/src/palette.rs). Le thème
Drakul en est dérivé, sa couleur de commentaire éclaircie pour rester lisible.

Source : [Dracula Theme](https://github.com/dracula/dracula-theme), sous licence MIT. Sa
mention de droit d'auteur et le texte de sa licence, en anglais :

```text
The MIT License (MIT)

Copyright (c) 2023 Dracula Theme

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Palettes ThemeForge

Les dix-sept thèmes de la fenêtre sont les palettes de ThemeForge 2.1.0, de Julien Bombled,
sous licence Apache, version 2.0, comme Heimdall-rs ; Dracula mis à part, comme dit
ci-dessus. Le thème Magellan reprend la teinte de fond et la couleur d'accent de
l'identité visuelle de Magellan : "Magellan" et ses couleurs sont des marques de leur
propriétaire, sur lesquelles rien n'est revendiqué.

## Crates Rust et bibliothèque standard

Les textes des licences des crates Rust liées et de la bibliothèque standard de Rust sont dans
le dossier `third-party-licenses` de chaque paquet ; son `INDEX.txt` liste les crates.
`deny.toml`, dans le dépôt des sources, contient les licences acceptées par le projet.
