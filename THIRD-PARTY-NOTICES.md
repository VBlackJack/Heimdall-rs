[Version française](THIRD-PARTY-NOTICES.fr.md)

# Third-party notices

Heimdall-rs embeds the following works in its binaries. Their licences travel with every
release package.

## Source Code Pro

The terminal font: the Regular, Bold, Italic and Bold Italic faces, embedded in the
`heimdall-rs` executable.

- Copyright 2010, 2012 Adobe Systems Incorporated (http://www.adobe.com/), with Reserved
  Font Name "Source".
- Licensed under the SIL Open Font License, Version 1.1. The full text is in
  [`crates/heimdall-ui/assets/fonts/SourceCodePro-LICENSE.txt`](crates/heimdall-ui/assets/fonts/SourceCodePro-LICENSE.txt).

## Fira Sans

The font of the window's text, Regular face, version 4.203, embedded through iced's
`fira-sans` feature.

- Digitized data copyright 2012-2016, The Mozilla Foundation and Telefonica S.A.
- Licensed under the SIL Open Font License, Version 1.1. The full text is in
  [`crates/heimdall-ui/assets/fonts/FiraSans-LICENSE.txt`](crates/heimdall-ui/assets/fonts/FiraSans-LICENSE.txt).

## ironrdp-connector 0.10.0, modified

A copy of the crate, patched, is built into the binaries in place of the published one:
[`vendor/ironrdp-connector`](vendor/ironrdp-connector).

- Copyright Devolutions Inc. and the IronRDP contributors.
- Licensed under the MIT license or the Apache License, Version 2.0, at your option; both
  texts are in that directory.
- The changes and their reasons are stated in [`vendor/PATCHES.md`](vendor/PATCHES.md).

## ironrdp-rdpdr 0.7.0, modified

A copy of the crate, patched, is built into the binaries in place of the published one:
[`vendor/ironrdp-rdpdr`](vendor/ironrdp-rdpdr).

- Copyright Devolutions Inc. and the IronRDP contributors.
- Licensed under the MIT license or the Apache License, Version 2.0, at your option; both
  texts are in that directory.
- The changes and their reasons are stated in [`vendor/PATCHES.md`](vendor/PATCHES.md).

## ironrdp-session 0.11.0, modified

A copy of the crate, patched, is built into the binaries in place of the published one:
[`vendor/ironrdp-session`](vendor/ironrdp-session).

- Copyright Devolutions Inc. and the IronRDP contributors.
- Licensed under the MIT license or the Apache License, Version 2.0, at your option; both
  texts are in that directory.
- The changes and their reasons are stated in [`vendor/PATCHES.md`](vendor/PATCHES.md).

## iced_widget 0.14.2, text editor, modified

The integrated editor's text widget,
[`crates/heimdall-ui/src/code_editor.rs`](https://github.com/VBlackJack/Heimdall-rs/blob/v2026.122302/crates/heimdall-ui/src/code_editor.rs), is
derived from iced's text editor (`src/text_editor.rs` of iced_widget 0.14.2), with a
line-number gutter and horizontal scrolling added.

- Copyright 2019 Héctor Ramón, Iced contributors.
- Licensed under the MIT license; its full text heads that file, and states what changed. In a
  package, the licence text is in `third-party-licenses/iced-0.14.0/LICENSE`.

## two-face 0.4.5 and 0.5.2, syntax definitions

The syntax definitions of the integrated editor's highlighting come from two-face and are
compiled into the binaries. They are under their authors' licences. The texts of those that ask
to be acknowledged are in these two files, written from two-face's own data:

- [`vendor/two-face/acknowledgements-0.4.5.md`](vendor/two-face/acknowledgements-0.4.5.md): for
  0.4.5, whose source is <https://github.com/CosmicHorrorDev/two-face>, tag `v0.4.5`.
- [`vendor/two-face/acknowledgements-0.5.2.md`](vendor/two-face/acknowledgements-0.5.2.md): for
  0.5.2, whose source is <https://codeberg.org/CosmicHarper/two-face>, tag `v0.5.2+bat-0.26.1`.

The colour themes of this highlighting are the default ones of syntect 5.3.0; syntect's licence
is in `third-party-licenses`.

## option-ext 0.2.0

Built into the binaries, unmodified.

- Licensed under the Mozilla Public License, Version 2.0 (MPL-2.0).
- Its source is at <https://crates.io/crates/option-ext/0.2.0>.

## Dracula Theme palette

The colours of the window's Dracula theme and of the terminals' Dracula colour scheme,
reproduced in [`crates/heimdall-ui/src/themes.rs`](https://github.com/VBlackJack/Heimdall-rs/blob/v2026.122302/crates/heimdall-ui/src/themes.rs) and
[`crates/heimdall-term/src/palette.rs`](https://github.com/VBlackJack/Heimdall-rs/blob/v2026.122302/crates/heimdall-term/src/palette.rs). The Drakul
theme is derived from it, its comment colour lifted to be readable.

Source: [Dracula Theme](https://github.com/dracula/dracula-theme), licensed under the MIT
license. Its copyright line and licence text:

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

## ThemeForge palettes

The seventeen window themes are the palettes of ThemeForge 2.1.0, by Julien Bombled, under
the Apache License, Version 2.0, as Heimdall-rs; Dracula aside, as said above. The Magellan
theme adapts the background hue and the accent of the Magellan corporate identity:
"Magellan" and its colours are trademarks of their owner, and no claim is made over them.

## Rust crates and standard library

The licence texts that the linked Rust crates publish, and those of the Rust standard library,
are in the `third-party-licenses` folder of each package. Its `INDEX.txt` lists the crates taken
from crates.io and says for each where its text is, or that none is needed.
`deny.toml`, in the source repository, holds the licences the project accepts.
