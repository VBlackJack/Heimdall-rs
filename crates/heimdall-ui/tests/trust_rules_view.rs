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

//! What the servers of a trust rule read as.

use heimdall_ui::trusted_keys_view::servers_text;

#[test]
fn the_servers_of_a_rule_are_whole_and_a_hidden_name_is_said_hidden() {
    let long = format!("{}.corp,*", "a".repeat(300));
    assert_eq!(servers_text(&long), long);
    assert_eq!(servers_text("*"), "every server (*)");
    assert_eq!(
        servers_text("|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY="),
        "one server, its name is hidden in the file"
    );
    assert_eq!(servers_text("w\u{0435}b"), "w\\u{0435}b");
}
