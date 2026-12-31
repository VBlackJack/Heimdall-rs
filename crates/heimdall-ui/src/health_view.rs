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

//! A shell tab's server health panel, beside its terminal, as the C# SSH view's: CPU,
//! memory and disk, each a bar and its figures, then the uptime and the load when the server
//! says them.

use heimdall_app::server_health::{HealthPane, ServerHealth};
use iced::widget::{column, container, progress_bar, text};
use iced::{Element, Length};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Width of the panel, as the C#'s.
const PANEL_WIDTH: f32 = 180.0;

/// Space under each figure.
const FIGURE_GAP: f32 = 8.0;

/// Decimals of a load average.
const LOAD_DECIMALS: usize = 2;

const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const HOURS_PER_DAY: u64 = 24;

/// The panel, from what the server last said.
pub fn view<'a>(health: &HealthPane) -> Element<'a, Message> {
    let figures = figures(health.last.as_ref());
    let mut panel = column![].spacing(spacing::XS);
    for (label, (share, figure)) in [
        fl!("ui-health-cpu"),
        fl!("ui-health-memory"),
        fl!("ui-health-disk"),
    ]
    .into_iter()
    .zip(figures)
    {
        panel = panel
            .push(text(label).size(font_size::CAPTION).style(text::secondary))
            .push(
                progress_bar(0.0..=100.0, share)
                    .girth(14.0)
                    .style(styles::progress),
            )
            .push(figure_line(figure));
    }
    for (label, figure) in extra_figures(health.last.as_ref()) {
        panel = panel
            .push(text(label).size(font_size::CAPTION).style(text::secondary))
            .push(figure_line(figure));
    }
    container(panel)
        .width(PANEL_WIDTH)
        .height(Length::Fill)
        .padding(spacing::SM)
        .style(styles::panel)
        .into()
}

/// A figure, at the right under its label.
fn figure_line<'a>(figure: String) -> Element<'a, Message> {
    container(text(figure).size(font_size::CAPTION))
        .align_right(Length::Fill)
        .padding(iced::Padding::ZERO.bottom(FIGURE_GAP))
        .into()
}

/// The labels and figures of the uptime and the load, those the server said.
fn extra_figures(last: Option<&ServerHealth>) -> Vec<(String, String)> {
    let mut figures = Vec::new();
    let Some(health) = last else {
        return figures;
    };
    if let Some(uptime) = health.uptime {
        let minutes = uptime.as_secs() / SECONDS_PER_MINUTE;
        let hours = minutes / MINUTES_PER_HOUR;
        figures.push((
            fl!("ui-health-uptime"),
            fl!(
                "ui-health-uptime-value",
                days = (hours / HOURS_PER_DAY).to_string(),
                hours = (hours % HOURS_PER_DAY).to_string(),
                minutes = (minutes % MINUTES_PER_HOUR).to_string()
            ),
        ));
    }
    if let Some(load) = health.load {
        let [one, five, fifteen] = load.map(|load| crate::i18n::decimal(load, LOAD_DECIMALS));
        figures.push((
            fl!("ui-health-load"),
            fl!(
                "ui-health-load-value",
                one = one,
                five = five,
                fifteen = fifteen
            ),
        ));
    }
    figures
}

/// Each bar's share in percent and its figures: CPU, memory, disk.
fn figures(last: Option<&ServerHealth>) -> [(f32, String); 3] {
    match last {
        None => std::array::from_fn(|_| (0.0, fl!("ui-health-waiting"))),
        Some(health) if !health.supported => {
            std::array::from_fn(|_| (0.0, fl!("ui-health-unsupported")))
        }
        Some(health) => {
            let (total, used) = health.memory_mb;
            let memory_share = if total == 0 { 0.0 } else { share(used, total) };
            let (disk_total, disk_used, disk_percent) = &health.disk;
            [
                (
                    narrow(health.cpu_percent),
                    fl!(
                        "ui-health-cpu-value",
                        percent = crate::i18n::decimal(health.cpu_percent, 1)
                    ),
                ),
                (
                    memory_share,
                    fl!(
                        "ui-health-memory-value",
                        used = used.to_string(),
                        total = total.to_string()
                    ),
                ),
                (
                    f32::from(*disk_percent),
                    fl!(
                        "ui-health-disk-value",
                        used = disk_used.as_str(),
                        total = disk_total.as_str()
                    ),
                ),
            ]
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "a share in percent, 0 to 100, drawn as a bar"
)]
fn narrow(percent: f64) -> f32 {
    percent.clamp(0.0, 100.0) as f32
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a share in percent, drawn as a bar: three digits are plenty"
)]
fn share(used: u64, total: u64) -> f32 {
    narrow(used as f64 * 100.0 / total as f64)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use heimdall_app::server_health::read;

    use super::extra_figures;
    use crate::i18n::fl;

    #[test]
    fn uptime_and_load_are_written_only_when_the_server_said_them() {
        assert!(extra_figures(None).is_empty());
        let mut health = read("", "", "");
        assert!(extra_figures(Some(&health)).is_empty());
        health.uptime = Some(Duration::from_secs(2 * 86_400 + 3 * 3_600 + 4 * 60 + 59));
        health.load = Some([0.1, 1.25, 12.0]);
        assert_eq!(
            extra_figures(Some(&health)),
            [
                (
                    fl!("ui-health-uptime"),
                    fl!(
                        "ui-health-uptime-value",
                        days = "2",
                        hours = "3",
                        minutes = "4"
                    )
                ),
                (
                    fl!("ui-health-load"),
                    fl!(
                        "ui-health-load-value",
                        one = crate::i18n::decimal(0.1, 2),
                        five = crate::i18n::decimal(1.25, 2),
                        fifteen = crate::i18n::decimal(12.0, 2)
                    )
                ),
            ]
        );
    }
}
