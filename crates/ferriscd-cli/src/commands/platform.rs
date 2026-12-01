// Copyright 2026 FerrisCD Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `ferriscd project list` and `ferriscd cluster list`.
//!
//! Both are read-only views of what the server already filters per caller: a project the
//! token has no grant on is absent, and a cluster is just a name — so neither command needs any
//! authorization logic of its own.

use anyhow::Result;
use clap::{Args, Subcommand};

use ferriscd_server::api::ProjectSyncWindowView;

use crate::client::Client;
use crate::commands::app::{ConnectionArgs, EXIT_OK};
use crate::output::{OutputFormat, Table, emit, render_json, render_yaml};

/// `ferriscd project <subcommand>`.
#[derive(Debug, Args)]
pub struct ProjectArgs {
    /// Connection overrides (`--server-url`, `--token`).
    #[command(flatten)]
    pub connection: ConnectionArgs,

    /// The action.
    #[command(subcommand)]
    pub command: ProjectCommand,
}

/// The `ferriscd project` actions.
#[derive(Debug, Subcommand)]
pub enum ProjectCommand {
    /// List the `AppProject`s you may see.
    List(ListArgs),
}

/// `ferriscd project list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Output format.
    #[arg(long = "output", short = 'o', value_enum, default_value_t = OutputFormat::Table)]
    pub output: OutputFormat,
}

/// `ferriscd cluster <subcommand>`.
#[derive(Debug, Args)]
pub struct ClusterArgs {
    /// Connection overrides (`--server-url`, `--token`).
    #[command(flatten)]
    pub connection: ConnectionArgs,

    /// The action.
    #[command(subcommand)]
    pub command: ClusterCommand,
}

/// The `ferriscd cluster` actions.
#[derive(Debug, Subcommand)]
pub enum ClusterCommand {
    /// List the clusters the control plane can address.
    List(ListArgs),
}

/// Executes `ferriscd project …`.
///
/// # Errors
///
/// Any client or serialization failure.
pub async fn run_project(args: ProjectArgs) -> Result<u8> {
    // The stored credential is read on the blocking pool, not on an executor thread.
    let client = Client::connect_async(
        args.connection.server_url.as_deref(),
        args.connection.token.as_deref(),
    )
    .await?;
    match args.command {
        ProjectCommand::List(list) => list_projects(&client, list).await,
    }
}

/// Executes `ferriscd cluster …`.
///
/// # Errors
///
/// Any client or serialization failure.
pub async fn run_cluster(args: ClusterArgs) -> Result<u8> {
    // The stored credential is read on the blocking pool, not on an executor thread.
    let client = Client::connect_async(
        args.connection.server_url.as_deref(),
        args.connection.token.as_deref(),
    )
    .await?;
    match args.command {
        ClusterCommand::List(list) => list_clusters(&client, list).await,
    }
}

async fn list_projects(client: &Client, args: ListArgs) -> Result<u8> {
    let projects = client.list_projects().await?;
    match args.output {
        OutputFormat::Json => emit(&render_json(&projects)?),
        OutputFormat::Yaml => emit(&render_yaml(&projects)?),
        OutputFormat::Table => {
            let mut table = Table::new([
                "NAME",
                "DESCRIPTION",
                "DESTINATIONS",
                "SOURCE REPOS",
                "SYNC WINDOWS",
            ]);
            for project in &projects.items {
                table.push([
                    project.name.clone(),
                    project
                        .description
                        .clone()
                        .unwrap_or_else(|| "<none>".to_owned()),
                    if project.destinations.is_empty() {
                        "<none>".to_owned()
                    } else {
                        project.destinations.join(", ")
                    },
                    if project.source_repos.is_empty() {
                        "<none>".to_owned()
                    } else {
                        project.source_repos.join(", ")
                    },
                    // Deployment-governance windows, with the state each one is in *now*
                    // (`GET /api/v1/projects` evaluates them server-side, so the table and the
                    // controller's gate cannot disagree).
                    sync_windows_cell(&project.sync_windows),
                ]);
            }
            if table.is_empty() {
                table.push(["<no projects>", "", "", "", ""]);
            }
            emit(&table.render());
        }
    }
    Ok(EXIT_OK)
}

/// One table cell summarising a project's `spec.syncWindows`.
///
/// A window is a *time* policy, so the cell says what it does **and** what it is doing right now:
/// `<kind> <schedule> <timeZone> active until <ts>` / `next <ts>`. An unparseable entry is reported
/// as `invalid` — never hidden, because the project is deny-all while it is broken.
pub(crate) fn sync_windows_cell(windows: &[ProjectSyncWindowView]) -> String {
    if windows.is_empty() {
        return "<none>".to_owned();
    }
    windows
        .iter()
        .map(|window| {
            if let Some(error) = &window.error {
                return format!(
                    "{} {} invalid ({error})",
                    window.kind,
                    window.schedule.trim()
                );
            }
            let state = if window.active {
                match &window.ends_at {
                    Some(ends_at) => format!("active until {ends_at}"),
                    None => "active".to_owned(),
                }
            } else {
                match &window.next_start {
                    Some(next) => format!("next {next}"),
                    None => "never".to_owned(),
                }
            };
            let manual = if window.manual_sync {
                ", manual sync allowed"
            } else {
                ""
            };
            format!(
                "{} {} {} {state}{manual}",
                window.kind,
                window.schedule.trim(),
                window.time_zone
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

async fn list_clusters(client: &Client, args: ListArgs) -> Result<u8> {
    let clusters = client.list_clusters().await?;
    match args.output {
        OutputFormat::Json => emit(&render_json(&clusters)?),
        OutputFormat::Yaml => emit(&render_yaml(&clusters)?),
        OutputFormat::Table => {
            let mut table = Table::new(["NAME", "IN CLUSTER"]);
            for cluster in &clusters.items {
                table.push([
                    cluster.name.clone(),
                    if cluster.in_cluster { "yes" } else { "no" }.to_owned(),
                ]);
            }
            if table.is_empty() {
                table.push(["<no clusters>", ""]);
            }
            emit(&table.render());
        }
    }
    Ok(EXIT_OK)
}
