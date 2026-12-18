//! Managed SSH client configuration for ods-managed sandboxes.
//!
//! OpenShell renders a correct `ssh_config` block for any name it is given,
//! without checking that the sandbox exists: `openshell sandbox ssh-config
//! <name>` templates the string blindly. The stable handle for a managed
//! target is therefore its immutable gateway physical name, and the human
//! handle is the mutable logical name. This module keeps the two apart: it
//! renders one `Host ods-<logical>` block per managed record by rewriting
//! only the `Host` line of the openshell-rendered physical-name block, and
//! maintains them all in one derived file, `~/.config/ods/ssh_config`.
//!
//! The file is fully managed: blocks are regenerated from host state, tagged
//! by managed ID with marker comments, sorted by logical name, and manual
//! edits are discarded. Records that fail to render keep their previous
//! block if there is one, otherwise they are skipped with a warning; alias
//! drift never points at a wrong instance. `~/.ssh/config` is never touched.
//! Wire the fragment up once, or use `ssh -F` per invocation, as preferred.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub const MANAGED_FILE_NAME: &str = "ssh_config";

const HEADER: &str = "# This file is managed by ods and regenerated from host state.\n\
# Do not edit: manual changes are discarded on the next refresh.\n\
# One-time setup, first line of ~/.ssh/config:  Include /absolute/path/to/.config/ods/ssh_config\n\
# (tilde in the Include path is unreliable; include order matters: first value obtained wins)\n\
# Or keep entire separation:  ssh -F ~/.config/ods/ssh_config <alias>\n";

const MARK_BEGIN: &str = "# >>> ods ssh ";
const MARK_END: &str = "# <<< ods ssh ";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedSshRecord {
    pub managed_id: String,
    pub logical_name: String,
    pub gateway_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshedBlock {
    pub logical_name: String,
    pub alias: String,
    pub warning: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshReport {
    pub path: PathBuf,
    pub blocks: Vec<RefreshedBlock>,
}

impl fmt::Display for RefreshReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "ods-managed ssh config")?;
        writeln!(formatter, "File: {}", self.path.display())?;
        writeln!(formatter, "Records: {}", self.blocks.len())?;
        for block in &self.blocks {
            match &block.warning {
                Some(warning) => writeln!(
                    formatter,
                    "- {} (alias {}): {warning}",
                    block.logical_name, block.alias
                )?,
                None => writeln!(
                    formatter,
                    "- {} (alias {})",
                    block.logical_name, block.alias
                )?,
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshConfigError {
    Retag {
        message: String,
    },
    Io {
        message: String,
    },
    Render {
        gateway_name: String,
        message: String,
    },
    HostLine {
        gateway_name: String,
        host_lines: usize,
    },
}

impl fmt::Display for SshConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retag { message } => write!(formatter, "{message}"),
            Self::Io { message } => write!(formatter, "{message}"),
            Self::Render {
                gateway_name,
                message,
            } => write!(formatter, "cannot render ssh config for '{gateway_name}': {message}"),
            Self::HostLine {
                gateway_name,
                host_lines,
            } => write!(
                formatter,
                "openshell rendered {host_lines} Host lines for '{gateway_name}'; expected exactly one"
            ),
        }
    }
}

impl std::error::Error for SshConfigError {}

pub fn managed_file_path(home: &Path) -> PathBuf {
    home.join(".config").join("ods").join(MANAGED_FILE_NAME)
}

pub fn alias_for(logical_name: &str) -> Option<String> {
    let alias = format!("ods-{logical_name}");
    let valid = alias.len() <= 255
        && alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
    valid.then_some(alias)
}

pub fn rewrite_host_line(
    gateway_name: &str,
    rendered: &str,
    alias: &str,
) -> Result<String, SshConfigError> {
    let host_lines = rendered
        .lines()
        .filter(|line| line.starts_with("Host "))
        .count();
    if host_lines != 1 {
        return Err(SshConfigError::HostLine {
            gateway_name: gateway_name.to_string(),
            host_lines,
        });
    }
    let mut body = String::with_capacity(rendered.len() + 32);
    for line in rendered.lines() {
        if line.starts_with("Host ") {
            body.push_str("Host ");
            body.push_str(alias);
            body.push('\n');
        } else {
            body.push_str(line);
            body.push('\n');
        }
    }
    Ok(body)
}

fn marked_block(managed_id: &str, body: &str) -> String {
    let mut block = String::new();
    block.push_str(MARK_BEGIN);
    block.push_str(managed_id);
    block.push('\n');
    block.push_str(body);
    if !body.ends_with('\n') {
        block.push('\n');
    }
    block.push_str(MARK_END);
    block.push_str(managed_id);
    block.push('\n');
    block
}

pub fn parse_marked_blocks(existing: &str) -> BTreeMap<String, String> {
    let mut blocks = BTreeMap::new();
    let mut current_id: Option<String> = None;
    let mut current_lines: Vec<String> = Vec::new();
    for line in existing.lines() {
        if let Some(id) = line.strip_prefix(MARK_BEGIN) {
            if current_id.is_none() && !id.is_empty() && !id.contains(char::is_whitespace) {
                current_id = Some(id.to_string());
                current_lines = vec![line.to_string()];
                continue;
            }
        } else if let Some(id) = line.strip_prefix(MARK_END) {
            if current_id.as_deref() == Some(id) {
                current_lines.push(line.to_string());
                blocks.insert(id.to_string(), format!("{}\n", current_lines.join("\n")));
                current_id = None;
                current_lines.clear();
                continue;
            }
        }
        if current_id.is_some() {
            current_lines.push(line.to_string());
        }
    }
    blocks
}

/// Retag the managed-ID markers in an existing fragment from one managed ID
/// series to another (the host migration's `t1_` -> `sbx_` rewrite).
///
/// Every byte is preserved except the managed ID on a marker line, which is
/// rewritten through `mapping`; alias (`Host`) lines and manual content are
/// never touched. Every marker in the fragment must appear in `mapping`;
/// anything else fails closed so a stale or foreign marker can never be
/// silently rewritten.
pub(crate) fn retag_managed_ids(
    contents: &str,
    mapping: &BTreeMap<String, String>,
) -> Result<String, SshConfigError> {
    for new_id in mapping.values() {
        if !new_id.starts_with("sbx_") {
            return Err(SshConfigError::Retag {
                message: format!("mapped managed ID '{new_id}' must use the sbx_ prefix"),
            });
        }
    }

    let mut output = String::with_capacity(contents.len() + 8 * mapping.len());
    for chunk in contents.split_inclusive('\n') {
        let (body, newline) = match chunk.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (chunk, ""),
        };
        let mut replaced = None;
        for marker in [MARK_BEGIN, MARK_END] {
            if let Some(id) = body.strip_prefix(marker) {
                let Some(new_id) = mapping.get(id) else {
                    return Err(SshConfigError::Retag {
                        message: format!(
                            "the managed SSH fragment references marker '{id}', which no migrating record owns; repair the fragment and rerun the migration"
                        ),
                    });
                };
                replaced = Some(format!("{marker}{new_id}{newline}"));
                break;
            }
        }
        match replaced {
            Some(line) => output.push_str(&line),
            None => output.push_str(chunk),
        }
    }
    Ok(output)
}

pub fn regenerate_fragment(blocks: &[String]) -> String {
    let mut output = String::from(HEADER);
    for block in blocks {
        output.push('\n');
        output.push_str(block);
    }
    output
}

pub fn refresh_fragment(
    home: &Path,
    records: &[ManagedSshRecord],
    render: &mut dyn FnMut(&str) -> Result<String, String>,
) -> Result<RefreshReport, SshConfigError> {
    let path = managed_file_path(home);
    let existing = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(SshConfigError::Io {
                message: format!("cannot read {}: {error}", path.display()),
            })
        }
    };
    let previous = parse_marked_blocks(&existing);

    let mut records = records.to_vec();
    records.sort_by(|left, right| left.logical_name.cmp(&right.logical_name));

    let mut blocks = Vec::new();
    let mut refreshed = Vec::new();
    for record in &records {
        let Some(alias) = alias_for(&record.logical_name) else {
            refreshed.push(RefreshedBlock {
                logical_name: record.logical_name.clone(),
                alias: String::new(),
                warning: Some(
                    "logical name is not safe for an ssh Host alias; block skipped".to_string(),
                ),
            });
            continue;
        };
        match render(&record.gateway_name) {
            Ok(rendered) => match rewrite_host_line(&record.gateway_name, &rendered, &alias) {
                Ok(body) => {
                    blocks.push(marked_block(&record.managed_id, &body));
                    refreshed.push(RefreshedBlock {
                        logical_name: record.logical_name.clone(),
                        alias,
                        warning: None,
                    });
                }
                Err(error) => {
                    let message = error.to_string();
                    if let Some(previous) = previous.get(&record.managed_id) {
                        blocks.push(previous.clone());
                        refreshed.push(RefreshedBlock {
                            logical_name: record.logical_name.clone(),
                            alias,
                            warning: Some(format!("{message}; kept the previous block")),
                        });
                    } else {
                        refreshed.push(RefreshedBlock {
                            logical_name: record.logical_name.clone(),
                            alias,
                            warning: Some(format!("{message}; no previous block kept")),
                        });
                    }
                }
            },
            Err(message) => {
                if let Some(previous) = previous.get(&record.managed_id) {
                    blocks.push(previous.clone());
                    refreshed.push(RefreshedBlock {
                        logical_name: record.logical_name.clone(),
                        alias,
                        warning: Some(format!(
                            "openshell failed to render '{gateway}': {message}; kept the previous block",
                            gateway = record.gateway_name
                        )),
                    });
                } else {
                    refreshed.push(RefreshedBlock {
                        logical_name: record.logical_name.clone(),
                        alias,
                        warning: Some(format!(
                            "openshell failed to render '{gateway}': {message}; no previous block kept",
                            gateway = record.gateway_name
                        )),
                    });
                }
            }
        }
    }

    let rendered_fragment = regenerate_fragment(&blocks);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| SshConfigError::Io {
            message: format!("cannot create {}: {error}", parent.display()),
        })?;
    }
    fs::write(&path, rendered_fragment).map_err(|error| SshConfigError::Io {
        message: format!("cannot write {}: {error}", path.display()),
    })?;

    Ok(RefreshReport {
        path,
        blocks: refreshed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RENDERED: &str = "Host openshell-ods-foo-7f3a.default\n    User sandbox\n    ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --gateway-name openshell --name ods-foo-7f3a --workspace default --known-hosts /tmp/kh\n";

    fn record(id: &str, name: &str, gateway: &str) -> ManagedSshRecord {
        ManagedSshRecord {
            managed_id: id.to_string(),
            logical_name: name.to_string(),
            gateway_name: gateway.to_string(),
        }
    }

    #[test]
    fn alias_uses_ods_prefix_and_rejects_unsafe_names() {
        assert_eq!(alias_for("tier1-test").as_deref(), Some("ods-tier1-test"));
        assert_eq!(alias_for("foo_bar.1").as_deref(), Some("ods-foo_bar.1"));
        assert_eq!(alias_for("bad name"), None);
        assert_eq!(alias_for("bad/name"), None);
        assert_eq!(alias_for("bad\\name"), None);
    }

    #[test]
    fn rewrite_host_line_replaces_only_the_host_line() {
        let rewritten = rewrite_host_line("ods-foo-7f3a", RENDERED, "ods-foo").expect("rewrite");
        assert!(rewritten.contains("Host ods-foo\n"));
        assert!(!rewritten.contains("openshell-ods-foo-7f3a.default\n    User"));
        assert_eq!(
            rewritten.matches("Host ").count(),
            1,
            "exactly one Host line: {rewritten}"
        );
        assert!(rewritten.contains("--name ods-foo-7f3a"));
    }

    #[test]
    fn rewrite_host_line_fails_on_missing_or_multiple_host_lines() {
        assert!(rewrite_host_line("gw", "User sandbox\n", "ods-x").is_err());
        assert!(rewrite_host_line("gw", "Host a\nHost b\n", "ods-x").is_err());
    }

    #[test]
    fn regenerate_drops_vanished_records_and_keeps_order() {
        let first = record("t1_aaa", "alpha", "gw-alpha");
        let mut render = |_gateway: &str| Ok(RENDERED.to_string());
        let home = tempfile::tempdir().expect("home");
        let report = refresh_fragment(home.path(), &[first], &mut render).expect("refresh");
        assert_eq!(report.blocks.len(), 1);
        let first = fs::read_to_string(managed_file_path(home.path())).expect("read");
        assert!(first.contains("# >>> ods ssh t1_aaa"));
        assert!(first.contains("Host ods-alpha"));

        let second_record = record("t1_bbb", "beta", "gw-beta");
        let report = refresh_fragment(home.path(), &[second_record], &mut render).expect("refresh");
        assert_eq!(report.blocks.len(), 1);
        let second = fs::read_to_string(managed_file_path(home.path())).expect("read");
        assert!(!second.contains("t1_aaa"), "vanished record dropped");
        assert!(second.contains("# >>> ods ssh t1_bbb"));
    }

    #[test]
    fn render_failure_keeps_previous_block() {
        let record = record("t1_aaa", "alpha", "gw-alpha");
        let home = tempfile::tempdir().expect("home");
        let mut ok = |_gateway: &str| Ok(RENDERED.to_string());
        refresh_fragment(home.path(), &[record.clone()], &mut ok).expect("initial refresh");
        let mut failing = |_gateway: &str| Err("gateway refused".to_string());
        let report = refresh_fragment(home.path(), &[record], &mut failing).expect("refresh");
        assert!(report.blocks[0].warning.is_some());
        let contents = fs::read_to_string(managed_file_path(home.path())).expect("read");
        assert!(contents.contains("Host ods-alpha"), "previous block kept");
    }

    #[test]
    fn records_are_sorted_by_logical_name() {
        let records = vec![
            record("t1_bbb", "beta", "gw-beta"),
            record("t1_aaa", "alpha", "gw-alpha"),
        ];
        let home = tempfile::tempdir().expect("home");
        let mut render = |_gateway: &str| Ok(RENDERED.to_string());
        refresh_fragment(home.path(), &records, &mut render).expect("refresh");
        let contents = fs::read_to_string(managed_file_path(home.path())).expect("read");
        let alpha = contents.find("# >>> ods ssh t1_aaa").expect("alpha block");
        let beta = contents.find("# >>> ods ssh t1_bbb").expect("beta block");
        assert!(alpha < beta);
    }

    #[test]
    fn parse_marked_blocks_round_trips() {
        let blocks = "# >>> ods ssh t1_aaa\nHost ods-alpha\n# <<< ods ssh t1_aaa\n";
        let parsed = parse_marked_blocks(&format!("garbage\n{blocks}trailing\n"));
        assert_eq!(parsed.get("t1_aaa").map(String::as_str), Some(blocks));
    }
}
