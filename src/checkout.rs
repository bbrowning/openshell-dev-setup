use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, thiserror::Error)]
pub enum CheckoutError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid checkout: {message}")]
    Validation { message: String },
    #[error("git failed: {message}")]
    Git { message: String },
}

impl CheckoutError {
    fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
        }
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, CheckoutError> {
    Err(CheckoutError::Validation {
        message: message.into(),
    })
}

pub(crate) fn checkout_root(
    checkout: &Path,
    path: Option<&str>,
    label: &str,
) -> Result<PathBuf, CheckoutError> {
    if path.is_none() {
        return Ok(checkout.to_path_buf());
    }
    let relative = path.expect("checked above");
    validate_relative_path(relative, label)?;
    let mut current = checkout.to_path_buf();
    for component in relative.split('/') {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            return invalid(format!("{label} traverses a symlink"));
        }
    }
    if !current.is_dir() {
        return invalid(format!("{label} is not a directory"));
    }
    Ok(current)
}

pub(crate) fn copy_checkout(
    source: &Path,
    destination: &Path,
    label: &str,
) -> Result<(), CheckoutError> {
    fs::create_dir(destination)?;
    fs::set_permissions(destination, PermissionsExt::from_mode(0o700))?;
    copy_checkout_directory(source, destination, true, label)
}

fn copy_checkout_directory(
    source: &Path,
    destination: &Path,
    is_root: bool,
    label: &str,
) -> Result<(), CheckoutError> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if is_root && name == ".git" {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return invalid(format!(
                "{label} contains a symlink: {}",
                entry.path().display()
            ));
        }

        let destination_path = destination.join(&name);
        if metadata.is_dir() {
            fs::create_dir(&destination_path)?;
            fs::set_permissions(&destination_path, PermissionsExt::from_mode(0o700))?;
            copy_checkout_directory(&entry.path(), &destination_path, false, label)?;
        } else if metadata.is_file() {
            fs::copy(entry.path(), &destination_path)?;
            let mode = metadata.permissions().mode() & 0o777;
            fs::set_permissions(&destination_path, PermissionsExt::from_mode(mode))?;
        } else {
            return invalid(format!(
                "{label} contains a non-regular file: {}",
                entry.path().display()
            ));
        }
    }

    Ok(())
}

pub(crate) fn run_git(args: &[&str]) -> Result<String, CheckoutError> {
    let output = Command::new("git").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(CheckoutError::Git {
            message: if stderr.is_empty() {
                format!(
                    "git {} exited with status {}",
                    args.join(" "),
                    output.status
                )
            } else {
                stderr
            },
        });
    }

    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_string())
        .map_err(|error| CheckoutError::Git {
            message: format!("git returned non-UTF-8 output: {error}"),
        })
}

pub(crate) fn validate_https_source(source: &str) -> Result<(), CheckoutError> {
    let remainder = source
        .strip_prefix("https://")
        .ok_or_else(|| CheckoutError::validation("Git source must use HTTPS"))?;
    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\')
    {
        return invalid("Git source must include a host and must not contain credentials");
    }

    let host_end = if let Some(bracket_end) = authority
        .strip_prefix('[')
        .and_then(|_| authority.find(']'))
    {
        bracket_end + 1
    } else {
        authority.rfind(':').unwrap_or(authority.len())
    };
    let (host, port) = authority.split_at(host_end);
    if host.is_empty()
        || (!host.starts_with('[') && host.contains('/'))
        || (host.starts_with('[') && (!host.ends_with(']') || host.len() < 3))
    {
        return invalid("Git source has an invalid host");
    }
    if let Some(port) = port.strip_prefix(':') {
        if port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return invalid("Git source has an invalid port");
        }
    }

    let path_and_more = &remainder[authority_end..];
    if !path_and_more.starts_with('/')
        || path_and_more == "/"
        || path_and_more.contains('?')
        || path_and_more.contains('#')
        || path_and_more
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\')
    {
        return invalid("Git source has an invalid repository path");
    }

    Ok(())
}

pub(crate) fn validate_git_ref(value: &str) -> Result<(), CheckoutError> {
    if value.is_empty()
        || value.len() > 255
        || value.starts_with('-')
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\t')
        || value.contains("..")
        || value.contains('\\')
        || value.contains('~')
        || value.contains('^')
        || value.contains(':')
        || value.contains('?')
        || value.contains('*')
        || value.contains('[')
    {
        return invalid("Git ref must be a 1-255 character tag or branch name");
    }

    Ok(())
}

pub(crate) fn validate_commit(value: &str) -> Result<(), CheckoutError> {
    if (value.len() != 40 && value.len() != 64)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
    {
        return invalid("Git commit must be a lowercase hexadecimal object ID");
    }

    Ok(())
}

pub(crate) fn validate_alias(value: &str, label: &str) -> Result<(), CheckoutError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return invalid(format!("{label} must be 1-128 lowercase name characters"));
    }

    Ok(())
}

pub(crate) fn validate_relative_path(value: &str, label: &str) -> Result<(), CheckoutError> {
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('/')
        || value
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return invalid(format!("{label} must be a safe relative directory path"));
    }

    Ok(())
}

pub(crate) fn ensure_directory_mode(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<(), CheckoutError> {
    let created_directly = !path.exists();
    fs::create_dir_all(path)?;
    if created_directly {
        fs::set_permissions(path, PermissionsExt::from_mode(mode))?;
    }
    require_directory_mode(path, mode, label)
}

pub(crate) fn require_directory_mode(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<(), CheckoutError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid(format!("{label} must be a directory, not a symlink"));
    }
    if metadata.permissions().mode() & 0o777 != mode {
        return invalid(format!("{label} must use mode 0{mode:o}"));
    }

    Ok(())
}

pub(crate) fn require_regular_file_mode(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<(), CheckoutError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid(format!("{label} must be a regular file, not a symlink"));
    }
    if metadata.permissions().mode() & 0o777 != mode {
        return invalid(format!("{label} must use mode 0{mode:o}"));
    }

    Ok(())
}
