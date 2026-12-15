use crate::{
    host_state::{HostState, HostStateError, RoleState},
    manifest::Role,
    status::GatewaySandbox,
};
use std::fmt;

#[derive(Debug, thiserror::Error)]
pub enum OccupancyError {
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error("invalid occupancy input: {message}")]
    Validation { message: String },
    #[error("create is blocked by {classification}")]
    CreateBlocked { classification: Occupancy },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, OccupancyError> {
    Err(OccupancyError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Occupancy {
    Absent,
    ManagedDefault,
    ManagedTest,
    Foreign,
    DuplicateName,
    DuplicateId,
    WrongRole,
}

impl Occupancy {
    pub(crate) fn managed(role: Role) -> Self {
        match role {
            Role::Default => Self::ManagedDefault,
            Role::Test => Self::ManagedTest,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Absent => "an absent role",
            Self::ManagedDefault => "managed/default",
            Self::ManagedTest => "managed/test",
            Self::Foreign => "a foreign sandbox",
            Self::DuplicateName => "a duplicate name",
            Self::DuplicateId => "a duplicate ID",
            Self::WrongRole => "a wrong-role state",
        }
    }
}

impl fmt::Display for Occupancy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePreflight {
    pub classification: Occupancy,
    pub selected_instance_id: Option<String>,
    pub create_allowed: bool,
}

pub fn check(
    role: Role,
    planned_name: &str,
    host_state: Option<&HostState>,
    sandboxes: &[GatewaySandbox],
) -> Result<CreatePreflight, OccupancyError> {
    validate_planned_name(planned_name)?;
    if let Some(host_state) = host_state {
        host_state.validate()?;
    }
    for sandbox in sandboxes {
        validate_gateway_name(&sandbox.name)?;
        validate_gateway_id(&sandbox.id)?;
    }

    let mut names = Vec::<&str>::new();
    let mut ids = Vec::<&str>::new();
    for sandbox in sandboxes {
        if names.contains(&sandbox.name.as_str()) {
            return blocked(Occupancy::DuplicateName);
        }
        names.push(sandbox.name.as_str());
        if ids.contains(&sandbox.id.as_str()) {
            return blocked(Occupancy::DuplicateId);
        }
        ids.push(sandbox.id.as_str());
    }

    let selected_role_state = host_state.and_then(|state| find_role_state(state, role));
    let other_role_state = host_state.and_then(|state| {
        state
            .roles
            .iter()
            .find(|role_state| role_state.role != role)
    });
    let planned_name_matches: Vec<&GatewaySandbox> = sandboxes
        .iter()
        .filter(|sandbox| sandbox.name == planned_name)
        .collect();
    let wrong_role = other_role_state.is_some_and(|role_state| {
        planned_name_matches
            .iter()
            .any(|sandbox| sandbox.id == role_state.instance_id)
    });

    if let Some(role_state) = selected_role_state {
        if planned_name_matches.is_empty() {
            return Ok(CreatePreflight {
                classification: Occupancy::managed(role),
                selected_instance_id: None,
                create_allowed: false,
            });
        }
        if wrong_role {
            return blocked(Occupancy::WrongRole);
        }
        if planned_name_matches.len() == 1 && planned_name_matches[0].id == role_state.instance_id {
            return Ok(CreatePreflight {
                classification: Occupancy::managed(role),
                selected_instance_id: Some(role_state.instance_id.clone()),
                create_allowed: false,
            });
        }

        return blocked(Occupancy::Foreign);
    }

    if wrong_role {
        return blocked(Occupancy::WrongRole);
    }

    if !planned_name_matches.is_empty() {
        return blocked(Occupancy::Foreign);
    }

    let classification = other_role_state
        .map(|role_state| Occupancy::managed(role_state.role))
        .unwrap_or(Occupancy::Absent);
    Ok(CreatePreflight {
        classification,
        selected_instance_id: None,
        create_allowed: true,
    })
}

pub fn ensure_create_allowed(
    role: Role,
    planned_name: &str,
    host_state: Option<&HostState>,
    sandboxes: &[GatewaySandbox],
) -> Result<(), OccupancyError> {
    let preflight = check(role, planned_name, host_state, sandboxes)?;
    if preflight.create_allowed {
        Ok(())
    } else {
        Err(OccupancyError::CreateBlocked {
            classification: preflight.classification,
        })
    }
}

fn find_role_state(state: &HostState, role: Role) -> Option<&RoleState> {
    state
        .roles
        .iter()
        .find(|role_state| role_state.role == role)
}

fn blocked(classification: Occupancy) -> Result<CreatePreflight, OccupancyError> {
    Ok(CreatePreflight {
        classification,
        selected_instance_id: None,
        create_allowed: false,
    })
}

fn validate_planned_name(value: &str) -> Result<(), OccupancyError> {
    if value.is_empty()
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.trim() != value
    {
        return invalid("planned physical name is invalid");
    }

    Ok(())
}

fn validate_gateway_name(value: &str) -> Result<(), OccupancyError> {
    validate_planned_name(value)
}

fn validate_gateway_id(value: &str) -> Result<(), OccupancyError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return invalid("gateway sandbox ID is invalid");
    }

    Ok(())
}
