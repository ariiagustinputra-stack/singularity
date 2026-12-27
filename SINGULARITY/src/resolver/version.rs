use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreId {
    Numeric(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreId::Numeric(a), PreId::Numeric(b)) => a.cmp(b),
            (PreId::Alpha(a), PreId::Alpha(b)) => a.cmp(b),
            (PreId::Numeric(_), PreId::Alpha(_)) => Ordering::Less,
            (PreId::Alpha(_), PreId::Numeric(_)) => Ordering::Greater,
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic numeric version (Slice 1 subset: `major[.minor[.patch]][-prerelease]`).
/// Missing minor or patch normalize to 0 (documented in docs/POLICY.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<Vec<PreId>>,
}

impl ParsedVersion {
    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }

    pub fn is_stable(&self) -> bool {
        self.prerelease.is_none()
    }

    /// Parses a version string strictly.
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(VersionError::Invalid("version string is empty".to_string()));
        }
        // Reject build metadata `+...` or PEP 440 epochs `!` explicitly as unsupported.
        if trimmed.contains('+') {
            return Err(VersionError::Unsupported(
                "build metadata ('+') is not supported in Slice 1".to_string(),
            ));
        }
        if trimmed.contains('!') {
            return Err(VersionError::Unsupported(
                "PEP 440 epochs ('!') are not supported in Slice 1".to_string(),
            ));
        }
        if trimmed.starts_with('v') || trimmed.starts_with('V') {
            return Err(VersionError::Invalid(
                "leading 'v' prefix is not permitted; use numeric version".to_string(),
            ));
        }

        let (core, pre_str) = match trimmed.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (trimmed, None),
        };

        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            if parts.len() > 3 {
                return Err(VersionError::Unsupported(
                    "versions with more than 3 numeric components are not supported in Slice 1"
                        .to_string(),
                ));
            }
            return Err(VersionError::Invalid(format!(
                "invalid version format '{trimmed}'"
            )));
        }

        let parse_num = |s: &str| -> Result<u64, VersionError> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(VersionError::Invalid(format!(
                    "non-numeric version component '{s}'"
                )));
            }
            if s.len() > 1 && s.starts_with('0') {
                return Err(VersionError::Invalid(format!(
                    "leading zero in version component '{s}' is not permitted"
                )));
            }
            s.parse::<u64>()
                .map_err(|_| VersionError::Invalid(format!("version number overflow in '{s}'")))
        };

        let major = parse_num(parts[0])?;
        let minor = if parts.len() >= 2 {
            parse_num(parts[1])?
        } else {
            0
        };
        let patch = if parts.len() >= 3 {
            parse_num(parts[2])?
        } else {
            0
        };

        let prerelease = match pre_str {
            None => None,
            Some(ps) => {
                if ps.is_empty() {
                    return Err(VersionError::Invalid(
                        "empty prerelease identifier after '-'".to_string(),
                    ));
                }
                let mut ids = Vec::new();
                for seg in ps.split('.') {
                    if seg.is_empty() {
                        return Err(VersionError::Invalid(
                            "empty segment in prerelease identifier".to_string(),
                        ));
                    }
                    if !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return Err(VersionError::Invalid(format!(
                            "invalid character in prerelease identifier '{seg}'"
                        )));
                    }
                    if seg.bytes().all(|b| b.is_ascii_digit()) {
                        let n = seg.parse::<u64>().map_err(|_| {
                            VersionError::Invalid(format!("prerelease number overflow '{seg}'"))
                        })?;
                        ids.push(PreId::Numeric(n));
                    } else {
                        ids.push(PreId::Alpha(seg.to_string()));
                    }
                }
                Some(ids)
            }
        };

        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                // Stable release ranks above any prerelease of the same numeric core.
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ParsedVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.prerelease {
            f.write_str("-")?;
            for (i, id) in pre.iter().enumerate() {
                if i > 0 {
                    f.write_str(".")?;
                }
                match id {
                    PreId::Numeric(n) => write!(f, "{n}")?,
                    PreId::Alpha(s) => f.write_str(s)?,
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionClause {
    pub op: VersionOp,
    pub version: ParsedVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionConstraint {
    pub clauses: Vec<VersionClause>,
    pub allow_prerelease: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionError {
    Invalid(String),
    Unsupported(String),
    Conflict(String),
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VersionError::Invalid(m) => write!(f, "INVALID_CONSTRAINT: {m}"),
            VersionError::Unsupported(m) => write!(f, "UNSUPPORTED_CONSTRAINT: {m}"),
            VersionError::Conflict(m) => write!(f, "CONSTRAINT_CONFLICT: {m}"),
        }
    }
}

impl std::error::Error for VersionError {}

impl VersionConstraint {
    /// Parses a comma-separated AND version constraint using operators `=`, `>`, `>=`, `<`, `<=`.
    /// Rejects unsupported operators (`^`, `~`, `==`, `!=`, `||`, `*`, `~=`) explicitly.
    pub fn parse(raw: &str) -> Result<Self, VersionError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(VersionError::Invalid(
                "version constraint must not be empty".to_string(),
            ));
        }
        if trimmed.contains("||") || trimmed.contains('|') {
            return Err(VersionError::Unsupported(
                "OR version expressions ('||') are not supported in Slice 1".to_string(),
            ));
        }

        let mut clauses = Vec::new();
        let mut allow_prerelease = false;

        for part in trimmed.split(',') {
            let clause_str = part.trim();
            if clause_str.is_empty() {
                return Err(VersionError::Invalid(
                    "empty clause in version constraint".to_string(),
                ));
            }
            if clause_str.contains('*') || clause_str.contains('x') || clause_str.contains('X') {
                return Err(VersionError::Unsupported(
                    "wildcard version ranges are not supported in Slice 1".to_string(),
                ));
            }

            let (op, rest) = if let Some(r) = clause_str.strip_prefix(">=") {
                (VersionOp::Gte, r)
            } else if let Some(r) = clause_str.strip_prefix("<=") {
                (VersionOp::Lte, r)
            } else if let Some(r) = clause_str.strip_prefix("==") {
                return Err(VersionError::Unsupported(
                    "operator '==' is not supported in Slice 1; use '='".to_string(),
                ));
            } else if let Some(r) = clause_str.strip_prefix("!=") {
                return Err(VersionError::Unsupported(
                    "operator '!=' is not supported in Slice 1".to_string(),
                ));
            } else if let Some(r) = clause_str.strip_prefix("~=") {
                return Err(VersionError::Unsupported(
                    "operator '~=' is not supported in Slice 1".to_string(),
                ));
            } else if let Some(r) = clause_str.strip_prefix('~') {
                let _ = r;
                return Err(VersionError::Unsupported(
                    "tilde operator '~' is not supported in Slice 1".to_string(),
                ));
            } else if let Some(r) = clause_str.strip_prefix('^') {
                let _ = r;
                return Err(VersionError::Unsupported(
                    "caret operator '^' is not supported in Slice 1".to_string(),
                ));
            } else if let Some(r) = clause_str.strip_prefix('>') {
                (VersionOp::Gt, r)
            } else if let Some(r) = clause_str.strip_prefix('<') {
                (VersionOp::Lt, r)
            } else if let Some(r) = clause_str.strip_prefix('=') {
                (VersionOp::Eq, r)
            } else {
                return Err(VersionError::Invalid(format!(
                    "missing comparison operator in '{clause_str}'"
                )));
            };

            let version = ParsedVersion::parse(rest)?;
            if version.is_prerelease() {
                allow_prerelease = true;
            }
            clauses.push(VersionClause { op, version });
        }

        let constraint = Self {
            clauses,
            allow_prerelease,
        };
        constraint.check_satisfiable()?;
        Ok(constraint)
    }

    /// Detects logically contradictory constraints deterministically.
    fn check_satisfiable(&self) -> Result<(), VersionError> {
        let mut exact: Option<&ParsedVersion> = None;
        let mut lower: Option<(&ParsedVersion, bool)> = None; // (ver, inclusive)
        let mut upper: Option<(&ParsedVersion, bool)> = None;

        for clause in &self.clauses {
            match clause.op {
                VersionOp::Eq => {
                    if let Some(prev) = exact {
                        if prev != &clause.version {
                            return Err(VersionError::Conflict(format!(
                                "contradictory exact version constraints: ={prev} and ={}",
                                clause.version
                            )));
                        }
                    } else {
                        exact = Some(&clause.version);
                    }
                }
                VersionOp::Gte => {
                    lower = match lower {
                        None => Some((&clause.version, true)),
                        Some((v, inc)) => match clause.version.cmp(v) {
                            Ordering::Greater => Some((&clause.version, true)),
                            Ordering::Equal => Some((v, inc)),
                            Ordering::Less => Some((v, inc)),
                        },
                    };
                }
                VersionOp::Gt => {
                    lower = match lower {
                        None => Some((&clause.version, false)),
                        Some((v, _)) if clause.version >= *v => Some((&clause.version, false)),
                        Some(existing) => Some(existing),
                    };
                }
                VersionOp::Lte => {
                    upper = match upper {
                        None => Some((&clause.version, true)),
                        Some((v, inc)) => match clause.version.cmp(v) {
                            Ordering::Less => Some((&clause.version, true)),
                            Ordering::Equal => Some((v, inc)),
                            Ordering::Greater => Some((v, inc)),
                        },
                    };
                }
                VersionOp::Lt => {
                    upper = match upper {
                        None => Some((&clause.version, false)),
                        Some((v, _)) if clause.version <= *v => Some((&clause.version, false)),
                        Some(existing) => Some(existing),
                    };
                }
            }
        }

        if let Some(eq_v) = exact {
            if let Some((lv, l_inc)) = lower {
                let ok = if l_inc { eq_v >= lv } else { eq_v > lv };
                if !ok {
                    return Err(VersionError::Conflict(format!(
                        "exact version ={eq_v} violates lower bound"
                    )));
                }
            }
            if let Some((uv, u_inc)) = upper {
                let ok = if u_inc { eq_v <= uv } else { eq_v < uv };
                if !ok {
                    return Err(VersionError::Conflict(format!(
                        "exact version ={eq_v} violates upper bound"
                    )));
                }
            }
        } else if let (Some((lv, l_inc)), Some((uv, u_inc))) = (lower, upper) {
            match lv.cmp(uv) {
                Ordering::Greater => {
                    return Err(VersionError::Conflict(format!(
                        "lower bound {lv} exceeds upper bound {uv}"
                    )));
                }
                Ordering::Equal if !(l_inc && u_inc) => {
                    return Err(VersionError::Conflict(format!(
                        "empty version interval at {lv}"
                    )));
                }
                _ => {}
            }
        }

        Ok(())
    }

    pub fn matches(&self, candidate: &ParsedVersion) -> bool {
        if candidate.is_prerelease() && !self.allow_prerelease {
            return false;
        }
        for clause in &self.clauses {
            let ok = match clause.op {
                VersionOp::Eq => candidate == &clause.version,
                VersionOp::Gt => candidate > &clause.version,
                VersionOp::Gte => candidate >= &clause.version,
                VersionOp::Lt => candidate < &clause.version,
                VersionOp::Lte => candidate <= &clause.version,
            };
            if !ok {
                return false;
            }
        }
        true
    }
}
