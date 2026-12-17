//! Role hierarchy: a higher role implies the roles below it.
//!
//! A [`RoleHierarchy`] is built from relations such as `ADMIN > STAFF > USER`
//! and answers which roles a user reaches from the roles it was granted. With
//! that hierarchy a user granted `ADMIN` passes `hasRole('USER')`, while a
//! user granted `USER` still fails `hasRole('ADMIN')`: reach only goes down.
//!
//! Configure it once on the security middleware. Every role check then
//! honours it: `hasRole` / `hasAnyRole` in expressions, `#[secured]`,
//! `#[roles_allowed]`, `#[pre_authorize]`, the URL rules of
//! [`RequestMatcherAuthorizer`](super::RequestMatcherAuthorizer), the
//! WebSocket role checks and [`SecurityContext`](super::SecurityContext).
//!
//! # Usage
//!
//! ```ignore
//! use actix_security::http::security::{RoleHierarchy, middleware::SecurityTransform};
//!
//! let hierarchy = RoleHierarchy::from_hierarchy(
//!     "ADMIN > STAFF > USER
//!      STAFF > GUEST",
//! )
//! .expect("valid role hierarchy");
//!
//! // Or with the builder:
//! let hierarchy = RoleHierarchy::builder()
//!     .role("ADMIN").implies(&["STAFF"])
//!     .role("STAFF").implies(&["USER", "GUEST"])
//!     .build()
//!     .expect("valid role hierarchy");
//!
//! App::new().wrap(
//!     SecurityTransform::new()
//!         .config_authenticator(authenticator)
//!         .config_authorizer(authorizer)
//!         .role_hierarchy(hierarchy),
//! );
//! ```
//!
//! # Rules
//!
//! - Roles are compared exactly, as everywhere else in this crate: no
//!   `ROLE_` prefix is added or stripped. Write the relations with the same
//!   strings your authenticator puts in [`User::get_roles`](super::User::get_roles)
//!   (`ROLE_ADMINS` for LDAP group mapping, `ADMIN` for most others).
//! - The hierarchy applies to roles only. Authorities
//!   ([`User::has_authority`](super::User::has_authority)) are never implied
//!   by a role, and a role named in the hierarchy is never granted as an
//!   authority.
//! - Reach is transitive and goes down only.
//! - A role that does not appear in the hierarchy reaches only itself.
//! - A cycle (`A > B` and `B > A`, or `A > A`), an empty role name or a role
//!   name containing whitespace is rejected when the hierarchy is built.
//! - [`User::get_roles`](super::User::get_roles) still returns the roles the
//!   user was granted, so sessions and tokens built from the user do not
//!   store the implied roles.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | actix-security |
//! |---|---|
//! | `RoleHierarchy` interface, `RoleHierarchyImpl` | [`RoleHierarchy`] |
//! | `RoleHierarchyImpl.fromHierarchy("ROLE_A > ROLE_B")` | [`RoleHierarchy::from_hierarchy`] |
//! | `RoleHierarchyImpl.withNoRolePrefix().role("A").implies("B").build()` | [`RoleHierarchy::builder`] |
//! | `getReachableGrantedAuthorities` | [`RoleHierarchy::reachable_roles`] |
//! | `CycleInRoleHierarchyException` | [`RoleHierarchyError::Cycle`] |
//! | `@Bean RoleHierarchy` picked up by method security and `authorizeHttpRequests` | `SecurityTransform::role_hierarchy` |
//!
//! Differences: Spring applies the hierarchy to every `GrantedAuthority` and
//! relies on the `ROLE_` prefix to tell roles apart; this crate keeps roles
//! and authorities in separate lists, so the hierarchy covers roles only.
//! Spring silently ignores a line holding a single role; this crate rejects
//! it, so a malformed relation cannot pass unnoticed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use derive_more::{Display, Error};

/// Errors raised when building a [`RoleHierarchy`].
#[derive(Debug, Display, Error, PartialEq, Eq)]
pub enum RoleHierarchyError {
    /// A role name is empty or contains whitespace.
    #[display("invalid role name {role:?} in role hierarchy")]
    InvalidRole {
        /// The rejected role name.
        role: String,
    },

    /// A line of the textual form does not hold a relation such as `A > B`.
    #[display("role hierarchy line {line:?} is not a relation such as \"A > B\"")]
    InvalidRelation {
        /// The rejected line, trimmed.
        line: String,
    },

    /// A role reaches itself through the relations.
    #[display("cycle in role hierarchy: role {role:?} reaches itself")]
    Cycle {
        /// A role on the cycle.
        role: String,
    },
}

/// Which roles a granted role implies, computed once at construction.
///
/// Cheap to clone: the reachability table is shared.
///
/// # Spring Security Equivalent
/// `RoleHierarchy` / `RoleHierarchyImpl`
#[derive(Debug, Clone, Default)]
pub struct RoleHierarchy {
    /// For each role, every role strictly below it (transitively).
    reachable: Arc<HashMap<String, HashSet<String>>>,
}

impl RoleHierarchy {
    /// Parses relations written one chain per line: `ADMIN > STAFF > USER`.
    ///
    /// Blank lines are ignored. Each line needs at least two roles separated
    /// by `>`. Several lines may mention the same role; their relations add up.
    ///
    /// # Errors
    /// [`RoleHierarchyError`] on an empty or whitespace-containing role name,
    /// a line without `>`, or a cycle.
    ///
    /// # Spring Security Equivalent
    /// `RoleHierarchyImpl.fromHierarchy(String)`
    pub fn from_hierarchy(hierarchy: &str) -> Result<Self, RoleHierarchyError> {
        let mut builder = RoleHierarchy::builder();
        for line in hierarchy.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let roles: Vec<&str> = line.split('>').map(str::trim).collect();
            if roles.len() < 2 {
                return Err(RoleHierarchyError::InvalidRelation {
                    line: line.to_string(),
                });
            }
            for pair in roles.windows(2) {
                builder = builder.relation(pair[0], pair[1]);
            }
        }
        builder.build()
    }

    /// Starts a builder: `.role("ADMIN").implies(&["STAFF"])...build()`.
    ///
    /// # Spring Security Equivalent
    /// `RoleHierarchyImpl.withNoRolePrefix()`
    pub fn builder() -> RoleHierarchyBuilder {
        RoleHierarchyBuilder::default()
    }

    /// Whether a user granted `granted` passes a check for `required`.
    ///
    /// True when the two are equal or `required` lies below `granted`.
    pub fn reaches(&self, granted: &str, required: &str) -> bool {
        granted == required
            || self
                .reachable
                .get(granted)
                .is_some_and(|below| below.contains(required))
    }

    /// The granted roles followed by every role they imply, without
    /// duplicates. Granted roles keep their order; implied roles are sorted.
    ///
    /// # Spring Security Equivalent
    /// `RoleHierarchy.getReachableGrantedAuthorities`
    pub fn reachable_roles(&self, granted: &[String]) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        for role in granted {
            if !result.contains(role) {
                result.push(role.clone());
            }
        }
        let implied: BTreeSet<&String> = granted
            .iter()
            .filter_map(|role| self.reachable.get(role))
            .flatten()
            .filter(|role| !granted.contains(role))
            .collect();
        result.extend(implied.into_iter().cloned());
        result
    }

    /// True when no relation is configured.
    pub fn is_empty(&self) -> bool {
        self.reachable.is_empty()
    }
}

/// Builder for [`RoleHierarchy`]; see [`RoleHierarchy::builder`].
#[derive(Debug, Default)]
pub struct RoleHierarchyBuilder {
    /// Direct relations: role -> roles one step below. Kept ordered so a
    /// cycle error always names the same role.
    direct: BTreeMap<String, BTreeSet<String>>,
    /// First invalid name seen, reported by `build` (the builder is chained,
    /// so it cannot fail early).
    error: Option<RoleHierarchyError>,
}

impl RoleHierarchyBuilder {
    /// Names the role whose implied roles follow in `.implies(...)`.
    pub fn role(self, role: &str) -> RoleHierarchyRoleBuilder {
        RoleHierarchyRoleBuilder {
            builder: self,
            role: role.to_string(),
        }
    }

    fn relation(mut self, higher: &str, lower: &str) -> Self {
        for name in [higher, lower] {
            if self.error.is_none() && !is_valid_role(name) {
                self.error = Some(RoleHierarchyError::InvalidRole {
                    role: name.to_string(),
                });
            }
        }
        self.direct
            .entry(higher.to_string())
            .or_default()
            .insert(lower.to_string());
        self
    }

    /// Validates the relations and computes the reachable roles of each role.
    ///
    /// # Errors
    /// [`RoleHierarchyError::InvalidRole`] for an empty or
    /// whitespace-containing name, [`RoleHierarchyError::Cycle`] when a role
    /// reaches itself.
    pub fn build(self) -> Result<RoleHierarchy, RoleHierarchyError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let mut reachable = HashMap::with_capacity(self.direct.len());
        for start in self.direct.keys() {
            let mut seen: HashSet<String> = HashSet::new();
            let mut stack: Vec<&String> = self.direct[start].iter().collect();
            while let Some(role) = stack.pop() {
                // A role that reaches itself would let `A > B` plus `B > A`
                // make every role on the loop equivalent: refuse the
                // configuration rather than guess which edge was meant.
                if role == start {
                    return Err(RoleHierarchyError::Cycle {
                        role: start.clone(),
                    });
                }
                if seen.insert(role.clone()) {
                    if let Some(next) = self.direct.get(role) {
                        stack.extend(next.iter());
                    }
                }
            }
            reachable.insert(start.clone(), seen);
        }
        Ok(RoleHierarchy {
            reachable: Arc::new(reachable),
        })
    }
}

/// Second step of `.role(..).implies(..)`; see [`RoleHierarchy::builder`].
#[derive(Debug)]
pub struct RoleHierarchyRoleBuilder {
    builder: RoleHierarchyBuilder,
    role: String,
}

impl RoleHierarchyRoleBuilder {
    /// Declares the roles directly below this role.
    pub fn implies(self, lower: &[&str]) -> RoleHierarchyBuilder {
        let mut builder = self.builder;
        if lower.is_empty() && builder.error.is_none() && !is_valid_role(&self.role) {
            builder.error = Some(RoleHierarchyError::InvalidRole { role: self.role });
            return builder;
        }
        for role in lower {
            builder = builder.relation(&self.role, role);
        }
        builder
    }
}

fn is_valid_role(role: &str) -> bool {
    !role.is_empty() && !role.contains(char::is_whitespace) && !role.contains('>')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn chain_is_transitive_downwards() {
        let h = RoleHierarchy::from_hierarchy("ADMIN > STAFF > USER").unwrap();
        assert!(h.reaches("ADMIN", "STAFF"));
        assert!(h.reaches("ADMIN", "USER"));
        assert!(h.reaches("STAFF", "USER"));
        assert!(h.reaches("USER", "USER"));
    }

    #[test]
    fn lower_role_never_reaches_higher() {
        let h = RoleHierarchy::from_hierarchy("ADMIN > STAFF > USER").unwrap();
        assert!(!h.reaches("USER", "STAFF"));
        assert!(!h.reaches("USER", "ADMIN"));
        assert!(!h.reaches("STAFF", "ADMIN"));
    }

    #[test]
    fn siblings_do_not_reach_each_other() {
        let h = RoleHierarchy::from_hierarchy("ADMIN > STAFF\nADMIN > AUDITOR").unwrap();
        assert!(h.reaches("ADMIN", "AUDITOR"));
        assert!(!h.reaches("STAFF", "AUDITOR"));
        assert!(!h.reaches("AUDITOR", "STAFF"));
    }

    #[test]
    fn relations_on_several_lines_add_up() {
        let h = RoleHierarchy::from_hierarchy(
            "
            ADMIN > STAFF
            STAFF > USER

            USER > GUEST
            ",
        )
        .unwrap();
        assert!(h.reaches("ADMIN", "GUEST"));
        assert!(!h.reaches("GUEST", "USER"));
    }

    #[test]
    fn unknown_roles_reach_only_themselves() {
        let h = RoleHierarchy::from_hierarchy("ADMIN > USER").unwrap();
        assert!(h.reaches("OTHER", "OTHER"));
        assert!(!h.reaches("OTHER", "USER"));
        assert!(!h.reaches("OTHER", "ADMIN"));
        assert!(!h.reaches("USER", "OTHER"));
        assert!(!h.reaches("ADMIN", "OTHER"));
    }

    #[test]
    fn roles_are_compared_exactly() {
        let h = RoleHierarchy::from_hierarchy("ROLE_ADMIN > ROLE_USER").unwrap();
        assert!(h.reaches("ROLE_ADMIN", "ROLE_USER"));
        // No prefix is added or stripped, and case matters.
        assert!(!h.reaches("ADMIN", "USER"));
        assert!(!h.reaches("ADMIN", "ROLE_USER"));
        assert!(!h.reaches("ROLE_ADMIN", "USER"));
        assert!(!h.reaches("role_admin", "ROLE_USER"));
    }

    #[test]
    fn reachable_roles_keeps_granted_first_without_duplicates() {
        let h = RoleHierarchy::from_hierarchy("ADMIN > STAFF > USER\nADMIN > AUDITOR").unwrap();
        assert_eq!(
            h.reachable_roles(&roles(&["ADMIN", "STAFF"])),
            roles(&["ADMIN", "STAFF", "AUDITOR", "USER"])
        );
        assert_eq!(h.reachable_roles(&roles(&["USER"])), roles(&["USER"]));
        assert!(h.reachable_roles(&[]).is_empty());
    }

    #[test]
    fn builder_matches_text_form() {
        let h = RoleHierarchy::builder()
            .role("ADMIN")
            .implies(&["STAFF"])
            .role("STAFF")
            .implies(&["USER", "GUEST"])
            .build()
            .unwrap();
        assert!(h.reaches("ADMIN", "GUEST"));
        assert!(h.reaches("ADMIN", "USER"));
        assert!(!h.reaches("USER", "GUEST"));
        assert!(!h.reaches("GUEST", "ADMIN"));
    }

    #[test]
    fn rejects_cycles() {
        for text in [
            "A > A",
            "A > B > A",
            "A > B\nB > C\nC > A",
            "ADMIN > USER\nX > Y > Z > Y",
        ] {
            assert!(
                matches!(
                    RoleHierarchy::from_hierarchy(text),
                    Err(RoleHierarchyError::Cycle { .. })
                ),
                "{text:?} must be rejected"
            );
        }
        let built = RoleHierarchy::builder()
            .role("A")
            .implies(&["B"])
            .role("B")
            .implies(&["A"])
            .build();
        assert!(matches!(built, Err(RoleHierarchyError::Cycle { .. })));
    }

    #[test]
    fn diamond_is_not_a_cycle() {
        let h = RoleHierarchy::from_hierarchy("A > B > D\nA > C > D").unwrap();
        assert!(h.reaches("A", "D"));
        assert!(!h.reaches("B", "C"));
    }

    #[test]
    fn rejects_invalid_role_names() {
        for text in ["ADMIN >> USER", "ADMIN > ", " > USER", "SUPER ADMIN > USER"] {
            assert!(
                matches!(
                    RoleHierarchy::from_hierarchy(text),
                    Err(RoleHierarchyError::InvalidRole { .. })
                ),
                "{text:?} must be rejected"
            );
        }
        let built = RoleHierarchy::builder().role("").implies(&["USER"]).build();
        assert!(matches!(built, Err(RoleHierarchyError::InvalidRole { .. })));
        let built = RoleHierarchy::builder()
            .role("ADMIN")
            .implies(&["A>B"])
            .build();
        assert!(matches!(built, Err(RoleHierarchyError::InvalidRole { .. })));
        let built = RoleHierarchy::builder().role(" ").implies(&[]).build();
        assert!(matches!(built, Err(RoleHierarchyError::InvalidRole { .. })));
    }

    #[test]
    fn rejects_lines_without_relation() {
        for text in ["ADMIN", "ADMIN - USER", "ADMIN < USER"] {
            assert!(
                matches!(
                    RoleHierarchy::from_hierarchy(text),
                    Err(RoleHierarchyError::InvalidRelation { .. })
                ),
                "{text:?} must be rejected"
            );
        }
    }

    #[test]
    fn empty_hierarchy_changes_nothing() {
        let h = RoleHierarchy::from_hierarchy("").unwrap();
        assert!(h.is_empty());
        assert!(h.reaches("ADMIN", "ADMIN"));
        assert!(!h.reaches("ADMIN", "USER"));
    }
}
