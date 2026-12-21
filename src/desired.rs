//! Static consequences of a validated configuration. These live for one
//! configuration revision. Observations and generated mail records are
//! acquired later, after the services that produce them are ready.

use crate::{
    config::{ConfigFile, Fqdn, HostLabel},
    web::{self, Routes},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredState {
    pub routes: Routes,
    pub nameservers: [Fqdn; 2],
    pub zones: Vec<Fqdn>,
}

impl DesiredState {
    pub(crate) fn compile(file: &ConfigFile, primary: &Fqdn) -> Self {
        // A hosted subdomain uses its outermost hosted parent's zone.
        let zones = file.domains.iter().filter(|d| !file.domains.iter().any(|p| p != *d && d.is_in(p))).cloned().collect();
        Self {
            routes: web::compile(file, primary),
            nameservers: [file.hostname.child(HostLabel::NS1), file.hostname.child(HostLabel::NS2)],
            zones,
        }
    }
}
