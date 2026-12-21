//! Computed fields absent from the editable registry schema.
use super::*;
use crate::config::Fqdn;
use registry::schema::{enums::DnsRecordType, structs::TaskDnsManagement};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Provider {
    pub directory: String,
    pub account_uri: Option<String>,
    #[serde(default)]
    pub caa_identities: BTreeMap<String, bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZoneFile {
    name: Fqdn,
    dns_zone_file: String,
}

impl Stalwart {
    fn projection<T: Object, F: DeserializeOwned>(&self, properties: &[&str]) -> Result<Vec<F>> {
        let reply = self.call(json!([[format!("x:{}/get",T::NAME),{"properties":properties},"0"]]))?;
        list_in(T::NAME, &reply)?
            .iter()
            .map(|item| serde_json::from_value(item.clone()).map_err(|e| format!("x:{}/get: {e}", T::NAME)))
            .collect()
    }
    pub fn providers(&self) -> Result<Vec<Provider>> {
        self.projection::<AcmeProvider, _>(&["directory", "accountUri", "caaIdentities"])
    }
    pub fn zone_files(&self) -> Result<BTreeMap<Fqdn, String>> {
        let mut files = BTreeMap::new();
        for file in self.projection::<Domain, ZoneFile>(&["name", "dnsZoneFile"])? {
            if files.insert(file.name, file.dns_zone_file).is_some() {
                return Err("x:Domain/get: duplicate zone file".into());
            }
        }
        Ok(files)
    }
    /// Request only the families that differ, and wait until Stalwart has
    /// sent them. Stalwart retains ownership and preserves unrelated TXT
    /// values when publishing via RFC 2136.
    pub fn publish(&self, domain: Id<Domain>, name: &Fqdn, families: Vec<DnsRecordType>) -> Result<()> {
        let id = self.create(&Task::DnsManagement(TaskDnsManagement {
            domain_id: domain.raw(),
            update_records: Map::new(families),
            ..Default::default()
        }))?;
        match self.wait_for_task(id, &format!("Stalwart's DNS publication for {name}"), 120)? {
            TaskOutcome::Finished => Ok(()),
            TaskOutcome::Failed(reason) => Err(format!("Stalwart's DNS publication for {name} failed: {reason}")),
        }
    }
}
