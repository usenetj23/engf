
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Protection = 0,
    DataLoss = 1,
    Management = 2,
    Access = 3,
    Inventory = 4,
    Activity = 5,
}

pub struct Product {
    team: &'static str,
    identifier: &'static str,
    pub name: &'static str,
    pub kind: Kind,
}

const fn product(team: &'static str, identifier: &'static str, name: &'static str, kind: Kind) -> Product {
    Product { team, identifier, name, kind }
}

const PRODUCTS: [Product; 54] = [
    product("7AGZNQ2S2T", "", "Carbon Black", Kind::Protection),
    product("DE8Y96K9QP", "com.cisco.anyconnect", "Cisco Secure Client (AnyConnect)", Kind::Access),
    product("DE8Y96K9QP", "com.cisco.secureclient", "Cisco Secure Client", Kind::Access),
    product("X9E956P446", "", "CrowdStrike Falcon", Kind::Protection),
    product("2BT3HPN62Z", "co.elastic.elastic-agent", "Elastic Agent", Kind::Protection),
    product("2BT3HPN62Z", "co.elastic.endpoint", "Elastic Defend", Kind::Protection),
    product("2BT3HPN62Z", "co.elastic.systemextension", "Elastic Defend", Kind::Protection),
    product("P8DQRXPVLP", "com.eset.ees", "ESET Endpoint Security", Kind::Protection),
    product("P8DQRXPVLP", "com.eset.endpoint", "ESET Endpoint Security", Kind::Protection),
    product("GUNFMW623Y", "com.bitdefender.EndpointSecurityforMac", "Bitdefender Endpoint Security", Kind::Protection),
    product("GUNFMW623Y", "com.bitdefender.epsecurity", "Bitdefender Endpoint Security", Kind::Protection),
    product("8VBZ3948LU", "", "Fleet", Kind::Management),
    product("C489D5E8E8", "com.forcepoint.ne", "Forcepoint", Kind::DataLoss),
    product("C489D5E8E8", "com.forcepoint.ne-app", "Forcepoint", Kind::DataLoss),
    product("C489D5E8E8", "com.forcepoint.proxyne", "Forcepoint", Kind::DataLoss),
    product("4388XWHPGW", "com.forcepoint.neo", "Forcepoint Neo", Kind::DataLoss),
    product("AH4XFXJ7DK", "com.fortinet.FortiClient", "FortiClient", Kind::Access),
    product("AH4XFXJ7DK", "com.fortinet.forticlient", "FortiClient", Kind::Access),
    product("7W6HQ9J9XA", "", "Huntress", Kind::Protection),
    product("P3FGV63VK7", "", "Iru (Kandji)", Kind::Management),
    product("483DWKW443", "com.jamf.management", "Jamf Pro", Kind::Management),
    product("483DWKW443", "com.jamfsoftware", "Jamf Pro", Kind::Management),
    product("483DWKW443", "com.jamf.protect", "Jamf Protect", Kind::Protection),
    product("N985MXSH85", "jumpcloud-agent", "JumpCloud", Kind::Management),
    product("N985MXSH85", "jumpcloud-agent-updater-darwin", "JumpCloud", Kind::Management),
    product("B89LNTUADM", "osqueryd", "JumpCloud", Kind::Management),
    product("X98UFR7HA3", "com.kolide.agent", "1Password Device Trust (Kolide)", Kind::Inventory),
    product("TZ824L8Y37", "com.manageengine.protectord", "ManageEngine Endpoint Central", Kind::Management),
    product("TZ824L8Y37", "com.manageengine.appctrl", "ManageEngine Endpoint Central", Kind::Management),
    product("GT8P3H7SPW", "com.mcafee.Menulet", "McAfee Endpoint Security", Kind::Protection),
    product("GT8P3H7SPW", "fmpd", "McAfee Endpoint Security", Kind::Protection),
    product("GT8P3H7SPW", "VShieldScanner", "McAfee Endpoint Security", Kind::Protection),
    product("GT8P3H7SPW", "VShieldService", "McAfee Endpoint Security", Kind::Protection),
    product("GT8P3H7SPW", "VShieldTaskManager", "McAfee Endpoint Security", Kind::Protection),
    product("UBF8T346G9", "com.microsoft.wdav", "Microsoft Defender", Kind::Protection),
    product("UBF8T346G9", "com.microsoft.intuneMDMAgent", "Microsoft Intune", Kind::Management),
    product("UBF8T346G9", "com.microsoft.dlp", "Microsoft Purview", Kind::DataLoss),
    product("24W52P9M7W", "com.netskope.client", "Netskope Client", Kind::Access),
    product("24W52P9M7W", "com.netskope.epdlp", "Netskope Endpoint DLP", Kind::DataLoss),
    product("3522FA9PXF", "io.osquery", "osquery", Kind::Inventory),
    product("PXPZ95SK77", "com.paloaltonetworks.cortex", "Cortex XDR", Kind::Protection),
    product("PXPZ95SK77", "com.paloaltonetworks.traps", "Cortex XDR", Kind::Protection),
    product("PXPZ95SK77", "com.paloaltonetworks.traps-agent", "Cortex XDR", Kind::Protection),
    product("PXPZ95SK77", "com.paloaltonetworks.GlobalProtect", "GlobalProtect", Kind::Access),
    product("PXPZ95SK77", "com.paloaltonetworks.pang", "Prisma Access Agent", Kind::Access),
    product("UL6CGN7MAL", "bootstrap", "Rapid7 Insight Agent", Kind::Inventory),
    product("4AYE5J54KN", "", "SentinelOne", Kind::Protection),
    product("2H5GFH3774", "com.sophos.endpoint", "Sophos Endpoint", Kind::Protection),
    product("9PTGMPNXZ2", "com.symantec.sep", "Symantec Endpoint Protection", Kind::Protection),
    product("BMTZWHQN7F", "", "Teramind", Kind::Activity),
    product("E8P47U2H32", "com.trendmicro.icore", "Trend Micro Apex One", Kind::Protection),
    product("P2BNL68L2C", "com.trellix.endpointsecurity", "Trellix Endpoint Security", Kind::Protection),
    product("S2ZMFGQM93", "com.vmware.hub", "Workspace ONE Intelligent Hub", Kind::Management),
    product("PCBCQZJ7S7", "", "Zscaler Client Connector", Kind::Access),
];

pub fn product_of(team: &str, identifiers: &[&str]) -> Option<&'static Product> {
    PRODUCTS
        .iter()
        .filter(|product| product.team == team)
        .find(|product| product.identifier.is_empty() || identifiers.iter().any(|identifier| product.covers(identifier)))
}

impl Product {
    fn covers(&self, identifier: &str) -> bool {
        identifier.strip_prefix(self.identifier).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(team: &str, identifiers: &[&str]) -> Option<&'static str> {
        product_of(team, identifiers).map(|product| product.name)
    }

    #[test]
    fn a_product_is_told_by_its_team() {
        assert_eq!(name("X9E956P446", &["com.crowdstrike.falcon.Agent"]), Some("CrowdStrike Falcon"));
        assert_eq!(name("X9E956P446", &[]), Some("CrowdStrike Falcon"));
        assert_eq!(name("X9E956P44", &["com.crowdstrike.falcon.Agent"]), None);
        assert_eq!(name("", &["com.crowdstrike.falcon.Agent"]), None);
        assert_eq!(name("ABCDE12345", &["com.crowdstrike.falcon.Agent", "com.microsoft.wdav"]), None);
    }

    #[test]
    fn a_team_with_other_programs_needs_the_identifier_too() {
        assert_eq!(name("UBF8T346G9", &["com.microsoft.wdav.epsext"]), Some("Microsoft Defender"));
        assert_eq!(name("UBF8T346G9", &["com.microsoft.VSCode"]), None);
        assert_eq!(name("UBF8T346G9", &["com.microsoft.wdavx"]), None);
        assert_eq!(name("UBF8T346G9", &[]), None);
        assert_eq!(name("UBF8T346G9", &["", "helper", "com.microsoft.wdav"]), Some("Microsoft Defender"));
        assert_eq!(name("483DWKW443", &["com.jamf.protect.security-extension"]), Some("Jamf Protect"));
        assert_eq!(name("PXPZ95SK77", &["com.paloaltonetworks.GlobalProtect.client"]), Some("GlobalProtect"));
        assert_eq!(name("PXPZ95SK77", &["com.paloaltonetworks.traps-agent"]), Some("Cortex XDR"));
    }

    #[test]
    fn the_list_is_well_formed() {
        for (at, product) in PRODUCTS.iter().enumerate() {
            assert!(product.team.len() == 10 && product.team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()), "{}", product.name);
            assert!(!product.identifier.ends_with('.') && !product.name.is_empty());
            assert!(!PRODUCTS[..at].iter().any(|other| other.team == product.team && (other.identifier == product.identifier || other.identifier.is_empty())));
        }
    }

    #[test]
    fn the_kind_comes_with_the_name() {
        let kind = |team, identifier| product_of(team, &[identifier]).map(|product| product.kind);
        assert_eq!(kind("P2BNL68L2C", "com.trellix.endpointsecurity"), Some(Kind::Protection));
        assert_eq!(kind("P2BNL68L2C", "com.trellix.containerapp"), None, "the proxy of the same maker");
        assert_eq!(kind("24W52P9M7W", "com.netskope.client"), Some(Kind::Access));
        assert_eq!(kind("24W52P9M7W", "com.netskope.epdlp"), Some(Kind::DataLoss));
        assert_eq!(kind("483DWKW443", "com.jamf.management"), Some(Kind::Management));
        assert_eq!(kind("X98UFR7HA3", "com.kolide.agent"), Some(Kind::Inventory));
        assert_eq!(kind("BMTZWHQN7F", "any"), Some(Kind::Activity));
    }

    #[test]
    fn every_entry_is_documented() {
        let document = include_str!("../../docs/MONITORING_SOFTWARE.md");
        for product in &PRODUCTS {
            let identifier = if product.identifier.is_empty() { "any".to_owned() } else { format!("`{}`", product.identifier) };
            let start = format!("| {} | `{}` | {identifier} | ", product.name, product.team);
            assert!(document.lines().any(|line| line.starts_with(&start) && line.contains("https://")), "{start}");
        }
    }
}
