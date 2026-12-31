
use super::Severity;
use crate::wire::Reader;

macro_rules! kinds {
    ($($kind:ident $name:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Kind { $($kind,)* }

        impl Kind {
            pub const ALL: &'static [Self] = &[$(Self::$kind,)*];

            pub fn name(self) -> &'static str {
                match self { $(Self::$kind => $name,)* }
            }
        }
    };
}

kinds! {
    NewHost "newHost", Beacon "beacon", SuspiciousPort "suspiciousPort", PortScan "portScan", UploadSpike "uploadSpike",
    Cleartext "cleartext", WatchlistHit "watchlistHit", ThreatHit "threatHit", DnsTunnel "dnsTunnel",
    RepeatedBlock "repeatedBlock", Dga "dga", MlAnomaly "mlAnomaly", Killchain "killchain", FlowDrift "flowDrift",
    DualUse "dualUse", ShadowAi "shadowAI", AiSpike "aiSpike", UnattendedEgress "unattendedEgress", Custom "custom",
    ConnectionBurst "connectionBurst", BruteForce "bruteForce", ExfiltrationBurst "exfiltrationBurst",
    VolumeDeviation "volumeDeviation", CanaryTampered "canaryTampered", HoneyPortProbe "honeyPortProbe",
    ArpSpoof "arpSpoof", WifiTwin "wifiTwin", DnsCommand "dnsCommand", DirectDns "directDNS", AppDoh "appDoH",
    DnsLookupVolume "dnsLookupVolume", SinkholedName "sinkholedName", ProtocolMismatch "protocolMismatch",
    IdsMatch "idsMatch", WeakTls "weakTls", DataUse "dataUse", IndustrialProtocol "industrialProtocol",
    NewListeningPort "newListeningPort", UnusualUpload "unusualUpload", ConnectionRate "connectionRate",
    OutboundScan "outboundScan", SelfIntegrity "selfIntegrity", McpServer "mcpServer",
    ChangedWhileClosed "changedWhileClosed", LaunchItem "launchItem", RemoteLogin "remoteLogin",
    MalwareFound "malwareFound", GatekeeperOverridden "gatekeeperOverridden",
    SignatureInvalidated "signatureInvalidated", PermissionGranted "permissionGranted", ProfileAdded "profileAdded",
    OwnFilesTouched "ownFilesTouched", SecretRead "secretRead", SecretReadThenConnected "secretReadThenConnected",
    AutostartChanged "autostartChanged", TellingLaunch "tellingLaunch", FilesEncrypted "filesEncrypted",
    LaunchStopped "launchStopped", LaunchAsked "launchAsked", LaunchRuleAdded "launchRuleAdded",
    PackageRegistryDirect "packageRegistryDirect", NewCountry "newCountry",
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advice {
    Block,
    Monitor,
    Log,
    Nothing,
}

impl Kind {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Self::ALL.get(usize::from(r.u8()?)).copied()
    }

    pub fn family(self) -> Option<&'static str> {
        Some(match self {
            Self::Beacon | Self::Dga | Self::ThreatHit | Self::MlAnomaly | Self::DnsCommand | Self::IdsMatch => "c2",
            Self::UploadSpike | Self::ExfiltrationBurst => "exfil",
            Self::DnsTunnel | Self::DnsLookupVolume | Self::DirectDns | Self::AppDoh => "dns",
            Self::PortScan | Self::SuspiciousPort => "recon",
            Self::Cleartext | Self::ProtocolMismatch => "transport",
            Self::RepeatedBlock => "denial",
            _ => return None,
        })
    }

    pub fn is_strong(self, severity: Severity) -> bool {
        match self {
            Self::ThreatHit | Self::DnsCommand | Self::ExfiltrationBurst => true,
            Self::Beacon => severity >= Severity::Warning,
            Self::SuspiciousPort => severity == Severity::Critical,
            _ => false,
        }
    }

    pub fn is_medium(self, severity: Severity) -> bool {
        severity >= Severity::Warning
            && matches!(
                self,
                Self::Dga | Self::DnsTunnel | Self::UploadSpike | Self::DnsLookupVolume | Self::DirectDns | Self::AppDoh | Self::ProtocolMismatch | Self::IdsMatch
            )
    }

    pub fn is_about_host(self) -> bool {
        match self {
            Self::NewHost | Self::Beacon | Self::SuspiciousPort | Self::PortScan | Self::UploadSpike | Self::Cleartext | Self::WatchlistHit
            | Self::ThreatHit | Self::DnsTunnel | Self::RepeatedBlock | Self::Dga | Self::MlAnomaly | Self::Custom | Self::ConnectionBurst
            | Self::BruteForce | Self::ExfiltrationBurst | Self::DnsCommand | Self::DirectDns | Self::AppDoh | Self::SinkholedName
            | Self::ProtocolMismatch | Self::IdsMatch | Self::WeakTls | Self::SecretReadThenConnected => true,
            Self::Killchain | Self::FlowDrift | Self::DualUse | Self::ShadowAi | Self::AiSpike | Self::UnattendedEgress | Self::VolumeDeviation
            | Self::CanaryTampered | Self::HoneyPortProbe | Self::ArpSpoof | Self::WifiTwin | Self::DnsLookupVolume | Self::DataUse
            | Self::IndustrialProtocol | Self::NewListeningPort | Self::UnusualUpload | Self::ConnectionRate | Self::OutboundScan
            | Self::SelfIntegrity | Self::McpServer | Self::ChangedWhileClosed | Self::LaunchItem | Self::RemoteLogin | Self::MalwareFound
            | Self::GatekeeperOverridden | Self::SignatureInvalidated | Self::PermissionGranted | Self::ProfileAdded | Self::OwnFilesTouched
            | Self::SecretRead | Self::AutostartChanged | Self::TellingLaunch | Self::FilesEncrypted | Self::LaunchStopped
            | Self::LaunchAsked | Self::LaunchRuleAdded | Self::PackageRegistryDirect | Self::NewCountry => false,
        }
    }

    pub fn advice(self) -> Advice {
        match self {
            Self::ThreatHit | Self::Killchain | Self::DnsCommand => Advice::Block,
            Self::NewHost | Self::ShadowAi | Self::Cleartext | Self::RepeatedBlock | Self::PackageRegistryDirect | Self::LaunchStopped
            | Self::LaunchRuleAdded => Advice::Log,
            Self::Custom => Advice::Nothing,
            Self::Beacon | Self::SuspiciousPort | Self::PortScan | Self::UploadSpike | Self::WatchlistHit | Self::DnsTunnel | Self::Dga
            | Self::MlAnomaly | Self::FlowDrift | Self::DualUse | Self::AiSpike | Self::UnattendedEgress | Self::ConnectionBurst
            | Self::BruteForce | Self::ExfiltrationBurst | Self::VolumeDeviation | Self::CanaryTampered | Self::HoneyPortProbe
            | Self::ArpSpoof | Self::WifiTwin | Self::DirectDns | Self::AppDoh | Self::DnsLookupVolume | Self::SinkholedName
            | Self::ProtocolMismatch | Self::IdsMatch | Self::WeakTls | Self::DataUse | Self::IndustrialProtocol | Self::NewListeningPort
            | Self::UnusualUpload | Self::ConnectionRate | Self::OutboundScan | Self::SelfIntegrity | Self::McpServer
            | Self::ChangedWhileClosed | Self::LaunchItem | Self::RemoteLogin | Self::MalwareFound | Self::GatekeeperOverridden
            | Self::SignatureInvalidated | Self::PermissionGranted | Self::ProfileAdded | Self::OwnFilesTouched | Self::SecretRead
            | Self::SecretReadThenConnected | Self::AutostartChanged | Self::TellingLaunch | Self::FilesEncrypted | Self::LaunchAsked
            | Self::NewCountry => Advice::Monitor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIDENCE: &str = "beacon c2 - s s|suspiciousPort recon - - s|portScan recon - - -|uploadSpike exfil - m m|cleartext transport - - -|\
        threatHit c2 s s s|dnsTunnel dns - m m|repeatedBlock denial - - -|dga c2 - m m|mlAnomaly c2 - - -|exfiltrationBurst exfil s s s|\
        dnsCommand c2 s s s|directDNS dns - m m|appDoH dns - m m|dnsLookupVolume dns - m m|protocolMismatch transport - m m|idsMatch c2 - m m";

    #[test]
    fn evidence_is_what_it_was() {
        let mark = |kind: Kind, severity| match (kind.is_strong(severity), kind.is_medium(severity)) {
            (true, false) => "s",
            (false, true) => "m",
            (false, false) => "-",
            (true, true) => "both",
        };
        let line = |kind: &Kind| {
            let marks = [Severity::Info, Severity::Warning, Severity::Critical].map(|severity| mark(*kind, severity));
            assert!(kind.family().is_some() || marks == ["-"; 3], "{kind:?}");
            kind.family().map(|family| format!("{} {family} {}", kind.name(), marks.join(" ")))
        };
        assert_eq!(Kind::ALL.iter().filter_map(line).collect::<Vec<_>>().join("|"), EVIDENCE);
    }

    #[test]
    fn what_blocks_is_about_a_host_or_a_chain() {
        let named = |ask: &dyn Fn(Kind) -> bool| Kind::ALL.iter().filter(|kind| ask(**kind)).map(|kind| kind.name()).collect::<Vec<_>>().join(" ");
        assert_eq!(named(&|kind| kind.advice() == Advice::Block), "threatHit killchain dnsCommand");
        assert_eq!(named(&|kind| kind.advice() == Advice::Log), "newHost cleartext repeatedBlock shadowAI launchStopped launchRuleAdded packageRegistryDirect");
        assert_eq!(named(&|kind| kind.advice() == Advice::Nothing), "custom");
        assert_eq!(
            named(&Kind::is_about_host),
            "newHost beacon suspiciousPort portScan uploadSpike cleartext watchlistHit threatHit dnsTunnel repeatedBlock dga mlAnomaly custom \
             connectionBurst bruteForce exfiltrationBurst dnsCommand directDNS appDoH sinkholedName protocolMismatch idsMatch weakTls secretReadThenConnected"
        );
        assert_eq!(Kind::ALL.len(), 62);
    }
}
