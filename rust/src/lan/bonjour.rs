
use super::{clean, take, Finding, Kind, Source};
use crate::dns::lowered;
use crate::foreign::trimmed;
use crate::wire::Writer;

const TYPES: [(&str, Service); 30] = [
    ("_afpovertcp._tcp", Service::FileShare),
    ("_airplay._tcp", Service::AirPlay),
    ("_googlecast._tcp", Service::Cast),
    ("_hap._tcp", Service::HomeKit),
    ("_hap._udp", Service::HomeKit),
    ("_ica-networking._tcp", Service::Camera),
    ("_ipp-tls._tcp", Service::Printer),
    ("_ipp._tcp", Service::Printer),
    ("_ipprt._tcp", Service::Printer),
    ("_ipps._tcp", Service::Printer),
    ("_ippusb._tcp", Service::Printer),
    ("_mediaremotetv._tcp", Service::AirPlay),
    ("_nfs._tcp", Service::FileShare),
    ("_pdl-datastream._tcp", Service::Printer),
    ("_pdl._tcp", Service::Printer),
    ("_printer._tcp", Service::Printer),
    ("_privet._tcp", Service::Printer),
    ("_ptp._tcp", Service::Camera),
    ("_raop._tcp", Service::AirPlay),
    ("_rfb._tcp", Service::RemoteDesktop),
    ("_rtsp._tcp", Service::Camera),
    ("_scan._tcp", Service::Scanner),
    ("_scanner._tcp", Service::Scanner),
    ("_smb._tcp", Service::FileShare),
    ("_spotify-connect._tcp", Service::Spotify),
    ("_ssh._tcp", Service::Ssh),
    ("_uscan._tcp", Service::Scanner),
    ("_uscans._tcp", Service::Scanner),
    ("_webdav._tcp", Service::FileShare),
    ("_webdavs._tcp", Service::FileShare),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Service {
    Printer,
    Scanner,
    AirPlay,
    HomeKit,
    Cast,
    Spotify,
    FileShare,
    RemoteDesktop,
    Ssh,
    Camera,
    Other,
}

impl Service {
    fn device(self) -> Kind {
        match self {
            Self::Printer => Kind::Printer,
            Self::Scanner => Kind::Scanner,
            Self::AirPlay => Kind::AirPlay,
            Self::HomeKit => Kind::HomeKit,
            Self::Cast => Kind::Cast,
            Self::Spotify => Kind::Spotify,
            Self::FileShare => Kind::FileShare,
            Self::RemoteDesktop => Kind::ScreenSharing,
            Self::Camera => Kind::Camera,
            Self::Ssh | Self::Other => Kind::None,
        }
    }
}

const APPLE: [(&str, Kind, &str); 6] = [
    ("Mac", Kind::Mac, "macOS"),
    ("iMac", Kind::Mac, "macOS"),
    ("AppleTV", Kind::AppleTv, "tvOS"),
    ("AudioAccessory", Kind::HomePod, "HomePod"),
    ("iPhone", Kind::IPhone, "iOS"),
    ("iPad", Kind::IPad, "iPadOS"),
];

fn normalized(text: &str) -> Option<String> {
    let small = lowered(trimmed(text));
    let kind = small.split(',').next()?.trim_end_matches('.');
    let kind = kind.strip_suffix(".local").unwrap_or(kind);
    let (name, transport) = kind.split_once('.')?;
    let label = name.strip_prefix('_')?;
    let is_name = label.starts_with(char::is_alphanumeric) && label.chars().all(|c| c.is_alphanumeric() || c == '-');
    (is_name && matches!(transport, "_tcp" | "_udp")).then(|| kind.to_owned())
}

fn service(kind: &str) -> Service {
    TYPES.binary_search_by(|known| known.0.cmp(kind)).ok().and_then(|at| TYPES.get(at)).map_or(Service::Other, |known| known.1)
}

pub fn write_service(text: &str, w: &mut Writer) -> Option<()> {
    let kind = normalized(text)?;
    w.raw(&[service(&kind) as u8]);
    w.text(&kind);
    Some(())
}

pub fn write_known(w: &mut Writer) {
    w.list(&TYPES, |w, (kind, service)| {
        w.raw(&[*service as u8]);
        w.text(kind);
    });
}

pub fn describe(service_type: &str, record: &[u8]) -> Finding {
    let mut fields: [Option<String>; 6] = Default::default();
    let mut rest = record;
    while let Some(entry) = take(&mut rest, 1).and_then(|length| take(&mut rest, super::number(length))) {
        let entry = String::from_utf8_lossy(entry);
        let Some((key, value)) = entry.split_once('=') else { continue };
        let place = ["model", "am", "ty", "md", "usb_mfg", "osvers"].iter().position(|known| *known == lowered(key));
        if let Some(field) = place.and_then(|at| fields.get_mut(at)) {
            *field = Some(value.to_owned());
        }
    }
    let [model, am, ty, md, maker, version] = fields;
    let model = model.or(am).or(ty).or(md);
    let apple = model.as_deref().and_then(|model| APPLE.iter().find(|known| model.starts_with(known.0)));
    let of_service = || normalized(service_type).map_or(Kind::None, |kind| service(&kind).device());
    let named = |version: String| apple.map_or(version.clone(), |known| format!("{} {version}", known.2));
    Finding {
        vendor: if apple.is_some() { Some("Apple".into()) } else { maker.as_deref().and_then(clean) },
        kind: apple.map_or_else(of_service, |known| known.1),
        model: model.as_deref().and_then(clean),
        os: version.map(named).as_deref().and_then(clean),
        ..Finding::new(Source::Bonjour)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_types_are_sorted_and_written_as_browsed() {
        assert!(TYPES.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(TYPES.iter().all(|(kind, known)| normalized(kind).as_deref() == Some(*kind) && service(kind) == *known));
    }

    #[test]
    fn service_types_in_every_spelling() {
        for text in ["_IPP._TCP.", " _ipp._tcp.local. ", "_ipp._tcp,laserjet=._tcp", "_ipp._tcp..."] {
            assert_eq!(normalized(text).as_deref(), Some("_ipp._tcp"));
        }
        for text in ["", " ", ".", ",", "http", "_ipp", "._tcp", "_._tcp", "_ipp ._tcp", "_a.b._tcp", "_ipp._quic", "ipp._tcp", "_-ipp._tcp", "_ipp._tcp.x"] {
            assert_eq!(normalized(text), None, "{text}");
        }
    }

    fn record(texts: &[&str]) -> Vec<u8> {
        texts.iter().flat_map(|text| [&[text.len() as u8], text.as_bytes()].concat()).collect()
    }

    #[test]
    fn a_record_describes_its_device() {
        let tv = describe("_airplay._tcp.", &record(&["MODEL=AppleTV6,2", "osvers=18.2", "flag", "usb_mfg=x"]));
        assert_eq!((tv.vendor.as_deref(), tv.kind, tv.os.as_deref()), (Some("Apple"), Kind::AppleTv, Some("tvOS 18.2")));
        let printer = describe("_ipp._tcp", &record(&["ty=a", "ty=Brother=1", "usb_mfg=Brother", "osvers=2"]));
        let expected = Finding { vendor: Some("Brother".into()), kind: Kind::Printer, model: Some("Brother=1".into()), os: Some("2".into()), ..Finding::new(Source::Bonjour) };
        assert_eq!(printer, expected);
        assert_eq!(describe("_ssh._tcp", &[200, 1, 2]), Finding::new(Source::Bonjour));
    }
}
