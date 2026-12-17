
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Unknown = 0,
    Router = 1,
    Switch = 2,
    Laptop = 3,
    Desktop = 4,
    Server = 5,
    Storage = 6,
    Phone = 7,
    Tablet = 8,
    Watch = 9,
    Television = 10,
    Speaker = 11,
    Console = 12,
    Printer = 13,
    Camera = 14,
    Light = 15,
    Home = 16,
    Controller = 17,
    Board = 18,
}

use Kind::*;

const WORDS: &[(&str, Kind)] = &[
    ("default gateway", Router), ("router", Router), ("gateway", Router), ("mikrotik", Router), ("routeros", Router), ("fritz!box", Router),
    ("openwrt", Router), ("pfsense", Router), ("opnsense", Router), ("firewall", Router), ("modem", Router),
    ("switch", Switch), ("access point", Switch), ("accesspoint", Switch), ("bridge", Home), ("unifi", Switch), ("swos", Switch), ("repeater", Switch),
    ("printer", Printer), ("laserjet", Printer), ("officejet", Printer), ("deskjet", Printer), ("dcp", Printer), ("mfc", Printer), ("pixma", Printer),
    ("ecotank", Printer), ("scanner", Printer), ("camera", Camera), ("webcam", Camera), ("ipcam", Camera), ("doorbell", Camera), ("nvr", Camera),
    ("plc", Controller), ("profinet", Controller), ("modbus", Controller), ("ethernet/ip", Controller), ("simatic", Controller), ("s7", Controller),
    ("hmi", Controller), ("logo!", Controller), ("scalance", Switch),
    ("nas", Storage), ("diskstation", Storage), ("synology", Storage), ("qnap", Storage), ("truenas", Storage), ("storage", Storage),
    ("time capsule", Storage), ("unraid", Storage),
    ("server", Server), ("proxmox", Server), ("esxi", Server), ("homelab", Server), ("docker", Server),
    ("raspberry", Board), ("raspberrypi", Board), ("pihole", Board), ("pi-hole", Board), ("arduino", Board), ("orangepi", Board),
    ("ipad", Tablet), ("tablet", Tablet), ("kindle", Tablet), ("iphone", Phone), ("android", Phone), ("phone", Phone), ("pixel", Phone), ("galaxy", Phone),
    ("watch", Watch), ("apple tv", Television), ("appletv", Television), ("chromecast", Television), ("bravia", Television), ("webos", Television),
    ("roku", Television), ("tv", Television), ("shield", Television), ("homepod", Speaker), ("sonos", Speaker), ("airplay", Speaker),
    ("speaker", Speaker), ("soundbar", Speaker), ("echo", Speaker), ("playstation", Console), ("ps4", Console), ("ps5", Console), ("xbox", Console),
    ("nintendo", Console), ("steamdeck", Console), ("hue", Light), ("bulb", Light), ("lamp", Light), ("light", Light), ("wled", Light),
    ("homekit", Home), ("shelly", Home), ("tasmota", Home), ("esphome", Home), ("sensor", Home), ("thermostat", Home), ("plug", Home), ("vacuum", Home),
    ("roborock", Home), ("homeassistant", Home), ("home assistant", Home), ("zigbee", Home),
    ("macbook", Laptop), ("notebook", Laptop), ("laptop", Laptop), ("thinkpad", Laptop), ("imac", Desktop), ("mac mini", Desktop), ("macmini", Desktop),
    ("mac studio", Desktop), ("macstudio", Desktop), ("mac pro", Desktop), ("desktop", Desktop), ("workstation", Desktop), ("windows", Desktop), ("pc", Desktop),
    ("linux", Server), ("ubuntu", Server), ("debian", Server),
];

const MAKERS: &[(&str, Kind)] = &[
    ("mikrotik", Router), ("avm", Router), ("tp-link", Router), ("netgear", Router), ("zyxel", Router), ("cisco", Switch), ("ubiquiti", Switch),
    ("aruba", Switch), ("juniper", Switch), ("synology", Storage), ("qnap", Storage), ("brother", Printer), ("canon", Printer), ("seiko epson", Printer),
    ("epson", Printer), ("kyocera", Printer), ("lexmark", Printer), ("ricoh", Printer), ("xerox", Printer), ("zebra", Printer), ("hikvision", Camera),
    ("dahua", Camera), ("axis communications", Camera), ("reolink", Camera), ("sonos", Speaker), ("bose", Speaker), ("roku", Television),
    ("nintendo", Console), ("sony interactive", Console), ("philips lighting", Light), ("signify", Light), ("espressif", Home), ("tuya", Home),
    ("shelly", Home), ("allterco", Home), ("roborock", Home), ("raspberry", Board), ("siemens", Controller), ("beckhoff", Controller),
    ("wago", Controller), ("phoenix contact", Controller), ("rockwell", Controller), ("schneider", Controller), ("omron", Controller), ("b&r", Controller),
    ("vmware", Server), ("proxmox", Server), ("supermicro", Server), ("dell", Desktop), ("lenovo", Desktop), ("asustek", Desktop), ("micro-star", Desktop),
];

const SHORT: usize = 4;

pub fn kind(text: &str) -> Kind {
    let mut lines = text.split('\n').map(str::to_lowercase);
    let about: Vec<String> = lines.by_ref().take(4).collect();
    about.iter().find_map(|line| find(line, WORDS))
        .or_else(|| lines.next().and_then(|maker| find(&maker, MAKERS)))
        .unwrap_or(Unknown)
}

fn find(line: &str, words: &[(&str, Kind)]) -> Option<Kind> {
    words.iter().find(|(word, _)| has_word(line, word)).map(|(_, kind)| *kind)
}

fn has_word(line: &str, word: &str) -> bool {
    line.match_indices(word).any(|(at, _)| {
        let is_joined = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        let before = line.get(..at).and_then(|s| s.chars().next_back());
        let after = line.get(at.saturating_add(word.len())..).and_then(|s| s.chars().next());
        !is_joined(before) && (word.len() > SHORT || !after.is_some_and(char::is_alphabetic))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_device_says_comes_before_its_maker() {
        for (text, expected) in [
            ("\nBrother DCP-T435W\n\n\nBrother Industries", Printer),
            ("\nSam's MacBook Pro\n\n\nApple", Laptop),
            ("Router\nMikroTik\nRB5009\nRouterOS 7.1\n", Router),
            ("\nDefault gateway\n\n\n", Router),
            ("PROFINET IO-Controller\nline4\n\n\nSiemens AG", Controller),
            ("\n192.168.1.9\n\n\nEspressif Inc.", Home),
            ("\niPad\n\n\n", Tablet),
            ("\nLiving Room TV\n\n\n", Television),
            ("\nHue Bridge\n\n\nSignify", Home),
            ("\nntvserver01\n\n\n", Unknown),
            ("", Unknown),
            ("\nżółw\n\n\nSynology Incorporated", Storage),
        ] {
            assert_eq!(kind(text), expected, "{text:?}");
        }
    }
}
