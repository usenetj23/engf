
use super::version::Version;
use super::Product;
use crate::packages::Keg;
use crate::wire::Writer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Installer {
    Unknown,
    Homebrew,
    MacPorts,
    Uv,
    Pyenv,
    Nvm,
    Fnm,
    Volta,
    Mise,
    Asdf,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Program {
    pub product: Product,
    pub version: Option<String>,
    pub installer: Installer,
    pub package: Option<String>,
}

const FOLDERS: [(&str, &str, Product, Installer); 12] = [
    ("/uv/python/", "cpython-", Product::Python, Installer::Uv),
    ("/.pyenv/versions/", "", Product::Python, Installer::Pyenv),
    ("/.nvm/versions/node/", "v", Product::Node, Installer::Nvm),
    ("/fnm/node-versions/", "v", Product::Node, Installer::Fnm),
    ("/.fnm/node-versions/", "v", Product::Node, Installer::Fnm),
    ("/.volta/tools/image/node/", "", Product::Node, Installer::Volta),
    ("/mise/installs/node/", "", Product::Node, Installer::Mise),
    ("/mise/installs/python/", "", Product::Python, Installer::Mise),
    ("/.asdf/installs/nodejs/", "", Product::Node, Installer::Asdf),
    ("/.asdf/installs/python/", "", Product::Python, Installer::Asdf),
    ("/node-", "", Product::Node, Installer::Unknown),
    ("/python-", "", Product::Python, Installer::Unknown),
];

impl Program {
    pub fn of(path: &str, port: Option<(&str, &str)>, stated: Option<&str>) -> Option<Program> {
        if let Some(keg) = Keg::of(path) {
            return packaged(path, keg.name, keg.version, Installer::Homebrew);
        }
        if let Some((name, version)) = port {
            return packaged(path, name, version, Installer::MacPorts);
        }
        FOLDERS.into_iter().find_map(|folder| in_folder(path, folder)).or_else(|| by_name(path, stated))
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[self.product as u8, self.installer as u8]);
        for text in [&self.version, &self.package] {
            super::write_text(&mut w, text.as_deref());
        }
        w.bytes
    }
}

fn packaged(path: &str, name: &str, version: &str, installer: Installer) -> Option<Program> {
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"@+._-".contains(&b)) {
        return None;
    }
    let (base, _) = name.split_once('@').unwrap_or((name, ""));
    let product = match base.trim_end_matches(|c: char| c.is_ascii_digit()) {
        "python" => Product::Python,
        "node" | "nodejs" => Product::Node,
        "openssl" => Product::OpenSsl,
        "curl" => Product::Curl,
        "openssh" => Product::OpenSsh,
        _ => return None,
    };
    if named(path) != Some(product) {
        return None;
    }
    let version = version.split_once('_').map_or(version, |(before, _)| before);
    Some(Program { product, version: known(version), installer, package: Some(name.to_owned()) })
}

fn known(version: &str) -> Option<String> {
    Version::read(version).map(|_| version.trim_start_matches('v').to_owned())
}

fn in_folder(path: &str, (marker, prefix, product, installer): (&str, &str, Product, Installer)) -> Option<Program> {
    let (_, after) = path.split_once(marker)?;
    let (folder, inner) = after.split_once('/')?;
    let numbered = folder.strip_prefix(prefix)?;
    let is_own = match product {
        Product::Node => inner == "bin/node" || inner == "installation/bin/node",
        _ => named(path) == Some(product) && !inner.contains("-packages/"),
    };
    if !is_own {
        return None;
    }
    let version = numbered.split(['+', '-']).next().and_then(known)?;
    Some(Program { product, version: Some(version), installer, package: None })
}

fn named(path: &str) -> Option<Product> {
    let name = path.rsplit('/').next()?;
    let name = name.strip_suffix('t').filter(|rest| rest.ends_with(|c: char| c.is_ascii_digit())).unwrap_or(name);
    Some(match name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "python" | "Python" => Product::Python,
        "node" => Product::Node,
        "openssl" => Product::OpenSsl,
        "curl" => Product::Curl,
        "ssh" | "sshd" | "sftp" | "scp" | "ssh-agent" | "ssh-add" | "ssh-keygen" | "ssh-keyscan" | "sshd-session" | "sshd-auth" | "sftp-server" => Product::OpenSsh,
        _ => return None,
    })
}

fn defined(header: &str, name: &str) -> Option<String> {
    header.lines().find_map(|line| {
        let mut words = line.split_ascii_whitespace();
        let is_it = words.next() == Some("#define") && words.next() == Some(name);
        words.next().filter(|_| is_it).map(|value| value.trim_matches('"').to_owned())
    })
}

fn by_name(path: &str, stated: Option<&str>) -> Option<Program> {
    let product = named(path)?;
    let version = match product {
        Product::Python => stated.and_then(|text| defined(text, "PY_VERSION").map_or_else(|| known(text), |version| known(&version))),
        Product::Node => stated.and_then(|text| {
            let number = |name: &str| defined(text, name).filter(|n| n.bytes().all(|b| b.is_ascii_digit()));
            known(&format!("{}.{}.{}", number("NODE_MAJOR_VERSION")?, number("NODE_MINOR_VERSION")?, number("NODE_PATCH_VERSION")?))
        }),
        _ => None,
    };
    Some(Program { product, version, installer: Installer::Unknown, package: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str) -> Option<(Product, Option<String>, Installer)> {
        Program::of(path, None, None).map(|p| (p.product, p.version, p.installer))
    }

    #[test]
    fn reads_the_folders_of_each_tool() {
        let home = "/Users/me/";
        for (path, product, version, installer) in [
            ("/opt/homebrew/Cellar/python@3.15/3.15.3_1/Frameworks/Python.framework/Versions/3.15/bin/python3.15", Product::Python, "3.15.3", Installer::Homebrew),
            ("/opt/homebrew/Cellar/openssl@3/3.6.1/bin/openssl", Product::OpenSsl, "3.6.1", Installer::Homebrew),
            ("/opt/homebrew/Cellar/openssh/10.6p1/bin/ssh", Product::OpenSsh, "10.6p1", Installer::Homebrew),
            (&format!("{home}.local/share/uv/python/cpython-3.13.15-macos-aarch64-none/bin/python3.13"), Product::Python, "3.13.15", Installer::Uv),
            (&format!("{home}.local/share/uv/python/cpython-3.15.0+freethreaded-macos-aarch64-none/bin/python3.15t"), Product::Python, "3.15.0", Installer::Uv),
            (&format!("{home}.pyenv/versions/3.12.1/bin/python3.12"), Product::Python, "3.12.1", Installer::Pyenv),
            (&format!("{home}.nvm/versions/node/v24.22.3/bin/node"), Product::Node, "24.22.3", Installer::Nvm),
            (&format!("{home}.local/share/fnm/node-versions/v22.1.0/installation/bin/node"), Product::Node, "22.1.0", Installer::Fnm),
            (&format!("{home}.volta/tools/image/node/22.1.0/bin/node"), Product::Node, "22.1.0", Installer::Volta),
            (&format!("{home}.local/share/mise/installs/python/3.12.1/bin/python3.12"), Product::Python, "3.12.1", Installer::Mise),
            (&format!("{home}.asdf/installs/nodejs/20.1.0/bin/node"), Product::Node, "20.1.0", Installer::Asdf),
            (&format!("{home}tools/node-v26.1.0-darwin-arm64/bin/node"), Product::Node, "26.1.0", Installer::Unknown),
            (&format!("{home}tools/node-26.15.1-darwin-arm64/bin/node"), Product::Node, "26.15.1", Installer::Unknown),
            (&format!("{home}tools/python-3.14.9+20261021-darwin-arm64/bin/python3.14"), Product::Python, "3.14.9", Installer::Unknown),
        ] {
            assert_eq!(read(path), Some((product, Some(version.to_owned()), installer)), "{path}");
        }
    }

    #[test]
    fn what_the_path_does_not_say_stays_unknown() {
        for path in ["/usr/local/bin/node", "/Users/me/.pyenv/versions/myenv/bin/python3.12", "/Users/me/.local/share/uv/python/pypy-3.10.1-macos/bin/python3.10"] {
            assert_eq!(read(path).unwrap().1, None, "{path}");
        }
        for path in ["", "/", "/opt/homebrew/Cellar/jq/1.8.2/bin/jq", "/Applications/Python Tutor.app/Contents/MacOS/Tutor", "/Users/me/node-v26.1.0-darwin-arm64",
            "/Users/me/.nvm/versions/node/v24.22.3/lib/node_modules/@openai/codex/vendor/bin/codex",
            "/Users/me/.pyenv/versions/3.12.1/lib/python3.12/site-packages/ruff/bin/ruff",
            "/opt/homebrew/Cellar/node/26.1.0/lib/node_modules/npm/bin/helper"] {
            assert_eq!(read(path), None, "{path}");
        }
        assert_eq!(read("/Users/me/.nvm/versions/node/v24.22.3/lib/node_modules/node/bin/node").unwrap().1, None);
        let framework = "/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python";
        assert_eq!(Program::of(framework, None, Some("3.13.9")).unwrap().version.as_deref(), Some("3.13.9"));
        assert_eq!(Program::of("/usr/local/bin/node", None, Some("3.13.9")).unwrap().version, None);
    }

    #[test]
    fn a_header_states_the_version() {
        let of = |path: &str, header: &str| Program::of(path, None, Some(header)).unwrap().version;
        let python = "/* Version */\n#define PY_MAJOR_VERSION\t3\n#define PY_VERSION      \t\"3.13.15\"\n";
        assert_eq!(of("/Applications/A.app/Contents/Resources/python/bin/python3.13", python).as_deref(), Some("3.13.15"));
        let node = "#define NODE_MAJOR_VERSION 26\n#define NODE_MINOR_VERSION 15\n#define NODE_PATCH_VERSION 1\n";
        assert_eq!(of("/opt/x/bin/node", node).as_deref(), Some("26.15.1"));
        assert_eq!(of("/opt/x/bin/node", "#define NODE_MAJOR_VERSION 26\n"), None);
        assert_eq!(of("/opt/x/bin/python3", "#define PY_VERSION"), None);
    }

    #[test]
    fn reads_a_port() {
        let port = Program::of("/opt/local/Library/Frameworks/x/bin/python3.13", Some(("python313", "3.13.9_2")), None).unwrap();
        assert_eq!((port.product, port.version.as_deref(), port.package.as_deref()), (Product::Python, Some("3.13.9"), Some("python313")));
        assert_eq!(Program::of("/opt/local/bin/python3", Some(("python@3; rm x", "3.13.9")), None), None);
        assert_eq!(Program::of("/opt/local/bin/jq", Some(("jq", "1.8")), None), None);
    }
}
