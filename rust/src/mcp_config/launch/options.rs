
pub struct Known {
    switches: &'static [&'static str],
    values: &'static [&'static str],
}

impl Known {
    pub fn is_switch(&self, option: &str) -> bool {
        self.switches.contains(&option)
    }
}

pub fn option_and_value(word: &str) -> (&str, Option<&str>) {
    match word.split_once('=') {
        Some((option, value)) if word.starts_with('-') => (option, Some(value)),
        _ => (word, None),
    }
}

pub fn after_option<'a, 'b>(words: &'b [&'a str], known: &Known) -> Option<&'b [&'a str]> {
    let (word, after) = words.split_first()?;
    let (option, value) = option_and_value(word);
    if value.is_some() || known.is_switch(option) {
        return Some(after);
    }
    if known.values.contains(&option) {
        return Some(after.get(1..).unwrap_or(&[]));
    }
    let is_glued = !word.starts_with("--") && word.len() > 2 && known.values.iter().any(|value| value.len() == 2 && word.starts_with(value));
    let is_last = after.first().is_none_or(|next| next.starts_with('-'));
    (is_glued || is_last).then_some(after)
}

const NODE_VALUES: &[&str] = &[
    "-p", "--package", "-c", "--call", "-w", "--workspace", "--registry", "--cache", "--prefix", "--userconfig", "--globalconfig", "--loglevel",
    "--script-shell", "--otp", "--before", "--shell", "--tag", "--node-options", "--proxy", "--https-proxy", "--cafile", "-C",
];
const NODE_SWITCHES: &[&str] = &[
    "--", "-y", "--yes", "-q", "--quiet", "-s", "--silent", "-d", "--verbose", "--no", "--no-install", "--ignore-existing", "--prefer-offline",
    "--prefer-online", "--offline", "--ignore-scripts", "--workspaces", "-ws", "--include-workspace-root", "--no-audit", "--no-fund",
    "--no-update-notifier", "--foreground-scripts", "--force", "-f", "-g", "--global", "--legacy-peer-deps",
];
pub const NPX: Known = Known { switches: NODE_SWITCHES, values: NODE_VALUES };
pub const NPM: Known = NPX;
pub const BUN: Known = Known { switches: &["--", "--bun", "-b", "--no-install", "--verbose", "--silent", "-y", "--yes"], values: &["-p", "--package", "--cwd"] };
pub const PNPM: Known = Known {
    switches: &["--", "-c", "--shell-mode", "-s", "--silent", "-y", "--yes", "--offline", "--prefer-offline", "--ignore-workspace"],
    values: &["--package", "--allow-build", "--cpu", "--os", "--libc", "--env-file", "-C", "--dir", "--reporter", "--loglevel", "--registry", "--config"],
};
pub const YARN: Known = Known { switches: &["--", "-q", "--quiet"], values: &["-p", "--package", "--cwd"] };

pub const PYTHON: Known = Known {
    switches: &[
        "--", "--isolated", "--no-env-file", "--lfs", "--no-index", "-U", "--upgrade", "--no-sources", "--reinstall", "--compile-bytecode",
        "--no-build-isolation", "--no-build", "--no-binary", "--require-build-hashes", "--no-require-build-hashes", "-n", "--no-cache", "--refresh",
        "--managed-python", "--no-managed-python", "--no-python-downloads", "-q", "--quiet", "-v", "--verbose", "--system-certs", "--native-tls",
        "--offline", "--no-progress", "--no-config", "--active", "--all-extras", "--all-groups", "--all-packages", "--exact", "--frozen", "--gui-script",
        "--locked", "--no-default-groups", "--no-dev", "--dev", "--no-editable", "--no-project", "--no-sync", "--only-dev", "-m", "--module", "-s", "--script",
        "--system-site-packages",
    ],
    values: &[
        "--from", "--spec", "-w", "--with", "--with-editable", "--with-requirements", "-c", "--constraints", "-b", "--build-constraints", "--overrides",
        "--env-file", "--python-platform", "--torch-backend", "--index", "--default-index", "-i", "--index-url", "--extra-index-url", "-f",
        "--find-links", "--index-strategy", "--keyring-provider", "-P", "--upgrade-package", "--upgrade-group", "--resolution", "--prerelease",
        "--prerelease-package", "--fork-strategy", "--exclude-newer", "--exclude-newer-package", "--no-sources-package", "--reinstall-package",
        "--link-mode", "-C", "--config-setting", "--config-settings-package", "--no-build-isolation-package", "--no-build-package",
        "--no-binary-package", "--cache-dir", "--refresh-package", "-p", "--python", "--color", "--allow-insecure-host", "--directory", "--project",
        "--config-file", "--extra", "--group", "--no-extra", "--no-group", "--only-group", "--package", "--no-editable-package", "--pip-args",
    ],
};

pub const DENO: Known = Known {
    switches: &[
        "--", "-A", "--allow-all", "-q", "--quiet", "-r", "--reload", "--no-prompt", "--no-lock", "--no-config", "--no-check", "--cached-only", "--no-remote", "--unstable",
        "--check", "--watch", "--no-clear-screen", "--env-file", "--no-npm", "--node-modules-dir", "--vendor", "--no-code-cache", "-P", "-R", "--allow-read",
        "-W", "--allow-write", "-I", "--allow-import", "-N", "--allow-net", "-E", "--allow-env", "-S", "--allow-sys", "--allow-run", "--allow-ffi",
        "--allow-scripts", "--deny-read", "--deny-write", "--deny-net", "--deny-env", "--deny-sys", "--deny-run", "--deny-ffi", "--deny-import",
    ],
    values: &["-c", "--config", "--import-map", "--cert", "--location", "--preload", "--seed", "-L", "--log-level", "--ext", "--port", "--host", "--min-dep-age", "--require", "--conditions"],
};

pub const DOCKER: Known = Known {
    switches: &["-D", "--debug", "--tls", "--tlsverify", "--remote", "-r"],
    values: &["-c", "--context", "-H", "--host", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey", "--connection", "--url", "-n", "--namespace"],
};
pub const DOCKER_RUN: Known = Known {
    switches: &[
        "--interactive", "--tty", "--detach", "--rm", "--init", "--privileged", "--read-only", "--publish-all", "--no-healthcheck",
        "--oom-kill-disable", "--quiet", "--sig-proxy", "--disable-content-trust", "--use-api-socket", "--replace", "--tls-verify", "--no-hosts",
        "--no-hostname", "--rmi", "--env-host", "--http-proxy", "--help",
    ],
    values: &[
        "--add-host", "--annotation", "--attach", "--blkio-weight", "--blkio-weight-device", "--cap-add", "--cap-drop", "--cgroup-parent", "--cgroupns",
        "--cidfile", "--cpu-count", "--cpu-percent", "--cpu-period", "--cpu-quota", "--cpu-rt-period", "--cpu-rt-runtime", "--cpu-shares", "--cpus",
        "--cpuset-cpus", "--cpuset-mems", "--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops",
        "--device-write-bps", "--device-write-iops", "--dns", "--dns-option", "--dns-search", "--domainname", "--entrypoint", "--env", "--env-file",
        "--expose", "--gpus", "--group-add", "--health-cmd", "--health-interval", "--health-retries", "--health-start-interval",
        "--health-start-period", "--health-timeout", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "--label", "--label-file", "--link",
        "--link-local-ip", "--log-driver", "--log-opt", "--mac-address", "--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness",
        "--mount", "--name", "--network", "--net", "--network-alias", "--oom-score-adj", "--pid", "--pids-limit", "--platform", "--publish", "--pull",
        "--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit",
        "--umask", "--user", "--userns", "--uts", "--volume", "--volume-driver", "--volumes-from", "--workdir",
    ],
};

pub const WRAPPERS: [(&str, Known, usize); 10] = [
    ("env", Known { switches: &["-", "-i", "-0", "-v", "--"], values: &["-u", "-P", "-C", "-S"] }, 0),
    ("sudo", Known { switches: &["-E", "-H", "-n", "-S", "-i", "-s", "-b", "-k", "--"], values: &["-u", "-g", "-p", "-C", "-h", "-D"] }, 0),
    ("timeout", Known { switches: &["--foreground", "--preserve-status", "-v", "--verbose", "-f", "-p", "--"], values: &["-s", "--signal", "-k", "--kill-after"] }, 1),
    ("gtimeout", Known { switches: &["--foreground", "--preserve-status", "-v", "--verbose", "-f", "-p", "--"], values: &["-s", "--signal", "-k", "--kill-after"] }, 1),
    ("caffeinate", Known { switches: &["-d", "-i", "-m", "-s", "-u", "--"], values: &["-t", "-w"] }, 0),
    ("nice", Known { switches: &["--"], values: &["-n"] }, 0),
    ("exec", Known { switches: &["-c", "-l", "--"], values: &["-a"] }, 0),
    ("command", Known { switches: &["-p", "--"], values: &[] }, 0),
    ("nohup", Known { switches: &["--"], values: &[] }, 0),
    ("time", Known { switches: &["-p", "-l", "-h", "--"], values: &["-o"] }, 0),
];
