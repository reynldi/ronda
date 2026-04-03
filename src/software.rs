use crate::types::SoftwareEntry;

pub fn collect_installed_software() -> Vec<SoftwareEntry> {
    #[cfg(target_os = "macos")]
    {
        macos_software()
    }
    #[cfg(target_os = "linux")]
    {
        linux_software()
    }
    #[cfg(target_os = "windows")]
    {
        windows_software()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows"
    )))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn macos_software() -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    if let Ok(output) = std::process::Command::new("system_profiler")
        .args(["-json", "SPApplicationsDataType"])
        .output()
    {
        if output.status.success() {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout) {
                if let Some(arr) = val["SPApplicationsDataType"].as_array() {
                    for app in arr {
                        let name = app["_name"].as_str().unwrap_or("").to_string();
                        if name.is_empty() {
                            continue;
                        }
                        let ver = app["version"]
                            .as_str()
                            .map(|s| s.to_string())
                            .or_else(|| app["version"].as_f64().map(|f| f.to_string()));
                        out.push(SoftwareEntry {
                            name,
                            version: ver,
                            publisher: app["obtained_from"].as_str().map(String::from),
                            source: "system_profiler".into(),
                        });
                    }
                }
            }
        }
    }
    if out.is_empty() {
        if let Ok(entries) = std::fs::read_dir("/Applications") {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "app").unwrap_or(false) {
                    out.push(SoftwareEntry {
                        name: p.file_stem().map(|s| s.to_string_lossy().into()).unwrap_or_default(),
                        version: None,
                        publisher: None,
                        source: "/Applications".into(),
                    });
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn linux_software() -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    if let Ok(output) = std::process::Command::new("dpkg-query")
        .args(["-W", "-f", "${Package}\t${Version}\n"])
        .output()
    {
        if output.status.success() {
            let s = String::from_utf8_lossy(&output.stdout);
            for line in s.lines() {
                let mut parts = line.splitn(2, '\t');
                let name = parts.next().unwrap_or("").trim();
                let ver = parts.next().map(|x| x.trim().to_string());
                if !name.is_empty() {
                    out.push(SoftwareEntry {
                        name: name.into(),
                        version: ver,
                        publisher: None,
                        source: "dpkg".into(),
                    });
                }
            }
        }
    }
    if out.is_empty() {
        if let Ok(output) = std::process::Command::new("rpm").args(["-qa", "--qf", "%{NAME}\t%{VERSION}\n"]).output() {
            if output.status.success() {
                let s = String::from_utf8_lossy(&output.stdout);
                for line in s.lines() {
                    let mut parts = line.splitn(2, '\t');
                    let name = parts.next().unwrap_or("").trim();
                    let ver = parts.next().map(|x| x.trim().to_string());
                    if !name.is_empty() {
                        out.push(SoftwareEntry {
                            name: name.into(),
                            version: ver,
                            publisher: None,
                            source: "rpm".into(),
                        });
                    }
                }
            }
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn windows_software() -> Vec<SoftwareEntry> {
    use winreg::enums::*;
    use winreg::RegKey;
    let mut out = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];
    for p in paths {
        if let Ok(k) = hklm.open_subkey(p) {
            for name in k.enum_keys().filter_map(Result::ok) {
                if let Ok(sub) = k.open_subkey(&name) {
                    let disp: Result<String, _> = sub.get_value("DisplayName");
                    if let Ok(n) = disp {
                        let ver: Option<String> = sub.get_value("DisplayVersion").ok();
                        let pub_: Option<String> = sub.get_value("Publisher").ok();
                        out.push(SoftwareEntry {
                            name: n,
                            version: ver,
                            publisher: pub_,
                            source: "registry_uninstall".into(),
                        });
                    }
                }
            }
        }
    }
    out
}
