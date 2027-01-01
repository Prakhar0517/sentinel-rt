//! What kind of computer this is: where it runs, what it is for, and what protects it.

use crate::Facts;

/// Where this computer runs, such as on Azure or VMware. `None` for a real computer.
pub fn host(facts: &Facts) -> Option<&'static str> {
    let machine = facts.machine.as_ref()?;
    let text = |part: &Option<String>| part.as_deref().unwrap_or_default().to_ascii_lowercase();
    let (maker, model) = (text(&machine.manufacturer), text(&machine.model));
    let azure = has_service(facts, &["WindowsAzureGuestAgent", "RdAgent"])
        || facts.adapters.iter().flatten().any(|a| a.dns.iter().any(|dns| dns == "168.63.129.16"));
    Some(match (maker.as_str(), model.as_str()) {
        (_, model) if model.starts_with("cloud pc") => "Windows 365",
        ("microsoft corporation", "virtual machine") if azure => "Azure",
        ("microsoft corporation", "virtual machine") => "Hyper-V",
        (maker, _) if maker.starts_with("vmware") => "VMware",
        (maker, _) if maker.starts_with("amazon") => "AWS",
        (maker, _) if maker.starts_with("google") => "Google Cloud",
        (maker, _) if maker.starts_with("nutanix") => "Nutanix",
        (maker, model) if maker == "xen" && model.contains("domu") => "Citrix Hypervisor or Xen",
        (maker, _) if maker.starts_with("qemu") || maker.starts_with("red hat") => "KVM",
        (maker, _) if maker.starts_with("innotek") => "VirtualBox",
        _ => return None,
    })
}

/// The virtual desktop products whose sessions run here.
pub fn desktops(facts: &Facts) -> Vec<&'static str> {
    named(
        facts,
        &[
            ("Azure Virtual Desktop", &["RDAgentBootLoader"]),
            ("Citrix Virtual Apps and Desktops", &["BrokerAgent"]),
            ("Omnissa Horizon", &["WSNM"]),
            ("FSLogix profiles", &["frxsvc"]),
        ],
    )
}

/// Whether several people can have sessions here at once.
pub fn is_session_host(facts: &Facts) -> bool {
    facts.number("rdp_session_host").is_ok_and(|n| n == Some(1)) || !desktops(facts).is_empty()
}

/// Security products that run here besides Defender's antivirus.
pub fn protection(facts: &Facts) -> Vec<&'static str> {
    named(
        facts,
        &[
            ("Microsoft Defender for Endpoint", &["Sense"]),
            ("CrowdStrike Falcon", &["CSFalconService"]),
            ("SentinelOne", &["SentinelAgent"]),
            ("Sophos", &["Sophos Endpoint Defense Service", "Sophos MCS Agent"]),
            ("Trellix or McAfee", &["mfemms", "masvc", "mfeatp"]),
            ("Trend Micro", &["ds_agent", "ntrtscan", "TmCCSF"]),
            ("Symantec Endpoint Protection", &["SepMasterService"]),
            ("Carbon Black", &["CbDefense", "CarbonBlack"]),
            ("Cortex XDR", &["cyserver"]),
            ("Cylance", &["CylanceSvc"]),
            ("ESET", &["ekrn"]),
            ("Kaspersky", &["klnagent", "KAVFS"]),
            ("Bitdefender", &["EPSecurityService", "VSSERV"]),
            ("Azure Monitor agent", &["AzureMonitorAgent", "HealthService"]),
        ],
    )
}

/// Security products that replace Defender's antivirus.
pub fn other_antivirus(facts: &Facts) -> Vec<String> {
    let mut found: Vec<String> = facts
        .other_antivirus
        .iter()
        .flatten()
        .filter(|n| !n.contains("Defender"))
        .cloned()
        .collect();
    let not_antivirus = ["Microsoft Defender for Endpoint", "Azure Monitor agent"];
    found.extend(
        protection(facts).iter().filter(|n| !not_antivirus.contains(n)).map(|n| (*n).into()),
    );
    found.sort();
    found.dedup();
    found
}

/// What a server is for, by the parts of Windows that are turned on.
pub fn roles(facts: &Facts) -> Vec<&'static str> {
    let on = |name: &str| facts.features.iter().flatten().any(|f| f == name);
    [
        ("DirectoryServices-DomainController", "Domain controller"),
        ("DNS-Server-Full-Role", "DNS server"),
        ("DHCPServer", "DHCP server"),
        ("IIS-WebServer", "Web server (IIS)"),
        ("Microsoft-Hyper-V", "Hyper-V host"),
        ("Printing-Server-Role", "Print server"),
        ("AppServer", "Remote Desktop session host"),
        ("UpdateServices", "Update server (WSUS)"),
        ("ADCertificateServicesRole", "Certificate authority"),
        ("File-Services", "File server"),
    ]
    .into_iter()
    .filter_map(|(feature, role)| on(feature).then_some(role))
    .collect()
}

/// Programs for controlling this computer from elsewhere, and where each was found.
pub fn remote_control(facts: &Facts) -> Vec<(&'static str, String)> {
    const TOOLS: &[(&str, &[&str])] = &[
        ("AnyDesk", &["anydesk"]),
        ("TeamViewer", &["teamviewer"]),
        ("ScreenConnect (ConnectWise Control)", &["screenconnect", "connectwise control"]),
        ("Splashtop", &["splashtop"]),
        ("LogMeIn", &["logmein"]),
        ("GoTo", &["gotoassist", "gotomypc", "goto resolve"]),
        ("RustDesk", &["rustdesk"]),
        ("VNC", &["ultravnc", "tightvnc", "realvnc", "tigervnc", "vnc server", "uvnc"]),
        ("Atera", &["atera"]),
        ("NinjaOne", &["ninjarmm"]),
        ("Supremo", &["supremo"]),
        ("Ammyy Admin", &["ammyy"]),
        ("Radmin", &["radmin"]),
        ("DWService", &["dwagent"]),
        ("MeshCentral", &["mesh agent", "meshagent"]),
        ("Chrome Remote Desktop", &["chrome remote desktop", "chromoting"]),
        ("Zoho Assist", &["zoho assist", "zohomeeting"]),
        ("BeyondTrust", &["bomgar", "beyondtrust remote"]),
        ("DameWare", &["dameware"]),
        ("NetSupport", &["netsupport"]),
        ("SimpleHelp", &["simplehelp", "simple-help"]),
        ("RemotePC", &["remotepc"]),
    ];
    let services = facts.services.iter().flatten().map(|s| {
        let text = format!("{} {}", s.name, s.display.as_deref().unwrap_or_default());
        (text, format!("service {}", s.name))
    });
    let software = facts.software.iter().flatten();
    let software = software.map(|s| (s.name.clone(), format!("installed software {}", s.name)));
    let running = facts.ports.iter().flatten().filter_map(|p| p.process.clone());
    let running = running.map(|name| (name.clone(), format!("running program {name}")));
    let places: Vec<_> = services.chain(software).chain(running).collect();
    let find = |(tool, words): &(&'static str, &[&str])| {
        let named = |text: &str| words.iter().any(|w| text.to_ascii_lowercase().contains(w));
        places.iter().find(|(text, _)| named(text)).map(|(_, place)| (*tool, place.clone()))
    };
    TOOLS.iter().filter_map(find).collect()
}

fn named(facts: &Facts, known: &[(&'static str, &[&str])]) -> Vec<&'static str> {
    known.iter().filter(|(_, s)| has_service(facts, s)).map(|(product, _)| *product).collect()
}

fn has_service(facts: &Facts, names: &[&str]) -> bool {
    let is_one = |service: &str| names.iter().any(|name| service.eq_ignore_ascii_case(name));
    facts.services.iter().flatten().any(|service| is_one(&service.name))
}
