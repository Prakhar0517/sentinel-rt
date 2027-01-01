//! Settings that make an attack harder.

use super::{
    Area, Check, Fix, NotRead, Severity, ago, all, command, exposure::remote_desktop_is_on, fail,
    look, not_needed, pass, quoted, set, some,
};
use crate::{Defender, Facts, platform};

const SMB_SIGNING: &str =
    "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview";
const UAC: &str = "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration";
const RDS_POLICY: &str = "https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver";
const DEFENDER: &str =
    "https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference";
/// Where old versions of TLS are turned off.
const SCHANNEL: &str =
    r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";
/// The three rules that Microsoft calls standard protection: against bad
/// drivers, against stealing passwords from memory, and against hiding in WMI.
const STANDARD_RULES: &str = "56a863a9-875e-4185-98a7-b882c64b5ce5,9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2,e6db77e5-3df2-4cf1-b95a-636979351e5b";

pub const CHECKS: &[Check] = &[
    Check {
        id: "HARD-01",
        area: Area::Hardening,
        severity: Severity::High,
        title: "Version 1 of Windows file sharing is off",
        problem: "Version 1 of Windows file sharing is on",
        why: "SMB version 1 is from the 1980s and can't be made safe. WannaCry spread through it.",
        steps: "",
        careful: "Very old scanners, printers and storage devices know no other version. Update or replace them first.",
        reference: "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
        run: |facts, _| {
            if !facts.smb_server()?.smb1 {
                return pass("It is off.").ok();
            }
            let switch = |to| format!("Set-SmbServerConfiguration -EnableSMB1Protocol {to} -Force");
            fail(["This computer still offers it to others."])
                .fix(command(switch("$false"), switch("$true")))
                .ok()
        },
    },
    Check {
        id: "HARD-02",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Connections to shared folders here must be signed",
        problem: "Connections to shared folders here need no signature",
        why: "Without a signature, someone on the network can slip between two computers and act with the rights of whoever connects.",
        steps: "",
        careful: "Some old scanners and storage devices can't sign. Try one of them first. Copying large files may take a little longer.",
        reference: SMB_SIGNING,
        run: |facts, _| {
            if facts.smb_server()?.signing_required {
                return pass("A signature is required.").ok();
            }
            let switch =
                |to| format!("Set-SmbServerConfiguration -RequireSecuritySignature {to} -Force");
            fail(["This computer accepts connections without one."])
                .fix(command(switch("$true"), switch("$false")))
                .ok()
        },
    },
    Check {
        id: "HARD-03",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Connections from here to file servers must be signed",
        problem: "Connections from here to file servers need no signature",
        why: "Otherwise a false server can answer in place of the real one, and read or change what is copied.",
        steps: "",
        careful: "File servers and storage devices that can't sign can no longer be opened from here.",
        reference: SMB_SIGNING,
        run: |facts, _| {
            if facts.smb_client()?.signing_required {
                return pass("A signature is required.").ok();
            }
            let switch =
                |to| format!("Set-SmbClientConfiguration -RequireSecuritySignature {to} -Force");
            fail(["This computer also connects without one."])
                .fix(command(switch("$true"), switch("$false")))
                .ok()
        },
    },
    Check {
        id: "HARD-04",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "File servers that ask for no password are refused",
        problem: "File servers that ask for no password are accepted",
        why: "A guest connection can't be signed or encrypted. A false server needs no more than that to hand out infected files.",
        steps: "",
        careful: "Simple storage devices at home or in a workshop often work only this way.",
        reference: "https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3",
        run: |facts, _| {
            if !facts.smb_client()?.guest_allowed {
                return pass("They are refused.").ok();
            }
            let switch =
                |to| format!("Set-SmbClientConfiguration -EnableInsecureGuestLogons {to} -Force");
            fail(["This computer connects to them."])
                .fix(command(switch("$false"), switch("$true")))
                .ok()
        },
    },
    Check {
        id: "HARD-05",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "The old forms of NTLM are refused",
        problem: "The old forms of NTLM are still accepted",
        why: "NTLM proves a password without sending it. Recordings of its first version can be turned back into the password within hours.",
        steps: "",
        careful: "Old devices and programs that know only the first version can no longer sign in here.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level",
        run: |facts, _| {
            let build = facts.machine()?.build;
            match facts.number("lm_compatibility")? {
                Some(level @ 0..=2) => fail([format!("Level {level}: this computer itself still uses the first version.")])
                    .severity(Severity::High)
                    .fix(set(facts, "lm_compatibility", 5)?)
                    .ok(),
                Some(5) => pass("Level 5: only version 2 is used and accepted.").ok(),
                _ if build >= 26100 => pass("This version of Windows no longer has the first version.").ok(),
                _ => fail(["This computer uses only version 2, but still accepts the first version from others."])
                    .fix(set(facts, "lm_compatibility", 5)?)
                    .ok(),
            }
        },
    },
    Check {
        id: "HARD-06",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Passwords in memory are protected from other programs",
        problem: "Passwords in memory aren't protected from other programs",
        why: "Windows keeps the passwords of signed-in people in the memory of one program, LSASS. With one stolen administrator password from there, attackers move on to the next computer.",
        steps: "",
        careful: "Old smart card, password or VPN software that plugs into the Windows sign-in may stop working. Before Windows 11 22H2 and Server 2025, a computer with Secure Boot also keeps this setting in its firmware, and undoing it takes a tool from Microsoft.",
        reference: "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection",
        run: |facts, _| {
            let setting = facts.number("lsa_protection")?;
            let started = facts
                .events
                .as_ref()
                .is_some_and(|e| e.count("Microsoft-Windows-Wininit", &[12]) > 0);
            if matches!(setting, Some(1 | 2)) || (setting.is_none() && started) {
                return pass("LSASS runs as a protected process.").ok();
            }
            // 2 is the same without the firmware lock, but only newer versions know it.
            let value = if facts.machine()?.build >= 22621 { 2 } else { 1 };
            fail(["Any program with administrator rights can read them."])
                .fix(set(facts, "lsa_protection", value)?.with_restart())
                .ok()
        },
    },
    Check {
        id: "HARD-07",
        area: Area::Hardening,
        severity: Severity::High,
        title: "Windows keeps no readable passwords in memory",
        problem: "Windows keeps readable passwords in memory",
        why: "An old sign-in method called WDigest needs the real password. Attackers turn it on to collect passwords in plain text.",
        steps: "",
        careful: "",
        reference: "https://support.microsoft.com/en-us/security/microsoft-security-advisory-update-to-improve-credentials-protection-and-management-may-13-2014",
        run: |facts, _| {
            if facts.number("wdigest")? != Some(1) {
                return pass("WDigest keeps none.").ok();
            }
            fail([
                "WDigest is set to keep them. Nobody needs this today: find out who turned it on.",
            ])
            .fix(set(facts, "wdigest", 0)?)
            .ok()
        },
    },
    Check {
        id: "HARD-08",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Credential Guard protects domain passwords",
        problem: "Credential Guard isn't running",
        why: "It keeps the secrets of domain accounts in a part of memory that even an administrator of this computer can't read.",
        steps: "Turn it on by group policy (Computer Configuration, Administrative Templates, System, Device Guard, Turn On Virtualization Based Security) or with Intune, and restart. In a virtual machine, turn on virtualization-based security in its own settings first.",
        careful: "It needs a 64-bit processor with virtualization and, in a virtual machine, a host that passes it on. Saved passwords no longer work for Remote Desktop, and old sign-in methods stop working.",
        reference: "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure",
        run: |facts, _| {
            let machine = facts.machine()?;
            let edition = machine.edition.as_deref().unwrap_or_default();
            if facts.is_domain_controller()? {
                return not_needed("Microsoft advises against it on domain controllers.").ok();
            }
            if !machine.in_domain && !machine.in_entra {
                return not_needed("This computer isn't in a domain or in Entra ID.").ok();
            }
            if !facts.is_server()?
                && !["Enterprise", "Education", "ServerRdsh"].iter().any(|e| edition.contains(e))
            {
                return not_needed("This edition of Windows doesn't include it.").ok();
            }
            let guard = facts.credential_guard()?;
            if guard.services.contains(&1) {
                return pass("It is running.").ok();
            }
            fail([match guard.virtualization {
                2 => "It isn't running, although the protected memory it needs is there.",
                1 => "It isn't running. The protected memory it needs is set up, but doesn't run either.",
                _ => "It isn't running, and neither is the protected memory it needs.",
            }])
            .ok()
        },
    },
    Check {
        id: "HARD-09",
        area: Area::Hardening,
        severity: Severity::High,
        title: "Programs don't get administrator rights without asking",
        problem: "Programs get administrator rights without asking",
        why: "User Account Control separates everyday work from administration. Without it, every program an administrator opens, even an e-mail attachment, controls the whole computer.",
        steps: "",
        careful: "Programs that were written for a computer without it may ask for permission from now on.",
        reference: UAC,
        run: |facts, _| {
            if facts.number("uac")? != Some(0) {
                return pass("User Account Control is on.").ok();
            }
            fail(["User Account Control is off."]).fix(set(facts, "uac", 1)?.with_restart()).ok()
        },
    },
    Check {
        id: "HARD-10",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Administrators are asked before something big changes",
        problem: "Administrators aren't asked before something big changes",
        why: "The question is the last chance to stop a program that wants full rights. It appears on a dimmed screen that other programs can't click on.",
        steps: "",
        careful: "Programs that install software by themselves while someone is signed in will now show a question.",
        reference: UAC,
        run: |facts, _| {
            let silent = facts.number("uac_admin_prompt")? == Some(0);
            let plain = facts.number("uac_secure_desktop")? == Some(0);
            let mut found = vec![];
            let mut fixes = vec![];
            if silent {
                found.push("Administrators are never asked.");
                fixes.push(set(facts, "uac_admin_prompt", 5)?);
            }
            if plain {
                found.push("The question appears on the normal screen, where another program could answer it.");
                fixes.push(set(facts, "uac_secure_desktop", 1)?);
            }
            match all(fixes) {
                None => pass("They are asked, on a screen of its own.").ok(),
                Some(fix) => fail(found).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "HARD-11",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Local accounts have no administrator rights over the network",
        problem: "Local accounts have administrator rights over the network",
        why: "Many computers have a local administrator with the same password. Without this limit, one stolen password opens them all.",
        steps: "",
        careful: "Tools that manage this computer with a local account instead of a domain account stop working.",
        reference: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction",
        run: |facts, _| {
            if facts.number("uac_remote_local_accounts")? != Some(1) {
                return pass("The limit is in place.").ok();
            }
            fail(["The limit is switched off."])
                .fix(set(facts, "uac_remote_local_accounts", 0)?)
                .ok()
        },
    },
    Check {
        id: "HARD-12",
        area: Area::Hardening,
        severity: Severity::High,
        title: "Remote Desktop checks who you are before it opens a screen",
        problem: "Remote Desktop opens a screen before it checks who you are",
        why: "Network Level Authentication asks for the password first. Without it, anyone who can reach the port gets a sign-in screen, and holes such as BlueKeep work without a password.",
        steps: "",
        careful: "Very old Remote Desktop programs can't do this.",
        reference: "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access",
        run: |facts, _| {
            if !remote_desktop_is_on(facts)? {
                return not_needed("Remote Desktop is turned off.").ok();
            }
            let (policy, own) = (facts.number("rdp_nla_policy")?, facts.number("rdp_nla")?);
            if policy.or(own) == Some(1) {
                return pass("It does.").ok();
            }
            let which = if policy.is_some() { "rdp_nla_policy" } else { "rdp_nla" };
            fail(["It shows a sign-in screen to everyone who connects."])
                .fix(set(facts, which, 1)?)
                .ok()
        },
    },
    Check {
        id: "HARD-13",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "Forgotten Remote Desktop sessions are closed",
        problem: "Forgotten Remote Desktop sessions stay open",
        why: "A session that someone only disconnected goes on for weeks, with its rights and its passwords in memory.",
        steps: "",
        careful: "Programs left running in a disconnected session are closed after an hour.",
        reference: RDS_POLICY,
        run: |facts, _| {
            if !facts.is_server()? || !remote_desktop_is_on(facts)? {
                return not_needed("This matters on servers with Remote Desktop.").ok();
            }
            if let [product, ..] = platform::desktops(facts)[..] {
                return not_needed(format!("{product} has its own settings for this.")).ok();
            }
            match facts.number("rdp_disconnected_limit")? {
                Some(limit) if limit > 0 => {
                    pass(format!("They are closed after {} minutes.", limit / 60_000)).ok()
                }
                _ => fail(["They stay open until the next restart."])
                    .fix(set(facts, "rdp_disconnected_limit", 3_600_000)?)
                    .ok(),
            }
        },
    },
    Check {
        id: "HARD-14",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "Files can't leave through a remote session unnoticed",
        problem: "May files leave through a remote session?",
        why: "In a Remote Desktop session, people can copy files to their own computer through a connected drive or the clipboard.",
        steps: "If users here don't need their own drives and the clipboard, turn both off in the policies of your desktop product, or in group policy under Remote Desktop Session Host, Device and Resource Redirection.",
        careful: "",
        reference: RDS_POLICY,
        run: |facts, _| {
            facts.services()?;
            facts.registry()?;
            if !platform::is_session_host(facts) {
                return not_needed("This isn't a session host.").ok();
            }
            let desktops = platform::desktops(facts);
            if desktops.iter().any(|d| d.starts_with("Citrix") || d.starts_with("Omnissa")) {
                return not_needed("The policies of Citrix or Horizon decide this.").ok();
            }
            let mut open = vec![];
            for (setting, what) in
                [("rdp_no_drives", "connected drives"), ("rdp_no_clipboard", "the clipboard")]
            {
                if facts.number(setting)? != Some(1) {
                    open.push(what);
                }
            }
            if open.is_empty() {
                return pass("Connected drives and the clipboard are off.").ok();
            }
            look([format!(
                "Windows allows {} here. The settings of the host pool can still forbid it.",
                open.join(" and ")
            )])
            .ok()
        },
    },
    Check {
        id: "HARD-15",
        area: Area::Hardening,
        severity: Severity::High,
        title: "An antivirus watches every file as it is opened",
        problem: "No antivirus watches the files",
        why: "This is the protection that stops most malware before it starts.",
        steps: "",
        careful: "If another antivirus is meant to run here, repair that one instead. Two at once slow each other down.",
        reference: DEFENDER,
        run: |facts, _| {
            let others = platform::other_antivirus(facts);
            let defender = match facts.defender() {
                Ok(defender) if defender.antivirus && defender.real_time => {
                    return pass("Microsoft Defender is on.").ok();
                }
                _ if !others.is_empty() => {
                    return pass(format!("In charge: {}.", others.join(", "))).ok();
                }
                Ok(defender) => defender,
                Err(why) => {
                    let installed = facts.features()?.iter().any(|f| f == "Windows-Defender");
                    return if installed || !facts.is_server()? {
                        Err(why)
                    } else {
                        fail(["Defender isn't installed, and no other antivirus was found."]).ok()
                    };
                }
            };
            let found = if defender.antivirus {
                "Microsoft Defender is installed, but its constant protection is off."
            } else {
                "Microsoft Defender is off, and no other antivirus was found."
            };
            let switch = |to| format!("Set-MpPreference -DisableRealtimeMonitoring {to}");
            fail([found]).fix(command(switch("$false"), switch("$true"))).ok()
        },
    },
    Check {
        id: "HARD-16",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "The antivirus knows the latest malware",
        problem: "The antivirus doesn't know the latest malware",
        why: "New malware appears every hour. Defender normally updates itself several times a day.",
        steps: "",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/powershell/module/defender/update-mpsignature",
        run: |facts, now| {
            let Some(defender) = active_defender(facts)? else {
                return not_needed("Another antivirus is in charge. Look at its own console.").ok();
            };
            let Some(updated) = defender.signatures_at else {
                return Err(NotRead("Defender didn't say when it was updated".into()));
            };
            let age = now.duration_since(updated).as_hours() / 24;
            if age < 3 {
                return pass(format!("Updated {}.", ago(updated, now))).ok();
            }
            let severity = if age > 7 { Severity::High } else { Severity::Medium };
            let fix = Fix { run: vec!["Update-MpSignature".into()], undo: vec![], restart: false };
            fail([format!("Last updated {}.", ago(updated, now))]).severity(severity).fix(fix).ok()
        },
    },
    Check {
        id: "HARD-17",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Malware can't switch the antivirus off",
        problem: "Malware could switch the antivirus off",
        why: "The first thing that ransomware does is to turn Defender off. Tamper protection refuses that, even to an administrator.",
        steps: "Open Windows Security, Virus and threat protection, Manage settings, and turn on Tamper Protection. For many computers, use Intune or the Defender portal. There is no command for it, and that is the point.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection",
        run: |facts, _| match active_defender(facts)? {
            None => not_needed("Another antivirus is in charge.").ok(),
            Some(defender) if defender.tamper_protection => pass("Tamper protection is on.").ok(),
            Some(_) => fail(["Tamper protection is off."]).ok(),
        },
    },
    Check {
        id: "HARD-18",
        area: Area::Hardening,
        severity: Severity::High,
        title: "The antivirus isn't told to look away from big areas",
        problem: "The antivirus is told to look away from a big area",
        why: "Exclusions are meant for single folders, such as those of a database. Malware needs only one wide exclusion to hide in, and likes to add its own.",
        steps: "",
        careful: "A program may have asked for the exclusion because scanning slowed it down. Exclude only its own data folder then.",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/common-exclusion-mistakes-microsoft-defender-antivirus",
        run: |facts, _| {
            let Some(defender) = active_defender(facts)? else {
                return not_needed("Another antivirus is in charge. Look at its own exclusions.")
                    .ok();
            };
            let lists = [
                ("ExclusionPath", &defender.excluded_paths, wide_path as fn(&str) -> bool),
                ("ExclusionExtension", &defender.excluded_types, wide_type),
                ("ExclusionProcess", &defender.excluded_processes, wide_process),
            ];
            let total: usize = lists.iter().map(|(_, list, _)| list.len()).sum();
            if lists.iter().any(|(_, list, _)| list.iter().any(|entry| entry.starts_with("N/A"))) {
                return Err(NotRead("only an administrator may see the exclusions".into()));
            }
            let (mut found, mut fixes) = (vec![], vec![]);
            for (kind, list, is_wide) in lists {
                for entry in list.iter().filter(|entry| is_wide(entry)) {
                    found.push(format!("Not scanned: {entry}"));
                    let change = |verb| format!("{verb}-MpPreference -{kind} {}", quoted(entry));
                    fixes.push(command(change("Remove"), change("Add")));
                }
            }
            match all(fixes) {
                None if total == 0 => pass("There are no exclusions.").ok(),
                None => pass(format!("{total} exclusions, none of them wide.")).ok(),
                Some(fix) => fail(some(found, 12)).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "HARD-19",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "The antivirus asks Microsoft about unknown files",
        problem: "The antivirus doesn't ask Microsoft about unknown files",
        why: "With cloud protection, Defender can stop malware that is only minutes old. It can also refuse unwanted extras that come with free software.",
        steps: "",
        careful: "Defender then sends facts about suspicious files to Microsoft. Check that your organization allows this.",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/enable-cloud-protection-microsoft-defender-antivirus",
        run: |facts, _| {
            let Some(defender) = active_defender(facts)? else {
                return not_needed("Another antivirus is in charge.").ok();
            };
            let (mut found, mut fixes) = (vec![], vec![]);
            if defender.cloud == 0 {
                found.push("Cloud protection is off.");
                fixes.push(command(
                    "Set-MpPreference -MAPSReporting Advanced",
                    "Set-MpPreference -MAPSReporting Disabled",
                ));
            }
            if defender.unwanted_apps == 0 {
                found.push("Unwanted extras are let through.");
                fixes.push(command(
                    "Set-MpPreference -PUAProtection Enabled",
                    "Set-MpPreference -PUAProtection Disabled",
                ));
            }
            match all(fixes) {
                None => pass("Both are on.").ok(),
                Some(fix) => fail(found).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "HARD-20",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "Typical tricks of attackers are blocked",
        problem: "Typical tricks of attackers aren't blocked",
        why: "Attack surface reduction rules stop behavior instead of files. Three of them are Microsoft's standard protection: against known bad drivers, against stealing passwords from memory, and against hiding in WMI.",
        steps: "",
        careful: "Some management software hides in WMI for good reasons. If you use any, try the rules on one computer first.",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview",
        run: |facts, _| {
            let Some(defender) = active_defender(facts)? else {
                return not_needed("Another antivirus is in charge.").ok();
            };
            if defender.attack_surface_rules > 0 {
                return pass(format!("{} rules are set to block.", defender.attack_surface_rules))
                    .ok();
            }
            let on = format!(
                "Add-MpPreference -AttackSurfaceReductionRules_Ids {STANDARD_RULES} -AttackSurfaceReductionRules_Actions Enabled,Enabled,Enabled"
            );
            let off =
                format!("Remove-MpPreference -AttackSurfaceReductionRules_Ids {STANDARD_RULES}");
            fail(["No such rule is set to block."]).fix(command(on, off)).ok()
        },
    },
    Check {
        id: "HARD-21",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Windows records what PowerShell scripts do",
        problem: "Windows doesn't record what PowerShell scripts do",
        why: "Most attacks use PowerShell, because it is already there. With this record you can see afterwards what was run, even if it was disguised.",
        steps: "",
        careful: "Passwords written inside a script end up in the log as well.",
        reference: "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows",
        run: |facts, _| {
            if facts.number("script_block_logging")? == Some(1) {
                return pass("Every script is recorded.").ok();
            }
            fail(["Only scripts that look suspicious are recorded."])
                .fix(set(facts, "script_block_logging", 1)?)
                .ok()
        },
    },
    Check {
        id: "HARD-22",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "The old PowerShell 2.0 is gone",
        problem: "The old PowerShell 2.0 is still here",
        why: "It knows nothing of today's recording and malware checks. Attackers start it on purpose to stay unseen.",
        steps: "",
        careful: "A very old script or program may ask for it by name.",
        reference: "https://support.microsoft.com/en-us/topic/powershell-2-0-removal-from-windows-fe6d1edc-2ed2-4c33-b297-afe82a64200a",
        run: |facts, _| {
            if !facts.features()?.iter().any(|f| f.starts_with("MicrosoftWindowsPowerShellV2")) {
                return pass("It isn't installed.").ok();
            }
            let feature = "-Online -FeatureName MicrosoftWindowsPowerShellV2 -NoRestart";
            fail(["It is still installed."])
                .fix(command(
                    format!("Disable-WindowsOptionalFeature {feature}"),
                    format!("Enable-WindowsOptionalFeature {feature} -All"),
                ))
                .ok()
        },
    },
    Check {
        id: "HARD-23",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Old versions of TLS are off",
        problem: "Old versions of TLS are still accepted",
        why: "TLS encrypts connections. Versions 1.0 and 1.1 have known weaknesses, and standards for card payments and many audits forbid them. In all released versions of Windows they are on unless someone turned them off.",
        steps: "",
        careful: "Old clients and programs written for .NET 4.5 or earlier may fail to connect. Look at the Schannel events in the System log for a few days afterwards.",
        reference: "https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings",
        run: |facts, _| {
            let tls = facts.tls()?;
            let old = ["SSL 3.0", "TLS 1.0", "TLS 1.1"].into_iter().filter_map(|version| {
                let entry = tls.iter().find(|t| t.version == version && t.side == "Server")?;
                // SSL 3.0 is off unless someone turned it on.
                let on = match entry.enabled {
                    Some(value) => value != 0,
                    None => version != "SSL 3.0",
                };
                on.then_some(entry)
            });
            let old: Vec<_> = old.collect();
            let fixes = old.iter().map(|entry| {
                let path = quoted(&format!(r"{SCHANNEL}\{}\Server", entry.version));
                let mut run = vec![format!(
                    "if (-not (Test-Path {path})) {{ New-Item {path} -Force | Out-Null }}"
                )];
                let mut undo = vec![];
                for (name, value, before) in [
                    ("Enabled", 0, entry.enabled),
                    ("DisabledByDefault", 1, entry.disabled_by_default),
                ] {
                    run.push(format!(
                        "Set-ItemProperty -Path {path} -Name {name} -Value {value} -Type DWord"
                    ));
                    undo.push(match before {
                        None => format!("Remove-ItemProperty -Path {path} -Name {name}"),
                        Some(value) => format!(
                            "Set-ItemProperty -Path {path} -Name {name} -Value {value} -Type DWord"
                        ),
                    });
                }
                Fix { run, undo, restart: true }
            });
            match all(fixes) {
                None => pass("This computer offers only TLS 1.2 and newer.").ok(),
                Some(fix) => {
                    let names: Vec<_> = old.iter().map(|entry| entry.version.as_str()).collect();
                    fail([format!("Programs here can still offer {}.", names.join(" and "))])
                        .fix(fix)
                        .ok()
                }
            }
        },
    },
    Check {
        id: "HARD-24",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Windows doesn't ask the whole network for a name",
        problem: "Windows asks the whole network when it can't find a name",
        why: "When DNS knows no answer, Windows asks every computer nearby (LLMNR). An attacker answers \"that's me\" and collects passwords.",
        steps: "",
        careful: "In a small network without a DNS server, computers may no longer find each other by name.",
        reference: "https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient",
        run: |facts, _| {
            if facts.number("llmnr")? == Some(0) {
                return pass("LLMNR is off.").ok();
            }
            fail(["LLMNR is on, as Windows sets it by default."]).fix(set(facts, "llmnr", 0)?).ok()
        },
    },
    Check {
        id: "HARD-25",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "NetBIOS, the older way to ask for a name, is off",
        problem: "NetBIOS, the older way to ask for a name, is on",
        why: "It can be abused in the same way as LLMNR.",
        steps: "",
        careful: "Very old devices and programs find each other only by NetBIOS names.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/settcpipnetbios-method-in-class-win32-networkadapterconfiguration",
        run: |facts, _| {
            let on: Vec<_> =
                facts.adapters()?.iter().filter(|a| a.netbios.is_some_and(|n| n != 2)).collect();
            let fixes = on.iter().map(|adapter| {
                let switch = |to| format!(
                    "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'Index={}' | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]{to} }}",
                    adapter.index
                );
                command(switch(2), switch(adapter.netbios.unwrap_or(0)))
            });
            match all(fixes) {
                None => pass("It is off on every network card.").ok(),
                Some(fix) => {
                    fail(on.iter().map(|a| format!("It is on for {}.", a.name))).fix(fix).ok()
                }
            }
        },
    },
    Check {
        id: "HARD-26",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "Strangers can't list accounts and shared folders",
        problem: "Strangers can list accounts or shared folders",
        why: "With a list of names, guessing passwords gets much easier.",
        steps: "",
        careful: "Very old systems in the domain may need this list.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-anonymous-enumeration-of-sam-accounts-and-shares",
        run: |facts, _| {
            let (mut found, mut fixes, mut severity) = (vec![], vec![], Severity::Low);
            if facts.number("restrict_anonymous_sam")? == Some(0) {
                found.push("They can list all accounts.");
                fixes.push(set(facts, "restrict_anonymous_sam", 1)?);
                severity = Severity::High;
            }
            if facts.number("everyone_includes_anonymous")? == Some(1) {
                found.push("They have every right that \"Everyone\" has.");
                fixes.push(set(facts, "everyone_includes_anonymous", 0)?);
                severity = Severity::High;
            }
            if facts.number("restrict_anonymous")?.unwrap_or(0) == 0 {
                found.push("They can list shared folders.");
                fixes.push(set(facts, "restrict_anonymous", 1)?);
            }
            match all(fixes) {
                None => pass("They can't.").ok(),
                Some(fix) => fail(found).severity(severity).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "HARD-27",
        area: Area::Hardening,
        severity: Severity::High,
        title: "Ordinary users can't install software with full rights",
        problem: "Ordinary users can install software with full rights",
        why: "With \"always install elevated\", any user can turn a small installer file into full control of this computer. Microsoft itself warns against it.",
        steps: "",
        careful: "Users who installed software this way need another one, such as Intune or Configuration Manager.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated",
        run: |facts, _| {
            let machine = facts.number("always_elevated_machine")? == Some(1);
            if !(machine && facts.number("always_elevated_user")? == Some(1)) {
                return pass("They can't.").ok();
            }
            fail(["\"Always install elevated\" is on for the computer and the user."])
                .fix(set(facts, "always_elevated_machine", 0)?)
                .ok()
        },
    },
    Check {
        id: "HARD-28",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Remote management never sends passwords in the open",
        problem: "Remote management may send passwords in the open",
        why: "WinRM can be told to accept plain passwords and connections without encryption. Anyone on the network can then read along.",
        steps: "",
        careful: "Tools that are set to \"basic\" sign-in, such as some Linux automation, must change to Kerberos, certificates or HTTPS first.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management",
        run: |facts, _| {
            let running = facts
                .services()?
                .iter()
                .any(|s| s.name == "WinRM" && s.state.as_deref() == Some("Running"));
            if !running {
                return not_needed("Remote management isn't running.").ok();
            }
            let (mut found, mut fixes, mut severity) = (vec![], vec![], Severity::Medium);
            for (policy, own, item, what) in [
                (
                    "winrm_unencrypted_policy",
                    "winrm_unencrypted",
                    r"AllowUnencrypted",
                    "It accepts connections without encryption.",
                ),
                (
                    "winrm_basic_policy",
                    "winrm_basic",
                    r"Auth\Basic",
                    "It accepts passwords in a form that anyone can read.",
                ),
            ] {
                if let Some(value) = facts.number(policy)? {
                    if value == 1 {
                        found.push(what);
                        fixes.push(set(facts, policy, 0)?);
                    }
                } else if facts.number(own)? == Some(1) {
                    found.push(what);
                    let switch = |to| {
                        format!(
                            r"Set-Item -Path WSMan:\localhost\Service\{item} -Value {to} -Force"
                        )
                    };
                    fixes.push(command(switch("$false"), switch("$true")));
                }
            }
            if found.len() == 2 {
                severity = Severity::High;
            }
            match all(fixes) {
                None => pass("It accepts neither.").ok(),
                Some(fix) => fail(found).severity(severity).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "HARD-29",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "The print service is off where nobody prints",
        problem: "The print service runs, although this server prints for nobody",
        why: "It runs with full rights and has had many serious holes, such as PrintNightmare. Most servers never print.",
        steps: "",
        careful: "Nothing can be printed on this server any more, not even into a PDF file. Some programs need it for reports.",
        reference: "https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server",
        run: |facts, _| {
            if !facts.is_server()? {
                return not_needed("People print from a PC.").ok();
            }
            if platform::is_session_host(facts) || platform::roles(facts).contains(&"Print server")
            {
                return not_needed("People print from this server.").ok();
            }
            let running = facts
                .services()?
                .iter()
                .any(|s| s.name == "Spooler" && s.state.as_deref() == Some("Running"));
            if !running {
                return pass("It isn't running.").ok();
            }
            fail(["It is running."])
                .fix(Fix {
                    run: vec![
                        "Stop-Service -Name Spooler -Force".into(),
                        "Set-Service -Name Spooler -StartupType Disabled".into(),
                    ],
                    undo: vec![
                        "Set-Service -Name Spooler -StartupType Automatic".into(),
                        "Start-Service -Name Spooler".into(),
                    ],
                    restart: false,
                })
                .ok()
        },
    },
    Check {
        id: "HARD-30",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "Nothing starts by itself from a USB stick",
        problem: "Programs on a USB stick can start by themselves",
        why: "A lost stick in the car park is an old trick that still works.",
        steps: "",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-autoplay",
        run: |facts, _| {
            if facts.is_server()? {
                return not_needed("This matters on PCs.").ok();
            }
            if facts.number("autorun")? == Some(255) {
                return pass("AutoPlay is off for every kind of drive.").ok();
            }
            fail(["AutoPlay is on for some kinds of drives."]).fix(set(facts, "autorun", 255)?).ok()
        },
    },
    Check {
        id: "HARD-31",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Drivers with known holes are refused",
        problem: "Drivers with known holes are accepted",
        why: "Attackers bring along an old driver with a hole and use it to switch off every protection. Windows has a list of such drivers.",
        steps: "",
        careful: "An old tuning or hardware monitoring program may stop working.",
        reference: "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules",
        run: |facts, _| {
            let integrity =
                facts.credential_guard.as_ref().is_some_and(|guard| guard.services.contains(&2));
            let by_default = facts.machine()?.build >= 22621;
            match facts.number("driver_blocklist")? {
                Some(1) => pass("They are.").ok(),
                _ if integrity => pass("They are, because memory integrity is on.").ok(),
                None if by_default => pass("They are, as Windows sets it by default.").ok(),
                _ => fail(["The list isn't used."])
                    .fix(set(facts, "driver_blocklist", 1)?.with_restart())
                    .ok(),
            }
        },
    },
    Check {
        id: "HARD-32",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Only genuine Windows can start",
        problem: "Nothing checks that Windows is genuine when it starts",
        why: "Secure Boot checks every part before it starts. Malware that loads before Windows can't be seen or removed by an antivirus.",
        steps: "Turn on Secure Boot in the firmware of the computer, or in the settings of the virtual machine (generation 2 on Hyper-V, Trusted Launch on Azure).",
        careful: "Changing an existing computer can stop it from starting, so make a backup first.",
        reference: "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot",
        run: |facts, _| match facts.number("secure_boot")? {
            Some(1) => pass("Secure Boot is on.").ok(),
            Some(_) => fail(["Secure Boot is off."]).ok(),
            None => fail(["This computer starts in the old way (BIOS), which has no Secure Boot."])
                .severity(Severity::Low)
                .ok(),
        },
    },
    Check {
        id: "HARD-33",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "Secure Boot has its new certificates",
        problem: "Secure Boot still has its old certificates",
        why: "The certificates from 2011 expired between June and October 2026. A computer without the new ones still starts, but gets no more fixes for the moment before Windows starts.",
        steps: "Windows normally replaces them by itself. If it is stuck, update the firmware of the computer or the host, restart, and look for event 1808 of TPM-WMI in the System log.",
        careful: "Keep the BitLocker recovery key at hand.",
        reference: "https://support.microsoft.com/en-us/topic/registry-key-updates-for-secure-boot-windows-devices-with-it-managed-updates-a7be69c9-4634-42e1-9ca1-df06f43f360d",
        run: |facts, _| {
            if facts.number("secure_boot")? != Some(1) {
                return not_needed("Secure Boot isn't on.").ok();
            }
            match facts.setting("secure_boot_2023")?.text() {
                Some("Updated") => pass("They are in place.").ok(),
                Some("InProgress") => fail(["The update began, but hasn't finished. Look for errors of TPM-WMI in the System log."]).ok(),
                Some("NotStarted") => fail(["The update hasn't begun."]).ok(),
                _ => Err(NotRead("Windows doesn't say. A newer monthly update may be missing".into())),
            }
        },
    },
    Check {
        id: "HARD-34",
        area: Area::Hardening,
        severity: Severity::Medium,
        title: "A stolen disk can't be read",
        problem: "A stolen disk can be read",
        why: "Without BitLocker, whoever takes the disk out of this computer can read everything on it.",
        steps: "Save the recovery key somewhere else first. Then turn on BitLocker in the Control Panel, with Intune or by group policy.",
        careful: "Without the recovery key, a repair can cost you all data.",
        reference: "https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/",
        run: |facts, _| {
            let drives = facts.encryption()?;
            let open: Vec<_> =
                drives.iter().filter(|d| d.protection != 1).map(|d| d.letter.as_str()).collect();
            if open.is_empty() {
                return pass("BitLocker protects every drive.").ok();
            }
            let found = format!("Not encrypted by BitLocker: {}.", open.join(", "));
            if let Some(host) = platform::host(facts) {
                return not_needed(format!("{found} This is a virtual machine, so what counts is the storage of its host ({host}).")).ok();
            }
            let severity = if facts.is_server()? { Severity::Low } else { Severity::Medium };
            fail([found]).severity(severity).ok()
        },
    },
    Check {
        id: "HARD-35",
        area: Area::Hardening,
        severity: Severity::Low,
        title: "The screen locks when nobody is there",
        problem: "The screen stays open when nobody is there",
        why: "An unlocked screen gives a passer-by all the rights of the person who left.",
        steps: "",
        careful: "Leave it out where a screen must always be visible, such as in a control room.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-machine-inactivity-limit",
        run: |facts, _| match facts.number("screen_lock_seconds")? {
            Some(seconds @ 1..=900) => {
                pass(format!("It locks after {} minutes.", seconds.div_euclid(60).max(1))).ok()
            }
            Some(seconds) if seconds > 900 => {
                fail([format!("It locks only after {} minutes.", seconds / 60)])
                    .fix(set(facts, "screen_lock_seconds", 900)?.with_restart())
                    .ok()
            }
            _ => fail([
                "This computer sets no limit. A screen saver with a password may still lock it.",
            ])
            .fix(set(facts, "screen_lock_seconds", 900)?.with_restart())
            .ok(),
        },
    },
    Check {
        id: "HARD-36",
        area: Area::Hardening,
        severity: Severity::High,
        title: "No password for automatic sign-in is stored",
        problem: "A password for automatic sign-in is stored",
        why: "With automatic sign-in, the password stands in the registry in readable form. Every user of this computer can look it up.",
        steps: "",
        careful: "After a restart, someone has to sign in by hand. For kiosks, use assigned access or Microsoft's Autologon tool, which hides the password.",
        reference: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon",
        run: |facts, _| {
            if !*facts.auto_logon_password()? {
                return pass("None is stored.").ok();
            }
            let on = facts.number("auto_logon")? == Some(1);
            let setting = facts.setting("auto_logon")?;
            let path = quoted(&setting.path);
            let mut fix = Fix {
                run: vec![format!("Remove-ItemProperty -Path {path} -Name DefaultPassword")],
                undo: vec!["# This program never read the password, so it can't put it back. Note it first if you need it.".into()],
                restart: false,
            };
            if on {
                let switch = |to| {
                    format!("Set-ItemProperty -Path {path} -Name AutoAdminLogon -Value '{to}'")
                };
                fix = command(switch("0"), switch("1")).and(fix);
            }
            let state = if on {
                "Automatic sign-in is on, and its"
            } else {
                "Automatic sign-in is off, but a"
            };
            fail([format!("{state} password is stored in readable form.")]).fix(fix).ok()
        },
    },
    Check {
        id: "HARD-37",
        area: Area::Hardening,
        severity: Severity::High,
        title: "No file from the installation still holds a password",
        problem: "A file from the installation still holds a password",
        why: "Files that answer the questions of Windows setup often contain the password of an administrator, hardly disguised.",
        steps: "",
        careful: "If the same password is used on other computers, change it there too.",
        reference: "https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview",
        run: |facts, _| {
            let files = facts.setup_files_with_passwords()?;
            let fixes = files.iter().map(|file| Fix {
                run: vec![format!("Remove-Item -LiteralPath {}", quoted(file))],
                undo: vec!["# A deleted file can't be brought back. Copy it to a safe place first if you need it.".into()],
                restart: false,
            });
            match all(fixes) {
                None => pass("None was found.").ok(),
                Some(fix) => {
                    fail(files.iter().map(|file| format!("{file} holds a password."))).fix(fix).ok()
                }
            }
        },
    },
];

/// Defender, unless another antivirus is in charge.
fn active_defender(facts: &Facts) -> Result<Option<&Defender>, NotRead> {
    let others = !platform::other_antivirus(facts).is_empty();
    match facts.defender() {
        Ok(defender) => Ok(Some(defender).filter(|d| d.antivirus || !others)),
        Err(_) if others => Ok(None),
        Err(why) => Err(why),
    }
}

/// A whole drive, or a place where ordinary users and downloads put files.
fn wide_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let path = path.trim_end_matches(['*', '\\']);
    let is_drive = path.len() == 2 && path.ends_with(':');
    let whole = [
        r"c:\windows",
        r"c:\windows\system32",
        r"c:\users",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata",
        "%systemroot%",
        "%userprofile%",
        "%programdata%",
    ];
    let ends = [
        r"\temp",
        r"\tmp",
        r"\downloads",
        r"\appdata",
        r"\appdata\local",
        r"\appdata\roaming",
        "%temp%",
    ];
    path.is_empty()
        || is_drive
        || whole.contains(&path)
        || ends.iter().any(|end| path.ends_with(end))
}

/// A kind of file that can be malware.
fn wide_type(extension: &str) -> bool {
    let extension = extension.to_ascii_lowercase();
    let programs =
        ["exe", "dll", "com", "scr", "bat", "cmd", "ps1", "vbs", "js", "hta", "msi", "sys", "*"];
    programs.contains(&extension.trim_start_matches(['.', '*']).trim()) || extension.trim() == "*"
}

/// A program of Windows that attackers use to run their own commands.
fn wide_process(process: &str) -> bool {
    let name = process.rsplit('\\').next().unwrap_or(process).to_ascii_lowercase();
    [
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "svchost.exe",
        "explorer.exe",
        "*",
    ]
    .contains(&name.as_str())
}
