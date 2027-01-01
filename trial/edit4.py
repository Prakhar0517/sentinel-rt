p='/home/claude/sentinel-rt/crates/checkup/src/sddl.rs'
s=open(p).read()
s=s.replace('''pub fn writers(sddl: &str, kind: Kind) -> Vec<String> {
    todo!("{sddl} {kind:?}")
}
''','''pub fn writers(sddl: &str, kind: Kind) -> Vec<String> {
    let Some((_, list)) = sddl.split_once("D:") else { return vec![] };
    if list.starts_with("NO_ACCESS_CONTROL") {
        return vec!["Everyone".into()];
    }
    // What follows is about recording, not about rights.
    let list = list.split("S:(").next().unwrap_or(list);
    let wanted = TAKE_OVER | GENERIC_WRITE | GENERIC_ALL | ADD_OR_WRITE;
    let wanted = if kind == Kind::File { wanted | APPEND } else { wanted };
    let (mut denied, mut found) = (vec![], vec![]);
    for entry in list.split('(').skip(1).filter_map(|entry| entry.split(')').next()) {
        let fields: Vec<_> = entry.split(';').collect();
        let [kind, flags, rights, _, _, who, ..] = fields[..] else { continue };
        // IO: only for what is inside the folder, not for the folder itself.
        if flags.contains("IO") || rights_of(rights) & wanted == 0 {
            continue;
        }
        let Some(who) = ordinary(who) else { continue };
        if kind == "D" {
            denied.push(who);
        } else if kind.contains('A') && !denied.contains(&who) && !found.contains(&who) {
            found.push(who);
        }
    }
    found
}

/// A number such as `0x1200a9`, or pairs of letters such as `FRFX`.
fn rights_of(text: &str) -> u32 {
    if let Some(number) = text.strip_prefix("0x") {
        return u32::from_str_radix(number, 16).unwrap_or(u32::MAX);
    }
    let pair = |pair: &[u8]| match pair {
        b"FA" => 0x001f_01ff,
        b"FW" => 0x0012_0116,
        b"FR" => 0x0012_0089,
        b"FX" => 0x0012_00a0,
        b"GA" => GENERIC_ALL,
        b"GW" => GENERIC_WRITE,
        b"GR" => 0x8000_0000,
        b"GX" => 0x2000_0000,
        b"CC" => 0x1,
        b"DC" => ADD_OR_WRITE,
        b"LC" => APPEND,
        b"SW" => 0x8,
        b"RP" => 0x10,
        b"WP" => 0x20,
        b"DT" => 0x40,
        b"LO" => 0x80,
        b"CR" => 0x100,
        b"SD" => 0x0001_0000,
        b"RC" => 0x0002_0000,
        b"WD" => 0x0004_0000,
        b"WO" => 0x0008_0000,
        _ => 0,
    };
    text.as_bytes().chunks(2).map(pair).fold(0, |all, one| all | one)
}

/// The name of a group of ordinary users, or the SID of a person. `None` for
/// Windows itself and administrators.
fn ordinary(who: &str) -> Option<String> {
    let name = match who {
        "WD" | "S-1-1-0" => "Everyone",
        "AU" | "S-1-5-11" => "Authenticated Users",
        "BU" | "S-1-5-32-545" => "Users",
        "IU" | "S-1-5-4" => "Interactive",
        "NU" | "S-1-5-2" => "Network",
        "BG" | "S-1-5-32-546" => "Guests",
        "AN" | "S-1-5-7" => "Anonymous",
        "PU" | "S-1-5-32-547" => "Power Users",
        "RD" | "S-1-5-32-555" => "Remote Desktop Users",
        "AC" | "S-1-15-2-1" => "All Apps",
        "DU" => "Domain Users",
        // Accounts of this computer or of a domain. The last part says which.
        _ => match who.strip_prefix("S-1-5-21-")?.rsplit('-').next()? {
            "500" | "512" | "518" | "519" => return None,
            "513" => "Domain Users",
            _ => who,
        },
    };
    Some(name.to_owned())
}
''')
open(p,'w').write(s)
p='/home/claude/sentinel-rt/crates/checkup/src/lifecycle.rs'
s=open(p).read()
s=s.replace('''    todo!("{machine:?}")
}
''','''    let edition = machine.edition.as_deref().unwrap_or_default();
    let (product, ends, paid_until) = if machine.product_type == 1 {
        let long_term = edition.ends_with('S') || edition.ends_with("SN");
        let business = ["Enterprise", "Education", "IoTEnterprise", "ServerRdsh"];
        let business = business.iter().any(|name| edition.starts_with(name));
        let for_edition = |pro, enterprise| if business { enterprise } else { pro };
        match (machine.build, long_term) {
            (26100, true) if edition.starts_with("IoT") => {
                ("Windows 11 IoT Enterprise LTSC 2024", date(2034, 10, 10), None)
            }
            (26100, true) => ("Windows 11 Enterprise LTSC 2024", date(2029, 10, 9), None),
            (19044, true) if edition.starts_with("IoT") => {
                ("Windows 10 IoT Enterprise LTSC 2021", date(2032, 1, 13), None)
            }
            (19044, true) => ("Windows 10 Enterprise LTSC 2021", date(2027, 1, 12), None),
            (17763, true) => ("Windows 10 Enterprise LTSC 2019", date(2029, 1, 9), None),
            (14393, true) => ("Windows 10 Enterprise LTSB 2016", date(2026, 10, 13), None),
            (26300, _) => ("Windows 11 26H2", for_edition(date(2028, 10, 10), date(2029, 10, 9)), None),
            (28000, _) => ("Windows 11 26H1", for_edition(date(2028, 3, 14), date(2029, 3, 13)), None),
            (26200, _) => ("Windows 11 25H2", for_edition(date(2027, 10, 12), date(2028, 10, 10)), None),
            (26100, _) => ("Windows 11 24H2", for_edition(date(2026, 10, 13), date(2027, 10, 12)), None),
            (22631, _) => ("Windows 11 23H2", for_edition(date(2025, 11, 11), date(2026, 11, 10)), None),
            (22621, _) => ("Windows 11 22H2", for_edition(date(2024, 10, 8), date(2025, 10, 14)), None),
            (22000, _) => ("Windows 11 21H2", for_edition(date(2023, 10, 10), date(2024, 10, 8)), None),
            (19045, _) => ("Windows 10 22H2", date(2025, 10, 14), Some(date(2028, 10, 10))),
            (10240..19045, _) => ("an old version of Windows 10", date(2025, 10, 14), None),
            _ => return None,
        }
    } else {
        match machine.build {
            26100 => ("Windows Server 2025", date(2034, 11, 14), None),
            25398 => ("Windows Server, version 23H2", date(2025, 10, 24), None),
            20348 => ("Windows Server 2022", date(2031, 10, 14), None),
            17763 => ("Windows Server 2019", date(2029, 1, 9), None),
            14393 => ("Windows Server 2016", date(2027, 1, 12), Some(date(2030, 1, 8))),
            9200 | 9600 => ("Windows Server 2012", date(2023, 10, 10), None),
            _ => return None,
        }
    };
    Some(Support { product: product.into(), ends, paid_until })
}
''').replace('''    todo!("{name}")
}
''','''    let support = |product: String, ends| Some(Support { product, ends, paid_until: None });
    if let Some(year) = name.strip_prefix("Microsoft SQL Server ") {
        // The product itself, and not one of its many tools.
        let (year, rest) = year.split_at_checked(4)?;
        let itself = ["", " (64-bit)", " (32-bit)"].contains(&rest);
        let ends = match year {
            "2012" => date(2022, 7, 12),
            "2014" => date(2024, 7, 9),
            "2016" => date(2026, 7, 14),
            "2017" => date(2027, 10, 12),
            "2019" => date(2030, 1, 8),
            "2022" => date(2033, 1, 11),
            _ => return None,
        };
        return if itself { support(format!("SQL Server {year}"), ends) } else { None };
    }
    let dotnet = ["Microsoft .NET Runtime - ", "Microsoft .NET Core Runtime - ",
        "Microsoft Windows Desktop Runtime - ", "Microsoft ASP.NET Core "];
    if let Some(version) = dotnet.iter().find_map(|start| name.strip_prefix(start)) {
        let version = version.split(' ').next()?;
        let mut numbers = version.split('.');
        let (major, minor) = (numbers.next()?, numbers.next()?);
        let ends = match major {
            "2" | "3" => date(2022, 12, 13),
            "5" => date(2022, 5, 10),
            "6" => date(2024, 11, 12),
            "7" => date(2024, 5, 14),
            "8" | "9" => date(2026, 11, 10),
            "10" | "11" => date(2028, 11, 14),
            _ => return None,
        };
        return support(format!(".NET {major}.{minor}"), ends);
    }
    if let Some(version) = name.strip_prefix("Python ") {
        let mut numbers = version.split(['.', ' ']);
        let ends = match (numbers.next()?, numbers.next()?) {
            ("2", _) => date(2020, 1, 1),
            ("3", "6") => date(2021, 12, 23),
            ("3", "7") => date(2023, 6, 27),
            ("3", "8") => date(2024, 10, 7),
            ("3", "9") => date(2025, 10, 31),
            _ => return None,
        };
        return support(name.split(" (").next()?.to_owned(), ends);
    }
    let has = |words: &[&str]| words.iter().all(|word| name.contains(word));
    for (words, product, ends) in [
        (&["Microsoft Office", " 2013"][..], "Office 2013", date(2023, 4, 11)),
        (&["Microsoft Office", " 2016"], "Office 2016", date(2025, 10, 14)),
        (&["Microsoft Office", " 2019"], "Office 2019", date(2025, 10, 14)),
        (&["Microsoft Office", " 2021"], "Office 2021", date(2026, 10, 13)),
        (&["Microsoft Exchange Server 2016"], "Exchange Server 2016", date(2025, 10, 14)),
        (&["Microsoft Exchange Server 2019"], "Exchange Server 2019", date(2025, 10, 14)),
        (&["Microsoft SharePoint", " 2016"], "SharePoint Server 2016", date(2026, 7, 14)),
        (&["Microsoft SharePoint", " 2019"], "SharePoint Server 2019", date(2026, 7, 14)),
        (&["Microsoft Silverlight"], "Silverlight", date(2021, 10, 12)),
        (&["Adobe Flash Player"], "Flash Player", date(2020, 12, 31)),
    ] {
        if has(words) {
            return support(product.into(), ends);
        }
    }
    None
}
''')
open(p,'w').write(s)
