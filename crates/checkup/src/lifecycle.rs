//! Until when Microsoft repairs a product. Dates are from learn.microsoft.com/lifecycle
//! and the Windows release information pages, read on 2 January 2027.

use jiff::civil::{Date, date};

use crate::Machine;

/// A product, and the last day on which it gets free security updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Support {
    pub product: String,
    pub ends: Date,
    /// Until when updates can be bought, if they can.
    pub paid_until: Option<Date>,
}

/// The support of this version of Windows. `None` if it isn't in the table,
/// because it is newer than this program or a test version.
pub fn windows(machine: &Machine) -> Option<Support> {
    let edition = machine.edition.as_deref().unwrap_or_default();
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
            (26300, _) => {
                ("Windows 11 26H2", for_edition(date(2028, 10, 10), date(2029, 10, 9)), None)
            }
            (28000, _) => {
                ("Windows 11 26H1", for_edition(date(2028, 3, 14), date(2029, 3, 13)), None)
            }
            (26200, _) => {
                ("Windows 11 25H2", for_edition(date(2027, 10, 12), date(2028, 10, 10)), None)
            }
            (26100, _) => {
                ("Windows 11 24H2", for_edition(date(2026, 10, 13), date(2027, 10, 12)), None)
            }
            (22631, _) => {
                ("Windows 11 23H2", for_edition(date(2025, 11, 11), date(2026, 11, 10)), None)
            }
            (22621, _) => {
                ("Windows 11 22H2", for_edition(date(2024, 10, 8), date(2025, 10, 14)), None)
            }
            (22000, _) => {
                ("Windows 11 21H2", for_edition(date(2023, 10, 10), date(2024, 10, 8)), None)
            }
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

/// The support of a program, by the name in the list of installed software.
/// Only for well-known products whose dates are published.
pub fn software(name: &str) -> Option<Support> {
    let support = |product: String, ends| Some(Support { product, ends, paid_until: None });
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
    let dotnet = [
        "Microsoft .NET Runtime - ",
        "Microsoft .NET Core Runtime - ",
        "Microsoft Windows Desktop Runtime - ",
        "Microsoft ASP.NET Core ",
    ];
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn machine(build: u32, product_type: u8, edition: &str) -> Machine {
        Machine {
            name: "PC".into(),
            domain: None,
            in_domain: false,
            in_entra: false,
            product_type,
            os: "Windows".into(),
            edition: Some(edition.into()),
            release: None,
            build,
            revision: 1,
            architecture: None,
            language: None,
            time_zone: None,
            installed_at: None,
            started_at: None,
            manufacturer: None,
            model: None,
            cpu: None,
            cores: 1,
            memory_mb: 1,
            memory_free_mb: 1,
        }
    }

    #[test]
    fn servers_go_by_their_build() {
        let support = windows(&machine(14393, 3, "ServerStandard")).unwrap();
        assert_eq!(
            (support.product.as_str(), support.ends),
            ("Windows Server 2016", date(2027, 1, 12))
        );
        assert_eq!(
            windows(&machine(20348, 2, "ServerDatacenter")).unwrap().ends,
            date(2031, 10, 14)
        );
        assert_eq!(windows(&machine(26100, 3, "ServerStandard")).unwrap().ends, date(2034, 11, 14));
    }

    #[test]
    fn pcs_go_by_build_and_edition() {
        let ends = |build, edition| windows(&machine(build, 1, edition)).unwrap().ends;
        assert_eq!(ends(26100, "Professional"), date(2026, 10, 13));
        assert_eq!(ends(26100, "Enterprise"), date(2027, 10, 12));
        assert_eq!(
            ends(26100, "ServerRdsh"),
            date(2027, 10, 12),
            "Enterprise multi-session, as in AVD"
        );
        assert_eq!(ends(26100, "EnterpriseS"), date(2029, 10, 9), "long-term edition");
        assert_eq!(ends(26100, "IoTEnterpriseS"), date(2034, 10, 10));
        assert_eq!(ends(26300, "Core"), date(2028, 10, 10));
        assert_eq!(ends(19045, "Enterprise"), date(2025, 10, 14));
        assert_eq!(windows(&machine(19045, 1, "Professional")).unwrap().product, "Windows 10 22H2");
    }

    #[test]
    fn an_unknown_build_is_not_judged() {
        assert_eq!(windows(&machine(99999, 1, "Professional")), None);
        assert_eq!(windows(&machine(99999, 3, "ServerStandard")), None);
    }

    #[test]
    fn well_known_software_is_recognized_by_name() {
        let ends = |name| software(name).map(|s| s.ends);
        assert_eq!(ends("Microsoft SQL Server 2016 (64-bit)"), Some(date(2026, 7, 14)));
        assert_eq!(ends("Microsoft .NET Runtime - 6.0.36 (x64)"), Some(date(2024, 11, 12)));
        assert_eq!(
            ends("Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)"),
            Some(date(2026, 11, 10))
        );
        assert_eq!(
            ends("Microsoft Windows Desktop Runtime - 10.0.1 (x64)"),
            Some(date(2028, 11, 14))
        );
        assert_eq!(
            ends("Microsoft Office Professional Plus 2019 - en-us"),
            Some(date(2025, 10, 14))
        );
        assert_eq!(ends("Python 3.8.10 (64-bit)"), Some(date(2024, 10, 7)));
        assert_eq!(ends("Adobe Flash Player 32 NPAPI"), Some(date(2020, 12, 31)));
    }

    #[test]
    fn similar_names_are_left_alone() {
        for name in [
            "Microsoft SQL Server 2016 T-SQL Language Service",
            "Microsoft SQL Server Management Studio - 20.2",
            "Microsoft 365 Apps for enterprise - en-us",
            "Python Launcher",
            "Python 3.13.1 (64-bit)",
            "Notepad++ (64-bit x64)",
            "Microsoft .NET Framework 4.8 SDK",
            "Microsoft .NET SDK 11.0.100 (x64)",
        ] {
            assert_eq!(software(name).filter(|s| s.ends < date(2027, 1, 1)), None, "{name}");
        }
    }
}
