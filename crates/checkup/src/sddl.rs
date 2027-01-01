//! Who may change a file or folder, from the compact form in which Windows
//! writes permissions (SDDL).

/// Rights that let someone change a file, or put a new one into a folder.
const ADD_OR_WRITE: u32 = 0x2;
const APPEND: u32 = 0x4;
/// Rights that let someone give themselves every other right.
const TAKE_OVER: u32 = 0x000c_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    /// A folder, and who may put files into it.
    Folder,
    /// A folder, and who may make another folder in it.
    Parent,
}

/// The accounts other than administrators and Windows itself that may change
/// this file, or add files to this folder. Groups have names, people their SID.
pub fn writers(sddl: &str, kind: Kind) -> Vec<String> {
    let Some((_, list)) = sddl.split_once("D:") else { return vec![] };
    if list.starts_with("NO_ACCESS_CONTROL") {
        return vec!["Everyone".into()];
    }
    // What follows is about recording, not about rights.
    let list = list.split("S:(").next().unwrap_or(list);
    let wanted = TAKE_OVER | GENERIC_WRITE | GENERIC_ALL;
    let wanted = match kind {
        Kind::File => wanted | ADD_OR_WRITE | APPEND,
        Kind::Folder => wanted | ADD_OR_WRITE,
        // The same bit that lets someone append to a file.
        Kind::Parent => wanted | APPEND,
    };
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

/// The SID of a group of ordinary users.
pub fn sid(writer: &str) -> Option<&'static str> {
    Some(match writer {
        "Everyone" => "S-1-1-0",
        "Authenticated Users" => "S-1-5-11",
        "Users" => "S-1-5-32-545",
        "Interactive" => "S-1-5-4",
        "Network" => "S-1-5-2",
        "Guests" => "S-1-5-32-546",
        "Anonymous" => "S-1-5-7",
        "Power Users" => "S-1-5-32-547",
        "Remote Desktop Users" => "S-1-5-32-555",
        _ => return None,
    })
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

/// Groups that every ordinary user is in.
pub fn is_everyone(writer: &str) -> bool {
    !writer.starts_with("S-1-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(rights: &str) -> Vec<String> {
        writers(&format!("O:SYG:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA){rights}"), Kind::File)
    }

    fn folder(rights: &str) -> Vec<String> {
        writers(&format!("O:SYG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA){rights}"), Kind::Folder)
    }

    #[test]
    fn administrators_and_windows_do_not_count() {
        let installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        assert!(file(&format!("(A;;FA;;;{installer})(A;;FA;;;LA)(A;;FA;;;DA)")).is_empty());
        assert!(file("(A;;FA;;;S-1-5-21-1-2-3-512)(A;;FA;;;S-1-5-21-1-2-3-500)").is_empty());
        assert!(folder("(A;OICIIO;GA;;;CO)").is_empty(), "the creator of a file already owns it");
    }

    #[test]
    fn reading_is_not_changing() {
        assert!(file("(A;ID;0x1200a9;;;BU)(A;ID;FR;;;WD)(A;ID;FX;;;AU)").is_empty());
        assert!(file("(A;;FRFX;;;BU)").is_empty(), "rights written one after another");
    }

    #[test]
    fn finds_who_may_change_a_file() {
        for rights in ["FA", "FW", "0x1301bf", "GA", "GW", "FRFW", "WD", "WO", "0x2"] {
            assert_eq!(file(&format!("(A;;{rights};;;BU)")), ["Users"], "{rights}");
        }
        assert_eq!(
            file("(A;;FA;;;WD)(A;;FA;;;AU)(A;;FA;;;WD)"),
            ["Everyone", "Authenticated Users"]
        );
        assert_eq!(file("(A;;FA;;;S-1-5-21-1-2-3-1001)"), ["S-1-5-21-1-2-3-1001"]);
        assert_eq!(file("(A;;FA;;;S-1-5-21-1-2-3-513)"), ["Domain Users"]);
        assert_eq!(file("(A;;FA;;;S-1-5-32-545)"), ["Users"]);
    }

    /// In the root of a drive, ordinary users may by default make folders but not files.
    #[test]
    fn making_folders_is_not_adding_files() {
        assert!(folder("(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)").is_empty());
        assert_eq!(folder("(A;CI;DCLCRPCR;;;BU)"), ["Users"]);
        let parent = |rights: &str| writers(&format!("D:(A;;FA;;;SY){rights}"), Kind::Parent);
        assert_eq!(parent("(A;;LC;;;AU)(A;;0x1200a9;;;BU)"), ["Authenticated Users"]);
    }

    #[test]
    fn a_denial_takes_the_right_away() {
        assert!(file("(D;;FA;;;BU)(A;;FA;;;BU)").is_empty());
        assert_eq!(file("(D;;FA;;;BG)(A;;FA;;;BU)"), ["Users"]);
    }

    #[test]
    fn no_list_at_all_means_everyone_may() {
        assert_eq!(writers("O:SYG:SYD:NO_ACCESS_CONTROL", Kind::File), ["Everyone"]);
        assert!(writers("O:SYG:SY", Kind::File).is_empty(), "nothing is known");
        assert!(writers("", Kind::File).is_empty());
    }
}
