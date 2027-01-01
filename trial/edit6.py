p='/home/claude/sentinel-rt/crates/checkup/src/facts.rs'
s=open(p).read()
s=s.replace('''    pub path: Option<String>,
    pub access: Vec<ShareAccess>,
}
''','''    pub path: Option<String>,
    pub access: Vec<ShareAccess>,
    /// The same as `access`, in the form that doesn't depend on the language.
    #[serde(default)]
    pub sddl: Option<String>,
}
''')
open(p,'w').write(s)
p='/home/claude/sentinel-rt/crates/checkup/src/sddl.rs'
s=open(p).read()
s=s.replace('''/// A number such as `0x1200a9`''','''/// The SID of a group of ordinary users.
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

/// A number such as `0x1200a9`''')
open(p,'w').write(s)
p='/home/claude/sentinel-rt/crates/checkup/src/collect.ps1'
s=open(p).read()
a='''            path   = Text $share.Path
            access = @('''
assert s.count(a)==1
s=s.replace(a,'''            path   = Text $share.Path
            sddl   = Text $share.SecurityDescriptor
            access = @(''')
a='''    $facts.search_path | ForEach-Object { $paths[$_.TrimEnd('\\')] = $true }
'''
assert s.count(a)==1
s=s.replace(a,a+'''    $facts.shares | ForEach-Object { if ($_.path) { $paths[$_.path] = $true } }
''')
s=s.replace("Read-One 'permissions' { # Of those programs, their folders, and the folders on the system PATH","Read-One 'permissions' { # Of those programs and their folders, of the search path and of shared folders")
open(p,'w').write(s)
