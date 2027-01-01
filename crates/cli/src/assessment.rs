//! An assessment is a folder: a scope, its signed copy, and the scans made under it.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use sentinel_governance::{AssessmentId, AuthorizationGrant, SignedAuthorization};
use sentinel_nmap::plain_text;

use crate::files::{full_path, read_json};

pub struct Assessment {
    dir: PathBuf,
}

/// Where one scan is kept.
pub struct ScanFiles {
    pub name: String,
    /// Our results, as JSON.
    pub results: PathBuf,
    /// Nmap's own output, kept as evidence.
    pub evidence: PathBuf,
    /// Nmap's warnings and errors.
    pub messages: PathBuf,
}

impl Assessment {
    pub fn at(dir: impl AsRef<Path>) -> Result<Self> {
        Ok(Self { dir: full_path(dir)? })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What was asked for. Anyone may edit it; it permits nothing.
    pub fn scope_file(&self) -> PathBuf {
        self.dir.join("scope.json")
    }

    /// The signed copy. Any edit breaks it.
    pub fn authorization_file(&self) -> PathBuf {
        self.dir.join("authorization.json")
    }

    pub fn is_signed(&self) -> bool {
        self.authorization_file().exists()
    }

    pub fn scope(&self) -> Result<AuthorizationGrant> {
        let path = self.scope_file();
        if !path.exists() {
            bail!("there is no scope in {}; draft one first", self.dir.display());
        }
        read_json(&path)
    }

    pub fn authorization(&self) -> Result<SignedAuthorization> {
        if !self.is_signed() {
            self.scope()?;
            bail!("the scope in {} hasn't been signed yet", self.dir.display());
        }
        read_json(&self.authorization_file())
    }

    /// Reads only the id, so a stop works even if the rest of the file is damaged.
    pub fn id(&self) -> Result<AssessmentId> {
        #[derive(serde::Deserialize)]
        struct Id {
            assessment_id: AssessmentId,
        }
        #[derive(serde::Deserialize)]
        struct Signed {
            grant: Id,
        }
        let id = match read_json::<Signed>(&self.authorization_file()) {
            Ok(signed) => signed.grant,
            Err(_) => read_json(&self.scope_file()).context("no assessment here")?,
        };
        Ok(id.assessment_id)
    }

    pub fn scan(&self, name: &str) -> ScanFiles {
        ScanFiles {
            name: name.to_owned(),
            results: self.dir.join(name).with_extension("json"),
            evidence: self.dir.join(name).with_extension("xml"),
            messages: self.dir.join(name).with_extension("log"),
        }
    }

    /// `scan-1`, `scan-2` and so on, including any that ended without results.
    pub fn scans(&self) -> Vec<String> {
        (1..)
            .map(|n| self.scan(&format!("scan-{n}")))
            .take_while(ScanFiles::exists)
            .map(|scan| scan.name)
            .collect()
    }

    /// Firewall tests and website checks that were saved, such as `firewall-1`.
    pub fn results(&self) -> Vec<String> {
        let exists = |name: &String| self.dir.join(name).with_extension("json").exists();
        ["firewall", "website"]
            .into_iter()
            .flat_map(|kind| (1..).map(move |n| format!("{kind}-{n}")).take_while(exists))
            .collect()
    }

    /// The next free name of a kind, such as `firewall-2`, and its file. Call
    /// it while holding the scan slot.
    pub fn next_result(&self, kind: &str) -> (String, PathBuf) {
        let file = |n: u32| self.dir.join(format!("{kind}-{n}.json"));
        let n = (1..).find(|n| !file(*n).exists()).unwrap_or(1);
        (format!("{kind}-{n}"), file(n))
    }

    /// Call it while holding the scan slot, so two scans can't get one name.
    pub fn next_scan(&self) -> ScanFiles {
        self.scan(&format!("scan-{}", self.scans().len() + 1))
    }
}

impl ScanFiles {
    pub fn exists(&self) -> bool {
        [&self.results, &self.evidence, &self.messages].iter().any(|file| file.exists())
    }

    /// An empty file says nothing, and would use up the scan's name.
    pub fn discard_empty(&self) -> std::io::Result<()> {
        for file in [&self.evidence, &self.messages] {
            if fs::metadata(file).is_ok_and(|m| m.len() == 0) {
                fs::remove_file(file)?;
            }
        }
        Ok(())
    }

    /// The end of what Nmap said, which is where it explains a failure.
    pub fn last_words(&self) -> Option<String> {
        const MOST: usize = 300;
        let said = fs::read(&self.messages).ok()?;
        let said = String::from_utf8_lossy(&said);
        let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
        let skipped = said.chars().count().saturating_sub(MOST);
        let end: String = said.chars().skip(skipped).collect();
        (!end.is_empty()).then(|| format!("Nmap said: \"{}\"", plain_text(&end, MOST)))
    }
}
