//! `sentinel`: port scans of systems you own, within a scope you signed.
//!
//! Exit codes: 0 done, 1 error, 2 denied by policy, 3 stopped early.

mod assessment;
mod connector;
mod files;
mod person;
mod scan;
mod scope;
mod state;
mod stop;
mod terminal;

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use sentinel_governance::{
    ApprovalToken, AuditEvent, ChainHead, Clock, Denial, JobRequest, KillScope,
    SignedAuthorization, SystemClock, issue_approval, verify_chain,
};

use crate::{
    assessment::Assessment,
    files::{read_json, write_new_json},
    person::{confirm, user_name},
    scan::Ended,
    state::State,
};

const DENIED: u8 = 2;
const STOPPED_EARLY: u8 = 3;

/// Scan systems you own, within a scope you signed.
#[derive(Parser)]
#[command(name = "sentinel", version)]
struct Cli {
    /// Folder for keys, stop switches and the audit log [default: ~/.sentinel-rt]
    #[arg(long, global = true, value_name = "FOLDER")]
    state: Option<PathBuf>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a scope: whose systems, which addresses, when and how fast
    Draft(DraftArgs),
    /// Read a scope and sign it (needs a person at a terminal)
    Sign {
        /// The assessment's folder
        folder: PathBuf,
    },
    /// Scan an address in a signed scope for open ports
    Scan(ScanArgs),
    /// EMERGENCY STOP: end running scans and block new ones
    Stop(SwitchArgs),
    /// Allow scans again after a stop (needs a person at a terminal)
    Resume(SwitchArgs),
    /// Check that the audit log is intact, and print its head
    Audit {
        /// A head you saved earlier, to also catch a log that was cut short
        #[arg(long, value_name = "SAVED")]
        head: Option<ChainHead>,
    },
    /// Run as a connector (MCP server), so an AI app can plan and run scans
    Mcp {
        /// Where to keep assessments [default: Sentinel-RT in your home folder]
        #[arg(long, value_name = "FOLDER")]
        folder: Option<PathBuf>,
        /// The Nmap program, if it isn't in a usual place
        #[arg(long, value_name = "PROGRAM")]
        nmap: Option<PathBuf>,
    },
    /// Approve one elevated-risk job, once. No tool needs this yet.
    #[command(hide = true)]
    Approve {
        job: PathBuf,
        #[arg(long)]
        approver: String,
        #[arg(long, default_value_t = 15)]
        ttl_minutes: u32,
        #[arg(long)]
        out: PathBuf,
    },
    /// Ask for a decision on any job, without running it.
    #[command(hide = true)]
    Submit {
        #[arg(long)]
        authorization: PathBuf,
        #[arg(long)]
        job: PathBuf,
        #[arg(long)]
        approval: Option<PathBuf>,
    },
}

#[derive(Args)]
struct DraftArgs {
    /// A folder for this assessment
    folder: PathBuf,
    /// Who owns the systems, or gave written permission to test them
    #[arg(long)]
    owner: String,
    /// An IP address or CIDR; repeat it for more
    #[arg(long = "target", required = true, value_name = "ADDRESS")]
    targets: Vec<String>,
    /// When testing may start, such as "2026-12-31 22:00" [default: now]
    #[arg(long, value_name = "TIME")]
    start: Option<String>,
    /// How many hours testing may go on for
    #[arg(long, default_value_t = 4)]
    hours: u32,
    /// The longest one scan may take, in minutes
    #[arg(long, default_value_t = 30, value_name = "MINUTES")]
    max_minutes: u32,
    /// The most probes a second
    #[arg(long, default_value_t = 100, value_name = "PROBES")]
    max_rate: u32,
    /// The most probes at once
    #[arg(long, default_value_t = 20, value_name = "PROBES")]
    max_parallel: u32,
}

#[derive(Args)]
struct ScanArgs {
    /// The assessment's folder
    folder: PathBuf,
    /// Which address to scan, if the scope has more than one
    #[arg(long, value_name = "ADDRESS")]
    target: Option<String>,
    /// Stop after this many minutes
    #[arg(long)]
    minutes: Option<u32>,
    /// Probes a second
    #[arg(long, value_name = "PROBES")]
    rate: Option<u32>,
    /// Probes at once
    #[arg(long, value_name = "PROBES")]
    parallel: Option<u32>,
    /// The Nmap program, if it isn't in a usual place
    #[arg(long, value_name = "PROGRAM")]
    nmap: Option<PathBuf>,
}

#[derive(Args)]
struct SwitchArgs {
    /// Only the assessment in this folder, instead of everything
    #[arg(long, value_name = "FOLDER")]
    only: Option<PathBuf>,
    /// Your name, for the audit log [default: your user name]
    #[arg(long)]
    by: Option<String>,
    /// For the audit log
    #[arg(long, default_value = "not given")]
    reason: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let done = State::new(cli.state).and_then(|state| run(state, cli.command));
    done.unwrap_or_else(|e| {
        eprintln!("error: {e:#}");
        ExitCode::from(1)
    })
}

fn run(state: State, command: Cmd) -> Result<ExitCode> {
    match command {
        Cmd::Draft(args) => draft(&state, args)?,
        Cmd::Sign { folder } => scope::sign(&state, &Assessment::at(folder)?)?,
        Cmd::Scan(args) => return scan(&state, args),
        Cmd::Stop(args) => {
            let (scope, folder) = args.scope()?;
            let recorded = stop::stop(&state, scope, &args.name(), &args.reason)?;
            println!("STOPPED: {}", folder.as_deref().unwrap_or("all scans"));
            let only = folder.iter().flat_map(|folder| ["--only", folder]);
            let resume: Vec<_> = ["resume"].into_iter().chain(only).collect();
            println!("Allow scans again with: {}", terminal::command(&state, &resume)?);
            recorded.context("the stop is in effect, but it could not be recorded")?;
        }
        Cmd::Resume(args) => {
            let (scope, folder) = args.scope()?;
            let what = folder.as_deref().unwrap_or("all scans");
            confirm(&format!("Type resume to allow scans again ({what})"), "resume")?;
            state.engine()?.release_kill_switch(scope, &args.name(), &args.reason)?;
            println!("Resumed: {what}");
        }
        Cmd::Audit { head } => {
            state.require()?;
            let now = verify_chain(state.audit_file(), head.as_ref())?;
            println!("The audit log is intact: {} records.", now.records);
            println!("Keep this somewhere else, to prove later that nothing was removed: {now}");
        }
        Cmd::Mcp { folder, nmap } => connector::serve(state, folder, nmap)?,
        Cmd::Approve { job, approver, ttl_minutes, out } => {
            approve(&state, &job, &approver, ttl_minutes, &out)?;
        }
        Cmd::Submit { authorization, job, approval } => {
            return submit(&state, &authorization, &job, approval.as_deref());
        }
    }
    Ok(ExitCode::SUCCESS)
}

impl SwitchArgs {
    /// What to stop, and its folder if it isn't everything.
    fn scope(&self) -> Result<(KillScope, Option<String>)> {
        let Some(folder) = &self.only else { return Ok((KillScope::Global, None)) };
        let assessment = Assessment::at(folder)?;
        let folder = assessment.dir().display().to_string();
        Ok((KillScope::Assessment(assessment.id()?), Some(folder)))
    }

    fn name(&self) -> String {
        self.by.clone().unwrap_or_else(user_name)
    }
}

fn draft(state: &State, args: DraftArgs) -> Result<()> {
    state.ensure()?;
    let assessment = Assessment::at(&args.folder)?;
    let grant = scope::draft(
        &assessment,
        &scope::Wanted {
            owner: args.owner,
            targets: args.targets,
            start: args.start,
            hours: args.hours,
            max_minutes: args.max_minutes,
            max_rate: args.max_rate,
            max_parallel: args.max_parallel,
        },
    )?;
    println!("{}", scope::describe(&grant));
    let sign = terminal::command(state, &["sign", &assessment.dir().display().to_string()])?;
    println!("Nothing can be scanned yet. To sign this scope: {sign}");
    Ok(())
}

fn scan(state: &State, args: ScanArgs) -> Result<ExitCode> {
    let assessment = Assessment::at(&args.folder)?;
    let authorization = assessment.authorization()?;
    let wanted = scan::Wanted {
        target: args.target,
        minutes: args.minutes,
        rate: args.rate,
        parallel: args.parallel,
    };
    let nmap = scan::find_nmap(args.nmap.as_deref())?;
    let interrupted = scan::interruption()?;
    let engine = state.engine()?;
    let _slot = state.scan_slot()?;
    let job = scan::request(&authorization, &wanted, &user_name())?;
    let permit = match engine.authorize(&authorization, &job, None) {
        Ok(permit) => permit,
        Err(denial) => {
            let code = denied(&job, &denial);
            let folder = assessment.dir().display().to_string();
            if let Some(resume) = stop::way_back(state, &denial, &folder)? {
                println!("Allow scans again with: {resume}");
            }
            return Ok(code);
        }
    };
    let deadline = scope::local(permit.deadline());
    println!("Permitted. Scanning {}, until {deadline} at the latest.", job.target);
    println!("To stop it, press Ctrl+C.");
    let files = assessment.next_scan();
    match scan::run(&engine, permit, &nmap, &files, &interrupted)? {
        Ended::Stopped(reason) => {
            println!("Stopped early: {}. There are no results.", scan::explain(&reason));
            Ok(ExitCode::from(STOPPED_EARLY))
        }
        Ended::Finished(scan) => {
            println!(
                "Finished. Hosts up: {}. Open ports: {}.",
                scan.hosts.len(),
                scan.open_ports()
            );
            for host in &scan.hosts {
                println!("  {}", host.address);
                for port in host.open_ports() {
                    println!("    {port}");
                }
            }
            println!("Saved: {}", files.results.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn denied(job: &JobRequest, denial: &Denial) -> ExitCode {
    println!("DENIED: {} of {}", scope::test_name(job.test_type), job.target);
    for reason in &denial.reasons {
        println!("  - {reason}");
    }
    ExitCode::from(DENIED)
}

fn approve(state: &State, job: &Path, approver: &str, ttl_minutes: u32, out: &Path) -> Result<()> {
    let job: JobRequest = read_json(job)?;
    let or_unset = |n: Option<u32>| n.map_or("not stated".to_owned(), |n| n.to_string());
    println!("Job:          {}", job.job_id);
    println!("Test:         {:?} ({:?} risk)", job.test_type, job.effective_risk());
    println!("Target:       {}", job.target);
    println!("Duration:     {} s", job.duration_secs);
    println!("Requests/s:   {}", or_unset(job.rps));
    println!("Concurrency:  {}", or_unset(job.concurrency));
    // Escaped, because whoever wrote the job chose this text.
    println!("Requested by: {:?}", job.requested_by);
    confirm("Type the target to approve this job once", &job.target.to_string())?;

    let (now, ttl) = (SystemClock.now(), ttl_minutes.saturating_mul(60));
    let token = issue_approval(&state.key("approval")?, &job, approver, now, ttl)?;
    state.audit_log()?.append(
        now,
        &AuditEvent::ApprovalIssued {
            approval_id: token.id(),
            job_id: job.job_id,
            approver: token.approver().to_owned(),
            expires_at: token.expires_at(),
        },
    )?;
    write_new_json(out, &token)?;
    println!("Approved until {}: {}", token.expires_at(), out.display());
    Ok(())
}

fn submit(
    state: &State,
    authorization: &Path,
    job: &Path,
    approval: Option<&Path>,
) -> Result<ExitCode> {
    let authorization: SignedAuthorization = read_json(authorization)?;
    let job: JobRequest = read_json(job)?;
    let approval: Option<ApprovalToken> = approval.map(read_json).transpose()?;
    match state.engine()?.authorize(&authorization, &job, approval.as_ref()) {
        Ok(permit) => {
            println!("PERMITTED: {} of {}", scope::test_name(job.test_type), permit.target());
            println!("This was a decision only; nothing was run.");
            Ok(ExitCode::SUCCESS)
        }
        Err(denial) => Ok(denied(&job, &denial)),
    }
}
