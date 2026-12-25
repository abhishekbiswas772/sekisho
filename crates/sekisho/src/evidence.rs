//! `sekisho audit export`, `sekisho audit check` and `sekisho policy sign`.

use crate::write_plain;
use anyhow::{Context, Result, ensure};
use sekisho_core::finding::safe;
use sekisho_guard::signed::{self, Signed};
use sekisho_guard::{Guard, Policy, evidence};
use std::path::Path;

fn save(signed: &Signed, output: &Path) -> Result<()> {
    write_plain(output, &(serde_json::to_string_pretty(signed)? + "\n"))?;
    println!("signed: {}\nkey fingerprint: {}", output.display(), signed.key_fingerprint);
    Ok(())
}

pub fn export(guard: &Guard, session: Option<&str>, output: &Path) -> Result<i32> {
    save(&guard.export_audit(session)?, output)?;
    Ok(0)
}

pub fn sign_policy(guard: &Guard, policy: &Path, expires: Option<time::Date>, output: &Path) -> Result<i32> {
    ensure!(output.to_string_lossy().ends_with(".signed.json"), "name the output FILE.signed.json, so that it is never read as an unsigned policy");
    let text = std::fs::read_to_string(policy).with_context(|| format!("cannot read {}", policy.display()))?;
    Policy::from_yaml(&text, output.parent().unwrap_or(Path::new(".")))?;
    save(&signed::sign_policy(&text, expires.map(|day| day.to_string()).as_deref(), guard.dir())?, output)?;
    Ok(0)
}

pub fn check(file: &Path, key: Option<&str>) -> Result<i32> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let checked = match evidence::check_export(&text, key) {
        Ok(checked) => checked,
        Err(problem) => {
            println!("NOT VALID: {}", safe(&problem, 500));
            return Ok(1);
        }
    };
    println!(
        "{} entries in {} sessions; the chain and the signature are intact\nexported {} by sekisho {}, policy version {}",
        checked.entries,
        checked.sessions,
        safe(&checked.created, 100),
        safe(&checked.sekisho_version, 100),
        safe(&checked.policy_version, 100)
    );
    if key.is_some() {
        println!("signed by the expected key {}", checked.fingerprint);
        return Ok(0);
    }
    println!(
        "SIGNER UNKNOWN: anyone can make a file like this one. It was signed by the key {}\n\
         Get the fingerprint from the person who exported it, not from this file, and pass it with --key.",
        checked.fingerprint
    );
    Ok(3)
}
