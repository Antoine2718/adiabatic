//! Expectations, stored as a strict subset of TOML: `probe-id = "blocked" | "allowed"`.

use crate::probes::{Kind, Verdict};
use std::collections::HashMap;

#[derive(Default)]
pub struct Policy(HashMap<&'static str, Verdict>);

impl Policy {
    pub fn expected(&self, kind: Kind) -> Verdict {
        self.0
            .get(kind.id())
            .cloned()
            .unwrap_or_else(|| kind.expected())
    }

    /// Unknown probes, bad values and duplicates are errors: a typo must not pass silently.
    pub fn parse(text: &str) -> Result<Policy, String> {
        let mut policy = Policy::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let error = || format!("line {}: invalid entry `{line}`", number + 1);
            let (key, value) = line.split_once('=').ok_or_else(error)?;
            let kind = Kind::ALL
                .into_iter()
                .find(|k| k.id() == key.trim())
                .ok_or_else(error)?;
            let verdict = match value.trim() {
                "\"blocked\"" => Verdict::Blocked,
                "\"allowed\"" => Verdict::Allowed,
                _ => return Err(error()),
            };
            if policy.0.insert(kind.id(), verdict).is_some() {
                return Err(error());
            }
        }
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typos_are_rejected() {
        assert!(Policy::parse("write-projet = \"allowed\"").is_err());
        assert!(Policy::parse("write-project = \"alowed\"").is_err());
        assert!(Policy::parse("# comment\nwrite-project = \"blocked\"").is_ok());
    }
}
