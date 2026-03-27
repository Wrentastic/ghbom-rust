pub mod git;
pub mod known_bad;
pub mod parser;

pub use git::clone_to_temp;
pub use parser::{scan_repo, Finding};
