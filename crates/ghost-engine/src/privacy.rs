/// Privacy & Data Minimization Engine:
/// Automatically redacts passwords, API keys, bearer tokens, and secrets from
/// command lines BEFORE writing to SQLite forensics or sending to UI.
pub struct PrivacySanitizer;

const SECRET_FLAGS: &[&str] = &[
    "--password=",
    "--password ",
    "-p=",
    "--passwd=",
    "--token=",
    "--token ",
    "--api-key=",
    "--apikey=",
    "--secret=",
    "api_key=",
    "apikey=",
    "access_token=",
    "auth_token=",
    "aws_secret_access_key=",
    "authorization:",
    "bearer ",
    "password=",
    "passwd=",
    "secret=",
];

impl PrivacySanitizer {
    /// Masks sensitive credentials/tokens in a process command line with `***`.
    pub fn mask_command_line(cmdline: &str) -> String {
        if cmdline.is_empty() {
            return String::new();
        }
        let mut out = cmdline.to_string();
        let lower = out.to_ascii_lowercase();

        for &marker in SECRET_FLAGS {
            let mut search_from = 0usize;
            while let Some(rel_idx) = lower[search_from..].find(marker) {
                let start = search_from + rel_idx + marker.len();
                if start >= out.len() {
                    break;
                }
                // Find end of secret token (whitespace, quote, or semicolon)
                let rest = &out[start..];
                let end_rel = rest
                    .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == ';')
                    .unwrap_or(rest.len());
                if end_rel > 0 {
                    let end = start + end_rel;
                    let mask = "*".repeat(end_rel.min(8).max(3));
                    out.replace_range(start..end, &mask);
                    // Re-sync by breaking to next marker if lengths shifted
                    break;
                }
                search_from = start;
            }
        }
        out
    }
}
