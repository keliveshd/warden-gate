//! Structured audit export: one CSV row per approval decision.
//!
//! The ledger is already the source of truth — this module only turns it into
//! something a spreadsheet or `grep` can chew on. Two rules decide the shape:
//!
//! * **Pick fields, never filter strings.** Every column is read off a named
//!   field of [`Request`]; nothing walks the record looking for things that
//!   "look secret". A field that is not listed here cannot leak, which is why
//!   `reason`, `item_id` and the raw JSON stay out.
//! * **No new dependency.** RFC 4180 quoting is twenty lines; pulling `csv` in
//!   for that would add a build surface to a single-binary project.
//!
//! Timestamps come out as UTC ISO-8601 (`2026-12-09T13:31:00Z`) rather than raw
//! epochs — the export exists to be read by a human or a sheet, and an epoch
//! column needs conversion before it means anything.

use crate::store::Request;

/// Column order is part of the format: append new fields at the end, never
/// insert them, so a spreadsheet built against this header keeps working.
pub const HEADER: &str =
    "id,created_at,decided_at,expires_at,status,term,item_name,collection,agent,decided_by,used";

/// Render one ledger as CSV, header first. Always ends with a newline, and an
/// empty ledger is the header alone (never an error, never a 404).
pub fn csv(rows: &[Request]) -> String {
    // Roughly 110 bytes a row; reserving up front keeps a 10k-row export off
    // the realloc path without guessing wildly.
    let mut out = String::with_capacity(HEADER.len() + 1 + rows.len() * 110);
    out.push_str(HEADER);
    out.push('\n');
    for r in rows {
        let cells = [
            r.id.clone(),
            stamp(r.created_at),
            stamp(r.decided_at),
            stamp(r.expires_at),
            r.status.clone(),
            r.term.clone(),
            r.item_name.clone(),
            if r.collection_label.is_empty() {
                r.collection_id.clone()
            } else {
                r.collection_label.clone()
            },
            r.agent.clone(),
            r.decided_by.clone(),
            if r.used_at > 0 {
                "yes".to_string()
            } else {
                String::new()
            },
        ];
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_cell(&mut out, cell);
        }
        out.push('\n');
    }
    out
}

/// Quote a cell only when it needs it (comma, quote, CR or LF), doubling any
/// inner quote. Leading/trailing spaces are preserved: quoting them would make
/// `" id"` and `id` compare unequal for no reason.
fn push_cell(out: &mut String, cell: &str) {
    if cell.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in cell.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(cell);
    }
}

/// Seconds since the epoch → `YYYY-MM-DDTHH:MM:SSZ`; `0` (a request that was
/// never decided) renders empty instead of 1970.
fn stamp(secs: u64) -> String {
    if secs == 0 {
        return String::new();
    }
    let (y, mo, d, h, mi, s) = civil(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Days-to-civil conversion (Howard Hinnant's algorithm), so the export needs no
/// chrono/time crate. Correct for every value a `u64` can carry.
fn civil(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if m <= 2 {
        y += 1;
    }
    (
        y,
        m,
        d,
        (rem / 3_600) as u32,
        ((rem % 3_600) / 60) as u32,
        (rem % 60) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, term: &str, status: &str) -> Request {
        Request {
            id: id.to_string(),
            term: term.to_string(),
            reason: "never exported".to_string(),
            item_id: "item-1".to_string(),
            item_name: term.to_string(),
            status: status.to_string(),
            created_at: 1_766_000_000,
            expires_at: 1_766_003_600,
            decided_at: 0,
            used_at: 0,
            agent: "codex".to_string(),
            collection_id: "col-1".to_string(),
            collection_label: String::new(),
            decided_by: String::new(),
        }
    }

    #[test]
    fn empty_ledger_is_just_the_header() {
        assert_eq!(csv(&[]), format!("{HEADER}\n"));
    }

    #[test]
    fn a_decided_row_carries_what_the_audit_needs() {
        let mut r = row("abc", "github", "approved_once");
        r.decided_at = 1_766_000_100;
        r.used_at = 1_766_000_200;
        r.decided_by = "web".into();
        let out = csv(&[r]);
        let line = out.lines().nth(1).unwrap();
        assert_eq!(
            line,
            "abc,2025-12-17T19:33:20Z,2025-12-17T19:35:00Z,2025-12-17T20:33:20Z,approved_once,github,github,col-1,codex,web,yes"
        );
    }

    #[test]
    fn fields_with_commas_and_quotes_are_rfc4180_quoted() {
        let mut r = row("id-1", "a,b", "denied");
        r.item_name = "he said \"no\"".into();
        let out = csv(&[r]);
        let line = out.lines().nth(1).unwrap();
        assert!(line.contains(",\"a,b\","), "{line}");
        assert!(line.contains("\"he said \"\"no\"\"\""), "{line}");
    }

    #[test]
    fn undecided_rows_stay_readable() {
        let r = row("p1", "vault", "pending");
        let line = csv(&[r]);
        let line = line.lines().nth(1).unwrap();
        // decided_at is blank, but expires_at still has to be there.
        assert!(
            line.starts_with("p1,2025-12-17T19:33:20Z,,2025-12-17T20:33:20Z,pending,"),
            "{line}"
        );
    }

    #[test]
    fn the_civil_date_math_holds_at_known_boundaries() {
        // 2024-02-29T00:00:00Z — leap day, a year divisible by 4 but not 100.
        assert_eq!(stamp(1_709_164_800), "2024-02-29T00:00:00Z");
        // 2000-03-01T00:00:00Z — century year that IS a leap year.
        assert_eq!(stamp(951_868_800), "2000-03-01T00:00:00Z");
        // 1970-01-01T00:00:01Z — the first second, not a blank cell.
        assert_eq!(stamp(1), "1970-01-01T00:00:01Z");
    }

    #[test]
    fn newline_in_a_name_is_quoted_rather_than_breaking_the_row() {
        let mut r = row("n1", "genuine", "denied");
        r.item_name = "line one\nline two".into();
        let out = csv(&[r]);
        // A quoted cell is one field, not two rows: the CSV has exactly three
        // physical lines (header + the two halves of the quoted cell).
        assert_eq!(out.lines().count(), 3, "{out}");
        assert!(out.contains("\"line one\nline two\""), "{out}");
    }

    #[test]
    fn epoch_zero_is_blank_not_1970() {
        assert_eq!(stamp(0), "");
        assert_eq!(stamp(1_766_000_000), "2025-12-17T19:33:20Z");
    }
}
