//! Makes text from the network safe to print.

use std::fmt::Write as _;

/// Control, bidirectional, invisible format and line separator characters.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// Escapes control, bidirectional and zero-width characters, so that an SSID or host name
/// cannot move the cursor, change colors or fake output. Idempotent.
#[must_use]
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) {
            // Writing to a String cannot fail.
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_normal_unicode() {
        let s = "Z\u{fc}rich \u{4e2d}\u{6587} \u{1f600} e\u{301} - \\ {}";
        assert_eq!(sanitize(s), s);
    }

    #[test]
    fn escapes_every_listed_character() {
        let mut bad: Vec<char> = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').collect();
        bad.extend('\u{202a}'..='\u{202e}');
        bad.extend('\u{2066}'..='\u{2069}');
        bad.extend('\u{200b}'..='\u{200f}');
        bad.extend([
            '\u{61c}', '\u{2060}', '\u{feff}', '\u{ad}', '\u{2028}', '\u{2029}',
        ]);
        for c in bad {
            let out = sanitize(&c.to_string());
            assert_eq!(out, format!("\\u{{{:x}}}", u32::from(c)));
        }
    }

    #[test]
    fn idempotent() {
        let once = sanitize("\u{1b}[2J\nfake\t\u{202e}x");
        assert_eq!(once, "\\u{1b}[2J\\u{a}fake\\u{9}\\u{202e}x");
        assert_eq!(sanitize(&once), once);
    }
}
