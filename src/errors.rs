//! What the printer's error numbers actually mean.
//!
//! A Bambu machine reports trouble as a number: `07FF_8007`. On its own
//! screen that number is rendered as a sentence with buttons under it,
//! because the sentence is what a person needs — and because half of
//! these are not faults at all. `07FF_8007` means *"look at the nozzle;
//! if filament came out press Done, if not push it in a little and press
//! Retry"*, and the machine sits there waiting for one of those two
//! answers. A page that shows the number and nothing else leaves a
//! student stuck in front of a printer that is, as far as it is
//! concerned, mid-conversation.
//!
//! Bambu publishes the sentences and the button lists at
//! `e.bambulab.com`, which is where Studio and Handy read them from.
//! `deploy/fetch-bambu-errors.py` pulls them into
//! `back/data/bambu-errors.json`; this module compiles that in and looks
//! codes up in it. Compiled in rather than fetched at run time for three
//! reasons: the Pi's route to the internet is a tunnel it dials out
//! over, an error is exactly the moment you do not want a second thing
//! to be able to fail, and the sentences are then in the same commit as
//! the code that shows them.
//!
//! Both languages are carried for every code. The server has no idea
//! which one the reader wants — that is a per-browser choice made in
//! `html/js/i18n.js` — so it sends both and lets the page pick. They are
//! only ever attached to a code a printer is actually reporting, which
//! is nothing at all on a healthy machine.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

const RAW: &str = include_str!("../data/bambu-errors.json");

#[derive(Deserialize)]
struct Database {
    /// Bambu's own version stamp for the tables, for the log line.
    version: serde_json::Value,
    /// 16-hex-digit health-management code -> sentence.
    hms: HashMap<String, Text>,
    /// 8-hex-digit `print_error` code -> sentence.
    print_errors: HashMap<String, Text>,
    /// Serial-number prefix -> code -> Bambu button ids. A P1S and an
    /// X1C do not offer the same buttons for the same code.
    actions: HashMap<String, HashMap<String, Vec<i64>>>,
}

/// One sentence, in the two languages the interface speaks. Either may
/// be missing: Bambu's tables are not perfectly parallel.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Text {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub en: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja: Option<String>,
}

impl Text {
    fn is_empty(&self) -> bool {
        self.en.is_none() && self.ja.is_none()
    }
}

static DB: LazyLock<Database> = LazyLock::new(|| {
    serde_json::from_str(RAW).expect("back/data/bambu-errors.json is not valid JSON")
});

/// Log line at startup, so a stale table is visible in `journalctl`
/// rather than only when somebody hits an error it does not know.
pub fn describe() -> String {
    format!(
        "Bambu error tables version {}: {} HMS messages, {} print errors, {} printer families",
        DB.version,
        DB.hms.len(),
        DB.print_errors.len(),
        DB.actions.len(),
    )
}

// ---------------------------------------------------------------------
// Health-management messages
// ---------------------------------------------------------------------

/// Codes whose published sentence sends the reader somewhere useless
/// on this fleet, replaced with what actually has to be done.
///
/// `0500_0500_0001_0007` is the only one so far. Bambu's text says to
/// update Bambu Studio or Handy, because on a normal desk those are
/// the programs whose signature the printer failed to verify. Neither
/// is involved here: the machine is refusing commands from this server
/// because its firmware only accepts commands signed by Bambu
/// (Authorization Control System — X1 from 01.08.03, P1 from 01.09),
/// and the fix is on the machine's own screen. Following Bambu's
/// sentence instead leads to updating software nobody is running.
const OVERRIDES: &[(&str, &str, &str)] = &[(
    "0500050000010007",
    "The printer refused the command: its firmware only accepts commands      signed by Bambu. On the machine itself: Settings \u{2192} WLAN \u{2192} LAN Only      Mode, then Developer Mode. Bambu Handy and over-the-air firmware      updates stop working on that printer afterwards.",
    "プリンターがコマンドを拒否しました。このファームウェアはBambuの署名付きコマンドしか受け付けません。     プリンター本体で 設定 \u{2192} WLAN \u{2192} LANのみモード を有効にし、続いて 開発者モード を有効にしてください。     以後、そのプリンターではBambu Handyと無線ファームウェア更新が使えなくなります。",
)];

/// `code` is the 16-hex-digit form with no separators.
pub fn hms_text(code: &str) -> Option<Text> {
    if let Some((_, en, ja)) = OVERRIDES.iter().find(|(c, _, _)| *c == code) {
        return Some(Text {
            en: Some((*en).to_owned()),
            ja: Some((*ja).to_owned()),
        });
    }
    DB.hms.get(code).filter(|t| !t.is_empty()).cloned()
}

/// The page Bambu's own software links to. It redirects to the wiki
/// article for the code.
///
/// The underscored form people quote (`07FF_2000_0002_0004`) is *not*
/// what this endpoint accepts — it answers `result: 201` for it, which
/// is why every one of these links used to lead nowhere.
///
/// `None` for a code Bambu has not published, and that is the point:
/// the endpoint does not 404 on one, it redirects to the wiki's HMS
/// front page. A link labelled "what this means" that lands on a table
/// of contents is worse than no link — the reader assumes it is their
/// browser, tries again, and ends up in the same place. A printer on
/// firmware newer than this table reports such codes routinely
/// (`0C00_0300_0003_001A` from the P2S is the first), so this is not a
/// corner case.
pub fn hms_url(code: &str) -> Option<String> {
    if !DB.hms.contains_key(code) {
        return None;
    }
    Some(format!(
        "https://e.bambulab.com/index.php?e={code}&s=device_hms&lang=en"
    ))
}

// ---------------------------------------------------------------------
// Print errors
// ---------------------------------------------------------------------

/// A `print_error`, explained: what it says, how bad it is, and which
/// answers the machine is waiting for.
#[derive(Clone, Serialize)]
pub struct PrintError {
    /// `07FF_8007` — the form Bambu prints and people quote.
    pub code: String,
    /// `07FF8007` — the form its lookup endpoint accepts.
    pub raw: String,
    /// `error` | `warning` | `info`.
    pub level: &'static str,
    /// The sentence, where there is one for this code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<Text>,
    /// The buttons the printer is offering, in Bambu's own order.
    /// Empty for an error that is simply reported and not asked about.
    pub actions: Vec<&'static str>,
}

/// Bambu packs the severity into the third nibble: `0x_ _ _ 4 _ _ _` is
/// an error, `8` a warning, `C` information. Same arithmetic as
/// `DeviceErrorDialog::parse_error_level`.
fn level_of(code: i64) -> &'static str {
    match (code >> 12) & 0xF {
        0x4 => "error",
        0x8 => "warning",
        0xC => "info",
        _ => "error",
    }
}

/// Bambu Studio's `ActionButton` ids, reduced to the answers this system
/// can actually send. Anything that only navigates Studio's own
/// interface — "Check Assistant", "View Liveview" — is dropped rather
/// than shown as a button that would do nothing.
fn action_of(id: i64) -> Option<&'static str> {
    Some(match id {
        // Resume the job, the error having been dealt with or accepted.
        2 | 3 | 4 | 12 | 28 => "resume_print",
        5 => "stop_print",
        7 => "done",     // "Filament Extruded, Continue"
        8 | 34 => "retry",   // "Not Extruded Yet, Retry"
        9 => "continue", // "Finished, Continue"
        11 => "ok",      // acknowledge and clear
        27 => "ignore",
        51 => "abort",
        _ => return None,
    })
}

/// Look up a raw `print_error` value for a particular machine.
///
/// `serial` picks the button table: its first three characters are how
/// Bambu's own code identifies a printer family. An unknown family
/// still gets the sentence, and gets buttons from whichever family
/// happens to describe the code — better a right-looking prompt than a
/// dead end.
pub fn print_error(code: i64, serial: &str) -> PrintError {
    let raw = format!("{:08X}", code & 0xFFFF_FFFF);
    let pretty = format!("{}_{}", &raw[..4], &raw[4..]);

    let mut actions = Vec::new();
    let family: String = serial.chars().take(3).collect::<String>().to_uppercase();
    let ids = DB
        .actions
        .get(&family)
        .and_then(|table| table.get(&raw))
        .or_else(|| DB.actions.values().find_map(|table| table.get(&raw)));

    for id in ids.into_iter().flatten() {
        if let Some(name) = action_of(*id) {
            if !actions.contains(&name) {
                actions.push(name);
            }
        }
    }

    PrintError {
        text: DB.print_errors.get(&raw).filter(|t| !t.is_empty()).cloned(),
        code: pretty,
        raw,
        level: level_of(code),
        actions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two the Science Plaza machines put on screen constantly, and
    /// the reason this module exists.
    #[test]
    fn filament_prompts_are_explained_and_answerable() {
        let load = print_error(0x07FF_8007, "01P00A000000001");
        assert_eq!(load.code, "07FF_8007");
        assert_eq!(load.level, "warning");
        assert!(load.text.as_ref().unwrap().en.as_ref().unwrap().contains("nozzle"));
        assert!(load.text.as_ref().unwrap().ja.is_some());
        // "Filament Extruded, Continue" and "Not Extruded Yet, Retry".
        assert_eq!(load.actions, vec!["done", "retry"]);

        let unload = print_error(0x07FF_8003, "01P00A000000001");
        assert_eq!(unload.actions, vec!["continue"]);
        assert!(unload.text.unwrap().en.unwrap().contains("pull out the filament"));
    }

    #[test]
    fn severity_comes_from_the_code() {
        assert_eq!(print_error(0x0300_4002, "01P").level, "error");
        assert_eq!(print_error(0x0300_8004, "01P").level, "warning");
        assert_eq!(print_error(0x0500_C011, "01P").level, "info");
    }

    #[test]
    fn hms_lookup_uses_the_unseparated_code() {
        let text = hms_text("07FF200000020004").expect("a code the fleet reports");
        assert!(text.en.unwrap().contains("filament"));
        assert!(hms_text("07FF_2000_0002_0004").is_none());
        assert!(hms_url("07FF200000020004")
            .expect("a published code links to its article")
            .ends_with("e=07FF200000020004&s=device_hms&lang=en"));
    }

    /// The one code whose own sentence is wrong for this fleet.
    #[test]
    fn the_authorization_code_explains_developer_mode() {
        let text = hms_text("0500050000010007").expect("the override");
        let en = text.en.unwrap();
        assert!(en.contains("Developer Mode"));
        assert!(en.contains("LAN Only"));
        assert!(!en.contains("Studio"), "Bambu's own sentence must not survive");
        assert!(text.ja.unwrap().contains("開発者モード"));
    }

    /// A code Bambu has never published must not take the server down.
    #[test]
    fn unknown_codes_degrade_quietly() {
        let unknown = print_error(0x1234_5678, "ZZZ");
        assert_eq!(unknown.code, "1234_5678");
        assert!(unknown.text.is_none());
        assert!(unknown.actions.is_empty());
        assert!(hms_text("0000000000000000").is_none());
        // Bambu's lookup answers an unpublished code with the wiki's
        // front page, so it must not be offered as an explanation.
        assert!(hms_url("0C0003000003001A").is_none());
        assert!(hms_url("0C00030000030008").is_some());
    }
}
