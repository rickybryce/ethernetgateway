//! AI Chat via the Groq API.
//!
//! Sends user questions to the Groq API (OpenAI-compatible endpoint) and
//! returns the text response. Uses a blocking HTTP client (`ureq`) which
//! should be called from `tokio::task::spawn_blocking()`.

use std::io::Read;

const API_TIMEOUT_SECS: u64 = 30;
/// The model to ask, when the operator has not named one.
///
/// **Groq retires models, and a retired model kills this feature outright.**
/// `llama-3.3-70b-versatile` was the default until 2026-08-23, when it began
/// answering `404 model_not_found` -- "The model does not exist or you do not
/// have access to it" -- and AI Chat simply stopped working. That is why
/// `ai_model` exists: an operator can move to whatever Groq serves next without
/// waiting for a build.
///
/// `openai/gpt-oss-120b` measured clean against a live key: a plain chat model,
/// no chain-of-thought in the answer, and no built-in web tools -- which matters
/// for something reached through a gateway, since `groq/compound*` will go and
/// fetch things on its own. Two candidates were rejected on measurement:
/// `qwen/qwen3.6-27b` puts a literal `<think>` block in `content`, and
/// `groq/compound` produced 20 KB of reasoning for a one-sentence answer.
pub(crate) const GROQ_MODEL: &str = "openai/gpt-oss-120b";

#[cfg(test)]
mod model_tests {
    use super::*;

    /// **A `<think>` block is the model's working, not its answer.**  Measured on
    /// `qwen/qwen3.6-27b`, which answered a one-sentence question with 1775
    /// characters of which the first 1600 were deliberation.
    #[test]
    fn test_a_leading_thought_block_is_dropped() {
        assert_eq!(strip_thoughts("<think>\nplanning\n</think>\n\nThe answer."), "The answer.");
        assert_eq!(strip_thoughts("  <think>x</think> Answer  "), "Answer");
        // No block: untouched but trimmed.
        assert_eq!(strip_thoughts("  Just an answer.  "), "Just an answer.");
    }

    /// The two cases where the block must be **kept**, because dropping it would
    /// throw away the only text there is.
    #[test]
    fn test_an_unclosed_or_empty_thought_block_is_kept() {
        // Cut short: everything after the tag is all the operator has.
        let cut = "<think>it was thinking when the reply ended";
        assert_eq!(strip_thoughts(cut), cut);
        // Closed but nothing after it: the working is the whole reply.
        let only = "<think>all of it</think>";
        assert_eq!(strip_thoughts(only), only);
        // A tag in the middle is the model talking about the tag.
        let mid = "You write <think> like this.";
        assert_eq!(strip_thoughts(mid), mid);
    }

    /// **The characters a real model actually sends.**  Measured from live Groq
    /// replies, not imagined: an answer about a "PLC-5" comes back with U+2011
    /// non-breaking hyphens, U+202F narrow no-break spaces and U+2019
    /// apostrophes in it, and a PETSCII or 7-bit terminal renders each as two or
    /// three pieces of rubbish.  Reported from a C64 on 2026-08-23, when the
    /// fold existed but only the web browser called it.
    #[test]
    fn test_a_models_typography_reaches_the_terminal_as_ascii() {
        use super::display_for_terminal as sanitize_for_terminal;
        // Exactly what was measured coming back from Groq.
        assert_eq!(
            sanitize_for_terminal("The Altair\u{202f}8800 is a kit\u{2011}based micro"),
            "The Altair 8800 is a kit-based micro"
        );
        assert_eq!(
            sanitize_for_terminal("Allen\u{2011}Bradley\u{2019}s PLC\u{2010}5 \u{2014} a PLC"),
            "Allen-Bradley's PLC-5 - a PLC"
        );
        // Every dash in the block, since a model picks whichever it likes.
        for dash in ['\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}'] {
            assert_eq!(sanitize_for_terminal(&format!("PLC{dash}5")), "PLC-5", "{dash:?}");
        }
        // And the thing this must NOT do: real letters are not mangled.
        assert_eq!(sanitize_for_terminal("café Ångström"), "café Ångström");
    }

    /// **A wrapped line must be as many columns as it is characters.**
    ///
    /// This is the "chat is not wrapping" report, and it is the *same* defect as
    /// the mangled dashes rather than a second one. [`super::wrap_line`] counts
    /// columns, so it wraps correctly -- but a terminal that draws one glyph
    /// per byte renders a multi-byte character as two or three columns, and the
    /// line overruns the screen and wraps itself. Measured on a real Groq reply:
    /// 143 characters, **151 bytes**, so a 78-character line arrived as 82
    /// columns on an 80-column terminal.
    #[test]
    fn test_a_wrapped_line_is_as_many_columns_as_characters() {
        let reply = "The Altair\u{202f}8800 was a pioneering, kit\u{2011}based microcomputer \
                     released in 1975 that used Intel\u{2019}s 8080 CPU and sparked the \
                     home\u{2011}computer revolution.";
        // The premise, asserted rather than assumed: this text really is wider in
        // bytes than in characters before folding.
        assert!(
            reply.len() > reply.chars().count(),
            "the reply this test rests on is pure ASCII, so it proves nothing"
        );

        // 38 for a 40-column PETSCII screen, 78 for an 80-column one.
        for width in [38usize, 78] {
            for line in super::wrap_line(&super::display_for_terminal(reply), width) {
                assert!(
                    line.chars().count() <= width,
                    "{line:?} is {} characters, over {width}",
                    line.chars().count()
                );
                assert_eq!(
                    line.len(),
                    line.chars().count(),
                    "{line:?} is {} bytes but {} characters -- it will overrun the screen",
                    line.len(),
                    line.chars().count()
                );
            }
        }
    }

    /// **The reasoning knob is per-model, and the wrong value is a hard 400.**
    ///
    /// Every case here was measured against a live key: `low` on the `gpt-oss`
    /// family, `none` on `qwen` (which accepts only `none` or `default`), and
    /// nothing at all for `groq/compound-mini` and `allam-2-7b`, which refuse
    /// the parameter outright. Sending it blindly would turn three working
    /// configurations into an error.
    #[test]
    fn test_the_reasoning_knob_matches_what_each_model_accepts() {
        use super::reasoning_effort_for as effort;
        assert_eq!(effort("openai/gpt-oss-120b"), Some("low"));
        assert_eq!(effort("openai/gpt-oss-20b"), Some("low"));
        assert_eq!(effort("openai/gpt-oss-safeguard-20b"), Some("low"));
        assert_eq!(effort("qwen/qwen3.6-27b"), Some("none"), "qwen refuses `low`");
        for refuses in ["groq/compound", "groq/compound-mini", "allam-2-7b", "whisper-large-v3"] {
            assert_eq!(effort(refuses), None, "{refuses} refuses the parameter");
        }
        // The shipped default must be one we send the knob for -- that is the
        // whole saving.
        assert!(effort(super::GROQ_MODEL).is_some(), "the default gains nothing");
        // Case and stray spacing must not decide it.
        assert_eq!(effort("OpenAI/GPT-OSS-120B"), Some("low"));
    }

    /// A refusal *of the knob* is recognised, and an unrelated error is not --
    /// retrying a bad key without the parameter would just fail twice.
    #[test]
    fn test_only_a_reasoning_refusal_triggers_the_retry() {
        let refused = |m: &str| {
            super::refused_reasoning_effort(&serde_json::json!({"error": {"message": m}}))
        };
        // The two messages measured from Groq.
        assert!(refused("`reasoning_effort` is not supported with this model"));
        assert!(refused("`reasoning_effort` must be one of `none` or `default`"));
        // Not these.
        assert!(!refused("Invalid API Key"));
        assert!(!refused("The model `x` does not exist or you do not have access to it."));
        assert!(!refused("Rate limit reached for model"));
        assert!(!super::refused_reasoning_effort(&serde_json::json!({"choices": []})));
    }

    /// The "change the model" hint is for a model error, not a rate limit
    /// that happens to name the model.
    #[test]
    fn test_only_a_model_error_points_at_the_model_setting() {
        assert!(super::is_model_error("The model `x` does not exist or you do not have access to it."));
        assert!(super::is_model_error("model_not_found"));
        assert!(super::is_model_error("The model `y` has been decommissioned"));
        assert!(!super::is_model_error("Rate limit reached for model `x` in organization `o`"));
        assert!(!super::is_model_error("Request too large for model `x`"));
        assert!(!super::is_model_error("Invalid API Key"));
    }

    /// A blank model name falls back rather than asking Groq for `""`.
    #[test]
    fn test_a_blank_model_is_the_default() {
        assert_eq!(super::resolve_model(""), GROQ_MODEL);
        assert_eq!(super::resolve_model("   "), GROQ_MODEL);
        assert_eq!(super::resolve_model(" llama-x "), "llama-x");
        // And the constant cannot quietly become the empty string.
        assert!(!GROQ_MODEL.trim().is_empty());
        assert!(GROQ_MODEL.contains('/') || !GROQ_MODEL.contains(' '), "{GROQ_MODEL}");
    }
}

/// Drop a leading chain-of-thought block from an answer.
///
/// Some models put their working in `content` inside `<think>` tags rather than
/// in a field of its own -- measured on `qwen/qwen3.6-27b`, which answered a
/// one-sentence question with 1775 characters of which the first 1600 were its
/// own deliberation. An operator on a 40-column terminal reading that at 9600
/// baud is being punished for their choice of model, so it is removed here
/// rather than described in a release note.
///
/// Only a *leading* block, and only a closed one: a `<think>` in the middle of
/// an answer is the model talking about the tag, and an unclosed one means the
/// reply was cut short, where the text after it is all the operator has.
fn strip_thoughts(text: &str) -> String {
    let t = text.trim_start();
    let Some(rest) = t.strip_prefix("<think>") else { return text.trim().to_string() };
    match rest.split_once("</think>") {
        Some((_, after)) if !after.trim().is_empty() => after.trim().to_string(),
        _ => text.trim().to_string(),
    }
}

/// The model to ask: the operator's, trimmed, or [`GROQ_MODEL`] when blank.
fn resolve_model(model: &str) -> &str {
    if model.trim().is_empty() { GROQ_MODEL } else { model.trim() }
}

/// Whether a Groq error says the model itself is the problem -- retired,
/// misspelled, or not available to this key -- so the operator is pointed at
/// the model setting.  Not the bare word "model": a rate limit reads "Rate
/// limit reached for model ...", and changing the model is not its remedy.
pub(crate) fn is_model_error(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("does not exist") || m.contains("model_not_found") || m.contains("decommissioned")
}

/// Send a question to the Groq API and return the response text, asking `model`
/// -- or [`GROQ_MODEL`] when the operator has named none.
pub(crate) fn ask_model(api_key: &str, question: &str, model: &str) -> Result<String, String> {
    let model = resolve_model(model);
    let effort = reasoning_effort_for(model);

    let mut json = post_question(api_key, question, model, effort)?;
    // **Our optimisation must never cost somebody a working chat.** The knob is
    // per-model and three of the five models this key can reach refuse it
    // outright with HTTP 400 (measured below), so a model whose name the rule
    // does not recognise would be broken by sending it. The rule handles the
    // models that exist today; this handles the ones that do not yet.
    if effort.is_some() && refused_reasoning_effort(&json) {
        json = post_question(api_key, question, model, None)?;
    }
    answer_from(&json)
}

/// What to send as `reasoning_effort` for a model, if anything.
///
/// **Every value here was measured against a live key, and the wrong answer is a
/// hard failure rather than a slow one.** Asking `openai/gpt-oss-120b` "what is
/// an Altair 8800" produced 141 characters of reasoning nobody sees; with `low`
/// that fell to 25 and the *answer* got longer (132 -> 186 characters) for fewer
/// completion tokens (78 -> 63). On `qwen/qwen3.6-27b` the effect is dramatic --
/// its working goes into `content` as a `<think>` block, and `none` took the
/// reply from 589 completion tokens and 2272 characters to **35 and 148**, with
/// no block to strip. That matters at 9600 baud, where 2272 characters is two
/// and a half seconds of somebody's model thinking out loud.
///
/// And the refusals, which is why this is a list and not a default: `low` is
/// rejected with HTTP 400 by `groq/compound-mini` and `allam-2-7b` ("not
/// supported with this model") and by `qwen`, which insists on `none` or
/// `default`. Sending it blindly would take a working configuration and break
/// it.
fn reasoning_effort_for(model: &str) -> Option<&'static str> {
    let m = model.to_ascii_lowercase();
    if m.starts_with("openai/gpt-oss") {
        Some("low")
    } else if m.starts_with("qwen/") {
        // Not "low": this family accepts only `none` or `default`.
        Some("none")
    } else {
        None
    }
}

/// Did the API refuse the request *because of* `reasoning_effort`?
///
/// Matched on the parameter's name, which both refusal messages contain, rather
/// than on the whole sentence -- the wording is Groq's to change and the
/// parameter name is the part that identifies the cause.
fn refused_reasoning_effort(json: &serde_json::Value) -> bool {
    json.get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .is_some_and(|m| m.contains("reasoning_effort"))
}

/// One request, returning the parsed reply.
fn post_question(
    api_key: &str,
    question: &str,
    model: &str,
    effort: Option<&str>,
) -> Result<serde_json::Value, String> {
    let url = "https://api.groq.com/openai/v1/chat/completions";
    let mut request_body = serde_json::json!({
        "model": model,
        "messages": [
            {"role": "user", "content": question}
        ]
    });
    if let (Some(effort), Some(map)) = (effort, request_body.as_object_mut()) {
        map.insert("reasoning_effort".to_string(), serde_json::json!(effort));
    }

    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(std::time::Duration::from_secs(API_TIMEOUT_SECS)))
            // Read the body on non-2xx responses instead of collapsing them into
            // an opaque "http status: 401" transport error.  Groq returns a JSON
            // body with a descriptive `error.message` (e.g. "Invalid API Key")
            // even on failures; keeping the response lets the extraction below
            // surface that message to the user.
            .http_status_as_error(false)
            .build(),
    );

    let response = agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", api_key))
        .send(
            serde_json::to_string(&request_body)
                .map_err(|e| format!("JSON serialize error: {}", e))?
                .as_bytes(),
        )
        .map_err(|e| format!("API error: {}", e))?;

    let mut body_bytes = Vec::new();
    response
        .into_body()
        .as_reader()
        .take(1024 * 1024)
        .read_to_end(&mut body_bytes)
        .map_err(|e| format!("Read error: {}", e))?;

    serde_json::from_slice(&body_bytes).map_err(|e| format!("JSON parse error: {}", e))
}

/// The answer inside a reply, or Groq's own error.
fn answer_from(json: &serde_json::Value) -> Result<String, String> {
    let message = json.get("choices").and_then(|c| c.get(0)).and_then(|c| c.get("message"));
    let field = |name: &str| -> Option<String> {
        message
            .and_then(|m| m.get(name))
            .and_then(|t| t.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };
    // **`content`, then `reasoning`, because an empty answer is the worst
    // outcome.** The reasoning-capable models put their working in a second
    // field and their answer in `content` -- but a model asked for very few
    // tokens spends them all on the working and returns `content: ""`, which
    // this used to hand back verbatim: a blank screen, indistinguishable from a
    // hang. Measured on `openai/gpt-oss-20b`, whose whole reply was 322
    // characters of `reasoning` and nothing else.
    field("content")
        .map(|s| strip_thoughts(&s))
        .or_else(|| field("reasoning").map(|s| strip_thoughts(&s)))
        .ok_or_else(|| {
            if let Some(err) = json
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
            {
                format!("Groq error: {}", err)
            } else {
                "No response from Groq".to_string()
            }
        })
}

/// Strip bytes that would corrupt a terminal session if a remote
/// response (or a prompt-injected reply through the LLM) tried to
/// smuggle them: ASCII control codes (< 0x20) except tab, plus DEL
/// and IAC.  Non-ASCII Unicode is preserved so the model can return
/// accented or extended characters.  Bare ESC is dropped — the
/// trailing bytes of any CSI/OSC sequence then render as visible
/// printable text rather than as cursor moves or color changes.
pub(crate) fn sanitize_for_terminal(s: &str) -> String {
    let kept: String = s
        .chars()
        .filter(|&c| {
            let b = c as u32;
            // Allow tab and printable characters; drop C0 controls, DEL, and
            // the C1 control range (U+0080–U+009F) which some 8-bit terminals
            // interpret as CSI/OSC introducers.  A real telnet IAC is a raw
            // 0xFF *byte* — it cannot exist as a char in a &str, so IAC
            // escaping is handled on the wire in tnio, not by filtering here.
            c == '\t' || (b >= 0x20 && b != 0x7F && !(0x80..=0x9F).contains(&b))
        })
        .collect::<String>();
    kept
}

/// Text on its way to a terminal: control bytes stripped **and** typography
/// folded to ASCII.
///
/// **The composed rule needs a name, because the two halves were separate and
/// only one caller ever took both.** `fold_terminal_safe` lived in the web
/// browser and was called nowhere else, so AI Chat and the weather service
/// stripped escapes and then printed the typography raw. On a PETSCII or 7-bit
/// terminal each such character arrives as two or three pieces of rubbish --
/// reported from a C64 on 2026-08-23, asking what a PLC-5 is and getting the
/// hyphens back as garbage.
///
/// It also **fixes the wrapping**, which looked like a second bug and is the
/// same one: [`wrap_line`] counts *columns*, and a line of 78 characters
/// containing four multi-byte ones is 82 bytes -- 82 columns on a terminal that
/// draws one glyph per byte -- so it overran an 80-column screen and wrapped
/// itself. Measured on a real reply: 143 characters, 151 bytes before folding
/// and 143 after, at which point 78 characters is 78 columns.
///
/// **Not folded into [`sanitize_for_terminal`]**, though that was tried: the web
/// browser sanitizes a page's *URL* with it, and folding an en-dash in a URL
/// breaks relative-link resolution. `test_sanitize_does_not_fold_the_url_or_
/// form_values` caught it, which is exactly the test one hopes exists.
pub(crate) fn display_for_terminal(s: &str) -> String {
    fold_terminal_safe(&sanitize_for_terminal(s))
}

/// Fold the characters a text-mode terminal cannot draw down to ASCII.
///
/// **Measured, not guessed.** Loading `telnetbible.com` through this browser
/// and capturing the wire showed page 1 carrying zero bytes above 0x7F and
/// page 3 carrying **918** — a third of the stream. Every one of them was a
/// box-drawing character: `html2text` renders an HTML table with `─` (284 of
/// them), `│`, `┼`, `┴`, `┬`, each three bytes of UTF-8. On a 7-bit console —
/// an SC126 running EGT80, a C64, any real serial terminal — each arrives as
/// three unrenderable characters, which is exactly the "garbage from page two
/// onward" an operator sees. It looks like a terminal fault and is not one.
///
/// The browser has since turned borders off (`no_table_borders()`): most web
/// tables are layout, and their boxes cost more rows than their content.  The
/// fold stays for box drawing from every other source -- a page's own text, an
/// AI answer, a gopher menu -- translated to `+---+`, which every terminal
/// since the teletype can draw.
///
/// **Every surface that shows fetched text needs this, and for two releases
/// only one of them had it.** It lived in `webbrowser` and was called nowhere
/// else, so AI Chat and the weather service sanitized their text and printed
/// the typography raw: a Groq answer about a "PLC-5" arrives with U+2011
/// non-breaking hyphens and U+202F narrow spaces in it, which a PETSCII or
/// 7-bit terminal renders as two or three pieces of rubbish per character.
/// Reported from a C64 on 2026-08-23. It is called through
/// [`display_for_terminal`] now -- deliberately not from
/// [`sanitize_for_terminal`], which also sanitizes URLs (see there) -- so a
/// new consumer gets it by calling that one function rather than by
/// remembering two.
///
/// **Deliberately narrow.** Only characters with an unambiguous ASCII
/// equivalent are folded: box drawing, the smart quotes and dashes that word
/// processors emit, the non-breaking space. Accented letters and non-Latin
/// scripts are left exactly as they were — a modern terminal over SSH still
/// renders them, and turning them into `?` would trade one class of wrong
/// output for another. This fixes what was measured and nothing else.
pub(crate) fn fold_terminal_safe(s: &str) -> String {
    s.chars()
        .filter_map(|c| {
            Some(match c {
                // Box drawing, light through heavy and double: horizontals,
                // verticals, then every corner and junction as '+'.
                '\u{2500}' | '\u{2501}' | '\u{2504}' | '\u{2505}' | '\u{2508}' | '\u{2509}'
                | '\u{254C}' | '\u{254D}' | '\u{2550}' | '\u{2574}' | '\u{2576}'
                | '\u{2578}' | '\u{257A}' => '-',
                '\u{2502}' | '\u{2503}' | '\u{2506}' | '\u{2507}' | '\u{250A}' | '\u{250B}'
                | '\u{254E}' | '\u{254F}' | '\u{2551}' | '\u{2575}' | '\u{2577}'
                | '\u{2579}' | '\u{257B}' => '|',
                c if ('\u{2500}'..='\u{257F}').contains(&c) => '+',
                // Block elements and shading — a filled cell reads as '#'.
                c if ('\u{2580}'..='\u{259F}').contains(&c) => '#',
                // The typography a CMS emits without being asked.
                '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{2032}' => '\'',
                '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' | '\u{2033}' => '"',
                '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
                '\u{00A0}' | '\u{2007}' | '\u{202F}' | '\u{2009}' => ' ',
                '\u{2022}' | '\u{00B7}' | '\u{25AA}' | '\u{25CF}' | '\u{25E6}' => '*',
                // A soft hyphen is an invisible break hint; on a fixed-width
                // screen it is noise, so it goes rather than becoming '-'.
                '\u{00AD}' => return None,
                // U+2026 is deliberately NOT mapped here: it is the one fold
                // that is not one-for-one, and it is expanded below.  Mapping
                // it to '.' here would consume it and leave a single dot.
                other => other,
            })
        })
        .collect::<String>()
        // The ellipsis is the one fold that is not 1:1, done after the pass so
        // the character map above stays a simple substitution.
        .replace('\u{2026}', "...")
}

/// Text for a terminal that can show nothing but ASCII: a Commodore, which
/// draws a byte above 0x7F as a graphics character, or a 7-bit terminal,
/// which cannot draw UTF-8 at all.
///
/// [`fold_terminal_safe`] stays narrow on purpose -- a modern terminal over
/// SSH renders an accented letter, so it is left alone there.  This is the
/// other half, for the terminals that cannot: a Latin letter becomes its
/// plain letter (`Bahia`, not `Bah` and a graphic), a few common symbols
/// become their ASCII spelling, an emoji or an invisible joiner goes, and
/// anything else outside ASCII is a `?` -- one mark per character rather
/// than three pieces of rubbish per byte.  ASCII passes through untouched,
/// control bytes included, so a caller's own markers survive it.
pub(crate) fn fold_to_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in fold_terminal_safe(s).chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        let folded: &str = match c {
            'À'..='Å' | 'Ā' | 'Ă' | 'Ą' => "A",
            'à'..='å' | 'ā' | 'ă' | 'ą' | 'ª' => "a",
            'Æ' => "AE",
            'æ' => "ae",
            'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => "C",
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' | '¢' => "c",
            'Ð' | 'Ď' | 'Đ' => "D",
            'ð' | 'ď' | 'đ' => "d",
            'È'..='Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => "E",
            'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
            'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => "G",
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
            'Ĥ' | 'Ħ' => "H",
            'ĥ' | 'ħ' => "h",
            'Ì'..='Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => "I",
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
            'Ĳ' => "IJ",
            'ĳ' => "ij",
            'Ĵ' => "J",
            'ĵ' => "j",
            'Ķ' => "K",
            'ķ' | 'ĸ' => "k",
            'Ĺ' | 'Ļ' | 'Ľ' | 'Ŀ' | 'Ł' => "L",
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
            'Ñ' | 'Ń' | 'Ņ' | 'Ň' | 'Ŋ' => "N",
            'ñ' | 'ń' | 'ņ' | 'ň' | 'ŉ' | 'ŋ' => "n",
            'Ò'..='Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' => "O",
            'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'º' => "o",
            'Œ' => "OE",
            'œ' => "oe",
            'Ŕ' | 'Ŗ' | 'Ř' => "R",
            'ŕ' | 'ŗ' | 'ř' => "r",
            'Ś' | 'Ŝ' | 'Ş' | 'Š' => "S",
            'ś' | 'ŝ' | 'ş' | 'š' | 'ſ' => "s",
            'ß' => "ss",
            'Ţ' | 'Ť' | 'Ŧ' => "T",
            'ţ' | 'ť' | 'ŧ' => "t",
            'Þ' => "Th",
            'þ' => "th",
            'Ù'..='Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => "U",
            'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'µ' => "u",
            'Ŵ' => "W",
            'ŵ' => "w",
            'Ý' | 'Ÿ' | 'Ŷ' => "Y",
            'ý' | 'ÿ' | 'ŷ' => "y",
            'Ź' | 'Ż' | 'Ž' => "Z",
            'ź' | 'ż' | 'ž' => "z",
            '©' => "(c)",
            '®' => "(R)",
            '™' => "(TM)",
            '°' => "deg",
            '×' => "x",
            '÷' => "/",
            '±' => "+/-",
            '¹' => "1",
            '²' => "2",
            '³' => "3",
            '¼' => "1/4",
            '½' => "1/2",
            '¾' => "3/4",
            '«' | '»' => "\"",
            '¡' => "!",
            '¿' => "?",
            '£' => "GBP",
            '€' => "EUR",
            '¥' => "JPY",
            // Marks that carry meaning in a table or a rating.
            '\u{2713}' | '\u{2714}' | '\u{2611}' => "v",
            '\u{2717}' | '\u{2718}' | '\u{2612}' => "x",
            '\u{2605}' | '\u{2606}' => "*",
            // Emoji and pictographs, their skin-tone and style modifiers, the
            // invisible joiners between them, and an accent written as a
            // separate combining mark (the letter before it already went out
            // plain): nothing to draw.
            '\u{1F000}'..='\u{1FAFF}' | '\u{FE00}'..='\u{FE0F}' | '\u{0300}'..='\u{036F}'
            | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' => "",
            _ => "?",
        };
        out.push_str(folded);
    }
    out
}

/// How many columns an ANSI terminal draws `c` in: two for CJK and emoji,
/// one for anything else.  For text as the terminal will get it -- folded
/// first for a C64 or an ASCII one (`display_for_terminal`, `web_text`),
/// where a `ß` is the two letters `ss` by then.
pub(crate) fn display_cols(c: char) -> usize {
    let wide = matches!(c,
        '\u{1100}'..='\u{115F}' | '\u{2E80}'..='\u{A4CF}' | '\u{AC00}'..='\u{D7A3}'
        | '\u{F900}'..='\u{FAFF}' | '\u{FE30}'..='\u{FE4F}' | '\u{FF00}'..='\u{FF60}'
        | '\u{FFE0}'..='\u{FFE6}' | '\u{1F300}'..='\u{1FAFF}' | '\u{20000}'..='\u{3FFFD}');
    if wide { 2 } else { 1 }
}

/// The widest any terminal draws `c`: an ANSI one as `display_cols`, an
/// ASCII-only one as its fold (`ß` as `ss`, `fold_to_ascii`).  For text laid
/// out once and drawn on any of them (the browser's pages); the sentinels
/// round a link number are one each, drawn as `[` and `]`.
pub(crate) fn widest_cols(c: char) -> usize {
    if c.is_ascii() {
        return 1;
    }
    let folded = fold_to_ascii(c.encode_utf8(&mut [0; 4])).chars().count();
    folded.max(display_cols(c))
}

/// `s`'s width in columns (`display_cols`).
pub(crate) fn text_cols(s: &str) -> usize {
    s.chars().map(display_cols).sum()
}

/// Word-wrap a single line to fit within `width` columns
/// (`display_cols`), breaking at spaces.
pub(crate) fn wrap_line(line: &str, width: usize) -> Vec<String> {
    if line.is_empty() {
        return vec![String::new()];
    }
    if text_cols(line) <= width {
        return vec![line.to_string()];
    }
    let mut result = Vec::new();
    let mut remaining = line;
    while !remaining.is_empty() {
        // Where `width` columns end (`display_cols`: a CJK character is
        // two), counted only that far: counting the whole remainder on
        // every pass made one long line quadratic, and a hostile page can
        // be 1 MB of it.
        let mut cols = 0;
        let fit = remaining.char_indices().find(|&(_, c)| {
            cols += display_cols(c);
            cols > width
        });
        let Some((boundary, _)) = fit else {
            result.push(remaining.to_string());
            break;
        };
        // At least one character a row, however wide.
        let boundary = if boundary == 0 {
            remaining
                .char_indices()
                .nth(1)
                .map_or(remaining.len(), |(i, _)| i)
        } else {
            boundary
        };
        let break_at = remaining[..boundary].rfind(' ').unwrap_or(boundary);
        let break_at = if break_at == 0 { boundary } else { break_at };
        result.push(remaining[..break_at].to_string());
        remaining = remaining[break_at..].trim_start();
    }
    result
}

#[cfg(test)]
mod tests {
    /// Width is columns, not characters: a CJK character or an emoji is two
    /// on an ANSI screen.  A wrapped row and a truncated one fit the screen
    /// in columns.  The browser, laying a page out once for any terminal,
    /// also counts a fold's width: a `ß` is two once it is `ss`.
    #[test]
    fn test_wide_characters_take_two_columns() {
        assert_eq!(text_cols("abc"), 3);
        assert_eq!(text_cols("\u{4f60}\u{597d}"), 4);
        assert_eq!(text_cols("Stra\u{df}e"), 6);
        assert_eq!(text_cols("20\u{b0}C"), 4);
        assert_eq!((widest_cols('\u{df}'), widest_cols('\u{b0}'), widest_cols('\u{4f60}'), widest_cols('a')), (2, 3, 2, 1));
        assert_eq!(text_cols("\u{1f600}"), 2);
        assert_eq!(text_cols("caf\u{e9}"), 4);
        let rows = wrap_line("\u{4f60}\u{597d}\u{4e16}\u{754c}\u{4f60}\u{597d}", 5);
        assert_eq!(rows, vec!["\u{4f60}\u{597d}", "\u{4e16}\u{754c}", "\u{4f60}\u{597d}"]);
        assert!(rows.iter().all(|r| text_cols(r) <= 5));
        // Few enough characters, too many columns: still wrapped.
        assert_eq!(wrap_line("\u{4f60}\u{597d}\u{4e16}", 5), vec!["\u{4f60}\u{597d}", "\u{4e16}"]);
        // One character wider than the row still gets a row of its own.
        assert_eq!(wrap_line("\u{4f60}\u{597d}", 1), vec!["\u{4f60}", "\u{597d}"]);
        // ASCII as before (it breaks at the last space before the column
        // that does not fit, so here before "bbb").
        assert_eq!(wrap_line("aaa bbb ccc", 7), vec!["aaa", "bbb ccc"]);
        assert_eq!(wrap_line("aaa bbb ccc", 8), vec!["aaa bbb", "ccc"]);
        use crate::webbrowser::{truncate_path_to_width, truncate_to_width};
        assert_eq!(truncate_to_width("\u{4f60}\u{597d}\u{4e16}\u{754c}abc", 7), "\u{4f60}\u{597d}...");
        assert_eq!(truncate_to_width("\u{4f60}\u{597d}", 4), "\u{4f60}\u{597d}");
        assert_eq!(truncate_to_width("abcdefgh", 6), "abc...");
        assert_eq!(truncate_path_to_width("/a/\u{4f60}\u{597d}\u{4e16}", 8), "...\u{597d}\u{4e16}");
        assert_eq!(truncate_path_to_width("/abc/defgh", 8), "...defgh");
    }

    /// The ASCII-only fold: plain letters for Latin ones, words for a few
    /// symbols, nothing for emoji, one `?` for anything else -- and ASCII,
    /// control bytes included, untouched.
    #[test]
    fn test_fold_to_ascii() {
        assert_eq!(fold_to_ascii("Bahía Blanca, Glashütte"), "Bahia Blanca, Glashutte");
        assert_eq!(fold_to_ascii("Straße Æsir Œuvre"), "Strasse AEsir OEuvre");
        assert_eq!(fold_to_ascii("© 2026 – 20°C ½"), "(c) 2026 - 20degC 1/2");
        assert_eq!(fold_to_ascii("\u{1F3A7}Prefer \u{1F44D}\u{1F3FD}\u{200D}ok"), "Prefer ok");
        assert_eq!(fold_to_ascii("Привет"), "??????");
        assert_eq!(fold_to_ascii("Cafe\u{301} \u{2713} \u{2717} \u{2605}\u{2605}\u{2606} \u{2602}"), "Cafe v x *** ?");
        assert_eq!(fold_to_ascii("a\u{2}12\u{3}b\r\n"), "a\u{2}12\u{3}b\r\n");
        assert!(fold_to_ascii("“quoted” ’s").is_ascii());
    }

    use super::*;

    #[test]
    fn test_api_timeout_is_reasonable() {
        const _: () = assert!(API_TIMEOUT_SECS >= 10, "too short for LLM response");
        const _: () = assert!(API_TIMEOUT_SECS <= 120, "too long to wait");
    }

    #[test]
    fn test_wrap_line_short() {
        assert_eq!(wrap_line("hello", 40), vec!["hello"]);
    }

    #[test]
    fn test_wrap_line_empty() {
        assert_eq!(wrap_line("", 40), vec![""]);
    }

    #[test]
    fn test_wrap_line_long() {
        let lines = wrap_line("the quick brown fox jumps over the lazy dog", 20);
        assert!(lines.len() > 1);
        for line in &lines {
            assert!(line.chars().count() <= 20, "line too long: '{}'", line);
        }
    }

    #[test]
    fn test_wrap_line_exact() {
        assert_eq!(wrap_line("1234567890", 10), vec!["1234567890"]);
    }

    #[test]
    fn test_wrap_line_no_spaces() {
        let lines = wrap_line("abcdefghijklmnopqrstuvwxyz", 10);
        assert!(lines.len() > 1);
    }

    #[test]
    fn test_wrap_line_preserves_words() {
        let lines = wrap_line("hello world foo bar", 12);
        assert_eq!(lines[0], "hello world");
        assert_eq!(lines[1], "foo bar");
    }

    #[test]
    fn test_sanitize_strips_ansi_escape() {
        assert_eq!(sanitize_for_terminal("\x1b[31mred\x1b[0m"), "[31mred[0m");
    }

    #[test]
    fn test_sanitize_strips_bare_cr_and_nul() {
        assert_eq!(sanitize_for_terminal("a\rb\0c"), "abc");
    }

    #[test]
    fn test_sanitize_keeps_printable_latin1() {
        // U+00FF (ÿ) is a printable Latin-1 character and must be preserved.
        // The real telnet IAC (a wire 0xFF byte) can never reach here as a
        // char, so it is handled downstream in tnio, not by char filtering.
        assert_eq!(sanitize_for_terminal("ok\u{00ff}done"), "ok\u{00ff}done");
    }

    #[test]
    fn test_sanitize_keeps_tab_and_unicode() {
        assert_eq!(sanitize_for_terminal("a\tb café"), "a\tb café");
    }

    #[test]
    fn test_sanitize_strips_del() {
        assert_eq!(sanitize_for_terminal("a\x7fb"), "ab");
    }

    #[test]
    fn test_wrap_line_petscii_width() {
        let text = "This is a test of the PETSCII word wrapping at 38 columns wide";
        let lines = wrap_line(text, 38);
        for line in &lines {
            assert!(line.chars().count() <= 38, "line '{}' exceeds 38 chars", line);
        }
    }

    #[test]
    fn test_wrap_line_long_word_respects_width() {
        // A single word longer than the width has no space to break on, so it
        // must be hard-broken into chunks that each still fit the width.
        let lines = wrap_line("abcdefghij", 4);
        for l in &lines {
            assert!(l.chars().count() <= 4, "chunk '{}' exceeds width 4", l);
        }
        assert_eq!(lines.concat(), "abcdefghij", "hard break must not drop chars");
    }

    #[test]
    fn test_wrap_line_multibyte_hard_break_no_panic() {
        // Forced break on multibyte chars must land on UTF-8 boundaries (never
        // panic on a byte slice) and still respect the width. 7 two-byte 'é's,
        // no spaces to break on.
        let lines = wrap_line("ééééééé", 3);
        for l in &lines {
            assert!(l.chars().count() <= 3, "chunk '{}' exceeds width 3", l);
        }
        assert_eq!(lines.concat(), "ééééééé", "hard break must not drop chars");
    }

    #[test]
    fn test_sanitize_strips_c1_controls() {
        // The C1 control range (U+0080–U+009F) — e.g. U+009B (CSI) — is
        // dropped while surrounding printable text survives.
        assert_eq!(sanitize_for_terminal("a\u{009b}b"), "ab");
        assert_eq!(sanitize_for_terminal("x\u{0080}mid\u{009f}y"), "xmidy");
    }
}

#[cfg(test)]
mod live_gate {
    /// **The default model actually answers, through the shipped call.**
    ///
    /// The gate this feature did not have, and the reason it broke silently:
    /// `llama-3.3-70b-versatile` was retired by Groq and every unit test still
    /// passed, because none of them spoke to Groq. It asserts three things a
    /// working AI Chat needs -- a reply arrives, it is not empty, and it carries
    /// no chain-of-thought markup -- since a model can satisfy the first and
    /// fail the others (measured: `qwen/qwen3.6-27b` returns 1775 characters
    /// beginning with `<think>`, `openai/gpt-oss-20b` under a small token
    /// budget returns nothing but `reasoning`).
    ///
    /// Ignored: needs a Groq key and the network. Set `GROQ_KEY`, and
    /// `GROQ_TEST_MODEL` to try one you are considering.
    #[test]
    #[ignore]
    fn test_the_configured_model_answers() {
        // Ignored, so running it is asking for it: no key is a failure, not
        // a pass that asked no model anything.
        let key = std::env::var("GROQ_KEY").expect("set GROQ_KEY to run this");
        let model = std::env::var("GROQ_TEST_MODEL").unwrap_or_else(|_| super::GROQ_MODEL.into());
        let answer = super::ask_model(&key, "In one sentence, what is an Altair 8800?", &model)
            .unwrap_or_else(|e| panic!("{model} did not answer: {e}"));
        println!("{model} answered {} chars: {answer}", answer.len());
        assert!(!answer.trim().is_empty(), "{model} returned an empty answer");
        assert!(
            !answer.contains("<think>"),
            "{model} put its working in the answer, which an operator reads at 9600 baud: {answer}"
        );
        assert!(
            answer.to_lowercase().contains("8080") || answer.to_lowercase().contains("mits"),
            "{model} answered something, but not about an Altair: {answer}"
        );
    }
}
