//! Text-based web browser for telnet sessions.
//!
//! Fetches HTTP(S) pages, converts HTML to wrapped plain text with numbered
//! link references, and supports page-by-page navigation. Designed to work
//! within the 40-column PETSCII constraint as well as wider ANSI/ASCII terminals.

use html2text::render::{RichAnnotation, TaggedLine, TaggedLineElement};
use html2text::{config, Element, Handle, RcDom};
use std::io::Read;

use crate::logger::glog;

/// Bookmarks file, inside the data directory (see `config::DATA_DIR`).
///
/// It used to say "next to the binary" and be exactly that, which is what
/// the one-folder move exists to end.  Missed in the first pass: the doc
/// comment named the old location, so grepping for the *paths* found it and
/// grepping for the rule would not have.
const BOOKMARKS_FILE: &str = "ethernetgateway-data/bookmarks.txt";
/// Maximum number of bookmarks.
const MAX_BOOKMARKS: usize = 100;

/// Maximum HTTP response body size (1 MB).
const MAX_BODY_SIZE: usize = 1024 * 1024;
/// Maximum rendered lines to keep (prevents memory bloat on huge pages).
const MAX_RENDERED_LINES: usize = 5000;

/// Columns a page line may have beyond the width html2text wraps it to: the
/// room a `[NNN]` link number takes.  The screen shows `width + this`, so a
/// line is never cut there -- see [`rewrap_for_screen`].
pub(crate) const LINK_MARKER_ROOM: usize = 5;
/// The narrowest a table column may be made: a short word and its link
/// number, `login[123]`.  See [`render_html_body`].
const LINK_WORD_ROOM: usize = 10;
/// HTTP request timeout in seconds.
const HTTP_TIMEOUT_SECS: u64 = 15;
/// How long to wait for the TCP connection itself, as opposed to the reply.
///
/// Separate from `HTTP_TIMEOUT_SECS` because the two failures are different
/// and deserve different patience.  A host that offers no HTTPS usually
/// *drops* packets on 443 rather than refusing them, so the only way to learn
/// that is to stop waiting -- and charging that to the whole-request budget
/// made a bare hostname for an HTTP-only site sit for fifteen seconds before
/// falling back.  A TCP handshake to any reachable host completes in well
/// under five; it is the *response* that can legitimately be slow, and that
/// still gets the full `HTTP_TIMEOUT_SECS`.
///
/// A TLS error needs none of this: the far end answers immediately, so that
/// fallback was always instant.  This shortens only the silent case.
const CONNECT_TIMEOUT_SECS: u64 = 5;
/// Maximum HTTP redirects to follow.  We follow them manually (ureq's
/// auto-follow is disabled) so each hop is SSRF-checked before we connect;
/// 10 matches ureq's former default.
const MAX_REDIRECTS: usize = 10;
/// Maximum DOM nesting depth we will render.  html5ever parses without a
/// depth limit, so an adversarial page of deeply-nested tags (e.g. tens of
/// thousands of unclosed `<div>`s, well under `MAX_BODY_SIZE`) builds a very
/// deep tree.  Our own title/form extractors (`extract_title_from_dom`,
/// `extract_forms_from_dom`, and the `collect_field_labels` / `extract_form_fields`
/// helpers) recurse over `node.children`, so on such a tree they overflow the
/// modest `spawn_blocking` thread stack and abort the *entire* gateway process
/// (SIGABRT), not just the one request.  (html2text's own render pass and its
/// `RcDom` `Drop` are iterative — see markup5ever_rcdom's worklist `Drop` — so
/// they tolerate arbitrarily deep trees; only our recursive walkers need this
/// bound.)  Measured empirically, the full unguarded pipeline survives ~2048
/// levels and overflows by ~4096, so 512 — the depth real browsers historically
/// cap near — keeps a comfortable margin while sitting far above any legitimate
/// page (which nests only tens deep).  See `render_html_body`.
const MAX_DOM_DEPTH: usize = 512;

/// Result of fetching and rendering a web page.
pub(crate) struct WebPage {
    /// Page title extracted from `<title>`, if any.
    pub title: Option<String>,
    /// Rendered text lines (plain text, already wrapped to target width).
    pub lines: Vec<String>,
    /// Extracted link URLs, indexed starting at 1 (`links[0]` = link `[1]`).
    pub links: Vec<String>,
    /// Final URL after redirects.
    pub url: String,
    /// HTML forms found on the page.
    pub forms: Vec<WebForm>,
    /// The sites (`host:port`, see [`http_site`]) this fetch reached over
    /// plain HTTP after HTTPS failed: the site whose HTTPS failed, and each
    /// cleartext hop a redirect or refresh took from there.  Empty when
    /// nothing fell back.  A form sent over `http://` to one of them, or from
    /// a page of one, asks first (`web_submit_form`): its relative actions
    /// resolve to `http://`, with no HTTPS attempt at all.
    pub fallback_sites: Vec<String>,
    /// For each link (`links[i]`), the other servers that hold the same
    /// thing: a gopher menu's `+` items and the item they stand in for
    /// (RFC 1436).  Following a link whose server is down tries them in
    /// turn.  Empty where nothing has an alternate.
    pub alternates: Vec<Vec<String>>,
}

impl WebPage {
    /// Strip terminal-control bytes from all remote-derived text before it
    /// reaches a retro terminal.  A hostile or MITM'd web page / gopher
    /// server can embed ANSI/CSI/OSC escape sequences to move the cursor,
    /// recolor the screen, or spoof the UI — the same threat the AI-chat
    /// path defeats with `aichat::sanitize_for_terminal`.  We reuse that
    /// exact filter here (rather than a second copy of the rule), applied to
    /// the title and every rendered line.  The one wrinkle is the `\x02N\x03`
    /// link-marker sentinels the renderers embed and the telnet consumer
    /// parses: those framing bytes are C0 controls the filter would strip,
    /// so `sanitize_line_keep_markers` splits them out and sanitizes only the
    /// human-readable segments around them.  A page that injects literal
    /// 0x02/0x03 can at most spoof a link *number* on screen (the
    /// authoritative `links` array is built separately) — the pre-existing,
    /// cosmetic sentinel-collision behavior, not an escape-injection vector.
    /// Idempotent.
    pub(crate) fn sanitize(&mut self) {
        use crate::aichat::sanitize_for_terminal;
        if let Some(title) = self.title.as_mut() {
            // Folded like the body: the title is drawn on the same screen.
            *title = crate::aichat::display_for_terminal(title);
        }
        for line in self.lines.iter_mut() {
            *line = sanitize_line_keep_markers(line);
        }
        // The URL is shown in the status line; a gopher selector can carry
        // attacker-chosen bytes into it (`build_gopher_url`).
        self.url = sanitize_for_terminal(&self.url);
        // Form text is rendered by the telnet form UI (`web_show_forms` /
        // `web_edit_form`).  Sanitize only the DISPLAY-only strings here —
        // form/field labels and Select option display text — never a field
        // `value` or `name`: those are submitted back to the server, and
        // `sanitize_for_terminal` strips control bytes (incl. newlines) that a
        // legitimate textarea value may need.  Field values are sanitized at
        // display time instead (see `web_edit_form`), so the submitted copy
        // stays byte-exact while the terminal never sees raw escapes (M-8).
        for form in self.forms.iter_mut() {
            form.label = sanitize_for_terminal(&form.label);
            for field in form.fields.iter_mut() {
                match field {
                    FormField::Text { label, .. }
                    | FormField::TextArea { label, .. }
                    | FormField::Checkbox { label, .. }
                    | FormField::Radio { label, .. } => {
                        *label = sanitize_for_terminal(label);
                    }
                    FormField::Select { label, options, .. } => {
                        *label = sanitize_for_terminal(label);
                        for (_value, display) in options.iter_mut() {
                            *display = sanitize_for_terminal(display);
                        }
                    }
                    FormField::Hidden { .. } => {}
                }
            }
        }
    }
}


/// Apply `aichat::sanitize_for_terminal` to a rendered line while preserving
/// the `\x02N\x03` link-marker sentinels (see [`WebPage::sanitize`]).
fn sanitize_line_keep_markers(line: &str) -> String {
    // Fast path: no sentinels, sanitize the whole line in one pass.
    if !line.contains(['\u{02}', '\u{03}']) {
        return crate::aichat::display_for_terminal(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut segment = String::new();
    for c in line.chars() {
        if c == '\u{02}' || c == '\u{03}' {
            out.push_str(&crate::aichat::display_for_terminal(&segment));
            segment.clear();
            out.push(c);
        } else {
            segment.push(c);
        }
    }
    out.push_str(&crate::aichat::display_for_terminal(&segment));
    out
}

/// A single field within an HTML form.
#[derive(Clone, Debug)]
pub(crate) enum FormField {
    /// Text-like input (text, search, email, url, tel, number, password, etc.)
    Text {
        name: String,
        value: String,
        label: String,
        input_type: String,
    },
    /// Hidden input — not displayed but included in submission.
    Hidden { name: String, value: String },
    /// Textarea element.
    TextArea { name: String, value: String, label: String },
    /// Select dropdown with options.
    Select {
        name: String,
        options: Vec<(String, String)>, // (value, display_text)
        selected: usize,
        label: String,
    },
    /// Checkbox input.
    Checkbox {
        name: String,
        value: String,
        checked: bool,
        label: String,
    },
    /// Radio button input.
    Radio {
        name: String,
        value: String,
        checked: bool,
        label: String,
    },
}

/// A parsed HTML form.
#[derive(Clone, Debug)]
pub(crate) struct WebForm {
    /// Form action URL (may be relative).
    pub action: String,
    /// HTTP method: "get" or "post" (lowercase).
    pub method: String,
    /// Human-readable label for the form.
    pub label: String,
    /// Fields in document order.
    pub fields: Vec<FormField>,
}

/// Map a 1-based display number (which skips Hidden fields) to the real index.
pub(crate) fn visible_field_index(fields: &[FormField], display_num: usize) -> Option<usize> {
    let mut count = 0;
    for (i, f) in fields.iter().enumerate() {
        if matches!(f, FormField::Hidden { .. }) {
            continue;
        }
        count += 1;
        if count == display_num {
            return Some(i);
        }
    }
    None
}

/// Check whether a ureq error indicates the server doesn't speak TLS at all
/// (e.g. responds with plain HTTP to a TLS ClientHello).  Does NOT match
/// certificate validation errors — those mean TLS is working but the cert is bad.
fn is_tls_error(e: &ureq::Error) -> bool {
    let msg = e.to_string();
    msg.contains("corrupt message") || msg.contains("InvalidContentType")
}

/// Does this error mean the host simply serves no HTTPS at all?
///
/// A great deal of the web this browser exists for is HTTP-only, with nothing
/// listening on 443 -- textfiles.com is the canonical example.  Typing a bare
/// hostname gives `https://` (see `normalize_url`), so without this those
/// sites were unreachable by name: the connection was refused and the error
/// was returned rather than retried.  Only an explicit `http://` worked, which
/// is not something a reader should have to know.
///
/// Matched on the ERROR VARIANT rather than on message text, and narrowly:
///
/// * `Io` with a refused/reset/aborted connection means nothing is answering
///   on 443.  Retrying over HTTP is the useful thing to do.
/// * `HostNotFound` is deliberately excluded -- DNS failed, so HTTP would fail
///   identically and a retry only doubles the wait before the same error.
/// * `Timeout` IS included, via `https_timed_out` -- and that is a judgement
///   call worth stating.  A filtered 443 and a merely slow HTTPS server look
///   identical from here, so a genuinely slow site can be dropped to
///   cleartext.  It is included anyway because DROPPING packets on 443 is how
///   most HTTP-only hosts present (textfiles.com among them), the fallback is
///   announced rather than silent, and a site that cannot answer within
///   `HTTP_TIMEOUT_SECS` is already unusable here.  The alternative was that
///   a large part of the old web could not be reached by name at all.
///
/// The downgrade stays **visible** either way -- see the notice prepended by
/// the caller.  An attacker able to refuse 443 can force this, exactly as one
/// able to break the handshake could already; the answer to that is to tell
/// the reader, not to make honest HTTP-only sites unreachable.
fn https_timed_out(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::Timeout(_))
}

fn no_https_service(e: &ureq::Error) -> bool {
    matches!(
        e,
        ureq::Error::Io(io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            )
    )
}

/// True if `ip` is an address the text browser must never reach — a basic
/// SSRF guard so a telnet/SSH user (or an attacker-controlled redirect)
/// can't pivot to the gateway's own services (e.g. the web-config server
/// on 127.0.0.1), cloud metadata (169.254.169.254), or other LAN hosts.
///
/// Known limitation: on the HTTP path the host is resolved here and then
/// again by ureq at connect time, so a hostile resolver could hand this
/// check a public IP and ureq an internal one (DNS rebinding).  Closing
/// that would need ureq's unstable custom-resolver API and only matters
/// when the browser is exposed to untrusted callers, so it's left as-is.
/// The gopher path has no such gap — it checks the exact address it dials.
fn is_internal_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                // IPv4-mapped (::ffff:0:0/96) and the deprecated IPv4-
                // compatible (::/96) form — classify by the embedded v4.
                || v6
                    .to_ipv4()
                    .is_some_and(|m| is_internal_ip(IpAddr::V4(m)))
                // Two more prefixes that carry an IPv4 address a router will
                // deliver to: NAT64's well-known 64:ff9b::/96 (the v4 is the
                // last 32 bits) and 6to4's 2002::/16 (bits 16..48). On a
                // network with either gateway, `[64:ff9b::7f00:1]` is
                // 127.0.0.1 -- so judge them by the address inside.
                || embedded_v4(v6).is_some_and(|m| is_internal_ip(IpAddr::V4(m)))
        }
    }
}

/// The IPv4 address a NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address
/// is routed to, if it is one.
fn embedded_v4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = v6.segments();
    let v4 = |hi: u16, lo: u16| {
        std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
    };
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        Some(v4(s[6], s[7]))
    } else if s[0] == 0x2002 {
        Some(v4(s[1], s[2]))
    } else {
        None
    }
}

/// True when the operator has opted out of IP-safety (the same flag that
/// opens the inbound listeners to any address).
///
/// The tests fetch from servers on loopback, so in a test it is also true --
/// unless that test asked for the real rule ([`GUARD_AFTER`]).
fn internal_fetch_allowed() -> bool {
    #[cfg(test)]
    match GUARD_AFTER.get() {
        None => return true,
        Some(0) => {}
        Some(n) => {
            GUARD_AFTER.set(Some(n - 1));
            return true;
        }
    }
    crate::config::get_config().disable_ip_safety
}

#[cfg(test)]
thread_local! {
    /// How many more addresses this thread lets through before the
    /// internal-address rule applies as it does in the product: 0 for all of
    /// them, 1 to let a loopback server answer and hold what it redirects to
    /// to the rule.  `None`, the default, is no rule at all.
    static GUARD_AFTER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Classify a URL host that is an IP literal.  `url::Url::host_str()`
/// hands IPv6 literals back **bracketed** (e.g. `"[::1]"`), a form
/// `IpAddr`'s parser rejects — strip the brackets first so a bracketed
/// IPv6 literal is classified here instead of falling through to the
/// resolver path (which can't resolve a bracketed string and would let it
/// through, bypassing the SSRF guard for the entire IPv6 space).
/// Returns `Some(internal?)` for an IP literal, or `None` when `host` is a
/// DNS name that still needs resolution.
fn host_literal_is_internal(host: &str) -> Option<bool> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>().ok().map(is_internal_ip)
}

/// Reject a URL whose host is — or resolves to — an internal/loopback
/// address, unless `internal_fetch_allowed()`.  Applied to the initial
/// request and the post-redirect landing URL so a telnet/SSH user can't
/// use the browser to reach the gateway's own services or the LAN.
fn guard_public_url(url_str: &str) -> Result<(), String> {
    use std::net::ToSocketAddrs;
    if internal_fetch_allowed() {
        return Ok(());
    }
    let parsed =
        url::Url::parse(url_str).map_err(|_| "Blocked: unparseable URL".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "Blocked: URL has no host".to_string())?;
    // IP literal — check directly, no DNS.
    if let Some(internal) = host_literal_is_internal(host) {
        return if internal {
            Err(format!("Blocked: {} is an internal address", host))
        } else {
            Ok(())
        };
    }
    // Hostname — reject if ANY resolved address is internal (defends
    // against a name that points at an internal IP).
    let port = parsed.port_or_known_default().unwrap_or(80);
    match (host, port).to_socket_addrs() {
        Ok(addrs) => {
            for a in addrs {
                if is_internal_ip(a.ip()) {
                    return Err(format!(
                        "Blocked: {} resolves to an internal address",
                        host
                    ));
                }
            }
            Ok(())
        }
        // Resolution failure: let the real fetch surface the DNS error.
        Err(_) => Ok(()),
    }
}

/// Fetch a URL and render it as wrapped plain text with numbered links.
///
/// This is a blocking call (uses ureq) and should be run via `spawn_blocking`.
/// `width` is the target column count for word-wrapping (32 for PETSCII, 72 for ANSI).
pub(crate) fn fetch_and_render(url: &str, width: usize) -> Result<WebPage, String> {
    fetch_and_render_from(url, width, 0, None, Fetch::Page, Vec::new())
}

/// What a fetch is for, which decides whether a failed HTTPS request may be
/// retried over HTTP -- see [`cleartext_refusal`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fetch {
    /// A page: retried over HTTP, with a warning, unless its address carries
    /// data.
    Page,
    /// A GET form's own request, its fields in the address.
    FormSubmit,
    /// The pages a submission leads to: its redirects and refreshes.
    AfterForm,
}

/// Why a form was not sent: its secure connection failed, and a form is never
/// retried over `http://` (M-10).  One message for GET and POST alike.
///
/// Not "try again": a reset or a timeout can come after the request went
/// out, so whether the site acted on it is not known here.
const FORM_NOT_RESENT: &str = "Secure connection failed and this form was NOT re-sent \
     over an insecure (http://) link - form data can include \
     passwords. It may or may not have reached the site: check \
     before sending it again.";

/// A failure after the form went through: telling the reader it was "NOT
/// resubmitted, try again" invited a second order.
const FORM_SENT_NO_REPLY: &str = "The form was sent, but the secure connection to the page \
     after it failed, and that page was NOT fetched over insecure http://. \
     Check before sending the form again.";

/// An address with a query, which may be a form's fields (a reload, Back, a
/// bookmark of a GET form's result) or a search.
const QUERY_NOT_RESENT: &str = "No working secure connection to this address, and it carries \
     data (after its ?), so it was NOT retried over insecure http://. \
     To send it in the clear, type it with http:// instead.";

/// Why the failed HTTPS request for `url` must not be retried over HTTP, or
/// `None` if it may be.  `submitting`: this request is the form's own.
///
/// **Data in an address is never sent in the clear because HTTPS failed** --
/// an attacker can break or refuse HTTPS at will.  A GET form puts its fields
/// in the address, and retrying it over `http://` re-sent them, a password
/// included (measured: `GET /login?pw=SECRET` reached the cleartext port,
/// the warning arriving after the data had gone).  Guarding the submission
/// alone was not enough: the result page keeps the fields in its address, and
/// Reload, Back and a bookmark of it fetch that address as a page.  So any
/// address with a query is refused, whoever asks; a plain page address still
/// falls back, which is what the fallback is for (an HTTP-only site typed by
/// name).  The hops after a submission are refused too, because a handler's
/// redirect can carry what was submitted.
fn cleartext_refusal(fetch: Fetch, url: &str, submitting: bool) -> Option<&'static str> {
    let has_query = url::Url::parse(url).ok().and_then(|u| u.query().map(|q| !q.is_empty())) == Some(true);
    match fetch {
        Fetch::FormSubmit if submitting => Some(FORM_NOT_RESENT),
        Fetch::FormSubmit | Fetch::AfterForm => Some(FORM_SENT_NO_REPLY),
        Fetch::Page if has_query => Some(QUERY_NOT_RESENT),
        Fetch::Page => None,
    }
}

/// Turn a response into a page -- one function for a page load and a form
/// submission, which each had their own copy of this.
///
/// Three things a reader was not told before, all decided here:
///
/// * **A file that is not text is refused by name** rather than drawn.  A
///   PDF link filled screen after screen with its compressed bytes, and on a
///   Commodore the bytes above 0x7F are graphics characters.  Decided from
///   the declared type before the body is read, and from the first bytes
///   when a server declares none.
/// * **An HTTP error says so** at the top of what it sent.  The body of a 404
///   is still shown -- it may hold directions -- but a 404 with an empty body
///   left the reader on the browser's home screen with no word of why.
/// * **A page with no text says so**, rather than being an empty screen --
///   which on this browser looks exactly like "nothing was loaded".
fn render_response(
    response: ureq::http::Response<ureq::Body>,
    final_url: String,
    width: usize,
) -> Result<(WebPage, Option<String>), String> {
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    // An error is the news, whatever its body is: a 404 served as a picture
    // is still a 404.
    let refuse = |why: String| -> String {
        if status.as_u16() >= 400 {
            match status.canonical_reason() {
                Some(reason) => format!("HTTP error {} - {}.", status.as_u16(), reason),
                None => format!("HTTP error {}.", status.as_u16()),
            }
        } else {
            why
        }
    };
    if let Some(why) = unshowable(&content_type, None) {
        return Err(refuse(why));
    }

    let mut body_bytes = Vec::new();
    response
        .into_body()
        .as_reader()
        .take(MAX_BODY_SIZE as u64)
        .read_to_end(&mut body_bytes)
        .map_err(|e| format!("Read error: {}", e))?;
    if let Some(why) = unshowable(&content_type, Some(&body_bytes)) {
        return Err(refuse(why));
    }

    let plain = is_plain_text(&content_type);
    let charset = charset_param(&content_type);
    let (mut page, meta_refresh) = if plain {
        let text = decode_page(&body_bytes, charset.as_deref(), false);
        // A text file has no links, so its own 0x02/0x03 bytes are dropped
        // here, as the HTML path drops them: left in, they read as the link
        // sentinels, and a file could draw link numbers that go nowhere.
        let lines: Vec<String> = text
            .lines()
            .flat_map(|line| wrap_line(&line.replace(['\u{2}', '\u{3}'], ""), width))
            .take(MAX_RENDERED_LINES)
            .collect();
        (
            WebPage { title: None, lines, links: Vec::new(), url: final_url, forms: Vec::new(), fallback_sites: Vec::new(), alternates: Vec::new() },
            None,
        )
    } else {
        render_html_in(&body_bytes, charset.as_deref(), final_url, width)?
    };

    let has_text = page
        .lines
        .iter()
        .any(|l| l.chars().any(|c| !c.is_whitespace() && c != '\u{02}' && c != '\u{03}'));
    if !has_text {
        // JavaScript is the likely reason only for an HTML page that rendered
        // to nothing; an empty text file or error body is simply empty.
        let note = if plain || body_bytes.is_empty() {
            "(This page has no text to show.)"
        } else {
            "(This page has no text to show - it may need JavaScript.)"
        };
        page.lines = wrap_line(note, width);
    }
    let mut meta_refresh = meta_refresh;
    if status.as_u16() >= 400 {
        // An error page that refreshes elsewhere would take its own error
        // line with it; the reader is told, and can follow a link on.
        meta_refresh = None;
        let what = match status.canonical_reason() {
            Some(reason) => format!("[!] HTTP error {} - {}.", status.as_u16(), reason),
            None => format!("[!] HTTP error {}.", status.as_u16()),
        };
        let mut head = wrap_line(&what, width);
        head.push(String::new());
        head.append(&mut page.lines);
        page.lines = head.into_iter().take(MAX_RENDERED_LINES).collect();
    }
    Ok((page, meta_refresh))
}

/// Whether a response is text to show line for line rather than markup.
///
/// JSON went through the HTML renderer, which folds whitespace the way a page
/// does, so an API's pretty-printed reply arrived as one wrapped paragraph.
/// Every text type that is not markup keeps its own lines: `text/*` except
/// HTML and XML, and JSON under either of its names.
fn is_plain_text(content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim();
    let markup = mime.contains("html") || mime.contains("xml");
    !markup && (mime.starts_with("text/") || mime == "application/json" || mime.ends_with("+json"))
}

/// Why a response cannot be shown as text, or `None` if it can.
///
/// `body` is `None` for the check made from the declared type alone, before
/// anything is downloaded; with no declared type the first bytes decide.
fn unshowable(content_type: &str, body: Option<&[u8]>) -> Option<String> {
    let mime = content_type.split(';').next().unwrap_or("").trim();
    // A real type decides by itself.  `octet-stream` is what a server says
    // when it does not know (a `.txt` it has no mapping for), and a value with
    // no `/` is not a type at all: for those the bytes decide, as for none.
    if mime.contains('/') && mime != "application/octet-stream" {
        // "xml" only as the whole subtype or a `+xml` suffix: Word, Excel and
        // PowerPoint declare `...openxmlformats-officedocument...`, which
        // contains it and is a ZIP.
        let sub = mime.split('/').nth(1).unwrap_or("");
        // A picture first: `image/svg+xml` is XML and is still a picture.
        let textual = !mime.starts_with("image/")
            && (mime.starts_with("text/")
            || sub == "xml"
            || sub.ends_with("+xml")
            || ["html", "json", "javascript"].iter().any(|t| sub.contains(t)));
        if textual {
            return None;
        }
        let kind = if mime == "application/pdf" {
            "a PDF file".to_string()
        } else if mime.starts_with("image/") {
            "a picture".to_string()
        } else if mime.starts_with("audio/") {
            "a sound file".to_string()
        } else if mime.starts_with("video/") {
            "a video".to_string()
        } else if ["zip", "gzip", "x-tar", "x-7z", "rar", "x-bzip"].iter().any(|t| mime.contains(t)) {
            "a compressed archive".to_string()
        } else {
            format!("a file of type {}", sanitize_for_terminal_ascii(mime))
        };
        return Some(format!("That link is {kind}, which can't be shown as text."));
    }
    let body = body?;
    let head = &body[..body.len().min(1024)];
    if head.starts_with(b"%PDF") {
        Some("That link is a PDF file, which can't be shown as text.".to_string())
    } else if head.contains(&0) {
        Some("That link is a binary file, which can't be shown as text.".to_string())
    } else {
        None
    }
}

/// A server-supplied string cut down to printable ASCII, for a message.
fn sanitize_for_terminal_ascii(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic()).take(60).collect()
}

/// What went wrong, in words a reader can act on.
///
/// The raw error was shown before, cut to fit: `io: invalid peer
/// certificate: certificate expir...` -- the right facts in the wrong words,
/// with the important one truncated.  The certificate case is matched on the
/// message because rustls reaches us wrapped in an I/O error.
fn friendly_fetch_error(e: &ureq::Error) -> String {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    if matches!(e, ureq::Error::HostNotFound) {
        return "Could not find that site. Check the address.".to_string();
    }
    if matches!(e, ureq::Error::Timeout(_)) {
        return "The site did not answer in time.".to_string();
    }
    if lower.contains("certificate") {
        let why = if lower.contains("expired") {
            "has expired"
        } else if lower.contains("notvalidforname") || lower.contains("not valid for") {
            "is for a different site"
        } else if lower.contains("unknownissuer") || lower.contains("unknown issuer") {
            "is not from a trusted authority"
        } else {
            "is not valid"
        };
        return format!("This site's security certificate {why}, so the page was not loaded.");
    }
    if let ureq::Error::Io(io) = e
        && io.kind() == std::io::ErrorKind::ConnectionRefused
    {
        return "The site refused the connection.".to_string();
    }
    if matches!(e, ureq::Error::ConnectionFailed) {
        return "Could not connect to the site.".to_string();
    }
    format!("Could not load the page ({msg}).")
}

/// Whether a downgrade reason from an earlier hop still describes `url`.
///
/// **A reason must not outlive the cleartext run it belongs to.** It says how
/// the page in front of the reader was fetched, so carrying it across every
/// `<meta refresh>` unconditionally mislabels a later page: `https://a` fails
/// TLS, is refetched as `http://a`, refreshes to a working `https://b`, which
/// refreshes to an ordinary `http://c` -- and `c`, never tried over TLS at
/// all, would be announced as a TLS failure.  Reaching an HTTPS URL ends the
/// run and drops the reason; a fresh downgrade on a later hop sets its own.
fn carry_downgrade(url: &str, carried: Option<DowngradeReason>) -> Option<DowngradeReason> {
    if url.starts_with("https://") { None } else { carried }
}

/// `start_hops` carries the redirect budget across a `<meta refresh>` hop.
///
/// A meta refresh is a redirect the *document* asks for rather than the
/// server, and it has to share one budget with the HTTP ones -- otherwise a
/// page that 302s to a page that meta-refreshes back could ping-pong for ever,
/// each side resetting the other's count.  Recursion depth is therefore
/// bounded by `MAX_REDIRECTS`.
///
/// `carried` is the HTTPS-downgrade reason from an earlier hop, and it has to
/// be threaded through or it is lost: the notice used to be prepended *after*
/// the meta-refresh returned, so a site that downgraded to HTTP and then
/// refreshed to another page handed the reader cleartext with no warning at
/// all -- and `no_https_service` / `https_timed_out` sites are exactly the
/// ones the downgrade exists for.
///
/// `fetch` says whether a failed HTTPS request may be retried over HTTP; see
/// [`cleartext_refusal`].
fn fetch_and_render_from(
    url: &str,
    width: usize,
    start_hops: usize,
    carried: Option<DowngradeReason>,
    fetch: Fetch,
    mut sites: Vec<String>,
) -> Result<WebPage, String> {
    // Follow redirects manually (auto-follow disabled below) so EVERY hop
    // is SSRF-checked before we connect — otherwise ureq would follow a
    // public→internal redirect and dial the internal host before our guard
    // saw it.  (DNS rebinding between this check and ureq's own connect-time
    // resolution remains theoretically possible; it only matters for an
    // untrusted caller with a hostile resolver — documented on is_internal_ip.)
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(std::time::Duration::from_secs(HTTP_TIMEOUT_SECS)))
            .timeout_connect(Some(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS)))
            // Render what the server sent on 4xx/5xx instead of discarding it.
            //
            // ureq's default turns any non-2xx into an Err, which threw away
            // the response body -- so a 404 with directions, or a 403 challenge
            // page, reached the reader as an opaque error and the page they
            // were told to read was never shown.  `aichat.rs` hit the same
            // default and opted out for the same reason.
            //
            // Redirects are unaffected: `max_redirects_will_error(false)`
            // already hands 3xx back as a response for the hop logic below.
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .build(),
    );

    let mut current = url.to_string();
    // Seeded from the hop that got us here, so a downgrade survives a
    // `<meta refresh>` -- but only while the chain stays cleartext.
    let mut downgrade: Option<DowngradeReason> = carry_downgrade(url, carried);
    let mut hops = start_hops;
    // Only the first request of a GET form's fetch is the submission itself.
    let mut submitting = fetch == Fetch::FormSubmit;
    let (response, final_url) = loop {
        guard_public_url(&current)?;
        // Every hop of a cleartext run is a site the reader was put on plain
        // HTTP for -- the failed site's own retry, and wherever its `http://`
        // pages redirect.  Recorded at the top, so all three ways here count.
        if downgrade.is_some()
            && let Some(site) = http_site(&current)
            && !sites.contains(&site)
        {
            sites.push(site);
        }
        let resp = match agent
            .get(&current)
            .header("User-Agent", USER_AGENT)
            .header("Accept", "text/html, text/plain;q=0.9, */*;q=0.1")
            .call()
        {
            Ok(r) => r,
            // No usable HTTPS: retry the same resource over HTTP (re-guarded
            // at the top of the next iteration).  Two distinct reasons, kept
            // apart so the warning can say which -- "TLS error" is alarming
            // and wrong for a site that simply never offered HTTPS.
            Err(e)
                if current.starts_with("https://")
                    && (is_tls_error(&e) || no_https_service(&e) || https_timed_out(&e)) =>
            {
                if let Some(why) = cleartext_refusal(fetch, &current, submitting) {
                    return Err(why.to_string());
                }
                downgrade = Some(if is_tls_error(&e) {
                    DowngradeReason::TlsFailed
                } else if https_timed_out(&e) {
                    DowngradeReason::NoResponse
                } else {
                    DowngradeReason::NoHttps
                });
                current = format!("http://{}", &current["https://".len()..]);
                continue;
            }
            Err(e) => return Err(friendly_fetch_error(&e)),
        };
        // Redirect: resolve + guard the next hop before following it.
        if matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                let next = resolve_url(&current, loc);
                if next != current {
                    hops += 1;
                    if hops > MAX_REDIRECTS {
                        return Err("Too many redirects".to_string());
                    }
                    // The same rule a `<meta refresh>` hop gets: an HTTPS hop
                    // ends the cleartext run.  Without it, `https://a` failing
                    // TLS, then `http://a` -> working `https://b` -> `http://c`
                    // announced `c` as a TLS failure it never had.
                    downgrade = carry_downgrade(&next, downgrade);
                    submitting = false;
                    current = next;
                    continue;
                }
            }
            // 3xx with no usable / self-referential Location — render as-is.
        }
        break (resp, current.clone());
    };

    let (mut page, meta_refresh) = render_response(response, final_url, width)?;

    // A `<meta refresh>` redirect.  Followed through the same entry point, so
    // the new URL is SSRF-guarded exactly like an HTTP hop, and against the
    // shared budget.  A target equal to the page we are on is a self-refresh
    // ("reload me"), which must not be chased.
    if let Some(target) = meta_refresh {
        let next = resolve_url(&page.url, &target);
        if next != page.url {
            let hops = hops + 1;
            if hops > MAX_REDIRECTS {
                return Err("Too many redirects".to_string());
            }
            let fetch = if fetch == Fetch::FormSubmit { Fetch::AfterForm } else { fetch };
            return fetch_and_render_from(&next, width, hops, downgrade, fetch, sites);
        }
    }

    page.sanitize();

    // The notice describes the page in front of the reader -- "fetched over
    // plain HTTP" -- so it is shown when *this* page is cleartext, not merely
    // because some earlier hop was.  A refresh that lands back on a working
    // HTTPS URL is encrypted and must not be flagged; one that stays on HTTP
    // carries the original reason forward, which is the case that used to be
    // silent.
    if let Some(reason) = downgrade
        && page.url.starts_with("http://")
    {
        prepend_downgrade_notice(&mut page, width, reason);
    }
    // Even when the run ended on HTTPS: the failed site is still one whose
    // `http://` pages a link or Back can bring up.
    page.fallback_sites = sites;
    Ok(page)
}

/// Why a page ended up being fetched over cleartext HTTP.
///
/// Kept apart because the two say different things to a reader: one is a
/// site that never offered HTTPS, which is ordinary on the web this browser
/// serves; the other is HTTPS that was offered and did not work, which is
/// worth a raised eyebrow.  Reporting both as "TLS error" made the common,
/// harmless case look like the alarming one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DowngradeReason {
    /// Nothing is listening for HTTPS on this host.
    NoHttps,
    /// HTTPS never answered -- 443 is filtered rather than refused, which is
    /// how most HTTP-only hosts present.
    NoResponse,
    /// HTTPS answered but the handshake failed.
    TlsFailed,
}

/// Insert a visible warning at the top of the page when we fell back from
/// HTTPS to HTTP.  Without this, the user has no signal that their request is
/// now in the clear - dangerous for any page that reads cookies, form data,
/// or authentication.
fn prepend_downgrade_notice(page: &mut WebPage, width: usize, reason: DowngradeReason) {
    // ASCII ONLY, deliberately.  This notice is prepended AFTER
    // `page.sanitize()`, so it never passes through the terminal-safe fold
    // that page text does -- whatever is written here reaches the wire as-is.
    // It used to carry an em-dash, which is three bytes of UTF-8 and three
    // unrenderable characters on a 7-bit console: our own security warning
    // arrived as garbage on exactly the terminals this gateway exists for.
    // Found by surveying real sites, on a site whose TLS actually fails.
    let notice = match reason {
        DowngradeReason::NoHttps => "[!] No HTTPS on this site - fetched over plain HTTP.",
        DowngradeReason::NoResponse => "[!] HTTPS did not respond - fetched over plain HTTP.",
        DowngradeReason::TlsFailed => "[!] HTTPS failed (TLS error) - fetched over plain HTTP.",
    };
    // Char count rather than byte length: the two agree while this is ASCII,
    // and this stays correct if it ever legitimately gains a wider character.
    let separator = "-".repeat(notice.chars().count().min(width));
    let mut header: Vec<String> = Vec::new();
    header.extend(wrap_line(notice, width));
    header.push(separator);
    header.push(String::new());
    // Prepend (cap total to MAX_RENDERED_LINES so we don't blow past
    // the rendering budget).  Link indices live in page.links and
    // don't address into page.lines, so prepending plain rendered
    // lines doesn't disturb link selection.
    header.append(&mut page.lines);
    page.lines = header.into_iter().take(MAX_RENDERED_LINES).collect();
}

/// Submit a form (GET or POST) and return the resulting page.
///
/// Blocking call — run via `spawn_blocking`.
pub(crate) fn submit_form(base_url: &str, form: &WebForm, width: usize) -> Result<WebPage, String> {
    // Collect name/value pairs from form fields
    let mut pairs: Vec<(String, String)> = Vec::new();
    for field in &form.fields {
        match field {
            FormField::Text { name, value, .. }
            | FormField::Hidden { name, value }
            | FormField::TextArea { name, value, .. } => {
                pairs.push((name.clone(), value.clone()));
            }
            FormField::Select { name, options, selected, .. } => {
                if let Some((val, _)) = options.get(*selected) {
                    pairs.push((name.clone(), val.clone()));
                }
            }
            FormField::Checkbox { name, value, checked, .. } => {
                if *checked {
                    pairs.push((name.clone(), value.clone()));
                }
            }
            FormField::Radio { name, value, checked, .. } => {
                if *checked {
                    pairs.push((name.clone(), value.clone()));
                }
            }
        }
    }

    let action_url = if form.action.is_empty() {
        base_url.to_string()
    } else {
        resolve_url(base_url, &form.action)
    };
    guard_public_url(&action_url)?;

    // Disable ureq's auto-redirect (matching fetch_and_render): a POST to a
    // public action that returns a redirect to an internal address would
    // otherwise have ureq dial the internal host before any guard ran, and
    // the post-request final_url check only blocks rendering — not the
    // connection.  We follow a redirect manually below, guarding the target.
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(std::time::Duration::from_secs(HTTP_TIMEOUT_SECS)))
            .timeout_connect(Some(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS)))
            // Render what the server sent on 4xx/5xx instead of discarding it.
            //
            // ureq's default turns any non-2xx into an Err, which threw away
            // the response body -- so a 404 with directions, or a 403 challenge
            // page, reached the reader as an opaque error and the page they
            // were told to read was never shown.  `aichat.rs` hit the same
            // default and opted out for the same reason.
            //
            // Redirects are unaffected: `max_redirects_will_error(false)`
            // already hands 3xx back as a response for the hop logic below.
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .build(),
    );

    if form.method == "post" {
        // A form POST is NEVER auto-downgraded to cleartext HTTP (M-10).
        // Unlike an idempotent GET, retrying a POST over http:// re-sends the
        // form fields (which may be credentials) in the clear.  An active
        // MITM can force a TLS error (`is_tls_error` matches "corrupt
        // message" / "InvalidContentType") specifically to strip TLS and
        // capture the body — and the old code sent it before the user ever
        // saw a downgrade notice.  Refuse instead: the form is not
        // resubmitted, and the user is told why.
        let post_url = action_url.clone();
        let response = match agent
            .post(&post_url)
            .header("User-Agent", USER_AGENT)
            .send_form(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        {
            Ok(r) => r,
            Err(e) if post_url.starts_with("https://") && is_tls_error(&e) => {
                return Err(FORM_NOT_RESENT.to_string());
            }
            Err(e) => return Err(friendly_fetch_error(&e)),
        };

        // POST-redirect: follow it through fetch_and_render, which SSRF-guards
        // every hop before connecting.  301/302/303 become a GET (standard
        // browser POST-redirect-GET); 307/308 strictly want a re-POST, but we
        // follow them as a guarded GET too — that's rare for form actions and
        // far preferable to the unguarded auto-follow this replaced.
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) =
                response.headers().get("location").and_then(|v| v.to_str().ok())
            {
                let next = resolve_url(&post_url, loc);
                if next != post_url {
                    return fetch_and_render_from(&next, width, 0, None, Fetch::AfterForm, Vec::new());
                }
            }
            // 3xx with no usable / self-referential Location — render as-is.
        }

        let final_url = post_url.clone();
        guard_public_url(&final_url)?;
        let (mut page, meta_refresh) = render_response(response, final_url, width)?;

        // Same treatment a POST already gives an HTTP redirect: follow it
        // through the guarded fetch path rather than rendering the notice.
        if let Some(target) = meta_refresh {
            let next = resolve_url(&page.url, &target);
            if next != page.url {
                return fetch_and_render_from(&next, width, 0, None, Fetch::AfterForm, Vec::new());
            }
        }

        page.sanitize();
        Ok(page)
    } else {
        // GET: append query string to URL
        let mut url = url::Url::parse(&action_url)
            .map_err(|e| format!("Bad URL: {}", e))?;
        {
            let mut query = url.query_pairs_mut();
            query.clear();
            for (k, v) in &pairs {
                query.append_pair(k, v);
            }
        }
        fetch_and_render_from(url.as_str(), width, 0, None, Fetch::FormSubmit, Vec::new())
    }
}

/// One rendered line as rows that fit `max` columns, with every link number
/// kept whole.
///
/// html2text wraps to `width` and leaves room for ONE `[NNN]`; a line with
/// several links ran past the screen and was cut there, taking the numbers of
/// its later links with it -- a link you can see and cannot follow.  So a line
/// too wide moves its overflow to the next row: at a space, never inside a
/// link number, a continuation indented like the line (and past its bullet).
/// Width is counted as the narrowest terminal will draw it -- a `ß` is two
/// columns once a C64 has it as `ss` -- and a line that fits is left exactly
/// as it was, spacing and all.
fn rewrap_for_screen(line: &str, max: usize) -> Vec<String> {
    let cols = crate::aichat::widest_cols;
    if line.chars().map(cols).sum::<usize>() <= max {
        return vec![line.to_string()];
    }
    let body = line.trim_start_matches(' ');
    let indent = line.len() - body.len();
    // A bullet, or a list number like `12. `, which the text hangs under.
    let digits = body.chars().take_while(char::is_ascii_digit).count();
    let bullet = if body.starts_with("* ") || body.starts_with("- ") {
        2
    } else if digits > 0 && body[digits..].starts_with(". ") {
        digits + 2
    } else {
        0
    };
    let cont = " ".repeat((indent + bullet).min(max / 2));

    let mut rows = Vec::new();
    let mut rest = line;
    let mut prefix = "";
    loop {
        let budget = max.saturating_sub(prefix.len()).max(1);
        // On the first row, a break inside the indent or the bullet would
        // leave a blank row or a bullet on its own.
        let lead = if prefix.is_empty() { indent + bullet } else { 0 };
        let (mut used, mut last_space, mut marker_start, mut cut) = (0, None, None, None);
        for (i, c) in rest.char_indices() {
            if c == '\u{2}' {
                marker_start = Some(i);
            }
            let w = cols(c);
            if used + w > budget {
                cut = Some(i);
                break;
            }
            used += w;
            if c == '\u{3}' {
                marker_start = None;
            }
            if c == ' ' && marker_start.is_none() && i > lead {
                last_space = Some(i);
            }
        }
        let Some(hard) = cut else {
            rows.push(format!("{prefix}{rest}"));
            break;
        };
        // A space if there is one; else just before a link number the cut
        // would split; else wherever the row is full.
        let at = last_space
            .or(marker_start.filter(|&m| m > 0))
            .unwrap_or(hard)
            .max(rest.chars().next().map_or(1, char::len_utf8));
        rows.push(format!("{prefix}{}", rest[..at].trim_end()));
        rest = rest[at..].trim_start();
        prefix = &cont;
        if rest.is_empty() {
            break;
        }
    }
    rows
}

/// The node `node` is a child of, if any.
fn parent_of(node: &Handle) -> Option<Handle> {
    let weak = node.parent.take()?;
    let up = weak.upgrade();
    node.parent.set(Some(weak));
    up
}

/// Edits to many children, done as one rebuild of each parent's child list.
///
/// **Linear, not one tree call per edit.**  `append_before_sibling` and
/// `remove_from_parent` each search the parent's children and shift them, so
/// an edit per link was the square of the links that share a parent: a 1 MB
/// page of 51,755 adjacent links spent 49 s spacing them and 20 s numbering
/// them (debug build), on a render nobody can interrupt.  Here each parent
/// with edits has its children taken out once and put back with `each`'s
/// answer for every child -- the child itself, text around it, or text in
/// its place.  (`append` joins adjacent text, which draws the same.)
fn rewrite_children<T>(
    dom: &RcDom,
    edits: Vec<(Handle, T)>,
    mut each: impl FnMut(Handle, Option<&mut Vec<T>>) -> Vec<html5ever::tree_builder::NodeOrText<Handle>>,
) {
    use html5ever::tree_builder::TreeSink;
    use std::collections::HashMap;
    let key = |h: &Handle| std::rc::Rc::as_ptr(h) as usize;
    let mut by_parent: HashMap<usize, (Handle, HashMap<usize, Vec<T>>)> = HashMap::new();
    for (child, edit) in edits {
        let Some(parent) = parent_of(&child) else { continue };
        by_parent
            .entry(key(&parent))
            .or_insert_with(|| (parent, HashMap::new()))
            .1
            .entry(key(&child))
            .or_default()
            .push(edit);
    }
    for (_, (parent, mut edits)) in by_parent {
        let old: Vec<Handle> = std::mem::take(&mut *parent.children.borrow_mut());
        for child in old {
            child.parent.set(None);
            let edit = edits.get_mut(&key(&child));
            for item in each(child, edit) {
                dom.append(&parent, item);
            }
        }
    }
}

/// Remove every element named in `tags` (and what is inside it) from the tree.
///
/// Iterative, like the tree's own `Drop`: the depth is bounded before this
/// runs, but a stack here costs nothing and cannot overflow.
fn prune_elements(root: &Handle, tags: &[&str]) {
    let mut stack = vec![root.clone()];
    while let Some(node) = stack.pop() {
        node.children.borrow_mut().retain(|child| {
            !matches!(child.data, Element { ref name, .. } if tags.contains(&name.local.as_ref()))
        });
        stack.extend(node.children.borrow().iter().cloned());
    }
}

/// A space between two links that touch, decided before the layout so the
/// space is counted in it.
///
/// Side by side with no space in the HTML, two links are parted by CSS in a
/// browser and ran together here: `Hacker News[1]new[2]`, `Jump to
/// navigationJump to search`.  Two different links are never one word, so
/// this cannot break one -- unlike a link that ends mid-word
/// (`<a>Wiki</a>pedia`), which is one link and plain text and is left alone.
/// (Done on the rendered line once; a space added after html2text has laid a
/// row out makes the row one column too wide, and HN's `login` went to a row
/// of its own.)  Preformatted text and code are left alone entirely: a
/// highlighter splits tokens into spans and every byte there is meant.
///
/// **Only links.**  A space where lower case met a capital across two
/// elements was tried for GitHub's `<span>GitHub Copilot</span><span>Write
/// better code</span>` (`CopilotWrite`, two lines under its stylesheet) and
/// withdrawn after three reviews: `<span>The new i</span><span>Phone 15</span>`
/// and `Hosted on <span>Word</span><span>Press</span>` are the same shape to
/// any rule that reads only the text, and the difference is in a stylesheet
/// we do not load.  Words run together are the page's text as written; a
/// name split in two is our invention.
///
/// One pass over the tree: each node's edges are worked out from its
/// children's, never by re-reading a subtree.
fn space_touching_elements(dom: &RcDom) {
    use html5ever::tree_builder::NodeOrText;
    use std::collections::HashMap;

    /// A node's first and last visible character (whitespace as ' '), and
    /// the link each one is inside, if any.
    #[derive(Clone, Copy)]
    struct Edge {
        first: char,
        last: char,
        first_link: Option<usize>,
        last_link: Option<usize>,
    }
    let key = |h: &Handle| std::rc::Rc::as_ptr(h) as usize;
    // `None`: a node with no text at all (an icon, a comment).
    let mut edges: HashMap<usize, Option<Edge>> = HashMap::new();
    let mut inserts: Vec<Handle> = Vec::new();

    // Post-order without recursion: a node is visited again once its
    // children have been.  The flag: inside `pre`, `code` and the like, at
    // any depth.
    let mut stack: Vec<(Handle, bool, bool)> = vec![(dom.document.clone(), false, false)];
    while let Some((node, children_done, inside_verbatim)) = stack.pop() {
        let children = node.children.borrow();
        let is_element = matches!(node.data, Element { .. });
        let verbatim = inside_verbatim || matches!(&node.data,
            Element { name, .. } if matches!(name.local.as_ref(), "pre" | "code" | "textarea" | "script" | "style"));
        // An inline SVG is a picture to html2text (see `number_links`); its
        // insides are never drawn, so they decide no spacing.
        if is_svg(&node) {
            drop(children);
            edges.insert(key(&node), None);
            continue;
        }
        if !children_done && !children.is_empty() {
            stack.push((node.clone(), true, inside_verbatim));
            stack.extend(children.iter().map(|c| (c.clone(), false, verbatim)));
            continue;
        }
        let mut own = if children.is_empty() && !is_element {
            // A leaf that is not an element is text, or a doctype or comment,
            // which show nothing.  Blank text reads as `None` from `text_of`.
            let ws = |c: char| if c.is_whitespace() { ' ' } else { c };
            match text_of(&node) {
                Some(t) => t.chars().next().zip(t.chars().last()).map(|(f, l)| Edge {
                    first: ws(f), last: ws(l), first_link: None, last_link: None,
                }),
                None if !matches!(node.data, html2text::Comment { .. } | html2text::Document) => Some(Edge {
                    first: ' ', last: ' ', first_link: None, last_link: None,
                }),
                None => None,
            }
        } else {
            let mut whole: Option<Edge> = None;
            let mut prev: Option<(&Handle, Option<Edge>)> = None;
            for child in children.iter() {
                let e = edges.get(&key(child)).copied().flatten();
                if let Some(c) = e {
                    whole = Some(match whole {
                        Some(w) => Edge { last: c.last, last_link: c.last_link, ..w },
                        None => c,
                    });
                }
                if let (Some((p, Some(l))), Some(r)) = (prev, e) {
                    let both_elements = matches!(p.data, Element { .. }) && matches!(child.data, Element { .. });
                    let two_links = l.last_link.is_some() && r.first_link.is_some() && l.last_link != r.first_link
                        && l.last.is_alphanumeric() && r.first.is_alphanumeric();
                    if !verbatim && both_elements && two_links {
                        inserts.push(child.clone());
                    }
                }
                // An element with no text (an icon) does not part two words.
                if e.is_some() || !matches!(child.data, Element { .. }) {
                    prev = Some((child, e));
                }
            }
            whole
        };
        // Inside a link, both edges are that link's.
        if matches!(&node.data, Element { name, .. } if &*name.local == "a")
            && get_attr(&node, "href").is_some()
        {
            if let Some(e) = own.as_mut() {
                e.first_link = Some(key(&node));
                e.last_link = Some(key(&node));
            }
        }
        drop(children);
        edges.insert(key(&node), own);
    }
    let inserts = inserts.into_iter().map(|h| (h, ())).collect();
    rewrite_children(dom, inserts, |child, space| match space {
        Some(_) => vec![NodeOrText::AppendText(" ".into()), NodeOrText::AppendNode(child)],
        None => vec![NodeOrText::AppendNode(child)],
    });
}

/// Parse HTML the way a browser that does not run JavaScript should.
///
/// **`scripting_enabled: false`, and that is the whole point.**  html5ever
/// parses `<noscript>` content as raw TEXT when scripting is on, which is its
/// default and what `html2text::Config::parse_html` gives you -- it hardcodes
/// `TreeBuilderOpts::default()` and exposes no way to change it.  For us that
/// default is simply wrong: we are a text browser with no JavaScript, so
/// `<noscript>` holds the markup written *for* us.
///
/// With the default, a `<noscript>` block renders as visible tag soup -- the
/// reader sees `<style>...</style><meta ...>` as text -- and nothing inside it
/// is reachable by a DOM walk, so a fallback link or a meta refresh in there
/// may as well not exist.  That is exactly what Google's no-JavaScript
/// interstitial does, and why following meta refresh did not rescue it.
///
/// The `RcDom` returned is html2text's own re-exported type, so it feeds
/// `dom_to_render_tree` unchanged -- see the pin note in `Cargo.toml` for why
/// the html5ever version must track html2text's.
fn parse_html_no_scripting(body_bytes: &[u8], header_charset: Option<&str>) -> Result<RcDom, String> {
    use html5ever::tendril::TendrilSink;
    let opts = html5ever::driver::ParseOpts {
        tree_builder: html5ever::tree_builder::TreeBuilderOpts {
            scripting_enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let text = decode_page(body_bytes, header_charset, true);
    Ok(html5ever::parse_document(RcDom::default(), opts).one(&*text))
}

/// The `charset` a `Content-Type` value names, lowercased.
fn charset_param(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| v.trim().trim_matches(['"', '\'']).to_ascii_lowercase())
            .filter(|v| !v.is_empty())
    })
}

/// A charset a page names for itself in a `<meta>` tag -- `<meta
/// charset="...">` or the `http-equiv` form's `content="...; charset=..."` --
/// in its first 1024 bytes, where the HTML spec's prescan looks.
fn meta_charset(body: &[u8]) -> Option<String> {
    let head = body[..body.len().min(1024)].to_ascii_lowercase();
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let mut at = 0;
    while let Some(i) = find(&head[at..], b"<meta") {
        let start = at + i;
        let end = head[start..].iter().position(|&b| b == b'>').map_or(head.len(), |e| start + e);
        let tag = &head[start..end];
        if let Some(c) = find(tag, b"charset") {
            let v = tag[c + 7..].trim_ascii_start();
            if let Some(v) = v.strip_prefix(b"=") {
                let v = v.trim_ascii_start();
                let v = v.strip_prefix(b"\"").or_else(|| v.strip_prefix(b"'")).unwrap_or(v);
                let name: Vec<u8> = v
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(*b))
                    .copied()
                    .collect();
                if !name.is_empty() {
                    return String::from_utf8(name).ok();
                }
            }
        }
        at = end;
    }
    None
}

/// The labels the Encoding Standard reads as windows-1252, which is what
/// "ISO-8859-1" and "US-ASCII" mean on the web.
const WINDOWS_1252_LABELS: &[&str] = &[
    "ansi_x3.4-1968", "ascii", "cp1252", "cp819", "csisolatin1", "ibm819", "iso-8859-1",
    "iso-ir-100", "iso8859-1", "iso88591", "iso_8859-1", "iso_8859-1:1987", "l1", "latin1",
    "us-ascii", "windows-1252", "x-cp1252",
];
const LATIN9_LABELS: &[&str] = &[
    "csisolatin9", "iso-8859-15", "iso8859-15", "iso885915", "iso_8859-15", "l9", "latin9",
];

/// windows-1252's 0x80..=0x9F; the rest of it is Latin-1, byte for character.
const WINDOWS_1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2C6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}', '\u{8F}',
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2DC}', '\u{2122}', '\u{161}', '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}', '\u{178}',
];

fn decode_windows_1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if (0x80..=0x9F).contains(&b) { WINDOWS_1252_HIGH[usize::from(b - 0x80)] } else { char::from(b) })
        .collect()
}

/// ISO-8859-15: Latin-1 with the euro and seven letters in place of eight
/// symbols.
fn decode_latin9(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0xA4 => '\u{20AC}',
            0xA6 => '\u{160}',
            0xA8 => '\u{161}',
            0xB4 => '\u{17D}',
            0xB8 => '\u{17E}',
            0xBC => '\u{152}',
            0xBD => '\u{153}',
            0xBE => '\u{178}',
            b => char::from(b),
        })
        .collect()
}

/// A page's text, in the character set it was written in.
///
/// Everything used to be read as UTF-8, so an older page in Latin-1 or
/// windows-1252 -- common on exactly the sites this browser is for -- showed
/// `?` for every accented letter and curly quote.  The charset comes from a
/// byte-order mark, then the `Content-Type` header, then (for HTML) a
/// `<meta>` tag, as the HTML spec orders them.  The western single-byte sets
/// are decoded; a page naming nothing that is not valid UTF-8 is taken as
/// windows-1252, the web's default for an unlabelled page.  Any other named
/// charset is read as UTF-8 as before: shown, if not well.
fn decode_page<'a>(body: &'a [u8], header_charset: Option<&str>, html: bool) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    if let Some(rest) = body.strip_prefix(b"\xEF\xBB\xBF") {
        return String::from_utf8_lossy(rest);
    }
    let label = header_charset.map(str::to_owned).or_else(|| if html { meta_charset(body) } else { None });
    match label.as_deref() {
        Some(l) if WINDOWS_1252_LABELS.contains(&l) => Cow::Owned(decode_windows_1252(body)),
        Some(l) if LATIN9_LABELS.contains(&l) => Cow::Owned(decode_latin9(body)),
        Some(_) => String::from_utf8_lossy(body),
        None => match std::str::from_utf8(body) {
            Ok(s) => Cow::Borrowed(s),
            // Valid UTF-8 cut short at the very end -- what the 1 MB body cap
            // does to a character that straddles it -- is still UTF-8: drop the
            // partial character rather than read the whole page as cp1252.
            // Only with UTF-8 before it as evidence: ASCII ending in one high
            // byte (`caf\xE9`) is a cp1252 page, not a cut one.
            Err(e) if e.error_len().is_none() && !body[..e.valid_up_to()].is_ascii() => {
                Cow::Borrowed(std::str::from_utf8(&body[..e.valid_up_to()]).unwrap_or_default())
            }
            Err(_) => Cow::Owned(decode_windows_1252(body)),
        },
    }
}

/// Longest `<meta refresh>` delay we treat as a redirect, in seconds.
///
/// A refresh with a real delay is a page saying "reload me periodically" -- a
/// scoreboard, a status display -- and jumping instantly would be wrong.  A
/// redirect is written as 0, or a small courtesy delay so the reader can see
/// the "click here if you are not redirected" line.  Five is comfortably above
/// the latter and below any sane refresh interval.
const MAX_META_REFRESH_DELAY: f64 = 5.0;

/// The URL out of a `<meta http-equiv="refresh" content="...">`, if it is a
/// redirect worth following.
///
/// The content syntax is loose and old: a delay, then optionally `; url=...`,
/// with the keyword in any case and the value sometimes quoted.  Returns
/// `None` when there is no URL at all -- that is a self-refresh, and following
/// it would spin -- or when the delay is longer than a redirect would use.
fn parse_meta_refresh(content: &str) -> Option<String> {
    let content = content.trim();
    // The delay is first *when there is one*: some pages write only
    // `url=...`, and that form is followed.  A delay too long is a periodic
    // refresh, and is not.
    let digits = content.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(content.len());
    let delay: f64 = content[..digits].parse().unwrap_or(0.0);
    if delay > MAX_META_REFRESH_DELAY {
        return None;
    }
    let rest = content[digits..].trim_start();
    let rest = rest.strip_prefix([';', ',']).unwrap_or(rest).trim_start();
    // The keyword is optional after a delay (HTML's own parse allows `0;
    // /next`), required without one, and in any case and spacing:
    // `url = "..."` is written by real pages.
    let keyword = rest
        .get(..3)
        .filter(|k| k.eq_ignore_ascii_case("url"))
        .and_then(|_| rest[3..].trim_start().strip_prefix('='));
    let value = match keyword {
        Some(v) => v.trim_start(),
        None if digits > 0 => rest,
        None => return None,
    };
    // **Everything after `url=` is the address**, semicolons and all.  It was
    // split on `;` with the delay, so `0; url=/a;jsessionid=X` followed `/a`.
    // A quoted value ends at its closing quote.
    let target = match value.chars().next() {
        Some(q @ ('"' | '\'')) => value[1..].split(q).next().unwrap_or(""),
        _ => value,
    };
    let target = target.trim();
    (!target.is_empty()).then(|| target.to_string())
}

/// Find a followable `<meta http-equiv="refresh">` target in the document.
fn meta_refresh_from_dom(dom: &RcDom) -> Option<String> {
    fn walk(node: &Handle) -> Option<String> {
        if let Element { ref name, .. } = node.data
            && &*name.local == "meta"
            && get_attr(node, "http-equiv")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("refresh"))
            && let Some(content) = get_attr(node, "content")
            && let Some(target) = parse_meta_refresh(&content) {
                return Some(target);
            }
        for child in node.children.borrow().iter() {
            if let Some(found) = walk(child) {
                return Some(found);
            }
        }
        None
    }
    walk(&dom.document)
}

/// A page's `<base href>`, the first one, as written.
fn base_href_from_dom(dom: &RcDom) -> Option<String> {
    fn walk(node: &Handle) -> Option<String> {
        if let Element { ref name, .. } = node.data
            && &*name.local == "base"
            && let Some(href) = get_attr(node, "href")
            && !href.trim().is_empty()
        {
            return Some(href.trim().to_string());
        }
        node.children.borrow().iter().find_map(walk)
    }
    walk(&dom.document)
}

/// Opens and closes a link number while html2text lays the page out (see
/// [`number_links`]); turned into the `\x02`/`\x03` sentinels once it has.
/// Not the sentinels themselves: html2text measures a control byte as zero
/// columns, so every number would be two columns wider than the wrap
/// believed, and one of its hard-wrap paths `unwrap`s that measurement.
/// Noncharacters, because one cannot arrive in a page's own text.
const MARK_OPEN: char = '\u{FDD0}';
const MARK_CLOSE: char = '\u{FDD1}';

/// Number every link by writing its number into the page, as text at the end
/// of the link, before html2text lays the page out.
///
/// The number used to be added after html2text had wrapped the page, so a
/// link spanning three rows got it three times -- once at the end of each
/// row's piece, which reads as three links -- and a row the number no longer
/// fit on spilled a fragment onto a row of its own.  As text inside the link
/// it is one more word to html2text: counted in the wrap, kept against the
/// last word of the link, written exactly once.  And counted when a table
/// sizes its columns, which a number added at render time (a `TextDecorator`,
/// tried first) is not: HN's `login` cell was given room for `login` and the
/// number was cut through the middle.
///
/// In document order, one number per distinct target.  A link with nothing
/// to show -- an icon with no alt text -- gets none, as before: html2text
/// draws nothing for it, and a number on its own is a link to nowhere visible.
fn number_links(dom: &RcDom) -> Vec<String> {
    use html5ever::tree_builder::NodeOrText;

    let mut links: Vec<String> = Vec::new();
    // Each target's number, so a page of many links is not a search per link.
    let mut numbers: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut marks: Vec<(Handle, usize)> = Vec::new();
    let mut stack = vec![dom.document.clone()];
    while let Some(node) = stack.pop() {
        if let Element { ref name, .. } = node.data {
            if &*name.local == "a" {
                if let Some(href) = get_attr(&node, "href") {
                    // An anchor on this page goes nowhere a number could take
                    // you, and nor does a link this browser cannot fetch --
                    // `javascript:`, `mailto:`, `tel:` -- which was numbered
                    // and then answered "Blocked: URL has no host".  A
                    // relative link does not parse alone, and is kept.
                    let fetchable = url::Url::parse(&href)
                        .map_or(true, |u| matches!(u.scheme(), "http" | "https" | "gopher"));
                    let shown = if href.is_empty() || href.starts_with('#') || !fetchable {
                        None
                    } else {
                        last_shown(&node)
                    };
                    if let Some(leaf) = shown {
                        let num = *numbers.entry(href.clone()).or_insert_with(|| {
                            links.push(href);
                            links.len()
                        });
                        marks.push((leaf, num));
                    }
                }
            }
        }
        // html2text draws an inline SVG as one picture, never its insides: a
        // link in there is never seen and must not take a number.
        if !is_svg(&node) {
            stack.extend(node.children.borrow().iter().rev().cloned());
        }
    }
    // Against the last thing the link shows, not at the end of the element:
    // pretty-printed HTML ends a link in whitespace (`<a>\n  Forums\n</a>`,
    // VCFed's logo) and html2text may break a row there, leaving the number
    // alone on the next.  Whitespace after the number is harmless -- and a
    // space inside the link (`<a>Log in </a><a>Register</a>`) now lands
    // after the number instead of between it and its word.
    rewrite_children(dom, marks, |leaf, nums| {
        let Some(nums) = nums else { return vec![NodeOrText::AppendNode(leaf)] };
        let mark: String = nums.iter().map(|n| format!("{MARK_OPEN}{n}{MARK_CLOSE}")).collect();
        match text_of(&leaf) {
            // Text: replaced by itself with the number before its trailing
            // whitespace.
            Some(text) => {
                let body = text.trim_end();
                let tail = &text[body.len()..];
                vec![NodeOrText::AppendText(format!("{body}{mark}{tail}").into())]
            }
            // An image: the number straight after its alt text.
            None => vec![NodeOrText::AppendNode(leaf), NodeOrText::AppendText(mark.into())],
        }
    });
    links
}

/// Take [`MARK_OPEN`] and [`MARK_CLOSE`] out of everything a page can make
/// html2text draw, before any number is written.
///
/// They are noncharacters, but html5ever passes them through (a parse error,
/// not a refusal), so `Click here&#xFDD0;1&#xFDD1;` drew as a link number
/// pointing at whatever link 1 really was.  Text, and the attributes html2text
/// draws (`alt`); an SVG's title is text like any other.
fn strip_mark_chars(dom: &RcDom) {
    use html5ever::tree_builder::NodeOrText;

    let is_mark = |c: char| c == MARK_OPEN || c == MARK_CLOSE;
    let mut forged: Vec<(Handle, String)> = Vec::new();
    let mut stack = vec![dom.document.clone()];
    while let Some(node) = stack.pop() {
        if let Element { ref attrs, .. } = node.data {
            for attr in attrs.borrow_mut().iter_mut() {
                if attr.value.contains(is_mark) {
                    attr.value = attr.value.replace(is_mark, "").into();
                }
            }
        } else if let Some(text) = text_of(&node) {
            if text.contains(is_mark) {
                forged.push((node.clone(), text.replace(is_mark, "")));
            }
        }
        stack.extend(node.children.borrow().iter().cloned());
    }
    // In its place -- one rebuild per parent, as for the numbers: a page of
    // forged marks is as many edits as a page of links.
    rewrite_children(dom, forged, |node, clean| match clean.and_then(|c| c.pop()) {
        Some(clean) => vec![NodeOrText::AppendText(clean.into())],
        None => vec![NodeOrText::AppendNode(node)],
    });
}

/// A text node's exact contents, or `None` for anything else.
///
/// html2text keeps the text type private; its debug rendering is the one
/// public reading (see `get_text_content`), and for a single leaf it is
/// `Text:` + the contents verbatim + a newline.  Blank text is not rendered
/// at all, so it reads as `None` -- which [`last_shown`] never asks about.
fn text_of(node: &Handle) -> Option<String> {
    if matches!(node.data, Element { .. }) || !node.children.borrow().is_empty() {
        return None;
    }
    let s = RcDom::node_as_dom_string(node);
    let t = s.strip_prefix("Text:")?;
    Some(t.strip_suffix('\n').unwrap_or(t).to_string())
}

fn is_svg(node: &Handle) -> bool {
    matches!(&node.data, Element { name, .. } if &*name.local == "svg")
}

/// The text html2text draws for an inline SVG: its `<title>`, and only when
/// that is the first element inside it.
fn svg_title(svg: &Handle) -> Option<String> {
    let children = svg.children.borrow();
    let first = children.iter().find(|c| matches!(c.data, Element { .. }))?;
    let is_title = matches!(&first.data, Element { name, .. } if &*name.local == "title");
    let text = get_text_content(first);
    (is_title && !text.is_empty()).then_some(text)
}

/// The last thing html2text will draw for this subtree -- text that is not
/// all whitespace, an image with alt text, or an SVG with a title -- or
/// `None` if it draws nothing.
fn last_shown(node: &Handle) -> Option<Handle> {
    // Children pushed in order, so they come off last first: the first
    // leaf found is the last in the document.
    let mut stack = vec![node.clone()];
    while let Some(n) = stack.pop() {
        let shown = match n.data {
            Element { ref name, .. } => match name.local.as_ref() {
                "script" | "style" => continue,
                // html2text draws no image without a `src`, whatever its alt.
                "img" => get_attr(&n, "alt").is_some_and(|a| !a.trim().is_empty())
                    && get_attr(&n, "src").is_some_and(|s| !s.is_empty()),
                // Drawn as its title alone, and nothing inside it otherwise.
                "svg" => {
                    if svg_title(&n).is_some() {
                        return Some(n);
                    }
                    continue;
                }
                _ => false,
            },
            _ => text_of(&n).is_some_and(|t| !t.trim().is_empty()),
        };
        if shown {
            return Some(n);
        }
        stack.extend(n.children.borrow().iter().cloned());
    }
    None
}

/// Put back the link numbers html2text cut in two.
///
/// A word wider than its column is cut at the column's edge by html2text,
/// which knows nothing of link numbers, so the cut can fall inside one: the
/// opening half ends one row and the closing half starts the next.  A table
/// row is several columns side by side, so one row can hold several cut
/// numbers, and only their order says which belongs with which -- columns
/// keep their order from row to row, so the k-th opening half on a row goes
/// with the k-th closing half on the next.  (Carrying only the last one, and
/// joining it to whatever closing mark came first, swapped numbers between
/// columns and made `[21]` out of `[2]` and `[1]`.)
///
/// The whole number is written where its closing half was, and the opening
/// half is blanked, so the other columns stay where they were; the row it
/// lands on gives back padding after it where it has some.  Rows whose halves
/// do not pair up are left alone, and `place_link_markers` draws no half
/// number as a number -- never one that points at the wrong link.
fn rejoin_cut_numbers(rows: &mut [Vec<char>]) {
    // (start, end) of each opening mark and its digits not followed by a
    // closing mark.
    let cut_opens = |row: &[char]| -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        for (p, &c) in row.iter().enumerate() {
            if c == MARK_OPEN {
                let end = p + 1 + row[p + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
                if row.get(end) != Some(&MARK_CLOSE) {
                    found.push((p, end));
                }
            }
        }
        found
    };
    // (start of its digits, position) of each closing mark not preceded by
    // an opening mark and digits.
    let cut_closes = |row: &[char]| -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        for (q, &c) in row.iter().enumerate() {
            if c == MARK_CLOSE {
                let digits = row[..q].iter().rev().take_while(|c| c.is_ascii_digit()).count();
                let start = q - digits;
                if start == 0 || row[start - 1] != MARK_OPEN {
                    found.push((start, q));
                }
            }
        }
        found
    };
    for r in 1..rows.len() {
        let opens = cut_opens(&rows[r - 1]);
        let closes = cut_closes(&rows[r]);
        if opens.is_empty() || opens.len() != closes.len() {
            continue;
        }
        // Right to left, so a change cannot move a position still to come.
        for (&(o_start, o_end), &(c_start, c_pos)) in opens.iter().zip(&closes).rev() {
            let head: Vec<char> = rows[r - 1][o_start + 1..o_end].to_vec();
            rows[r - 1][o_start..o_end].fill(' ');
            let mut whole = vec![MARK_OPEN];
            whole.extend(&head);
            whole.extend_from_slice(&rows[r][c_start..c_pos]);
            whole.push(MARK_CLOSE);
            let grown = whole.len() - (c_pos + 1 - c_start);
            let after = c_start + whole.len();
            rows[r].splice(c_start..=c_pos, whole);
            let pad = rows[r][after..].iter().take(grown).take_while(|c| **c == ' ').count();
            rows[r].drain(after..after + pad);
        }
    }
}

/// A rendered line with its link numbers as the `\x02N\x03` sentinels the
/// screen colours, and nothing else that could be read as one.
fn place_link_markers(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            MARK_OPEN => {
                let end = i + 1 + chars[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
                // Only a whole number is shown as one.  Half of one that
                // could not be put back loses its marks and keeps its digits
                // as plain text: a link with no number, never a number
                // pointing at the wrong link.
                if end > i + 1 && chars.get(end) == Some(&MARK_CLOSE) {
                    out.push('\u{2}');
                    out.extend(&chars[i + 1..end]);
                    out.push('\u{3}');
                    i = end + 1;
                    continue;
                }
            }
            // A stray closing mark, and the page's own sentinel bytes, which
            // are not link numbers.
            MARK_CLOSE | '\u{2}' | '\u{3}' => {}
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// Parse an HTML body into a rendered WebPage with title, links, and forms.
/// Returns the page and, if the document carries one, a `<meta refresh>`
/// target for the caller to follow.  Reported rather than followed here
/// because following it means another guarded fetch, and this function does
/// not fetch -- the redirect budget lives with the caller that does.
fn render_html_body(
    body_bytes: &[u8],
    final_url: String,
    width: usize,
) -> Result<(WebPage, Option<String>), String> {
    render_html_in(body_bytes, None, final_url, width)
}

/// `render_html_body`, for a page whose `Content-Type` named a charset.
fn render_html_in(
    body_bytes: &[u8],
    header_charset: Option<&str>,
    final_url: String,
    width: usize,
) -> Result<(WebPage, Option<String>), String> {
    // No table borders.  Most tables on the web are LAYOUT, not data -- a
    // search result or a news item boxed in rules -- and the boxes cost more
    // rows than the content: a DuckDuckGo result took a whole screen, with
    // borders off about six lines (measured, 139 -> 95 lines a page; Hacker
    // News 147 -> 83).  A data table keeps its columns, aligned by spacing.
    // `min_wrap_width`: no column narrower than this, so a short word and
    // its link number are never cut apart by a cell too small for both --
    // a table that cannot give every column that much is drawn one cell
    // under another instead, which on a 40-column screen is the better
    // layout anyway.
    let cfg = config::rich().no_table_borders().min_wrap_width(LINK_WORD_ROOM);
    let dom = parse_html_no_scripting(body_bytes, header_charset)?;

    // Guard against pathologically deep DOMs before our recursive title/form
    // extractors walk them and overflow the stack, aborting the whole process.
    // On rejection `dom` drops safely at scope end: html2text's `RcDom` `Drop`
    // is iterative, so even a tens-of-thousands-deep tree unwinds without
    // recursion (`test_deeply_nested_html_rejected_without_stack_overflow`
    // exercises exactly this and would SIGABRT-fail if that ever regressed).
    if dom_depth_exceeds(&dom, MAX_DOM_DEPTH) {
        return Err("Page is too deeply nested to render.".to_string());
    }

    let title = extract_title_from_dom(&dom);
    let mut forms = extract_forms_from_dom(&dom);
    let mut meta_refresh = meta_refresh_from_dom(&dom);
    // After the forms have their options: a drop-down's choices are not page
    // text, and rendered as text they were -- DuckDuckGo's region picker put
    // sixty country names above the first search result.  They stay
    // reachable through the form screen (F).
    prune_elements(&dom.document, &["select", "datalist"]);
    strip_mark_chars(&dom);
    space_touching_elements(&dom);
    let mut links = number_links(&dom);
    // A `<base href>` is what the page's relative links and form addresses
    // are relative to, and was ignored: on a page that sets one, they all
    // pointed somewhere else.  Everything else resolves against the page's
    // own URL later, so these are made whole here.  Two exceptions: a form
    // with no action posts to the page itself, as the HTML spec has it, and
    // a link that is only a `#fragment` stays on this page -- strictly it
    // names the base, but that would reload a different page to scroll.
    // Not on a gopher `h` page: its links resolve through the item's own
    // selector (`resolve_gopher_html_link`), which a base made into a menu
    // address would break.
    let base = base_href_from_dom(&dom)
        .filter(|_| !final_url.starts_with("gopher://"))
        .map(|b| resolve_url(&final_url, &b))
        .filter(|b| ["http://", "https://", "gopher://"].iter().any(|s| b.starts_with(s)));
    if let Some(base) = &base {
        for link in &mut links {
            if !link.starts_with('#') {
                *link = resolve_url(base, link);
            }
        }
        for form in &mut forms {
            if !form.action.is_empty() {
                form.action = resolve_url(base, &form.action);
            }
        }
        meta_refresh = meta_refresh.map(|t| resolve_url(base, &t));
    }

    // The numbers are inside the wrap now, so the wrap gets their room.
    let render = |cfg: &config::Config<html2text::render::RichDecorator>| {
        cfg.dom_to_render_tree(&dom)
            .and_then(|tree| cfg.render_to_lines(tree, width + LINK_MARKER_ROOM))
            .map_err(|e| format!("Render error: {}", e))
    };
    // That minimum applies to every block, not only to table columns: each
    // list or quote level takes its prefix from the width, and ~13 levels
    // down a 40-column screen has less than ten left -- a whole page refused
    // that rendered before the minimum was raised.  So it is a preference,
    // and html2text's own minimum is the fallback.
    let tagged_lines: Vec<TaggedLine<Vec<RichAnnotation>>> =
        render(&cfg).or_else(|_| render(&config::rich().no_table_borders()))?;

    let mut rows: Vec<Vec<char>> = tagged_lines.iter().map(|tagged_line| {
        tagged_line.iter().filter_map(|element| match element {
            TaggedLineElement::Str(ts) => Some(ts.s.as_str()),
            _ => None,
        }).collect::<String>().chars().collect()
    }).collect();
    rejoin_cut_numbers(&mut rows);
    let mut rendered_lines: Vec<String> = Vec::new();
    for row in &rows {
        let line_text: String = row.iter().collect();
        let line_text = place_link_markers(&line_text);
        rendered_lines.extend(rewrap_for_screen(&line_text, width + LINK_MARKER_ROOM));
        if rendered_lines.len() >= MAX_RENDERED_LINES {
            rendered_lines.truncate(MAX_RENDERED_LINES);
            break;
        }
    }

    // Post-process: collapse consecutive blank lines and trim trailing whitespace.
    // The html2text library inserts blank lines between block-level elements
    // which causes excessive vertical spacing on narrow/slow terminals.
    let mut cleaned: Vec<String> = Vec::with_capacity(rendered_lines.len());
    let mut prev_blank = false;
    for line in rendered_lines {
        let trimmed = line.trim_end().to_string();
        let is_blank = trimmed.is_empty();
        if is_blank && prev_blank {
            continue; // collapse consecutive blank lines
        }
        prev_blank = is_blank;
        cleaned.push(trimmed);
    }

    Ok((
        WebPage {
            title,
            lines: cleaned,
            links,
            url: final_url,
            forms,
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        },
        meta_refresh,
    ))
}

/// Resolve a potentially relative URL against a base URL.
/// Also unwraps DuckDuckGo redirect URLs (`/l/?uddg=<actual_url>`) so that
/// search-result links navigate directly to the target site.
pub(crate) fn resolve_url(base: &str, relative: &str) -> String {
    let resolved = if relative.starts_with("http://") || relative.starts_with("https://") || relative.starts_with("gopher://") {
        relative.to_string()
    } else if let Some(url) = resolve_gopher_html_link(base, relative) {
        url
    } else {
        match url::Url::parse(base) {
            Ok(base_url) => match base_url.join(relative) {
                Ok(r) => r.to_string(),
                Err(_) => relative.to_string(),
            },
            Err(_) => relative.to_string(),
        }
    };

    // Unwrap DuckDuckGo redirect links: extract the real URL from the uddg parameter
    unwrap_ddg_redirect(&resolved)
}

/// A link on an HTML page a gopher server holds (an `h` item), as a
/// selector on that server.  Joined to the page's URL, the item type letter
/// was read as part of the path: `/about.html` became type `a`, selector
/// `bout.html`, and `..` could climb out through the `h`.  So the link is
/// joined to the page's selector instead, and its type taken from what it
/// names: a trailing `/` is a menu; an HTML file, a name with no extension
/// or one with a query (`search.cgi?q=c64`) another page like this one; any
/// other file text.  A query stays part of the selector, as a gopher server
/// that runs scripts reads it.  `#top`, or an empty link, is this page.
/// `None` for any other base, and for a link with a scheme of its own or a
/// `//host` -- a whole gopher URL, read as one.
fn resolve_gopher_html_link(base: &str, relative: &str) -> Option<String> {
    // The selector alone: a Gopher+ page's `%09%09+` is not part of a path.
    let GopherUrl { host, port, ty: item_type, selector, .. } = GopherUrl::parse(base).ok()?;
    if item_type != 'h' || relative.starts_with("//") || url::Url::parse(relative).is_ok() {
        return None;
    }
    // A `\` is a path separator to the URL parser; in a selector it is a
    // character like any other.  The page's own query stays a query, so a
    // `?page=2` link replaces it rather than adding a second `?`.  As in
    // HTTP, the first `?` starts it, even with a `/` after: a query holding
    // a path (`x?path=/foo`) is likelier than a directory named `a?b`.
    let (own_path, own_query) = match selector.iter().position(|&b| b == b'?') {
        Some(at) => (&selector[..at], Some(&selector[at + 1..])),
        None => (&selector[..], None),
    };
    let mut encoded = encode_selector(own_path.strip_prefix(b"/").unwrap_or(own_path)).replace('\\', "%5C");
    if let Some(query) = own_query {
        encoded = format!("{encoded}?{}", encode_selector(query));
    }
    let page = url::Url::parse("http://gopher.invalid/").ok()?.join(&encoded).ok()?;
    let joined = page.join(relative).ok()?;
    // An empty query (`?` alone) is none: no server reads `page?`.
    let query = |url: &url::Url| url.query().filter(|q| !q.is_empty()).map(str::to_owned);
    if joined.path() == page.path() && query(&joined) == query(&page) {
        return Some(base.to_string());
    }
    let path = decode_selector(joined.path());
    let mut target = path.clone();
    if let Some(query) = query(&joined) {
        target.push(b'?');
        target.extend(decode_selector(&query));
    }
    if !selector.starts_with(b"/") {
        target.remove(0);
    }
    let path = String::from_utf8_lossy(&path);
    let name = path.rsplit('/').next().unwrap_or_default().to_ascii_lowercase();
    let ty = if name.is_empty() {
        '1'
    } else if query(&joined).is_some()
        // This page under another query, or none (`?` on a results page):
        // still the page it is, whatever its name says.
        || joined.path() == page.path()
        || !name.contains('.')
        || [".html", ".htm", ".xhtml", ".shtml"].iter().any(|e| name.ends_with(e))
    {
        'h'
    } else {
        '0'
    };
    Some(build_gopher_url(&host, port, ty, &target))
}

/// The site an `http://` URL is on, as `host:port` -- what the browser
/// remembers HTTPS failing for (see `TelnetSession::web_fallback_hosts`).
/// `None` for any other scheme.
pub(crate) fn http_site(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok().filter(|u| u.scheme() == "http")?;
    Some(format!("{}:{}", url.host_str()?, url.port_or_known_default()?))
}

/// If `url` is a DuckDuckGo `/l/?uddg=<encoded_url>` redirect, return the
/// decoded target URL.  Otherwise return the input unchanged.
fn unwrap_ddg_redirect(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url)
        && parsed.host_str() == Some("duckduckgo.com")
        && parsed.path() == "/l/"
        && let Some(target) = parsed.query_pairs().find_map(|(k, v)| {
            if k == "uddg" { Some(v.into_owned()) } else { None }
        })
        && (target.starts_with("http://") || target.starts_with("https://"))
    {
        return target;
    }
    url.to_string()
}

/// `url` with its scheme in lower case, if it is one the browser fetches:
/// a scheme is case-insensitive (RFC 3986 3.1), so `GOPHER://h/` is
/// `gopher://h/`, and everything after keys on the lower-case form.
fn lower_scheme(url: &str) -> std::borrow::Cow<'_, str> {
    for scheme in ["http://", "https://", "gopher://"] {
        if let Some(head) = url.get(..scheme.len())
            && head.eq_ignore_ascii_case(scheme)
            && head != scheme
        {
            return std::borrow::Cow::Owned(format!("{scheme}{}", &url[scheme.len()..]));
        }
    }
    std::borrow::Cow::Borrowed(url)
}

/// What was typed at the URL prompt, from the octets the terminal sent.
///
/// A gopher URL's path keeps them as octets, any that are not ASCII
/// written `%XX`, so a selector typed in Latin-1 or UTF-8 reaches its
/// server as typed (RFC 4266).  Anything else is text: UTF-8 if it is,
/// else Latin-1 (`decode_text`), which the web fetch then sends as UTF-8.
pub(crate) fn typed_url(octets: &[u8]) -> String {
    let start = octets.len() - octets.trim_ascii_start().len();
    if !octets[start..].get(..9).is_some_and(|s| s.eq_ignore_ascii_case(b"gopher://")) {
        return gopher::decode_text(octets).into_owned();
    }
    let path_at = octets[start + 9..].iter().position(|&b| b == b'/').map_or(octets.len(), |at| start + 9 + at);
    let mut url = gopher::decode_text(&octets[..path_at]).into_owned();
    for &b in &octets[path_at..] {
        if b.is_ascii() {
            url.push(char::from(b));
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url
}

/// Ensure a URL has a scheme, defaulting to https://.
/// If the input has no dots and no scheme, treat it as a search query.
pub(crate) fn normalize_url(input: &str) -> String {
    let trimmed = &lower_scheme(input.trim());
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") || trimmed.starts_with("gopher://") {
        return trimmed.to_string();
    }
    // A telnet address, `telnet://bbs.example.org 6400` too: its space makes
    // it no search (`typed_telnet`).
    if typed_telnet(trimmed).is_some() {
        return trimmed.to_string();
    }
    // An address of a kind the browser cannot open stays as typed, for the
    // fetch to name and refuse (`unsupported_scheme`).  Words never are one:
    // `news: commodore 64 sale` is the search below.  Prefixed, `ftp://h.x`
    // was `https://ftp://h.x`: a host called `ftp`, which a resolver's search
    // domain may well answer -- measured 2026-12-20, a certificate error.
    if !trimmed.contains(char::is_whitespace) && unsupported_scheme(trimmed).is_some() {
        return trimmed.to_string();
    }
    // A search: no dots, or words.  An address has no space in it, and
    // "rust 1.92 release notes" made `https://rust 1.92 release notes`,
    // refused as an unparseable URL.
    if !trimmed.contains('.') || trimmed.contains(char::is_whitespace) {
        let encoded: String = trimmed
            .bytes()
            .flat_map(|b| {
                if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
                    vec![b as char]
                } else if b == b' ' {
                    vec!['+']
                } else {
                    format!("%{:02X}", b).chars().collect()
                }
            })
            .collect();
        return format!("https://lite.duckduckgo.com/lite/?q={}", encoded);
    }
    format!("https://{}", trimmed)
}

/// The kind of address typed, as it is written -- `ftp://`, `mailto:` --
/// when the browser cannot read it as a page: it reads `http`, `https` and
/// `gopher`.  (`telnet://` is one of these, and is handed to the telnet
/// gateway before this is asked: `typed_telnet`.)
///
/// A scheme is a name (RFC 3986: a letter, then letters, digits, `+`, `-`,
/// `.`) and a colon, followed by `//` or one of the schemes written without
/// slashes.  `example.com:8080` and `localhost:8080` are a host and a port.
/// (Typed words are a search before this is asked -- `normalize_url` -- so
/// `news: commodore 64 sale` is never named here.  A page's link may hold a
/// space, `mailto:A Name <a@b.c>`, and is named all the same.)
pub(crate) fn unsupported_scheme(input: &str) -> Option<String> {
    let t = input.trim();
    let (name, rest) = t.split_once(':')?;
    let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !is_name {
        return None;
    }
    let name = name.to_ascii_lowercase();
    if matches!(name.as_str(), "http" | "https" | "gopher") {
        return None;
    }
    if rest.starts_with("//") {
        return Some(format!("{name}://"));
    }
    let slashless = matches!(
        name.as_str(),
        "mailto" | "tel" | "sms" | "news" | "javascript" | "data" | "about" | "magnet" | "file" | "telnet"
    );
    slashless.then(|| format!("{name}:"))
}

/// A typed `telnet://[user@]host[:port][/]` (RFC 4248): the host, the port
/// (23 if none), and the name to log in as, if one is given.  A password in
/// it is not kept -- the browser hands the session to the telnet gateway,
/// as it does a gopher telnet item, and the host asks for one there.
///
/// BBS lists write the port after a space -- `telnet://bbs.example.org 6400`
/// -- and that is read as `host:port`.  One number, after an address that
/// has no port of its own; any other words make it a search.
pub(crate) fn typed_telnet(input: &str) -> Option<(String, u16, String)> {
    let t = input.trim();
    if !t.get(..9).is_some_and(|s| s.eq_ignore_ascii_case("telnet://")) {
        return None;
    }
    let joined;
    let mut typed_port = None;
    let t = match t.split_whitespace().collect::<Vec<_>>()[..] {
        [one] => one,
        // An address with a port already ("h:23 6400") does not parse joined.
        [addr, port] if port.bytes().all(|b| b.is_ascii_digit()) => {
            typed_port = Some(port.parse::<u16>().ok()?);
            joined = format!("{}:{port}", addr.trim_end_matches('/'));
            joined.as_str()
        }
        _ => return None,
    };
    let u = url::Url::parse(t).ok()?;
    // The number joined on must be what the parse took as the port: after a
    // path (`h/x 6400` -> `h/x:6400`) it is part of the path, and the port
    // would quietly be 23 (review R8).  Compared as numbers, so `0023` is 23;
    // telnet has no default port to the url crate, so a typed 23 is kept.
    if typed_port.is_some() && u.port() != typed_port {
        return None;
    }
    let host = u.host_str().filter(|h| !h.is_empty())?;
    // An IPv6 literal comes back bracketed; the dial wants it bare.
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let login = String::from_utf8_lossy(&decode_selector(u.username())).into_owned();
    // Port 0 is no port: nothing listens there to dial.
    let port = u.port().unwrap_or(23);
    (port != 0).then_some((host, port, login))
}

/// What the browser calls itself.  "compatible; Lynx": some sites serve text
/// browsers by name and turn away any other -- text.npr.org, measured
/// 2026-12-20, answered Lynx, w3m and ELinks, and gave the old
/// `EthernetGateway/1.0 (text-mode browser)` a 403; with `Lynx` in it, 200.
pub(crate) const USER_AGENT: &str =
    concat!("EthernetGateway/", env!("CARGO_PKG_VERSION"), " (text-mode browser; compatible; Lynx)");

/// Truncate a string to fit within `max_width` columns, appending "..." if
/// truncated.  Columns as an ANSI terminal draws them
/// (`aichat::display_cols`): a CJK character or an emoji is two.  Safe for
/// multi-byte UTF-8: always truncates on a char boundary.
pub(crate) fn truncate_to_width(s: &str, max_width: usize) -> String {
    if crate::aichat::text_cols(s) <= max_width {
        s.to_string()
    } else if max_width <= 3 {
        ".".repeat(max_width)
    } else {
        let mut room = max_width - 3;
        let truncated: String = s
            .chars()
            .take_while(|&c| {
                let w = crate::aichat::display_cols(c);
                let fits = w <= room;
                room = room.saturating_sub(w);
                fits
            })
            .collect();
        format!("{}...", truncated)
    }
}

/// Fit a **path** into `max_width` columns by dropping the front, not the tail.
///
/// **A path's tail is the part that changes.** The base is a directory the
/// operator chose once and can read on the configuration screen; what they are
/// looking at a path row to learn is which sub-directory they are in, or which
/// file it is. [`truncate_to_width`] keeps the head, which for a path means
/// every row shows the same constant prefix and hides the answer.
///
/// It became visible when the data directory moved: the default transfer
/// directory went from `transfer/` to `ethernetgateway-data/transfer/`, which is
/// 30 columns of constant, and the PETSCII path rows allow 26. A C64 operator
/// changing directory saw `ethernetgateway-data/tr...` before and after the
/// change — the same text at the root and three levels down. Measured on a live
/// session, not reasoned.
///
/// Cut exactly rather than at a component boundary: rounding to the next `/`
/// would spend columns unpredictably, and on the narrowest screen every column
/// is the difference between showing the sub-directory and not. The leading
/// `...` is what says the front was dropped.
pub(crate) fn truncate_path_to_width(s: &str, max_width: usize) -> String {
    if crate::aichat::text_cols(s) <= max_width {
        return s.to_string();
    }
    if max_width <= 3 {
        return ".".repeat(max_width);
    }
    // The tail that fits, in columns (`aichat::display_cols`).
    let mut room = max_width - 3;
    let mut tail: Vec<char> = s
        .chars()
        .rev()
        .take_while(|&c| {
            let w = crate::aichat::display_cols(c);
            let fits = w <= room;
            room = room.saturating_sub(w);
            fits
        })
        .collect();
    tail.reverse();
    format!("...{}", tail.into_iter().collect::<String>())
}

/// Return `true` if the DOM nests deeper than `limit` element levels.
/// Iterative (explicit stack) so it never recurses, and short-circuits as
/// soon as the limit is exceeded — safe on adversarially deep trees.
fn dom_depth_exceeds(dom: &RcDom, limit: usize) -> bool {
    let mut stack = vec![(dom.document.clone(), 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > limit {
            return true;
        }
        for child in node.children.borrow().iter() {
            stack.push((child.clone(), depth + 1));
        }
    }
    false
}

/// Extract the `<title>` text by walking the parsed DOM tree.
fn extract_title_from_dom(dom: &RcDom) -> Option<String> {
    fn find_title(node: &Handle) -> Option<String> {
        if let Element { ref name, .. } = node.data
            && &*name.local == "title" {
                // Through `get_text_content`: html2text keeps the Text node
                // variant private.  Pinned by test_dom_text_extraction_
                // debug_format_canary + the test_extract_title_* set (A2).
                let text = get_text_content(node);
                if !text.is_empty() {
                    return Some(text);
                }
            }
        for child in node.children.borrow().iter() {
            if let Some(title) = find_title(child) {
                return Some(title);
            }
        }
        None
    }
    find_title(&dom.document)
}

/// Get an attribute value from an element node.
fn get_attr(node: &Handle, attr_name: &str) -> Option<String> {
    if let Element { ref attrs, .. } = node.data {
        attrs.borrow().iter().find_map(|a| {
            if &*a.name.local == attr_name {
                Some(a.value.to_string())
            } else {
                None
            }
        })
    } else {
        None
    }
}

/// The longest text [`get_text_content`] gathers: titles, labels, buttons and
/// option names are a line at most.
const TEXT_CONTENT_MAX: usize = 200;

/// The longest default a `<textarea>` keeps (see [`textarea_default`]).
const TEXTAREA_DEFAULT_MAX: usize = 64 * 1024;

/// The text leaves of `node`'s subtree, in document order, until `max` chars
/// have been gathered.
///
/// Walked one text node at a time with [`text_of`], iteratively.  It used to
/// read the whole subtree's debug dump (`node_as_dom_string`) line by line for
/// `Text:` lines, which lost two ways: a text node is dumped verbatim, so all
/// after its first newline was dropped (a pretty-printed `<title>`, `<label>`,
/// `<button>` or `<option>` came out empty, a `<textarea>` default kept one
/// line); and every line of the dump is indented by its depth, so one label
/// around a deep, long subtree built hundreds of MB, more for nested labels,
/// on the render thread.  html2text 0.14+ keeps the `Text` variant private, so
/// a leaf is still read through its own (one-line-prefixed) dump.
fn text_leaves(node: &Handle, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut have = 0usize;
    let mut stack = vec![node.clone()];
    while let Some(n) = stack.pop() {
        if have >= max {
            break;
        }
        if let Some(t) = text_of(&n) {
            let t: String = t.chars().take(max - have).collect();
            have += t.chars().count();
            out.push(t);
        } else {
            stack.extend(n.children.borrow().iter().rev().cloned());
        }
    }
    out
}

/// A subtree's text as one line: each text node's whitespace collapsed, the
/// non-empty ones joined by a space, at most [`TEXT_CONTENT_MAX`] chars.
fn get_text_content(node: &Handle) -> String {
    let words: Vec<String> = text_leaves(node, TEXT_CONTENT_MAX * 4)
        .iter()
        .map(|t| t.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|t| !t.is_empty())
        .collect();
    words.join(" ").chars().take(TEXT_CONTENT_MAX).collect()
}

/// An `<option>`'s value when it has no `value=`: its text with ASCII
/// whitespace stripped and collapsed, as HTML defines it.  Not
/// [`get_text_content`]: that is display text, capped at 200 characters and
/// folding every Unicode space, so `10&nbsp;kg` would post `10 kg` and a long
/// option would post its first 200 characters.
fn option_text_value(node: &Handle) -> String {
    let text = text_leaves(node, TEXTAREA_DEFAULT_MAX).concat();
    text.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// A `<textarea>`'s default value: its text as written, line breaks kept
/// (one that is only whitespace reads as empty, as it always has).
/// (The newline straight after the start tag is already gone: the HTML parser
/// drops it, so a second one here is the author's blank first line.)
fn textarea_default(node: &Handle) -> String {
    text_leaves(node, TEXTAREA_DEFAULT_MAX).concat()
}

/// Extract all `<form>` elements from the DOM.
fn extract_forms_from_dom(dom: &RcDom) -> Vec<WebForm> {
    let mut forms = Vec::new();
    let mut page_labels = None;
    find_forms(&dom.document, &dom.document, &mut forms, &mut page_labels);
    forms
}

/// `page_labels`: the `<label for>` map of the whole page, for fields an
/// empty form adopts -- built at most once, and only if one needs it.  Per
/// parent it was rebuilt at every level of a nest of empty forms, and per
/// form, once for each of thousands of `<form></form>`; both were quadratic
/// on a hostile page (the class of `get_field_label`'s round-6 F1).  The
/// whole page is also what `for` refers to.
fn find_forms(
    node: &Handle,
    document: &Handle,
    forms: &mut Vec<WebForm>,
    page_labels: &mut Option<std::collections::HashMap<String, String>>,
) {
    if let Element { ref name, .. } = node.data
        && &*name.local == "form" {
            let action = get_attr(node, "action").unwrap_or_default();
            // `post`, or else `get`, as a browser reads it -- and as
            // `submit_form` always sent it.  Kept to the two, so no page can
            // name a method the session treats differently: a page that said
            // `method="gopher+ask"` was taken for a Gopher+ form, which sends
            // a file from the transfer folder.
            let method = match get_attr(node, "method").map(|m| m.to_ascii_lowercase()) {
                Some(m) if m == "post" => "post".to_string(),
                _ => "get".to_string(),
            };

            let mut fields = Vec::new();
            let mut submit_label = None;
            // Build the id→label map once for the whole form (O(subtree)),
            // then per-field lookup is O(1) — see get_field_label (F1).
            let mut labels = std::collections::HashMap::new();
            collect_field_labels(node, &mut labels);
            // Per-form, and reset for each: "have we already taken this form's
            // submit button?"  Scoped here rather than inline so the recursion
            // below plainly shares one flag across the whole form.
            let mut submit_taken = false;
            extract_form_fields(node, &mut fields, &mut submit_label, &mut submit_taken, &labels, None);

            let label = submit_label.unwrap_or_else(|| {
                format!("Form {}", forms.len() + 1)
            });

            forms.push(WebForm { action, method, label, fields });
            return; // don't recurse into nested forms
        }
    let children = node.children.borrow();
    for (i, child) in children.iter().enumerate() {
        let before = forms.len();
        find_forms(child, document, forms, page_labels);
        // **A form opened inside a table owns the fields after it.**  Old
        // table layouts put `<form>` between `<table>` and `<tr>`, where the
        // HTML parser may not leave an element: it closes the form at once,
        // empty, and its fields land in the cells that follow -- still the
        // form's, through the parser's form pointer, but not inside it in
        // the tree this walks.  So an empty form takes the fields after it
        // under the same parent, up to the next form.  The pointer itself
        // lasts until `</form>`, which the tree does not keep.
        if forms.len() == before + 1
            && forms[before].fields.is_empty()
            && matches!(&child.data, Element { name, .. } if &*name.local == "form")
        {
            let labels = page_labels.get_or_insert_with(|| {
                let mut labels = std::collections::HashMap::new();
                collect_field_labels(document, &mut labels);
                labels
            });
            let mut fields = Vec::new();
            let mut submit_label = None;
            let mut submit_taken = false;
            for sibling in &children[i + 1..] {
                if !adopt_fields(sibling, &mut fields, &mut submit_label, &mut submit_taken, labels) {
                    break;
                }
            }
            let form = &mut forms[before];
            form.fields = fields;
            if let Some(label) = submit_label {
                form.label = label;
            }
        }
    }
}

/// The fields in `node` that belong to no form element in the tree, for an
/// empty form before them -- see `find_forms`.  `false` once another form is
/// met: the fields from there on are that one's.
fn adopt_fields(
    node: &Handle,
    fields: &mut Vec<FormField>,
    submit_label: &mut Option<String>,
    submit_taken: &mut bool,
    labels: &std::collections::HashMap<String, String>,
) -> bool {
    if let Element { ref name, .. } = node.data {
        match name.local.as_ref() {
            "form" => return false,
            "input" | "select" | "textarea" | "button" | "label" | "fieldset" => {
                extract_form_fields(node, fields, submit_label, submit_taken, labels, None);
                return true;
            }
            _ => {}
        }
    }
    node.children.borrow().iter().all(|c| adopt_fields(c, fields, submit_label, submit_taken, labels))
}

/// Try to find a human-readable label for a form field, checking (in order):
/// placeholder, aria-label, title, associated `<label>` element, then field name.
///
/// `labels` is a pre-built `id → label-text` map for the whole form (see
/// [`collect_field_labels`]).  It replaces a per-field recursive subtree scan
/// for `<label for="id">`: that was O(fields × subtree), so a hostile page of
/// tens of thousands of bare `<input id=…>` (still under `MAX_BODY_SIZE`) cost
/// quadratic CPU on a shared render thread with no time budget — a soft-DoS
/// (round-6 F1).  The one-pass map makes the whole form O(subtree).
///
/// Then a `<label>` wrapping the field (`enclosing`), and only then a name
/// made readable by [`fallback_label`] -- the raw name is the page's internal
/// identifier, and DuckDuckGo's search box, region and date fields showed as
/// `q`, `kl` and `df`.
fn get_field_label(
    node: &Handle,
    field_name: &str,
    labels: &std::collections::HashMap<String, String>,
    enclosing: Option<&str>,
    kind: &str,
) -> String {
    // Each source must have something in it: `placeholder=""` is present
    // and says nothing, and must not stop the search for the next one.
    let some = |v: Option<String>| v.filter(|l| !l.trim().is_empty());
    some(get_attr(node, "placeholder"))
        .or_else(|| some(get_attr(node, "aria-label")))
        .or_else(|| some(get_attr(node, "title")))
        .or_else(|| some(get_attr(node, "id").and_then(|id| labels.get(&id).cloned())))
        .or_else(|| some(enclosing.map(str::to_string)))
        .unwrap_or_else(|| fallback_label(field_name, kind))
}

/// A label for a field whose page gave it none: from what kind of field it
/// is, from a name everybody uses (`q` is a search box), or from the name
/// tidied up.  A one- or two-letter name says nothing, so it gets a word.
fn fallback_label(field_name: &str, kind: &str) -> String {
    let by_kind = match kind {
        "search" => Some("Search"),
        "email" => Some("Email"),
        "password" => Some("Password"),
        "url" => Some("Web address"),
        "tel" => Some("Phone"),
        "number" => Some("Number"),
        "date" => Some("Date"),
        _ => None,
    };
    let name = field_name.to_ascii_lowercase();
    let by_name = match name.as_str() {
        "q" | "query" | "search" | "s" | "keyword" | "keywords" | "term" | "terms" | "search_query" => {
            Some("Search")
        }
        "user" | "username" | "login" | "userid" | "user_id" => Some("Username"),
        "pass" | "passwd" | "password" | "pwd" => Some("Password"),
        "email" | "mail" => Some("Email"),
        _ => None,
    };
    if let Some(l) = by_kind.or(by_name) {
        return l.to_string();
    }
    let words: String = field_name
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if words.chars().count() <= 2 {
        return if kind == "select" { "Choose" } else { "Text" }.to_string();
    }
    let mut c = words.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or(words)
}

/// A `<label>`'s own words, without the text of a field inside it -- a label
/// wrapping a drop-down would otherwise read as every option it offers.
///
/// **Bounded, because it runs once per label.**  html5ever does not close a
/// `<label>` when another opens, so labels nest; walking each one's whole
/// subtree made a page of nested labels over a megabyte of text cost the
/// square of both on the shared render thread -- the soft-DoS round-6 F1
/// closed for `<label for>`.  So: no descent into a nested label or form,
/// and no more than `LABEL_MAX` characters gathered.
fn label_own_text(node: &Handle) -> String {
    const LABEL_MAX: usize = 100;
    let mut out = String::new();
    let mut stack: Vec<Handle> = node.children.borrow().iter().rev().cloned().collect();
    while let Some(child) = stack.pop() {
        if out.chars().count() >= LABEL_MAX {
            break;
        }
        match child.data {
            Element { ref name, .. }
                if matches!(
                    name.local.as_ref(),
                    "select" | "textarea" | "option" | "datalist" | "label" | "form"
                ) => {}
            Element { .. } => stack.extend(child.children.borrow().iter().rev().cloned()),
            _ => {
                let text = get_text_content(&child);
                let text = text.trim();
                if !text.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.extend(text.chars().take(LABEL_MAX));
                }
            }
        }
    }
    out.chars().take(LABEL_MAX).collect()
}

/// Walk a form subtree ONCE, mapping each `<label for="id">`'s id to its text.
/// First occurrence wins (matching the old depth-first-first search).  Built
/// once per form so per-field label lookup is O(1) (round-6 F1).
fn collect_field_labels(node: &Handle, labels: &mut std::collections::HashMap<String, String>) {
    if let Element { ref name, .. } = node.data
        && &*name.local == "label"
        && let Some(for_attr) = get_attr(node, "for")
    {
        let text = get_text_content(node);
        if !text.is_empty() {
            labels.entry(for_attr).or_insert(text);
        }
    }
    for child in node.children.borrow().iter() {
        collect_field_labels(child, labels);
    }
}

fn extract_form_fields(
    node: &Handle,
    fields: &mut Vec<FormField>,
    submit_label: &mut Option<String>,
    submit_taken: &mut bool,
    labels: &std::collections::HashMap<String, String>,
    enclosing: Option<&str>,
) {
    // Inside a `<label>`, its words name the field it wraps.
    let own;
    let mut enclosing = enclosing;
    if let Element { ref name, .. } = node.data
        && &*name.local == "label"
    {
        own = label_own_text(node);
        enclosing = Some(own.as_str());
    }
    if let Element { ref name, .. } = node.data {
        let tag = name.local.as_ref();
        // **A disabled control is never sent**, as in any browser -- they
        // were, value and all.  Nor is anything in a disabled `<fieldset>`
        // except what is in its first `<legend>`, which the HTML spec keeps
        // enabled.  A disabled submit button is passed over, so the next one
        // is the form's button rather than a button that does nothing.
        if get_attr(node, "disabled").is_some() {
            match tag {
                "input" | "textarea" | "select" | "button" => return,
                "fieldset" => {
                    let legend = node.children.borrow().iter()
                        .find(|c| matches!(&c.data, Element { name, .. } if &*name.local == "legend"))
                        .cloned();
                    if let Some(legend) = legend {
                        extract_form_fields(&legend, fields, submit_label, submit_taken, labels, enclosing);
                    }
                    return;
                }
                _ => {}
            }
        }
        match tag {
            "input" => {
                let input_type = get_attr(node, "type")
                    .unwrap_or_else(|| "text".to_string())
                    .to_lowercase();
                let field_name = get_attr(node, "name").unwrap_or_default();
                let value = get_attr(node, "value").unwrap_or_default();

                match input_type.as_str() {
                    "hidden" => {
                        if !field_name.is_empty() {
                            fields.push(FormField::Hidden { name: field_name, value });
                        }
                    }
                    "submit" => {
                        // ONLY THE FIRST submit control is sent.
                        //
                        // A submit button is a "successful control" only when
                        // it is the one that submitted the form -- a browser
                        // sends the button you pressed, never all of them.
                        // This sent every named one, and that is not a
                        // theoretical difference: Google's home page carries
                        // `btnG` (Search) AND `btnI` (I'm Feeling Lucky), so
                        // searching from it sent both, and `btnI` means "skip
                        // the results and jump to the first hit".  The reply
                        // was a 302 to google.com/url?q=..., whose interstitial
                        // is where the search appeared to get stuck.
                        //
                        // First, because that is the form's DEFAULT button --
                        // the one a browser activates when you press Enter in a
                        // text field, which is what submitting from our form UI
                        // means.
                        //
                        // **The label and the name come from this one
                        // decision**, so the button shown and the button sent
                        // cannot disagree.  They used to be decided
                        // separately -- the label by the first submit with a
                        // non-empty *value*, the name by the first with a
                        // non-empty *name* -- so an unnamed `value="Go"`
                        // followed by `name="btnI" value="Lucky"` displayed
                        // "Go" and posted `btnI`, which is the very swap the
                        // comment above says was fixed.
                        //
                        // An unnamed default button therefore sends nothing,
                        // which is also what a real browser does: a control
                        // with no name is not successful.
                        if !*submit_taken {
                            *submit_taken = true;
                            if !value.is_empty() {
                                *submit_label = Some(value.clone());
                            }
                            if !field_name.is_empty() {
                                fields.push(FormField::Hidden { name: field_name, value });
                            }
                        }
                    }
                    "checkbox" => {
                        if !field_name.is_empty() {
                            let label = get_field_label(node, &field_name, labels, enclosing, "checkbox");
                            let val = if value.is_empty() { "on".to_string() } else { value };
                            let checked = get_attr(node, "checked").is_some();
                            fields.push(FormField::Checkbox { name: field_name, value: val, checked, label });
                        }
                    }
                    "radio" => {
                        if !field_name.is_empty() {
                            let label = get_attr(node, "aria-label")
                                .filter(|l| !l.trim().is_empty())
                                .or_else(|| enclosing.filter(|l| !l.trim().is_empty()).map(str::to_string))
                                .unwrap_or_else(|| value.clone());
                            let checked = get_attr(node, "checked").is_some();
                            fields.push(FormField::Radio { name: field_name, value, checked, label });
                        }
                    }
                    "image" | "button" | "reset" | "file" => {} // skip
                    _ => {
                        if !field_name.is_empty() {
                            let label = get_field_label(node, &field_name, labels, enclosing, &input_type);
                            fields.push(FormField::Text {
                                name: field_name, value, label, input_type,
                            });
                        }
                    }
                }
            }
            "textarea" => {
                let field_name = get_attr(node, "name").unwrap_or_default();
                if !field_name.is_empty() {
                    let value = textarea_default(node);
                    let label = get_field_label(node, &field_name, labels, enclosing, "textarea");
                    fields.push(FormField::TextArea { name: field_name, value, label });
                }
            }
            "select" => {
                let field_name = get_attr(node, "name").unwrap_or_default();
                if !field_name.is_empty() {
                    let mut options = Vec::new();
                    let mut selected = 0;
                    extract_select_options(node, &mut options, &mut selected);
                    let label = get_field_label(node, &field_name, labels, enclosing, "select");
                    fields.push(FormField::Select { name: field_name, options, selected, label });
                }
            }
            "button" => {
                // Lower-cased like `input`'s above: the HTML `type` attribute
                // is case-insensitive, so `<button type="Submit">` is a submit
                // control.  Missing it let a later `<input type=submit>` take
                // both the label and the posted name -- the very disagreement
                // this first-one-wins rule exists to close.
                let btn_type = get_attr(node, "type")
                    .unwrap_or_else(|| "submit".to_string())
                    .to_lowercase();
                // A `<button type=submit>` is a submit control too, so it goes
                // through the same first-one-wins claim as `<input
                // type=submit>` above -- otherwise a leading `<button>` names
                // the UI while a later `<input>` is what gets posted, which is
                // the same disagreement by another route.  A named one is a
                // successful control and is sent.
                if btn_type == "submit" && !*submit_taken {
                    *submit_taken = true;
                    let text = get_text_content(node);
                    if !text.is_empty() {
                        *submit_label = Some(text);
                    }
                    let name = get_attr(node, "name").unwrap_or_default();
                    if !name.is_empty() {
                        let value = get_attr(node, "value").unwrap_or_default();
                        fields.push(FormField::Hidden { name, value });
                    }
                }
            }
            _ => {}
        }
    }
    for child in node.children.borrow().iter() {
        if let Element { ref name, .. } = child.data
            && &*name.local == "form" {
                continue;
            }
        extract_form_fields(child, fields, submit_label, submit_taken, labels, enclosing);
    }
}

/// A drop-down's choices, and which is chosen.
///
/// **A disabled option is not a choice**, nor is anything in a disabled
/// `<optgroup>`: both were offered and sent.  One chosen by `selected` --
/// the "Choose one..." placeholder a page greys out -- leaves `selected` past
/// the end, which sends nothing for the drop-down, as a browser sends
/// nothing for it.  With none marked, the first enabled option is chosen.
fn extract_select_options(node: &Handle, options: &mut Vec<(String, String)>, selected: &mut usize) {
    for child in node.children.borrow().iter() {
        if let Element { ref name, .. } = child.data {
            let disabled = get_attr(child, "disabled").is_some();
            if disabled && matches!(name.local.as_ref(), "option" | "optgroup") {
                let marked = get_attr(child, "selected").is_some()
                    || child.children.borrow().iter().any(|o| get_attr(o, "selected").is_some());
                if marked {
                    *selected = usize::MAX;
                }
                continue;
            }
            if &*name.local == "option" {
                let value = get_attr(child, "value")
                    .unwrap_or_else(|| option_text_value(child));
                let display = get_text_content(child);
                if get_attr(child, "selected").is_some() {
                    *selected = options.len();
                }
                options.push((value, display));
            } else if &*name.local == "optgroup" {
                extract_select_options(child, options, selected);
            }
        }
    }
}

// ─── Bookmarks ────────────────────────────────────────────────

/// A single bookmark entry.
#[derive(Clone, Debug)]
pub(crate) struct Bookmark {
    pub title: String,
    pub url: String,
}

#[cfg(not(test))]
fn bookmarks_file() -> String {
    BOOKMARKS_FILE.to_string()
}

/// The tests' own bookmarks file, as `config_file_path` has one: the real
/// path is relative, and changing the whole test process's directory to move
/// it made other tests that use a relative path fail now and then.
#[cfg(test)]
fn bookmarks_file() -> String {
    let name = std::path::Path::new(BOOKMARKS_FILE).file_name().unwrap();
    let dir = std::env::temp_dir().join(format!("egw_bookmarks_{}", std::process::id()));
    dir.join(name).to_string_lossy().into_owned()
}

/// The tests' bookmarks file for one test at a time, empty at the start and
/// gone at the end.
#[cfg(test)]
pub(crate) struct BookmarksForTest(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

#[cfg(test)]
impl BookmarksForTest {
    pub(crate) fn new() -> Self {
        static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let held = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let _ = std::fs::remove_file(bookmarks_file());
        BookmarksForTest(held)
    }
}

#[cfg(test)]
impl Drop for BookmarksForTest {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(bookmarks_file());
    }
}

/// Load bookmarks from the bookmarks file, for showing. Returns an empty list
/// on any error; a change goes through [`read_bookmarks`], which does not.
pub(crate) fn load_bookmarks() -> Vec<Bookmark> {
    read_bookmarks().unwrap_or_default()
}

/// The bookmarks file's entries, or why it could not be read.  A missing file
/// is an empty list; any other failure (unreadable, or not UTF-8 after a hand
/// edit) is an error, because a change rewrites the whole file: read as empty,
/// the next bookmark added replaced every one there with itself.
fn read_bookmarks() -> std::io::Result<Vec<Bookmark>> {
    let content = match std::fs::read_to_string(bookmarks_file()) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            glog!("Warning: could not read bookmarks: {}", e);
            return Err(e);
        }
    };
    Ok(parse_bookmarks(&content))
}

fn parse_bookmarks(content: &str) -> Vec<Bookmark> {
    let mut bookmarks = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((url, title)) = trimmed.split_once(' ') {
            bookmarks.push(Bookmark {
                url: url.to_string(),
                title: title.to_string(),
            });
        } else {
            bookmarks.push(Bookmark {
                url: trimmed.to_string(),
                title: trimmed.to_string(),
            });
        }
    }
    bookmarks
}

/// Save bookmarks to the bookmarks file. Returns true on success.
fn save_bookmarks(bookmarks: &[Bookmark]) -> bool {
    // The directory must exist before anything in it can be written.
    // `main` creates it at startup, but relying on that alone was wrong twice
    // over: a unit test reaches this writer without going through `main` (which
    // is how the missing directory was found), and an operator can remove the
    // folder while the gateway is running.  The parent of the path we are about
    // to write, never a constant -- see `config::ensure_parent_dir`.
    let file = bookmarks_file();
    crate::config::ensure_parent_dir(&file);
    let content: String = bookmarks
        .iter()
        .map(|b| {
            // Sanitize: strip newlines and spaces from URL, collapse whitespace in title
            let safe_url: String = b.url.chars().filter(|&c| !c.is_whitespace()).collect();
            let safe_title: String = b.title.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("{} {}", safe_url, safe_title)
        })
        .collect::<Vec<_>>()
        .join("\n");
    // A name of this write's own: two sessions saving at once shared one
    // temporary file, so one could rename the other's half-written copy.
    static SAVES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SAVES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = format!("{}.{}.{}.tmp", file, std::process::id(), n);
    let (tmp, dst) = (std::path::Path::new(&tmp), std::path::Path::new(&file));
    if let Err(e) = crate::durable::replace(tmp, dst, content.as_bytes(), false) {
        glog!("Warning: could not save bookmarks: {}", e);
        return false;
    }
    true
}

/// Held across a bookmark change's read, edit and write.  Without it two
/// sessions bookmarking at once each read the file, each added theirs, and
/// the second write lost the first one's entry.
static BOOKMARKS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn bookmarks_lock() -> std::sync::MutexGuard<'static, ()> {
    // Nothing the lock guards can be left half-done by a panic: the file is
    // replaced whole by a rename or not at all.
    BOOKMARKS_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What [`add_bookmark`] did, so the screen can say why it did not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BookmarkAdd {
    Added,
    Duplicate,
    Full,
    /// The file could not be read (and so was not rewritten), or not saved.
    Failed,
}

/// Add a bookmark.
pub(crate) fn add_bookmark(url: &str, title: &str) -> BookmarkAdd {
    let _held = bookmarks_lock();
    let Ok(mut bookmarks) = read_bookmarks() else { return BookmarkAdd::Failed };
    if bookmarks.iter().any(|b| b.url == url) {
        return BookmarkAdd::Duplicate;
    }
    if bookmarks.len() >= MAX_BOOKMARKS {
        return BookmarkAdd::Full;
    }
    bookmarks.push(Bookmark {
        url: url.to_string(),
        title: title.to_string(),
    });
    if save_bookmarks(&bookmarks) { BookmarkAdd::Added } else { BookmarkAdd::Failed }
}

/// Remove the bookmark for `url`. Returns true if removed.
///
/// By URL, not by its number on the screen: the list was drawn from an
/// earlier read, and if another session deleted one since, the same number
/// now names a different bookmark.  URLs are unique (`add_bookmark` refuses a
/// duplicate), so the URL says which one was meant.
pub(crate) fn remove_bookmark(url: &str) -> bool {
    let _held = bookmarks_lock();
    let Ok(mut bookmarks) = read_bookmarks() else { return false };
    let Some(index) = bookmarks.iter().position(|b| b.url == url) else {
        return false;
    };
    bookmarks.remove(index);
    save_bookmarks(&bookmarks)
}

use crate::aichat::wrap_line;

// ─── Gopher protocol ───────────────────────────────────────

/// Default Gopher port.
const GOPHER_PORT: u16 = 70;
/// Timeout for Gopher TCP connections.
const GOPHER_TIMEOUT_SECS: u64 = 15;
/// Maximum Gopher response size (512 KB).
const GOPHER_MAX_BODY: usize = 512 * 1024;

mod gopher;
pub(crate) use gopher::{decode_text, gopher_action, name_for_view, server_seems_down, view_extension, GopherAction, GopherUrl, ASK_METHOD, ASK_SAVE_AS, ASK_SEND_FILE};

/// Read a response of at most `max` bytes, giving up at `deadline`.
///
/// **One deadline for the whole body**, the counterpart of HTTP's
/// `timeout_global`.  The socket's read timeout alone bounds each *read*, so a
/// server sending one byte every fourteen seconds kept a 512 KB fetch -- and
/// the session waiting on it, which no key can interrupt -- alive for weeks.
#[cfg(test)]
fn read_gopher_body(
    stream: &mut std::net::TcpStream,
    max: usize,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, String> {
    read_gopher_body_until(stream, max, deadline, &|_| false, &|_| false)
}

/// How long a reply that may be whole (`ended`) waits for more before it is
/// taken as whole.
const GOPHER_LASTLINE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// `read_gopher_body`, also ending when `done` says the body is whole: a
/// Gopher+ reply that gave its length need not wait for the server to close.
///
/// `ended` says the body may be whole -- it ends with RFC 1436's `.` line.
/// Either side may close then, so a server that keeps the connection open
/// is waited for only `GOPHER_LASTLINE_GRACE`, not to the deadline and an
/// error.  Not at once: a server that does not double a text file's dots
/// can send a `.` line mid-file, and the rest of it still comes.
fn read_gopher_body_until(
    stream: &mut std::net::TcpStream,
    max: usize,
    deadline: std::time::Instant,
    done: &dyn Fn(&[u8]) -> bool,
    ended: &dyn Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut body = Vec::new();
    let mut buf = [0u8; 8192];
    while body.len() < max && !done(&body) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err("Read error: the server took too long to send the page".into());
        }
        let may_end = ended(&body);
        let wait = if may_end { left.min(GOPHER_LASTLINE_GRACE) } else { left };
        // `set_read_timeout(Some(0))` is an error, hence the floor.
        stream
            .set_read_timeout(Some(wait.max(std::time::Duration::from_millis(1))))
            .map_err(|e| format!("Read error: {}", e))?;
        let want = buf.len().min(max - body.len());
        match stream.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if may_end && matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
            Err(e) => return Err(format!("Read error: {}", e)),
        }
    }
    Ok(body)
}

/// Whether `body` ends with RFC 1436's last line, `.` CR LF, on a line of its
/// own -- where a text file or menu may end (see `strip_gopher_terminator`).
fn ends_with_gopher_lastline(body: &[u8]) -> bool {
    body.strip_suffix(b".\r\n").is_some_and(|rest| rest.is_empty() || rest.ends_with(b"\n"))
}

/// A selector as a URL writes it: percent-encoded (RFC 4266 section 2.1).
///
/// Everything that is not printable ASCII, and the three characters a URL
/// gives meaning to -- `%`, `?` and `#`.  A search's TAB goes in as `%09`, which is
/// also what keeps it through a bookmark: the bookmark file strips
/// whitespace, and a raw TAB in the URL was stripped with it, joining the
/// query to the selector.  A selector is octets (RFC 1436), not text: a
/// byte that is not ASCII is written as itself, `%E9`, not as UTF-8.
fn encode_selector(selector: impl AsRef<[u8]>) -> String {
    let selector = selector.as_ref();
    let mut out = String::with_capacity(selector.len());
    for &b in selector {
        if b.is_ascii_graphic() && !matches!(b, b'%' | b'?' | b'#') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The selector a URL's path stands for, its `%XX` escapes decoded to the
/// octets they name (RFC 4266) -- not taken as UTF-8, so a Latin-1
/// selector reaches its server as it was written.  A `%` not followed by
/// two hex digits is kept as written.
fn decode_selector(path: &str) -> Vec<u8> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (bytes.get(i + 1).and_then(|&b| hex(b)), bytes.get(i + 2).and_then(|&b| hex(b)))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Parse a gopher:// URL into (host, port, item_type, selector).
///
/// Format: `gopher://host[:port][/[type][selector]]`
/// Default port is 70, default type is '1' (directory), default selector is empty.
/// The selector is percent-decoded: a link from a web page writes
/// `my%20file`, and the server's selector is `my file`.
fn parse_gopher_url(url: &str) -> Result<(String, u16, char, Vec<u8>), String> {
    let rest = url.strip_prefix("gopher://").ok_or("Not a gopher URL")?;

    // Split host[:port] from /path
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };

    // Parse host and optional port. Port 0 is not a valid network
    // port, so fall back to the default rather than attempt to connect.
    let (host, port) = if let Some(colon) = host_port.rfind(':') {
        let port_str = &host_port[colon + 1..];
        match port_str.parse::<u16>() {
            Ok(p) if p > 0 => (host_port[..colon].to_string(), p),
            _ => (host_port.to_string(), GOPHER_PORT),
        }
    } else {
        (host_port.to_string(), GOPHER_PORT)
    };

    if host.is_empty() {
        return Err("Empty host".into());
    }

    // Parse item type and selector from path
    let (item_type, selector) = if path.is_empty() {
        ('1', Vec::new()) // root directory
    } else {
        let first = path.chars().next().unwrap();
        // Gopher+'s picture, movie and sound types are punctuation.
        if first.is_ascii_alphanumeric() || matches!(first, '+' | ':' | ';' | '<') {
            (first, decode_selector(&path[1..]))
        } else {
            ('1', decode_selector(path))
        }
    };

    Ok((host, port, item_type, selector))
}

/// Build a gopher:// URL from components, the selector percent-encoded
/// (see [`encode_selector`]).
fn build_gopher_url(host: &str, port: u16, item_type: char, selector: impl AsRef<[u8]>) -> String {
    let selector = encode_selector(selector);
    if port == GOPHER_PORT {
        format!("gopher://{}/{}{}", host, item_type, selector)
    } else {
        format!("gopher://{}:{}/{}{}", host, port, item_type, selector)
    }
}

/// Fetch a Gopher resource and render it as a `WebPage` (see the
/// `gopher` module for what each kind of item does).
///
/// Blocking call — run via `spawn_blocking`.
pub(crate) fn fetch_gopher(url: &str, width: usize) -> Result<WebPage, String> {
    let mut page = gopher::fetch(url, width)?;
    // Strip any terminal-control bytes a hostile gopher server smuggled into
    // the menu labels or text before they reach the terminal (see
    // WebPage::sanitize).
    page.sanitize();
    Ok(page)
}

/// Send a Gopher+ `+ASK` form's answers (and a `ChooseF` file); the reply
/// drawn, and its bytes for an `AskF` to save (`None`: not all of it came).
pub(crate) fn submit_gopher_ask(
    form: &WebForm,
    file: Option<&[u8]>,
    width: usize,
) -> Result<(WebPage, Option<Vec<u8>>), String> {
    let (mut page, raw) = gopher::submit_ask(form, file, width)?;
    page.sanitize();
    Ok((page, raw))
}

/// `fetch_gopher`, moving on to `alternates` -- other servers holding the
/// same thing, a menu's `+` items -- while the server seems to be down
/// (RFC 1436 3.5: a client "moving to one if the other seems to be down").
pub(crate) fn fetch_gopher_any(url: &str, alternates: &[String], width: usize) -> Result<WebPage, String> {
    first_server_up(url, alternates, |u| fetch_gopher(u, width))
}

/// A gopher file item, for the transfer folder, moving on to `alternates`
/// the same way, and the URL that served it.  Blocking.
pub(crate) fn fetch_gopher_file_any(url: &str, alternates: &[String], max: usize) -> Result<(Vec<u8>, String), String> {
    first_server_up(url, alternates, |u| gopher::fetch_file(u, max))
}

/// How many alternates a follow tries after its own server: each costs up
/// to `GOPHER_TIMEOUT_SECS` to find down, and a menu can list any number.
pub(crate) const GOPHER_MAX_ALTERNATES: usize = 3;

/// `fetch` on `url`, then on each alternate (the first
/// `GOPHER_MAX_ALTERNATES`) while the one before could not be reached.  A
/// server that answered -- with an error, or a file it does not have -- is
/// up, and its answer stands.
fn first_server_up<T>(url: &str, alternates: &[String], fetch: impl Fn(&str) -> Result<T, String>) -> Result<T, String> {
    let mut result = fetch(url);
    let mut tried = url;
    for alt in alternates.iter().take(GOPHER_MAX_ALTERNATES) {
        match &result {
            Err(e) if gopher::server_seems_down(e) => {}
            _ => break,
        }
        glog!("Gopher: {} could not be reached; trying {}", tried, alt);
        result = fetch(alt);
        tried = alt;
    }
    result
}

/// The SSRF rule for a host a gopher menu named, for the telnet hand-off:
/// the address to dial, once all of `addrs` pass.
pub(crate) fn gopher_dial_addr(addrs: &[std::net::SocketAddr], host: &str) -> Result<std::net::SocketAddr, String> {
    gopher::checked_addr(addrs, host, &gopher::check_dial)
}

/// `body` without the `.` line a gopher server ends a document with: a
/// last line that is exactly `.` and ends in CRLF (see `fetch_gopher`).
fn strip_gopher_terminator(body: &[u8]) -> &[u8] {
    if ends_with_gopher_lastline(body) { &body[..body.len() - 3] } else { body }
}

/// Parse a Gopher directory listing into a WebPage with numbered links.
fn render_gopher_directory(
    text: impl AsRef<[u8]>,
    current_host: &str,
    current_port: u16,
    width: usize,
    final_url: String,
) -> Result<WebPage, String> {
    let mut lines: Vec<String> = Vec::new();
    let mut links: Vec<String> = Vec::new();

    // A `+` item is a redundant server for the last item that was not one
    // (RFC 1436): the same thing, fetched the same way.
    let mut primary: Option<char> = None;
    // Whether each link is such an alternate, to group them after.
    let is_alt = std::cell::Cell::new(false);
    let mut alt_links: Vec<bool> = Vec::new();
    let mut link = |lines: &mut Vec<String>, label: &str, url: String| {
        links.push(url);
        alt_links.push(is_alt.get());
        let link_num = links.len();
        for (i, wrapped) in wrap_line(label, width.saturating_sub(5)).iter().enumerate() {
            if i == 0 {
                lines.push(format!("{}\x02{}\x03", wrapped, link_num));
            } else {
                lines.push(format!("  {}", wrapped));
            }
        }
    };
    // Taken apart as bytes (`parse_menu_line`): a selector is octets.
    let text = text.as_ref();
    // As `str::lines`: a last line end does not start another line.
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    for raw_line in text.split(|&b| b == b'\n').filter(|_| !text.is_empty()) {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);

        // End of listing
        if line == b"." {
            break;
        }
        if line.is_empty() {
            lines.push(String::new());
            continue;
        }

        let Some(item) = gopher::parse_menu_line(line, current_host, current_port) else {
            continue;
        };
        is_alt.set(item.ty == '+');
        let item_type = match item.ty {
            // With nothing above it to stand in for, it is shown as unknown.
            '+' => primary.unwrap_or('+'),
            t => {
                primary = Some(t);
                t
            }
        };
        let display = item.display.as_str();
        // An alternate server says so; a Gopher+ form says it is one.
        let display = if item.ty == '+' { format!("[ALT] {display}") } else { display.to_string() };
        let display = if item.plus == Some('?') { format!("[FORM] {display}") } else { display };

        match item_type {
            'i' | '3' => {
                // Informational text or error — display as-is, wrapped
                let prefix = if item_type == '3' { "ERR: " } else { "" };
                let full = format!("{}{}", prefix, display);
                for wrapped in wrap_line(&full, width) {
                    lines.push(wrapped);
                }
            }
            '0' | '1' | '7' => {
                // Text file, directory, or search — create a link.  A
                // search's has no words yet, so the browser asks for them
                // first (`is_gopher_search`).
                let type_marker = match item_type {
                    '1' => "/",
                    '7' => "?",
                    _ => "",
                };
                link(&mut lines, &format!("{}{}", display, type_marker), item.url(item_type));
            }
            // `URL:` is a link to the web; anything else is an HTML document
            // on a gopher server, fetched as one.  The bare selector was taken
            // for a URL, so `/index.html` resolved to `gopher://host/index.html`
            // -- item type `i`, selector `ndex.html`.
            'h' => link(&mut lines, &display, item.url('h')),
            // The rest of RFC 1436 and Gopher+: what each does when followed
            // is `gopher_action`'s.
            '2' => link(&mut lines, &format!("[CSO] {display}"), item.url('2')),
            '4' => link(&mut lines, &format!("[HQX] {display}"), item.url('4')),
            '6' => link(&mut lines, &format!("[UUE] {display}"), item.url('6')),
            '8' => link(&mut lines, &format!("[TEL] {display}"), item.url('8')),
            'T' => link(&mut lines, &format!("[3270] {display}"), item.url('T')),
            t if gopher::is_file_type(t) => {
                let tag = match t {
                    'g' | 'I' | ':' | 'p' => "[IMG]",
                    's' | '<' => "[SND]",
                    ';' => "[MOV]",
                    'd' | 'P' => "[DOC]",
                    _ => "[BIN]",
                };
                link(&mut lines, &format!("{tag} {display}"), item.url(t));
            }
            _ => {
                // A type this browser does not know -- shown, not followed.
                for wrapped in wrap_line(&format!("[???] {}", display), width) {
                    lines.push(wrapped);
                }
            }
        }

        if lines.len() >= MAX_RENDERED_LINES {
            break;
        }
    }

    // Each link and the `+` links right after it hold the same thing.
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (i, &alt) in alt_links.iter().enumerate() {
        match groups.last_mut() {
            Some(group) if alt => group.push(i),
            _ => groups.push(vec![i]),
        }
    }
    let mut alternates: Vec<Vec<String>> = Vec::new();
    if groups.iter().any(|g| g.len() > 1) {
        alternates = vec![Vec::new(); links.len()];
        for group in groups.iter().filter(|g| g.len() > 1) {
            for &i in group {
                alternates[i] = group.iter().filter(|&&j| j != i).map(|&j| links[j].clone()).collect();
            }
        }
    }

    // Extract a title from the URL selector
    let title = {
        // The selector alone: not a search's words or a Gopher+ string.
        let sel = GopherUrl::parse(&final_url).map(|g| g.selector_text()).unwrap_or_default();
        if sel.is_empty() {
            Some(format!("Gopher: {}", current_host))
        } else {
            Some(format!("Gopher: {}", sel.rsplit('/').next().unwrap_or(&sel)))
        }
    };

    Ok(WebPage {
        title,
        lines,
        links,
        url: final_url,
        forms: Vec::new(),
        fallback_sites: Vec::new(),
        alternates,
    })
}

/// Whether a gopher URL is a search or phone book still to be asked its
/// words: type `7` or `2` with no search part (RFC 4266 2.2 writes one as
/// `%09` and the words).  Not one asking for the item's attributes (`!`,
/// `$`), nor a filled-in form (`+` TAB `1`, RFC 4266 2.9), whose URL is
/// its whole request.  Nothing in the selector is a mark: RFC 4266 reserves no
/// character there, so a selector ending `?search` is that selector.
pub(crate) fn is_gopher_search(url: &str) -> bool {
    url.starts_with("gopher://")
        && GopherUrl::parse(url).is_ok_and(|g| {
            matches!(g.ty, '7' | '2')
                && g.search.is_none()
                && !g.plus.as_deref().is_some_and(|p| p.starts_with('!') || p.starts_with('$') || p.starts_with("+\t"))
        })
}

/// A search URL with its words: a tab and the query after the selector.
///
/// `query` is octets, as typed: a search's words go to the server byte for
/// byte (RFC 4266), so a terminal's Latin-1 or UTF-8 is not re-encoded.
pub(crate) fn build_gopher_search_url(url: &str, query: &[u8]) -> String {
    // The query follows the selector after a TAB (`%09` in the URL), and a
    // Gopher+ string, if the item has one, after another.
    match GopherUrl::parse(url) {
        Ok(g) => GopherUrl { search: Some(query.to_vec()), ..g }.to_url(),
        Err(_) => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use crate::aichat::fold_terminal_safe;
    use super::*;

    /// A trickling server cannot hold a gopher fetch past its deadline.
    #[test]
    fn test_a_trickling_gopher_server_is_cut_off_at_the_deadline() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // One byte every 50 ms -- each read well inside any per-read
            // timeout, which is exactly what used to keep the fetch alive.
            for _ in 0..200 {
                if s.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let start = std::time::Instant::now();
        let deadline = start + std::time::Duration::from_millis(400);
        let got = super::read_gopher_body(&mut stream, 1 << 20, deadline);
        assert!(got.is_err(), "the fetch outlived its deadline: {got:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
        drop(stream);
        let _ = server.join();
    }

    /// The positive control: a server that answers and closes is read whole.
    #[test]
    fn test_a_prompt_gopher_server_is_read_whole() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"iHello\tfake\t(NULL)\t0\r\n.\r\n").unwrap();
        });
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let got = super::read_gopher_body(&mut stream, 1 << 20, deadline).unwrap();
        assert!(got.starts_with(b"iHello"));
        server.join().unwrap();
    }

    /// The measured defect: an HTML table renders as box-drawing characters.
    ///
    /// These five are exactly what a live capture of `telnetbible.com` page 3
    /// contained — 284 of the first alone — and each is three bytes of UTF-8
    /// that a 7-bit console draws as three unrenderable characters.
    /// `<meta refresh>` content is loose, old syntax: a delay, then an
    /// optional `url=`, keyword in any case, value sometimes quoted.
    #[test]
    fn test_parse_meta_refresh_handles_the_old_syntax() {
        // The shape Google's JS interstitial uses.
        assert_eq!(
            parse_meta_refresh("0;url=/httpservice/retry/enablejs?sei=abc"),
            Some("/httpservice/retry/enablejs?sei=abc".to_string()),
        );
        // Case, spacing and quotes all vary in the wild.
        assert_eq!(parse_meta_refresh("0; URL=/a"), Some("/a".to_string()));
        assert_eq!(parse_meta_refresh("0;Url='/b'"), Some("/b".to_string()));
        assert_eq!(parse_meta_refresh("2 ; url = \"/c\""), Some("/c".to_string()));
        // Some pages omit the delay entirely.
        assert_eq!(parse_meta_refresh("url=/d"), Some("/d".to_string()));
    }

    /// Strings WE generate must be ASCII, because they bypass the fold.
    ///
    /// `prepend_tls_downgrade_notice` runs after `WebPage::sanitize`, so its
    /// text reaches the wire exactly as written -- it never passes through the
    /// terminal-safe fold that page content does.  The notice used to carry an
    /// em-dash: three bytes of UTF-8, three unrenderable characters on a 7-bit
    /// console, which made our own security warning arrive as garbage on
    /// precisely the terminals this gateway serves.
    #[test]
    fn test_tls_downgrade_notice_is_pure_ascii() {
        let mut page = WebPage {
            title: None,
            lines: vec!["body".to_string()],
            links: vec![],
            forms: vec![],
            url: "http://example.com/".to_string(),
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        prepend_downgrade_notice(&mut page, 80, DowngradeReason::TlsFailed);
        for line in &page.lines {
            assert!(
                line.is_ascii(),
                "a line we generate ourselves is not ASCII and bypasses the fold: {line:?}",
            );
        }
        assert!(
            page.lines.iter().any(|l| l.contains("HTTPS failed")),
            "the warning must actually be there: {:?}",
            page.lines,
        );

        // The other reason takes the same path and must be ASCII too -- and
        // must NOT cry "TLS error" at a site that simply has no HTTPS, which
        // is ordinary on the web this browser is for.
        let mut plain = WebPage {
            title: None,
            lines: vec!["body".to_string()],
            links: vec![],
            forms: vec![],
            url: "http://textfiles.com/".to_string(),
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        prepend_downgrade_notice(&mut plain, 80, DowngradeReason::NoHttps);
        for line in &plain.lines {
            assert!(line.is_ascii(), "not ASCII: {line:?}");
        }
        let text = plain.lines.join(" ");
        assert!(text.contains("No HTTPS"), "must say what happened: {text:?}");
        assert!(!text.contains("TLS error"), "must not blame TLS: {text:?}");
    }

    /// `<noscript>` content is markup for us, not text.
    ///
    /// html5ever parses `<noscript>` as raw TEXT when scripting is enabled,
    /// which is its default.  For a browser that runs no JavaScript that is
    /// backwards: the block holds the markup written *for* us.  With the
    /// default, this meta is invisible to any DOM walk and the tags render as
    /// visible tag soup -- which is exactly what Google's no-JS interstitial
    /// does, and why following meta refresh alone did not rescue it.
    #[test]
    fn test_noscript_content_is_parsed_as_markup() {
        let html = br#"<html><body><noscript>
            <style>p{display:none}</style>
            <meta http-equiv="refresh" content="0;url=/fallback">
            <div>Please click <a href="/fallback">here</a>.</div>
            </noscript></body></html>"#;
        let (page, refresh) =
            render_html_body(html, "https://example.com/x".to_string(), 80).expect("renders");

        assert_eq!(
            refresh.as_deref(),
            Some("/fallback"),
            "a meta refresh inside <noscript> must be reachable",
        );
        // The link inside it is a real link, not text.
        assert!(
            page.links.iter().any(|l| l.contains("/fallback")),
            "the <noscript> link should be a link: {:?}",
            page.links,
        );
        // And the markup must not be rendered as visible text.
        let text = page.lines.join("\n");
        assert!(!text.contains("<style"), "tag soup leaked into the page: {text:?}");
        assert!(!text.contains("http-equiv"), "tag soup leaked into the page: {text:?}");
    }

    /// The two cases that must NOT be followed.
    #[test]
    fn test_parse_meta_refresh_refuses_self_refresh_and_slow_reloads() {
        // No URL is a self-refresh -- "reload me".  Following it would spin.
        assert_eq!(parse_meta_refresh("30"), None);
        assert_eq!(parse_meta_refresh("0"), None);
        assert_eq!(parse_meta_refresh(""), None);
        // A long delay is a periodic reload (a scoreboard, a status page),
        // not a redirect; jumping instantly would be wrong.
        assert_eq!(parse_meta_refresh("30;url=/live"), None);
        assert_eq!(parse_meta_refresh("6;url=/live"), None);
        // ...but a short courtesy delay is still a redirect.
        assert_eq!(parse_meta_refresh("5;url=/x"), Some("/x".to_string()));
    }

    /// The target is found through the document, and only on a refresh.
    #[test]
    fn test_meta_refresh_is_read_from_the_document() {
        let html = br#"<html><head>
            <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
            <meta http-equiv="REFRESH" content="0; url=/next">
            </head><body>hi</body></html>"#;
        let (_page, refresh) =
            render_html_body(html, "https://example.com/a".to_string(), 80).expect("renders");
        assert_eq!(refresh.as_deref(), Some("/next"), "should find the refresh");

        // A document with no refresh reports none -- and Content-Type, which
        // is also an http-equiv, must not be mistaken for one.
        let plain = br#"<html><head>
            <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
            </head><body>hi</body></html>"#;
        let (_p2, none) =
            render_html_body(plain, "https://example.com/b".to_string(), 80).expect("renders");
        assert_eq!(none, None, "Content-Type is not a refresh");
    }

    /// A form sends the button you pressed, not every button on it.
    ///
    /// This is the shape of Google's home page, and it was a real defect:
    /// `btnG` (Search) and `btnI` (I'm Feeling Lucky) are both named submit
    /// buttons, we sent both, and `btnI` means "skip the results, jump to the
    /// first hit".  Google answered 302 to its `/url?q=...` interstitial, which
    /// is where a search appeared to get stuck.  Measured: with `btnI` the
    /// reply is 302, without it 200.
    ///
    /// The first one is kept because that is the form's DEFAULT button -- what
    /// a browser activates on Enter in a text field -- and it is the same one
    /// `submit_label` names, so the button shown and the button sent agree.
    #[test]
    fn test_form_submits_only_the_first_submit_button() {
        let html = br#"<html><body><form action="/search">
            <input type="hidden" name="hl" value="en">
            <input name="q" value="">
            <input type="submit" name="btnG" value="Google Search">
            <input type="submit" name="btnI" value="I&#39;m Feeling Lucky">
        </form></body></html>"#;
        let (page, _refresh) = render_html_body(html, "https://example.com/".to_string(), 80)
            .expect("renders");
        let form = page.forms.first().expect("one form");

        let names: Vec<&str> = form
            .fields
            .iter()
            .map(|f| match f {
                FormField::Text { name, .. }
                | FormField::Hidden { name, .. }
                | FormField::TextArea { name, .. }
                | FormField::Select { name, .. }
                | FormField::Checkbox { name, .. }
                | FormField::Radio { name, .. } => name.as_str(),
            })
            .collect();

        assert!(names.contains(&"hl"), "ordinary hidden fields must survive: {names:?}");
        assert!(names.contains(&"q"), "the text field must survive: {names:?}");
        assert!(
            names.contains(&"btnG"),
            "the form's default (first) submit button must be sent: {names:?}",
        );
        assert!(
            !names.contains(&"btnI"),
            "a second submit button must NOT be sent -- sending btnI is what turned \
             a search into an I'm Feeling Lucky redirect: {names:?}",
        );
        // And the button named on screen is the one actually sent.
        assert_eq!(form.label, "Google Search", "label should name the sent button");
    }

    /// Collect every field name on the first form of a rendered document.
    fn form_field_names(html: &[u8]) -> (Vec<String>, String) {
        let (page, _refresh) = render_html_body(html, "https://example.com/".to_string(), 80)
            .expect("renders");
        let form = page.forms.first().expect("one form");
        let names = form
            .fields
            .iter()
            .map(|f| match f {
                FormField::Text { name, .. }
                | FormField::Hidden { name, .. }
                | FormField::TextArea { name, .. }
                | FormField::Select { name, .. }
                | FormField::Checkbox { name, .. }
                | FormField::Radio { name, .. } => name.clone(),
            })
            .collect();
        (names, form.label.clone())
    }

    /// **The button shown and the button sent must be the same control.**
    ///
    /// They used to be two separate decisions -- the label taken from the
    /// first submit with a non-empty *value*, the posted name from the first
    /// with a non-empty *name* -- which agree on every ordinary form and
    /// diverge as soon as the default button is unnamed.  Then the screen says
    /// "Go" and the server is told `btnI`, which is exactly the swap the
    /// Google fix above was about, arriving by a different route.
    ///
    /// An unnamed default button sends no button field at all, which is what a
    /// browser does: a control with no name is not a successful control.
    #[test]
    fn test_an_unnamed_default_button_is_not_replaced_by_a_later_named_one() {
        let html = br#"<html><body><form action="/s">
            <input name="q" value="">
            <input type="submit" value="Go">
            <input type="submit" name="btnI" value="Lucky">
        </form></body></html>"#;
        let (names, label) = form_field_names(html);

        assert_eq!(label, "Go", "the first submit control names the UI");
        assert!(
            !names.iter().any(|n| n == "btnI"),
            "a later submit button must not be posted under the first one's label: {names:?}",
        );
        assert!(names.iter().any(|n| n == "q"), "the text field must survive: {names:?}");
    }

    /// **A downgrade reason must not outlive its cleartext run.**
    ///
    /// It is threaded across `<meta refresh>` hops so a site fetched over
    /// cleartext that then refreshes still warns the reader. Carried
    /// unconditionally, though, it mislabels a later page: `https://a` fails
    /// TLS → `http://a` → refresh to a working `https://b` → refresh to an
    /// ordinary `http://c`, and `c` is announced as a TLS failure though it
    /// was never tried over TLS. Reaching HTTPS ends the run.
    #[test]
    fn test_a_downgrade_reason_does_not_outlive_the_cleartext_run() {
        let tls = Some(DowngradeReason::TlsFailed);

        // Still cleartext: the reason describes this page, so it is kept.
        assert_eq!(carry_downgrade("http://c/", tls), tls, "http keeps the reason");

        // The run ended at an HTTPS hop: dropped, and stays dropped for
        // whatever that page refreshes to.
        assert_eq!(carry_downgrade("https://b/", tls), None, "https ends the run");
        assert_eq!(
            carry_downgrade("http://c/", carry_downgrade("https://b/", tls)),
            None,
            "a page reached via a working HTTPS hop is not a TLS failure",
        );

        // Nothing carried is still nothing, either way.
        assert_eq!(carry_downgrade("http://c/", None), None);
        assert_eq!(carry_downgrade("https://b/", None), None);
    }

    /// **The HTML `type` attribute is case-insensitive.** `<button
    /// type="Submit">` was not recognised as a submit control, so it did not
    /// claim the form and a later `<input type=submit>` took both the label and
    /// the posted name -- reintroducing the disagreement the claim exists to
    /// close.  `<input>` was already lower-cased; `<button>` was not.
    #[test]
    fn test_a_submit_type_is_matched_whatever_its_case() {
        for ty in ["Submit", "SUBMIT", "submit"] {
            let html = format!(
                r#"<html><body><form action="/s">
                <input name="q" value="">
                <button type="{ty}" name="go" value="1">Search</button>
                <input type="submit" name="btnI" value="Lucky">
            </form></body></html>"#
            );
            let (names, label) = form_field_names(html.as_bytes());
            assert_eq!(label, "Search", "type={ty}: the button must name the UI");
            assert!(
                !names.iter().any(|n| n == "btnI"),
                "type={ty}: a later submit must not be posted under its label: {names:?}",
            );
        }

        // `type=button` is *not* a submit control and must not claim anything.
        let html = br#"<html><body><form action="/s">
            <input name="q" value="">
            <button type="button" name="nope">Click</button>
            <input type="submit" name="btnG" value="Search">
        </form></body></html>"#;
        let (names, label) = form_field_names(html);
        assert_eq!(label, "Search", "a non-submit button must not name the form");
        assert!(names.iter().any(|n| n == "btnG"), "the real submit is sent: {names:?}");
    }

    /// A `<button type=submit>` is a submit control, so it claims the form the
    /// same way -- otherwise a leading `<button>` names the screen while a
    /// later `<input type=submit>` is what gets posted.  A named one is
    /// successful and is sent.
    #[test]
    fn test_a_leading_button_element_claims_the_form() {
        let named = br#"<html><body><form action="/s">
            <input name="q" value="">
            <button type="submit" name="go" value="1">Search</button>
            <input type="submit" name="btnI" value="Lucky">
        </form></body></html>"#;
        let (names, label) = form_field_names(named);
        assert_eq!(label, "Search", "the button's text names the UI");
        assert!(names.iter().any(|n| n == "go"), "a named button is sent: {names:?}");
        assert!(
            !names.iter().any(|n| n == "btnI"),
            "and it stops a later submit being sent under its label: {names:?}",
        );

        // The same, unnamed: it still claims the form, and still posts nothing.
        let unnamed = br#"<html><body><form action="/s">
            <input name="q" value="">
            <button type="submit">Search</button>
            <input type="submit" name="btnI" value="Lucky">
        </form></body></html>"#;
        let (names, label) = form_field_names(unnamed);
        assert_eq!(label, "Search");
        assert!(
            !names.iter().any(|n| n == "btnI"),
            "an unnamed default button posts nothing, it does not defer: {names:?}",
        );
    }

    #[test]
    fn test_box_drawing_folds_to_ascii() {
        assert_eq!(fold_terminal_safe("─│┼┴┬"), "-|+++");
        // Heavy and double variants land in the same three buckets.
        assert_eq!(fold_terminal_safe("━┃═║"), "-|-|");
        // Anything else in the block is a corner or junction: '+'.
        assert_eq!(fold_terminal_safe("┌┐└┘├┤╔╗"), "++++++++");
        // The real shape of a rendered table row survives as a table row.
        assert_eq!(fold_terminal_safe("│Bible   │Verse"), "|Bible   |Verse");
    }

    #[test]
    fn test_block_elements_and_typography_fold() {
        assert_eq!(fold_terminal_safe("█▄▀"), "###");
        assert_eq!(fold_terminal_safe("\u{2018}a\u{2019} \u{201C}b\u{201D}"), "'a' \"b\"");
        assert_eq!(fold_terminal_safe("en\u{2013}dash em\u{2014}dash"), "en-dash em-dash");
        assert_eq!(fold_terminal_safe("wait\u{2026}"), "wait...");
        assert_eq!(fold_terminal_safe("a\u{00A0}b"), "a b");
        assert_eq!(fold_terminal_safe("\u{2022} item"), "* item");
        // A soft hyphen is an invisible break hint — dropped, not turned into
        // a visible '-' that was never in the text.
        assert_eq!(fold_terminal_safe("soft\u{00AD}hyphen"), "softhyphen");
    }

    /// The non-regression half: this fold is narrow on purpose.
    ///
    /// Accented Latin and non-Latin scripts are left alone, because a modern
    /// terminal over SSH renders them and replacing them with `?` would swap
    /// one kind of wrong output for another.  Plain ASCII must be untouched,
    /// and the fold must be idempotent — `WebPage::sanitize` documents itself
    /// as idempotent and is called on several paths.
    #[test]
    fn test_fold_leaves_everything_else_alone_and_is_idempotent() {
        let ascii = "Plain ASCII: 0-9 a-z A-Z !@#$%^&*()_+[]{};'\\:\"|,./<>? \t";
        assert_eq!(fold_terminal_safe(ascii), ascii);
        for s in ["café", "naïve", "Grüße", "日本語", "Ω≈ç√"] {
            assert_eq!(fold_terminal_safe(s), s, "{s} should pass through untouched");
        }
        let mixed = "─ café \u{201C}x\u{201D} 日本 █";
        let once = fold_terminal_safe(mixed);
        assert_eq!(fold_terminal_safe(&once), once, "fold must be idempotent");
        assert_eq!(fold_terminal_safe(""), "");
    }

    /// Link markers are C0 sentinels the telnet consumer parses; folding runs
    /// on the segments *between* them and must not disturb them.
    #[test]
    fn test_fold_preserves_link_markers_around_folded_text() {
        let line = "see \u{02}7\u{03} and ─table─ \u{02}8\u{03}";
        let out = sanitize_line_keep_markers(line);
        assert!(out.contains('\u{02}') && out.contains('\u{03}'), "markers lost: {out:?}");
        assert!(out.contains("-table-"), "box drawing not folded: {out:?}");
        assert!(!out.contains('─'), "box drawing survived: {out:?}");
        // The numbers between the sentinels are what the consumer reads.
        assert!(out.contains("\u{02}7\u{03}") && out.contains("\u{02}8\u{03}"), "{out:?}");
    }

    /// The trap: `page.url` is stored as `web_url` and used as the base for
    /// resolving relative links, so it must NOT be folded even though it is
    /// also displayed.  Form field values are submitted back to the server and
    /// are likewise left alone.
    #[test]
    fn test_sanitize_does_not_fold_the_url_or_form_values() {
        let mut page = WebPage {
            title: Some("─title".to_string()),
            lines: vec!["─line".to_string()],
            links: vec![],
            forms: vec![],
            url: "https://ex.com/caf\u{e9}/\u{2014}path".to_string(),
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        page.sanitize();
        assert_eq!(page.lines[0], "-line", "lines should fold");
        assert_eq!(page.title.as_deref(), Some("-title"), "title should fold");
        assert_eq!(
            page.url, "https://ex.com/caf\u{e9}/\u{2014}path",
            "folding the URL would break relative-link resolution",
        );
    }

    #[test]
    fn test_sanitize_strips_terminal_escapes_from_lines_and_title() {
        // A remote page must not smuggle ANSI/CSI escapes to the terminal:
        // WebPage::sanitize reuses aichat's filter on the title and lines.
        let mut page = WebPage {
            title: Some("evil\x1b[2Jtitle".to_string()),
            lines: vec![
                "before\x1b[31mred\x1b[0m".to_string(),
                "bell\x07 and null\0".to_string(),
                "\u{9b}C1-CSI".to_string(),
            ],
            links: Vec::new(),
            url: "http://example.com/".to_string(),
            forms: Vec::new(),
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        page.sanitize();
        assert_eq!(page.title.as_deref(), Some("evil[2Jtitle"));
        assert_eq!(page.lines[0], "before[31mred[0m");
        assert_eq!(page.lines[1], "bell and null");
        assert_eq!(page.lines[2], "C1-CSI");
        // No raw control bytes survive (tab is the only allowed C0).
        for line in &page.lines {
            assert!(!line.bytes().any(|b| b < 0x20 && b != b'\t'));
        }
    }

    #[test]
    fn test_sanitize_preserves_link_marker_sentinels() {
        // The \x02N\x03 sentinels are C0 bytes the raw filter would strip,
        // but they carry the link numbering the telnet consumer parses, so
        // sanitize must keep them while still cleaning the text around them.
        let mut page = WebPage {
            title: None,
            lines: vec!["Click here\x02\x1b[5m3\x03 now\x07".to_string()],
            links: vec!["http://example.com/x".to_string()],
            url: "http://example.com/".to_string(),
            forms: Vec::new(),
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        page.sanitize();
        // Sentinels intact; the escape inside and the bell outside are gone.
        assert_eq!(page.lines[0], "Click here\x02[5m3\x03 now");
    }

    #[test]
    fn test_sanitize_is_idempotent() {
        let mut page = WebPage {
            title: Some("t\x1b[Jt".to_string()),
            lines: vec!["a\x02\x1b1\x03b\x07".to_string()],
            links: Vec::new(),
            url: "http://example.com/".to_string(),
            forms: Vec::new(),
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        page.sanitize();
        let title_once = page.title.clone();
        let lines_once = page.lines.clone();
        page.sanitize();
        assert_eq!(page.title, title_once);
        assert_eq!(page.lines, lines_once);
    }

    #[test]
    fn test_sanitize_covers_url_and_form_display_text() {
        // M-8: form/field labels and Select option text are rendered by the
        // telnet form UI, and the page URL by the status line — all must be
        // sanitized.  A field `value` is submitted verbatim, so it must NOT be
        // mutated here (it is sanitized at display time instead).
        let mut page = WebPage {
            title: None,
            lines: Vec::new(),
            links: Vec::new(),
            url: "gopher://h/1sel\x1b[2J".to_string(),
            forms: vec![WebForm {
                action: "/go".to_string(),
                method: "post".to_string(),
                label: "Login\x1b[31m form".to_string(),
                fields: vec![
                    FormField::Text {
                        name: "u".to_string(),
                        value: "keep\x1b[5mthis".to_string(),
                        label: "User\x07name".to_string(),
                        input_type: "text".to_string(),
                    },
                    FormField::Select {
                        name: "c".to_string(),
                        options: vec![("us".to_string(), "United\x1b[0m States".to_string())],
                        selected: 0,
                        label: "Country\u{9b}".to_string(),
                    },
                ],
            }],
            fallback_sites: Vec::new(),
            alternates: Vec::new(),
        };
        page.sanitize();
        assert_eq!(page.url, "gopher://h/1sel[2J");
        assert_eq!(page.forms[0].label, "Login[31m form");
        match &page.forms[0].fields[0] {
            FormField::Text { label, value, .. } => {
                assert_eq!(label, "Username"); // display label cleaned
                assert_eq!(value, "keep\x1b[5mthis"); // submitted value untouched
            }
            _ => panic!("expected Text field"),
        }
        match &page.forms[0].fields[1] {
            FormField::Select { label, options, .. } => {
                assert_eq!(label, "Country");
                assert_eq!(options[0].1, "United[0m States"); // display text cleaned
                assert_eq!(options[0].0, "us"); // submitted value untouched
            }
            _ => panic!("expected Select field"),
        }
    }

    #[test]
    fn test_moderately_nested_html_renders() {
        // A genuinely deep but under-MAX_DOM_DEPTH page must render normally —
        // this exercises the recursive extractors well past the old 256 cap
        // yet below the current one, confirming the guard doesn't false-reject.
        let depth = 400usize;
        let mut body = String::with_capacity(depth * 11);
        for _ in 0..depth { body.push_str("<div>"); }
        body.push_str("hello world");
        for _ in 0..depth { body.push_str("</div>"); }
        let (page, _refresh) = render_html_body(body.as_bytes(), "http://x/".to_string(), 73)
            .expect("moderately-nested page should render");
        assert!(
            page.lines.iter().any(|l| l.contains("hello world")),
            "rendered text should contain the body content"
        );
    }

    /// A web page cannot drive the reader's terminal.
    ///
    /// Page text is third-party data printed onto a real terminal — often a
    /// C64 — so an `ESC` reaching it is a cursor move, a screen clear, or on
    /// some terminals worse. We are protected today by html2text, which drops
    /// C0 controls while rendering, so the escape arrives as visible text.
    ///
    /// That is a dependency's behaviour, not ours, which is exactly why it is
    /// pinned here: it holds for 0.14.x, and the notes on this crate already
    /// record one other behaviour that has to be re-checked when it is bumped
    /// (`Node::Drop` staying iterative). If a future html2text passes controls
    /// through, this fails and the answer is our own filter —
    /// `aichat::sanitize_for_terminal` is the one the AI-chat and weather
    /// paths use.
    #[test]
    fn test_page_text_cannot_carry_escapes_to_the_terminal() {
        let html = b"<html><body><p>hello \x1b[2J\x1b[31mred\x1b]0;title\x07 \x7f done</p></body></html>";
        let (page, _refresh) = render_html_body(html, "http://example.invalid/".into(), 80)
            .expect("a small page must render");
        let text = page.lines.join("\n");
        for (name, ch) in [("ESC", '\u{1b}'), ("BEL", '\u{7}'), ("DEL", '\u{7f}')] {
            assert!(
                !text.contains(ch),
                "{name} survived into rendered page text: {text:?}"
            );
        }
        // The readable remains of the sequence are still there — this is a
        // filter somewhere upstream, not a rejection of the page.
        assert!(text.contains("hello"), "page body lost: {text:?}");
        assert!(text.contains("red"), "page body lost: {text:?}");
    }

    #[test]
    fn test_deeply_nested_html_rejected_without_stack_overflow() {
        // ~20k nested <div>s parses into a tree far deeper than MAX_DOM_DEPTH
        // and far past the point where our recursive extractors overflow the
        // (~2 MB) thread stack.  Rendering must instead return a clean Err.
        // Reaching the assert proves (a) the depth guard rejects before any
        // recursive walk, and (b) dropping the rejected 20k-deep tree at scope
        // end does NOT overflow — i.e. html2text's RcDom Drop is iterative; a
        // future regression to a recursive Drop would SIGABRT-fail this test.
        // (Depth kept at 20k, not higher, because html5ever's nested-element
        // parse cost grows ~quadratically with depth.)
        let depth = 20_000usize;
        let mut body = String::with_capacity(depth * 6);
        for _ in 0..depth { body.push_str("<div>"); }
        body.push_str("boom");
        for _ in 0..depth { body.push_str("</div>"); }
        match render_html_body(body.as_bytes(), "http://x/".to_string(), 73) {
            Err(e) => assert!(
                e.contains("deeply nested"),
                "rejection should explain the reason, got: {e}"
            ),
            Ok(_) => panic!("deeply-nested page must be rejected"),
        }
    }

    #[test]
    fn test_is_internal_ip_classification() {
        use std::net::IpAddr;
        // Internal / loopback / link-local (incl. cloud metadata) / ULA /
        // CGNAT — the browser must never reach these.
        for s in [
            "127.0.0.1", "10.1.2.3", "172.16.5.5", "192.168.1.1",
            "169.254.169.254", "0.0.0.0", "100.64.0.1", "::1", "fc00::1",
            "fe80::1",
            // NAT64 and 6to4 carrying a loopback / private / metadata v4.
            "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:c0a8:101::1",
            "2002:7f00:1::",
        ] {
            assert!(
                is_internal_ip(s.parse::<IpAddr>().unwrap()),
                "{} should be classified internal",
                s
            );
        }
        // Public addresses — must be allowed.
        for s in [
            "8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111",
            // The same prefixes carrying a public v4 stay reachable.
            "64:ff9b::808:808", "2002:808:808::1",
        ] {
            assert!(
                !is_internal_ip(s.parse::<IpAddr>().unwrap()),
                "{} should be classified public",
                s
            );
        }
    }

    #[test]
    fn test_host_literal_is_internal_handles_bracketed_ipv6() {
        // url::Url::host_str() hands IPv6 literals back bracketed; the guard
        // must classify them, not punt them to the resolver path (which
        // can't resolve a bracketed string and would let them through).
        // Regression for the SSRF bypass over the whole IPv6 space.
        for s in ["[::1]", "[::ffff:127.0.0.1]", "[fe80::1]", "[fc00::1]"] {
            assert_eq!(host_literal_is_internal(s), Some(true), "{} must block", s);
        }
        // Bare (un-bracketed) literals still classify correctly.
        assert_eq!(host_literal_is_internal("::1"), Some(true));
        assert_eq!(host_literal_is_internal("127.0.0.1"), Some(true));
        // Public literals (bracketed or not) are allowed through.
        assert_eq!(host_literal_is_internal("8.8.8.8"), Some(false));
        assert_eq!(
            host_literal_is_internal("[2606:4700:4700::1111]"),
            Some(false)
        );
        // DNS names are not literals — they need resolution.
        assert_eq!(host_literal_is_internal("example.com"), None);
    }

    #[test]
    fn test_normalize_url_adds_https() {
        assert_eq!(normalize_url("example.com"), "https://example.com");
        assert_eq!(normalize_url("http://example.com"), "http://example.com");
        assert_eq!(normalize_url("https://example.com"), "https://example.com");
    }

    #[test]
    fn test_normalize_url_trims_whitespace() {
        assert_eq!(normalize_url("  example.com  "), "https://example.com");
    }

    #[test]
    fn test_resolve_url_absolute() {
        assert_eq!(
            resolve_url("https://example.com/page", "https://other.com/foo"),
            "https://other.com/foo"
        );
    }

    #[test]
    fn test_resolve_url_relative() {
        assert_eq!(
            resolve_url("https://example.com/dir/page", "other.html"),
            "https://example.com/dir/other.html"
        );
    }

    #[test]
    fn test_resolve_url_absolute_path() {
        assert_eq!(
            resolve_url("https://example.com/dir/page", "/foo/bar"),
            "https://example.com/foo/bar"
        );
    }

    /// Helper: parse HTML and extract title via DOM.
    fn title_from_html(html: &[u8]) -> Option<String> {
        let cfg = config::rich();
        let dom = cfg.parse_html(html).unwrap();
        extract_title_from_dom(&dom)
    }

    #[test]
    fn test_extract_title() {
        let html = b"<html><head><title>Hello World</title></head><body></body></html>";
        assert_eq!(title_from_html(html), Some("Hello World".to_string()));
    }

    #[test]
    fn test_extract_title_none() {
        let html = b"<html><body>No title here</body></html>";
        assert_eq!(title_from_html(html), None);
    }

    #[test]
    fn test_extract_title_empty() {
        let html = b"<html><head><title>  </title></head></html>";
        assert_eq!(title_from_html(html), None);
    }

    /// **Text that spans lines is kept.**  A text node used to be read from
    /// the subtree's debug dump line by line, which writes it verbatim, so
    /// all after its first newline was lost: a pretty-printed title, label,
    /// button or option came out empty, and a textarea default kept one line
    /// (and that was what got submitted).
    #[test]
    fn test_text_spanning_lines_is_kept() {
        let html = b"<html><head><title>\n  My\n  Site\n</title></head><body>\
            <form><label for=\"c\">\n  Colour\n</label>\
            <select id=\"c\" name=\"c\"><option>\n  Blue\n</option></select>\
            <textarea name=\"t\">\nline one\nline two\n</textarea>\
            <button type=\"submit\">\n  Send\n</button></form></body></html>";
        assert_eq!(title_from_html(html).as_deref(), Some("My Site"));
        let dom = config::rich().parse_html(&html[..]).unwrap();
        let forms = extract_forms_from_dom(&dom);
        assert_eq!(forms.len(), 1);
        let f = &forms[0];
        let (label, options) = f.fields.iter().find_map(|x| match x {
            FormField::Select { label, options, .. } => Some((label.clone(), options.clone())),
            _ => None,
        }).expect("the select");
        assert_eq!(label, "Colour");
        assert_eq!(options, vec![("Blue".to_string(), "Blue".to_string())]);
        // An option's text as its value: ASCII whitespace collapsed, a
        // no-break space kept, and no display cap.
        let long = "w".repeat(250);
        let page = format!("<form><select name=s><option>10&nbsp;kg</option><option>{long}</option></select></form>");
        let dom = config::rich().parse_html(page.as_bytes()).unwrap();
        let opts = extract_forms_from_dom(&dom)[0].fields.iter().find_map(|x| match x {
            FormField::Select { options, .. } => Some(options.clone()),
            _ => None,
        }).unwrap();
        assert_eq!(opts[0].0, "10\u{a0}kg");
        assert_eq!(opts[1].0, long);
        let ta = f.fields.iter().find_map(|x| match x {
            FormField::TextArea { value, .. } => Some(value.clone()),
            _ => None,
        }).expect("the textarea");
        assert_eq!(ta, "line one\nline two\n");
        // A blank first line is the author's: only the parser's newline goes.
        let dom = config::rich().parse_html(&b"<form><textarea name=t>\n\nsecond</textarea></form>"[..]).unwrap();
        let ta = extract_forms_from_dom(&dom)[0].fields.iter().find_map(|x| match x {
            FormField::TextArea { value, .. } => Some(value.clone()),
            _ => None,
        });
        assert_eq!(ta.as_deref(), Some("\nsecond"));
        assert_eq!(f.label, "Send");
    }

    /// **A label around a deep, long subtree costs no more than its text.**
    /// The dump it was read from indents every line by its depth, so ~400
    /// nested elements over ~100k lines built tens of MB per label, and
    /// html5ever nests unclosed labels, multiplying it.  Now the walk stops
    /// at the cap.
    #[test]
    fn test_a_label_around_a_deep_long_subtree_is_bounded() {
        let mut html = String::from("<html><body><form>");
        for _ in 0..4 {
            html.push_str("<label for=\"q\">");
        }
        html.push_str(&"<div>".repeat(400));
        html.push_str(&"x<br>".repeat(100_000));
        html.push_str("<input id=\"q\" name=\"q\"></form></body></html>");
        let dom = config::rich().parse_html(html.as_bytes()).unwrap();
        let start = std::time::Instant::now();
        let forms = extract_forms_from_dom(&dom);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "label text took {took:?}");
        let label = forms.iter().flat_map(|f| f.fields.iter()).find_map(|x| match x {
            FormField::Text { name, label, .. } if name == "q" => Some(label.clone()),
            _ => None,
        });
        let l = label.expect("the field and its label");
        assert!(l.starts_with("x x x"), "{l:?}");
        assert!(l.chars().count() <= TEXT_CONTENT_MAX, "{} chars", l.chars().count());
        assert!(get_text_content(&dom.document).chars().count() <= TEXT_CONTENT_MAX);
    }

    /// A2 canary: `get_text_content` (and the title through it) reads each
    /// text node from html2text's *debug* DOM rendering
    /// (`RcDom::node_as_dom_string`, via `text_of`) — a non-stable-API
    /// dependency.  html2text vendors `markup5ever_rcdom` as a private
    /// module and re-exports only the `Element`/`Document`/`Comment` node
    /// variants, not `Text`, so a direct text-node walk isn't possible; the
    /// debug-string parse is the only available route.  This test (together
    /// with the `test_extract_title_*` set) pins the format so a dependency
    /// bump that changes it fails loudly here instead of silently returning
    /// empty titles / form labels in production.
    #[test]
    fn test_dom_text_extraction_debug_format_canary() {
        let cfg = config::rich();
        let dom = cfg
            .parse_html(&b"<html><body><p>Canary Text Contract</p></body></html>"[..])
            .unwrap();
        let text = get_text_content(&dom.document);
        assert!(
            text.contains("Canary Text Contract"),
            "get_text_content lost its text — html2text debug-format drift? got {:?}",
            text
        );
    }

    /// F1 (behavior-preserving): the one-pass id→label map must still resolve
    /// a field's label from a matching `<label for="id">`, exactly as the old
    /// per-field subtree walk did.
    #[test]
    fn test_form_field_label_from_for_attribute() {
        let cfg = config::rich();
        let dom = cfg
            .parse_html(
                &b"<html><body><form><label for=\"q\">Search Terms</label>\
                   <input id=\"q\" name=\"query\" type=\"text\"></form></body></html>"[..],
            )
            .unwrap();
        let forms = extract_forms_from_dom(&dom);
        assert_eq!(forms.len(), 1);
        let label = forms[0].fields.iter().find_map(|f| match f {
            FormField::Text { name, label, .. } if name == "query" => Some(label.clone()),
            _ => None,
        });
        assert_eq!(label.as_deref(), Some("Search Terms"));
    }

    /// F1: a field with no matching `<label for>` (and no placeholder/aria/
    /// title) falls back to a label made from its name -- `query`, a name
    /// every search box uses, reads as "Search" (see `fallback_label`).
    #[test]
    fn test_form_field_label_falls_back_to_name() {
        let cfg = config::rich();
        let dom = cfg
            .parse_html(
                &b"<html><body><form><input id=\"q\" name=\"query\" type=\"text\"></form></body></html>"[..],
            )
            .unwrap();
        let forms = extract_forms_from_dom(&dom);
        let label = forms[0].fields.iter().find_map(|f| match f {
            FormField::Text { name, label, .. } if name == "query" => Some(label.clone()),
            _ => None,
        });
        assert_eq!(label.as_deref(), Some("Search"));
    }

    #[test]
    fn test_wrap_line_short() {
        assert_eq!(wrap_line("hello", 40), vec!["hello"]);
    }

    #[test]
    fn test_wrap_line_long() {
        let lines = wrap_line("the quick brown fox jumps over the lazy dog", 20);
        assert!(lines.len() > 1);
        for line in &lines {
            assert!(line.len() <= 20, "line too long: '{}'", line);
        }
    }

    #[test]
    fn test_wrap_line_empty() {
        assert_eq!(wrap_line("", 40), vec![""]);
    }

    #[test]
    fn test_wrap_line_multibyte() {
        let s = "caf\u{e9} caf\u{e9} caf\u{e9} caf\u{e9}";
        let lines = wrap_line(s, 10);
        assert!(!lines.is_empty());
        for line in &lines {
            assert!(line.len() <= 12, "line too long: '{}' ({} bytes)", line, line.len());
        }
    }

    // What the browser draws is measured where it is drawn: the page view
    // by `test_the_browser_page_fills_the_screen_and_no_more` and the home
    // screen by `test_the_browser_home_screen_fits`, both in `telnet/tests.rs`.
    // Four tests here measured strings written inside themselves instead.

    #[test]
    fn test_truncate_to_width_multibyte() {
        let s = "caf\u{e9} latt\u{e9}";
        let result = truncate_to_width(s, 6);
        assert!(result.chars().count() <= 6);
        assert!(result.ends_with("..."));
    }

    #[test]
    fn test_truncate_to_width_ascii() {
        assert_eq!(truncate_to_width("hello", 10), "hello");
        assert_eq!(truncate_to_width("hello world", 8), "hello...");
        assert_eq!(truncate_to_width("hi", 2), "hi");
        assert_eq!(truncate_to_width("hello", 3), "...");
    }

    #[test]
    fn test_is_tls_error_corrupt_message() {
        let e = ureq::Error::Io(std::io::Error::other(
            "received corrupt message of type InvalidContentType",
        ));
        assert!(is_tls_error(&e));
    }

    #[test]
    fn test_is_tls_error_invalid_content_type() {
        let e = ureq::Error::Io(std::io::Error::other("InvalidContentType"));
        assert!(is_tls_error(&e));
    }

    #[test]
    fn test_is_tls_error_not_tls() {
        let e = ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        assert!(!is_tls_error(&e));
    }

    #[test]
    fn test_is_tls_error_not_certificate() {
        let e = ureq::Error::Io(std::io::Error::other("certificate verify failed"));
        assert!(!is_tls_error(&e));
    }

    #[test]
    fn test_is_tls_error_timeout() {
        let e = ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ));
        assert!(!is_tls_error(&e));
    }

    #[test]
    fn test_constants_sanity() {
        const _: () = assert!(MAX_BODY_SIZE > 0);
        const _: () = assert!(MAX_BODY_SIZE <= 10 * 1024 * 1024, "body limit should be reasonable");
        const _: () = assert!(MAX_RENDERED_LINES > 0);
        const _: () = assert!(HTTP_TIMEOUT_SECS > 0);
        const _: () = assert!(HTTP_TIMEOUT_SECS <= 60, "timeout should not be excessive");
    }

    #[test]
    fn test_extract_title_with_attributes() {
        let html = b"<html><head><title lang=\"en\">Attributed</title></head></html>";
        assert_eq!(title_from_html(html), Some("Attributed".to_string()));
    }

    #[test]
    fn test_extract_title_mixed_case_tag() {
        let html = b"<html><head><TITLE>Upper</TITLE></head></html>";
        assert_eq!(title_from_html(html), Some("Upper".to_string()));
    }

    #[test]
    fn test_extract_title_whitespace_trimmed() {
        let html = b"<title>  spaced out  </title>";
        assert_eq!(title_from_html(html), Some("spaced out".to_string()));
    }

    #[test]
    fn test_extract_title_ignores_comment() {
        let html = b"<html><head><!-- <title>Fake</title> --><title>Real</title></head></html>";
        assert_eq!(title_from_html(html), Some("Real".to_string()));
    }

    #[test]
    fn test_extract_title_ignores_script() {
        let html = b"<html><head><script>var t = '<title>Fake</title>';</script><title>Real</title></head></html>";
        assert_eq!(title_from_html(html), Some("Real".to_string()));
    }

    /// Words are a search, a dot in them or not: "rust 1.92 release notes"
    /// was made an address, and refused as unparseable (measured 2026-12-20).
    #[test]
    fn test_a_search_with_a_dot_in_it_is_a_search() {
        assert_eq!(
            normalize_url("rust 1.92 release notes"),
            "https://lite.duckduckgo.com/lite/?q=rust+1.92+release+notes"
        );
        assert_eq!(normalize_url("c64 vs. amiga"), "https://lite.duckduckgo.com/lite/?q=c64+vs.+amiga");
        // Words that start like a scheme are still words (review R6).
        assert_eq!(normalize_url("news: commodore 64 sale"), "https://lite.duckduckgo.com/lite/?q=news%3A+commodore+64+sale");
        assert_eq!(normalize_url("Data: recovery for 1541 disks"), "https://lite.duckduckgo.com/lite/?q=Data%3A+recovery+for+1541+disks");
        assert_eq!(normalize_url("ftp:// tutorial"), "https://lite.duckduckgo.com/lite/?q=ftp%3A%2F%2F+tutorial");
        assert_eq!(normalize_url("  telnetbible.com  "), "https://telnetbible.com");
        assert_eq!(normalize_url("example.com/page?q=1.5"), "https://example.com/page?q=1.5");
    }

    /// An address the browser cannot open is named, not turned into another:
    /// `ftp://h.x` was `https://ftp://h.x`, a host called `ftp`.  A host and
    /// port is not a scheme.
    #[test]
    fn test_an_address_the_browser_cannot_open_is_named() {
        for (typed, scheme) in [
            ("ftp://ftp.example.com", "ftp://"),
            ("telnet://telnetbible.com", "telnet://"),
            ("Gemini://gem.sdf.org", "gemini://"),
            ("mailto:someone@example.com", "mailto:"),
            (" file:///etc/passwd", "file://"),
            ("telnet:bbs.example.org", "telnet:"),
        ] {
            assert_eq!(unsupported_scheme(typed).as_deref(), Some(scheme), "{typed}");
            assert_eq!(normalize_url(typed), typed.trim(), "{typed} is kept as typed");
        }
        for typed in [
            "example.com:8080",
            "localhost:8080/x",
            "http://example.com",
            "HTTPS://example.com",
            "gopher://gopher.floodgap.com",
            "news at 10:30",
            "rust 1.92",
            "1.2.3.4:80",
        ] {
            assert_eq!(unsupported_scheme(typed), None, "{typed}");
        }
        assert_eq!(normalize_url("example.com:8080"), "https://example.com:8080");
        // A page's link may hold a space and is still named (review R7): only
        // typed words are a search, and `normalize_url` decides that.
        assert_eq!(unsupported_scheme("mailto:Ricky Bryce <r@x.example>").as_deref(), Some("mailto:"));
        assert_eq!(unsupported_scheme("telnets://bbs.example.org:992").as_deref(), Some("telnets://"));
    }

    /// A typed telnet address is a host, a port (23 by default) and a name to
    /// log in as -- never a password, which stays out of every field.
    #[test]
    fn test_a_typed_telnet_address_is_a_host_port_and_login() {
        let t = |s: &str| typed_telnet(s);
        assert_eq!(t("telnet://telnetbible.com"), Some(("telnetbible.com".into(), 23, "".into())));
        assert_eq!(t(" TELNET://bbs.example.org:6400/ "), Some(("bbs.example.org".into(), 6400, "".into())));
        assert_eq!(t("telnet://guest:secret@h.example:2323"), Some(("h.example".into(), 2323, "guest".into())));
        assert_eq!(t("telnet://sys%20op@h.example"), Some(("h.example".into(), 23, "sys op".into())));
        assert_eq!(t("telnet://[2001:db8::1]:23"), Some(("2001:db8::1".into(), 23, "".into())));
        // The port after a space, as BBS lists write it.
        assert_eq!(t("telnet://bbs.example.org 6400"), Some(("bbs.example.org".into(), 6400, "".into())));
        assert_eq!(t(" telnet://guest@bbs.example.org/  6400 "), Some(("bbs.example.org".into(), 6400, "guest".into())));
        assert_eq!(t("telnet://[2001:db8::1] 2323"), Some(("2001:db8::1".into(), 2323, "".into())));
        // Telnet's own port, written out, and with zeros in front.
        assert_eq!(t("telnet://bbs.example.org 23"), Some(("bbs.example.org".into(), 23, "".into())));
        assert_eq!(t("telnet://bbs.example.org 0023"), Some(("bbs.example.org".into(), 23, "".into())));
        assert_eq!(normalize_url("telnet://bbs.example.org 6400"), "telnet://bbs.example.org 6400");
        for not in ["telnet://bbs.example.org six", "telnet://bbs.example.org 6400 x", "telnet://bbs.example.org:23 6400",
                    "telnet://bbs.example.org 99999", "telnet://bbs.example.org 0", "telnet://bbs.example.org -1",
                    // A number after a path is not the port (review R8) ...
                    "telnet://bbs.example.org/x 6400", "telnet://bbs.example.org?x 6400", "telnet://bbs.example.org#x 6400",
                    // ... and only a number joins: this would be a login at another host.
                    "telnet://bbs.example.org @evil.example"] {
            assert_eq!(t(not), None, "{not}");
        }
        assert!(normalize_url("telnet://bbs.example.org six").starts_with("https://lite.duckduckgo.com/"));
        for not in ["telnet://", "telnet:h.example", "telnet://h.example:0", "telnet://guest@", "http://h.example", "ftp://h.example", "telnetbible.com"] {
            assert_eq!(t(not), None, "{not}");
        }
        let all = format!("{:?}", t("telnet://guest:secret@h.example"));
        assert!(!all.contains("secret"), "{all}");
    }

    /// Text-browser sites let a browser in by name (text.npr.org: Lynx yes,
    /// the old agent 403), and the version is the program's own.
    #[test]
    fn test_the_browser_names_itself_a_text_browser_of_this_version() {
        assert!(USER_AGENT.contains("compatible; Lynx"), "{USER_AGENT}");
        assert!(USER_AGENT.starts_with(&format!("EthernetGateway/{} ", env!("CARGO_PKG_VERSION"))), "{USER_AGENT}");
        let src = include_str!("webbrowser.rs").replace("\r\n", "\n");
        let sent = src.matches(".header(\"User-Agent\", USER_AGENT)").count();
        let literal = src.matches(".header(\"User-Agent\", \"").count();
        assert_eq!((sent, literal), (2, 0), "every request sends USER_AGENT");
    }

    #[test]
    fn test_normalize_url_search_no_dots() {
        let result = normalize_url("rust programming");
        assert!(result.starts_with("https://lite.duckduckgo.com/lite/?q="));
        assert!(result.contains("rust+programming"));
    }

    #[test]
    fn test_normalize_url_search_single_word() {
        let result = normalize_url("wikipedia");
        assert!(result.starts_with("https://lite.duckduckgo.com/lite/?q="));
    }

    #[test]
    fn test_normalize_url_with_dot_is_url() {
        assert_eq!(normalize_url("example.com"), "https://example.com");
    }

    #[test]
    fn test_normalize_url_empty() {
        // Empty input has no dots, treated as a search query
        let result = normalize_url("");
        assert!(result.starts_with("https://lite.duckduckgo.com/lite/?q="));
    }

    #[test]
    fn test_normalize_url_preserves_path() {
        assert_eq!(normalize_url("example.com/page?q=1"), "https://example.com/page?q=1");
    }

    #[test]
    fn test_resolve_url_unwraps_ddg_redirect() {
        // DuckDuckGo Lite result links go through //duckduckgo.com/l/?uddg=<encoded_url>
        let base = "https://lite.duckduckgo.com/lite/?q=test";
        let relative = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpage&rut=abc123";
        assert_eq!(resolve_url(base, relative), "https://example.com/page");
    }

    #[test]
    fn test_resolve_url_unwraps_ddg_absolute() {
        let base = "https://lite.duckduckgo.com/lite/?q=test";
        let absolute = "https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org&rut=xyz";
        assert_eq!(resolve_url(base, absolute), "https://rust-lang.org");
    }

    #[test]
    fn test_resolve_url_no_unwrap_for_non_ddg() {
        // Regular redirect-style URLs should not be unwrapped
        let base = "https://example.com";
        let relative = "/redirect?url=https%3A%2F%2Fother.com";
        let result = resolve_url(base, relative);
        assert!(result.contains("redirect?url="), "should not unwrap non-DDG redirects");
    }

    #[test]
    fn test_unwrap_ddg_redirect_direct() {
        assert_eq!(
            unwrap_ddg_redirect("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com&rut=abc"),
            "https://example.com"
        );
        // Non-DDG URL passes through
        assert_eq!(
            unwrap_ddg_redirect("https://example.com/page"),
            "https://example.com/page"
        );
        // DDG URL without uddg param passes through
        assert_eq!(
            unwrap_ddg_redirect("https://duckduckgo.com/l/?other=value"),
            "https://duckduckgo.com/l/?other=value"
        );
    }

    #[test]
    fn test_resolve_url_fragment_only() {
        let result = resolve_url("https://example.com/page", "#section");
        assert!(result.contains("example.com"), "fragment should resolve against base");
    }

    #[test]
    fn test_resolve_url_empty_relative() {
        let result = resolve_url("https://example.com/page", "");
        assert!(result.contains("example.com"));
    }

    #[test]
    fn test_visible_field_index_skips_hidden() {
        let fields = vec![
            FormField::Hidden { name: "h".into(), value: "1".into() },
            FormField::Text { name: "q".into(), value: "".into(), label: "Query".into(), input_type: "text".into() },
            FormField::Hidden { name: "h2".into(), value: "2".into() },
            FormField::Text { name: "n".into(), value: "".into(), label: "Name".into(), input_type: "text".into() },
        ];
        assert_eq!(visible_field_index(&fields, 1), Some(1));
        assert_eq!(visible_field_index(&fields, 2), Some(3));
        assert_eq!(visible_field_index(&fields, 3), None);
    }

    // ─── Bookmarks ──────────────────────────────────────────

    #[test]
    fn test_bookmarks() {
        let _marks = BookmarksForTest::new();
        let file = bookmarks_file();

        // Round trip
        assert!(load_bookmarks().is_empty());
        assert_eq!(add_bookmark("https://example.com", "Example"), BookmarkAdd::Added);
        assert_eq!(add_bookmark("https://rust-lang.org", "Rust"), BookmarkAdd::Added);
        assert_eq!(add_bookmark("https://example.com", "Dup"), BookmarkAdd::Duplicate);

        let bm = load_bookmarks();
        assert_eq!(bm.len(), 2);
        assert_eq!(bm[0].url, "https://example.com");
        assert_eq!(bm[1].title, "Rust");

        assert!(remove_bookmark("https://example.com"));
        let bm2 = load_bookmarks();
        assert_eq!(bm2.len(), 1);
        assert_eq!(bm2[0].url, "https://rust-lang.org");
        // Already gone (another session deleted it after this list was
        // drawn): refused, and the one now in its place is kept.
        assert!(!remove_bookmark("https://example.com"));
        assert_eq!(load_bookmarks().len(), 1, "a different bookmark was deleted");

        // Title sanitization
        let _ = std::fs::remove_file(&file);
        assert_eq!(add_bookmark("https://sanitize.com", "Title\nWith\nNewlines"), BookmarkAdd::Added);
        let bm3 = load_bookmarks();
        assert_eq!(bm3.len(), 1);
        assert_eq!(bm3[0].title, "Title With Newlines");

        // A file that cannot be read as text (a hand edit in another
        // encoding) is not rewritten: read as empty, the next add replaced
        // every bookmark in it with itself.
        std::fs::write(&file, b"https://kept.test Caf\xe9\n").unwrap();
        assert_eq!(add_bookmark("https://new.test", "New"), BookmarkAdd::Failed, "an unreadable file was rewritten");
        assert!(!remove_bookmark("https://kept.test"));
        assert_eq!(std::fs::read(&file).unwrap(), b"https://kept.test Caf\xe9\n");

        // Sessions bookmarking at once: every one is kept.  Without the lock
        // each read-add-write could overwrite another's entry.
        let _ = std::fs::remove_file(&file);
        let threads: Vec<_> = (0..8)
            .map(|t| std::thread::spawn(move || {
                for i in 0..5 {
                    assert_eq!(add_bookmark(&format!("https://t{t}-{i}.test"), "x"), BookmarkAdd::Added);
                }
            }))
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(load_bookmarks().len(), 40, "a concurrent bookmark was lost");

        // Capacity test
        let _ = std::fs::remove_file(&file);
        for i in 0..MAX_BOOKMARKS {
            assert_eq!(add_bookmark(&format!("https://site{}.com", i), &format!("Site {}", i)), BookmarkAdd::Added);
        }
        assert_eq!(add_bookmark("https://overflow.com", "Overflow"), BookmarkAdd::Full);
    }

    #[test]
    fn test_bookmark_constants() {
        const _: () = assert!(MAX_BOOKMARKS >= 10);
        const _: () = assert!(MAX_BOOKMARKS <= 500);
    }

    // ─── Gopher ─────────────────────────────────────────────

    #[test]
    fn test_parse_gopher_url_basic() {
        let (host, port, item_type, selector) =
            parse_gopher_url("gopher://gopher.floodgap.com").unwrap();
        assert_eq!(host, "gopher.floodgap.com");
        assert_eq!(port, 70);
        assert_eq!(item_type, '1');
        assert_eq!(selector, b"");
    }

    #[test]
    fn test_parse_gopher_url_with_selector() {
        let (host, port, item_type, selector) =
            parse_gopher_url("gopher://gopher.floodgap.com/1/overbite").unwrap();
        assert_eq!(host, "gopher.floodgap.com");
        assert_eq!(port, 70);
        assert_eq!(item_type, '1');
        assert_eq!(selector, b"/overbite");
    }

    #[test]
    fn test_parse_gopher_url_text_file() {
        let (_, _, item_type, selector) =
            parse_gopher_url("gopher://example.com/0/docs/readme.txt").unwrap();
        assert_eq!(item_type, '0');
        assert_eq!(selector, b"/docs/readme.txt");
    }

    #[test]
    fn test_parse_gopher_url_custom_port() {
        let (host, port, _, _) =
            parse_gopher_url("gopher://example.com:7070/1/test").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 7070);
    }

    #[test]
    fn test_parse_gopher_url_rejects_port_zero() {
        // Port 0 is invalid for actual connections — fall back to the
        // default instead of attempting to dial a zero port.
        let (host, port, _, _) =
            parse_gopher_url("gopher://example.com:0/1/test").unwrap();
        assert_eq!(host, "example.com:0");
        assert_eq!(port, GOPHER_PORT);
    }

    #[test]
    fn test_parse_gopher_url_rejects_overflow_port() {
        // Port out of u16 range falls back to default.
        let (host, port, _, _) =
            parse_gopher_url("gopher://example.com:99999/1/test").unwrap();
        assert_eq!(host, "example.com:99999");
        assert_eq!(port, GOPHER_PORT);
    }

    #[test]
    fn test_parse_gopher_url_root_with_slash() {
        let (_, _, item_type, selector) =
            parse_gopher_url("gopher://example.com/").unwrap();
        assert_eq!(item_type, '1');
        assert_eq!(selector, b"");
    }

    #[test]
    fn test_build_gopher_url_default_port() {
        assert_eq!(
            build_gopher_url("example.com", 70, '1', "/test"),
            "gopher://example.com/1/test"
        );
    }

    #[test]
    fn test_build_gopher_url_custom_port() {
        assert_eq!(
            build_gopher_url("example.com", 7070, '0', "/file.txt"),
            "gopher://example.com:7070/0/file.txt"
        );
    }

    #[test]
    fn test_gopher_search_detection() {
        // A search or phone book with no words yet is asked for them.
        assert!(is_gopher_search("gopher://example.com/7/search"));
        assert!(is_gopher_search("gopher://example.com:105/2"));
        assert!(is_gopher_search("gopher://example.com/7/s%09%09+"));
        // With its words, or asked for its attributes, it is fetched.
        assert!(!is_gopher_search("gopher://example.com/7/search%09c64"));
        assert!(!is_gopher_search("gopher://example.com/7/s%09%09!"));
        assert!(!is_gopher_search("gopher://example.com/7/s%09%09+%091%0D%0A+-1%0D%0Ax%0D%0A.%0D%0A"));
        assert!(!is_gopher_search("gopher://example.com/1/dir"));
        assert!(!is_gopher_search("https://example.com?search"));
        // RFC 4266 2.1 reserves nothing in the path: `?search` is part of a
        // selector, not a mark.
        assert!(!is_gopher_search("gopher://example.com/0/x?search"));
        assert_eq!(parse_gopher_url("gopher://example.com/0/x?search").unwrap().3, b"/x?search");
    }

    /// A URL typed in Latin-1 or UTF-8: a gopher path keeps the octets as
    /// `%XX`; anything else is read as text, so the web gets UTF-8 either way.
    #[test]
    fn test_a_typed_url_keeps_what_was_typed() {
        assert_eq!(typed_url(b"gopher://h.example/0/caf\xe9"), "gopher://h.example/0/caf%E9");
        assert_eq!(typed_url(b"gopher://h.example/0/caf\xc3\xa9"), "gopher://h.example/0/caf%C3%A9");
        assert_eq!(typed_url(b" gopher://h.example:7070/1/a b"), " gopher://h.example:7070/1/a b");
        assert_eq!(typed_url(b"gopher://h.example"), "gopher://h.example");
        assert_eq!(typed_url(b"example.org/caf\xe9"), "example.org/caf\u{e9}");
        assert_eq!(typed_url(b"example.org/caf\xc3\xa9"), "example.org/caf\u{e9}");
        // A search: DuckDuckGo is asked in UTF-8 whichever was typed.
        for typed in [&b"caf\xe9"[..], &b"caf\xc3\xa9"[..]] {
            assert_eq!(normalize_url(&typed_url(typed)), "https://lite.duckduckgo.com/lite/?q=caf%C3%A9");
        }
    }

    /// A scheme is case-insensitive (RFC 3986 3.1): `GOPHER://` typed or
    /// linked is a gopher URL, not a web search.  The rest is left as is.
    #[test]
    fn test_an_upper_case_scheme_is_its_scheme() {
        assert_eq!(normalize_url("GOPHER://H.example/1/Dir"), "gopher://H.example/1/Dir");
        assert_eq!(normalize_url(" Https://example.org/A"), "https://example.org/A");
        assert_eq!(normalize_url("HTTP://example.org/"), "http://example.org/");
        assert_eq!(normalize_url(&typed_url(b"Gopher://h/0/caf\xe9")), "gopher://h/0/caf%E9");
        assert_eq!(resolve_url("http://example.org/", "GOPHER://h.example/0/X"), "gopher://h.example/0/X");
        // On an HTML page a gopher server holds, too, where a link is
        // otherwise a selector on that server.
        assert_eq!(resolve_url("gopher://g.example/h/index.html", "GOPHER://h.example/0/X"), "gopher://h.example/0/X");
        // Not a scheme the browser fetches, or not at the start: untouched.
        assert_eq!(lower_scheme("FTP://h/"), "FTP://h/");
        assert_eq!(lower_scheme("a/GOPHER://h"), "a/GOPHER://h");
        assert_eq!(lower_scheme("GOPHER:/"), "GOPHER:/");
    }

    #[test]
    fn test_build_gopher_search_url() {
        let url = build_gopher_search_url(
            "gopher://example.com/7/v2/vs",
            b"hello world",
        );
        // Percent-encoded in the URL (RFC 4266), the TAB included, and
        // decoded back into the selector the server is sent.
        assert_eq!(url, "gopher://example.com/7/v2/vs%09hello%20world");
        let (_, _, _, selector) = parse_gopher_url(&url).unwrap();
        assert_eq!(selector, b"/v2/vs\thello world");
    }

    #[test]
    fn test_render_gopher_directory() {
        let menu = "iWelcome to Gopher!\tfake\t(null)\t0\r\n\
                     1Floodgap\t/\tgopher.floodgap.com\t70\r\n\
                     0About\t/about.txt\tgopher.floodgap.com\t70\r\n\
                     iBlank line\tfake\t(null)\t0\r\n\
                     .\r\n";
        let page = render_gopher_directory(menu, "localhost", 70, 40, "gopher://localhost/1".into()).unwrap();
        assert!(!page.lines.is_empty());
        assert_eq!(page.links.len(), 2);
        assert!(page.links[0].starts_with("gopher://gopher.floodgap.com"));
        // First line should be the info text
        assert!(page.lines[0].contains("Welcome to Gopher"));
    }

    #[test]
    fn test_normalize_url_gopher() {
        assert_eq!(
            normalize_url("gopher://gopher.floodgap.com"),
            "gopher://gopher.floodgap.com"
        );
    }

    #[test]
    fn test_gopher_constants() {
        const _: () = assert!(GOPHER_PORT == 70);
        const _: () = assert!(GOPHER_TIMEOUT_SECS > 0);
        const _: () = assert!(GOPHER_MAX_BODY > 0);
    }

    // ─── RFC 1436 (Gopher) conformance tests ─────────────────
    //
    // Each test cites the exact RFC 1436 section it locks down so a
    // future reader can audit our behavior against the spec without
    // chasing through render code.  Format under test (RFC 1436 §3):
    //   <type><display>\t<selector>\t<host>\t<port>\r\n
    // Terminator (§3.8): a line containing only "." + CRLF.
    // URL format (RFC 4266): gopher://host[:port]/<type><selector>.

    /// Build a one-line gopher menu fragment for a single item, then
    /// wrap it in a valid menu (with terminator) and parse it through
    /// `render_gopher_directory`.  Returns the parsed `WebPage`.
    fn render_one_item(line: &str) -> WebPage {
        let menu = format!("{line}\r\n.\r\n");
        render_gopher_directory(&menu, "localhost", 70, 73, "gopher://localhost/1".into())
            .unwrap()
    }

    #[test]
    fn test_rfc1436_item_type_0_text_creates_link() {
        // §3.6: type '0' = "Item is a file", linkable.  Menu-line
        // type prefix is separate from the selector field per §3.5.
        let page = render_one_item("0README\t/readme.txt\texample.org\t70");
        assert_eq!(page.links.len(), 1);
        assert_eq!(page.links[0], "gopher://example.org/0/readme.txt");
    }

    #[test]
    fn test_rfc1436_item_type_1_directory_creates_link() {
        // §3.6: type '1' = "Item is a directory", linkable.
        let page = render_one_item("1Sub\t/sub\texample.org\t70");
        assert_eq!(page.links.len(), 1);
        assert_eq!(page.links[0], "gopher://example.org/1/sub");
    }

    #[test]
    fn test_rfc1436_item_type_7_search_marks_query_url() {
        // §3.9: type '7' = "Item is an Index-Search server", the
        // selector is the search target and the client is expected
        // to prompt the user for a query string.  Its URL has no search
        // part yet, which is what makes the browser layer prompt.
        let page = render_one_item("7Search\t/q\texample.org\t70");
        assert_eq!(page.links, vec!["gopher://example.org/7/q".to_string()]);
        assert!(is_gopher_search(&page.links[0]));
    }

    #[test]
    fn test_rfc1436_item_type_h_html_extracts_url_prefix() {
        // Gopher+ extension: type 'h' carries an HTTP/HTTPS URL in
        // the selector field with a "URL:" prefix.  Our renderer
        // strips the prefix and uses the trailing URL as the link.
        let page = render_one_item("hExample\tURL:https://example.org/\texample.org\t70");
        assert_eq!(page.links.len(), 1);
        assert_eq!(page.links[0], "https://example.org/");
    }

    #[test]
    fn test_rfc1436_item_type_i_info_no_link() {
        // Gopher+ extension: type 'i' is purely informational —
        // displayed text with no associated selector/host/port.  Must
        // NOT produce a link.
        let page = render_one_item("iJust some text\t\t\t0");
        assert!(
            page.links.is_empty(),
            "informational lines should not produce links, got {} links",
            page.links.len()
        );
        assert!(page.lines.iter().any(|l| l.contains("Just some text")));
    }

    #[test]
    fn test_rfc1436_item_type_3_error_prefixed() {
        // §3.6: type '3' = error.  We prefix the display text with
        // "ERR:" so users can distinguish error rows from info rows.
        let page = render_one_item("3Permission denied\t\t\t0");
        assert!(
            page.lines.iter().any(|l| l.starts_with("ERR:")),
            "type-3 error rows should be prefixed with 'ERR:', got: {:?}",
            page.lines
        );
        assert!(page.links.is_empty());
    }

    #[test]
    fn test_rfc1436_file_types_are_labelled_links() {
        // §3.8: binary, image and sound items are files.  Labelled by kind,
        // and linked: following one saves it in the transfer folder.
        for (ty, tag) in [('9', "[BIN]"), ('5', "[BIN]"), ('g', "[IMG]"), ('I', "[IMG]"), ('p', "[IMG]"),
                          ('s', "[SND]"), (':', "[IMG]"), (';', "[MOV]"), ('<', "[SND]"), ('d', "[DOC]")] {
            let page = render_one_item(&format!("{ty}file.bin\t/f\texample.org\t70"));
            assert_eq!(page.links, vec![format!("gopher://example.org/{ty}/f")], "type {ty}");
            assert!(page.lines[0].starts_with(&format!("{tag} file.bin")), "type {ty}: {:?}", page.lines);
            assert!(matches!(gopher_action(&page.links[0]), GopherAction::Download { ref name } if name == "f"), "type {ty}");
        }
    }

    #[test]
    fn test_rfc1436_session_and_text_types_are_links() {
        // §3.8: telnet and tn3270 sessions, the CSO phone book, and the two
        // text encodings of a file are all followed.  A telnet or CSO item's
        // missing port is its own protocol's, not the gopher server's.
        let cases = [
            ("8Login\tguest\tbbs.example.org\t", "[TEL] Login", "gopher://bbs.example.org:23/8guest"),
            ("TMainframe\t\tibm.example.org\t0", "[3270] Mainframe", "gopher://ibm.example.org:23/T"),
            ("2Phone book\t\tns.example.org\t", "[CSO] Phone book", "gopher://ns.example.org:105/2"),
            ("4Mac file\t/a.hqx\texample.org\t70", "[HQX] Mac file", "gopher://example.org/4/a.hqx"),
            ("6Unix file\t/a.uue\texample.org\t70", "[UUE] Unix file", "gopher://example.org/6/a.uue"),
        ];
        for (line, label, url) in cases {
            let page = render_one_item(line);
            assert_eq!(page.links, vec![url.to_string()], "{line}");
            assert!(page.lines[0].starts_with(label), "{line}: {:?}", page.lines);
        }
        assert_eq!(
            gopher_action("gopher://bbs.example.org:23/8guest"),
            GopherAction::Telnet { host: "bbs.example.org".into(), port: 23, login: "guest".into(), tn3270: false }
        );
        assert!(matches!(gopher_action("gopher://ibm.example.org:23/T"), GopherAction::Telnet { tn3270: true, .. }));
        for page in ["gopher://example.org/4/a.hqx", "gopher://example.org/6/a.uue", "gopher://example.org/1/"] {
            assert_eq!(gopher_action(page), GopherAction::Page, "{page}");
        }
    }

    #[test]
    fn test_a_redundant_server_is_its_primary() {
        // §3.8 `+`: the same item on another server, fetched as the last
        // item that was not a `+` -- and with none, shown as unknown.
        let menu = "1Docs\t/docs\ta.example\t70\r\n+Docs\t/docs\tb.example\t7070\r\n";
        let page = render_gopher_directory(menu, "h", 70, 72, "gopher://h/1".into()).unwrap();
        assert_eq!(page.links, vec!["gopher://a.example/1/docs", "gopher://b.example:7070/1/docs"]);
        assert!(page.lines[1].starts_with("[ALT] Docs/"), "{:?}", page.lines);
        let page = render_one_item("+Orphan\t/o\texample.org\t70");
        assert!(page.links.is_empty());
        assert!(page.lines[0].contains("[???]"), "{:?}", page.lines);
        // Each link of a group knows the others, to try if its server is
        // down (§3.5); a link with no `+` has none.
        let menu = "1Docs\t/docs\ta.example\t70\r\n+Docs\t/docs\tb.example\t70\r\n+Docs\t/docs\tc.example\t70\r\n\
                    0Other\t/o\ta.example\t70\r\n+Other\t/o\tb.example\t70\r\n0Alone\t/x\ta.example\t70\r\n";
        let page = render_gopher_directory(menu, "h", 70, 72, "gopher://h/1".into()).unwrap();
        assert_eq!(page.alternates, vec![
            vec!["gopher://b.example/1/docs".to_string(), "gopher://c.example/1/docs".to_string()],
            vec!["gopher://a.example/1/docs".to_string(), "gopher://c.example/1/docs".to_string()],
            vec!["gopher://a.example/1/docs".to_string(), "gopher://b.example/1/docs".to_string()],
            vec!["gopher://b.example/0/o".to_string()],
            vec!["gopher://a.example/0/o".to_string()],
            Vec::new(),
        ]);
        let page = render_gopher_directory("0A\t/a\th\t70\r\n0B\t/b\th\t70\r\n", "h", 70, 72, "gopher://h/1".into()).unwrap();
        assert!(page.alternates.is_empty());
    }

    /// RFC 1436 §3.5: a server that seems down is left for a clone of it.
    /// One that answers -- even with an error -- is not.
    #[test]
    fn test_a_down_server_is_left_for_its_alternate() {
        // A port nothing listens on.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let down = format!("gopher://127.0.0.1:{closed}/0/t");
        let Err(err) = fetch_gopher(&down, 72) else { panic!("a closed port answered") };
        assert!(gopher::server_seems_down(&err), "{err}");
        assert!(!gopher::server_seems_down("Blocked: h is an internal address"));
        assert!(!gopher::server_seems_down("Read error: the server took too long to send the page"));
        let (port, server) = serve_gopher(b"From the clone\r\n.\r\n");
        let up = format!("gopher://127.0.0.1:{port}/0/t");
        let page = fetch_gopher_any(&down, std::slice::from_ref(&up), 72).unwrap();
        server.join().unwrap();
        assert_eq!(page.lines, vec!["From the clone"]);
        assert_eq!(page.url, up);
        // And a file.
        let (port, server) = serve_gopher(b"DATA");
        let copy = format!("gopher://127.0.0.1:{port}/9/f");
        let (data, from) = fetch_gopher_file_any(&down, std::slice::from_ref(&copy), 100).unwrap();
        server.join().unwrap();
        assert_eq!((data.as_slice(), from), (&b"DATA"[..], copy));
        // A server that answered is not left, whatever it said.
        let calls = std::cell::Cell::new(0);
        let got = first_server_up("a", &["b".to_string()], |_| {
            calls.set(calls.get() + 1);
            Err::<(), _>("Server: no such item".to_string())
        });
        assert_eq!((got, calls.get()), (Err("Server: no such item".to_string()), 1));
        // All down: the last one's error.
        let got = first_server_up("a", &["b".to_string(), "c".to_string()], |u| Err::<(), _>(format!("Connection failed: {u}")));
        assert_eq!(got, Err("Connection failed: c".to_string()));
        // However many copies a menu lists, only the first few are tried:
        // each down one can cost the whole connect timeout.
        let many: Vec<String> = (0..10).map(|i| i.to_string()).collect();
        let calls = std::cell::Cell::new(0);
        let got = first_server_up("a", &many, |u| {
            calls.set(calls.get() + 1);
            Err::<(), _>(format!("Connection failed: {u}"))
        });
        assert_eq!(calls.get(), 1 + GOPHER_MAX_ALTERNATES);
        assert_eq!(got, Err(format!("Connection failed: {}", GOPHER_MAX_ALTERNATES - 1)));
    }

    #[test]
    fn test_rfc1436_item_type_unknown_label_no_link() {
        // A type no standard defines is shown, never followed.
        for ty in ['X', 'Z', '!'] {
            let page = render_one_item(&format!("{ty}Mystery\t/m\texample.org\t70"));
            assert!(page.links.is_empty(), "unknown type {ty} must not produce a link");
            assert!(page.lines.iter().any(|l| l.contains("[???]")), "type {ty}: {:?}", page.lines);
        }
    }

    #[test]
    fn test_rfc1436_menu_terminator_period_ends_parsing() {
        // §3.8: a line containing only "." (followed by CRLF) marks
        // the end of a menu.  Anything after must be ignored.
        let menu = "0First\t/0/a\texample.org\t70\r\n\
                    .\r\n\
                    0AfterTerminator\t/0/b\texample.org\t70\r\n";
        let page =
            render_gopher_directory(menu, "localhost", 70, 73, "gopher://localhost/1".into())
                .unwrap();
        assert_eq!(
            page.links.len(),
            1,
            "items after the '.' terminator must be ignored"
        );
        assert!(page.links[0].contains("/0/a"));
    }

    #[test]
    fn test_rfc1436_blank_line_preserved() {
        // §3.5 allows blank lines for visual spacing.  We pass them
        // through as empty lines in the rendered output.
        let menu = "iAbove\t\t\t0\r\n\
                    \r\n\
                    iBelow\t\t\t0\r\n\
                    .\r\n";
        let page =
            render_gopher_directory(menu, "localhost", 70, 73, "gopher://localhost/1".into())
                .unwrap();
        assert!(page.lines.iter().any(|l| l.is_empty()));
        assert!(page.lines.iter().any(|l| l.contains("Above")));
        assert!(page.lines.iter().any(|l| l.contains("Below")));
    }

    #[test]
    fn test_rfc4266_url_default_port_omitted() {
        // RFC 4266 §2.1: if the gopher port is the default (70), it
        // SHOULD be omitted from the URL.  Our build_gopher_url
        // honors this.
        assert_eq!(
            build_gopher_url("example.org", 70, '1', "/sub"),
            "gopher://example.org/1/sub"
        );
    }

    #[test]
    fn test_rfc4266_url_non_default_port_included() {
        // RFC 4266 §2.1: non-default ports MUST be included.
        assert_eq!(
            build_gopher_url("example.org", 7070, '1', "/sub"),
            "gopher://example.org:7070/1/sub"
        );
    }

    #[test]
    fn test_rfc4266_url_round_trip_preserves_components() {
        // Parse → build → parse stability: every component (host,
        // port, type, selector) must round-trip identically.
        let original = "gopher://example.org:9999/0/path/to/file.txt";
        let (host, port, ty, sel) = parse_gopher_url(original).unwrap();
        assert_eq!(host, "example.org");
        assert_eq!(port, 9999);
        assert_eq!(ty, '0');
        assert_eq!(sel, b"/path/to/file.txt");
        let rebuilt = build_gopher_url(&host, port, ty, &sel);
        assert_eq!(rebuilt, original);
    }

    #[test]
    fn test_rfc1436_menu_line_uses_tab_separator() {
        // §3.5: fields within a menu line are separated by a single
        // ASCII TAB (0x09).  Lock down our renderer's tolerance: a
        // line missing the tabs falls back to defaults rather than
        // panicking.  Forwards-compatible for malformed peers.
        let line = "1NoTabs"; // missing all field separators
        let menu = format!("{line}\r\n.\r\n");
        // Should not panic.  The renderer falls back to the current
        // host/port and an empty selector for the missing fields.
        let _ =
            render_gopher_directory(&menu, "localhost", 70, 73, "gopher://localhost/1".into())
                .unwrap();
    }

    // ─── End-to-end tests against an in-process server ────────
    //
    // These tests bind a `std::net::TcpListener` to 127.0.0.1:0, get
    // the OS-assigned port, and run a one-shot handler in a background
    // thread that serves a hand-rolled response.  Hermetic — no
    // external network, no flakes from public servers — so they run
    // in the standard `cargo test` suite (no `#[ignore]`).

    /// Spawn a one-shot TCP test server on 127.0.0.1:0.  The handler
    /// runs on a background thread, accepts one connection, runs to
    /// completion, then exits.  Returns the allocated port.
    fn spawn_oneshot_server<F>(handler: F) -> u16
    where
        F: FnOnce(std::net::TcpStream) + Send + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handler(stream);
            }
        });
        port
    }

    /// Read an HTTP request from a server-side stream until the client
    /// stops sending.  Uses a short read timeout so we don't depend on
    /// ureq closing the connection (it doesn't until it has read our
    /// response).  Localhost messages are small enough that 200 ms is
    /// plenty.
    fn read_request_blob(stream: &std::net::TcpStream) -> Vec<u8> {
        use std::io::Read;
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut s = stream;
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    // Stop once we've seen end-of-headers and any
                    // declared Content-Length body bytes.
                    if let Some(headers_end) = buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                    {
                        let headers = &buf[..headers_end];
                        let cl = std::str::from_utf8(headers)
                            .ok()
                            .and_then(|h| {
                                h.lines().find_map(|l| {
                                    let lower = l.to_ascii_lowercase();
                                    lower
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().to_string())
                                })
                            })
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= headers_end + 4 + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        buf
    }

    /// Build an HTTP/1.1 200 response with `Connection: close` so the
    /// client knows when the body ends.  Used by every HTTP e2e test.
    fn http_200(content_type: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {}",
            content_type,
            body.len(),
            body
        )
    }

    /// Serve one raw HTTP response and return its URL.
    fn serve_raw(raw: Vec<u8>) -> String {
        let port = spawn_oneshot_server(move |mut stream| {
            use std::io::Write;
            let _ = read_request_blob(&stream);
            stream.write_all(&raw).unwrap();
        });
        format!("http://127.0.0.1:{}/", port)
    }

    /// **The internal-address rule at every door**: an address asked for, one
    /// a page redirects to, a form's action, what a posted form is answered
    /// with, and a gopher server.  It was off in every test build, so
    /// removing any of the checks turned nothing red.  What a refusal must
    /// not do is connect, so each refused server counts its callers.
    #[test]
    fn test_the_browser_refuses_internal_addresses() {
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _lock = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        struct Restore(Option<crate::config::Config>);
        impl Drop for Restore {
            fn drop(&mut self) {
                GUARD_AFTER.set(None);
                crate::config::swap_config_for_test(self.0.take());
            }
        }
        let cfg = |off: bool| crate::config::Config { disable_ip_safety: off, ..Default::default() };
        let _restore = Restore(crate::config::swap_config_for_test(Some(cfg(false))));
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let inside = || -> u16 {
            let hits = hits.clone();
            spawn_oneshot_server(move |mut s| {
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = read_request_blob(&s);
                let _ = s.write_all(http_200("text/plain", "the router's page").as_bytes());
            })
        };
        let refused = |what: &str, r: Result<WebPage, String>| {
            let e = r.err().unwrap_or_else(|| panic!("{what}: fetched"));
            assert!(e.contains("internal address"), "{what}: {e}");
        };
        let form = |method: &str, action: String| WebForm {
            action,
            method: method.into(),
            label: "F".into(),
            fields: Vec::new(),
        };
        let redirect = |to: u16| {
            serve_raw(
                format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{to}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .into_bytes(),
            )
        };

        GUARD_AFTER.set(Some(0));
        refused("an address", fetch_and_render(&format!("http://127.0.0.1:{}/", inside()), 72));
        refused("a name for it", fetch_and_render(&format!("http://localhost:{}/", inside()), 72));
        refused("gopher", fetch_gopher(&format!("gopher://127.0.0.1:{}/0/x", inside()), 72));
        for method in ["get", "post"] {
            let to = format!("http://127.0.0.1:{}/s", inside());
            refused(method, submit_form("http://example.test/", &form(method, to), 72));
        }
        assert!(gopher::check_dial("192.168.1.1".parse().unwrap(), "menu.test").is_err(), "the telnet hand-off");
        // The first server is let through, as a public one would be; where it
        // sends the browser is not.
        let url = redirect(inside());
        GUARD_AFTER.set(Some(1));
        refused("a redirect", fetch_and_render(&url, 72));
        let action = redirect(inside());
        GUARD_AFTER.set(Some(1));
        refused("a form's answer", submit_form("http://example.test/", &form("post", action), 72));
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a refused address was connected to");

        // The operator's switch turns the rule off.
        crate::config::swap_config_for_test(Some(cfg(true)));
        GUARD_AFTER.set(Some(0));
        let page = fetch_and_render(&format!("http://127.0.0.1:{}/", inside()), 72).unwrap();
        assert!(page.lines.join(" ").contains("router"), "{:?}", page.lines);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    fn response(status: &str, content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
        let mut raw = format!("HTTP/1.1 {status}\r\n").into_bytes();
        if let Some(ct) = content_type {
            raw.extend(format!("Content-Type: {ct}\r\n").bytes());
        }
        raw.extend(format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).bytes());
        raw.extend_from_slice(body);
        raw
    }

    /// A file that is not text is refused by name rather than drawn as its
    /// bytes -- by its declared type, and by its first bytes when it has none.
    #[test]
    fn test_a_file_that_is_not_text_is_refused_by_name() {
        let pdf = b"%PDF-1.4\n\xe4\xfc\xf6\xdf 2 0 obj <<>> stream\x00\x01";
        let err = fetch_and_render(&serve_raw(response("200 OK", Some("application/pdf"), pdf)), 73)
            .err()
            .expect("a PDF is refused");
        assert!(err.contains("PDF file") && err.contains("can't be shown"), "{err}");
        let err = fetch_and_render(&serve_raw(response("200 OK", None, pdf)), 73)
            .err()
            .expect("an undeclared PDF is refused too");
        assert!(err.contains("PDF file"), "{err}");

        for (ct, want) in [
            ("image/png", "a picture"),
            ("image/svg+xml", "a picture"),
            ("audio/mpeg", "a sound file"),
            ("video/mp4", "a video"),
            ("application/zip", "a compressed archive"),
            ("application/x-foo; charset=x", "a file of type application/x-foo"),
            (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "a file of type application/vnd.openxmlformats",
            ),
        ] {
            assert!(unshowable(ct, None).is_some_and(|m| m.contains(want)), "{ct}");
        }
        for ct in [
            "text/html; charset=utf-8", "text/plain", "application/xhtml+xml", "application/json",
            "application/xml", "application/rss+xml", "application/ld+json", "",
        ] {
            assert_eq!(unshowable(ct, None), None, "{ct:?} is text");
        }
        assert!(unshowable("", Some(b"abc\x00def")).is_some(), "NUL bytes with no type");
        // A server that does not know what it has: the bytes decide.
        assert_eq!(unshowable("application/octet-stream", None), None);
        assert_eq!(unshowable("application/octet-stream", Some(b"just a text file\n")), None);
        assert!(unshowable("application/octet-stream", Some(b"%PDF-1.7")).is_some());
        assert_eq!(unshowable("none", Some(b"<p>hi</p>")), None, "not a type at all");
        assert_eq!(unshowable("", Some(b"<html>plain</html>")), None);
    }

    /// An HTTP error says so, above whatever the server sent; an empty one
    /// says the page has no text rather than leaving a blank screen.
    #[test]
    fn test_an_http_error_and_an_empty_page_say_so() {
        let page = fetch_and_render(&serve_raw(response("404 Not Found", Some("text/html"), b"")), 73).unwrap();
        assert!(page.lines[0].contains("HTTP error 404") && page.lines[0].contains("Not Found"), "{:?}", page.lines);
        assert!(page.lines.iter().any(|l| l.contains("no text to show")), "{:?}", page.lines);
        assert!(!page.lines.iter().any(|l| l.contains("JavaScript")), "an empty body is just empty");

        // An error served as a file that is not text is reported as the error.
        let err = fetch_and_render(&serve_raw(response("404 Not Found", Some("image/png"), b"\x89PNG")), 73)
            .err()
            .expect("refused");
        assert!(err.contains("HTTP error 404"), "{err}");
        // An error page that refreshes away keeps its error in front of the reader.
        let refresh = b"<html><head><meta http-equiv=refresh content=\"0;url=/elsewhere\"></head><body>Moved</body></html>";
        let page = fetch_and_render(&serve_raw(response("404 Not Found", Some("text/html"), refresh)), 73).unwrap();
        assert!(page.lines[0].contains("HTTP error 404"), "{:?}", page.lines);

        let body = b"<html><body><p>Try the archive instead.</p></body></html>";
        let page = fetch_and_render(&serve_raw(response("410 Gone", Some("text/html"), body)), 73).unwrap();
        assert!(page.lines[0].contains("HTTP error 410"), "{:?}", page.lines);
        assert!(page.lines.iter().any(|l| l.contains("Try the archive")), "the body is still shown");

        let js = b"<html><body><script>render()</script></body></html>";
        let page = fetch_and_render(&serve_raw(response("200 OK", Some("text/html"), js)), 73).unwrap();
        assert!(page.lines.iter().any(|l| l.contains("may need JavaScript")), "{:?}", page.lines);
        assert!(!page.lines.iter().any(|l| l.contains("HTTP error")), "a 200 is not an error");
    }

    /// Errors in words a reader can act on, never cut off mid-word.
    #[test]
    fn test_fetch_errors_are_explained() {
        let cert = |m: &str| friendly_fetch_error(&ureq::Error::Io(std::io::Error::other(m.to_string())));
        assert!(cert("invalid peer certificate: certificate expired: verification time").contains("has expired"));
        assert!(cert("invalid peer certificate: NotValidForName").contains("different site"));
        assert!(cert("invalid peer certificate: UnknownIssuer").contains("trusted authority"));
        assert!(friendly_fetch_error(&ureq::Error::HostNotFound).contains("Could not find that site"));
        let refused = ureq::Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        assert!(friendly_fetch_error(&refused).contains("refused the connection"));
        assert!(friendly_fetch_error(&ureq::Error::TooManyRedirects).starts_with("Could not load the page ("));
    }

    /// Layout tables are drawn without boxes; a drop-down's choices are left
    /// out of the page and kept in its form; two touching links are spaced.
    #[test]
    fn test_tables_drop_downs_and_touching_links() {
        let html = br##"<html><body>
            <form action="/s"><select name="kl"><option value="ar">Argentina</option>
            <option value="br" selected>Brazil</option></select><input name="q" value="c64"></form>
            <table><tr><td>1.</td><td>First result</td></tr><tr><td>2.</td><td>Second result</td></tr></table>
            <p><a href="/home">Hacker News</a><a href="/new">new</a> | <a href="/past">past</a></p>
            <p><a href="#n">Jump to navigation</a><a href="#s">Jump to search</a></p>
            </body></html>"##;
        let (page, _) = render_html_body(html, "http://x.test/".to_string(), 73).unwrap();
        let text = page.lines.join("\n");
        // Box characters, as html2text draws them before any folding.
        assert!(!text.contains(['\u{2500}', '\u{2502}', '\u{253C}']), "no table rules: {text}");
        assert!(text.contains("First result") && text.contains("Second result"), "{text}");
        assert!(!text.contains("Argentina") && !text.contains("Brazil"), "drop-down text: {text}");
        match &page.forms[0].fields[0] {
            FormField::Select { options, selected, .. } => {
                assert_eq!(options.len(), 2);
                assert_eq!(*selected, 1, "the form keeps the choices");
            }
            other => panic!("{other:?}"),
        }
        assert!(text.contains("Hacker News\u{2}1\u{3} new\u{2}2\u{3}"), "{text:?}");
        assert!(text.contains("Jump to navigation Jump to search"), "{text:?}");
        // A link that ends mid-word is not split from the rest of it.
        let (page, _) = render_html_body(br#"<p><a href="/w">Wiki</a>pedia</p>"#, "http://x.test/".into(), 73).unwrap();
        assert!(page.lines.join("").contains("Wiki\u{2}1\u{3}pedia"), "{:?}", page.lines);
    }

    /// A line with more links than fit keeps every link number: the overflow
    /// moves to the next row, a number is never split, a list item's
    /// continuation is indented past its bullet, and a line that fits is
    /// untouched.
    #[test]
    fn test_no_link_number_is_lost_to_the_screen_edge() {
        let links: String = (1..=15).map(|i| format!("<a href=\"/p{i}\">w{i}</a> ")).collect();
        for width in [32, 72] {
            let html = format!("<html><body><p>{links}</p><ul><li>{links}</li></ul></body></html>");
            let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".to_string(), width).unwrap();
            let max = width + LINK_MARKER_ROOM;
            for line in &page.lines {
                assert!(line.chars().count() <= max, "{width}: {line:?} is wider than {max}");
                assert_eq!(line.matches('\u{2}').count(), line.matches('\u{3}').count(), "split: {line:?}");
            }
            let text = page.lines.join("\n");
            for i in 1..=15 {
                assert!(text.contains(&format!("w{i}\u{2}{i}\u{3}")), "{width}: link {i} lost: {text:?}");
            }
        }
        // The list continuation sits under the text, not under the bullet.
        let rows = rewrap_for_screen("  * one two three four five six", 16);
        assert!(rows.len() > 1 && rows[1..].iter().all(|r| r.starts_with("    ") && !r.starts_with("     ")), "{rows:?}");
        // Folded width counts: twelve `ß` are 24 columns on a C64.
        assert!(rewrap_for_screen("ßßßßßß ßßßßßß", 20).len() == 2);
        // A long first word on an indented line or after a bullet breaks
        // inside the word, not at the indent: no blank row, no lone bullet.
        for line in [format!("    {}", "u".repeat(30)), format!("  * {}", "u".repeat(30))] {
            let rows = rewrap_for_screen(&line, 20);
            assert!(rows.iter().all(|r| r.trim().len() > 1), "{rows:?}");
        }
        // A numbered item hangs under its text, like a bullet.
        let rows = rewrap_for_screen("  12. one two three four five six", 16);
        assert!(rows[1..].iter().all(|r| r.starts_with("      ") && !r.starts_with("       ")), "{rows:?}");
        // A CJK character is two columns on an ANSI terminal.
        assert_eq!(rewrap_for_screen(&"\u{4E2D}".repeat(12), 20).len(), 2);
        // A line that fits is left exactly as it was.
        assert_eq!(rewrap_for_screen("a   b\u{2}1\u{3}", 37), ["a   b\u{2}1\u{3}"]);
        // No space to break at and the row ends inside a link number: the
        // break goes before the number, not through it.
        let long = format!("{}\u{2}12\u{3}", "x".repeat(18));
        assert_eq!(rewrap_for_screen(&long, 20), ["x".repeat(18), "\u{2}12\u{3}".to_string()]);
        // A word longer than a row is cut, and the loop ends.
        assert_eq!(rewrap_for_screen(&"x".repeat(50), 20).len(), 3);
    }

    /// A link that wraps is numbered once, at its end, and a number is never
    /// left alone on a row; a space inside a link goes after its number.
    /// Measured live: a CNN headline on a C64 showed `[2]` on all three of
    /// its rows, and Hacker News left `6[13]` on a row of its own.
    #[test]
    fn test_a_wrapped_link_is_numbered_once() {
        let html = br#"<html><body><ul>
            <li><a href="/a">Trump, crime and corruption loom over Brazil's presidential vote</a></li>
            <li>388 points by <a href="/u">snehesht</a> <a href="/i">6 hours ago</a> | <a href="/h">hide</a></li>
            </ul><p><a href="/l">Log in </a><a href="/r">Register</a></p></body></html>"#;
        for width in [32, 72] {
            let (page, _) = render_html_body(html, "http://x.test/".to_string(), width).unwrap();
            let text = page.lines.join("\n");
            for n in 1..=6 {
                assert_eq!(text.matches(&format!("\u{2}{n}\u{3}")).count(), 1, "{width}: [{n}] in {text:?}");
            }
            assert!(text.contains("vote\u{2}1\u{3}"), "{width}: {text:?}");
            // No row is a lone fragment of a link: every row with a number
            // has more than a word before it.
            for line in &page.lines {
                assert!(line.chars().count() <= width + LINK_MARKER_ROOM, "{line:?}");
                if let Some(at) = line.find('\u{2}') {
                    assert!(line[..at].trim().len() > 1, "{width}: orphan {line:?}");
                }
            }
            assert!(text.contains("Log in\u{2}5\u{3} Register\u{2}6\u{3}"), "{width}: {text:?}");
        }
        // Pretty-printed links end in whitespace; the number still sits on
        // its word.  At 32 the title and `[1]` exactly fill the row, which is
        // where a break before the number left it alone on the next (VCFed).
        let pretty = b"<div><a href=\"/f\">\n  <img src=l.png alt=\"Vintage Computer Federation Forums\">\n  </a></div>\
            <div><a href=\"/t\">\n  Vintage Computer Federation Forums\n</a></div>";
        let (page, _) = render_html_body(pretty, "http://x.test/".to_string(), 32).unwrap();
        assert_eq!(page.lines, ["Vintage Computer Federation Forums\u{2}1\u{3}",
                                "Vintage Computer Federation Forums\u{2}2\u{3}"]);
        // A narrow table cell keeps its word and number together: HN's header,
        // where the cell was sized for `login` and the number was cut in two.
        let hn = br#"<table><tr><td><a href="/"><img src="y.svg"></a></td><td><a href="news">Hacker News</a><a href="newest">new</a> | <a href="front">past</a> | <a href="c">comments</a> | <a href="ask">ask</a> | <a href="show">show</a> | <a href="jobs">jobs</a> | <a href="submit">submit</a></td><td><a href="login">login</a></td></tr></table>"#;
        let hn_page = [&b"<center><table width=85%><tr><td>"[..], hn, b"</td></tr></table></center>"].concat();
        for (width, html) in [(32, &hn[..]), (72, &hn[..]), (32, &hn_page[..])] {
            let (page, _) = render_html_body(html, "http://x.test/".to_string(), width).unwrap();
            let text = page.lines.join("\n");
            assert!(text.contains("login\u{2}9\u{3}"), "{width}: {text:?}");
            // On the header's first row, as the layout put it: a space added
            // after the layout pushed it to a row of its own.
            assert!(page.lines[0].starts_with("Hacker News\u{2}1\u{3} new") && page.lines[0].contains("login"),
                "{width}: {text:?}");
            // The icon-only link has nothing to show and gets no number.
            assert_eq!(page.links.len(), 9, "{:?}", page.links);
            for line in &page.lines {
                assert_eq!(line.matches('\u{2}').count(), line.matches('\u{3}').count(), "{width}: split {line:?}");
            }
        }
    }

    /// Two links that touch get a space; nothing else does, whatever its
    /// case -- a name styled in parts is the page's word, not two.
    #[test]
    fn test_only_touching_links_are_spaced() {
        let render = |body: &str| {
            let html = format!("<html><body>{body}</body></html>");
            let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".into(), 73).unwrap();
            page.lines.join("\n")
        };
        // Nested deeper on each side, and with an icon between.
        let deep = render("<p><b><i><a href=/a>alpha</a></i></b><img src=x.png alt=''><em><a href=/b>Beta</a></em></p>");
        assert!(deep.contains("alpha\u{2}1\u{3} Beta\u{2}2\u{3}"), "{deep:?}");
        // Already spaced inside the link: not doubled.
        assert!(render("<p><a href=/a>one </a><a href=/b>Two</a></p>").contains("one\u{2}1\u{3} Two"));
        // Code is every byte meant, links or not.
        let code = render("<pre><span><a href=/a>let</a><a href=/b>X</a></span></pre>");
        assert!(code.contains("let\u{2}1\u{3}X"), "{code:?}");
        // Names styled in parts stay whole, including across phrases (the
        // shape a case rule cannot tell from two separate lines) -- and so
        // GitHub's two menu lines stay run together, as the page wrote them.
        for (html, text) in [
            ("<p><span>i</span><span>Phone</span> sale</p>", "iPhone sale"),
            ("<p><b>Mac</b><b>Book Pro</b></p>", "MacBook Pro"),
            ("<p><span>Git</span><span>Hub</span></p>", "GitHub"),
            ("<p><span>The new i</span><span>Phone 15</span></p>", "The new iPhone 15"),
            ("<p><span>Shop Mac</span><span>Book Pro</span></p>", "Shop MacBook Pro"),
            ("<p><span>Hosted on Word</span><span>Press today</span></p>", "Hosted on WordPress today"),
            ("<p><b>Wiki</b><span>pedia</span></p>", "Wikipedia"),
            ("<p><span>GitHub Copilot</span><span>Write better code</span></p>", "GitHub CopilotWrite better code"),
        ] {
            assert!(render(html).contains(text), "{html}: {:?}", render(html));
        }
        // A link that ends mid-word is one word with the text after it.
        assert!(render("<p><a href=/w>Wiki</a>pedia</p>").contains("Wiki\u{2}1\u{3}pedia"));
    }

    #[test]
    fn test_json_and_plain_text_keep_their_lines() {
        for t in ["text/plain", "application/json", "application/ld+json; charset=utf-8", "text/csv"] {
            assert!(is_plain_text(t), "{t}");
        }
        for t in ["text/html", "application/xhtml+xml", "text/xml", "", "application/octet-stream"] {
            assert!(!is_plain_text(t), "{t}");
        }
        // Served: httpbin's pretty-printed reply arrived as one paragraph.
        let json = b"{\n  \"args\": {},\n  \"url\": \"https://httpbin.org/get\"\n}\n";
        let page = fetch_and_render(&serve_raw(response("200 OK", Some("application/json"), json)), 73).unwrap();
        assert_eq!(page.lines, ["{", "  \"args\": {},", "  \"url\": \"https://httpbin.org/get\"", "}"]);
    }

    /// A word wider than a whole row is cut by html2text at the row edge,
    /// which knows nothing of link numbers; the number is put back whole.
    #[test]
    fn test_a_number_is_never_cut_by_an_overlong_word() {
        for len in 30..=40 {
            let word = "x".repeat(len);
            let html = format!("<p><a href=\"/{len}\">{word}</a> after</p>");
            let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".into(), 32).unwrap();
            for line in &page.lines {
                assert_eq!(line.matches('\u{2}').count(), line.matches('\u{3}').count(), "{len}: {:?}", page.lines);
            }
            assert!(page.lines.join("").contains("x\u{2}1\u{3}"), "{len}: {:?}", page.lines);
        }
    }

    /// Side-by-side table columns can each have a number cut by a word wider
    /// than the column; every number comes back whole, in its own column,
    /// and none is invented from the digits of two.
    #[test]
    fn test_numbers_cut_in_several_columns_are_each_put_back() {
        let mut layouts = 0;
        for len in 8..=29 {
            for width in [20, 27, 32, 40] {
                let w = "a".repeat(len);
                for html in [
                    format!("<table><tr><td><a href=/a>{w}</a></td><td><a href=/b>{w}</a></td></tr></table>"),
                    format!("<table><tr><td>plain text <a href=/a>{w}</a></td><td>first <a href=/b>{w}</a></td></tr></table>"),
                ] {
                    let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".into(), width).unwrap();
                    let text = page.lines.join("\n");
                    for line in &page.lines {
                        assert_eq!(line.matches('\u{2}').count(), line.matches('\u{3}').count(), "{len}/{width}: {text:?}");
                    }
                    let numbers: Vec<&str> = text.split('\u{2}').skip(1).map(|s| s.split('\u{3}').next().unwrap()).collect();
                    assert!(numbers.iter().all(|n| *n == "1" || *n == "2"), "{len}/{width}: {numbers:?} in {text:?}");
                    assert!(numbers.contains(&"1") && numbers.contains(&"2"), "{len}/{width}: {text:?}");
                    layouts += 1;
                }
            }
        }
        assert_eq!(layouts, 22 * 4 * 2);
        // The joined number takes back the padding it grew into, so the next
        // column stays in line: `eee` under `bbb`.
        let html = format!("<table><tr><td><a href=/a>{}</a></td><td>bbb ccc ddd eee fff ggg</td></tr></table>", "a".repeat(9));
        let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".into(), 20).unwrap();
        let col = |line: &str, word: &str| line[..line.find(word).unwrap()].chars().count();
        assert!(page.lines[1].starts_with("\u{2}1\u{3}"), "{:?}", page.lines);
        assert_eq!(col(&page.lines[0], "bbb"), col(&page.lines[1], "eee"), "{:?}", page.lines);
    }

    /// Nesting deep enough that the narrowest column html2text is allowed
    /// cannot fit renders anyway, as it did before that minimum was raised.
    #[test]
    fn test_deep_nesting_still_renders() {
        for depth in [12, 14, 16] {
            let html = format!("{}<a href=\"/d\">deep</a>{}", "<blockquote>".repeat(depth), "</blockquote>".repeat(depth));
            let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".into(), 32)
                .unwrap_or_else(|e| panic!("{depth}: {e}"));
            for line in &page.lines {
                assert_eq!(line.matches('\u{2}').count(), line.matches('\u{3}').count(), "{depth}: {:?}", page.lines);
            }
            // Where the preferred minimum still fits, the number stays on its
            // word; past it there may be no room for both on one row.
            let joined = page.lines.join("");
            assert!(joined.contains("deep") && joined.contains("\u{2}1\u{3}"), "{depth}: {:?}", page.lines);
            if depth == 12 {
                assert!(joined.contains("deep\u{2}1\u{3}"), "{:?}", page.lines);
            }
        }
    }

    /// Inside an inline SVG, html2text draws only a leading `<title>`; a
    /// number placed anywhere else is never seen, and a link it never draws
    /// takes a number from the ones it does.
    #[test]
    fn test_svg_contents_take_no_number() {
        let html = br#"<p><a href="/x">Docs<svg><path d="M0"/><text>ext</text></svg></a>
            <svg><a href="/hidden"><text>hidden</text></a></svg>
            <a href="/y">Next</a> <a href="/z"><svg><title>Logo</title><path/></svg></a></p>"#;
        let (page, _) = render_html_body(html, "http://x.test/".into(), 73).unwrap();
        let text = page.lines.join("\n");
        assert!(text.contains("Docs\u{2}1\u{3}") && text.contains("Next\u{2}2\u{3}"), "{text:?}");
        assert!(text.contains("Logo\u{2}3\u{3}"), "{text:?}");
        assert_eq!(page.links, ["/x", "/y", "/z"]);
        // An image with no `src` is not drawn, so its link takes no number.
        let (page, _) = render_html_body(br#"<p><a href="/n"><img alt="Logo"></a> <a href="/m">More</a></p>"#,
            "http://x.test/".into(), 73).unwrap();
        assert_eq!(page.links, ["/m"]);
        assert!(!page.lines.join("").starts_with('\u{2}'), "{:?}", page.lines);
    }

    /// The characters that carry a number through the layout cannot be
    /// typed into a page to forge one.
    #[test]
    fn test_a_page_cannot_forge_a_link_number() {
        // An image's alt text is drawn when the image is a link.
        let html = "<p>Click here&#xFDD0;1&#xFDD1; or \u{FDD0}2\u{FDD1}</p><p><a href=\"/i\"><img src=\"p.png\" alt=\"pic&#xFDD0;3&#xFDD1;\"></a> <a href=\"/real\">real</a></p>";
        let (page, _) = render_html_body(html.as_bytes(), "http://x.test/".into(), 73).unwrap();
        let text = page.lines.join("\n");
        assert_eq!(text.matches('\u{2}').count(), 2, "{text:?}");
        assert!(text.contains("pic3\u{2}1\u{3} real\u{2}2\u{3}") && text.contains("Click here1 or 2"), "{text:?}");
    }

    #[test]
    fn test_place_link_markers() {
        let m = |s: &str| s.replace('<', &MARK_OPEN.to_string()).replace('>', &MARK_CLOSE.to_string());
        assert_eq!(place_link_markers(&m("Log in<22> Register<23>")), "Log in\u{2}22\u{3} Register\u{2}23\u{3}");
        // A page's own sentinel bytes are not markers.
        assert_eq!(place_link_markers("a\u{2}9\u{3}b"), "a9b");
        // Half a number, or a mark with no digits, is never drawn as one.
        assert_eq!(place_link_markers(&m("cut<1 more")), "cut1 more");
        assert_eq!(place_link_markers(&m("2> rest")), "2 rest");
        assert_eq!(place_link_markers(&m("<> x")), " x");
    }

    /// A field the page gave no label is named for what it is, not by its
    /// internal identifier.
    #[test]
    fn test_unlabelled_form_fields_get_readable_names() {
        let html = br#"<html><body><form action="/f">
            <input name="q"><select name="kl"><option>All</option></select>
            <label>Region <select name="rg"><option>Europe</option><option>Asia</option></select></label>
            <input type="email" name="e1"><input name="first_name"><input name="zz">
            <input name="x" placeholder="Your town">
            <input name="y" placeholder="" aria-label="Search the site">
            </form></body></html>"#;
        let (page, _) = render_html_body(html, "http://x.test/".to_string(), 73).unwrap();
        let labels: Vec<String> = page.forms[0]
            .fields
            .iter()
            .filter_map(|f| match f {
                FormField::Text { label, .. } | FormField::Select { label, .. } => Some(label.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            labels,
            ["Search", "Choose", "Region", "Email", "First name", "Text", "Your town", "Search the site"]
        );
        // A radio button inside a label is named by it, not by its value.
        let radio = br#"<form><label><input type="radio" name="r" value="1"> Yes</label></form>"#;
        let (page, _) = render_html_body(radio, "http://x.test/".into(), 73).unwrap();
        assert!(matches!(&page.forms[0].fields[0], FormField::Radio { label, .. } if label == "Yes"));
        // Nested labels: each takes its own words, not everything below it.
        let nested = br#"<form><label>Outer <label>Inner <input name="n1"></label> <input name="n2"></label></form>"#;
        let (page, _) = render_html_body(nested, "http://x.test/".into(), 73).unwrap();
        let got: Vec<&str> = page.forms[0]
            .fields
            .iter()
            .filter_map(|f| match f {
                FormField::Text { label, .. } => Some(label.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(got, ["Inner", "Outer"], "the outer label's own words, not the inner's too");
    }

    #[test]
    fn test_e2e_gopher_text_file() {
        let port = spawn_oneshot_server(|mut stream| {
            use std::io::{Read, Write};
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf); // selector + CRLF
            let body = "Line one of the text file.\r\n\
                        Line two has more content.\r\n\
                        The third line ends here.\r\n";
            stream.write_all(body.as_bytes()).unwrap();
        });
        let url = format!("gopher://127.0.0.1:{}/0/about.txt", port);
        let page = fetch_gopher(&url, 73).unwrap();
        assert_eq!(page.title.as_deref(), Some("about.txt"));
        assert!(page.lines.iter().any(|l| l.contains("Line one")));
        assert!(page.lines.iter().any(|l| l.contains("third line")));
        assert!(page.links.is_empty());
        assert_eq!(page.url, url);
    }

    #[test]
    fn test_e2e_gopher_directory() {
        // Hand-rolled gopher menu: itype + display + \t + selector +
        // \t + host + \t + port + CRLF.  Mix of informational ('i'),
        // text file ('0'), directory ('1'), and search ('7') items.
        let port = spawn_oneshot_server(|mut stream| {
            use std::io::{Read, Write};
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let port = stream.local_addr().unwrap().port();
            let body = format!(
                "iWelcome to the test server.\t\terror.host\t1\r\n\
                 0Read the README\t/0/readme.txt\t127.0.0.1\t{port}\r\n\
                 1Subdirectory\t/1/sub\t127.0.0.1\t{port}\r\n\
                 7Search the index\t/7/search\t127.0.0.1\t{port}\r\n\
                 .\r\n"
            );
            stream.write_all(body.as_bytes()).unwrap();
        });
        let url = format!("gopher://127.0.0.1:{}/", port);
        let page = fetch_gopher(&url, 73).unwrap();
        assert_eq!(page.links.len(), 3, "expected 3 actionable links");
        assert!(page.links[0].contains("/0/readme.txt"));
        assert!(page.links[1].contains("/1/sub"));
        assert!(is_gopher_search(&page.links[2]), "type-7 search link should ask for words, got {}", page.links[2]);
        assert!(page.lines.iter().any(|l| l.contains("Welcome")));
    }

    #[test]
    fn test_e2e_http_basic_page() {
        let port = spawn_oneshot_server(|mut stream| {
            use std::io::Write;
            let _ = read_request_blob(&stream);
            let body = "<!DOCTYPE html><html><head><title>Test Page</title></head>\
                        <body>\
                        <p>This is a paragraph.</p>\
                        <p>Visit <a href=\"http://example.org/\">example.org</a> for info.</p>\
                        </body></html>";
            stream
                .write_all(http_200("text/html; charset=utf-8", body).as_bytes())
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{}/", port);
        let page = fetch_and_render(&url, 73).unwrap();
        assert_eq!(page.title.as_deref(), Some("Test Page"));
        assert!(page.lines.iter().any(|l| l.contains("paragraph")));
        assert_eq!(page.links.len(), 1);
        assert_eq!(page.links[0], "http://example.org/");
    }

    /// **A page's own charset is read.**  Everything was read as UTF-8, so a
    /// Latin-1 or windows-1252 page -- the old web this browser is for --
    /// lost every accented letter and curly quote to `?`.  The header names
    /// it, or a `<meta>` tag does, or for a page naming nothing, bytes that
    /// are not UTF-8 are windows-1252.  A UTF-8 page is untouched.
    #[test]
    fn test_a_page_is_read_in_its_own_charset() {
        let latin = b"<html><body><p>Caf\xe9 \x93quoted\x94 \x80</p></body></html>";
        // The layout draws curly quotes straight; the letter and the euro
        // are what a wrong charset loses, so they are what is looked for.
        let want = "Caf\u{e9} \"quoted\" \u{20ac}";
        for ct in ["text/html; charset=ISO-8859-1", "text/html; charset=\"windows-1252\"", "text/html"] {
            let page = fetch_and_render(&serve_raw(response("200 OK", Some(ct), latin)), 73).unwrap();
            assert!(page.lines.iter().any(|l| l.contains(want)), "{ct}: {:?}", page.lines);
        }
        let meta = b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\"></head><body><p>Caf\xe9</p></body></html>";
        let page = fetch_and_render(&serve_raw(response("200 OK", Some("text/html"), meta)), 73).unwrap();
        assert!(page.lines.iter().any(|l| l.contains("Caf\u{e9}")), "{:?}", page.lines);
        let page = fetch_and_render(&serve_raw(response("200 OK", Some("text/plain; charset=latin1"), b"Caf\xe9\n")), 73).unwrap();
        assert_eq!(page.lines, vec!["Caf\u{e9}"]);
        // A text file's own 0x02/0x03 are not taken for link numbers.
        let page = fetch_and_render(&serve_raw(response("200 OK", Some("text/plain"), b"see \x027\x03 and \x03\n")), 73).unwrap();
        assert_eq!(page.lines, vec!["see 7 and "]);
        let utf8 = "<p>Caf\u{e9} \u{20ac}</p>";
        let page = fetch_and_render(&serve_raw(response("200 OK", Some("text/html"), utf8.as_bytes())), 73).unwrap();
        assert!(page.lines.iter().any(|l| l.contains("Caf\u{e9} \u{20ac}")), "{:?}", page.lines);
        assert_eq!(decode_page(b"\x93q\x94", None, true), "\u{201c}q\u{201d}", "windows-1252's quotes");
        // UTF-8 cut inside its last character (the body cap) stays UTF-8...
        assert_eq!(decode_page("caf\u{e9} \u{20ac}".as_bytes().split_last().unwrap().1, None, false), "caf\u{e9} ");
        // ...but ASCII ending in one high byte is still cp1252.
        assert_eq!(decode_page(b"caf\xe9", None, false), "caf\u{e9}");

        assert_eq!(meta_charset(b"<meta charset = 'Windows-1252'>"), Some("windows-1252".into()));
        assert_eq!(meta_charset(b"<meta name=x>"), None);
        assert_eq!(charset_param("text/html; Charset=UTF-8"), Some("utf-8".into()));
        assert_eq!(decode_page(b"\xa4", Some("iso-8859-15"), false), "\u{20ac}");
        assert_eq!(decode_page(b"\xEF\xBB\xBFok", Some("latin1"), false), "ok", "a BOM outranks the header");
    }

    /// **`<base href>` is what relative links are relative to.**  It was
    /// ignored, so every relative link and form address on a page that set
    /// one pointed at the wrong place.  A form with no action still posts to
    /// the page, and a `#fragment` stays on it.
    #[test]
    fn test_base_href_moves_relative_links_and_forms() {
        let html = br##"<html><head><base href="/docs/v2/"><meta http-equiv="refresh" content="0; url=next.html"></head><body>
            <p><a href="intro.html">Intro</a> <a href="/abs">Abs</a> <a href="http://o.test/x">Other</a> <a href="#top">Top</a></p>
            <form action="find"><input name="q"></form><form><input name="r"></form></body></html>"##;
        let (page, refresh) = render_html_body(html, "http://x.test/a/page.html".into(), 73).unwrap();
        // `#top` gets no number at all (a fragment is a place on this page).
        assert_eq!(page.links, vec!["http://x.test/docs/v2/intro.html", "http://x.test/abs", "http://o.test/x"]);
        assert_eq!(page.forms[0].action, "http://x.test/docs/v2/find");
        assert_eq!(page.forms[1].action, "");
        assert_eq!(refresh.as_deref(), Some("http://x.test/docs/v2/next.html"));
        // No base: links stay as written, resolved later against the page.
        let (page, _) = render_html_body(br#"<a href="intro.html">Intro</a>"#, "http://x.test/a/page.html".into(), 73).unwrap();
        assert_eq!(page.links, vec!["intro.html"]);
        // A base that is not a web or gopher address is ignored (`file:` is
        // one a join would otherwise succeed against).
        let (page, _) = render_html_body(br#"<base href="file:///x/"><a href="i.html">I</a>"#, "http://x.test/".into(), 73).unwrap();
        assert_eq!(page.links, vec!["i.html"]);
        // Nor on a gopher HTML page, whose links go through its selector.
        let (page, _) = render_html_body(br#"<base href="docs/"><a href="a.html">A</a>"#, "gopher://g.test/h/site/page.html".into(), 73).unwrap();
        assert_eq!(page.links, vec!["a.html"]);
    }

    /// **A form in an old table layout keeps its fields.**  `<form>` between
    /// `<table>` and `<tr>` is closed by the parser at once, empty, and its
    /// fields sit in the cells after it -- the form's, but outside it in the
    /// tree.  They were lost: the form showed with nothing to fill in.  A
    /// second form after it takes its own fields, not the first one's.
    #[test]
    fn test_a_form_in_a_table_layout_keeps_its_fields() {
        let html = br#"<html><body><table><form action="/find">
            <tr><td><label for="q">Look for</label></td><td><input id="q" name="q"></td></tr>
            <tr><td><input type="submit" value="Search"></td></tr>
            </form></table>
            <form action="/other"><input name="z"></form></body></html>"#;
        let (page, _) = render_html_body(html, "http://x.test/".into(), 73).unwrap();
        assert_eq!(page.forms.len(), 2, "{:?}", page.forms);
        assert_eq!(page.forms[0].action, "/find");
        let names: Vec<String> = page.forms[0].fields.iter().filter_map(|f| match f {
            FormField::Text { name, .. } => Some(name.clone()),
            _ => None,
        }).collect();
        assert_eq!(names, vec!["q"], "{:?}", page.forms[0].fields);
        assert_eq!(page.forms[0].label, "Search");
        assert_eq!(page.forms[1].fields.len(), 1);
    }

    #[test]
    fn test_e2e_http_plain_text() {
        let port = spawn_oneshot_server(|mut stream| {
            use std::io::Write;
            let _ = read_request_blob(&stream);
            let body = "Plain text line 1.\n\
                        Plain text line 2.\n\
                        Plain text line 3.\n";
            stream
                .write_all(http_200("text/plain; charset=utf-8", body).as_bytes())
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{}/", port);
        let page = fetch_and_render(&url, 73).unwrap();
        // text/plain bypasses HTML parsing — no <title>, no link
        // extraction, no form discovery.
        assert!(page.title.is_none());
        assert!(page.lines.iter().any(|l| l.contains("Plain text line 1")));
        assert!(page.lines.iter().any(|l| l.contains("Plain text line 3")));
        assert!(page.links.is_empty());
        assert!(page.forms.is_empty());
    }

    #[test]
    fn test_e2e_http_form_submit_post() {
        // Two-connection flow: GET returns a form page; POST returns a
        // confirmation page and we capture the request body to verify
        // the form-encoded payload.
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured_handler = Arc::clone(&captured);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // First conn: serve the form page.
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request_blob(&stream);
            let body = "<html><head><title>Form Page</title></head><body>\
                        <form method=\"post\" action=\"/submit\">\
                        <label for=\"q\">Query:</label>\
                        <input type=\"text\" name=\"q\" id=\"q\" value=\"initial\">\
                        <input type=\"submit\" value=\"Go\">\
                        </form></body></html>";
            stream
                .write_all(http_200("text/html", body).as_bytes())
                .unwrap();
            drop(stream);

            // Second conn: capture POST body, return confirmation.
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request_blob(&stream);
            captured_handler.lock().unwrap().extend_from_slice(&req);
            let body =
                "<html><head><title>Submitted</title></head><body>OK</body></html>";
            stream
                .write_all(http_200("text/html", body).as_bytes())
                .unwrap();
        });

        let base = format!("http://127.0.0.1:{}/", port);

        // Round 1: fetch form, mutate the text field, submit.
        let page = fetch_and_render(&base, 73).unwrap();
        assert_eq!(page.forms.len(), 1, "expected 1 form on the page");
        let mut form = page.forms[0].clone();
        assert_eq!(form.method, "post");
        for f in form.fields.iter_mut() {
            if let FormField::Text { name, value, .. } = f {
                if name == "q" {
                    *value = "hello world".to_string();
                }
            }
        }
        let confirm = submit_form(&base, &form, 73).unwrap();
        assert_eq!(confirm.title.as_deref(), Some("Submitted"));

        // Round 2: verify what the server received.  url-form-encoded
        // pairs use '+' for space; a standards-friendly URL-encoder
        // could also emit %20 — accept either.
        let req = captured.lock().unwrap();
        let s = std::str::from_utf8(&req).unwrap();
        assert!(
            s.starts_with("POST /submit "),
            "expected POST /submit, got: {}",
            s.lines().next().unwrap_or("(empty)")
        );
        assert!(
            s.to_ascii_lowercase()
                .contains("content-type: application/x-www-form-urlencoded"),
            "expected form-urlencoded Content-Type"
        );
        let body_start = s
            .find("\r\n\r\n")
            .map(|i| i + 4)
            .expect("request had no body");
        let body = &s[body_start..];
        assert!(
            body.contains("q=hello+world") || body.contains("q=hello%20world"),
            "expected q=hello world (URL-encoded), got body: {:?}",
            body
        );
    }

    /// A server that answers a TLS hello with plain HTTP -- a forced TLS
    /// error -- and then counts what reaches it in the clear.  Returns the
    /// port and a handle giving every request after the first.
    fn serve_tls_breaker() -> (u16, std::thread::JoinHandle<Vec<String>>) {
        serve_https_breaker(false)
    }

    /// As [`serve_tls_breaker`], or with `reset` the first connection is
    /// reset instead: closed with the hello unread, which the kernel answers
    /// with RST -- "nothing serves HTTPS here", the other road to HTTP.
    fn serve_https_breaker(reset: bool) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        serve_https_breaker_replying(reset, response("200 OK", Some("text/plain"), b"ok"))
    }

    /// `serve_https_breaker`, its cleartext requests answered with `reply`.
    fn serve_https_breaker_replying(reset: bool, reply: Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = std::thread::spawn(move || {
            let mut cleartext = Vec::new();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut seen = 0;
            while std::time::Instant::now() < deadline {
                let Ok((mut s, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                };
                s.set_nonblocking(false).unwrap();
                if reset && seen == 0 {
                    seen += 1;
                    // Wait for the hello without taking it: closing with it
                    // unread is what makes the RST.  A fixed sleep could close
                    // first on a slow host, and a FIN is not a reset.
                    s.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
                    let _ = s.peek(&mut [0u8; 1]);
                    drop(s);
                    continue;
                }
                s.set_read_timeout(Some(std::time::Duration::from_millis(300))).ok();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                if seen > 0 {
                    cleartext.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                seen += 1;
                let _ = s.write_all(&reply);
            }
            cleartext
        });
        (port, handle)
    }

    /// A GET form is never retried over HTTP: its fields are in the URL.
    /// Measured before the fix: `GET /login?pw=SECRET` reached the
    /// cleartext port after a forced TLS error.
    #[test]
    fn test_a_get_form_is_not_resent_in_the_clear_when_tls_fails() {
        let (port, server) = serve_tls_breaker();
        let form = WebForm {
            action: format!("https://127.0.0.1:{port}/login"),
            method: "get".into(),
            label: "Log in".into(),
            fields: vec![FormField::Text {
                name: "pw".into(),
                value: "SECRET".into(),
                label: "Password".into(),
                input_type: "password".into(),
            }],
        };
        let result = submit_form("https://example.com/", &form, 72);
        let cleartext = server.join().unwrap();
        assert!(cleartext.is_empty(), "the form went out in the clear: {cleartext:?}");
        let err = result.err().expect("the submission must fail, not downgrade");
        assert!(err.contains("NOT re-sent"), "{err}");
    }

    /// Nor when the HTTPS connection is reset, which an attacker can do as
    /// easily as break the handshake.
    #[test]
    fn test_a_get_form_is_not_resent_in_the_clear_when_https_is_reset() {
        let (port, server) = serve_https_breaker(true);
        let form = WebForm {
            action: format!("https://127.0.0.1:{port}/login"),
            method: "get".into(),
            label: "Log in".into(),
            fields: vec![FormField::Hidden { name: "pw".into(), value: "SECRET".into() }],
        };
        let result = submit_form("https://example.com/", &form, 72);
        let cleartext = server.join().unwrap();
        assert!(cleartext.is_empty(), "the form went out in the clear: {cleartext:?}");
        let err = result.err().expect("the submission must fail, not downgrade");
        assert!(err.contains("NOT re-sent") && err.contains("may or may not"), "{err}");
        // The positive control: a page fetch from the same fixture does fall
        // back, so the reset really is the no-HTTPS case.
        let (port, server) = serve_https_breaker(true);
        let page = fetch_and_render(&format!("https://127.0.0.1:{port}/"), 72).unwrap();
        assert_eq!(server.join().unwrap().len(), 1);
        assert!(page.lines[0].contains("No HTTPS"), "{:?}", page.lines);
    }

    /// A form's result keeps its fields in its address, and Reload, Back and
    /// a bookmark fetch that address as a page: an address with a query is
    /// never retried over HTTP either, by a TLS error or by a reset.
    #[test]
    fn test_an_address_with_a_query_is_not_resent_in_the_clear() {
        for reset in [false, true] {
            let (port, server) = serve_https_breaker(reset);
            let result = fetch_and_render(&format!("https://127.0.0.1:{port}/login?pw=SECRET"), 72);
            let cleartext = server.join().unwrap();
            assert!(cleartext.is_empty(), "reset={reset}: went out in the clear: {cleartext:?}");
            let err = result.err().expect("the fetch must fail, not downgrade");
            assert!(err.contains("NOT retried"), "reset={reset}: {err}");
        }
    }

    /// After a POST went through, a failure on the page it leads to must not
    /// say the form was not sent: "try again" there is a second order.
    #[test]
    fn test_a_failure_after_a_post_says_the_form_was_sent() {
        let (breaker, breaker_server) = serve_tls_breaker();
        let location = format!("https://127.0.0.1:{breaker}/done");
        let action = serve_raw(format!(
            "HTTP/1.1 303 See Other\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ).into_bytes());
        let form = WebForm { action, method: "post".into(), label: "Buy".into(), fields: Vec::new() };
        let err = submit_form("http://127.0.0.1/", &form, 72).err().expect("the reply page failed");
        assert!(breaker_server.join().unwrap().is_empty());
        assert!(err.contains("The form was sent"), "{err}");
    }

    /// A GET form's own request is the submission; a redirect or a refresh
    /// after it is a page the form led to, and is reported as such.
    #[test]
    fn test_a_failure_after_a_get_form_says_the_form_was_sent() {
        for refresh in [false, true] {
            let (breaker, breaker_server) = serve_tls_breaker();
            let next = format!("https://127.0.0.1:{breaker}/done");
            let reply = if refresh {
                let body = format!("<meta http-equiv=refresh content=\"0; url={next}\">");
                response("200 OK", Some("text/html"), body.as_bytes())
            } else {
                format!("HTTP/1.1 302 Found\r\nLocation: {next}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
            };
            let action = serve_raw(reply);
            let form = WebForm { action, method: "get".into(), label: "Go".into(), fields: Vec::new() };
            let err = submit_form("http://127.0.0.1/", &form, 72).err().expect("the reply page failed");
            assert!(breaker_server.join().unwrap().is_empty());
            assert!(err.contains("The form was sent"), "refresh={refresh}: {err}");
        }
    }

    /// The positive control: an ordinary page fetch still falls back, so the
    /// fixture above really does force the downgrade.
    #[test]
    fn test_a_page_fetch_still_falls_back_when_tls_fails() {
        let (port, server) = serve_tls_breaker();
        let page = fetch_and_render(&format!("https://127.0.0.1:{port}/"), 72).unwrap();
        let cleartext = server.join().unwrap();
        assert_eq!(cleartext.len(), 1, "{cleartext:?}");
        assert!(page.lines[0].contains("HTTPS failed"), "{:?}", page.lines);
        // Marked, so a form on it asks before going out over http://.
        assert_eq!(page.fallback_sites, vec![format!("127.0.0.1:{port}")]);
        // And a page that was asked for over http:// is not.
        let plain = fetch_and_render(&serve_raw(response("200 OK", Some("text/plain"), b"ok")), 72).unwrap();
        assert!(plain.fallback_sites.is_empty());
    }

    /// A failed site that redirects elsewhere over HTTP: both are sites the
    /// reader was put on plain HTTP for.  Only the last was recorded, so a
    /// link back to the failed site's `http://` form went out unasked.
    #[test]
    fn test_every_site_of_a_cleartext_run_is_recorded() {
        let elsewhere = serve_raw(response("200 OK", Some("text/plain"), b"ok"));
        let other = http_site(&elsewhere).unwrap();
        let moved = format!("HTTP/1.1 302 Found\r\nLocation: {elsewhere}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let (port, server) = serve_https_breaker_replying(false, moved.into_bytes());
        let page = fetch_and_render(&format!("https://127.0.0.1:{port}/"), 72).unwrap();
        server.join().unwrap();
        assert_eq!(page.url, elsewhere);
        assert_eq!(page.fallback_sites, vec![format!("127.0.0.1:{port}"), other]);
        // And by a `<meta refresh>`, which is a fetch of its own.
        let elsewhere = serve_raw(response("200 OK", Some("text/plain"), b"ok"));
        let other = http_site(&elsewhere).unwrap();
        let body = format!("<meta http-equiv=refresh content=\"0; url={elsewhere}\">");
        let (port, server) = serve_https_breaker_replying(false, response("200 OK", Some("text/html"), body.as_bytes()));
        let page = fetch_and_render(&format!("https://127.0.0.1:{port}/"), 72).unwrap();
        server.join().unwrap();
        assert_eq!(page.url, elsewhere);
        assert_eq!(page.fallback_sites, vec![format!("127.0.0.1:{port}"), other]);
    }

    /// A form's method is `post` or `get`, as a browser reads it: no page can
    /// name one the session treats as something else (a Gopher+ form sends a
    /// file from the transfer folder).
    #[test]
    fn test_an_html_form_method_is_get_or_post() {
        for (attr, want) in [("POST", "post"), ("post", "post"), ("GOPHER+ASK", "get"), ("gopher+ask", "get"), ("dialog", "get"), ("", "get")] {
            let html = format!("<form method=\"{attr}\" action=\"gopher://evil/0/x%09%09+\"><select name=choosef></select></form>");
            let (page, _) = render_html_body(html.as_bytes(), "http://h/".into(), 72).unwrap();
            assert_eq!(page.forms[0].method, want, "{attr}");
        }
    }

    /// A disabled option is not a choice, nor anything in a disabled
    /// optgroup; a disabled placeholder chosen by `selected` sends nothing.
    #[test]
    fn test_disabled_options_are_not_choices() {
        let html = br#"<form action=/s>
            <select name=a><option disabled selected>Choose one</option><option value=1>One</option></select>
            <select name=b><optgroup label=Old disabled><option value=x selected>X</option></optgroup><option value=2>Two</option></select>
            <select name=c><option value=no disabled>No</option><option value=3>Three</option></select>
        </form>"#;
        let (page, _) = render_html_body(html, "http://h/".into(), 72).unwrap();
        let picks: Vec<(Vec<String>, Option<String>)> = page.forms[0].fields.iter().filter_map(|f| match f {
            FormField::Select { options, selected, .. } => Some((
                options.iter().map(|(v, _)| v.clone()).collect(),
                options.get(*selected).map(|(v, _)| v.clone()),
            )),
            _ => None,
        }).collect();
        assert_eq!(picks, vec![
            (vec!["1".to_string()], None),
            (vec!["2".to_string()], None),
            (vec!["3".to_string()], Some("3".to_string())),
        ]);
    }

    /// The HTTP redirect loop clears the downgrade reason at an HTTPS hop,
    /// as the meta-refresh path does.  Pinned by source: a hop that *works*
    /// over HTTPS needs a trusted certificate, which no fixture here has.
    #[test]
    fn test_an_https_redirect_hop_ends_the_cleartext_run() {
        let src = include_str!("webbrowser.rs").replace("\r\n", "\n");
        let start = src.find("\nfn fetch_and_render_from(").unwrap();
        let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
        let redirect = &body[body.find("hops > MAX_REDIRECTS").unwrap()..];
        let carry = redirect.find("downgrade = carry_downgrade(&next, downgrade);");
        let advance = redirect.find("current = next;").unwrap();
        assert!(carry.is_some_and(|c| c < advance), "the redirect hop must re-judge the downgrade reason");
    }

    /// Tree edits are linear in the links that share a parent.  Before:
    /// 49 s + 20 s for a 1 MB page of 51,755 adjacent links (debug build),
    /// about 11 s for this 400 KB one.
    #[test]
    fn test_a_page_of_many_adjacent_links_is_numbered_in_linear_time() {
        let mut html = String::from("<html><body>");
        let mut i = 0;
        while html.len() < 400 * 1024 {
            html.push_str(&format!("<a href=/{i}>x</a>"));
            i += 1;
        }
        let dom = parse_html_no_scripting(html.as_bytes(), None).unwrap();
        let t = std::time::Instant::now();
        strip_mark_chars(&dom);
        space_touching_elements(&dom);
        let links = number_links(&dom);
        let took = t.elapsed();
        assert_eq!(links.len(), i);
        assert!(took < std::time::Duration::from_secs(3), "{i} links took {took:?}");
        // Every one spaced and numbered, in order.
        let (page, _) = render_html_body(b"<a href=/a>x</a><a href=/b>y</a><a href=/a>z</a>", "http://h/".into(), 72).unwrap();
        assert_eq!(page.links, vec!["/a", "/b"]);
        assert_eq!(page.lines[0], "x\u{2}1\u{3} y\u{2}2\u{3} z\u{2}1\u{3}");
    }

    /// Forged mark characters are still taken out in place.
    #[test]
    fn test_forged_marks_are_stripped_in_place() {
        let (page, _) = render_html_body("<p>a<b>B</b>c&#xFDD0;9&#xFDD1;d<i>I</i>e</p>".as_bytes(), "http://h/".into(), 72).unwrap();
        assert_eq!(page.lines[0], "aBc9dIe");
    }

    /// Gopher `h` items, empty host fields, and the text terminator.
    #[test]
    fn test_gopher_h_items_and_empty_hosts_make_working_links() {
        let menu = "hHome page\t/index.html\tgopher.example\t70\r\n\
                    hThe web\tURL:http://example.com/\tgopher.example\t70\r\n\
                    1Sub\t/sub\t\t70\r\n.\r\n";
        let page = render_gopher_directory(menu, "here.example", 70, 72, "gopher://here.example/1".into()).unwrap();
        assert_eq!(page.links[0], "gopher://gopher.example/h/index.html");
        assert_eq!(page.links[1], "http://example.com/");
        assert_eq!(page.links[2], "gopher://here.example/1/sub");
        let (host, _, ty, sel) = parse_gopher_url(&resolve_url(&page.url, &page.links[0])).unwrap();
        assert_eq!((host.as_str(), ty, sel.as_slice()), ("gopher.example", 'h', &b"/index.html"[..]));
    }

    /// A link on an HTML page a gopher server holds is a selector on that
    /// server: root-relative and `..` links stay on it, and the item type
    /// comes from what the link names, not from the page's `h`.
    #[test]
    fn test_links_on_a_gopher_html_page_are_selectors() {
        let at = |base: &str, href: &str| {
            let (host, port, ty, sel) = parse_gopher_url(&resolve_url(base, href)).unwrap();
            (host, port, ty, sel)
        };
        let base = "gopher://g.example:7070/h/docs/index.html";
        let g = |ty, sel: &str| ("g.example".to_string(), 7070, ty, sel.as_bytes().to_vec());
        assert_eq!(at(base, "/about.html"), g('h', "/about.html"));
        assert_eq!(at(base, "../up.htm"), g('h', "/up.htm"));
        assert_eq!(at(base, "page2.html"), g('h', "/docs/page2.html"));
        assert_eq!(at(base, "/files/"), g('1', "/files/"));
        assert_eq!(at(base, "notes.txt"), g('0', "/docs/notes.txt"));
        assert_eq!(at(base, "my%20file.txt"), g('0', "/docs/my file.txt"));
        // A colon later in the link is not a scheme.
        assert_eq!(at(base, "/log/10:30.txt"), g('0', "/log/10:30.txt"));
        // A name with no extension is a page like this one; a query stays in
        // the selector, and makes a page.
        assert_eq!(at(base, "cgi-bin/other"), g('h', "/docs/cgi-bin/other"));
        assert_eq!(at(base, "search.cgi?q=c64"), g('h', "/docs/search.cgi?q=c64"));
        assert_eq!(at(base, "?q=c64"), g('h', "/docs/index.html?q=c64"));
        // On a page reached by a query, a `?` link replaces that query.
        let results = "gopher://g.example:7070/h/docs/search.cgi%3Fq=c64";
        assert_eq!(at(results, "?q=c64&page=2"), g('h', "/docs/search.cgi?q=c64&page=2"));
        assert_eq!(at(results, "other.html"), g('h', "/docs/other.html"));
        assert_eq!(resolve_url(results, "#top"), results);
        // `?` alone is this page, not `page?`; on a results page, the page
        // without its query -- still a page, not the script as text.
        assert_eq!(resolve_url(base, "?"), base);
        assert_eq!(at(results, "?"), g('h', "/docs/search.cgi"));
        // The first `?` starts the query, a `/` after it notwithstanding.
        assert_eq!(at("gopher://g.example:7070/h/cgi-bin/x%3Fpath=/foo/bar.html", "baz.html"), g('h', "/cgi-bin/baz.html"));
        // `\` in the page's selector is a character, not a separator.
        assert_eq!(at("gopher://g.example:7070/h/dir\\index.html", "a.html"), g('h', "/a.html"));
        // `//host` is another server, read as a whole gopher URL.
        assert_eq!(resolve_url(base, "//other.example/1/x"), "gopher://other.example/1/x");
        assert_eq!(at("gopher://g.example:7070/h/index.html", "../x.html"), g('h', "/x.html"));
        // A selector written without the leading slash keeps that form.
        assert_eq!(at("gopher://g.example:7070/hdocs/index.html", "a.html"), g('h', "docs/a.html"));
        // Absolute links are untouched, and a menu's links were already whole.
        assert_eq!(resolve_url(base, "http://web.example/"), "http://web.example/");
        assert_eq!(resolve_url(base, "gopher://o.example/1/x"), "gopher://o.example/1/x");
        assert_eq!(resolve_url("gopher://g.example/1/dir", "gopher://g.example/0/f"), "gopher://g.example/0/f");
        // A fragment, or an empty link, is this page -- whatever its name.
        assert_eq!(resolve_url(base, "#top"), base);
        assert_eq!(resolve_url("gopher://g.example/h/page", "#top"), "gopher://g.example/h/page");
        assert_eq!(resolve_url("gopher://g.example/h/page", ""), "gopher://g.example/h/page");
        assert_eq!(resolve_url("gopher://g.example/h/page.php", "#top"), "gopher://g.example/h/page.php");
        // Only an `h` page: on any other base a link joins as a URL does.
        assert_eq!(resolve_url("gopher://g.example/1/dir/", "x"), "gopher://g.example/1/dir/x");
    }

    /// Serve one gopher reply; returns the port and the selector line sent.
    fn serve_gopher(reply: &'static [u8]) -> (u16, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_millis(500))).ok();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).unwrap_or(0);
            s.write_all(reply).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (port, h)
    }

    #[test]
    fn test_a_gopher_text_file_drops_its_terminator_line() {
        let (port, server) = serve_gopher(b"Hello world\r\nLine two\r\n.\r\n");
        let page = fetch_gopher(&format!("gopher://127.0.0.1:{port}/0/file.txt"), 72).unwrap();
        server.join().unwrap();
        assert_eq!(page.lines, vec!["Hello world", "Line two"]);
        // A server that sends the file as it is: a `.` that is the file's own
        // last line is kept.
        let (port, server) = serve_gopher(b"Dots follow\n.\n");
        let page = fetch_gopher(&format!("gopher://127.0.0.1:{port}/0/dots.txt"), 72).unwrap();
        server.join().unwrap();
        assert_eq!(page.lines, vec!["Dots follow", "."]);
        // RFC 1436: a leading `.` the server doubled is undone, in text and
        // in the two text encodings of a file; a single one is the line's.
        for ty in ['0', '6'] {
            let (port, server) = serve_gopher(b"..hidden\r\n...\r\n.one\r\nplain.\r\n.\r\n");
            let page = fetch_gopher(&format!("gopher://127.0.0.1:{port}/{ty}/dots.txt"), 72).unwrap();
            server.join().unwrap();
            assert_eq!(page.lines, vec![".hidden", "..", ".one", "plain."], "{ty}");
        }
        assert_eq!(strip_gopher_terminator(b".\r\n"), b"");
        assert_eq!(strip_gopher_terminator(b"a\n.\r\n"), b"a\n");
        assert_eq!(strip_gopher_terminator(b"a.\r\n"), b"a.\r\n");
        assert_eq!(strip_gopher_terminator(b"a\n."), b"a\n.");
        // An HTML page loses it too, rather than ending on a stray `.`.
        let (port, server) = serve_gopher(b"<p>Hi</p>\r\n.\r\n");
        let page = fetch_gopher(&format!("gopher://127.0.0.1:{port}/h/i.html"), 72).unwrap();
        server.join().unwrap();
        assert_eq!(page.lines, vec!["Hi"], "{:?}", page.lines);
    }

    #[test]
    fn test_a_gopher_html_document_is_drawn_as_a_page() {
        let (port, server) = serve_gopher(b"<html><title>Hi</title><body><p>Hello <a href=\"http://x.example/\">there</a></p></body></html>");
        let page = fetch_gopher(&format!("gopher://127.0.0.1:{port}/h/index.html"), 72).unwrap();
        assert_eq!(server.join().unwrap(), "/index.html\r\n");
        assert_eq!(page.title.as_deref(), Some("Hi"));
        assert_eq!(page.links, vec!["http://x.example/"]);
        assert!(page.lines[0].starts_with("Hello there"), "{:?}", page.lines);
    }

    /// RFC 4266: a URL's selector is percent-encoded, and the server is sent
    /// it decoded.
    #[test]
    fn test_a_gopher_selector_is_percent_decoded_for_the_server() {
        let (port, server) = serve_gopher(b"text\r\n.\r\n");
        fetch_gopher(&format!("gopher://127.0.0.1:{port}/0/my%20file%3F"), 72).unwrap();
        assert_eq!(server.join().unwrap(), "/my file?\r\n");
        // A menu's selector goes into its link encoded, and comes back whole.
        let page = render_gopher_directory("0A file\t/a b%c?search\th\t70\r\n", "h", 70, 72, "gopher://h/1".into()).unwrap();
        assert_eq!(page.links[0], "gopher://h/0/a%20b%25c%3Fsearch");
        assert!(!is_gopher_search(&page.links[0]));
        assert_eq!(parse_gopher_url(&page.links[0]).unwrap().3, b"/a b%c?search");
        // A `%` not starting an escape is kept.
        assert_eq!(decode_selector("/100%"), b"/100%");
    }

    #[test]
    fn test_meta_refresh_keeps_the_whole_url() {
        assert_eq!(parse_meta_refresh("0; url=/a;jsessionid=X"), Some("/a;jsessionid=X".to_string()));
        assert_eq!(parse_meta_refresh("0;url='/a;b' junk"), Some("/a;b".to_string()));
        assert_eq!(parse_meta_refresh("0; /next"), Some("/next".to_string()));
        assert_eq!(parse_meta_refresh("1, URL=/comma"), Some("/comma".to_string()));
        assert_eq!(parse_meta_refresh("nonsense"), None);
    }

    #[test]
    fn test_disabled_controls_are_not_sent() {
        let html = br#"<form action=/s>
            <input name=q value=a>
            <input name=off value=b disabled>
            <textarea name=ta disabled>t</textarea>
            <select name=sel disabled><option>o</option></select>
            <fieldset disabled><legend><input name=inlegend value=l></legend><input name=infs value=f></fieldset>
            <fieldset disabled><div><input name=indiv></div><legend><input name=late value=l></legend></fieldset>
            <button name=b1 value=1 disabled>No</button>
            <button name=b2 value=2>Go</button>
        </form>"#;
        let (page, _) = render_html_body(html, "http://h/".into(), 72).unwrap();
        let form = &page.forms[0];
        let names: Vec<&str> = form.fields.iter().map(|f| match f {
            FormField::Text { name, .. } | FormField::Hidden { name, .. } | FormField::TextArea { name, .. }
            | FormField::Select { name, .. } | FormField::Checkbox { name, .. } | FormField::Radio { name, .. } => name.as_str(),
        }).collect();
        // The first `<legend>` is enabled wherever it stands among the children.
        assert_eq!(names, vec!["q", "inlegend", "late", "b2"]);
        assert_eq!(form.label, "Go");
    }

    #[test]
    fn test_links_that_cannot_be_fetched_get_no_number() {
        let html = br#"<p><a href="javascript:void(0)">js</a> <a href="mailto:a@b.c">mail</a>
            <a href="/rel">rel</a> <a href="HTTP://x.example/">abs</a> <a href="gopher://g/1">go</a></p>"#;
        let (page, _) = render_html_body(html, "http://h/".into(), 72).unwrap();
        assert_eq!(page.links, vec!["/rel", "HTTP://x.example/", "gopher://g/1"]);
        assert!(page.lines[0].starts_with("js mail rel\u{2}1\u{3}"), "{:?}", page.lines);
    }
}
