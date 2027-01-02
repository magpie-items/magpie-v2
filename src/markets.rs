//! Complete 27-market Vinted registry, exact origin checks, localized labels,
//! money parsing, and live `doctor` proof fingerprint binding.
//!
//! Safety invariants carried forward from Magpie v1:
//! - Every Vinted market has an exact HTTPS origin (no port, no credentials).
//! - Whole-label matching only (never substring) for `Buy now` and payment controls.
//! - Hard deny list prevents ever clicking Offer, Ask, Bundle, or Pay as `Buy now`.
//! - UK ships with locked, verified checkout labels. FR/DE/IT/ES/NL/PL/US/AU
//!   ship with extensible checkout label profiles.
//! - NO market may execute Hold or Pay until a live `doctor` run binds
//!   `(tool_version, probe_fingerprint, labels_hash)` in the local SQLite store.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use url::Url;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error)]
pub enum MarketError {
    #[error("unknown market code: {0}")]
    UnknownMarket(String),
    #[error("at least one market is required")]
    EmptyMarkets,
    #[error("labels for locked market {0} cannot be overridden")]
    LockedMarketOverride(String),
    #[error("invalid label for {field}: must be 1..=80 printable chars without < or >")]
    InvalidLabel { field: String },
    #[error("buy_now label for market {0} is on the deny list")]
    DeniedBuyNowLabel(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumberFormat {
    pub decimal: char,
    pub group: char,
}

pub const POINT_FORMAT: NumberFormat = NumberFormat {
    decimal: '.',
    group: ',',
};

pub const COMMA_FORMAT: NumberFormat = NumberFormat {
    decimal: ',',
    group: '.',
};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutLabels {
    pub pay: Option<String>,
    pub total_to_pay: Option<String>,
    pub payment_method: Option<String>,
    pub add_address: Option<String>,
}

impl CheckoutLabels {
    pub fn is_complete_for_hold(&self) -> bool {
        self.total_to_pay.is_some() && self.pay.is_some()
    }

    pub fn is_complete_for_pay(&self) -> bool {
        self.pay.is_some() && self.total_to_pay.is_some() && self.payment_method.is_some()
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MarketLabelOverride {
    pub buy_now: Option<String>,
    pub pay: Option<String>,
    pub total_to_pay: Option<String>,
    pub payment_method: Option<String>,
    pub add_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketProfile {
    pub code: String,
    pub host: String,
    pub origin: String,
    pub currency: String,
    pub number: NumberFormat,
    /// True when the market has checkout label definitions eligible for Pay once
    /// proven by a live `doctor` run.
    pub pay_eligible: bool,
    /// True for UK: built-in labels are immutable and cannot be overridden.
    pub locked_labels: bool,
    pub labels_from_user: bool,
    pub buy_now_labels: Vec<String>,
    pub checkout_labels: CheckoutLabels,
}

impl MarketProfile {
    /// SHA-256 fingerprint (first 32 hex chars) of the exact origin and label contract.
    /// Any change to any label automatically invalidates any saved `doctor` pass.
    pub fn labels_hash(&self) -> String {
        let payload = serde_json::json!({
            "origin": self.origin,
            "buyNow": self.buy_now_labels,
            "checkout": {
                "pay": self.checkout_labels.pay,
                "totalToPay": self.checkout_labels.total_to_pay,
                "paymentMethod": self.checkout_labels.payment_method,
                "addAddress": self.checkout_labels.add_address,
            }
        });
        let mut hasher = Sha256::new();
        hasher.update(payload.to_string().as_bytes());
        let digest = hex::encode(hasher.finalize());
        digest[..32].to_string()
    }
}

/// Persisted `doctor` verification proof for one market.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorPass {
    pub market: String,
    pub tool_version: String,
    pub probe_fingerprint: String,
    pub labels_hash: String,
    pub hold_passed: bool,
    pub pay_passed: bool,
    pub verified_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorScope {
    Hold,
    Pay,
}

/// Checks whether a stored `doctor` pass is still valid for the exact running
/// binary version, probe implementation fingerprint, and market label hash.
pub fn doctor_pass_is_current(
    pass: Option<&DoctorPass>,
    profile: &MarketProfile,
    tool_version: &str,
    probe_fingerprint: &str,
    scope: DoctorScope,
) -> bool {
    let Some(pass) = pass else {
        return false;
    };
    if tool_version.is_empty() || tool_version == "unknown" {
        return false;
    }
    if probe_fingerprint.is_empty() || probe_fingerprint == "unknown" {
        return false;
    }
    if pass.tool_version != tool_version {
        return false;
    }
    if pass.probe_fingerprint != probe_fingerprint {
        return false;
    }
    if pass.labels_hash != profile.labels_hash() {
        return false;
    }
    if !pass.hold_passed {
        return false;
    }
    match scope {
        DoctorScope::Hold => true,
        DoctorScope::Pay => pass.pay_passed,
    }
}

/// Labels that MUST NEVER be clicked as `Buy now`.
/// Includes localized Pay, Confirm, Place order, Make an offer, Ask seller, and Bundle controls.
pub const DENY_LABELS: &[&str] = &[
    "pay",
    "pay now",
    "payer",
    "bezahlen",
    "zahlen",
    "pagar",
    "pagare",
    "betalen",
    "zapłać",
    "confirm",
    "confirmer",
    "bestätigen",
    "bevestigen",
    "confirmar",
    "confermare",
    "place order",
    "commander",
    "make an offer",
    "faire une offre",
    "angebot machen",
    "een bod doen",
    "fai un'offerta",
    "hacer una oferta",
    "złóż ofertę",
    "ask seller",
    "ask the seller",
    "message seller",
    "contacter le vendeur",
    "nachricht senden",
    "bundle",
    "shop bundles",
    "buy bundle",
    "create a bundle",
    "créer un lot",
    "paket erstellen",
    "crea un set",
    "comprar lote",
    "pakket samenstellen",
    "kup w zestawie",
];

pub fn normalize_label(value: &str) -> String {
    let nfc: String = value.nfc().collect();
    let mut out = String::with_capacity(nfc.len());
    let mut prev_space = true;
    for ch in nfc.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn deny_set() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| DENY_LABELS.iter().map(|s| normalize_label(s)).collect())
}

/// True when the whole label (not a substring) matches a denied button control.
pub fn is_denied_label(label: &str) -> bool {
    let norm = normalize_label(label);
    let stripped: String = norm
        .chars()
        .map(|c| match c {
            '.' | ',' | ';' | ':' | '!' | '?' | '(' | ')' | '"' | '\'' => ' ',
            other => other,
        })
        .collect();
    let compact = normalize_label(&stripped);
    deny_set().contains(&compact)
}

pub fn normalize_market_code(value: &str) -> String {
    value.trim().to_ascii_uppercase()
}

fn clean_label(value: Option<&str>, field: &str) -> Result<Option<String>, MarketError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let len = trimmed.chars().count();
    if len > 80 || trimmed.chars().any(|c| c.is_control() || c == '<' || c == '>') {
        return Err(MarketError::InvalidLabel {
            field: field.to_string(),
        });
    }
    Ok(Some(trimmed.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn mk(
    code: &str,
    tld: &str,
    currency: &str,
    buy_now: &[&str],
    number: NumberFormat,
    pay_eligible: bool,
    locked_labels: bool,
    checkout_labels: CheckoutLabels,
) -> MarketProfile {
    let host = format!("www.vinted.{tld}");
    let origin = format!("https://{host}");
    MarketProfile {
        code: code.to_string(),
        host,
        origin,
        currency: currency.to_string(),
        number,
        pay_eligible,
        locked_labels,
        labels_from_user: false,
        buy_now_labels: buy_now.iter().map(|s| (*s).to_string()).collect(),
        checkout_labels,
    }
}

fn uk_checkout_labels() -> CheckoutLabels {
    CheckoutLabels {
        pay: Some("Pay".to_string()),
        total_to_pay: Some("Total to pay".to_string()),
        payment_method: Some("Bank card Use a credit or debit card".to_string()),
        add_address: Some("Add your address".to_string()),
    }
}

fn extensible_checkout_labels(
    pay: &str,
    total_to_pay: &str,
    payment_method: &str,
    add_address: &str,
) -> CheckoutLabels {
    CheckoutLabels {
        pay: Some(pay.to_string()),
        total_to_pay: Some(total_to_pay.to_string()),
        payment_method: Some(payment_method.to_string()),
        add_address: Some(add_address.to_string()),
    }
}

/// Complete static 27-market Vinted registry.
pub fn market_table() -> &'static HashMap<String, MarketProfile> {
    static TABLE: OnceLock<HashMap<String, MarketProfile>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let entries = vec![
            mk(
                "UK",
                "co.uk",
                "GBP",
                &["Buy now"],
                POINT_FORMAT,
                true,
                true,
                uk_checkout_labels(),
            ),
            mk(
                "US",
                "com",
                "USD",
                &["Buy now"],
                POINT_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Pay",
                    "Total to pay",
                    "Bank card Use a credit or debit card",
                    "Add your address",
                ),
            ),
            mk(
                "AU",
                "com.au",
                "AUD",
                &["Buy now"],
                POINT_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Pay",
                    "Total to pay",
                    "Bank card Use a credit or debit card",
                    "Add your address",
                ),
            ),
            mk(
                "FR",
                "fr",
                "EUR",
                &["Acheter"],
                COMMA_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Payer",
                    "Total à payer",
                    "Carte bancaire",
                    "Ajoute ton adresse",
                ),
            ),
            mk(
                "DE",
                "de",
                "EUR",
                &["Kaufen"],
                COMMA_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Bezahlen",
                    "Gesamtbetrag",
                    "Bankkarte",
                    "Adresse hinzufügen",
                ),
            ),
            mk(
                "IT",
                "it",
                "EUR",
                &["Acquista"],
                COMMA_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Paga",
                    "Totale da pagare",
                    "Carta bancaria",
                    "Aggiungi il tuo indirizzo",
                ),
            ),
            mk(
                "ES",
                "es",
                "EUR",
                &["Comprar"],
                COMMA_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Pagar",
                    "Total a pagar",
                    "Tarjeta bancaria",
                    "Añade tu dirección",
                ),
            ),
            mk(
                "NL",
                "nl",
                "EUR",
                &["Kopen"],
                COMMA_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Betalen",
                    "Totaal te betalen",
                    "Bankpas",
                    "Voeg je adres toe",
                ),
            ),
            mk(
                "PL",
                "pl",
                "PLN",
                &["Kup teraz"],
                COMMA_FORMAT,
                true,
                false,
                extensible_checkout_labels(
                    "Zapłać",
                    "Łącznie do zapłaty",
                    "Karta płatnicza",
                    "Dodaj adres",
                ),
            ),
            mk("IE", "ie", "EUR", &["Buy now"], POINT_FORMAT, false, false, CheckoutLabels::default()),
            mk("BE", "be", "EUR", &["Acheter"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("LU", "lu", "EUR", &["Acheter"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("AT", "at", "EUR", &["Kaufen"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("PT", "pt", "EUR", &["Comprar"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("CZ", "cz", "CZK", &["Koupit"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("SK", "sk", "EUR", &["Kúpiť"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("LT", "lt", "EUR", &["Pirkti"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("LV", "lv", "EUR", &["Pirkt"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("HU", "hu", "HUF", &["Vásárlás most"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("RO", "ro", "RON", &["Cumpără acum"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("HR", "hr", "EUR", &["Kupi odmah"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("SI", "si", "EUR", &["Kupi zdaj"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("FI", "fi", "EUR", &["Osta nyt"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("SE", "se", "SEK", &["Köp nu"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("DK", "dk", "DKK", &["Køb nu"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("GR", "gr", "EUR", &["Αγόρασε τώρα"], COMMA_FORMAT, false, false, CheckoutLabels::default()),
            mk("EE", "ee", "EUR", &[], COMMA_FORMAT, false, false, CheckoutLabels::default()),
        ];
        debug_assert_eq!(entries.len(), 27);
        entries.into_iter().map(|m| (m.code.clone(), m)).collect()
    })
}

pub fn get_market(code: &str) -> Option<&'static MarketProfile> {
    let key = normalize_market_code(code);
    market_table().get(&key)
}

/// Returns all 27 supported Vinted market codes in deterministic display order
/// (major markets first, followed by remaining European markets alphabetically).
pub fn all_market_codes() -> Vec<String> {
    const FEATURED: &[&str] = &["UK", "FR", "DE", "IT", "ES", "NL", "PL", "US", "AU"];
    let table = market_table();
    let mut codes: Vec<String> = table.keys().cloned().collect();
    codes.sort_by(|a, b| {
        let pa = FEATURED.iter().position(|f| f == &a.as_str()).unwrap_or(999);
        let pb = FEATURED.iter().position(|f| f == &b.as_str()).unwrap_or(999);
        pa.cmp(&pb).then_with(|| a.cmp(b))
    });
    codes
}

pub fn market_from_url(raw_url: &str) -> Option<&'static MarketProfile> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let canonical = if host.starts_with("www.") {
        host
    } else {
        format!("www.{host}")
    };
    market_table().values().find(|m| m.host == canonical)
}

pub fn resolve_market_profile(
    code: &str,
    overrides: &HashMap<String, MarketLabelOverride>,
) -> Result<MarketProfile, MarketError> {
    let key = normalize_market_code(code);
    let base = market_table()
        .get(&key)
        .ok_or_else(|| MarketError::UnknownMarket(code.to_string()))?;

    let own = overrides
        .get(&base.code)
        .or_else(|| overrides.get(&base.code.to_ascii_lowercase()));

    let Some(own) = own else {
        return Ok(base.clone());
    };

    if base.locked_labels {
        return Err(MarketError::LockedMarketOverride(base.code.clone()));
    }

    let buy_now_labels = match own.buy_now.as_deref() {
        None => base.buy_now_labels.clone(),
        Some(raw) => match clean_label(Some(raw), &format!("{} buy_now", base.code))? {
            Some(lbl) => vec![lbl],
            None => Vec::new(),
        },
    };
    for lbl in &buy_now_labels {
        if is_denied_label(lbl) {
            return Err(MarketError::DeniedBuyNowLabel(base.code.clone()));
        }
    }

    let checkout_labels = CheckoutLabels {
        pay: clean_label(own.pay.as_deref(), &format!("{} pay", base.code))?
            .or_else(|| base.checkout_labels.pay.clone()),
        total_to_pay: clean_label(
            own.total_to_pay.as_deref(),
            &format!("{} total_to_pay", base.code),
        )?
        .or_else(|| base.checkout_labels.total_to_pay.clone()),
        payment_method: clean_label(
            own.payment_method.as_deref(),
            &format!("{} payment_method", base.code),
        )?
        .or_else(|| base.checkout_labels.payment_method.clone()),
        add_address: clean_label(
            own.add_address.as_deref(),
            &format!("{} add_address", base.code),
        )?
        .or_else(|| base.checkout_labels.add_address.clone()),
    };

    let pay_eligible = base.pay_eligible || checkout_labels.is_complete_for_pay();

    Ok(MarketProfile {
        buy_now_labels,
        checkout_labels,
        pay_eligible,
        labels_from_user: true,
        ..base.clone()
    })
}

/// Exact-origin test: HTTPS, exact host, no port, no userinfo.
pub fn url_matches_profile(raw_url: &str, profile: &MarketProfile) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.host_str() == Some(profile.host.as_str())
}

/// Extracts numeric listing ID from `/items/<digits>` (with optional `-slug` or `/`).
pub fn extract_listing_id(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    let path = parsed.path();
    let rest = path
        .strip_prefix("/items/")
        .or_else(|| path.strip_prefix("/ITEMS/"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let after = &rest[digits.len()..];
    if after.is_empty() || after.starts_with('-') || after.starts_with('/') {
        Some(digits)
    } else {
        None
    }
}

pub fn is_allowed_listing_url(raw_url: &str, item_id: &str, profile: &MarketProfile) -> bool {
    !item_id.is_empty()
        && url_matches_profile(raw_url, profile)
        && extract_listing_id(raw_url).as_deref() == Some(item_id)
}

/// Positive checkout navigation boundary: exact origin AND exact `/checkout` path.
pub fn is_allowed_checkout_url(raw_url: &str, profile: &MarketProfile) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    url_matches_profile(raw_url, profile) && parsed.path() == "/checkout"
}

pub fn normalize_currency(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    match trimmed {
        "£" => return Some("GBP"),
        "€" => return Some("EUR"),
        "$" => return Some("USD"),
        _ => {}
    }
    let letters: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    match letters.as_str() {
        "GBP" | "UKP" => Some("GBP"),
        "EUR" => Some("EUR"),
        "USD" => Some("USD"),
        "AUD" => Some("AUD"),
        "PLN" => Some("PLN"),
        "CZK" => Some("CZK"),
        "HUF" => Some("HUF"),
        "RON" => Some("RON"),
        "SEK" => Some("SEK"),
        "DKK" => Some("DKK"),
        _ => None,
    }
}

fn market_symbols(currency: &str) -> &'static [&'static str] {
    match currency {
        "GBP" => &["£"],
        "EUR" => &["€"],
        "USD" => &["$"],
        "AUD" => &["A$", "AU$", "$"],
        "PLN" => &["zł"],
        "CZK" => &["Kč"],
        "HUF" => &["Ft"],
        "RON" => &["lei"],
        "SEK" | "DKK" => &["kr"],
        _ => &[],
    }
}

pub fn currency_from_text(text: &str, market_currency: Option<&str>) -> Option<&'static str> {
    if let Some(mc) = market_currency {
        if market_symbols(mc).iter().any(|sym| text.contains(sym)) {
            return normalize_currency(mc);
        }
    }
    if text.contains('£') {
        return Some("GBP");
    }
    if text.contains('€') {
        return Some("EUR");
    }
    if text.contains('$') {
        return Some("USD");
    }
    for token in text.split(|c: char| !c.is_ascii_alphabetic()) {
        if token.len() == 3 {
            if let Some(cur) = normalize_currency(token) {
                return Some(cur);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMoney {
    pub amount_minor: i64,
    pub currency: String,
}

fn has_negative_sign_near_amount(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == '-' || c == '\u{2212}' {
            // Check next non-whitespace char: digit or currency symbol -> negative price!
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len()
                && (chars[j].is_ascii_digit()
                    || matches!(chars[j], '£' | '€' | '$' | 'A' | 'G' | 'E' | 'U' | 'P' | 'C' | 'H' | 'R' | 'S' | 'D'))
            {
                return true;
            }
        }
    }
    false
}

/// Validates strict thousands grouping (e.g. `1,234,567` or `1.234.567`) and returns plain digits.
fn strip_strict_thousands(whole: &str, sep: char) -> Option<String> {
    if !whole.contains(sep) {
        if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(whole.to_string());
    }
    let parts: Vec<&str> = whole.split(sep).collect();
    if parts.len() < 2 {
        return None;
    }
    if parts[0].is_empty() || parts[0].len() > 3 || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    for &p in &parts[1..] {
        if p.len() != 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    Some(parts.concat())
}

/// Fail-closed major-unit decimal parser supporting both `.` and European `,` decimals
/// while rejecting negative signs, 100x misparses, and ambiguous grouping (e.g. `"1,200"`).
pub fn decimal_to_minor(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('-') || trimmed.contains('\u{2212}') {
        return None;
    }
    let trimmed = trimmed.strip_prefix('+').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return None;
    }

    // Strip space/NBSP thousands grouping strictly
    let unspaced = strip_space_grouping(trimmed)?;

    let last_comma = unspaced.rfind(',');
    let last_dot = unspaced.rfind('.');

    let (whole_digits, frac_opt): (String, Option<&str>) = match (last_dot, last_comma) {
        (Some(d), Some(c)) => {
            if c > d {
                // European: "1.234,50" -> '.' thousands, ',' decimal
                let whole = strip_strict_thousands(&unspaced[..c], '.')?;
                let frac = &unspaced[c + 1..];
                (whole, Some(frac))
            } else {
                // Anglo: "1,234.50" -> ',' thousands, '.' decimal
                let whole = strip_strict_thousands(&unspaced[..d], ',')?;
                let frac = &unspaced[d + 1..];
                (whole, Some(frac))
            }
        }
        (None, Some(c)) => {
            let comma_count = unspaced.matches(',').count();
            if comma_count > 1 {
                // Must be strict thousands like "1,234,567"
                let whole = strip_strict_thousands(&unspaced, ',')?;
                (whole, None)
            } else {
                let tail = &unspaced[c + 1..];
                if tail.len() == 1 || tail.len() == 2 {
                    // Unambiguous European decimal like "12,50" -> 1250 minor
                    let whole = &unspaced[..c];
                    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    (whole.to_string(), Some(tail))
                } else {
                    // Fail closed on ambiguous strings like "1,200" (could be 1.20 or 1200)
                    return None;
                }
            }
        }
        (Some(d), None) => {
            let dot_count = unspaced.matches('.').count();
            if dot_count > 1 {
                // Must be strict thousands like "1.234.567"
                let whole = strip_strict_thousands(&unspaced, '.')?;
                (whole, None)
            } else {
                let tail = &unspaced[d + 1..];
                if tail.len() == 1 || tail.len() == 2 {
                    let whole = &unspaced[..d];
                    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    (whole.to_string(), Some(tail))
                } else {
                    // Fail closed on 3+ digits after dot (e.g. "1.200" or "12.500")
                    return None;
                }
            }
        }
        (None, None) => {
            if !unspaced.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (unspaced, None)
        }
    };

    let whole_val: i64 = whole_digits.parse().ok()?;
    let frac_val: i64 = match frac_opt {
        None => 0,
        Some(f) => {
            if f.is_empty() || f.len() > 2 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let padded = if f.len() == 1 {
                format!("{f}0")
            } else {
                f.to_string()
            };
            padded.parse().ok()?
        }
    };
    whole_val.checked_mul(100)?.checked_add(frac_val)
}

fn strip_space_grouping(source: &str) -> Option<String> {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    for (i, &c) in chars.iter().enumerate() {
        if matches!(c, ' ' | '\u{00a0}' | '\u{202f}') {
            let valid_group = i > 0
                && chars[i - 1].is_ascii_digit()
                && i + 3 < chars.len()
                && chars[i + 1].is_ascii_digit()
                && chars[i + 2].is_ascii_digit()
                && chars[i + 3].is_ascii_digit()
                && (i + 4 >= chars.len() || !chars[i + 4].is_ascii_digit());
            if valid_group {
                continue;
            } else {
                return None;
            }
        }
        out.push(c);
    }
    Some(out)
}

/// Locale-aware normalizer: strips `fmt.group` ONLY when preceded by a digit and followed by
/// EXACTLY 3 digits (not a 4th). Fails closed (`None`) if `fmt.group` is followed by 1–2 digits
/// so `"12.50 €"` on EU COMMA format or `"£12,50"` on UK POINT format can NEVER become 100x!
fn localized_number_text(source: &str, format: Option<NumberFormat>) -> Option<String> {
    if has_negative_sign_near_amount(source) {
        return None;
    }
    let fmt = format.unwrap_or(POINT_FORMAT);
    let chars: Vec<char> = source.chars().collect();
    let mut unspaced = String::with_capacity(source.len());
    for (i, &c) in chars.iter().enumerate() {
        let is_group_space = matches!(c, ' ' | '\u{00a0}' | '\u{202f}');
        if is_group_space
            && i > 0
            && chars[i - 1].is_ascii_digit()
            && i + 3 < chars.len()
            && chars[i + 1].is_ascii_digit()
            && chars[i + 2].is_ascii_digit()
            && chars[i + 3].is_ascii_digit()
            && (i + 4 >= chars.len() || !chars[i + 4].is_ascii_digit())
        {
            continue;
        }
        unspaced.push(c);
    }

    let uchars: Vec<char> = unspaced.chars().collect();
    let mut normalized = String::with_capacity(unspaced.len());
    for (i, &c) in uchars.iter().enumerate() {
        if c == fmt.group && fmt.group != fmt.decimal {
            let prev_digit = i > 0 && uchars[i - 1].is_ascii_digit();
            // Count consecutive trailing digits after this separator
            let mut trailing = 0usize;
            while i + 1 + trailing < uchars.len()
                && uchars[i + 1 + trailing].is_ascii_digit()
            {
                trailing += 1;
            }
            if prev_digit && trailing == 3 {
                // Valid thousands separator -> strip
                continue;
            } else if prev_digit && (trailing == 1 || trailing == 2) {
                // Wrong locale decimal separator (e.g. "12.50 €" on EU or "£12,50" on UK):
                // MUST fail closed rather than turning 12.50 into 1250.00!
                return None;
            } else if prev_digit && trailing > 0 {
                // Malformed grouping (e.g. 4 digits after group sep) -> fail closed
                return None;
            } else {
                normalized.push(c);
            }
        } else if c == fmt.decimal {
            normalized.push('.');
        } else {
            normalized.push(c);
        }
    }
    Some(normalized)
}

fn parse_money_from_text_only(source: &str, format: Option<NumberFormat>) -> Option<i64> {
    let normalized = localized_number_text(source, format)?;
    let mut matches: Vec<String> = Vec::new();
    let bytes = normalized.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                let frac_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let frac_len = i - frac_start;
                if frac_len == 0 || frac_len > 2 {
                    return None;
                }
            }
            matches.push(normalized[start..i].to_string());
        } else {
            i += 1;
        }
    }
    if matches.len() != 1 {
        return None;
    }
    decimal_to_minor(&matches[0])
}

/// Fail-closed money parser:
/// - Rejects negative amounts (both `-` and Unicode `−`).
/// - Rejects locale-mismatched separators (prevents 100x misparse).
/// - When both `amount_attr` and visible `text` carry amounts, REQUIRES exact equality.
pub fn parse_money(
    text: &str,
    amount_attr: Option<&str>,
    currency_attr: Option<&str>,
    format: Option<NumberFormat>,
    market_currency: Option<&str>,
) -> Option<ParsedMoney> {
    let source = text.trim();
    if has_negative_sign_near_amount(source) {
        return None;
    }

    let currency = currency_attr
        .and_then(normalize_currency)
        .or_else(|| currency_from_text(source, market_currency))?;

    let attr_trimmed = amount_attr.map(str::trim).filter(|s| !s.is_empty());
    let from_attr = match attr_trimmed {
        Some(attr) => Some(decimal_to_minor(attr)?), // non-empty unparseable attr fails closed
        None => None,
    };

    let text_has_digits = source.chars().any(|c| c.is_ascii_digit());
    let from_text = if text_has_digits {
        Some(parse_money_from_text_only(source, format)?)
    } else {
        None
    };

    let amount_minor = match (from_attr, from_text) {
        (Some(a), Some(t)) => {
            if a != t {
                return None;
            }
            a
        }
        (Some(a), None) => a,
        (None, Some(t)) => t,
        (None, None) => return None,
    };

    Some(ParsedMoney {
        amount_minor,
        currency: currency.to_string(),
    })
}

/// Bound market set for a running Magpie v2 instance.
#[derive(Debug, Clone)]
pub struct MarketRegistry {
    profiles: HashMap<String, MarketProfile>,
    ordered_codes: Vec<String>,
}

impl MarketRegistry {
    pub fn new(
        markets: &[String],
        overrides: &HashMap<String, MarketLabelOverride>,
    ) -> Result<Self, MarketError> {
        if markets.is_empty() {
            return Err(MarketError::EmptyMarkets);
        }
        let mut profiles = HashMap::with_capacity(markets.len());
        let mut ordered_codes = Vec::with_capacity(markets.len());
        for entry in markets {
            let profile = resolve_market_profile(entry, overrides)?;
            if !profiles.contains_key(&profile.code) {
                ordered_codes.push(profile.code.clone());
                profiles.insert(profile.code.clone(), profile);
            }
        }
        Ok(Self {
            profiles,
            ordered_codes,
        })
    }

    pub fn uk() -> Self {
        Self::new(&["UK".to_string()], &HashMap::new()).expect("UK market exists")
    }

    pub fn codes(&self) -> &[String] {
        &self.ordered_codes
    }

    pub fn profiles(&self) -> Vec<&MarketProfile> {
        self.ordered_codes
            .iter()
            .filter_map(|c| self.profiles.get(c))
            .collect()
    }

    pub fn profile(&self, code: &str) -> Option<&MarketProfile> {
        self.profiles.get(&normalize_market_code(code))
    }

    pub fn profile_for_url(&self, raw_url: &str) -> Option<&MarketProfile> {
        self.profiles
            .values()
            .find(|p| url_matches_profile(raw_url, p))
    }

    pub fn is_allowed_url(&self, raw_url: &str) -> bool {
        self.profile_for_url(raw_url).is_some()
    }

    pub fn origins(&self) -> Vec<&str> {
        self.profiles().into_iter().map(|p| p.origin.as_str()).collect()
    }

    pub fn mode_allowed(
        &self,
        code: &str,
        requires_hold_doctor: bool,
        requires_pay_doctor: bool,
        doctor_pass: Option<&DoctorPass>,
        tool_version: &str,
        probe_fingerprint: &str,
    ) -> Result<&MarketProfile, &'static str> {
        let Some(profile) = self.profile(code) else {
            return Err("market_not_bound");
        };
        if !requires_hold_doctor && !requires_pay_doctor {
            return Ok(profile);
        }
        if profile.buy_now_labels.is_empty() {
            return Err("market_buy_label_missing");
        }
        if profile.buy_now_labels.iter().any(|l| is_denied_label(l)) {
            return Err("buy_label_denied");
        }
        if requires_hold_doctor
            && !doctor_pass_is_current(
                doctor_pass,
                profile,
                tool_version,
                probe_fingerprint,
                DoctorScope::Hold,
            )
        {
            return Err("market_needs_doctor");
        }
        if requires_pay_doctor {
            if !profile.pay_eligible || !profile.checkout_labels.is_complete_for_pay() {
                return Err("market_unverified_no_pay");
            }
            if !doctor_pass_is_current(
                doctor_pass,
                profile,
                tool_version,
                probe_fingerprint,
                DoctorScope::Pay,
            ) {
                return Err("market_needs_pay_check");
            }
        }
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_27_markets_registered() {
        assert_eq!(market_table().len(), 27);
        for code in [
            "UK", "FR", "DE", "IT", "ES", "NL", "BE", "AT", "PL", "CZ", "SK", "LT", "LV", "HU",
            "RO", "HR", "SI", "FI", "SE", "DK", "GR", "IE", "PT", "LU", "EE", "US", "AU",
        ] {
            let m = get_market(code).expect(code);
            assert!(m.origin.starts_with("https://www.vinted."));
        }
        assert!(get_market("UK").unwrap().locked_labels);
        assert!(get_market("EE").unwrap().buy_now_labels.is_empty());
    }

    #[test]
    fn deny_list_blocks_offer_ask_bundle_and_pay() {
        assert!(is_denied_label("Make an offer"));
        assert!(is_denied_label("Ask seller"));
        assert!(is_denied_label("Bundle"));
        assert!(is_denied_label("Pay now!"));
        assert!(is_denied_label("Payer"));
        assert!(!is_denied_label("Buy now"));
        assert!(!is_denied_label("Acheter"));
        assert!(!is_denied_label("Kup teraz"));
    }

    #[test]
    fn uk_labels_cannot_be_overridden() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "UK".to_string(),
            MarketLabelOverride {
                buy_now: Some("Buy now".to_string()),
                ..Default::default()
            },
        );
        assert!(matches!(
            resolve_market_profile("UK", &overrides),
            Err(MarketError::LockedMarketOverride(_))
        ));
    }

    #[test]
    fn money_parsing_prevents_100x_misparses_negatives_and_attr_mismatch() {
        // Valid UK & EU
        assert_eq!(
            parse_money("£12.50", None, None, Some(POINT_FORMAT), Some("GBP")),
            Some(ParsedMoney { amount_minor: 1250, currency: "GBP".to_string() })
        );
        assert_eq!(
            parse_money("1 234,50 zł", None, None, Some(COMMA_FORMAT), Some("PLN")),
            Some(ParsedMoney { amount_minor: 123450, currency: "PLN".to_string() })
        );
        assert_eq!(
            parse_money("1.234,50 €", None, None, Some(COMMA_FORMAT), Some("EUR")),
            Some(ParsedMoney { amount_minor: 123450, currency: "EUR".to_string() })
        );
        assert_eq!(decimal_to_minor("12,50"), Some(1250));
        assert_eq!(decimal_to_minor("1.234,50"), Some(123450));
        assert_eq!(decimal_to_minor("1,234.50"), Some(123450));

        // 100x misparse prevention: wrong locale separator MUST fail closed
        assert_eq!(parse_money("12.50 €", None, None, Some(COMMA_FORMAT), Some("EUR")), None);
        assert_eq!(parse_money("£12,50", None, None, Some(POINT_FORMAT), Some("GBP")), None);
        assert_eq!(decimal_to_minor("1,200"), None);

        // Negative signs rejected (ASCII '-' and Unicode minus '−')
        assert_eq!(decimal_to_minor("-12.50"), None);
        assert_eq!(decimal_to_minor("−12,50"), None);
        assert_eq!(parse_money("-£12.50", None, None, Some(POINT_FORMAT), Some("GBP")), None);
        assert_eq!(parse_money("£-12.50", None, None, Some(POINT_FORMAT), Some("GBP")), None);
        assert_eq!(parse_money("−12,50 €", None, None, Some(COMMA_FORMAT), Some("EUR")), None);

        // Attribute vs visible text mismatch fails closed; equality passes
        assert_eq!(
            parse_money("£20.00", Some("12.50"), None, Some(POINT_FORMAT), Some("GBP")),
            None
        );
        assert_eq!(
            parse_money("£12.50", Some("12.50"), None, Some(POINT_FORMAT), Some("GBP")),
            Some(ParsedMoney { amount_minor: 1250, currency: "GBP".to_string() })
        );
        // Ambiguous two prices fail closed
        assert_eq!(
            parse_money("£12.50 £15.00", None, None, Some(POINT_FORMAT), Some("GBP")),
            None
        );
    }

    #[test]
    fn doctor_pass_invalidated_by_version_or_label_change() {
        let uk = get_market("UK").unwrap();
        let pass = DoctorPass {
            market: "UK".to_string(),
            tool_version: "2.0.0".to_string(),
            probe_fingerprint: "abc123".to_string(),
            labels_hash: uk.labels_hash(),
            hold_passed: true,
            pay_passed: true,
            verified_at: "2026-12-26T00:00:00Z".to_string(),
        };
        assert!(doctor_pass_is_current(Some(&pass), uk, "2.0.0", "abc123", DoctorScope::Pay));
        assert!(!doctor_pass_is_current(Some(&pass), uk, "2.0.1", "abc123", DoctorScope::Hold));
        assert!(!doctor_pass_is_current(Some(&pass), uk, "2.0.0", "different_probe", DoctorScope::Hold));
    }
}
