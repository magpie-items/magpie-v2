//! Pre-compiled ultra-low-latency rule & policy engine (`< 50 µs` per item).
//!
//! All case/diacritic folding for rule terms happens once at compile time.
//! On the hot path, ASCII inputs avoid Unicode normalization allocations entirely
//! and reuse stack/local scratch buffers so matching runs in single-digit microseconds.

use crate::config::{ExecutionMode, PurchaseConfig, RuntimeLimits};
use crate::markets::MarketRegistry;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

pub const MAX_TERMS_PER_FIELD: usize = 50;
pub const MAX_TERM_LENGTH: usize = 80;

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleReason {
    MarketNotAllowed,
    CurrencyNotAllowed,
    SearchNotAllowed,
    SearchPaused,
    EventNotFresh,
    PriceUnreadable,
    ItemPriceExceedsLimit,
    OverMaxPrice,
    UnderMinPrice,
    CurrencyMismatch,
    BrandMismatch,
    SizeMismatch,
    ConditionMismatch,
    TitleMissingRequiredTerm,
    TitleHasExcludedTerm,
    NewSellerBlocked,
    SellerReviewsTooLow,
    SellerRatingTooLow,
    SellerBlocked,
    SellerInfoMissing,
    EstimatedTotalExceedsLimit,
}

impl RuleReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MarketNotAllowed => "market_not_allowed",
            Self::CurrencyNotAllowed => "currency_not_allowed",
            Self::SearchNotAllowed => "search_not_allowed",
            Self::SearchPaused => "search_paused",
            Self::EventNotFresh => "event_not_fresh",
            Self::PriceUnreadable => "price_unreadable",
            Self::ItemPriceExceedsLimit => "item_price_exceeds_limit",
            Self::OverMaxPrice => "over_max_price",
            Self::UnderMinPrice => "under_min_price",
            Self::CurrencyMismatch => "currency_mismatch",
            Self::BrandMismatch => "brand_mismatch",
            Self::SizeMismatch => "size_mismatch",
            Self::ConditionMismatch => "condition_mismatch",
            Self::TitleMissingRequiredTerm => "title_missing_required_term",
            Self::TitleHasExcludedTerm => "title_has_excluded_term",
            Self::NewSellerBlocked => "new_seller_blocked",
            Self::SellerReviewsTooLow => "seller_reviews_too_low",
            Self::SellerRatingTooLow => "seller_rating_too_low",
            Self::SellerBlocked => "seller_blocked",
            Self::SellerInfoMissing => "seller_info_missing",
            Self::EstimatedTotalExceedsLimit => "estimated_total_exceeds_limit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemPriority {
    Normal = 0,
    PreAlert = 1,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    #[serde(default)]
    pub brands: Vec<String>,
    #[serde(default)]
    pub sizes: Vec<String>,
    #[serde(default)]
    pub conditions: Vec<String>,
    #[serde(default)]
    pub title_include_any: Vec<String>,
    #[serde(default)]
    pub title_exclude_all: Vec<String>,
    #[serde(default)]
    pub min_price_minor: Option<i64>,
    #[serde(default)]
    pub max_price_minor: Option<i64>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub hide_new_sellers: bool,
    #[serde(default)]
    pub min_seller_reviews: Option<u32>,
    #[serde(default)]
    pub min_seller_rating: Option<f64>,
    #[serde(default)]
    pub require_seller_info: bool,
    #[serde(default)]
    pub blocked_sellers: Vec<String>,
    #[serde(default)]
    pub max_estimated_total_minor: Option<i64>,
    #[serde(default)]
    pub estimated_shipping_minor: Option<i64>,
    #[serde(default)]
    pub highlight_words: Vec<String>,
    /// Quick per-search disarm flag: when true, alerts from this search are skipped even while armed.
    #[serde(default)]
    pub paused: bool,
    /// Optional per-search execution mode override (may downshift from global armed mode, never escalate).
    #[serde(default)]
    pub mode: Option<ExecutionMode>,
}

impl RuleDef {
    pub fn is_empty(&self) -> bool {
        self.brands.is_empty()
            && self.sizes.is_empty()
            && self.conditions.is_empty()
            && self.title_include_any.is_empty()
            && self.title_exclude_all.is_empty()
            && self.min_price_minor.is_none()
            && self.max_price_minor.is_none()
            && self
                .currency
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            && !self.hide_new_sellers
            && self.min_seller_reviews.is_none()
            && self.min_seller_rating.is_none()
            && !self.require_seller_info
            && self.blocked_sellers.is_empty()
            && self.max_estimated_total_minor.is_none()
            && self.estimated_shipping_minor.is_none()
            && self.highlight_words.is_empty()
            && !self.paused
            && self.mode.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    #[serde(default)]
    pub defaults: RuleDef,
    #[serde(default)]
    pub searches: HashMap<String, RuleDef>,
}

impl RulesConfig {
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_rule_def(&self.defaults, "rules.defaults")?;
        for (id, rule) in &self.searches {
            if id.is_empty()
                || id.len() > 15
                || id.starts_with('0')
                || !id.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(RuleError::Invalid(format!(
                    "rules.searches key '{id}' must be a positive numeric search ID"
                )));
            }
            validate_rule_def(rule, &format!("rules.searches.{id}"))?;
        }
        Ok(())
    }
}

fn validate_term_list(list: &[String], field: &str) -> Result<(), RuleError> {
    if list.len() > MAX_TERMS_PER_FIELD {
        return Err(RuleError::Invalid(format!(
            "{field} has more than {MAX_TERMS_PER_FIELD} entries"
        )));
    }
    for entry in list {
        let trimmed = entry.trim();
        if trimmed.chars().count() > MAX_TERM_LENGTH {
            return Err(RuleError::Invalid(format!(
                "{field} entries must be at most {MAX_TERM_LENGTH} characters"
            )));
        }
    }
    Ok(())
}

fn validate_rule_def(rule: &RuleDef, field: &str) -> Result<(), RuleError> {
    validate_term_list(&rule.brands, &format!("{field}.brands"))?;
    validate_term_list(&rule.sizes, &format!("{field}.sizes"))?;
    validate_term_list(&rule.conditions, &format!("{field}.conditions"))?;
    validate_term_list(&rule.title_include_any, &format!("{field}.title_include_any"))?;
    validate_term_list(&rule.title_exclude_all, &format!("{field}.title_exclude_all"))?;
    validate_term_list(&rule.blocked_sellers, &format!("{field}.blocked_sellers"))?;
    validate_term_list(&rule.highlight_words, &format!("{field}.highlight_words"))?;
    if let Some(min) = rule.min_price_minor {
        if min < 0 {
            return Err(RuleError::Invalid(format!(
                "{field}.min_price_minor must be >= 0"
            )));
        }
    }
    if let Some(max) = rule.max_price_minor {
        if max < 0 {
            return Err(RuleError::Invalid(format!(
                "{field}.max_price_minor must be >= 0"
            )));
        }
    }
    if let (Some(min), Some(max)) = (rule.min_price_minor, rule.max_price_minor) {
        if min > max {
            return Err(RuleError::Invalid(format!(
                "{field}.min_price_minor cannot exceed max_price_minor"
            )));
        }
    }
    if rule
        .min_seller_rating
        .is_some_and(|r| !r.is_finite() || !(0.0..=5.0).contains(&r))
    {
        return Err(RuleError::Invalid(format!(
            "{field}.min_seller_rating must be finite and within 0.0..=5.0"
        )));
    }
    if rule.max_estimated_total_minor.is_some_and(|m| m < 0) {
        return Err(RuleError::Invalid(format!(
            "{field}.max_estimated_total_minor must be >= 0"
        )));
    }
    if rule.estimated_shipping_minor.is_some_and(|s| s < 0) {
        return Err(RuleError::Invalid(format!(
            "{field}.estimated_shipping_minor must be >= 0"
        )));
    }
    if let Some(cur) = &rule.currency {
        let trimmed = cur.trim();
        if !trimmed.is_empty() && (trimmed.len() != 3 || !trimmed.bytes().all(|b| b.is_ascii_alphabetic())) {
            return Err(RuleError::Invalid(format!(
                "{field}.currency must be a 3-letter ISO code"
            )));
        }
    }
    Ok(())
}

/// Folds text into `out` (cleared first): ASCII fast-path uses zero extra allocations,
/// non-ASCII performs NFD diacritic stripping + lowercase + whitespace collapse.
#[inline]
pub fn fold_into(input: &str, out: &mut String) {
    out.clear();
    if input.is_ascii() {
        let mut prev_ws = true;
        for b in input.bytes() {
            if b.is_ascii_whitespace() {
                if !prev_ws {
                    out.push(' ');
                    prev_ws = true;
                }
            } else {
                out.push(b.to_ascii_lowercase() as char);
                prev_ws = false;
            }
        }
        if out.ends_with(' ') {
            out.pop();
        }
        return;
    }
    let mut prev_ws = true;
    for ch in input.nfd() {
        // Strip Unicode combining diacritical marks (Mn range and common combining blocks)
        if is_combining_mark(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
}

#[inline]
fn is_combining_mark(ch: char) -> bool {
    let cp = ch as u32;
    (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
}

pub fn fold_text(input: &str) -> String {
    let mut buf = String::with_capacity(input.len());
    fold_into(input, &mut buf);
    buf
}

fn compile_terms(raw: &[String]) -> Box<[String]> {
    let mut seen = HashSet::with_capacity(raw.len());
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let folded = fold_text(entry);
        if !folded.is_empty() && seen.insert(folded.clone()) {
            out.push(folded);
        }
    }
    out.into_boxed_slice()
}

/// Computes a conservative Vinted checkout total in minor units:
/// `item_price + ceil(5% of item_price) + 70 + estimated_shipping`.
/// Returns `None` on negative inputs or integer overflow.
#[inline]
pub fn estimate_checkout_total_minor(
    item_price_minor: i64,
    estimated_shipping_minor: i64,
) -> Option<i64> {
    if item_price_minor < 0 || estimated_shipping_minor < 0 {
        return None;
    }
    let fee = (item_price_minor.checked_mul(5)?.checked_add(99)? / 100).checked_add(70)?;
    item_price_minor
        .checked_add(fee)?
        .checked_add(estimated_shipping_minor)
}

/// Pre-compiled, immutable per-search rule evaluated in `< 5 µs`.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    brands: HashSet<String>,
    sizes: HashSet<String>,
    conditions: HashSet<String>,
    title_include_any: Box<[String]>,
    title_exclude_all: Box<[String]>,
    min_price_minor: Option<i64>,
    max_price_minor: Option<i64>,
    currency: Option<String>,
    hide_new_sellers: bool,
    min_seller_reviews: Option<u32>,
    min_seller_rating: Option<f64>,
    require_seller_info: bool,
    blocked_sellers: HashSet<String>,
    max_estimated_total_minor: Option<i64>,
    estimated_shipping_minor: Option<i64>,
    highlight_words: Box<[String]>,
    paused: bool,
    mode: Option<ExecutionMode>,
}

impl CompiledRule {
    fn from_def(def: &RuleDef) -> Self {
        Self {
            brands: compile_terms(&def.brands).into_vec().into_iter().collect(),
            sizes: compile_terms(&def.sizes).into_vec().into_iter().collect(),
            conditions: compile_terms(&def.conditions).into_vec().into_iter().collect(),
            title_include_any: compile_terms(&def.title_include_any),
            title_exclude_all: compile_terms(&def.title_exclude_all),
            min_price_minor: def.min_price_minor,
            max_price_minor: def.max_price_minor,
            currency: def
                .currency
                .as_deref()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| !c.is_empty()),
            hide_new_sellers: def.hide_new_sellers,
            min_seller_reviews: def.min_seller_reviews,
            min_seller_rating: def.min_seller_rating,
            require_seller_info: def.require_seller_info,
            blocked_sellers: compile_terms(&def.blocked_sellers)
                .into_vec()
                .into_iter()
                .collect(),
            max_estimated_total_minor: def.max_estimated_total_minor,
            estimated_shipping_minor: def.estimated_shipping_minor,
            highlight_words: compile_terms(&def.highlight_words),
            paused: def.paused,
            mode: def.mode,
        }
    }

    fn merge(base: &RuleDef, own: &RuleDef) -> Self {
        let mut blocked_sellers =
            Vec::with_capacity(base.blocked_sellers.len() + own.blocked_sellers.len());
        blocked_sellers.extend_from_slice(&base.blocked_sellers);
        blocked_sellers.extend_from_slice(&own.blocked_sellers);

        let mut highlight_words =
            Vec::with_capacity(base.highlight_words.len() + own.highlight_words.len());
        highlight_words.extend_from_slice(&base.highlight_words);
        highlight_words.extend_from_slice(&own.highlight_words);

        let merged = RuleDef {
            brands: if own.brands.is_empty() {
                base.brands.clone()
            } else {
                own.brands.clone()
            },
            sizes: if own.sizes.is_empty() {
                base.sizes.clone()
            } else {
                own.sizes.clone()
            },
            conditions: if own.conditions.is_empty() {
                base.conditions.clone()
            } else {
                own.conditions.clone()
            },
            title_include_any: if own.title_include_any.is_empty() {
                base.title_include_any.clone()
            } else {
                own.title_include_any.clone()
            },
            title_exclude_all: if own.title_exclude_all.is_empty() {
                base.title_exclude_all.clone()
            } else {
                own.title_exclude_all.clone()
            },
            min_price_minor: own.min_price_minor.or(base.min_price_minor),
            max_price_minor: own.max_price_minor.or(base.max_price_minor),
            currency: own
                .currency
                .as_ref()
                .filter(|s| !s.trim().is_empty())
                .cloned()
                .or_else(|| base.currency.clone()),
            hide_new_sellers: own.hide_new_sellers || base.hide_new_sellers,
            min_seller_reviews: own.min_seller_reviews.or(base.min_seller_reviews),
            min_seller_rating: own.min_seller_rating.or(base.min_seller_rating),
            require_seller_info: own.require_seller_info || base.require_seller_info,
            blocked_sellers,
            max_estimated_total_minor: own
                .max_estimated_total_minor
                .or(base.max_estimated_total_minor),
            estimated_shipping_minor: own
                .estimated_shipping_minor
                .or(base.estimated_shipping_minor),
            highlight_words,
            paused: own.paused || base.paused,
            mode: own.mode.or(base.mode),
        };
        Self::from_def(&merged)
    }
}

/// Borrowed item snapshot passed to the hot-path rule matcher (zero-copy!).
#[derive(Debug, Clone, Copy)]
pub struct MatchInput<'a> {
    pub search_id: &'a str,
    pub market: &'a str,
    pub currency: &'a str,
    pub title: &'a str,
    pub price_minor: Option<i64>,
    pub brand: Option<&'a str>,
    pub size: Option<&'a str>,
    pub condition: Option<&'a str>,
    pub condition_code: Option<&'a str>,
    pub seller_id: Option<&'a str>,
    pub seller_login: Option<&'a str>,
    pub seller_feedback_count: Option<u32>,
    pub seller_rating: Option<f64>,
    pub estimated_total_minor: Option<i64>,
    pub is_pre_alert: bool,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct MatchDecision {
    pub matched: bool,
    pub priority: ItemPriority,
    pub event_age_ms: i64,
    pub reasons: Vec<RuleReason>,
    pub estimated_total_minor: Option<i64>,
    pub highlighted_words: Vec<String>,
}

/// Reusable scratch buffer for zero-allocation hot-path matching across bursts.
#[derive(Default)]
pub struct MatchScratch {
    buf: String,
}

impl MatchScratch {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: String::with_capacity(cap),
        }
    }
}

/// Pre-compiled policy + per-search rule engine.
#[derive(Debug, Clone)]
pub struct CompiledEngine {
    market_allowlist: HashSet<String>,
    market_currencies: HashMap<String, String>,
    currency_allowlist: HashSet<String>,
    search_allowlist: HashSet<String>,
    max_event_age_ms: i64,
    max_item_price_minor: i64,
    max_checkout_total_minor: i64,
    max_daily_spend_minor: i64,
    max_daily_count: u32,
    max_hourly_checkouts: u32,
    min_seconds_between_attempts: u32,
    max_consecutive_failures: u32,
    enable_auto_submit: bool,
    default_rule: CompiledRule,
    search_rules: HashMap<String, CompiledRule>,
}

impl CompiledEngine {
    pub fn compile(
        purchase: &PurchaseConfig,
        search_allowlist: &[String],
        registry: &MarketRegistry,
    ) -> Result<Self, RuleError> {
        purchase.rules.validate()?;

        let mut market_allowlist = HashSet::with_capacity(registry.codes().len());
        let mut market_currencies = HashMap::with_capacity(registry.codes().len());
        let mut currency_allowlist = HashSet::with_capacity(registry.codes().len());
        for profile in registry.profiles() {
            market_allowlist.insert(profile.code.clone());
            market_currencies.insert(profile.code.clone(), profile.currency.clone());
            currency_allowlist.insert(profile.currency.clone());
        }

        let search_set: HashSet<String> = search_allowlist
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();

        let default_rule = CompiledRule::from_def(&purchase.rules.defaults);
        let mut search_rules = HashMap::with_capacity(purchase.rules.searches.len());
        for (sid, own) in &purchase.rules.searches {
            search_rules.insert(
                sid.clone(),
                CompiledRule::merge(&purchase.rules.defaults, own),
            );
        }

        Ok(Self {
            market_allowlist,
            market_currencies,
            currency_allowlist,
            search_allowlist: search_set,
            max_event_age_ms: purchase.max_event_age_ms,
            max_item_price_minor: purchase.max_item_price_minor,
            max_checkout_total_minor: purchase.max_checkout_total_minor,
            max_daily_spend_minor: purchase.max_daily_spend_minor,
            max_daily_count: purchase.max_daily_count,
            max_hourly_checkouts: purchase.max_hourly_checkouts,
            min_seconds_between_attempts: purchase.min_seconds_between_attempts,
            max_consecutive_failures: purchase.max_consecutive_failures,
            enable_auto_submit: purchase.enable_auto_submit,
            default_rule,
            search_rules,
        })
    }

    pub fn max_item_price_minor(&self) -> i64 {
        self.max_item_price_minor
    }
    pub fn max_checkout_total_minor(&self) -> i64 {
        self.max_checkout_total_minor
    }
    pub fn max_daily_spend_minor(&self) -> i64 {
        self.max_daily_spend_minor
    }
    pub fn max_daily_count(&self) -> u32 {
        self.max_daily_count
    }
    pub fn max_hourly_checkouts(&self) -> u32 {
        self.max_hourly_checkouts
    }
    pub fn min_seconds_between_attempts(&self) -> u32 {
        self.min_seconds_between_attempts
    }
    pub fn max_consecutive_failures(&self) -> u32 {
        self.max_consecutive_failures
    }

    /// Returns the stricter of `global_max` and any per-search `max_estimated_total_minor` cap.
    pub fn effective_max_checkout_total_minor(&self, search_id: &str, global_max: i64) -> i64 {
        let rule = self
            .search_rules
            .get(search_id)
            .unwrap_or(&self.default_rule);
        match rule.max_estimated_total_minor {
            Some(cap) if cap > 0 => global_max.min(cap),
            _ => global_max,
        }
    }

    /// Returns any per-search execution mode override configured for `search_id`.
    pub fn search_mode(&self, search_id: &str) -> Option<ExecutionMode> {
        self.search_rules
            .get(search_id)
            .unwrap_or(&self.default_rule)
            .mode
    }

    /// Pay gate mirroring Magpie v1: requires explicit `enable_auto_submit` AND all 4 positive caps.
    pub fn pay_gate_reason(&self, mode: ExecutionMode) -> Option<&'static str> {
        if !matches!(mode, ExecutionMode::TurboAutoPay) {
            return None;
        }
        if !self.enable_auto_submit {
            return Some("pay_not_enabled");
        }
        if self.max_item_price_minor <= 0
            || self.max_checkout_total_minor <= 0
            || self.max_daily_spend_minor <= 0
            || self.max_daily_count == 0
        {
            return Some("pay_limits_missing");
        }
        None
    }

    /// Pay gate evaluated against live runtime limits.
    pub fn pay_gate_reason_for_limits(
        &self,
        mode: ExecutionMode,
        limits: &RuntimeLimits,
    ) -> Option<&'static str> {
        if !matches!(mode, ExecutionMode::TurboAutoPay) {
            return None;
        }
        if !self.enable_auto_submit {
            return Some("pay_not_enabled");
        }
        if limits.max_item_price_minor <= 0
            || limits.max_checkout_total_minor <= 0
            || limits.max_daily_spend_minor <= 0
            || limits.max_daily_count == 0
        {
            return Some("pay_limits_missing");
        }
        None
    }

    /// Conservative reservation amount (checkout ceiling) because postage + buyer protection
    /// fee are unknown until the browser reaches `/checkout`.
    pub fn reservation_amount_minor(&self, item_price_minor: i64) -> i64 {
        Self::reservation_amount_minor_for_limits(self.max_checkout_total_minor, item_price_minor)
    }

    pub fn reservation_amount_minor_for_limits(
        max_checkout_total_minor: i64,
        item_price_minor: i64,
    ) -> i64 {
        max_checkout_total_minor.max(item_price_minor)
    }

    /// Final checkout ceiling & identity/price verification before Pay.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_final_total(
        &self,
        expected_item_id: &str,
        expected_currency: &str,
        expected_item_price_minor: i64,
        actual_item_id: &str,
        actual_currency: &str,
        actual_total_minor: i64,
        actual_item_price_minor: Option<i64>,
    ) -> Result<(), &'static str> {
        if !actual_currency.eq_ignore_ascii_case(expected_currency) {
            return Err("checkout_currency_mismatch");
        }
        if actual_total_minor < 0 {
            return Err("checkout_total_invalid");
        }
        if actual_total_minor > self.max_checkout_total_minor {
            return Err("checkout_total_exceeds_limit");
        }
        if actual_item_id != expected_item_id {
            return Err("checkout_item_mismatch");
        }
        if let Some(seen_price) = actual_item_price_minor {
            if seen_price < 0 {
                return Err("checkout_item_price_invalid");
            }
            if seen_price != expected_item_price_minor {
                return Err("checkout_item_price_changed");
            }
        }
        Ok(())
    }

    /// Hot-path rule evaluation. Returns EVERY failure reason.
    #[inline]
    pub fn evaluate(
        &self,
        item: &MatchInput<'_>,
        now: DateTime<Utc>,
        scratch: &mut MatchScratch,
    ) -> MatchDecision {
        self.evaluate_with_limits(
            item,
            now,
            scratch,
            self.max_item_price_minor,
            self.max_checkout_total_minor,
        )
    }

    /// Hot-path rule evaluation honoring live runtime spend ceilings.
    #[inline]
    pub fn evaluate_with_limits(
        &self,
        item: &MatchInput<'_>,
        now: DateTime<Utc>,
        scratch: &mut MatchScratch,
        max_item_price_minor: i64,
        max_checkout_total_minor: i64,
    ) -> MatchDecision {
        let mut reasons = Vec::new();

        // 1. Policy allowlists & freshness window
        let market_ok = self.market_allowlist.contains(item.market);
        if !market_ok {
            reasons.push(RuleReason::MarketNotAllowed);
        }
        let currency_ok = self.currency_allowlist.contains(item.currency);
        if !currency_ok {
            reasons.push(RuleReason::CurrencyNotAllowed);
        }
        // Fail closed on market <-> currency desync (e.g. UK item declaring EUR)
        if let Some(expected_cur) = self.market_currencies.get(item.market) {
            if !item.currency.eq_ignore_ascii_case(expected_cur) {
                reasons.push(RuleReason::CurrencyMismatch);
            }
        }
        if !self.search_allowlist.is_empty() && !self.search_allowlist.contains(item.search_id) {
            reasons.push(RuleReason::SearchNotAllowed);
        }

        let age_ms = (now - item.detected_at).num_milliseconds();
        if age_ms < -30_000 || age_ms > self.max_event_age_ms {
            reasons.push(RuleReason::EventNotFresh);
        }

        let rule = self
            .search_rules
            .get(item.search_id)
            .unwrap_or(&self.default_rule);

        if rule.paused {
            reasons.push(RuleReason::SearchPaused);
        }

        // 2. Price bounds (hard policy ceiling + narrowing rule bounds)
        match item.price_minor {
            None => reasons.push(RuleReason::PriceUnreadable),
            Some(p) if p < 0 => reasons.push(RuleReason::PriceUnreadable),
            Some(price) => {
                if price > max_item_price_minor {
                    reasons.push(RuleReason::ItemPriceExceedsLimit);
                }
                if let Some(max_p) = rule.max_price_minor {
                    if price > max_p {
                        reasons.push(RuleReason::OverMaxPrice);
                    }
                }
                if let Some(min_p) = rule.min_price_minor {
                    if price < min_p {
                        reasons.push(RuleReason::UnderMinPrice);
                    }
                }
            }
        }

        // 2b. Conservative estimated checkout total check
        let eff_est_total = match item.estimated_total_minor {
            Some(est) if est >= 0 => Some(est),
            _ => match item.price_minor {
                Some(price) if price >= 0 => {
                    estimate_checkout_total_minor(price, rule.estimated_shipping_minor.unwrap_or(0))
                }
                _ => None,
            },
        };
        let est_over_rule = rule
            .max_estimated_total_minor
            .zip(eff_est_total)
            .is_some_and(|(cap, est)| est > cap);
        let est_over_ceiling = item
            .estimated_total_minor
            .is_some_and(|est| est > max_checkout_total_minor);
        if est_over_rule || est_over_ceiling {
            reasons.push(RuleReason::EstimatedTotalExceedsLimit);
        }

        // 3. Rule-specific currency narrowing
        if let Some(req_cur) = &rule.currency {
            if !item.currency.eq_ignore_ascii_case(req_cur) {
                reasons.push(RuleReason::CurrencyMismatch);
            }
        }

        // 4. Brand exact match (folded)
        if !rule.brands.is_empty() {
            let matched = match item.brand {
                Some(b) => {
                    fold_into(b, &mut scratch.buf);
                    !scratch.buf.is_empty() && rule.brands.contains(scratch.buf.as_str())
                }
                None => false,
            };
            if !matched {
                reasons.push(RuleReason::BrandMismatch);
            }
        }

        // 5. Size match (whole text OR any `/`-separated segment like "M / 38 / 10")
        if !rule.sizes.is_empty() {
            let matched = match item.size {
                Some(sz) => {
                    fold_into(sz, &mut scratch.buf);
                    if !scratch.buf.is_empty() && rule.sizes.contains(scratch.buf.as_str()) {
                        true
                    } else {
                        sz.split('/').any(|part| {
                            fold_into(part, &mut scratch.buf);
                            !scratch.buf.is_empty() && rule.sizes.contains(scratch.buf.as_str())
                        })
                    }
                }
                None => false,
            };
            if !matched {
                reasons.push(RuleReason::SizeMismatch);
            }
        }

        // 6. Condition match (`condition` OR `condition_code`)
        if !rule.conditions.is_empty() {
            let mut matched = false;
            if let Some(cond) = item.condition {
                fold_into(cond, &mut scratch.buf);
                if !scratch.buf.is_empty() && rule.conditions.contains(scratch.buf.as_str()) {
                    matched = true;
                }
            }
            if !matched {
                if let Some(code) = item.condition_code {
                    fold_into(code, &mut scratch.buf);
                    if !scratch.buf.is_empty() && rule.conditions.contains(scratch.buf.as_str()) {
                        matched = true;
                    }
                }
            }
            if !matched {
                reasons.push(RuleReason::ConditionMismatch);
            }
        }

        // 7. Seller blocklist check (folded login or seller ID)
        if !rule.blocked_sellers.is_empty() {
            let blocked_by_login = item.seller_login.is_some_and(|login| {
                fold_into(login, &mut scratch.buf);
                !scratch.buf.is_empty() && rule.blocked_sellers.contains(scratch.buf.as_str())
            });
            let blocked_by_id = !blocked_by_login
                && item.seller_id.is_some_and(|seller_id| {
                    fold_into(seller_id, &mut scratch.buf);
                    !scratch.buf.is_empty() && rule.blocked_sellers.contains(scratch.buf.as_str())
                });
            if blocked_by_login || blocked_by_id {
                reasons.push(RuleReason::SellerBlocked);
            }
        }

        // 8. Seller review count / new seller & rating checks
        let mut seller_info_missing = false;
        if rule.hide_new_sellers && item.seller_feedback_count == Some(0) {
            reasons.push(RuleReason::NewSellerBlocked);
        } else if rule
            .min_seller_reviews
            .zip(item.seller_feedback_count)
            .is_some_and(|(min_reviews, cnt)| cnt < min_reviews)
        {
            reasons.push(RuleReason::SellerReviewsTooLow);
        }
        if (rule.hide_new_sellers || rule.min_seller_reviews.is_some())
            && rule.require_seller_info
            && item.seller_feedback_count.is_none()
        {
            seller_info_missing = true;
        }
        if let Some(min_rating) = rule.min_seller_rating {
            match item.seller_rating {
                Some(r) if !r.is_finite() || r < min_rating => {
                    reasons.push(RuleReason::SellerRatingTooLow);
                }
                Some(_) => {}
                None if rule.require_seller_info => {
                    seller_info_missing = true;
                }
                None => {}
            }
        }
        if seller_info_missing {
            reasons.push(RuleReason::SellerInfoMissing);
        }

        // 9. Title include/exclude keywords & highlighted title words (fold title at most once)
        let mut highlighted_words = Vec::new();
        if !rule.title_include_any.is_empty()
            || !rule.title_exclude_all.is_empty()
            || !rule.highlight_words.is_empty()
        {
            fold_into(item.title, &mut scratch.buf);
            if !rule.title_include_any.is_empty()
                && !rule
                    .title_include_any
                    .iter()
                    .any(|term| scratch.buf.contains(term.as_str()))
            {
                reasons.push(RuleReason::TitleMissingRequiredTerm);
            }
            if rule
                .title_exclude_all
                .iter()
                .any(|term| scratch.buf.contains(term.as_str()))
            {
                reasons.push(RuleReason::TitleHasExcludedTerm);
            }
            for word in rule.highlight_words.iter() {
                if scratch.buf.contains(word.as_str()) {
                    highlighted_words.push(word.clone());
                }
            }
        }

        let priority = if item.is_pre_alert {
            ItemPriority::PreAlert
        } else {
            ItemPriority::Normal
        };

        MatchDecision {
            matched: reasons.is_empty(),
            priority,
            event_age_ms: age_ms,
            reasons,
            estimated_total_minor: eff_est_total,
            highlighted_words,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PurchaseConfig;
    use chrono::Duration;
    use std::time::Instant;

    fn compile_test_engine(defaults: RuleDef, searches: HashMap<String, RuleDef>) -> CompiledEngine {
        let mut purchase: PurchaseConfig = serde_json::from_value(serde_json::json!({
            "markets": ["UK"],
            "mode": "fast_hold",
            "max_item_price_minor": 5_000,
            "max_checkout_total_minor": 6_500,
            "max_daily_spend_minor": 20_000,
            "max_daily_count": 5,
            "max_hourly_checkouts": 20,
            "min_seconds_between_attempts": 0,
            "max_consecutive_failures": 5,
            "max_event_age_ms": 120_000,
            "arm_duration_seconds": 1_800,
            "enable_auto_submit": false,
            "enable_direct_session": false
        }))
        .unwrap();
        purchase.rules = RulesConfig { defaults, searches };
        let registry = MarketRegistry::uk();
        CompiledEngine::compile(&purchase, &[], &registry).unwrap()
    }

    fn test_engine() -> CompiledEngine {
        let mut searches = HashMap::new();
        searches.insert(
            "42".to_string(),
            RuleDef {
                brands: vec!["Arc'teryx".to_string(), "Patagonia".to_string()],
                sizes: vec!["M".to_string(), "L".to_string()],
                conditions: vec!["Very good".to_string(), "New with tags".to_string()],
                title_include_any: vec!["jacket".to_string(), "fleece".to_string()],
                title_exclude_all: vec![
                    "fake".to_string(),
                    "replica".to_string(),
                    "damaged".to_string(),
                ],
                min_price_minor: Some(500),
                max_price_minor: Some(4_500),
                currency: Some("GBP".to_string()),
                ..RuleDef::default()
            },
        );
        compile_test_engine(RuleDef::default(), searches)
    }

    fn base_item(now: DateTime<Utc>) -> MatchInput<'static> {
        MatchInput {
            search_id: "42",
            market: "UK",
            currency: "GBP",
            title: "Vintage Patagonia Synchilla Fleece",
            price_minor: Some(2_800),
            brand: Some("Patagónia"),
            size: Some("M / 38 / 10"),
            condition: Some("Very good"),
            condition_code: None,
            seller_id: Some("998877"),
            seller_login: Some("trusted_seller"),
            seller_feedback_count: Some(25),
            seller_rating: Some(4.9),
            estimated_total_minor: None,
            is_pre_alert: true,
            detected_at: now - Duration::milliseconds(250),
        }
    }

    #[test]
    fn evaluates_diacritics_sizes_exclusions_and_pre_alert() {
        let engine = test_engine();
        let now = Utc::now();
        let mut scratch = MatchScratch::with_capacity(128);

        let good = base_item(now);
        let res = engine.evaluate(&good, now, &mut scratch);
        assert!(res.matched, "unexpected reasons: {:?}", res.reasons);
        assert_eq!(res.priority, ItemPriority::PreAlert);
        assert_eq!(res.estimated_total_minor, Some(3_010));
        assert!(res.highlighted_words.is_empty());

        let excluded = MatchInput {
            title: "Patagonia Fleece REPLICA damaged",
            price_minor: Some(4_900),
            brand: Some("Unknown"),
            detected_at: now - Duration::seconds(200),
            ..good
        };
        let res2 = engine.evaluate(&excluded, now, &mut scratch);
        assert!(!res2.matched);
        assert!(res2.reasons.contains(&RuleReason::EventNotFresh));
        assert!(res2.reasons.contains(&RuleReason::OverMaxPrice));
        assert!(res2.reasons.contains(&RuleReason::BrandMismatch));
        assert!(res2.reasons.contains(&RuleReason::TitleHasExcludedTerm));
    }

    #[test]
    fn estimate_checkout_total_minor_handles_rounding_negatives_and_overflow() {
        assert_eq!(estimate_checkout_total_minor(-1, 0), None);
        assert_eq!(estimate_checkout_total_minor(1_000, -1), None);
        assert_eq!(estimate_checkout_total_minor(0, 0), Some(70));
        assert_eq!(estimate_checkout_total_minor(1_000, 299), Some(1_419));
        assert_eq!(estimate_checkout_total_minor(1_001, 0), Some(1_122));
        assert_eq!(estimate_checkout_total_minor(i64::MAX, 0), None);
    }

    #[test]
    fn seller_filters_hide_new_reviews_rating_and_require_info() {
        let mut searches = HashMap::new();
        searches.insert(
            "42".to_string(),
            RuleDef {
                hide_new_sellers: true,
                min_seller_reviews: Some(5),
                min_seller_rating: Some(4.5),
                require_seller_info: true,
                ..RuleDef::default()
            },
        );
        searches.insert(
            "43".to_string(),
            RuleDef {
                hide_new_sellers: true,
                min_seller_reviews: Some(5),
                min_seller_rating: Some(4.5),
                require_seller_info: false,
                ..RuleDef::default()
            },
        );
        let engine = compile_test_engine(RuleDef::default(), searches);
        let now = Utc::now();
        let mut scratch = MatchScratch::with_capacity(128);
        let good = base_item(now);

        let new_seller = MatchInput {
            seller_feedback_count: Some(0),
            seller_rating: Some(5.0),
            ..good
        };
        let r_new = engine.evaluate(&new_seller, now, &mut scratch);
        assert!(!r_new.matched);
        assert!(r_new.reasons.contains(&RuleReason::NewSellerBlocked));
        assert!(!r_new.reasons.contains(&RuleReason::SellerReviewsTooLow));

        let low_stats = MatchInput {
            seller_feedback_count: Some(3),
            seller_rating: Some(4.2),
            ..good
        };
        let r_low = engine.evaluate(&low_stats, now, &mut scratch);
        assert!(!r_low.matched);
        assert!(r_low.reasons.contains(&RuleReason::SellerReviewsTooLow));
        assert!(r_low.reasons.contains(&RuleReason::SellerRatingTooLow));

        let missing_strict = MatchInput {
            seller_feedback_count: None,
            seller_rating: None,
            ..good
        };
        let r_missing = engine.evaluate(&missing_strict, now, &mut scratch);
        assert!(!r_missing.matched);
        assert_eq!(
            r_missing
                .reasons
                .iter()
                .filter(|r| **r == RuleReason::SellerInfoMissing)
                .count(),
            1
        );

        let missing_lenient = MatchInput {
            search_id: "43",
            seller_feedback_count: None,
            seller_rating: None,
            ..good
        };
        let r_lenient = engine.evaluate(&missing_lenient, now, &mut scratch);
        assert!(r_lenient.matched, "unexpected reasons: {:?}", r_lenient.reasons);

        let exact_boundary = MatchInput {
            seller_feedback_count: Some(5),
            seller_rating: Some(4.5),
            ..good
        };
        let r_ok = engine.evaluate(&exact_boundary, now, &mut scratch);
        assert!(r_ok.matched, "unexpected reasons: {:?}", r_ok.reasons);
    }

    #[test]
    fn blocked_sellers_merges_defaults_and_per_search() {
        let defaults = RuleDef {
            blocked_sellers: vec!["Global_Scammer".to_string(), "111222".to_string()],
            ..RuleDef::default()
        };
        let mut searches = HashMap::new();
        searches.insert(
            "42".to_string(),
            RuleDef {
                blocked_sellers: vec!["Search_Spammer".to_string()],
                ..RuleDef::default()
            },
        );
        let engine = compile_test_engine(defaults, searches);
        let now = Utc::now();
        let mut scratch = MatchScratch::with_capacity(128);
        let good = base_item(now);

        let default_login = MatchInput {
            seller_login: Some("global_scammer"),
            ..good
        };
        let r1 = engine.evaluate(&default_login, now, &mut scratch);
        assert!(!r1.matched);
        assert!(r1.reasons.contains(&RuleReason::SellerBlocked));

        let default_id = MatchInput {
            seller_id: Some("111222"),
            seller_login: Some("harmless_name"),
            ..good
        };
        let r2 = engine.evaluate(&default_id, now, &mut scratch);
        assert!(!r2.matched);
        assert!(r2.reasons.contains(&RuleReason::SellerBlocked));

        let search_login = MatchInput {
            seller_login: Some("SEARCH_SPAMMER"),
            ..good
        };
        let r3 = engine.evaluate(&search_login, now, &mut scratch);
        assert!(!r3.matched);
        assert!(r3.reasons.contains(&RuleReason::SellerBlocked));

        let allowed = engine.evaluate(&good, now, &mut scratch);
        assert!(allowed.matched, "unexpected reasons: {:?}", allowed.reasons);
    }

    #[test]
    fn estimated_total_cap_and_explicit_checkout_ceiling() {
        let mut searches = HashMap::new();
        searches.insert(
            "42".to_string(),
            RuleDef {
                max_estimated_total_minor: Some(3_500),
                estimated_shipping_minor: Some(300),
                ..RuleDef::default()
            },
        );
        let engine = compile_test_engine(RuleDef::default(), searches);
        let now = Utc::now();
        let mut scratch = MatchScratch::with_capacity(128);
        let good = base_item(now);

        // 3000 + (150 + 70) + 300 = 3520 > 3500
        let over_cap = MatchInput {
            price_minor: Some(3_000),
            estimated_total_minor: None,
            ..good
        };
        let r_over = engine.evaluate(&over_cap, now, &mut scratch);
        assert!(!r_over.matched);
        assert_eq!(r_over.estimated_total_minor, Some(3_520));
        assert!(r_over.reasons.contains(&RuleReason::EstimatedTotalExceedsLimit));

        // 2900 + (145 + 70) + 300 = 3415 <= 3500
        let under_cap = MatchInput {
            price_minor: Some(2_900),
            estimated_total_minor: None,
            ..good
        };
        let r_under = engine.evaluate(&under_cap, now, &mut scratch);
        assert!(r_under.matched, "unexpected reasons: {:?}", r_under.reasons);
        assert_eq!(r_under.estimated_total_minor, Some(3_415));

        // Explicit estimated_total_minor overrides heuristic calculation
        let explicit_ok = MatchInput {
            price_minor: Some(3_000),
            estimated_total_minor: Some(3_400),
            ..good
        };
        let r_exp_ok = engine.evaluate(&explicit_ok, now, &mut scratch);
        assert!(r_exp_ok.matched, "unexpected reasons: {:?}", r_exp_ok.reasons);
        assert_eq!(r_exp_ok.estimated_total_minor, Some(3_400));

        // Explicit estimated_total_minor exceeding global max_checkout_total_minor (6500)
        let explicit_over_global = MatchInput {
            search_id: "99",
            price_minor: Some(4_500),
            estimated_total_minor: Some(6_800),
            ..good
        };
        let r_exp_over = engine.evaluate(&explicit_over_global, now, &mut scratch);
        assert!(!r_exp_over.matched);
        assert!(r_exp_over
            .reasons
            .contains(&RuleReason::EstimatedTotalExceedsLimit));
    }

    #[test]
    fn highlight_words_merges_and_matches_without_blocking() {
        let defaults = RuleDef {
            highlight_words: vec!["Gore-Tex".to_string()],
            ..RuleDef::default()
        };
        let mut searches = HashMap::new();
        searches.insert(
            "42".to_string(),
            RuleDef {
                highlight_words: vec![
                    "Deadstock".to_string(),
                    "gore-tex".to_string(),
                    "BNWT".to_string(),
                ],
                ..RuleDef::default()
            },
        );
        let engine = compile_test_engine(defaults, searches);
        let now = Utc::now();
        let mut scratch = MatchScratch::with_capacity(128);
        let good = base_item(now);

        let with_highlights = MatchInput {
            title: "Arc'teryx Góre-Tex BNWT Jacket",
            ..good
        };
        let r1 = engine.evaluate(&with_highlights, now, &mut scratch);
        assert!(r1.matched, "unexpected reasons: {:?}", r1.reasons);
        assert_eq!(
            r1.highlighted_words,
            vec!["gore-tex".to_string(), "bnwt".to_string()]
        );

        let no_highlights = MatchInput {
            title: "Plain Fleece Jacket",
            ..good
        };
        let r2 = engine.evaluate(&no_highlights, now, &mut scratch);
        assert!(r2.matched);
        assert!(r2.highlighted_words.is_empty());
    }

    #[test]
    fn validates_new_rule_fields_and_reason_strings() {
        for bad_rating in [-0.1, 5.1, f64::NAN, f64::INFINITY] {
            let cfg = RulesConfig {
                defaults: RuleDef {
                    min_seller_rating: Some(bad_rating),
                    ..RuleDef::default()
                },
                searches: HashMap::new(),
            };
            assert!(cfg.validate().is_err(), "expected error for {bad_rating}");
        }

        let bad_est = RulesConfig {
            defaults: RuleDef {
                max_estimated_total_minor: Some(-1),
                ..RuleDef::default()
            },
            searches: HashMap::new(),
        };
        assert!(bad_est.validate().is_err());

        let bad_ship = RulesConfig {
            defaults: RuleDef {
                estimated_shipping_minor: Some(-1),
                ..RuleDef::default()
            },
            searches: HashMap::new(),
        };
        assert!(bad_ship.validate().is_err());

        assert_eq!(RuleReason::NewSellerBlocked.as_str(), "new_seller_blocked");
        assert_eq!(
            RuleReason::SellerReviewsTooLow.as_str(),
            "seller_reviews_too_low"
        );
        assert_eq!(
            RuleReason::SellerRatingTooLow.as_str(),
            "seller_rating_too_low"
        );
        assert_eq!(RuleReason::SellerBlocked.as_str(), "seller_blocked");
        assert_eq!(
            RuleReason::SellerInfoMissing.as_str(),
            "seller_info_missing"
        );
        assert_eq!(
            RuleReason::EstimatedTotalExceedsLimit.as_str(),
            "estimated_total_exceeds_limit"
        );
    }

    #[test]
    fn rule_engine_under_50_microseconds_per_item() {
        let engine = test_engine();
        let now = Utc::now();
        let mut scratch = MatchScratch::with_capacity(128);
        let item = MatchInput {
            search_id: "42",
            market: "UK",
            currency: "GBP",
            title: "Arc'teryx Beta LT Gore-Tex Jacket Black",
            price_minor: Some(3_999),
            brand: Some("Arc'teryx"),
            size: Some("L / 40 / 12"),
            condition: Some("Very good"),
            condition_code: None,
            seller_id: Some("998877"),
            seller_login: Some("trusted_seller"),
            seller_feedback_count: Some(25),
            seller_rating: Some(4.9),
            estimated_total_minor: None,
            is_pre_alert: true,
            detected_at: now - Duration::milliseconds(100),
        };

        let iters = 10_000u32;
        let start = Instant::now();
        let mut matched = 0u32;
        for _ in 0..iters {
            if engine.evaluate(&item, now, &mut scratch).matched {
                matched += 1;
            }
        }
        let elapsed = start.elapsed();
        let avg_us = elapsed.as_secs_f64() * 1_000_000.0 / f64::from(iters);
        assert_eq!(matched, iters);
        assert!(
            avg_us < 50.0,
            "rule evaluation took {avg_us:.2} µs/item, expected < 50 µs"
        );
    }
}
