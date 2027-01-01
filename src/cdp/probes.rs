//! Single-Round-Trip Atomic JS Probes & Rust Fail-Closed Financial Verifiers.
//!
//! Hardened guarantees:
//! - Exact origin + `/items/<id>` and `/checkout` path verification + `url_before == url_after`
//! - Single-item-ID verification runs for BOTH `FastHold` and Pay modes (`item_links_too_many` fails closed)
//! - Exact sum check: `item_price + postage + buyer_protection_fee === total`
//! - Single selected Bank Card radio option (`page_options.too_many` + rogue payment radios fail closed)
//! - Vinted Balance check: computes `has_nonzero = /[1-9]/.test(rawText)` BEFORE `maskDigits`
//!   AND fails closed in Rust on `has_nonzero` or any `'1'..='9' | '*'`
//! - Never skips hidden checked checkboxes/switches
//! - Zero unknown controls in payment area
//! - Viewport + `document.elementFromPoint(x, y)` hit-test verification after `scrollIntoView`
//!   before clicking `Buy now` or `Pay`!

use crate::markets::{
    extract_listing_id, is_allowed_checkout_url, is_allowed_listing_url, is_denied_label,
    normalize_label, parse_money, MarketProfile, DENY_LABELS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// Raw JS body for single-shot listing page verification.
const LISTING_PROBE_BODY: &str = r#"
(function(cfg) {
  const urlBefore = location.href;
  const norm = (s) => String(s || "").normalize("NFC").replace(/\s+/g, " ").trim().toLowerCase();
  const isVisible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity || "1") === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const classify = () => {
    let bodyText = (document.body && document.body.innerText ? document.body.innerText.slice(0, 4000) : "");
    // Strip untrusted seller listing title / description so seller text cannot trigger false 429/captcha states.
    for (const sel of ['h1', '[data-testid="item-description"]', '[itemprop="description"]']) {
      const n = document.querySelector(sel);
      if (n && n.innerText) {
        const t = n.innerText.trim();
        if (t.length > 0) bodyText = bodyText.split(t).join(" ");
      }
    }
    const path = location.pathname.toLowerCase();
    if (document.querySelector('[data-testid="captcha"],[data-testid="captcha-challenge"],iframe[src*="captcha"],[aria-label*="captcha" i]') || /captcha|security check|verify you are human/i.test(bodyText) || path.includes("captcha")) return "captcha";
    if (document.querySelector('[data-testid="rate-limited"],[data-testid="too-many-requests"]') || /too many requests|rate[- ]limit(?:ed| exceeded)|(?:http|error|status)\s*429\b/i.test(bodyText)) return "rate_limited";
    if (document.querySelector('[data-testid="purchase-verification"],[data-testid="payment-verification"],[data-testid="3ds-challenge"],[data-testid="identity-check"]') || /3d secure|purchase verification|payment verification/i.test(bodyText)) return "verification_required";
    if (document.querySelector('[data-testid="login-page"],[data-testid="login-form"],form[action*="/login"],[data-testid="session-expired"]') || path.endsWith("/login")) return "login_required";
    for (const a of document.querySelectorAll('a,button')) {
      if (isVisible(a) && norm(a.textContent) === "sign up | log in") return "login_required";
    }
    return "normal";
  };

  const pageState = classify();
  const titleEl = document.querySelector('h1');
  const title = titleEl ? titleEl.textContent.replace(/\s+/g, " ").trim().slice(0, 160) : "";

  let available = null;
  const availSelectors = ['[data-testid="item-availability"]','[data-testid="listing-availability"]','[data-testid="item-status"]','[data-testid="item-sold"]','[data-available]'];
  for (const sel of availSelectors) {
    const el = document.querySelector(sel);
    if (!el) continue;
    const attr = (el.getAttribute("data-available") || "").toLowerCase();
    if (attr === "false" || attr === "0") { available = false; break; }
    if (attr === "true" || attr === "1") { available = true; break; }
    const txt = (el.textContent || "").toLowerCase();
    if (/\b(sold|reserved|unavailable|removed|not available)\b/.test(txt)) { available = false; break; }
    if (/\b(available|active|for sale)\b/.test(txt)) { available = true; break; }
  }

  const priceSelectors = ['[data-testid="item-price"]','[data-testid="item-details__price"]','[data-testid="listing-price"]','[itemprop="price"]'];
  const priceCandidates = [];
  for (const sel of priceSelectors) {
    const els = document.querySelectorAll(sel);
    for (const el of els) {
      if (!isVisible(el) && !el.getAttribute("content")) continue;
      priceCandidates.push({
        text: (el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 64),
        amount_attr: el.getAttribute("content") || el.getAttribute("data-price") || null,
        currency_attr: el.getAttribute("data-currency") || null
      });
    }
    if (priceCandidates.length > 0) break;
  }
  if (priceCandidates.length === 0) {
    const moneyRe = /^(?:[£€$]\s*)?\d{1,3}(?:[ .,\u00a0\u202f]\d{3})*(?:[.,]\d{1,2})?\s*(?:€|\$|£|zł|Kč|Ft|lei|kr|[A-Z]{3})?$/u;
    const scope = document.querySelector('main') || document.body;
    if (scope) {
      for (const el of scope.querySelectorAll('p,span,div,h2,h3')) {
        if (priceCandidates.length >= 12) break;
        if (el.children.length > 0 || !isVisible(el)) continue;
        const txt = (el.textContent || "").replace(/\s+/g, " ").trim();
        if (txt.length >= 2 && txt.length <= 24 && /[£€$]|zł|Kč|Ft|lei|kr|\b(?:GBP|EUR|USD|AUD|PLN|CZK|HUF|RON|SEK|DKK)\b/.test(txt) && moneyRe.test(txt)) {
          priceCandidates.push({ text: txt, amount_attr: null, currency_attr: null });
        }
      }
    }
  }

  const wanted = new Set((cfg.buyNowLabels || []).map(norm));
  const denied = new Set((cfg.denyLabels || []).map(norm));
  const buyMatches = [];
  const allButtons = document.querySelectorAll('button,[role="button"],[data-testid="buy-button"],[data-testid="buy-now"],[data-testid="item-buy-button"]');
  const seen = new Set();
  for (const btn of allButtons) {
    if (seen.has(btn) || !isVisible(btn)) continue;
    seen.add(btn);
    const disabled = btn.disabled === true || btn.getAttribute("aria-disabled") === "true";
    const label = (btn.innerText || btn.textContent || btn.getAttribute("aria-label") || btn.getAttribute("name") || "").replace(/\s+/g, " ").trim();
    const nl = norm(label);
    const isTestId = ["buy-button","buy-now","item-buy-button"].includes(btn.getAttribute("data-testid") || "");
    if ((wanted.size > 0 && wanted.has(nl)) || (isTestId && (wanted.size === 0 || wanted.has(nl) || nl === ""))) {
      if (denied.has(nl)) continue;
      try { btn.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch (_) {}
      const r = btn.getBoundingClientRect();
      const x = r.left + r.width / 2;
      const y = r.top + r.height / 2;
      const inViewport = x > 0 && x < window.innerWidth && y > 0 && y < window.innerHeight;
      const hit = inViewport ? document.elementFromPoint(x, y) : null;
      const hitOk = Boolean(hit && (hit === btn || btn.contains(hit)));
      buyMatches.push({
        label,
        enabled: !disabled,
        x,
        y,
        in_viewport: inViewport,
        hit_ok: hitOk
      });
    }
  }

  return {
    url_before: urlBefore,
    url_after: location.href,
    ready_state: document.readyState,
    page_state: pageState,
    title,
    available,
    price_candidates: priceCandidates,
    buy_buttons: buyMatches
  };
})
"#;

/// Raw JS body for single-shot checkout page verification (enforcing all financial checks).
const CHECKOUT_PROBE_BODY: &str = r#"
(function(cfg) {
  const urlBefore = location.href;
  const norm = (s) => String(s || "").normalize("NFC").replace(/\s+/g, " ").trim().toLowerCase();
  const maskDigits = (s) => String(s || "").replace(/\d{4,}/g, "****");
  const clean = (s, max) => String(s || "").replace(/\s+/g, " ").trim().slice(0, max || 160);
  const isVisible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity || "1") === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const bodyText = (document.body && document.body.innerText ? document.body.innerText.slice(0, 4000) : "");
  const path = location.pathname.toLowerCase();
  let pageState = "normal";
  if (document.querySelector('[data-testid="captcha"],[data-testid="captcha-challenge"],iframe[src*="captcha"],[aria-label*="captcha" i]') || /captcha|security check|verify you are human/i.test(bodyText) || path.includes("captcha")) pageState = "captcha";
  else if (document.querySelector('[data-testid="rate-limited"],[data-testid="too-many-requests"]') || /too many requests|rate[- ]limit(?:ed| exceeded)|(?:http|error|status)\s*429\b/i.test(bodyText)) pageState = "rate_limited";
  else if (document.querySelector('[data-testid="purchase-verification"],[data-testid="payment-verification"],[data-testid="3ds-challenge"],[data-testid="identity-check"]') || /3d secure|purchase verification|payment verification/i.test(bodyText)) pageState = "verification_required";
  else if (document.querySelector('[data-testid="login-page"],[data-testid="login-form"],form[action*="/login"],[data-testid="session-expired"]') || path.endsWith("/login")) pageState = "login_required";
  else {
    for (const a of document.querySelectorAll('a,button')) {
      if (isVisible(a) && norm(a.textContent) === "sign up | log in") { pageState = "login_required"; break; }
    }
  }

  let setupRequired = false;
  if (cfg.addAddressLabel) {
    const want = norm(cfg.addAddressLabel);
    const els = document.querySelectorAll('button,a,h1,h2,h3,span,div');
    for (const el of els) {
      if (el.children.length === 0 && isVisible(el) && norm(el.textContent) === want) {
        setupRequired = true;
        break;
      }
    }
  }

  // Item links -> unique listing IDs (fail closed if > 16 links!)
  const itemLinks = [];
  const anchors = document.querySelectorAll('a[href*="/items/"]');
  const itemLinksTooMany = anchors.length > 16;
  for (let i = 0; i < Math.min(anchors.length, 16); i++) {
    const a = anchors[i];
    const href = a.getAttribute("href") || "";
    itemLinks.push({ href, text: clean(a.textContent, 160) });
  }

  let itemTitle = "";
  for (const sel of ['[data-testid="checkout-item-title"]','[data-testid="order-item-title"]','[data-testid="item-title"]']) {
    const el = document.querySelector(sel);
    if (el && clean(el.textContent, 160)) {
      itemTitle = clean(el.textContent, 160);
      break;
    }
  }

  const readMoneyEl = (selectors, headingLabel) => {
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el) {
        return {
          text: clean(el.textContent, 64),
          amount_attr: el.getAttribute("content") || el.getAttribute("data-total") || el.getAttribute("data-price") || null,
          currency_attr: el.getAttribute("data-currency") || null
        };
      }
    }
    if (headingLabel) {
      const want = norm(headingLabel);
      const headings = document.querySelectorAll('h1,h2,h3,[role="heading"]');
      for (const h of headings) {
        if (norm(h.textContent) === want && h.parentElement) {
          const sib = h.parentElement.textContent || "";
          const stripped = sib.replace(h.textContent || "", "").trim();
          if (stripped) {
            return { text: clean(stripped, 64), amount_attr: null, currency_attr: null };
          }
        }
      }
    }
    return null;
  };

  const totalRaw = readMoneyEl(
    ['[data-testid="checkout-total"]','[data-testid="order-total"]','[data-testid="purchase-total"]','[itemprop="totalPrice"]'],
    cfg.totalToPayLabel
  );
  const postageRaw = readMoneyEl(
    ['[data-testid="checkout-shipping-price"]','[data-testid="shipping-price"]','[data-testid="delivery-price"]'],
    null
  );
  const feeRaw = readMoneyEl(
    ['[data-testid*="buyer-protection" i]','[data-testid*="service-fee" i]','[data-testid*="protection-fee" i]'],
    null
  );

  // Payment options (area-scoped + page-wide)
  const readRadios = (nodeList) => {
    const out = [];
    let tooMany = false;
    for (const el of nodeList) {
      if (out.length >= 16) { tooMany = true; break; }
      if (el.tagName === "INPUT" && el.closest('[role="radio"]')) continue;
      let checked = null;
      if (el.tagName === "INPUT") checked = Boolean(el.checked);
      else {
        const ac = el.getAttribute("aria-checked");
        if (ac === "true") checked = true;
        else if (ac === "false") checked = false;
        else {
          const inner = el.querySelector('input[type="radio"]');
          if (inner) checked = Boolean(inner.checked);
        }
      }
      const rawLabel = clean(el.textContent, 80) || clean(el.getAttribute("aria-label"), 80);
      out.push({ checked, label: maskDigits(rawLabel) });
    }
    return { too_many: tooMany, items: out };
  };

  const areaNodes = document.querySelectorAll('[data-testid*="payment" i] [role="radio"], [data-testid*="payment" i] input[type="radio"]');
  const pageNodes = document.querySelectorAll('[role="radio"], input[type="radio"]');
  const areaOptions = readRadios(areaNodes);
  const pageOptions = readRadios(pageNodes);

  // Extra switches / checkboxes: NEVER skip hidden checked controls!
  const extraNodes = document.querySelectorAll('[role="switch"], [role="checkbox"], input[type="checkbox"]');
  const extras = { too_many: false, items: [] };
  for (const el of extraNodes) {
    if (!isVisible(el) && el.checked !== true && el.getAttribute("aria-checked") !== "true") continue;
    if (el.tagName === "INPUT" && el.closest('[role="checkbox"],[role="switch"]')) continue;
    if (extras.items.length >= 24) { extras.too_many = true; break; }
    let checked = null;
    if (el.tagName === "INPUT") checked = Boolean(el.checked);
    else {
      const ac = el.getAttribute("aria-checked");
      if (ac === "true") checked = true;
      else if (ac === "false") checked = false;
    }
    const lbl = clean(el.textContent, 80) || clean(el.getAttribute("aria-label"), 80);
    extras.items.push({ checked, label: maskDigits(lbl) });
  }

  // Balance / wallet lines: test /[1-9]/ BEFORE maskDigits so "£1000" cannot mask to "£****" and evade check!
  const balNodes = document.querySelectorAll('[data-testid*="wallet" i], [data-testid*="balance" i]');
  const balances = { too_many: false, texts: [], has_nonzero: false };
  for (const el of balNodes) {
    if (!isVisible(el)) continue;
    if (balances.texts.length >= 24) { balances.too_many = true; break; }
    const rawText = clean(el.textContent, 80);
    if (/[1-9]/.test(rawText)) balances.has_nonzero = true;
    balances.texts.push(maskDigits(rawText));
  }

  // Unknown controls in payment area
  const unknownNodes = document.querySelectorAll(
    '[data-testid*="payment" i] select,' +
    '[data-testid*="payment" i] textarea,' +
    '[data-testid*="payment" i] input:not([type="radio"]):not([type="checkbox"]):not([type="hidden"]),' +
    '[data-testid*="payment" i] [role="combobox"],' +
    '[data-testid*="payment" i] [role="listbox"],' +
    '[data-testid*="payment" i] [role="slider"],' +
    '[data-testid*="payment" i] [role="spinbutton"],' +
    '[data-testid*="payment" i] [role="textbox"]'
  );
  let unknownCount = 0;
  let unknownTooMany = false;
  for (const el of unknownNodes) {
    if (!isVisible(el)) continue;
    unknownCount += 1;
    if (unknownCount > 24) { unknownTooMany = true; break; }
  }

  // Pin Pay submit button with scrollIntoView + viewport + elementFromPoint hit test
  const payButtons = [];
  const wantPay = cfg.payLabel ? norm(cfg.payLabel) : null;
  const candPay = document.querySelectorAll('button,[role="button"],[data-testid="submit-payment"]');
  const seenPay = new Set();
  for (const btn of candPay) {
    if (seenPay.has(btn) || !isVisible(btn)) continue;
    seenPay.add(btn);
    const label = clean(btn.innerText || btn.textContent || btn.getAttribute("aria-label"), 80);
    const nl = norm(label);
    const isTestId = btn.getAttribute("data-testid") === "submit-payment";
    if ((wantPay && nl === wantPay) || (isTestId && (!wantPay || nl === wantPay || nl === ""))) {
      const disabled = btn.disabled === true || btn.getAttribute("aria-disabled") === "true";
      try { btn.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch (_) {}
      const r = btn.getBoundingClientRect();
      const x = r.left + r.width / 2;
      const y = r.top + r.height / 2;
      const inViewport = x > 0 && x < window.innerWidth && y > 0 && y < window.innerHeight;
      const hit = inViewport ? document.elementFromPoint(x, y) : null;
      const hitOk = Boolean(hit && (hit === btn || btn.contains(hit)));
      payButtons.push({
        label,
        enabled: !disabled,
        x,
        y,
        in_viewport: inViewport,
        hit_ok: hitOk
      });
    }
  }

  return {
    url_before: urlBefore,
    url_after: location.href,
    ready_state: document.readyState,
    page_state: pageState,
    setup_required: setupRequired,
    item_links: itemLinks,
    item_links_too_many: itemLinksTooMany,
    item_title: itemTitle,
    total: totalRaw,
    postage: postageRaw,
    fee: feeRaw,
    area_options: areaOptions,
    page_options: pageOptions,
    extras,
    balances,
    unknown_controls_count: unknownCount,
    unknown_controls_too_many: unknownTooMany,
    pay_buttons: payButtons
  };
})
"#;

/// Read-only post-click reconciliation probe. Never clicks anything.
/// Negative, pending, verification, and auth states ALWAYS take priority over success.
/// Never treats `/orders/` URL alone as success without explicit confirmation evidence.
const RECONCILE_PROBE_BODY: &str = r#"
(function() {
  const url = location.href;
  const path = location.pathname.toLowerCase();
  const stillOnCheckout = path.includes("/checkout");
  const bodyText = (document.body && document.body.innerText ? document.body.innerText.slice(0, 4000) : "");
  const hasCaptcha = Boolean(document.querySelector('[data-testid="captcha"],[data-testid="captcha-challenge"],iframe[src*="captcha"]')) || (!stillOnCheckout && /captcha|security check|verify you are human/i.test(bodyText));
  const hasRateLimit = Boolean(document.querySelector('[data-testid="rate-limited"],[data-testid="too-many-requests"]')) || (!stillOnCheckout && /too many requests|status\s*429\b/i.test(bodyText));
  const hasVerification = Boolean(document.querySelector('[data-testid="purchase-verification"],[data-testid="payment-verification"],[data-testid="3ds-challenge"],[data-testid="identity-check"]')) || (!stillOnCheckout && /3d secure|one[- ]time passcode|payment verification/i.test(bodyText)) || path.includes("3ds") || path.includes("verification");
  const hasPending = Boolean(document.querySelector('[data-testid="payment-pending"],[data-testid="order-processing"],[data-testid="purchase-processing"]')) || (!stillOnCheckout && /payment (?:is )?pending|processing (?:your )?payment|authori[sz]ing (?:your )?payment|confirming (?:your )?payment/i.test(bodyText));
  const hasFailed = Boolean(document.querySelector('[data-testid="payment-failed"],[data-testid="payment-error"],[data-testid="order-cancelled"],[data-testid="purchase-failed"]')) || (!stillOnCheckout && /payment (?:was )?(?:failed|declined|rejected|cancelled|canceled|unsuccessful)|card (?:was )?declined|order (?:was )?(?:cancelled|canceled)|transaction (?:failed|declined)/i.test(bodyText));
  const hasLogin = Boolean(document.querySelector('[data-testid="login-page"],[data-testid="login-form"]')) || path.endsWith("/login");
  const hasSuccess = Boolean(document.querySelector('[data-testid="order-success"],[data-testid="purchase-confirmation"],[data-testid="order-confirmed"]')) || (!stillOnCheckout && /order confirmed|purchase confirmed|thank you for your purchase/i.test(bodyText)) || path.includes("order-confirm");

  let state = "unknown";
  if (hasCaptcha) state = "captcha";
  else if (hasRateLimit) state = "rate_limited";
  else if (hasVerification) state = "verification_required";
  else if (hasPending) state = "payment_pending";
  else if (hasFailed) state = "payment_failed";
  else if (hasLogin) state = "login_required";
  else if (hasSuccess) state = "success";

  let orderId = null;
  for (const sel of ['[data-testid="order-id"]','[data-testid="order-number"]','[data-order-id]','[itemprop="orderNumber"]']) {
    const el = document.querySelector(sel);
    if (!el) continue;
    const cand = (el.getAttribute("data-order-id") || el.getAttribute("content") || el.textContent || "").trim();
    if (/^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$/.test(cand)) { orderId = cand; break; }
  }
  if (!orderId) {
    const pathMatch = location.pathname.match(/\/orders\/([A-Za-z0-9][A-Za-z0-9_-]{2,127})(?:\/|$)/i);
    if (pathMatch && !/^(new|checkout|pending|verify|confirmation)$/i.test(pathMatch[1])) {
      orderId = pathMatch[1];
    }
  }
  const itemIds = [];
  const pushId = (raw) => {
    const m = String(raw || "").match(/(?:\/items\/|^)(\d{3,20})(?:[-/?#]|$)/i);
    if (m && !itemIds.includes(m[1]) && itemIds.length < 16) itemIds.push(m[1]);
  };
  for (const el of document.querySelectorAll('[data-item-id],[data-testid="order-item-id"],[data-testid="item-id"]')) {
    pushId(el.getAttribute("data-item-id") || el.getAttribute("content") || el.textContent);
  }
  for (const a of document.querySelectorAll('a[href*="/items/"]')) {
    pushId(a.getAttribute("href"));
  }
  return { url, state, order_id: orderId, item_ids: itemIds };
})()
"#;

pub fn probe_fingerprint() -> &'static str {
    static FP: OnceLock<String> = OnceLock::new();
    FP.get_or_init(|| {
        let mut h = Sha256::new();
        h.update(LISTING_PROBE_BODY.as_bytes());
        h.update(b"|");
        h.update(CHECKOUT_PROBE_BODY.as_bytes());
        h.update(b"|");
        h.update(RECONCILE_PROBE_BODY.as_bytes());
        let hex = hex::encode(h.finalize());
        hex[..32].to_string()
    })
}

pub fn build_listing_probe_expression(profile: &MarketProfile) -> String {
    let cfg = serde_json::json!({
        "origin": profile.origin,
        "currency": profile.currency,
        "buyNowLabels": profile.buy_now_labels,
        "denyLabels": DENY_LABELS,
    });
    format!("({LISTING_PROBE_BODY})({cfg})")
}

pub fn build_checkout_probe_expression(profile: &MarketProfile) -> String {
    let cfg = serde_json::json!({
        "origin": profile.origin,
        "currency": profile.currency,
        "payLabel": profile.checkout_labels.pay,
        "totalToPayLabel": profile.checkout_labels.total_to_pay,
        "paymentMethodLabel": profile.checkout_labels.payment_method,
        "addAddressLabel": profile.checkout_labels.add_address,
    });
    format!("({CHECKOUT_PROBE_BODY})({cfg})")
}

pub fn build_reconcile_probe_expression() -> &'static str {
    RECONCILE_PROBE_BODY
}

// ---- Deserialized Raw Probe Shapes ----

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawMoneyCandidate {
    pub text: String,
    pub amount_attr: Option<String>,
    pub currency_attr: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawButton {
    pub label: String,
    pub enabled: bool,
    pub x: f64,
    pub y: f64,
    #[serde(default)]
    pub in_viewport: bool,
    #[serde(default)]
    pub hit_ok: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawListingProbe {
    pub url_before: String,
    pub url_after: String,
    pub ready_state: String,
    pub page_state: String,
    pub title: String,
    pub available: Option<bool>,
    pub price_candidates: Vec<RawMoneyCandidate>,
    pub buy_buttons: Vec<RawButton>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawItemLink {
    pub href: String,
    pub text: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawOptionItem {
    pub checked: Option<bool>,
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawOptionGroup {
    pub too_many: bool,
    pub items: Vec<RawOptionItem>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawBalanceGroup {
    pub too_many: bool,
    pub texts: Vec<String>,
    #[serde(default)]
    pub has_nonzero: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawCheckoutProbe {
    pub url_before: String,
    pub url_after: String,
    pub ready_state: String,
    pub page_state: String,
    pub setup_required: bool,
    pub item_links: Vec<RawItemLink>,
    #[serde(default)]
    pub item_links_too_many: bool,
    pub item_title: String,
    pub total: Option<RawMoneyCandidate>,
    pub postage: Option<RawMoneyCandidate>,
    pub fee: Option<RawMoneyCandidate>,
    pub area_options: RawOptionGroup,
    pub page_options: RawOptionGroup,
    pub extras: RawOptionGroup,
    pub balances: RawBalanceGroup,
    pub unknown_controls_count: usize,
    pub unknown_controls_too_many: bool,
    pub pay_buttons: Vec<RawButton>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawReconcileProbe {
    pub url: String,
    pub state: String,
    pub order_id: Option<String>,
    #[serde(default)]
    pub item_ids: Vec<String>,
}

/// Returns masked, diagnostic checkout facts observed during `--doctor` so operators can
/// verify live DOM selectors without exposing card numbers or cookies.
pub fn extract_checkout_facts(raw: &RawCheckoutProbe) -> Vec<(String, String)> {
    let area_sel: Vec<String> = raw
        .area_options
        .items
        .iter()
        .map(|i| format!("{}[checked={:?}]", i.label, i.checked))
        .collect();
    vec![
        ("url".to_string(), raw.url_before.clone()),
        ("page_state".to_string(), raw.page_state.clone()),
        ("setup_required".to_string(), raw.setup_required.to_string()),
        ("item_links_count".to_string(), raw.item_links.len().to_string()),
        (
            "total".to_string(),
            raw.total
                .as_ref()
                .map(|m| m.text.clone())
                .unwrap_or_else(|| "<missing>".to_string()),
        ),
        (
            "postage".to_string(),
            raw.postage
                .as_ref()
                .map(|m| m.text.clone())
                .unwrap_or_else(|| "<missing>".to_string()),
        ),
        (
            "fee".to_string(),
            raw.fee
                .as_ref()
                .map(|m| m.text.clone())
                .unwrap_or_else(|| "<missing>".to_string()),
        ),
        (
            "payment_area_options".to_string(),
            if area_sel.is_empty() {
                "<none>".to_string()
            } else {
                area_sel.join("; ")
            },
        ),
        (
            "balances".to_string(),
            if raw.balances.texts.is_empty() {
                "<none>".to_string()
            } else {
                format!(
                    "{} (has_nonzero={})",
                    raw.balances.texts.join(", "),
                    raw.balances.has_nonzero
                )
            },
        ),
        (
            "extras_checked".to_string(),
            raw.extras
                .items
                .iter()
                .filter(|i| i.checked == Some(true))
                .map(|i| i.label.clone())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        (
            "unknown_controls".to_string(),
            raw.unknown_controls_count.to_string(),
        ),
        (
            "pay_buttons".to_string(),
            raw.pay_buttons
                .iter()
                .map(|b| {
                    format!(
                        "'{}' (enabled={}, in_viewport={}, hit_ok={})",
                        b.label, b.enabled, b.in_viewport, b.hit_ok
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
        ),
    ]
}

// ---- Verified Rust Evidence ----

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedListing {
    pub item_id: String,
    pub title: String,
    pub price_minor: i64,
    pub currency: String,
    pub buy_x: f64,
    pub buy_y: f64,
    pub buy_label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedCheckout {
    pub item_id: String,
    pub title: String,
    pub item_price_minor: i64,
    pub postage_minor: i64,
    pub fee_minor: i64,
    pub total_minor: i64,
    pub currency: String,
    pub payment_method: String,
    pub pay_x: f64,
    pub pay_y: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    BlockedState(String),
    Refused(&'static str),
}

impl ProbeFailure {
    pub fn reason(&self) -> &str {
        match self {
            Self::BlockedState(s) => s.as_str(),
            Self::Refused(r) => r,
        }
    }
}

pub fn verify_listing_probe(
    raw: &RawListingProbe,
    profile: &MarketProfile,
    expected_item_id: &str,
    expected_price_minor: i64,
) -> Result<VerifiedListing, ProbeFailure> {
    if raw.url_before != raw.url_after {
        return Err(ProbeFailure::Refused("listing_page_changed"));
    }
    if !is_allowed_listing_url(&raw.url_before, expected_item_id, profile) {
        return Err(ProbeFailure::Refused("listing_url_unverified"));
    }
    if raw.page_state != "normal" {
        return Err(ProbeFailure::BlockedState(raw.page_state.clone()));
    }
    if raw.available == Some(false) {
        return Err(ProbeFailure::Refused("listing_unavailable"));
    }

    let mut parsed_prices = Vec::new();
    for cand in &raw.price_candidates {
        if let Some(m) = parse_money(
            &cand.text,
            cand.amount_attr.as_deref(),
            cand.currency_attr.as_deref(),
            Some(profile.number),
            Some(&profile.currency),
        ) {
            if m.currency == profile.currency {
                parsed_prices.push(m);
            }
        }
    }
    if parsed_prices.is_empty() {
        return Err(ProbeFailure::Refused("listing_price_unreadable"));
    }
    let matched_price = parsed_prices
        .iter()
        .find(|p| p.amount_minor == expected_price_minor)
        .ok_or(ProbeFailure::Refused("listing_price_mismatch"))?;

    if raw.buy_buttons.is_empty() {
        return Err(ProbeFailure::Refused("buy_button_not_found"));
    }
    if raw.buy_buttons.len() > 1 {
        return Err(ProbeFailure::Refused("buy_button_ambiguous"));
    }
    let btn = &raw.buy_buttons[0];
    if !btn.enabled {
        return Err(ProbeFailure::Refused("buy_button_disabled"));
    }
    if !btn.in_viewport {
        return Err(ProbeFailure::Refused("buy_button_out_of_viewport"));
    }
    if !btn.hit_ok {
        return Err(ProbeFailure::Refused("buy_button_occluded"));
    }
    if !btn.label.trim().is_empty() && is_denied_label(&btn.label) {
        return Err(ProbeFailure::Refused("buy_button_denied"));
    }
    if !profile.buy_now_labels.is_empty() && !btn.label.trim().is_empty() {
        let nl = normalize_label(&btn.label);
        if !profile
            .buy_now_labels
            .iter()
            .any(|allowed| normalize_label(allowed) == nl)
        {
            return Err(ProbeFailure::Refused("buy_button_label_mismatch"));
        }
    }

    Ok(VerifiedListing {
        item_id: expected_item_id.to_string(),
        title: raw.title.clone(),
        price_minor: matched_price.amount_minor,
        currency: matched_price.currency.clone(),
        buy_x: btn.x,
        buy_y: btn.y,
        buy_label: btn.label.clone(),
    })
}

fn looks_like_payment_option_label(label: &str) -> bool {
    let nl = normalize_label(label);
    [
        "balance", "wallet", "paypal", "klarna", "apple pay", "google pay", "card", "carte",
        "karte", "carta", "tarjeta", "karta", "bankpas", "bank", "ideal", "bancontact", "blik",
        "sepa", "sofort", "credit", "debit",
    ]
    .iter()
    .any(|kw| nl.contains(kw))
}

/// Fail-closed checkout verification enforcing EVERY financial invariant.
pub fn verify_checkout_probe(
    raw: &RawCheckoutProbe,
    profile: &MarketProfile,
    expected_item_id: &str,
    expected_item_price_minor: i64,
    max_checkout_total_minor: i64,
    require_pay_ready: bool,
) -> Result<VerifiedCheckout, ProbeFailure> {
    if raw.url_before != raw.url_after {
        return Err(ProbeFailure::Refused("checkout_page_changed"));
    }
    if !is_allowed_checkout_url(&raw.url_before, profile) {
        return Err(ProbeFailure::Refused("checkout_path_unverified"));
    }
    if raw.page_state != "normal" {
        return Err(ProbeFailure::BlockedState(raw.page_state.clone()));
    }
    if raw.setup_required {
        return Err(ProbeFailure::Refused("checkout_setup_required"));
    }

    // 1. Single item ID verification — enforced for BOTH FastHold AND Pay modes!
    if raw.item_links_too_many {
        return Err(ProbeFailure::Refused("checkout_item_unreadable"));
    }
    let mut ids = Vec::new();
    let mut link_titles = Vec::new();
    for link in &raw.item_links {
        let abs = if link.href.starts_with('/') {
            format!("{}{}", profile.origin, link.href)
        } else {
            link.href.clone()
        };
        if let Some(id) = extract_listing_id(&abs) {
            if !ids.contains(&id) {
                ids.push(id);
            }
            if !link.text.trim().is_empty() && !link_titles.contains(&link.text) {
                link_titles.push(link.text.clone());
            }
        }
    }
    if ids.is_empty() {
        return Err(ProbeFailure::Refused("checkout_item_unreadable"));
    }
    if ids.len() != 1 {
        return Err(ProbeFailure::Refused("checkout_not_single_item"));
    }
    if ids[0] != expected_item_id {
        return Err(ProbeFailure::Refused("checkout_item_mismatch"));
    }

    // 2. Total to pay
    let total_raw = raw
        .total
        .as_ref()
        .ok_or(ProbeFailure::Refused("checkout_total_unverified"))?;
    let total = parse_money(
        &total_raw.text,
        total_raw.amount_attr.as_deref(),
        total_raw.currency_attr.as_deref(),
        Some(profile.number),
        Some(&profile.currency),
    )
    .ok_or(ProbeFailure::Refused("checkout_total_unverified"))?;
    if total.currency != profile.currency {
        return Err(ProbeFailure::Refused("checkout_currency_mismatch"));
    }
    if total.amount_minor > max_checkout_total_minor {
        return Err(ProbeFailure::Refused("checkout_total_exceeds_limit"));
    }

    // Hold mode now guarantees exact /checkout URL + single matching item_id + total <= cap + no setup blocker
    if !require_pay_ready {
        return Ok(VerifiedCheckout {
            item_id: expected_item_id.to_string(),
            title: if !raw.item_title.trim().is_empty() {
                raw.item_title.trim().to_string()
            } else {
                link_titles.first().cloned().unwrap_or_default()
            },
            item_price_minor: expected_item_price_minor,
            postage_minor: 0,
            fee_minor: 0,
            total_minor: total.amount_minor,
            currency: total.currency,
            payment_method: "Unchecked (Hold)".to_string(),
            pay_x: raw.pay_buttons.first().map(|b| b.x).unwrap_or(0.0),
            pay_y: raw.pay_buttons.first().map(|b| b.y).unwrap_or(0.0),
        });
    }

    let title = if !raw.item_title.trim().is_empty() {
        raw.item_title.trim().to_string()
    } else if link_titles.len() == 1 {
        link_titles[0].trim().to_string()
    } else {
        return Err(ProbeFailure::Refused("checkout_title_unreadable"));
    };

    // 3. Postage
    let postage_raw = raw
        .postage
        .as_ref()
        .ok_or(ProbeFailure::Refused("checkout_postage_unreadable"))?;
    let postage_minor = if let Some(pm) = parse_money(
        &postage_raw.text,
        postage_raw.amount_attr.as_deref(),
        postage_raw.currency_attr.as_deref(),
        Some(profile.number),
        Some(&profile.currency),
    ) {
        if pm.currency != profile.currency {
            return Err(ProbeFailure::Refused("checkout_postage_unreadable"));
        }
        pm.amount_minor
    } else if postage_raw.text.trim().eq_ignore_ascii_case("free") {
        0
    } else {
        return Err(ProbeFailure::Refused("checkout_postage_unreadable"));
    };

    // 4. Buyer protection fee & EXACT SUM CHECK: price + postage + fee === total
    let fee_raw = raw
        .fee
        .as_ref()
        .ok_or(ProbeFailure::Refused("checkout_sum_not_checked"))?;
    let fee = parse_money(
        &fee_raw.text,
        fee_raw.amount_attr.as_deref(),
        fee_raw.currency_attr.as_deref(),
        Some(profile.number),
        Some(&profile.currency),
    )
    .ok_or(ProbeFailure::Refused("checkout_sum_not_checked"))?;
    if fee.currency != profile.currency {
        return Err(ProbeFailure::Refused("checkout_sum_not_checked"));
    }
    let expected_sum = expected_item_price_minor
        .checked_add(postage_minor)
        .and_then(|v| v.checked_add(fee.amount_minor))
        .ok_or(ProbeFailure::Refused("checkout_parts_do_not_add_up"))?;
    if expected_sum != total.amount_minor {
        return Err(ProbeFailure::Refused("checkout_parts_do_not_add_up"));
    }

    // 5. Single selected bank card payment method (validating BOTH area_options AND page_options!)
    let expected_pm = profile
        .checkout_labels
        .payment_method
        .as_deref()
        .ok_or(ProbeFailure::Refused("payment_method_unreadable"))?;
    let expected_pm_norm = normalize_label(expected_pm);

    if raw.area_options.too_many || raw.page_options.too_many {
        return Err(ProbeFailure::Refused("payment_method_unreadable"));
    }
    let options = if !raw.area_options.items.is_empty() {
        &raw.area_options
    } else {
        &raw.page_options
    };
    if options.items.is_empty() {
        return Err(ProbeFailure::Refused("payment_method_unreadable"));
    }
    if options.items.iter().any(|i| i.checked.is_none()) {
        return Err(ProbeFailure::Refused("payment_method_unreadable"));
    }
    let selected: Vec<&RawOptionItem> = options
        .items
        .iter()
        .filter(|i| i.checked == Some(true))
        .collect();
    if selected.len() != 1 || selected[0].label.trim().is_empty() {
        return Err(ProbeFailure::Refused("payment_method_unreadable"));
    }
    if normalize_label(&selected[0].label) != expected_pm_norm {
        return Err(ProbeFailure::Refused("payment_method_not_card"));
    }
    // Cross-validate page_options so a rogue checked payment radio outside [data-testid*="payment"] cannot hide
    if !raw.page_options.items.is_empty() {
        let mut payment_checked_count = 0usize;
        for opt in &raw.page_options.items {
            if opt.checked == Some(true) {
                let nl = normalize_label(&opt.label);
                if nl == expected_pm_norm {
                    payment_checked_count += 1;
                } else if looks_like_payment_option_label(&opt.label) {
                    return Err(ProbeFailure::Refused("payment_method_not_card"));
                }
            }
        }
        if payment_checked_count > 1 {
            return Err(ProbeFailure::Refused("payment_method_unreadable"));
        }
    }

    // 6. Zero ticked/unreadable extra switches/checkboxes (including hidden checked ones!)
    if raw.extras.too_many {
        return Err(ProbeFailure::Refused("payment_area_unreadable"));
    }
    if raw.extras.items.iter().any(|i| i.checked.is_none()) {
        return Err(ProbeFailure::Refused("payment_extra_option_unreadable"));
    }
    if raw.extras.items.iter().any(|i| i.checked == Some(true)) {
        return Err(ProbeFailure::Refused("payment_extra_option_selected"));
    }

    // 7. Zero non-zero Vinted balance / wallet usage (checks pre-mask flag AND '*' / '1'..='9')
    if raw.balances.too_many {
        return Err(ProbeFailure::Refused("payment_area_unreadable"));
    }
    if raw.balances.has_nonzero {
        return Err(ProbeFailure::Refused("payment_balance_in_use"));
    }
    for bal_text in &raw.balances.texts {
        if bal_text.chars().any(|c| matches!(c, '1'..='9' | '*')) {
            return Err(ProbeFailure::Refused("payment_balance_in_use"));
        }
    }

    // 8. Zero unknown controls in payment area
    if raw.unknown_controls_too_many {
        return Err(ProbeFailure::Refused("payment_area_unreadable"));
    }
    if raw.unknown_controls_count > 0 {
        return Err(ProbeFailure::Refused("payment_area_unknown_control"));
    }

    // 9. Pinned Pay button (single, visible, enabled, in viewport, elementFromPoint hit-tested)
    if raw.pay_buttons.is_empty() {
        return Err(ProbeFailure::Refused("pay_button_not_found"));
    }
    if raw.pay_buttons.len() > 1 {
        return Err(ProbeFailure::Refused("pay_button_ambiguous"));
    }
    let pay_btn = &raw.pay_buttons[0];
    if !pay_btn.enabled {
        return Err(ProbeFailure::Refused("pay_button_disabled"));
    }
    if !pay_btn.in_viewport {
        return Err(ProbeFailure::Refused("pay_button_out_of_viewport"));
    }
    if !pay_btn.hit_ok {
        return Err(ProbeFailure::Refused("pay_button_occluded"));
    }

    Ok(VerifiedCheckout {
        item_id: expected_item_id.to_string(),
        title,
        item_price_minor: expected_item_price_minor,
        postage_minor,
        fee_minor: fee.amount_minor,
        total_minor: total.amount_minor,
        currency: total.currency,
        payment_method: "Bank card".to_string(),
        pay_x: pay_btn.x,
        pay_y: pay_btn.y,
    })
}

pub fn compare_checkout_evidence(
    expected: &VerifiedCheckout,
    actual: &VerifiedCheckout,
) -> Result<(), &'static str> {
    if actual.item_id != expected.item_id {
        return Err("checkout_item_changed");
    }
    if actual.currency != expected.currency {
        return Err("checkout_currency_changed");
    }
    if actual.total_minor != expected.total_minor {
        return Err("checkout_total_changed");
    }
    if actual.postage_minor != expected.postage_minor {
        return Err("checkout_postage_changed");
    }
    if actual.fee_minor != expected.fee_minor {
        return Err("checkout_fee_changed");
    }
    if actual.title != expected.title {
        return Err("checkout_title_changed");
    }
    if actual.payment_method != "Bank card" {
        return Err("payment_method_not_card");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markets::get_market;

    fn valid_checkout_raw() -> RawCheckoutProbe {
        RawCheckoutProbe {
            url_before: "https://www.vinted.co.uk/checkout?item=999".to_string(),
            url_after: "https://www.vinted.co.uk/checkout?item=999".to_string(),
            ready_state: "complete".to_string(),
            page_state: "normal".to_string(),
            setup_required: false,
            item_links: vec![RawItemLink {
                href: "/items/999-jacket".to_string(),
                text: "Arc'teryx Jacket".to_string(),
            }],
            item_links_too_many: false,
            item_title: "Arc'teryx Jacket".to_string(),
            total: Some(RawMoneyCandidate {
                text: "£24.69".to_string(),
                amount_attr: None,
                currency_attr: None,
            }),
            postage: Some(RawMoneyCandidate {
                text: "£2.99".to_string(),
                amount_attr: None,
                currency_attr: None,
            }),
            fee: Some(RawMoneyCandidate {
                text: "£1.70".to_string(),
                amount_attr: None,
                currency_attr: None,
            }),
            area_options: RawOptionGroup {
                too_many: false,
                items: vec![RawOptionItem {
                    checked: Some(true),
                    label: "Bank card Use a credit or debit card".to_string(),
                }],
            },
            page_options: RawOptionGroup {
                too_many: false,
                items: vec![RawOptionItem {
                    checked: Some(true),
                    label: "Bank card Use a credit or debit card".to_string(),
                }],
            },
            extras: RawOptionGroup {
                too_many: false,
                items: vec![RawOptionItem {
                    checked: Some(false),
                    label: "Use Vinted Balance".to_string(),
                }],
            },
            balances: RawBalanceGroup {
                too_many: false,
                texts: vec!["£0.00".to_string()],
                has_nonzero: false,
            },
            unknown_controls_count: 0,
            unknown_controls_too_many: false,
            pay_buttons: vec![RawButton {
                label: "Pay".to_string(),
                enabled: true,
                x: 420.0,
                y: 680.0,
                in_viewport: true,
                hit_ok: true,
            }],
        }
    }

    #[test]
    fn checkout_verifier_enforces_all_p0_financial_and_hit_test_invariants() {
        let uk = get_market("UK").unwrap();
        let good = valid_checkout_raw();
        let verified = verify_checkout_probe(&good, uk, "999", 2_000, 5_000, true).unwrap();
        assert_eq!(verified.total_minor, 2_469);

        // Masked balance ("£****" from "£1000") OR pre-mask flag MUST refuse!
        let mut masked_bal = valid_checkout_raw();
        masked_bal.balances.texts = vec!["£****".to_string()];
        assert_eq!(
            verify_checkout_probe(&masked_bal, uk, "999", 2_000, 5_000, true).unwrap_err(),
            ProbeFailure::Refused("payment_balance_in_use")
        );
        let mut flagged_bal = valid_checkout_raw();
        flagged_bal.balances.has_nonzero = true;
        assert_eq!(
            verify_checkout_probe(&flagged_bal, uk, "999", 2_000, 5_000, true).unwrap_err(),
            ProbeFailure::Refused("payment_balance_in_use")
        );

        // page_options.too_many and rogue checked payment radio MUST refuse!
        let mut page_too_many = valid_checkout_raw();
        page_too_many.page_options.too_many = true;
        assert_eq!(
            verify_checkout_probe(&page_too_many, uk, "999", 2_000, 5_000, true).unwrap_err(),
            ProbeFailure::Refused("payment_method_unreadable")
        );
        let mut rogue_paypal = valid_checkout_raw();
        rogue_paypal.page_options.items.push(RawOptionItem {
            checked: Some(true),
            label: "PayPal".to_string(),
        });
        assert_eq!(
            verify_checkout_probe(&rogue_paypal, uk, "999", 2_000, 5_000, true).unwrap_err(),
            ProbeFailure::Refused("payment_method_not_card")
        );

        // FastHold MUST also enforce single expected item ID and item_links_too_many!
        let mut wrong_hold_item = valid_checkout_raw();
        wrong_hold_item.item_links[0].href = "/items/888-wrong".to_string();
        assert_eq!(
            verify_checkout_probe(&wrong_hold_item, uk, "999", 2_000, 5_000, false).unwrap_err(),
            ProbeFailure::Refused("checkout_item_mismatch")
        );
        let mut too_many_links = valid_checkout_raw();
        too_many_links.item_links_too_many = true;
        assert_eq!(
            verify_checkout_probe(&too_many_links, uk, "999", 2_000, 5_000, false).unwrap_err(),
            ProbeFailure::Refused("checkout_item_unreadable")
        );

        // Occluded or out-of-viewport Pay button MUST refuse!
        let mut occluded = valid_checkout_raw();
        occluded.pay_buttons[0].hit_ok = false;
        assert_eq!(
            verify_checkout_probe(&occluded, uk, "999", 2_000, 5_000, true).unwrap_err(),
            ProbeFailure::Refused("pay_button_occluded")
        );
        let mut offscreen = valid_checkout_raw();
        offscreen.pay_buttons[0].in_viewport = false;
        assert_eq!(
            verify_checkout_probe(&offscreen, uk, "999", 2_000, 5_000, true).unwrap_err(),
            ProbeFailure::Refused("pay_button_out_of_viewport")
        );
    }
}
