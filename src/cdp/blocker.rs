//! CDP Network host-scoped media/analytics blocker + live Vinted `429` / `x-envoy-ratelimited` monitor.
//!
//! Safety design:
//! - Uses host-scoped Vinted CDN media/font patterns (`*images*.vinted.net/*`, `*static*.vinted.net/*`)
//!   and explicit third-party analytics domains instead of global `*.jpg`/`*.png`/`*.svg`,
//!   so DataDome, reCAPTCHA, Stripe, Adyen, and bank 3DS challenges are NEVER broken.
//! - `clear_url_blocker` restores full media/assets before `OpenInstant`, `FastHold`/`NeedsUserAction`
//!   handoff, and right before Pay click (fail-closed before Pay!).

use crate::cdp::client::{CdpClient, CdpError};
use serde_json::json;
use std::sync::Arc;

/// Host-scoped Vinted CDN static media/font patterns + explicit analytics/tracking hosts.
/// NEVER blocks global `*.png`/`*.jpg`/`*.svg`/`*.woff*` (preserves DataDome, reCAPTCHA, 3DS, Stripe/Adyen).
pub const BLOCKED_URL_PATTERNS: &[&str] = &[
    "*images*.vinted.net/*",
    "*static*.vinted.net/*.jpg",
    "*static*.vinted.net/*.jpeg",
    "*static*.vinted.net/*.png",
    "*static*.vinted.net/*.webp",
    "*static*.vinted.net/*.gif",
    "*static*.vinted.net/*.svg",
    "*static*.vinted.net/*.mp4",
    "*static*.vinted.net/*.webm",
    "*static*.vinted.net/*.woff2",
    "*static*.vinted.net/*.woff",
    "*static*.vinted.net/*.ttf",
    "*static*.vinted.net/*.otf",
    "*vinted.net/*.mp4",
    "*vinted.net/*.webm",
    "*google-analytics.com*",
    "*googletagmanager.com*",
    "*doubleclick.net*",
    "*connect.facebook.net*",
    "*facebook.com/tr*",
    "*hotjar.com*",
    "*amplitude.com*",
    "*segment.io*",
    "*sentry.io*",
    "*datadoghq*",
    "*analytics.tiktok.com*",
    "*sc-static.net*",
];

pub async fn enable_network_and_blocker(
    cdp: &CdpClient,
    session_id: &str,
    block_heavy_media: bool,
) -> Result<(), CdpError> {
    let _ = cdp
        .send_command("Network.enable", json!({}), Some(session_id))
        .await?;
    if block_heavy_media {
        let _ = cdp
            .send_command(
                "Network.setBlockedURLs",
                json!({ "urls": BLOCKED_URL_PATTERNS }),
                Some(session_id),
            )
            .await?;
    }
    Ok(())
}

/// Clears all CDP URL blocking rules on a session (restoring full media/3DS/captcha assets).
pub async fn clear_url_blocker(cdp: &CdpClient, session_id: &str) -> Result<(), CdpError> {
    let _ = cdp
        .send_command(
            "Network.setBlockedURLs",
            json!({ "urls": [] }),
            Some(session_id),
        )
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RateLimitHit {
    pub url: String,
    pub status: u16,
    pub envoy_rate_limited: bool,
    pub retry_after_secs: u64,
}

/// Inspects a CDP `Network.responseReceived` event payload for Vinted HTTP `429`
/// or `x-envoy-ratelimited` headers.
pub fn detect_rate_limit(params: &serde_json::Value) -> Option<RateLimitHit> {
    let resp = params.get("response")?;
    let url = resp.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let status = resp.get("status").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    let headers = resp.get("headers").and_then(|v| v.as_object());

    let mut envoy_rate_limited = false;
    let mut retry_after_secs = 60u64;

    if let Some(hdrs) = headers {
        for (k, v) in hdrs {
            if k.eq_ignore_ascii_case("x-envoy-ratelimited") {
                if let Some(s) = v.as_str() {
                    if !s.trim().is_empty() && !s.eq_ignore_ascii_case("false") && s.trim() != "0" {
                        envoy_rate_limited = true;
                    }
                } else if v.as_bool() == Some(true) {
                    envoy_rate_limited = true;
                }
            } else if k.eq_ignore_ascii_case("retry-after") {
                if let Some(s) = v.as_str() {
                    if let Ok(n) = s.trim().parse::<u64>() {
                        retry_after_secs = n.clamp(15, 3600);
                    }
                } else if let Some(n) = v.as_u64() {
                    retry_after_secs = n.clamp(15, 3600);
                }
            }
        }
    }

    if status == 429 || envoy_rate_limited {
        Some(RateLimitHit {
            url: url.to_string(),
            status,
            envoy_rate_limited,
            retry_after_secs,
        })
    } else {
        None
    }
}

pub fn spawn_rate_limit_monitor(
    cdp: CdpClient,
    on_hit: Arc<dyn Fn(RateLimitHit) + Send + Sync>,
) -> tokio::task::JoinHandle<()> {
    let mut rx = cdp.subscribe_events();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if ev.method == "Network.responseReceived" {
                        if let Some(hit) = detect_rate_limit(&ev.params) {
                            tracing::warn!(
                                status = hit.status,
                                envoy = hit.envoy_rate_limited,
                                retry_after = hit.retry_after_secs,
                                url = %hit.url,
                                "Vinted rate limit detected on CDP network monitor"
                            );
                            on_hit(hit);
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_patterns_are_host_scoped_not_global_wildcards() {
        for pat in BLOCKED_URL_PATTERNS {
            assert!(
                !pat.starts_with("*."),
                "pattern {pat} must be host-scoped, never bare global wildcard"
            );
        }
    }

    #[test]
    fn detects_429_and_envoy_header() {
        let p429 = json!({
            "response": {
                "url": "https://www.vinted.co.uk/api/v2/items/123",
                "status": 429,
                "headers": { "Retry-After": "45" }
            }
        });
        let hit = detect_rate_limit(&p429).unwrap();
        assert_eq!(hit.status, 429);
        assert_eq!(hit.retry_after_secs, 45);

        let envoy = json!({
            "response": {
                "url": "https://www.vinted.co.uk/checkout",
                "status": 200,
                "headers": { "X-Envoy-RateLimited": "true" }
            }
        });
        let hit2 = detect_rate_limit(&envoy).unwrap();
        assert!(hit2.envoy_rate_limited);

        let ok = json!({
            "response": {
                "url": "https://www.vinted.co.uk/items/123",
                "status": 200,
                "headers": { "content-type": "text/html" }
            }
        });
        assert!(detect_rate_limit(&ok).is_none());
    }
}
