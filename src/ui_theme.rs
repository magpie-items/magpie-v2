//! Central shared UI design tokens and component styles for Magpie v2.
//!
//! Enforces one coherent design system across both the Setup UI (`src/setup_ui.rs`)
//! and Control UI (`src/ui.rs`):
//! - Base grid: 8px (`8 / 16 / 24 / 32 / 48px`)
//! - Container safe-space inset: 24px (16px on mobile < 640px)
//! - Single shared corner radius: 12px across every rounded surface and control
//! - Font family: Inter system stack (100% local, zero external font requests)
//! - Font weights: 2 weights only (400, 600)
//! - Font sizes: 3 tokens only (14px, 16px, 24px)
//! - Palette: 7 authored colors total, all text pairs >= 5.7:1 contrast

pub const SHARED_UI_CSS: &str = r#"
:root {
  --bg: #F6F7F9;
  --surface: #FFFFFF;
  --ink: #111318;
  --muted: #5A6270;
  --border: #D9DEE7;
  --accent: #1D4ED8;
  --danger: #B91C1C;

  --space-1: 8px;
  --space-2: 16px;
  --space-3: 24px;
  --space-4: 32px;
  --space-6: 48px;

  --inset: 24px;
  --radius: 12px;
  --control-h: 44px;
  --compact-h: 36px;

  --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --text-sm: 14px;
  --text-md: 16px;
  --text-lg: 24px;

  --ease: cubic-bezier(0.2, 0, 0, 1);
  --dur: 160ms;
}

*, *::before, *::after { box-sizing: border-box; }

html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: var(--text-md);
  font-weight: 400;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  font-variant-numeric: tabular-nums;
}

.page {
  width: 100%;
  margin: 0 auto;
  padding: var(--space-4) var(--inset) var(--space-6);
}
.page--narrow { max-width: 720px; }
.page--wide { max-width: 1184px; }

.page-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  min-height: var(--control-h);
  margin-bottom: var(--space-3);
}

.page-title-group {
  display: flex;
  align-items: baseline;
  gap: var(--space-2);
  min-width: 0;
}

h1, .page-title {
  margin: 0;
  font-size: var(--text-lg);
  font-weight: 600;
  line-height: 1.25;
  letter-spacing: -0.02em;
  color: var(--ink);
}

h2, .section-title {
  margin: 0 0 var(--space-2) 0;
  font-size: var(--text-md);
  font-weight: 600;
  line-height: 1.35;
  color: var(--ink);
}

.meta-text {
  font-size: var(--text-sm);
  font-weight: 400;
  color: var(--muted);
  line-height: 1.45;
}

.surface {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: var(--inset);
  min-width: 0;
  max-width: 100%;
}

.row-title {
  font-size: var(--text-sm);
  font-weight: 600;
  line-height: 1.4;
  color: var(--ink);
  overflow-wrap: anywhere;
}

.stack-sm { display: flex; flex-direction: column; gap: var(--space-1); }
.stack-md { display: flex; flex-direction: column; gap: var(--space-2); }
.stack-lg { display: flex; flex-direction: column; gap: var(--space-3); }

.section-block + .section-block {
  margin-top: var(--space-3);
  padding-top: var(--space-3);
  border-top: 1px solid var(--border);
}

.field {
  display: flex;
  flex-direction: column;
  gap: var(--space-1);
  min-width: 0;
}

.field-label {
  font-size: var(--text-sm);
  font-weight: 600;
  line-height: 1.35;
  color: var(--ink);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--space-2) var(--space-3);
  align-items: end;
}

.grid-4 {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--space-2);
}

.input-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: var(--space-2);
  align-items: center;
}

.action-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-2);
}

.action-row--between {
  justify-content: space-between;
}

input[type="text"],
input[type="password"],
input[type="number"],
select {
  width: 100%;
  height: var(--control-h);
  padding: 0 var(--space-2);
  background: var(--surface);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  font-family: var(--font-sans);
  font-size: var(--text-md);
  font-weight: 400;
  line-height: 1;
  font-variant-numeric: tabular-nums;
  transition: border-color var(--dur) var(--ease);
}

select {
  appearance: none;
  padding-right: 40px;
  cursor: pointer;
}

select.select-compact {
  height: var(--compact-h);
  padding: 0 34px 0 12px;
  font-size: var(--text-sm);
  font-weight: 600;
}

.select-wrap {
  position: relative;
  width: 100%;
  min-width: 0;
}

.select-wrap--compact {
  width: 140px;
  flex-shrink: 0;
}

.select-chevron {
  position: absolute;
  right: 14px;
  top: 50%;
  transform: translateY(-50%);
  width: 16px;
  height: 16px;
  color: var(--muted);
  pointer-events: none;
}

input:hover:not(:disabled),
select:hover:not(:disabled) {
  border-color: var(--muted);
}

input:focus-visible,
select:focus-visible,
button:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

input:disabled,
select:disabled {
  background: var(--bg);
  color: var(--muted);
  cursor: not-allowed;
}

input::placeholder {
  color: var(--muted);
}

button, .btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-1);
  height: var(--control-h);
  padding: 0 var(--space-2);
  background: var(--surface);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  font-family: var(--font-sans);
  font-size: var(--text-md);
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
  cursor: pointer;
  transition: border-color var(--dur) var(--ease), opacity var(--dur) var(--ease), background-color var(--dur) var(--ease);
}

button:hover:not(:disabled), .btn:hover:not(:disabled) {
  border-color: var(--ink);
}

button:disabled, .btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

button.btn-primary {
  background: var(--ink);
  color: var(--surface);
  border-color: var(--ink);
  padding: 0 var(--space-3);
}

button.btn-primary:hover:not(:disabled) {
  opacity: 0.9;
}

button.btn-accent {
  background: var(--accent);
  color: var(--surface);
  border-color: var(--accent);
}

button.btn-accent:hover:not(:disabled) {
  opacity: 0.92;
}

button.btn-danger {
  background: var(--danger);
  color: var(--surface);
  border-color: var(--danger);
  padding: 0 var(--space-3);
}

button.btn-danger:hover:not(:disabled) {
  opacity: 0.92;
}

button.btn-compact {
  height: var(--compact-h);
  padding: 0 var(--space-2);
  font-size: var(--text-sm);
}

.check-control {
  display: inline-flex;
  align-items: center;
  gap: var(--space-1);
  min-height: var(--compact-h);
  font-size: var(--text-sm);
  font-weight: 400;
  color: var(--ink);
  cursor: pointer;
}

.check-control input[type="checkbox"] {
  width: 18px;
  height: 18px;
  margin: 0;
  font-size: var(--text-sm);
  accent-color: var(--accent);
  cursor: pointer;
}

.status-tag {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: var(--compact-h);
  padding: 0 12px;
  border-radius: var(--radius);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-size: var(--text-sm);
  font-weight: 600;
  white-space: nowrap;
}

.status-tag--accent {
  border-color: var(--accent);
  color: var(--accent);
}

.status-tag--danger {
  border-color: var(--danger);
  color: var(--danger);
}

.status-icon {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}

.notice {
  display: none;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-2);
  padding: var(--space-2) var(--inset);
  margin-bottom: var(--space-2);
  border-radius: var(--radius);
  border: 1px solid var(--border);
  background: var(--surface);
  font-size: var(--text-sm);
  font-weight: 600;
}

.dynamic-slot:empty { display: none; }

.notice.show { display: flex; }
.notice--danger { border-color: var(--danger); color: var(--danger); }
.notice--accent { border-color: var(--accent); color: var(--accent); }

.inline-feedback {
  display: none;
  margin-top: var(--space-1);
  font-size: var(--text-sm);
  font-weight: 600;
}
.inline-feedback.show { display: block; }
.inline-feedback--ok { color: var(--accent); }
.inline-feedback--err { color: var(--danger); }

.data-table-wrap {
  width: 100%;
  min-width: 0;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: var(--text-sm);
}

th, td {
  padding: 12px var(--space-2) 12px 0;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: middle;
}

th:last-child, td:last-child {
  padding-right: 0;
}

th {
  font-weight: 600;
  color: var(--muted);
  white-space: nowrap;
}

tr:last-child td {
  border-bottom: 0;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--space-2);
}

.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: var(--inset);
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: var(--space-1);
}

.kpi-label {
  font-size: var(--text-sm);
  font-weight: 400;
  color: var(--muted);
}

.kpi-value {
  min-height: var(--compact-h);
  display: flex;
  align-items: center;
  font-size: var(--text-lg);
  font-weight: 600;
  line-height: 1.25;
  color: var(--ink);
}

.list-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  padding: var(--space-2) 0;
  border-bottom: 1px solid var(--border);
  min-width: 0;
}

.list-row > div {
  min-width: 0;
}

.list-row:first-child { padding-top: 0; }
.list-row:last-child { padding-bottom: 0; border-bottom: 0; }

.hidden { display: none !important; }

@media (max-width: 1023px) {
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid-2 { grid-template-columns: 1fr; }
  table.responsive-table thead { display: none; }
  table.responsive-table,
  table.responsive-table tbody,
  table.responsive-table tr,
  table.responsive-table td { display: block; width: 100%; }
  table.responsive-table tr {
    padding: var(--space-2) 0;
    border-bottom: 1px solid var(--border);
  }
  table.responsive-table tr:first-child { padding-top: 0; }
  table.responsive-table tr:last-child { padding-bottom: 0; border-bottom: 0; }
  table.responsive-table td {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--space-2);
    padding: 4px 0;
    border-bottom: 0;
  }
  table.responsive-table td::before {
    content: attr(data-label);
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--muted);
    flex-shrink: 0;
  }
  table.responsive-table td:empty { display: none; }
}

@media (max-width: 640px) {
  :root { --inset: 16px; }
  .page { padding: var(--space-3) var(--inset) var(--space-4); }
  .page-header { flex-direction: column; align-items: flex-start; min-height: 0; }
  .grid-4, .kpi-grid { grid-template-columns: 1fr; }
  .input-row { grid-template-columns: 1fr; }
  .list-row { flex-direction: column; align-items: flex-start; }
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition: none !important; }
}
"#;
