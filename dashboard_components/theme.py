"""Shared SOC-inspired visual language for the LogSentry dashboard.

Colours are chosen for security meaning, not decoration:
* red    = critical / failed
* orange = high
* amber  = medium
* cyan   = accent / informational
* green  = success / safe
"""

from __future__ import annotations

import altair as alt
import streamlit as st

__all__ = [
    "PALETTE",
    "SEVERITY_COLORS",
    "SEVERITY_ORDER",
    "apply_theme",
    "severity_color",
    "style_chart",
]

PALETTE = {
    "bg": "#0b1220",           # deep navy background
    "surface": "#111a2e",      # panel
    "surface_2": "#16213a",    # raised panel
    "border": "#22304f",
    "text": "#e2e8f0",
    "muted": "#8b98b5",
    "accent": "#38bdf8",       # cyan
    "blue": "#3b82f6",
    "success": "#34d399",      # green
    "failed": "#ef4444",       # red
}

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#f59e0b",
    "LOW": "#38bdf8",
    "INFO": "#38bdf8",
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def severity_color(severity: str) -> str:
    """Return a stable colour for a severity label (unknown → cyan)."""
    return SEVERITY_COLORS.get(str(severity).upper(), PALETTE["accent"])


_CSS = """
<style>
:root {
  --ls-bg: #0b1220;
  --ls-surface: #111a2e;
  --ls-surface-2: #16213a;
  --ls-border: #22304f;
  --ls-text: #e2e8f0;
  --ls-muted: #8b98b5;
  --ls-accent: #38bdf8;
  --ls-success: #34d399;
  --ls-failed: #ef4444;
}

/* Base */
.stApp {
  background: var(--ls-bg);
  color: var(--ls-text);
}
[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 1.5rem; padding-bottom: 3rem; max-width: 1200px; }

/* Sidebar */
[data-testid="stSidebar"] {
  background: var(--ls-surface);
  border-right: 1px solid var(--ls-border);
}
[data-testid="stSidebar"] * { color: var(--ls-text); }

/* Typography */
h1, h2, h3, h4 { color: var(--ls-text); letter-spacing: -0.01em; }
h1 { font-weight: 700; }
h2 { border-bottom: 1px solid var(--ls-border); padding-bottom: 0.4rem; }
p, li, label, span { color: var(--ls-text); }
[data-testid="stCaptionContainer"], .stCaption { color: var(--ls-muted); }

/* Metrics */
[data-testid="stMetric"] {
  background: var(--ls-surface);
  border: 1px solid var(--ls-border);
  border-radius: 10px;
  padding: 0.85rem 1rem;
}
[data-testid="stMetricValue"] { color: var(--ls-text); font-weight: 700; }
[data-testid="stMetricLabel"] { color: var(--ls-muted); }

/* Dataframes / tables */
[data-testid="stDataFrame"] {
  background: var(--ls-surface);
  border: 1px solid var(--ls-border);
  border-radius: 10px;
  padding: 0.25rem;
}
[data-testid="stDataFrame"] * { font-size: 0.82rem; }

/* Expanders and tabs */
[data-testid="stExpander"] {
  background: var(--ls-surface);
  border: 1px solid var(--ls-border);
  border-radius: 10px;
}
.stTabs [data-baseweb="tab-list"] { gap: 0.25rem; }
.stTabs [data-baseweb="tab"] {
  background: var(--ls-surface);
  border: 1px solid var(--ls-border);
  border-radius: 8px 8px 0 0;
  color: var(--ls-muted);
}
.stTabs [aria-selected="true"] { color: var(--ls-accent); }

/* Buttons and inputs */
.stButton > button, .stDownloadButton > button {
  background: var(--ls-surface-2);
  border: 1px solid var(--ls-border);
  color: var(--ls-text);
  border-radius: 8px;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: var(--ls-accent);
  color: var(--ls-accent);
}

/* Custom KPI cards */
.ls-kpi-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.65rem;
  margin: 0.35rem 0 0.9rem 0;
}
.ls-kpi {
  flex: 1 1 150px;
  min-width: 140px;
  background: var(--ls-surface);
  border: 1px solid var(--ls-border);
  border-left: 3px solid var(--ls-accent);
  border-radius: 10px;
  padding: 0.7rem 0.9rem;
}
.ls-kpi--critical { border-left-color: var(--ls-failed); }
.ls-kpi--high { border-left-color: #f97316; }
.ls-kpi--success { border-left-color: var(--ls-success); }
.ls-kpi--muted { border-left-color: var(--ls-muted); }
.ls-kpi .ls-kpi-label {
  color: var(--ls-muted);
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.ls-kpi .ls-kpi-value {
  color: var(--ls-text);
  font-size: 1.55rem;
  font-weight: 700;
  line-height: 1.2;
}
.ls-kpi .ls-kpi-sub {
  color: var(--ls-muted);
  font-size: 0.74rem;
}

/* Ethical notice */
.ls-notice {
  background: var(--ls-surface);
  border: 1px solid var(--ls-border);
  border-radius: 8px;
  padding: 0.55rem 0.85rem;
  color: var(--ls-muted);
  font-size: 0.78rem;
}
</style>
"""


def apply_theme() -> None:
    """Inject the dark SOC stylesheet and set the Altair chart theme."""
    st.markdown(_CSS, unsafe_allow_html=True)


def style_chart(chart: alt.Chart) -> alt.Chart:
    """Apply a consistent dark, borderless style to an Altair chart."""
    return (
        chart.configure_view(strokeWidth=0, fill=None)
        .configure_axis(
            labelColor=PALETTE["muted"],
            titleColor=PALETTE["muted"],
            gridColor=PALETTE["border"],
            tickColor=PALETTE["border"],
            domainColor=PALETTE["border"],
        )
        .configure_legend(
            labelColor=PALETTE["text"],
            titleColor=PALETTE["text"],
        )
        .properties(width="container")
    )
