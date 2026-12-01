"""Application header, status card and ethical-use notice."""

from __future__ import annotations

import streamlit as st

__all__ = ["render_brand", "render_ethical_notice", "render_status"]


def render_brand() -> None:
    """Render the branded application header (always visible)."""
    st.markdown(
        """
        <div style="display:flex;align-items:center;gap:0.8rem;margin-bottom:0.2rem;">
          <div style="font-size:2.2rem;line-height:1;">&#128737;&#65039;</div>
          <div>
            <div style="font-size:1.6rem;font-weight:800;color:#e2e8f0;">LogSentry</div>
            <div style="color:#8b98b5;font-size:0.9rem;">
              SSH Authentication Monitoring &middot; Security Analytics &middot; Week 4
            </div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_status(filename: str, status: str, status_color: str, analyzed_at: str) -> None:
    """Render the current analysis status card."""
    st.markdown(
        f"""
        <div style="background:#111a2e;border:1px solid #22304f;border-radius:8px;
                    padding:0.55rem 0.8rem;font-size:0.8rem;margin:0.4rem 0 0.8rem 0;
                    display:flex;flex-wrap:wrap;gap:1rem;align-items:center;">
          <span><span style="color:#8b98b5;">Status&nbsp;</span>
            <span style="color:{status_color};font-weight:600;">{status}</span></span>
          <span><span style="color:#8b98b5;">File&nbsp;</span>
            <code style="color:#38bdf8;">{_esc(filename)}</code></span>
          <span><span style="color:#8b98b5;">Analysed&nbsp;</span>{_esc(analyzed_at)}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_ethical_notice() -> None:
    """Render the concise ethical-use notice."""
    st.markdown(
        """
        <div class="ls-notice">
          &#9888;&#65039; <strong>Ethical use:</strong> analyse only logs you own or are
          explicitly authorised to review. Uploaded content is processed in memory and is
          not written to disk by the dashboard; nothing is sent to external services.
        </div>
        """,
        unsafe_allow_html=True,
    )


def _esc(value: str) -> str:
    """Escape a small string for safe inline HTML placement."""
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
