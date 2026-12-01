"""Streamlit UI components for the LogSentry dashboard.

Each module renders one dashboard section.  Pure logic (IP classification,
timeline aggregation, report generation, validation, exports) lives in the
``dashboard_utils`` package so it can be unit-tested without Streamlit.
"""
