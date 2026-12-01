# Dashboard Screenshots

The seven screenshots must come from the **real running application** with the
bundled synthetic sample `sample_syslog_auth.log` — never from mocked or edited
HTML, and never with fabricated data.

> These screenshots require a running browser and are captured manually. This
> file records exactly what to capture and where to save it so the set is
> reproducible and truthful.

## How to capture

```bash
streamlit run dashboard.py
```

1. Open `http://localhost:8501`.
2. In the picker, select `sample_syslog_auth.log — 5 detection scenarios`.
3. Use your browser/OS screenshot tool (e.g. `PrtScn`, macOS `Cmd+Shift+4`,
   or a tool like Flameshot) at 1920×1080.
4. Save each file into `docs/screenshots/`.

## Required screenshots

| # | View | How to reach it | Suggested filename |
|---|---|---|---|
| 1 | Main dashboard overview | Top of the page (KPIs visible) | `01_overview.png` |
| 2 | Authentication timeline | **Activity** tab | `02_timeline.png` |
| 3 | Attack detection analytics | **Detection** tab | `03_detection.png` |
| 4 | Flagged source IP table | **IP Intelligence** tab | `04_ip_intelligence.png` |
| 5 | User activity analytics | **Users** tab | `05_user_analytics.png` |
| 6 | Security alert explorer | **Alerts** tab | `06_alert_explorer.png` |
| 7 | Incident summary | **Incident** tab | `07_incident_summary.png` |

## Capture checklist

- [ ] Dark SOC theme is active (default).
- [ ] `sample_syslog_auth.log` is loaded (the sample that shows all 5 rules).
- [ ] No real usernames, hostnames, public IPs or credentials are visible.
- [ ] The KPI accounting line is visible in the overview screenshot.
- [ ] Each screenshot is a full window capture at a consistent resolution.
- [ ] Files are committed to `docs/screenshots/` (not left only on disk).

## Alternative (no GUI)

If you are working on a headless machine and cannot capture a browser, Streamlit's
AppTest framework still verifies the app renders without errors and that every
section is populated:

```bash
python -m unittest -v           # includes the dashboard integration tests
```

The `test_dashboard.py` suite and the AppTest smoke check confirm the dashboard
runs; the screenshots above remain a manual, visual step.
