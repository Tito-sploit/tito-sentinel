# Tito Sentinel

Tito Sentinel is a defensive website security assessment helper written with Python's standard library. It checks DNS resolution and TLS, reviews common security headers and cookie attributes, reads public discovery files such as `robots.txt`, `sitemap.xml`, and `security.txt`, crawls same-host pages, checks a fixed list of common paths, and at higher scan levels sends optional `HEAD` and `OPTIONS` requests. It writes JSON and HTML reports plus a scan log under `reports/`.

## Run

Use Python 3:

```sh
python3 tito_sentinel.py
```

Enter the website URL and a scan level from 1 to 5. The program then requires you to confirm that you have written authorization for the target by entering `YES`, and asks you to type `START` before it begins. Reports are saved in a timestamped folder under `reports/` in the current working directory.

## Safety and limits

This is a defensive assessment helper. It makes no exploit attempts and submits no forms. It stays on one hostname and blocks cross-host redirects; requests are spaced by 0.8 seconds. Only point it at a site you are authorised to test, and only proceed when you have written authorization.

An automated scan is not a guarantee of security or a substitute for a full assessment. Results can be incomplete or inaccurate and need manual review.
