# ZAP scan hook, loaded by zap-baseline.py --hook (scripts/dast-zap.sh).
# Keeps the spider away from /logout so the scan keeps the user1 session and covers the
# same logged-in pages on every run (EX-03: the crawl was not deterministic; on Dec 5 one
# run lost its session part-way and covered fewer pages). Logging out is a POST with a
# CSRF token, and GET /logout only redirects, but excluding the path removes the risk
# whatever the spider finds.


def zap_started(zap, target):
    zap.spider.exclude_from_scan(r".*/logout.*")
