"""Shared page layout."""
from flask import render_template_string

LAYOUT = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{{ title }}</title>
<style nonce="{{ nonce }}">
body{font:16px/1.5 "Segoe UI",system-ui,sans-serif;margin:0;background:#f4f5f7;color:#1c2430}
header{background:{{ colour }};color:#fff;padding:14px 24px;font-weight:600}
main{max-width:860px;margin:28px auto;background:#fff;border:1px solid #d9dde3;border-radius:6px;padding:24px 28px}
h1{font-size:1.5rem;margin:0 0 12px}h2{font-size:1.1rem;margin:26px 0 8px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid #e5e8ec;overflow-wrap:anywhere}
th{width:210px;font-weight:600;color:#495466}label{display:block;margin:14px 0 4px;font-weight:600}
input{font:inherit;padding:8px 10px;width:100%;max-width:340px;box-sizing:border-box;border:1px solid #98a2b0;border-radius:4px}
button{font:inherit;margin-top:18px;padding:8px 20px;background:{{ colour }};color:#fff;border:0;border-radius:4px;cursor:pointer}
.err{background:#fdecea;border:1px solid #e0a39c;padding:10px 14px;border-radius:4px}
.note{color:#495466}pre{background:#f4f5f7;padding:12px;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}
a{color:#1a56a8}nav a{margin-right:18px}
</style></head><body><header>{{ banner }}</header><main>""" + "{{ body }}" + "</main></body></html>"


def render(title, banner, colour, nonce, body):
    return render_template_string(LAYOUT, title=title, banner=banner, colour=colour, nonce=nonce, body=body)


def security_headers(response, nonce, form_action="'self'"):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; form-action %s; "
        "frame-ancestors 'none'; base-uri 'none'" % (nonce, nonce, form_action))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
