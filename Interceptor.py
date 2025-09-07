from mitmproxy import http
import datetime
import json
import os
import re

LOG_FILE = "login_attempts.json"

keywords = ["username", "user", "email", "login", "password", "pass"]

# Ensure log file exists
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w") as f:
        json.dump([], f)

def save_entry(entry):
    with open(LOG_FILE, "r+") as f:
        data = json.load(f)
        data.append(entry)
        f.seek(0)
        json.dump(data, f, indent=4)

def request(flow: http.HTTPFlow) -> None:
    if flow.request.method != "POST":
        return

    body = flow.request.get_text()
    if not any(word in body.lower() for word in keywords):
        return

    entry = {
        "timestamp": str(datetime.datetime.now()),
        "type": "login_request",
        "url": flow.request.url,
        "headers": dict(flow.request.headers),
        "body": body
    }

    print("\n" + "="*70)
    print(f"[LOGIN REQUEST] {flow.request.url}")
    print("[Headers]")
    for k, v in flow.request.headers.items():
        print(f"{k}: {v}")
    print("\n[Body]")
    print(body)

    save_entry(entry)

def response(flow: http.HTTPFlow) -> None:
    if flow.request.method != "POST":
        return

    body = flow.request.get_text()
    if not any(word in body.lower() for word in keywords):
        return

    cookies = []
    if "set-cookie" in flow.response.headers:
        cookies = flow.response.headers.get_all("set-cookie")

    entry = {
        "timestamp": str(datetime.datetime.now()),
        "type": "login_response",
        "url": flow.request.url,
        "status_code": flow.response.status_code,
        "cookies": cookies,
        "headers": dict(flow.response.headers)
    }

    print("\n" + "-"*70)
    print(f"[LOGIN RESPONSE] {flow.request.url}")
    print(f"Status: {flow.response.status_code}")
    if cookies:
        print("\n[Cookies]")
        for c in cookies:
            print(c)

    save_entry(entry)
