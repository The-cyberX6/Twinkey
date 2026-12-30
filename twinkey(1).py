#!/usr/bin/env python3
"""TwinKey — Broken Access Control / IDOR checker.

Give it two HAR captures of the SAME site — one browsed as user A, one
browsed as user B — plus each user's login (cookie / token / header).

It matches up requests that hit the same kind of endpoint (same method,
same URL shape, same body shape), finds the values in them that look
like IDs (in the URL path, the query string, or the JSON body), and
swaps A's IDs into B's request and B's IDs into A's request — each still
using its OWNER's own login. If swapping the ID still returns the other
person's data, that endpoint doesn't check ownership: a classic IDOR.

Use only on systems you are authorised to test.
Needs: pip install httpx
"""
import argparse, difflib, json, re, shlex, sys, time
from urllib.parse import urlsplit, parse_qsl

try:
    import httpx
except ImportError:
    sys.exit("This needs httpx. Install it with: pip install httpx")

RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

KEY_ART = [
    r"   __     __  ",
    r"  (__)---(__) ",
    r"  (__)---(__) ",
    r"  _/     \_   ",
]


VERSION = "4.2.1"


def draw_box(lines, pad=4, use_color=False, red=False, min_width=0):
    width = max(max((len(l) for l in lines), default=0) + pad, min_width)
    top = "+" + "-" * width + "+"
    body = [f"|{l.center(width)}|" for l in lines]
    box = "\n".join([top, *body, top])
    if use_color:
        color = RED if red else ""
        return f"{color}{BOLD}{box}{RESET}"
    return box


def build_banner(use_color=True):
    lines = [
        "",
        *KEY_ART,
        "",
        "T W I N K E Y",
        f"v{VERSION}  -  Coded by Peter Oriasotie (CX6)",
        "",
        "!! PERMISSION REQUIRED — only test systems you OWN or are AUTHORISED to test !!",
        "",
    ]
    return draw_box(lines, pad=4, use_color=use_color, red=True, min_width=70)


BANNER = build_banner(use_color=sys.stdout.isatty())

AUTH = {"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}
DROP = {"host", "content-length", "accept-encoding", "connection", "if-none-match", "if-modified-since"}
STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map")
SAFE = {"GET", "HEAD", "OPTIONS"}

ID_KEY_RE = re.compile(r"(?i)\b(id|uid|uuid|guid|key|token|ref|reference|account|user|order|owner|number|no)\b")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX24_RE = re.compile(r"^[0-9a-f]{24}$", re.I)


# ---------------------------------------------------------------- parsing

def strip_quotes(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s.strip()


def load_har(path, hosts, unsafe):
    """Return a list of request dicts, de-duplicated, in-scope only."""
    with open(path, encoding="utf-8-sig") as f:
        entries = json.load(f)["log"]["entries"]
    seen, out = set(), []
    for e in entries:
        r = e["request"]
        method, url = r["method"].upper(), r["url"]
        u = urlsplit(url)
        body = (r.get("postData") or {}).get("text")
        key = (method, url, body)
        if (u.netloc not in hosts or u.path.lower().endswith(STATIC) or key in seen
                or (method not in SAFE and not unsafe)):
            continue
        seen.add(key)
        headers = {h["name"]: h["value"] for h in r["headers"]
                   if not h["name"].startswith(":") and h["name"].lower() not in DROP}
        out.append({"method": method, "url": url, "path": u.path, "query": u.query,
                    "headers": headers, "body": body})
    return out


# ------------------------------------------------------------ id-finding

def looks_like_id(s):
    if not s:
        return False
    if s.isdigit():
        return True
    if UUID_RE.match(s) or HEX24_RE.match(s):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{6,}", s)) and any(c.isdigit() for c in s)


def path_shape_and_ids(path):
    """Replace id-looking path segments with a placeholder; return (shape, [(index, value)])."""
    parts = path.split("/")
    ids, shaped = [], []
    for i, seg in enumerate(parts):
        if looks_like_id(seg):
            ids.append(("path", i, seg))
            shaped.append("{id}")
        else:
            shaped.append(seg)
    return "/".join(shaped), ids


def query_ids(qs):
    ids = []
    for k, v in parse_qsl(qs, keep_blank_values=True):
        if ID_KEY_RE.search(k) or looks_like_id(v):
            ids.append(("query", k, v))
    return ids


def body_ids(text):
    """Walk a JSON body and collect (path-tuple, value) for id-looking fields."""
    ids = []
    try:
        data = json.loads(text) if text else None
    except ValueError:
        return ids, None

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    walk(v, path + (k,))
                elif (ID_KEY_RE.search(k) and isinstance(v, (str, int))) or (
                        isinstance(v, str) and looks_like_id(v)):
                    ids.append(("body", path + (k,), v))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + (i,))

    walk(data, ())
    return ids, data


def all_ids(req):
    shape, p_ids = path_shape_and_ids(req["path"])
    q_ids = query_ids(req["query"])
    b_ids, body_obj = body_ids(req["body"]) if req["body"] else ([], None)
    body_keys = tuple(sorted(body_obj.keys())) if isinstance(body_obj, dict) else ()
    req_shape = (req["method"], shape, body_keys)
    return req_shape, p_ids + q_ids + b_ids, body_obj


def apply_swap(req, locations, replacements, body_obj):
    """Return a new request dict with the given id locations replaced."""
    path_parts = req["path"].split("/")
    q_pairs = parse_qsl(req["query"], keep_blank_values=True)
    new_body_obj = json.loads(json.dumps(body_obj)) if body_obj is not None else None
    changed = []
    for loc, new_val in zip(locations, replacements):
        kind = loc[0]
        if kind == "path":
            _, idx, old_val = loc
            path_parts[idx] = str(new_val)
            changed.append(f"path[{idx}] {old_val} -> {new_val}")
        elif kind == "query":
            _, key, old_val = loc
            q_pairs = [(k, str(new_val) if k == key else v) for k, v in q_pairs]
            changed.append(f"query:{key} {old_val} -> {new_val}")
        elif kind == "body":
            _, keypath, old_val = loc
            node = new_body_obj
            for k in keypath[:-1]:
                node = node[k]
            node[keypath[-1]] = new_val
            changed.append(f"body:{'.'.join(map(str, keypath))} {old_val} -> {new_val}")
    new_path = "/".join(path_parts)
    new_query = "&".join(f"{k}={v}" for k, v in q_pairs)
    new_url = req["url"].split("?")[0].rsplit(req["path"], 1)[0] + new_path
    if new_query:
        new_url += "?" + new_query
    new_body = json.dumps(new_body_obj) if new_body_obj is not None else req["body"]
    return {**req, "path": new_path, "query": new_query, "url": new_url, "body": new_body}, changed


# --------------------------------------------------------------- sending

def normalise(text):
    try:
        return json.dumps(json.loads(text), sort_keys=True, indent=1)
    except (ValueError, TypeError):
        return text or ""


def similarity(a, b):
    a, b = a or "", b or ""
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, normalise(a[:50000]).splitlines(),
                                   normalise(b[:50000]).splitlines(), autojunk=False).ratio()


MARGIN = 0.12  # how much closer to the OTHER user's data than to the requester's own, to count


def mask(text, values):
    """Blank out any value we deliberately injected, so an echo of our own input can't look like a leak.
    Whole-token only (word boundaries), so masking "1" doesn't also eat the "1" inside "10000000"."""
    if not text:
        return text
    for v in values:
        v = str(v)
        if v:
            text = re.sub(r"(?<![0-9A-Za-z])" + re.escape(v) + r"(?![0-9A-Za-z])", "\ufffc", text)
    return text


def leaked(own_text, other_text, candidate, marker, threshold, injected_values=(), body_only_swap=False):
    """Confirmed only on strong evidence that survives masking out what we ourselves submitted.
    Returns (is_leak, reason, needs_manual_check)."""
    if not 200 <= candidate.status_code < 300:
        return False, f"blocked ({candidate.status_code})", False

    marker_was_injected = marker and any(str(marker) == str(v) for v in injected_values)
    if marker and marker in candidate.text and not marker_was_injected:
        return True, "confirmed — response contains the other user's own marker", False

    if body_only_swap:
        # Everything swapped here came from the REQUEST BODY — something the server was simply
        # told, not something it looked up on its own. A matching response there usually just means
        # "the server echoed back what I sent it", which proves nothing about access control.
        # Without a genuine (non-injected) marker, this can't be confirmed either way.
        return False, ("inconclusive — only body fields were swapped here, so a matching response can "
                       "just be an echo of what was submitted, not evidence of a leak — verify by hand"), True

    if not other_text:
        return False, "no baseline to compare", True

    m_own = mask(own_text, injected_values)
    m_other = mask(other_text, injected_values)
    m_cand = mask(candidate.text, injected_values)

    baselines_collapse = similarity(m_own, m_other) >= threshold
    score_other = similarity(m_other, m_cand)
    score_own = similarity(m_own, m_cand) if m_own else 0.0

    if not baselines_collapse and score_other >= threshold and (score_other - score_own) >= MARGIN:
        return True, ("confirmed — still matches the other user's own data (and not the requester's), "
                      "even once the swapped value itself is ignored"), False

    raw_other = similarity(other_text, candidate.text)
    if marker_was_injected or baselines_collapse or (raw_other >= threshold and score_other < threshold):
        return False, ("inconclusive — the match is fully explained by the value that was swapped in "
                       "(likely just an echo of the request), not by anything else in the response — "
                       "verify by hand"), True
    return False, "no clear match", False


def curl(req, note=""):
    parts = ["curl", "-i", "-X", req["method"], shlex.quote(req["url"])]
    for k, v in req["headers"].items():
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    if req["body"]:
        parts += ["--data-raw", shlex.quote(req["body"])]
    line = " ".join(parts)
    return f"{note}\n```bash\n{line}\n```" if note else f"```bash\n{line}\n```"


# ------------------------------------------------------------- the checks

def run(hosts, reqs_a, reqs_b, markers, threshold, delay, proxy, insecure, include_unsafe, out_path):
    def send(req):
        time.sleep(delay)
        return httpx.request(req["method"], req["url"], headers=req["headers"], content=req["body"],
                             timeout=15, proxy=proxy, verify=not insecure)

    marker_a, marker_b = markers

    # group each user's requests by shape
    shapes_a, shapes_b = {}, {}
    for r in reqs_a:
        shape, ids, body_obj = all_ids(r)
        shapes_a.setdefault(shape, []).append((r, ids, body_obj))
    for r in reqs_b:
        shape, ids, body_obj = all_ids(r)
        shapes_b.setdefault(shape, []).append((r, ids, body_obj))

    findings, maybes, pairs_tested, skipped = [], [], 0, 0
    common_shapes = sorted(set(shapes_a) & set(shapes_b))
    use_color = sys.stdout.isatty()
    pairs_to_run = [(shape, a, b) for shape in common_shapes
                     for a, b in zip(shapes_a[shape], shapes_b[shape])]
    total = len(pairs_to_run)

    if not total:
        print("No matching endpoints found between the two HAR files on the given host(s).")
        print("TwinKey matches by method + URL shape + JSON body keys — make sure both users")
        print("visited the same pages.")
        return

    for i, (shape, (a_req, a_ids, a_body), (b_req, b_ids, b_body)) in enumerate(pairs_to_run, 1):
        if use_color:
            sys.stdout.write(f"\rScanning... {i}/{total} endpoints checked")
            sys.stdout.flush()

        a_by_loc = {(l[0], l[1] if l[0] != "body" else l[1]): l for l in a_ids}
        common_keys = [k for k in a_by_loc if any((l[0], l[1] if l[0] != "body" else l[1]) == k for l in b_ids)]
        if not common_keys:
            continue
        b_by_loc = {(l[0], l[1] if l[0] != "body" else l[1]): l for l in b_ids}
        a_locs = [a_by_loc[k] for k in common_keys]
        b_locs = [b_by_loc[k] for k in common_keys]

        try:
            base_a = send(a_req)
            base_b = send(b_req)
            if not (200 <= base_a.status_code < 300 and 200 <= base_b.status_code < 300):
                skipped += 1
                continue
            req_a_with_b_ids, changed_ab = apply_swap(a_req, a_locs, [l[2] for l in b_locs], a_body)
            req_b_with_a_ids, changed_ba = apply_swap(b_req, b_locs, [l[2] for l in a_locs], b_body)
            resp1 = send(req_a_with_b_ids)   # A's auth, B's ids
            resp2 = send(req_b_with_a_ids)   # B's auth, A's ids
        except httpx.HTTPError:
            skipped += 1
            continue

        pairs_tested += 1
        body_only = all(l[0] == "body" for l in a_locs)
        leak1, why1, maybe1 = leaked(base_a.text, base_b.text, resp1, marker_b, threshold,
                                      [l[2] for l in b_locs], body_only_swap=body_only)
        leak2, why2, maybe2 = leaked(base_b.text, base_a.text, resp2, marker_a, threshold,
                                      [l[2] for l in a_locs], body_only_swap=body_only)

        # One endpoint with a broken ownership check is ONE vulnerability — even when it's
        # demonstrable in both directions. Merge those into a single finding with both as evidence,
        # rather than counting the same bug twice.
        if leak1 and leak2:
            findings.append(
                f"## CONFIRMED: {a_req['method']} {a_req['path']} — broken access control (IDOR)\n\n"
                f"This endpoint doesn't check that the requester owns the resource — it returns the "
                f"other user's data no matter whose login is used.\n\n"
                f"**Evidence 1 — A's login, B's ID:** {why1}\nSwapped: {', '.join(changed_ab)}\n\n"
                f"{curl(req_a_with_b_ids)}\n\n"
                f"**Evidence 2 — B's login, A's ID:** {why2}\nSwapped: {', '.join(changed_ba)}\n\n"
                f"{curl(req_b_with_a_ids)}\n")
        elif leak1:
            findings.append(f"## CONFIRMED: {a_req['method']} {a_req['path']} — A can see B's data\n\n"
                            f"Swapped: {', '.join(changed_ab)}\n\nWhy: {why1}\n\n"
                            f"{curl(req_a_with_b_ids)}\n")
        elif leak2:
            findings.append(f"## CONFIRMED: {b_req['method']} {b_req['path']} — B can see A's data\n\n"
                            f"Swapped: {', '.join(changed_ba)}\n\nWhy: {why2}\n\n"
                            f"{curl(req_b_with_a_ids)}\n")
        else:
            if maybe1:
                maybes.append(f"- {a_req['method']} {a_req['path']} (A, swapped {', '.join(changed_ab)}): {why1}")
            if maybe2:
                maybes.append(f"- {b_req['method']} {b_req['path']} (B, swapped {', '.join(changed_ba)}): {why2}")

    if use_color:
        sys.stdout.write("\r" + " " * 50 + "\r")
        sys.stdout.flush()

    report = [f"# TwinKey report\n\nEndpoint pairs tested: {pairs_tested}. Skipped: {skipped}. "
              f"Confirmed: {len(findings)}.\n"]
    if findings:
        report.append("\n".join(findings))
    else:
        report.append("No confirmed findings.\n")
    if maybes:
        report.append("## Needs a manual look (not confirmed — not enough evidence either way)\n\n" +
                      "\n".join(maybes) + "\n")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(report))

    result_lines = [
        "SCAN COMPLETE",
        "",
        f"Endpoint pairs tested: {pairs_tested}   Skipped: {skipped}",
        f"Confirmed findings:    {len(findings)}",
        f"Needs manual look:     {len(maybes)}",
        "",
        f"Full report: {out_path}",
    ]
    print(draw_box(result_lines, pad=6, use_color=use_color, red=bool(findings)))
    if findings:
        print("\nConfirmed:")
        for f_ in findings:
            title = f_.splitlines()[0].replace("## CONFIRMED: ", "")
            print(f"  - {title}")


# -------------------------------------------------------------------- CLI

def ask(prompt, default=None, required=True):
    suffix = f" [{default}]" if default is not None else ""
    while True:
        val = strip_quotes(input(f"{prompt}{suffix}: "))
        if not val and default is not None:
            return default
        if val or not required:
            return val
        print("  This one's needed — please enter a value.")


def ask_yes_no(prompt):
    while True:
        val = input(f"{prompt} (y/n): ").strip().lower()
        if val in ("y", "yes"):
            return True
        if val in ("n", "no"):
            return False


def interactive():
    print(BANNER)
    target = ask("Target website (host, e.g. shop.example.com — comma-separate for several)")
    hosts = {h.strip() for h in target.split(",") if h.strip()}

    har_a = ask("User A's HAR file (drag the file in, or paste its path)")
    har_b = ask("User B's HAR file (drag the file in, or paste its path)")

    summary = draw_box([
        "",
        f"Target:  {', '.join(sorted(hosts))}",
        f"User A:  {har_a}",
        f"User B:  {har_b}",
        "",
    ], pad=4, use_color=sys.stdout.isatty(), red=False)
    print(f"\n{summary}")
    if not ask_yes_no("Continue with this setup?"):
        sys.exit("Stopped — nothing was sent.")

    marker_a = ask("Something only user A should see, e.g. A's email (optional)", default="", required=False)
    marker_b = ask("Something only user B should see, e.g. B's email (optional)", default="", required=False)

    if not ask_yes_no("Do you have permission to test this target?"):
        sys.exit("Stopped — only test systems you're authorised to test.")

    include_unsafe = ask_yes_no("Also replay POST/PUT/PATCH/DELETE requests? (changes real data — use a test environment)")

    reqs_a = load_har(har_a, hosts, include_unsafe)
    reqs_b = load_har(har_b, hosts, include_unsafe)
    if not reqs_a or not reqs_b:
        sys.exit("One of the HAR files had no in-scope requests. Check the host name and try again.")

    run(hosts, reqs_a, reqs_b, (marker_a or None, marker_b or None),
        threshold=0.9, delay=0.3, proxy=None, insecure=False,
        include_unsafe=include_unsafe, out_path="report.md")


def main():
    if len(sys.argv) == 1:
        interactive()
        return

    print(BANNER)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("har_a", help="HAR file captured while logged in as user A")
    p.add_argument("har_b", help="HAR file captured while logged in as user B")
    p.add_argument("--host", action="append", required=True, help="in-scope host[:port] (repeatable)")
    p.add_argument("--marker-a", help="string only user A should see")
    p.add_argument("--marker-b", help="string only user B should see")
    p.add_argument("--threshold", type=float, default=0.9)
    p.add_argument("--delay", type=float, default=0.3)
    p.add_argument("--include-unsafe", action="store_true")
    p.add_argument("--proxy")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("-o", "--out", default="report.md")
    args = p.parse_args()

    hosts = set(args.host)
    reqs_a = load_har(args.har_a, hosts, args.include_unsafe)
    reqs_b = load_har(args.har_b, hosts, args.include_unsafe)
    if not reqs_a or not reqs_b:
        sys.exit("One of the HAR files had no in-scope requests. Check --host and try again.")

    run(hosts, reqs_a, reqs_b, (args.marker_a, args.marker_b), args.threshold, args.delay,
        args.proxy, args.insecure, args.include_unsafe, args.out)


if __name__ == "__main__":
    main()
