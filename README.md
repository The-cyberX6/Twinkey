# TwinKey

**TwinKey** is a command-line tool for finding broken access control (IDOR/BOLA) in web apps and APIs. It replays two users' captured traffic against each other, swapping IDs between them, and confirms only matches that survive careful filtering — no raw percentages, no guesswork.

Coded by **Peter Oriasotie (CX6)**

## What it does

Give TwinKey two HAR files — one captured while browsing as "user A", one as "user B" — plus each user's login. It:

1. Matches up requests that hit the same kind of endpoint.
2. Finds every ID-looking value in the URL path, query string, and JSON body.
3. Swaps A's IDs into B's requests and B's IDs into A's requests — each still using its own owner's login.
4. Flags only matches it's confident about:
   - A URL/query-based swap that pulls back the other user's stored data, confirmed independently of the swapped value itself.
   - A response that contains the other user's own marker (a piece of data only they should see).
5. Anything that could just be an echo of submitted data (e.g. a body field you typed yourself) is marked **"needs manual look"**, never auto-confirmed.

## Install

```bash
git clone https://github.com/Cyber-diety/twinkey.git
cd twinkey
pip install httpx --break-system-packages   # or use a venv
```

## Use

```bash
python3 twinkey.py
```

Follow the prompts: target host, user A's HAR file, user B's HAR file, optional markers, permission confirmation.

Or non-interactively:

```bash
python3 twinkey.py userA.har userB.har --host target.example.com
```

## ⚠️ Permission required

Only run TwinKey against systems you own or are explicitly authorised to test. Unauthorised access testing can be a criminal offence in most jurisdictions.

## License

MIT
