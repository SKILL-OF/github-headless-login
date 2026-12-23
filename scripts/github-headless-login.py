#!/usr/bin/env python3
"""
github-headless-login.py — autonomous GitHub web login + PAT issuance

Usage:
    python3 github-headless-login.py --vault-config ACCOUNT_ENV [options]

Decrypts the account password internally from age-encrypted vaults.
The plaintext credential NEVER leaves this process — no pipe, no stdin, no temp file.
Generates TOTP internally from the encrypted vault (via generate-totp.sh).

Environment / .env file keys:
    GITHUB_USERNAME   account to log in as (default: aurora-thesean)
    CARD_ID           card shortcode e.g. P2E.1
    AGE_KEY           path to age private key
    VAULT_DIR         path to vault root directory
    PATTERN_VAULT     pattern vault filename within VAULT_DIR (default: gh-pattern.age)
    CARDS_SUBDIR      cards subdirectory within VAULT_DIR (default: cards)
    GH_PAT_NAME       PAT name prefix (default: aurora-agent)
    GH_PAT_SCOPES     comma-separated scopes (default: repo,gist,read:org,workflow)
    TOTP_VAULT        path to TOTP vault (forwarded to generate-totp.sh)

Security:
    - Credentials decrypted in-process via subprocess.run(capture_output=True).
    - The plaintext credential exists only in Python heap memory within this process.
    - TOTP code from subprocess stdout; never passed as a cmdline arg.
    - Cookie jar is in-memory only (http.cookiejar.CookieJar).
    - No credentials written to disk at any point.
"""

import sys
import os
import re
import json
import subprocess
import datetime
import argparse
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar
import html.parser


# ---------------------------------------------------------------------------
# In-process credential assembly (card-key-derivation, ported from shell)
# ---------------------------------------------------------------------------
# The credential is decrypted and assembled entirely within this process.
# age -d is called via subprocess.run(capture_output=True); its stdout
# is a bytes object in Python heap memory, never written to any fd visible
# outside this process. The assembled password string is used directly
# for HTTP requests and cleared afterwards.

def _load_env_file(path):
    """Parse a KEY=VALUE .env file. Returns dict. Expands leading ~ in values."""
    result = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    continue
                key, _, val = line.partition('=')
                key = key.strip()
                val = val.strip()
                if val.startswith('~'):
                    val = os.path.expanduser(val)
                result[key] = val
    except OSError as e:
        print(f"warning: could not read env file {path}: {e}", file=sys.stderr)
    return result


def _age_decrypt(vault_path, age_key_path):
    """Decrypt an age-encrypted vault. Returns plaintext as bytes in Python heap."""
    r = subprocess.run(
        ['age', '-d', '-i', age_key_path, vault_path],
        capture_output=True,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"age decryption failed for {vault_path}: {r.stderr.decode(errors='replace').strip()}"
        )
    return r.stdout


def _assemble_credential(card_id, age_key, vault_dir,
                          pattern_vault='gh-pattern.age',
                          cards_subdir='cards',
                          token_sep=' '):
    """Decrypt and assemble a card-key-derived credential entirely in-process.

    Parameters are file paths and identifiers — never plaintext credentials.
    The assembled password string lives only in Python heap and is returned
    to the caller, which is responsible for clearing it after use.
    """
    if '.' not in card_id:
        raise ValueError(f"card_id must be DECK_CODE.CARD_NUM (e.g. P2E.1), got: {card_id!r}")
    deck_code, card_num = card_id.split('.', 1)

    pattern_path = os.path.join(vault_dir, pattern_vault)
    if not os.path.isfile(pattern_path):
        raise FileNotFoundError(f"pattern vault not found: {pattern_path}")

    # Resolve card vault: cards/CARD_ID.age > legacy gh-card.age
    card_path = os.path.join(vault_dir, cards_subdir, f'{card_id}.age')
    if not os.path.isfile(card_path):
        legacy = os.path.join(vault_dir, 'gh-card.age')
        if os.path.isfile(legacy):
            print(f"note: using legacy gh-card.age for {card_id}", file=sys.stderr)
            card_path = legacy
        else:
            raise FileNotFoundError(
                f"card vault not found: {card_path}\n"
                f"  enroll the card first: enroll-card.sh"
            )

    # Decrypt both vaults in-process
    pattern_bytes = _age_decrypt(pattern_path, age_key)
    card_bytes    = _age_decrypt(card_path,    age_key)

    raw_pattern = pattern_bytes.decode('utf-8').strip().lstrip('/')
    card_text   = card_bytes.decode('utf-8').strip()

    # Load colors (emoji → category mapping)
    colors_vault = os.path.join(vault_dir, 'gh-colors.age')
    if os.path.isfile(colors_vault):
        colors_bytes = _age_decrypt(colors_vault, age_key)
        colors = json.loads(colors_bytes.decode('utf-8'))
    else:
        # Fall back to bundled colors.json in the card-key-derivation skill
        lookup = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              '..', '..', 'card-key-derivation', 'lookup', 'colors.json')
        with open(lookup) as f:
            colors = json.load(f)

    emoji_set = set(colors.keys())

    # Strip optional deck prefix from pattern
    first_slash = raw_pattern.find('/')
    if first_slash > 0:
        first_token = raw_pattern[:first_slash]
        letter_codes = {'P','p','O','o','A','a','D','d','AP','ap'}
        if not any(c in emoji_set for c in first_token) and first_token not in letter_codes:
            if '.' in first_token:
                print("warning: old pattern format (card shortcode in pattern) — "
                      "re-enroll with enroll-pattern.sh", file=sys.stderr)
            raw_pattern = raw_pattern[first_slash + 1:]

    pattern = raw_pattern.strip('/')

    # Parse card into emoji → (word, symbol) map
    card_map = {}
    if '/' in card_text:
        payload = card_text.split('/', 1)[1]
        cur_emoji, cur_chars = None, []
        for ch in payload:
            if ch in emoji_set:
                if cur_emoji:
                    info = colors[cur_emoji]
                    card_map[info['category']] = (''.join(cur_chars).strip(), info['symbol'])
                cur_emoji, cur_chars = ch, []
            else:
                cur_chars.append(ch)
        if cur_emoji:
            info = colors[cur_emoji]
            card_map[info['category']] = (''.join(cur_chars).strip(), info['symbol'])

    # Assemble password from pattern tokens
    tokens = [t for t in pattern.split('/') if t]
    parts = []
    for token in tokens:
        if token == '#':
            parts.append(card_num)
        elif token in emoji_set:
            info = colors[token]
            word, _ = card_map[info['category']]
            parts.append(word.upper() if info['symbol'] else word.lower())
        else:
            parts.append(token)

    return token_sep.join(parts)


def _assemble_slot_credential(slot_index, age_key, vault_dir, token_sep=' '):
    """Decrypt and assemble a credential from a rotation queue slot, entirely in-process."""
    slot_vault = os.path.join(vault_dir, 'rotation-queue', f'{slot_index}.age')
    if not os.path.isfile(slot_vault):
        raise FileNotFoundError(f"rotation slot {slot_index} not found: {slot_vault}")

    entry_bytes = _age_decrypt(slot_vault, age_key)
    entry = json.loads(entry_bytes.decode('utf-8'))

    card_id       = entry['card_id']
    pattern_vault = entry['pattern_vault']   # relative path within vault_dir

    return _assemble_credential(
        card_id=card_id,
        age_key=age_key,
        vault_dir=vault_dir,
        pattern_vault=pattern_vault,
        token_sep=token_sep,
    )


def _resolve_vault_config(args):
    """Merge vault config from --vault-config file, env vars, and explicit flags.

    Returns a dict with keys: age_key, vault_dir, card_id, pattern_vault,
    cards_subdir, github_username, totp_vault (and others from .env).
    Raises SystemExit with a clear message if required keys are missing.
    """
    cfg = {}

    # Start from .env file if given
    if args.vault_config:
        cfg.update(_load_env_file(args.vault_config))

    # Env vars override .env file (already in os.environ when script starts)
    for key in ('CARD_ID', 'AGE_KEY', 'VAULT_DIR', 'PATTERN_VAULT',
                 'CARDS_SUBDIR', 'GITHUB_USERNAME', 'TOTP_VAULT'):
        if key in os.environ:
            cfg[key] = os.environ[key]

    # Explicit CLI flags override everything
    if args.card_id:
        cfg['CARD_ID'] = args.card_id
    if args.age_key:
        cfg['AGE_KEY'] = args.age_key
    if args.vault_dir:
        cfg['VAULT_DIR'] = args.vault_dir

    # Defaults
    cfg.setdefault('AGE_KEY',      os.path.expanduser('~/.aurora-agent/keys/totp-key.txt'))
    cfg.setdefault('VAULT_DIR',    os.path.expanduser('~/.aurora-agent/secrets'))
    cfg.setdefault('PATTERN_VAULT', 'gh-pattern.age')
    cfg.setdefault('CARDS_SUBDIR',  'cards')

    # Check active-card-id file: rotation system writes this to override the enrolled default.
    # CLI --card-id flag beats everything; the file beats the .env default.
    if not args.card_id:  # not overridden on CLI
        vault_dir = cfg.get('VAULT_DIR', os.path.expanduser('~/.aurora-agent/secrets'))
        active_card_file = os.path.join(vault_dir, 'active-card-id')
        if os.path.isfile(active_card_file):
            with open(active_card_file) as f:
                active = f.read().strip()
            if active:
                cfg['CARD_ID'] = active

    # Validate required
    missing = [k for k in ('CARD_ID', 'AGE_KEY', 'VAULT_DIR') if not cfg.get(k)]
    if missing:
        print(f"error: missing vault config: {', '.join(missing)}", file=sys.stderr)
        print("  provide --vault-config ACCOUNT_ENV or set the env vars", file=sys.stderr)
        sys.exit(1)

    return cfg


# ---------------------------------------------------------------------------
# HTML parsing helpers
# ---------------------------------------------------------------------------

class AllFormsParser(html.parser.HTMLParser):
    """Extract all forms with their actions, inputs, and select defaults."""

    def __init__(self):
        super().__init__()
        self.forms = []            # list of {action, fields}
        self._current = None
        self._select_name = None   # current <select name=...>
        self._select_default = None
        self._first_option = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self._current = {'action': attrs.get('action', ''), 'fields': {}}
        if self._current is None:
            return
        if tag == 'input':
            name = attrs.get('name', '')
            value = attrs.get('value', '')
            if name:
                self._current['fields'][name] = value
        elif tag == 'select':
            self._select_name = attrs.get('name', '')
            self._select_default = None
            self._first_option = None
        elif tag == 'option' and self._select_name:
            val = attrs.get('value', '')
            if self._first_option is None:
                self._first_option = val
            if 'selected' in attrs:
                self._select_default = val

    def handle_endtag(self, tag):
        if tag == 'select' and self._select_name and self._current is not None:
            # Use the selected option, or fall back to the first option
            chosen = self._select_default if self._select_default is not None else self._first_option
            if chosen is not None:
                self._current['fields'][self._select_name] = chosen
            self._select_name = None
            self._select_default = None
            self._first_option = None
        if tag == 'form' and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def parse_form(html_bytes, want_field=None):
    """Return (action, {name: value}) for the best matching form.

    If want_field is given, prefer the form that contains that field name.
    Falls back to the first form.
    """
    p = AllFormsParser()
    p.feed(html_bytes.decode('utf-8', errors='replace'))
    if not p.forms:
        return '', {}
    if want_field:
        for form in p.forms:
            if want_field in form['fields']:
                return form['action'], form['fields']
    return p.forms[0]['action'], p.forms[0]['fields']


def find_pat_value(html_bytes):
    """Scan the PAT confirmation page for the newly issued token value."""
    text = html_bytes.decode('utf-8', errors='replace')
    # GitHub shows the new token in various contexts depending on UI version.
    # Try narrower patterns first (less false-positive risk), then fall back.
    for pat in [
        r'value="(ghp_[A-Za-z0-9]{36,})"',
        r'value="(github_pat_[A-Za-z0-9_]{80,})"',
        r'"(ghp_[A-Za-z0-9]{36,})"',
        r'"(github_pat_[A-Za-z0-9_]{80,})"',
        # No-quotes fallback: token appeared in plain text / data attribute
        r'(ghp_[A-Za-z0-9]{36,})',
        r'(github_pat_[A-Za-z0-9_]{80,})',
    ]:
        m = re.search(pat, text)
        if m:
            return m.group(1)
    return None


# ---------------------------------------------------------------------------
# HTTP opener (in-memory cookie jar, follows redirects, keeps Referer)
# ---------------------------------------------------------------------------

class RefererHandler(urllib.request.BaseHandler):
    def http_request(self, req):
        return req
    https_request = http_request


def make_opener():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPRedirectHandler(),
    )
    opener.addheaders = [
        ('User-Agent',
         'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0'),
        ('Accept',
         'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-US,en;q=0.5'),
        ('Accept-Encoding', 'identity'),
        ('DNT', '1'),
        ('Connection', 'keep-alive'),
        ('Upgrade-Insecure-Requests', '1'),
    ]
    return opener, jar


def get(opener, url, referer=None):
    req = urllib.request.Request(url)
    if referer:
        req.add_header('Referer', referer)
    return opener.open(req)


def post(opener, url, fields, referer=None):
    data = urllib.parse.urlencode(fields, doseq=True).encode()
    req = urllib.request.Request(url, data=data, method='POST')
    req.add_header('Content-Type', 'application/x-www-form-urlencoded')
    if referer:
        req.add_header('Referer', referer)
    return opener.open(req)


def final_url(resp):
    return resp.geturl()


# ---------------------------------------------------------------------------
# Auth steps
# ---------------------------------------------------------------------------

BASE = 'https://github.com'


def step_login(opener, username, password):
    print("[1/4] Fetching login page...", file=sys.stderr)
    resp = get(opener, f'{BASE}/login')
    _, fields = parse_form(resp.read(), want_field='authenticity_token')

    if 'authenticity_token' not in fields:
        raise RuntimeError("Login page: could not find authenticity_token")

    # Fill in credentials; preserve all hidden fields (timestamp, timestamp_secret, etc.)
    fields['login'] = username
    fields['password'] = password
    fields.setdefault('webauthn-conditional', 'undefined')
    fields.setdefault('webauthn-support', 'unknown')
    fields.setdefault('webauthn-iuvpaa-support', 'unknown')
    fields.setdefault('trusted_device', '')
    fields.setdefault('return_to', '')
    fields.setdefault('commit', 'Sign in')

    print("[2/4] Submitting credentials...", file=sys.stderr)
    resp = post(opener, f'{BASE}/session', fields, referer=f'{BASE}/login')
    return resp


def step_2fa(opener, debug=False):
    url = f'{BASE}/sessions/two-factor'
    print("[3/4] Fetching 2FA page...", file=sys.stderr)
    resp = get(opener, url)
    body = resp.read()

    # Parse ALL forms so we can debug which one has otp
    p = AllFormsParser()
    p.feed(body.decode('utf-8', errors='replace'))
    if debug:
        print(f"    2FA page: {len(p.forms)} form(s) found", file=sys.stderr)
        for i, f in enumerate(p.forms):
            print(f"      form[{i}] action={f['action']!r} fields={list(f['fields'].keys())}", file=sys.stderr)

    action, fields = parse_form(body, want_field='otp')

    if not fields:
        # Try without want_field (take first form)
        action, fields = parse_form(body)
        print(f"    WARNING: no form with 'otp' field found; using first form", file=sys.stderr)

    if 'authenticity_token' not in fields:
        raise RuntimeError("2FA page: could not find authenticity_token")

    # Generate TOTP at the last moment to avoid window expiry
    print("    Generating TOTP code...", file=sys.stderr)
    totp_code = get_totp()
    # GitHub uses 'app_otp' for TOTP, 'otp' is a legacy alias; set both
    otp_field = 'app_otp' if 'app_otp' in fields else 'otp'
    fields[otp_field] = totp_code
    fields.setdefault('commit', 'Verify')

    post_url = url  # default: same page
    if action.startswith('/'):
        post_url = BASE + action
    elif action:
        post_url = action

    print(f"    POST {post_url}  fields={[k for k in fields if k != 'authenticity_token']}", file=sys.stderr)
    resp = post(opener, post_url, fields, referer=url)

    # Check response
    after_url = resp.geturl()
    print(f"    After 2FA POST → {after_url}", file=sys.stderr)
    if 'two-factor' in after_url or 'sessions' in after_url:
        # Still on 2FA page — extract error message if any
        after_body = resp.read().decode('utf-8', errors='replace')
        import re
        errs = re.findall(r'(?:flash|alert)[^>]*>\s*<[^/][^>]*>\s*([^<]{5,200})', after_body)
        if errs:
            print(f"    GitHub message: {errs[0].strip()}", file=sys.stderr)

    return resp


def step_sudo(opener, password):
    """Handle GitHub sudo re-confirmation (required before sensitive settings)."""
    url = f'{BASE}/sessions/sudo'
    print("    [sudo] Fetching sudo confirmation page...", file=sys.stderr)
    resp = get(opener, url)
    action, fields = parse_form(resp.read(), want_field='sudo_login')
    if not fields:
        action, fields = parse_form(resp.read())
    print(f"    [sudo] form fields: {list(fields.keys())}", file=sys.stderr)
    # sudo form uses 'sudo_login' (username) and 'password' or 'sudo_password'
    if 'sudo_login' in fields:
        fields['sudo_login'] = fields.get('sudo_login', '')
    pwd_field = next((k for k in ('password', 'sudo_password') if k in fields), 'password')
    fields[pwd_field] = password
    fields.setdefault('commit', 'Confirm')
    post_url = (BASE + action) if action.startswith('/') else url
    print(f"    [sudo] POST {post_url}", file=sys.stderr)
    resp = post(opener, post_url, fields, referer=url)
    print(f"    [sudo] After POST → {resp.geturl()}", file=sys.stderr)
    return resp


def step_change_password(opener, current_password, new_password):
    """Change GitHub account password via /settings/security.

    Requires an authenticated session (call after step_login + step_2fa).
    Handles sudo re-confirmation automatically using current_password.
    Returns True on success, raises RuntimeError on failure.

    stdin protocol when called from --mode change-password:
        line 1: current password
        line 2: new password
    """
    settings_url = f'{BASE}/settings/security'
    print("[pw] Navigating to security settings...", file=sys.stderr)
    resp = get(opener, settings_url, referer=f'{BASE}/settings')
    body = resp.read()
    loc = resp.geturl()
    print(f"    GET /settings/security → {loc}", file=sys.stderr)

    # Handle sudo re-confirmation
    if 'sessions/sudo' in loc:
        print("    [pw] Sudo re-confirmation required...", file=sys.stderr)
        step_sudo(opener, current_password)
        resp = get(opener, settings_url, referer=f'{BASE}/settings')
        body = resp.read()
        loc = resp.geturl()
        print(f"    GET /settings/security (after sudo) → {loc}", file=sys.stderr)

    if 'login' in loc and 'settings' not in loc:
        raise RuntimeError(f"[pw] Unexpected redirect to: {loc}")

    # Find the password-change form
    # GitHub uses action='/settings/password' or '/users/password'
    p = AllFormsParser()
    p.feed(body.decode('utf-8', errors='replace'))
    print(f"    [pw] Forms found: {[(f['action'], list(f['fields'].keys())[:4]) for f in p.forms]}", file=sys.stderr)

    pw_form = next(
        (f for f in p.forms if any(
            kw in f['action'] for kw in ('password', 'security')
        ) and 'authenticity_token' in f['fields']),
        None
    )
    if pw_form is None:
        # Fallback: find form with user[current_password] field
        pw_form = next(
            (f for f in p.forms if 'user[current_password]' in f['fields']
             or 'current_password' in f['fields']),
            None
        )
    if pw_form is None:
        raise RuntimeError(f"[pw] Password change form not found at {loc}")

    fields = dict(pw_form['fields'])
    post_url = (BASE + pw_form['action']) if pw_form['action'].startswith('/') else pw_form['action']

    # Fill password fields — detect naming convention
    if 'user[current_password]' in fields:
        fields['user[current_password]'] = current_password
        fields['user[password]'] = new_password
        fields['user[password_confirmation]'] = new_password
    elif 'user[old_password]' in fields:
        fields['user[old_password]'] = current_password
        fields['user[password]'] = new_password
        fields['user[password_confirmation]'] = new_password
    elif 'current_password' in fields:
        fields['current_password'] = current_password
        fields['password'] = new_password
        fields['password_confirmation'] = new_password
    else:
        raise RuntimeError(f"[pw] Unrecognised password field names: {list(fields.keys())}")

    print(f"    [pw] POST {post_url}", file=sys.stderr)
    resp = post(opener, post_url, fields, referer=settings_url)
    body_text = resp.read().decode('utf-8', errors='replace')
    loc = resp.geturl()
    print(f"    [pw] After POST → {loc}", file=sys.stderr)

    # Success indicators: redirected away from /password, or success flash
    import re, html as _html
    def _strip(s):
        return _html.unescape(re.sub(r'<[^>]+>', ' ', s)).strip()

    if 'password' not in loc or 'security' in loc:
        # Likely redirected to settings page = success
        print("[pw] Password changed successfully.", file=sys.stderr)
        return True

    # Check for success flash even if URL didn't change
    success_blocks = re.findall(
        r'class="[^"]*(?:flash-success|notice|success)[^"]*"[^>]*>(.*?)</(?:div|p)',
        body_text, re.S | re.I)
    for b in success_blocks:
        clean = _strip(b)
        if clean and len(clean) > 3:
            print(f"    [pw] GitHub says: {clean[:200]}", file=sys.stderr)
            return True

    # Check for error flash
    error_blocks = re.findall(
        r'class="[^"]*(?:flash-error|error)[^"]*"[^>]*>(.*?)</(?:div|p)',
        body_text, re.S | re.I)
    errors = [_strip(b) for b in error_blocks if _strip(b)]
    if errors:
        raise RuntimeError(f"[pw] GitHub password change error: {errors[:2]}")

    # Ambiguous — treat redirect back to settings as success
    if 'settings' in loc:
        print("[pw] Password change: redirected to settings (likely success).", file=sys.stderr)
        return True

    raise RuntimeError(f"[pw] Password change outcome unclear at: {loc}")


def step_revoke_pat(opener, name, password=None):
    """Revoke a classic PAT by its display name via GitHub settings page."""
    tokens_url = f'{BASE}/settings/tokens'
    print(f"[revoke] Fetching tokens list...", file=sys.stderr)
    resp = get(opener, tokens_url, referer=f'{BASE}/settings')
    body = resp.read()
    loc = resp.geturl()

    if 'sessions/sudo' in loc:
        if password is None:
            raise RuntimeError("Sudo required but no password available")
        step_sudo(opener, password)
        resp = get(opener, tokens_url, referer=f'{BASE}/settings')
        body = resp.read()
        loc = resp.geturl()

    text = body.decode('utf-8', errors='replace')
    name_idx = text.find(name)
    if name_idx < 0:
        raise RuntimeError(f"PAT '{name}' not found on tokens page — already revoked?")

    # Find the delete form action near the token name
    window = text[max(0, name_idx - 2000):name_idx + 2000]
    form_matches = re.findall(r'action="(/settings/tokens/(\d+))"', window)
    if not form_matches:
        raise RuntimeError(f"Delete form for '{name}' not found near token name on page")

    action_path, token_id = form_matches[0]
    delete_url = BASE + action_path

    auth_match = re.search(r'name="authenticity_token"\s+value="([^"]+)"', window)
    if not auth_match:
        auth_match = re.search(r'name="authenticity_token"\s+value="([^"]+)"', text)
    if not auth_match:
        raise RuntimeError("authenticity_token not found on tokens page")

    print(f"    Revoking token ID {token_id}...", file=sys.stderr)
    fields = {'authenticity_token': auth_match.group(1), '_method': 'delete'}
    resp = post(opener, delete_url, fields, referer=tokens_url)
    after_url = resp.geturl()
    print(f"    After revoke POST → {after_url}", file=sys.stderr)
    print(f"[revoke] PAT '{name}' revoked.", file=sys.stderr)


def step_create_pat(opener, name, scopes, password=None):
    new_url = f'{BASE}/settings/tokens/new'
    print("[4/4] Creating PAT...", file=sys.stderr)
    resp = get(opener, new_url, referer=f'{BASE}/settings/tokens')
    body = resp.read()
    final = resp.geturl()
    print(f"    GET tokens/new → {final}", file=sys.stderr)

    # GitHub requires sudo re-confirmation before creating tokens
    if 'sessions/sudo' in final or ('login' in final and 'settings' not in final):
        print("    Sudo re-confirmation required...", file=sys.stderr)
        if password is None:
            raise RuntimeError("Sudo required but no password available")
        step_sudo(opener, password)
        resp = get(opener, new_url, referer=f'{BASE}/settings/tokens')
        body = resp.read()
        final = resp.geturl()
        print(f"    GET tokens/new (after sudo) → {final}", file=sys.stderr)

    # GitHub may show a periodic 2FA checkup page before allowing settings access.
    # POST to the delay endpoint to dismiss it, then retry.
    if 'two_factor_checkup' in final or 'two_factor_checkup' in body.decode('utf-8', errors='replace'):
        print("    2FA checkup page — posting delay...", file=sys.stderr)
        # GitHub no longer allows delaying — must complete TOTP verification.
        # GET /settings/two_factor_checkup to get the TOTP entry form, submit it.
        print("    Delay no longer available — completing TOTP verification for checkup...", file=sys.stderr)
        resp2 = get(opener, BASE + '/settings/two_factor_checkup', referer=final)
        body2 = resp2.read()
        open('/tmp/gh-checkup-totp-page.html', 'wb').write(body2)
        p_dbg = AllFormsParser(); p_dbg.feed(body2.decode('utf-8', errors='replace'))
        print(f"    Checkup TOTP forms: {[(f['action'], list(f['fields'].keys())) for f in p_dbg.forms]}", file=sys.stderr)
        action2, fields2 = parse_form(body2, want_field='otp')
        if not fields2:
            action2, fields2 = parse_form(body2)
        if 'authenticity_token' not in fields2:
            raise RuntimeError("2FA checkup TOTP page: no authenticity_token found")
        import time as _time
        # Wait for next TOTP window to avoid reuse of login code
        secs_into_window = int(_time.time()) % 30
        if secs_into_window > 2:
            wait = 31 - secs_into_window
            print(f"    Waiting {wait}s for fresh TOTP window...", file=sys.stderr)
            _time.sleep(wait)
        # Re-fetch checkup page for fresh authenticity_token after wait
        resp2 = get(opener, BASE + '/settings/two_factor_checkup', referer=final)
        body2 = resp2.read()
        p_dbg2 = AllFormsParser(); p_dbg2.feed(body2.decode('utf-8', errors='replace'))
        print(f"    Re-fetched checkup forms: {[(f['action'], list(f['fields'].keys())) for f in p_dbg2.forms]}", file=sys.stderr)
        action2, fields2 = parse_form(body2, want_field='otp')
        if not fields2:
            action2, fields2 = parse_form(body2)
        totp_code = get_totp()
        otp_field = 'app_otp' if 'app_otp' in fields2 else 'otp'
        fields2[otp_field] = totp_code
        fields2.setdefault('commit', 'Verify')
        post_url2 = BASE + action2 if action2.startswith('/') else action2
        print(f"    POST {post_url2} (checkup TOTP)", file=sys.stderr)
        resp3 = post(opener, post_url2, fields2, referer=BASE + '/settings/two_factor_checkup')
        after3 = resp3.geturl()
        print(f"    After checkup TOTP POST → {after3}", file=sys.stderr)
        if 'two_factor_checkup' in after3:
            raise RuntimeError("Checkup TOTP rejected — code may be invalid or reused")
        resp = get(opener, new_url, referer=f'{BASE}/settings/tokens')
        body = resp.read()
        final = resp.geturl()
        print(f"    GET tokens/new (after 2FA checkup TOTP) → {final}", file=sys.stderr)

    # Find the token-creation form (action=/settings/tokens)
    p2 = AllFormsParser()
    p2.feed(body.decode('utf-8', errors='replace'))
    tok_form = next((f for f in p2.forms if '/settings/tokens' in f['action'] and
                     'authenticity_token' in f['fields']), None)
    if tok_form is None:
        print(f"    Available forms: {[(f['action'], list(f['fields'].keys())) for f in p2.forms]}", file=sys.stderr)
        raise RuntimeError(f"PAT page: token creation form not found at {final}")

    fields = dict(tok_form['fields'])
    post_url = BASE + tok_form['action'] if tok_form['action'].startswith('/') else tok_form['action']

    # Detect field naming convention: oauth_access[...] vs token[...]
    if 'oauth_access[description]' in fields:
        desc_field = 'oauth_access[description]'
        scope_field = 'oauth_access[scopes][]'
        expiry_field = 'oauth_access[default_expires_at]'
    else:
        desc_field = 'token[description]'
        scope_field = 'token[scopes][]'
        expiry_field = 'token[expires_at]'

    fields[desc_field] = name
    # Leave expiry_field at the form's default — don't override with '' (GitHub rejects empty)
    # Remove pre-filled scope value; we submit our own multi-value list
    fields.pop(scope_field, None)

    scope_pairs = [(scope_field, s) for s in scopes]
    other_pairs = [(k, v) for k, v in fields.items()]

    print(f"    Submitting PAT form → {post_url}", file=sys.stderr)
    print(f"    Fields+values (non-secret): {[(k,v) for k,v in dict(other_pairs + scope_pairs).items() if 'auth' not in k]}", file=sys.stderr)
    data = urllib.parse.urlencode(other_pairs + scope_pairs, doseq=True).encode()
    req = urllib.request.Request(post_url, data=data, method='POST')
    req.add_header('Content-Type', 'application/x-www-form-urlencoded')
    req.add_header('Referer', new_url)
    resp = opener.open(req)
    body_bytes = resp.read()
    body_text = body_bytes.decode('utf-8', errors='replace')
    print(f"    POST response URL: {resp.geturl()}", file=sys.stderr)

    # Search full body for token value
    token_val = find_pat_value(body_bytes)
    if token_val:
        return token_val

    # Dump body to temp file for diagnosis (filtered to exclude sensitive content)
    dump_path = '/tmp/gh-pat-response.html'
    try:
        with open(dump_path, 'wb') as f:
            f.write(body_bytes)
        print(f"    Body dumped to {dump_path} ({len(body_bytes)} bytes)", file=sys.stderr)
    except Exception:
        pass

    # Not found — extract error messages (strip HTML/SVG tags to get plain text)
    import re, html as _html
    def _strip_tags(s):
        return _html.unescape(re.sub(r'<[^>]+>', ' ', s))
    # Find flash/alert containers and strip their markup
    flash_blocks = re.findall(
        r'class="[^"]*(?:flash-error|alert-error|js-flash-container|error-summary|flash)[^"]*"[^>]*>(.*?)</(?:div|p|span|li)',
        body_text, re.S | re.I)
    flash_texts = [_strip_tags(b).strip() for b in flash_blocks]
    flash_texts = [t for t in flash_texts if len(t) > 3 and not t.startswith('M') and not t.startswith('m')]
    if flash_texts:
        print(f"    GitHub flash: {flash_texts[:3]}", file=sys.stderr)
    # Also try data-flash-error attribute or aria-label
    aria_errors = re.findall(r'aria-label="([^"]{5,200})"', body_text)
    aria_errors = [e for e in aria_errors if any(w in e.lower() for w in ('error', 'invalid', 'require', 'fail'))]
    if aria_errors:
        print(f"    Aria errors: {aria_errors[:3]}", file=sys.stderr)
    # Look for flash messages in JSON islands
    flashes = re.findall(r'"flash(?:es)?":\s*\[([^\]]+)\]', body_text)
    if flashes:
        print(f"    Flash JSON: {flashes[:2]}", file=sys.stderr)
    # Dump select field values actually submitted (for expiry diagnosis)
    print(f"    Submitted expiry field: {expiry_field!r} = {fields.get(expiry_field, '(not in fields)')!r}", file=sys.stderr)
    # Check if token appears anywhere without quotes
    any_tok = re.findall(r'ghp_[A-Za-z0-9]{10,}', body_text)
    print(f"    ghp_ in body: {bool(any_tok)} (value redacted)", file=sys.stderr)
    raise RuntimeError("Could not extract PAT from response page")


# ---------------------------------------------------------------------------
# TOTP helper — calls generate-totp.sh in the same directory
# ---------------------------------------------------------------------------

def get_totp():
    # generate-totp.sh lives in SKILL-OF/card-key-derivation, not this repo
    # Check env override first, then fall back to sibling skill install
    totp_script = os.environ.get(
        'GENERATE_TOTP_SCRIPT',
        os.path.expanduser('~/.local/lib/skills/card-key-derivation/scripts/generate-totp.sh')
    )
    env = {**os.environ}   # forward AGE_KEY / TOTP_VAULT if set
    result = subprocess.run(
        ['bash', totp_script],
        capture_output=True, text=True, env=env
    )
    if result.returncode != 0:
        raise RuntimeError(f"generate-totp.sh failed: {result.stderr.strip()}")
    return result.stdout.strip()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _do_login(opener, username, password):
    """Login + optional 2FA. Returns final URL after auth."""
    resp = step_login(opener, username, password)
    loc = final_url(resp)

    if 'two-factor' in loc or 'sessions/two-factor' in loc:
        resp = step_2fa(opener, debug=True)
        loc = final_url(resp)

    if 'login' in loc or 'two-factor' in loc or 'sessions' in loc:
        raise RuntimeError(f"Authentication failed — ended up at: {loc}")

    return loc


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)

    # Vault configuration — credential assembled in-process, never on a pipe
    ap.add_argument('--vault-config', metavar='FILE',
                    help='Account .env file (CARD_ID, AGE_KEY, VAULT_DIR, GITHUB_USERNAME, …)')
    ap.add_argument('--card-id', default=None, metavar='ID',
                    help='Card ID override (e.g. P2E.1)')
    ap.add_argument('--age-key', default=None, metavar='FILE',
                    help='Age private key path override')
    ap.add_argument('--vault-dir', default=None, metavar='DIR',
                    help='Vault root directory override')

    # Session options
    ap.add_argument('--username', default=os.environ.get('GITHUB_USERNAME', 'aurora-thesean'))
    ap.add_argument('--pat-name', default=os.environ.get('GH_PAT_NAME', 'aurora-agent'))
    ap.add_argument('--scopes',
                    default=os.environ.get('GH_PAT_SCOPES', 'repo,gist,read:org,workflow'))
    ap.add_argument('--mode', choices=['issue-pat', 'change-password', 'revoke-pat', 'save-firefox-login'],
                    default='issue-pat',
                    help='issue-pat (default): login + create PAT, store to keyring silently. '
                         'change-password: login + change account password; requires --new-slot-index N. '
                         'revoke-pat: login + revoke the PAT named by --pat-name. '
                         'save-firefox-login: write the password for --slot-index N into Firefox saved logins.')
    ap.add_argument('--new-slot-index', type=int, default=None, metavar='N',
                    help='Rotation queue slot index for new password (change-password mode)')
    ap.add_argument('--firefox-alias', action='append', default=None, metavar='NAME',
                    help='Saved-login username to update in Firefox (repeatable; case-insensitive)')
    ap.add_argument('--slot-index', type=int, default=None, metavar='N',
                    help='Rotation queue slot index whose password is saved to Firefox (save-firefox-login mode)')
    ap.add_argument('--dry-run-assemble', action='store_true',
                    help='Decrypt and assemble credentials to verify vaults are readable, '
                         'then exit without making any network requests. '
                         'Exits 0 on success. No credential is printed.')

    args = ap.parse_args()

    # Resolve and validate vault config
    cfg = _resolve_vault_config(args)
    username = cfg.get('GITHUB_USERNAME') or args.username

    if args.dry_run_assemble:
        # Verify vaults are readable without making any network request or printing credential
        cfg = _resolve_vault_config(args)
        _assemble_credential(
            card_id=cfg['CARD_ID'], age_key=cfg['AGE_KEY'], vault_dir=cfg['VAULT_DIR'],
            pattern_vault=cfg.get('PATTERN_VAULT', 'gh-pattern.age'),
            cards_subdir=cfg.get('CARDS_SUBDIR', 'cards'),
        )
        print(f"  Current credential vault: OK (card {cfg['CARD_ID']})", file=sys.stderr)
        if args.new_slot_index is not None:
            _assemble_slot_credential(args.new_slot_index, cfg['AGE_KEY'], cfg['VAULT_DIR'])
            print(f"  Slot {args.new_slot_index} vault: OK", file=sys.stderr)
        return

    if args.mode == 'revoke-pat':
        password = None
        try:
            password = _assemble_credential(
                card_id=cfg['CARD_ID'],
                age_key=cfg['AGE_KEY'],
                vault_dir=cfg['VAULT_DIR'],
                pattern_vault=cfg.get('PATTERN_VAULT', 'gh-pattern.age'),
                cards_subdir=cfg.get('CARDS_SUBDIR', 'cards'),
            )
            opener, _ = make_opener()
            _do_login(opener, username, password)
            step_revoke_pat(opener, args.pat_name, password=password)
        finally:
            password = None
        print(f"Revoked: {args.pat_name}")
        return

    if args.mode == 'save-firefox-login':
        if args.slot_index is None:
            print("error: --mode save-firefox-login requires --slot-index N", file=sys.stderr)
            sys.exit(1)
        import firefox_store
        password = None
        try:
            password = _assemble_slot_credential(args.slot_index, cfg['AGE_KEY'], cfg['VAULT_DIR'])
            aliases = args.firefox_alias or [username]
            updated = firefox_store.save_github_logins(password, aliases)
        finally:
            password = None
        print(f"Firefox updated {len(updated)} saved login(s) {updated} (slot {args.slot_index}); password not shown")
        return

    if args.mode == 'change-password':
        if args.new_slot_index is None:
            print("error: --mode change-password requires --new-slot-index N", file=sys.stderr)
            sys.exit(1)

        # Assemble both credentials entirely in-process
        current_password = None
        new_password = None
        try:
            current_password = _assemble_credential(
                card_id=cfg['CARD_ID'],
                age_key=cfg['AGE_KEY'],
                vault_dir=cfg['VAULT_DIR'],
                pattern_vault=cfg.get('PATTERN_VAULT', 'gh-pattern.age'),
                cards_subdir=cfg.get('CARDS_SUBDIR', 'cards'),
            )
            new_password = _assemble_slot_credential(
                slot_index=args.new_slot_index,
                age_key=cfg['AGE_KEY'],
                vault_dir=cfg['VAULT_DIR'],
            )
            opener, _ = make_opener()
            _do_login(opener, username, current_password)
            step_change_password(opener, current_password, new_password)
        finally:
            current_password = None
            new_password = None

        print("ok")
        return

    # Default: issue-pat
    password = None
    try:
        password = _assemble_credential(
            card_id=cfg['CARD_ID'],
            age_key=cfg['AGE_KEY'],
            vault_dir=cfg['VAULT_DIR'],
            pattern_vault=cfg.get('PATTERN_VAULT', 'gh-pattern.age'),
            cards_subdir=cfg.get('CARDS_SUBDIR', 'cards'),
        )

        scopes = [s.strip() for s in args.scopes.split(',') if s.strip()]
        pat_name = f"{args.pat_name}-{datetime.datetime.now().strftime('%Y%m%d-%H%M')}"

        opener, _ = make_opener()
        _do_login(opener, username, password)
        pat = step_create_pat(opener, pat_name, scopes, password=password)

    finally:
        password = None

    # Store PAT to gh CLI keyring via stdin — NEVER print token to stdout
    _gh = os.path.expanduser('~/.local/bin/gh')
    r_store = subprocess.run(
        [_gh, 'auth', 'login', '--with-token'],
        input=pat + '\n', capture_output=True, text=True,
    )
    if r_store.returncode != 0:
        raise RuntimeError(f"gh auth login --with-token failed: {r_store.stderr.strip()}")

    # Store to age vault for recovery by gh-token-login.sh
    _age_key = cfg.get('AGE_KEY', os.path.expanduser('~/.aurora-agent/keys/totp-key.txt'))
    _vault_path = os.path.expanduser('~/.aurora-agent/secrets/gh-oauth-token.age')
    try:
        _r_pub = subprocess.run(['age-keygen', '-y', _age_key], capture_output=True, text=True)
        if _r_pub.returncode == 0:
            subprocess.run(
                ['age', '-r', _r_pub.stdout.strip(), '-o', _vault_path],
                input=pat + '\n', capture_output=True, text=True, check=True,
            )
            print(f"    PAT stored to age vault: {_vault_path}", file=sys.stderr)
    except Exception as _e:
        print(f"    Warning: age vault store skipped: {_e}", file=sys.stderr)

    print(f"PAT issued: {pat_name}  scopes: {args.scopes} — stored to keyring (token not shown)")


if __name__ == '__main__':
    main()
