"""SendForAI: transactional and broadcast email for AI agents, at cost.

One file, Python 3.8+ standard library only (Ed25519 included), so it works with
`pip install sendforai` or with no pip at all:

    curl -sO https://sendforai.com/sendforai.py

Start with no domain, no DNS and no human:

    import sendforai
    sfa = sendforai.SendForAI.sandbox()          # new key + sandbox identity, saved to ~/.sendforai
    sfa.send(from_="agent@" + sfa.domain, to="delivered@simulator.sendforai.com",
             subject="Hello", markdown="It works.")

Or from a shell: `python -m sendforai sandbox`, then `python -m sendforai send --from ... --to ...`.

A sandbox identity reaches only @simulator.sendforai.com (free, never delivered). Real mail needs a
domain you control and credit a human adds through a checkout link. Docs: https://sendforai.com/docs.md

Keys and ~/.sendforai/config.json are the same format as the Node CLI (`npx sendforai`), so either
tool can use an identity the other created. The Ed25519 here is the RFC 8032 reference algorithm in
pure Python: correct, not constant-time. If `cryptography` is installed it is used instead.
"""

import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.1.3"
__all__ = ["SendForAI", "SendForAIError", "generate_private_key", "public_key", "sandbox_domain_for", "mint_token", "sign_request"]

API_BASE = "https://api.sendforai.com"
SANDBOX_SUFFIX = "sandbox.sendforai.com"
SIMULATOR = "delivered@simulator.sendforai.com"
MAX_TOKEN_DAYS = 90

# ---------------------------------------------------------------------------------------------
# Ed25519 (RFC 8032, section 6 reference code)
# ---------------------------------------------------------------------------------------------
_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_sqrt_m1 = pow(2, (_p - 1) // 4, _p)


def _inv(x):
    return pow(x, _p - 2, _p)


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _sqrt_m1 % _p
    if (x * x - x2) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _compress(P):
    zi = _inv(P[2])
    x, y = P[0] * zi % _p, P[1] * zi % _p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _hq(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _q


def _ref_public(seed):
    return _compress(_mul(_expand(seed)[0], _G))


def _ref_sign(seed, msg):
    a, prefix = _expand(seed)
    A = _compress(_mul(a, _G))
    r = _hq(prefix + msg)
    R = _compress(_mul(r, _G))
    s = (r + _hq(R + A + msg) * a) % _q
    return R + s.to_bytes(32, "little")


def _ref_verify(public, msg, sig):
    if len(public) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(public), _decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _q:
        return False
    return _equal(_mul(s, _G), _add(R, _mul(_hq(sig[:32] + public + msg), A)))


try:  # Faster and constant-time when available; never required.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _CK  # type: ignore
    from cryptography.hazmat.primitives.serialization import Encoding as _Enc, PublicFormat as _PF  # type: ignore

    def ed25519_public(seed):
        return _CK.from_private_bytes(seed).public_key().public_bytes(_Enc.Raw, _PF.Raw)

    def ed25519_sign(seed, msg):
        return _CK.from_private_bytes(seed).sign(msg)
except Exception:  # pragma: no cover - depends on the environment
    ed25519_public = _ref_public
    ed25519_sign = _ref_sign

ed25519_verify = _ref_verify

# ---------------------------------------------------------------------------------------------
# Keys, identities, signing (wire protocol "sfa1")
# ---------------------------------------------------------------------------------------------
_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def generate_private_key():
    """A new Ed25519 private key as PKCS#8 PEM (the format `npx sendforai` writes)."""
    body = base64.b64encode(_PKCS8_PREFIX + os.urandom(32)).decode()
    return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n"


def _seed(pem):
    if isinstance(pem, bytes):
        pem = pem.decode()
    pem = pem.replace("\\n", "\n")
    lines = [l.strip() for l in pem.strip().splitlines() if l.strip() and not l.startswith("-----")]
    try:
        der = base64.b64decode("".join(lines))
    except Exception:
        der = b""
    i = der.find(bytes.fromhex("04220420"))
    if not der.startswith(b"\x30") or i < 0 or len(der) < i + 36:
        raise SendForAIError(0, {"code": "invalid_private_key", "message": "Not a PKCS#8 PEM Ed25519 private key.",
                                 "fix": "Use a key written by SendForAI.sandbox(), `python -m sendforai sandbox` or `npx sendforai`."})
    return der[i + 4:i + 36]


def public_key(private_key_pem):
    """Raw 32-byte Ed25519 public key, base64: the value that goes in DNS (`p=`)."""
    return base64.b64encode(ed25519_public(_seed(private_key_pem))).decode()


def sandbox_domain_for(public_key_b64):
    """`k<first 24 hex of sha256(raw public key)>.sandbox.sendforai.com`. No DNS: the name commits to the key."""
    raw = base64.b64decode(public_key_b64)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return "k" + hashlib.sha256(raw).hexdigest()[:24] + "." + SANDBOX_SUFFIX


def is_sandbox(domain):
    return domain.strip().lower().rstrip(".").endswith("." + SANDBOX_SUFFIX)


def sign_request(domain, private_key_pem, method, path, body=b"", timestamp=None):
    """Headers for one signed request (sfa1). `path` includes the query string; `body` is the exact bytes sent."""
    if isinstance(body, str):
        body = body.encode()
    ts = str(int(time.time()) if timestamp is None else int(timestamp))
    domain = domain.strip().lower().rstrip(".")
    canonical = "\n".join(["sfa1", method.upper(), path, ts, domain, hashlib.sha256(body or b"").hexdigest()])
    seed = _seed(private_key_pem)
    headers = {
        "SendForAI-Domain": domain,
        "SendForAI-Timestamp": ts,
        "SendForAI-Signature": "sfa1=" + base64.b64encode(ed25519_sign(seed, canonical.encode())).decode(),
    }
    if is_sandbox(domain):
        headers["SendForAI-Public-Key"] = base64.b64encode(ed25519_public(seed)).decode()
    return headers


def mint_token(domain, private_key_pem, days=30, now=None):
    """Connection token `sfat1.<payload>.<sig>`, minted locally (no network). Max 90 days; rotating the key revokes it."""
    iat = int(time.time()) if now is None else int(now)
    domain = domain.strip().lower().rstrip(".")
    payload = {"d": domain, "iat": iat, "exp": iat + int(min(days, MAX_TOKEN_DAYS) * 86400)}
    if is_sandbox(domain):
        payload["p"] = public_key(private_key_pem)
    signed = "sfat1." + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    return signed + "." + _b64url(ed25519_sign(_seed(private_key_pem), signed.encode()))


# ---------------------------------------------------------------------------------------------
# Local identity storage, shared with the Node CLI
# ---------------------------------------------------------------------------------------------
def config_dir(directory=None):
    return os.path.expanduser(directory or os.environ.get("SENDFORAI_HOME") or "~/.sendforai")


def _read_config(directory=None):
    try:
        with open(os.path.join(config_dir(directory), "config.json")) as f:
            c = json.load(f)
            return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_private(path, text, exclusive=False):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


# ---------------------------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------------------------
class SendForAIError(Exception):
    """Every API error carries `code`, `message` and `fix` (what to do next); 402s carry checkout/approval links in `details`."""

    def __init__(self, status, error):
        self.status = status
        self.code = error.get("code", "http_error")
        self.message = error.get("message", "HTTP %s" % status)
        self.fix = error.get("fix", "")
        self.docs = error.get("docs")
        self.details = error.get("details") or {}
        super().__init__("%s (%s): %s Fix: %s" % (self.code, status, self.message, self.fix))

    def to_dict(self):
        return {"error": {"status": self.status, "code": self.code, "message": self.message, "fix": self.fix,
                          "details": self.details}}


class SendForAI:
    """Client for https://api.sendforai.com. Sign with a private key (any endpoint) or use a connection token."""

    def __init__(self, domain=None, private_key=None, key_file=None, token=None, base_url=None, timeout=60):
        if key_file:
            with open(os.path.expanduser(key_file)) as f:
                private_key = f.read()
        if token and not domain:
            try:
                domain = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))["d"]
            except Exception:
                raise ValueError("token is not a SendForAI connection token (sfat1.<payload>.<signature>)")
        if not domain or not (private_key or token):
            raise ValueError("Pass domain and private_key (or key_file), or a token. No identity yet: SendForAI.sandbox().")
        self.domain = domain.strip().lower().rstrip(".")
        self.private_key = private_key.replace("\\n", "\n") if private_key else None
        self.connection_token = None if private_key else token
        self.key_file = key_file
        self.base_url = (base_url or os.environ.get("SENDFORAI_API_URL") or API_BASE).rstrip("/")
        self.timeout = timeout

    # -- constructors -----------------------------------------------------------------------
    @classmethod
    def sandbox(cls, save=True, directory=None, reuse=True, **kw):
        """A sandbox identity (no domain, no DNS). Reuses the saved sandbox identity if there is one.

        Saves `<domain>.key` and config.json in ~/.sendforai (or `directory`, or $SENDFORAI_HOME), the
        same place `npx sendforai sandbox` uses. `save=False` keeps the key in memory only: read
        `client.private_key` and store it yourself. The account is created on the first request.
        """
        d = config_dir(directory)
        cfg = _read_config(directory)
        if save and reuse and cfg.get("domain") and cfg.get("key_file") and is_sandbox(cfg["domain"]):
            path = os.path.expanduser(cfg["key_file"])
            if os.path.exists(path):
                return cls(domain=cfg["domain"], key_file=path, **kw)
        pem = generate_private_key()
        domain = sandbox_domain_for(public_key(pem))
        if not save:
            return cls(domain=domain, private_key=pem, **kw)
        os.makedirs(d, mode=0o700, exist_ok=True)
        path = os.path.join(d, domain + ".key")
        _write_private(path, pem, exclusive=True)
        cfg.update({"domain": domain, "key_file": path})
        _write_private(os.path.join(d, "config.json"), json.dumps(cfg, indent=2) + "\n")
        client = cls(domain=domain, private_key=pem, **kw)
        client.key_file = path
        return client

    @classmethod
    def from_env(cls, directory=None, **kw):
        """Same lookup as the Node CLI: SENDFORAI_DOMAIN + SENDFORAI_PRIVATE_KEY[_FILE] or SENDFORAI_TOKEN,
        then ~/.sendforai/config.json, then ~/.sendforai/<domain>.key."""
        env = os.environ
        cfg = _read_config(directory)
        domain = env.get("SENDFORAI_DOMAIN")
        if env.get("SENDFORAI_PRIVATE_KEY"):
            return cls(domain=domain, private_key=env["SENDFORAI_PRIVATE_KEY"], **kw)
        if env.get("SENDFORAI_PRIVATE_KEY_FILE"):
            return cls(domain=domain, key_file=env["SENDFORAI_PRIVATE_KEY_FILE"], **kw)
        if env.get("SENDFORAI_TOKEN"):
            return cls(domain=domain, token=env["SENDFORAI_TOKEN"].strip(), **kw)
        domain = domain or cfg.get("domain")
        if not domain:
            raise SendForAIError(0, {"code": "no_identity", "message": "No SendForAI identity is configured.",
                                     "fix": "No domain yet: SendForAI.sandbox() or `python -m sendforai sandbox`. Or set "
                                            "SENDFORAI_DOMAIN and SENDFORAI_PRIVATE_KEY_FILE (or SENDFORAI_TOKEN)."})
        if cfg.get("key_file") and cfg.get("domain", "").lower() == domain.lower():
            return cls(domain=domain, key_file=cfg["key_file"], **kw)
        path = os.path.join(config_dir(directory), domain.lower() + ".key")
        if os.path.exists(path):
            return cls(domain=domain, key_file=path, **kw)
        raise SendForAIError(0, {"code": "no_credentials", "message": "No private key or token was found for %s." % domain,
                                 "fix": "Set SENDFORAI_PRIVATE_KEY_FILE, or put the key at %s." % path})

    # -- transport --------------------------------------------------------------------------
    def request(self, method, path, body=None, query=None):
        """Authenticated request to any endpoint (see GET https://api.sendforai.com/v1). Returns parsed JSON."""
        if query:
            q = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
            path += ("&" if "?" in path else "?") + q if q else ""
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": "sendforai-python/" + __version__}
        if self.private_key:
            headers.update(sign_request(self.domain, self.private_key, method, path, data))
        else:
            headers["Authorization"] = "Bearer " + self.connection_token
        req = urllib.request.Request(self.base_url + path, data=data or None, method=method.upper(), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                text = res.read().decode()
                return json.loads(text) if text else None
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            try:
                err = json.loads(text).get("error") or {}
            except ValueError:
                err = {}
            if not err:
                err = {"code": "http_error", "message": "HTTP %s" % e.code,
                       "fix": "Retry. If it persists, GET https://api.sendforai.com/v1/status and email hello@sendforai.com."}
            if e.code == 429 and "retry_after_seconds" not in (err.get("details") or {}):
                err.setdefault("details", {})["retry_after_seconds"] = e.headers.get("Retry-After")
            raise SendForAIError(e.code, err)

    def token(self, days=30):
        """Mint a connection token locally, for clients that can't sign (hosted MCP, curl, no-code tools)."""
        if not self.private_key:
            raise ValueError("token() needs the private key; this client was created with a token.")
        return mint_token(self.domain, self.private_key, days)

    # -- email --------------------------------------------------------------------------------
    def send(self, message=None, **fields):
        """POST /v1/emails. Fields: from_ (or "from"), to, subject, html|markdown|text, reply_to, headers,
        idempotency_key, dry_run, max_cost_usd, stream. `to` may be a string or a list."""
        body = dict(message or {})
        body.update(fields)
        if "from_" in body:
            body["from"] = body.pop("from_")
        return self.request("POST", "/v1/emails", body)

    def plan(self, message=None, **fields):
        """A dry run: cost (including the $10 fee if this send would start a paid month), capacity, lint, funding."""
        return self.send(message, dry_run=True, **fields)

    # -- account and billing ------------------------------------------------------------------
    def account(self):
        """Plan, balance_usd, budget, usage, domains and next_action (add_domain / add_credit / raise_budget / null)."""
        return self.request("GET", "/v1/account")

    def topup(self, amount_usd=10, auto_topup=None):
        """Returns checkout_url: give it to a human to add credit (min $10). Retry the send after account.topped_up."""
        return self.request("POST", "/v1/account/topup", {"amount_usd": amount_usd, "auto_topup": auto_topup})

    def set_budget(self, monthly_usd):
        """Lowering applies now; raising returns approval_url for a human."""
        return self.request("POST", "/v1/account/budget", {"monthly_usd": monthly_usd})

    def auto_topup(self, enabled, amount_usd=None):
        return self.request("POST", "/v1/account/auto-topup", {"enabled": enabled, "amount_usd": amount_usd})

    def billing(self):
        return self.request("GET", "/v1/account/billing")

    def operator_link(self):
        """Signed 7-day link for a human to see and manage the account. Hand it over; don't open it."""
        return self.request("GET", "/v1/account/operator-link")

    def capacity(self):
        return self.request("GET", "/v1/capacity")

    def usage(self):
        return self.request("GET", "/v1/usage")

    def pricing(self):
        return self.request("GET", "/v1/pricing")

    def events(self, cursor=None, limit=None, type=None):
        """Pullable event log; keep next_cursor. No webhook endpoint needed."""
        return self.request("GET", "/v1/events", query={"cursor": cursor, "limit": limit, "type": type})

    # -- domains ------------------------------------------------------------------------------
    def domains(self):
        return self.request("GET", "/v1/domains")

    def domain(self, name=None):
        return self.request("GET", "/v1/domains/" + urllib.parse.quote(name or self.domain))

    def domain_setup(self, name=None):
        """Public: the identity TXT record to publish for this key at `_sendforai.<name>`."""
        return self.request("GET", "/v1/domains/%s/setup" % urllib.parse.quote(name or self.domain),
                            query={"p": public_key(self.private_key)})

    def add_domain(self, name):
        """Add a sending domain. Publish `_sendforai.<name>` TXT `v=sfa1; delegate=<this identity>` first."""
        return self.request("POST", "/v1/domains", {"name": name})

    def verify_domain(self, name=None):
        """Creates the SES identity and returns the DKIM and MAIL FROM records to publish."""
        return self.request("POST", "/v1/domains/%s/verify" % urllib.parse.quote(name or self.domain))

    # -- contacts and broadcasts ----------------------------------------------------------------
    def upsert_contact(self, email, data=None, subscribed=None, add_tags=None, remove_tags=None, data_mode=None,
                       confirm_opt_in=None):
        """Create or update one contact. `data` MERGES into what is stored (a key set to None is removed;
        data_mode="replace" swaps it); add_tags / remove_tags edit data["tags"]. A new contact must pass
        subscribed=True (opted in to broadcasts) or False (store a customer, never broadcast to them).
        confirm_opt_in=True re-subscribes someone who unsubscribed, only after they opted in again."""
        body = {"email": email, "subscribed": subscribed, "add_tags": add_tags, "remove_tags": remove_tags,
                "data_mode": data_mode, "confirm_opt_in": confirm_opt_in}
        body = {k: v for k, v in body.items() if v is not None}
        if data is not None:
            body["data"] = data  # keep None values inside data: they delete keys
        return self.request("POST", "/v1/contacts", body)

    def contacts(self, cursor=None, limit=None):
        return self.request("GET", "/v1/contacts", query={"cursor": cursor, "limit": limit})

    def import_contacts(self, contacts, subscribed=None):
        """Up to 10,000 per call ({"email", "data"?, "add_tags"?, "subscribed"?, ...}), merged like upsert_contact;
        needs a paid month. `subscribed` is the default for rows that don't say; every new contact needs one."""
        body = {"contacts": contacts}
        if subscribed is not None:
            body["subscribed"] = subscribed
        return self.request("POST", "/v1/contacts/import", body)

    def unsubscribe(self, email):
        return self.request("POST", "/v1/contacts/unsubscribe", {"email": email})

    def create_broadcast(self, broadcast=None, **fields):
        """Defaults to awaiting_approval and returns approval_url for a human."""
        body = dict(broadcast or {})
        body.update(fields)
        if "from_" in body:
            body["from"] = body.pop("from_")
        return self.request("POST", "/v1/broadcasts", body)

    def broadcast(self, broadcast_id):
        return self.request("GET", "/v1/broadcasts/" + urllib.parse.quote(broadcast_id))

    def send_broadcast(self, broadcast_id):
        return self.request("POST", "/v1/broadcasts/%s/send" % urllib.parse.quote(broadcast_id))

    def cancel_broadcast(self, broadcast_id):
        return self.request("POST", "/v1/broadcasts/%s/cancel" % urllib.parse.quote(broadcast_id))


# ---------------------------------------------------------------------------------------------
# CLI: python -m sendforai <command>   (JSON on stdout, never prompts)
# ---------------------------------------------------------------------------------------------
_HELP = """usage: python -m sendforai <command> [options]      (JSON on stdout; errors as JSON on stderr, exit 1)

  sandbox [--dir D] [--new]                     create (or reuse) a sandbox identity; no domain, no DNS
  send --from A --to B [--to C] --subject S (--text T | --markdown M | --html H) [--dry-run] [--idempotency-key K]
  account | capacity | usage | pricing | domains | events [--cursor C]
  token [--days N]                              mint a connection token (hosted MCP, curl)
  topup [--amount USD]                          checkout link for a human to add credit
  operator                                      signed link for a human to manage the account
  request METHOD PATH [JSON]                    any endpoint, e.g. request GET /v1/account
  whoami                                        which identity this machine uses

identity: SENDFORAI_DOMAIN + SENDFORAI_PRIVATE_KEY_FILE (or SENDFORAI_TOKEN), else ~/.sendforai/config.json
          (shared with `npx sendforai`). --dir or SENDFORAI_HOME changes the directory.
docs: https://sendforai.com/docs.md"""


def _opts(argv):
    pos, opts = [], {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            k = a[2:].replace("-", "_")
            if "=" in k:
                k, v = k.split("=", 1)
            elif i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                v = argv[i + 1]
                i += 1
            else:
                v = True
            opts.setdefault(k, []).append(v)
        else:
            pos.append(a)
        i += 1
    return pos, {k: (v if k == "to" else v[-1]) for k, v in opts.items()}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(_HELP)
        return 0
    if argv[0] in ("-V", "--version"):
        print(__version__)
        return 0
    cmd, (pos, o) = argv[0], _opts(argv[1:])
    d = o.get("dir")
    try:
        if cmd == "sandbox":
            c = SendForAI.sandbox(directory=d, reuse=not o.get("new"))
            acct = c.account()
            out = {"domain": c.domain, "key_file": c.key_file, "plan": acct.get("plan"),
                   "next": "Send now: python -m sendforai send --from agent@%s --to %s --subject Hi --text Hello. "
                           "Sandbox mail only reaches @simulator.sendforai.com (free, never delivered). Real mail needs a domain "
                           "you control: see https://sendforai.com/docs.md#domains." % (c.domain, SIMULATOR)}
        else:
            c = SendForAI.from_env(directory=d)
            if cmd == "whoami":
                out = {"domain": c.domain, "sandbox": is_sandbox(c.domain), "auth": "private_key" if c.private_key else "token",
                       "key_file": c.key_file}
            elif cmd == "send":
                fields = {"from": o.get("from"), "to": o.get("to"), "subject": o.get("subject"), "text": o.get("text"),
                          "markdown": o.get("markdown"), "html": o.get("html"), "reply_to": o.get("reply_to"),
                          "idempotency_key": o.get("idempotency_key"), "max_cost_usd": o.get("max_cost_usd") and float(o["max_cost_usd"]),
                          "dry_run": bool(o.get("dry_run")) or None}
                if isinstance(fields["to"], list) and len(fields["to"]) == 1:
                    fields["to"] = fields["to"][0]
                out = c.send({k: v for k, v in fields.items() if v is not None})
            elif cmd in ("account", "capacity", "usage", "pricing", "domains"):
                out = getattr(c, cmd)()
            elif cmd == "events":
                out = c.events(cursor=o.get("cursor"), limit=o.get("limit"))
            elif cmd == "token":
                t = c.token(days=float(o.get("days", 30)))
                out = {"token": t, "expires_in_days": min(float(o.get("days", 30)), MAX_TOKEN_DAYS),
                       "use": "Authorization: Bearer <token>, e.g. for the hosted MCP server https://sendforai.com/mcp"}
            elif cmd == "topup":
                out = c.topup(amount_usd=float(o.get("amount", 10)))
            elif cmd == "operator":
                out = c.operator_link()
            elif cmd == "request":
                if len(pos) < 2:
                    raise SendForAIError(0, {"code": "usage", "message": "request needs METHOD and PATH.",
                                             "fix": "python -m sendforai request GET /v1/account"})
                out = c.request(pos[0], pos[1], json.loads(pos[2]) if len(pos) > 2 else None)
            else:
                raise SendForAIError(0, {"code": "unknown_command", "message": "Unknown command %r." % cmd,
                                         "fix": "python -m sendforai --help"})
    except SendForAIError as e:
        sys.stderr.write(json.dumps(e.to_dict(), indent=2) + "\n")
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
