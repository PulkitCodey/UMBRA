"""Local sign-up, sign-in and sessions for the viewer (standard library only)."""
import hashlib, hmac, json, os, secrets, threading, time
import ledger

TTL = 12 * 3600
IDLE = 5 * 60                      # signed out after this long without user input
ROUNDS = 600_000
SESSIONS = {}                      # token -> (user, expiry); cleared on restart
LOCK = threading.Lock()            # one attempt at a time: slows guessing, stops sign-up races

def _file(): return ledger.ROOT / "users.json"

def account():
    return json.loads(_file().read_text("utf-8")) if _file().exists() else None

def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ROUNDS).hex()

def _session(user):
    for old in list(SESSIONS):     # drop expired sessions at each sign-in
        if not user_for(old): SESSIONS.pop(old, None)
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = (user, time.time() + TTL, time.time() + IDLE)
    return token

def signup(user, password):
    """Create the single owner account. Returns a session token."""
    with LOCK:
        if account(): raise ValueError("An account already exists. Sign in instead.")
        if not 3 <= len(user) <= 32: raise ValueError("Use a username of 3 to 32 characters.")
        if len(password) < 8: raise ValueError("Use a password of at least 8 characters.")
        salt = secrets.token_hex(16)
        tmp = _file().with_suffix(".tmp")
        tmp.write_text(json.dumps({"user": user, "salt": salt, "hash": _hash(password, salt)}), "utf-8")
        os.replace(tmp, _file())
        return _session(user)

def login(user, password):
    with LOCK:
        a = account()
        if a and hmac.compare_digest(_hash(password, a["salt"]), a["hash"]) and user == a["user"]:
            return _session(user)
    time.sleep(1)                  # outside the lock, so a bad guess doesn't stall everyone
    raise ValueError("Wrong username or password.")

def user_for(token):
    user, expiry, idle = SESSIONS.get(token, (None, 0, 0))
    return user if time.time() < min(expiry, idle) else None

def touch(token):
    """Real user input extends the idle deadline; background polling does not."""
    if user_for(token): SESSIONS[token] = (*SESSIONS[token][:2], time.time() + IDLE)
