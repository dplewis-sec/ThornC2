"""UsersMixin — operator account management commands."""

from .ui import ok, err, info, warn, bold, cyan, grey, table
from .api import check


class UsersMixin:

    def do_users(self, arg):
        """users  —  List all operator accounts and their implant access"""
        s, url = self._session()
        if not s: return
        resp = check(s.get(f"{url}/api/users"))
        if not resp: return
        try:
            users = resp.json()
        except Exception:
            err(f"Unexpected response: {resp.text[:200]}")
            return
        if not isinstance(users, list):
            err(f"Unexpected response format: {resp.text[:200]}")
            return
        if not users:
            info("No operator accounts yet. Use: useradd <username>")
            return
        rows = [
            [cyan(u['username']), ', '.join(u.get('imp_ids', [])) or grey('none')]
            for u in users
        ]
        table(rows, ["Username", "Implant IDs"], title=f"Operators  {grey(f'({len(users)})')}")

    def do_useradd(self, arg):
        """useradd <username>  —  Create a new operator account and print their API key"""
        username = arg.strip()
        if not username:
            err("Usage: useradd <username>")
            return
        s, url = self._session()
        if not s: return
        resp = check(s.post(f"{url}/api/users", json={"username": username}))
        if not resp: return
        try:
            data = resp.json()
        except Exception:
            err(f"Unexpected response: {resp.text[:200]}")
            return
        if 'error' in data:
            err(data['error'])
            return
        ok(f"Operator created: {cyan(data['username'])}")
        info(f"API key (shown once): {bold(data['api_key'])}")
        info(f"Share with operator: config {url} {data['api_key']}")

    def do_grant(self, arg):
        """grant <username> <imp_id>  —  Give a user access to an implant ID"""
        parts = arg.split()
        if len(parts) != 2:
            err("Usage: grant <username> <imp_id>")
            return
        username, imp_id = parts
        s, url = self._session()
        if not s: return
        resp = check(s.post(f"{url}/api/users/{username}/implants", json={"imp_id": imp_id}))
        if not resp: return
        try:
            data = resp.json()
        except Exception:
            err(f"Unexpected response: {resp.text[:200]}")
            return
        if 'error' in data:
            err(data['error'])
            return
        ok(f"{cyan(username)} granted access to implant {cyan(imp_id)}")

    def do_revoke(self, arg):
        """revoke <username> <imp_id>  —  Remove a user's access to an implant ID"""
        parts = arg.split()
        if len(parts) != 2:
            err("Usage: revoke <username> <imp_id>")
            return
        username, imp_id = parts
        s, url = self._session()
        if not s: return
        resp = check(s.delete(f"{url}/api/users/{username}/implants/{imp_id}"))
        if not resp: return
        try:
            data = resp.json()
        except Exception:
            err(f"Unexpected response: {resp.text[:200]}")
            return
        if data.get('revoked'):
            ok(f"{cyan(username)} access to {cyan(imp_id)} revoked.")
        else:
            warn(f"No access entry found for {username} / {imp_id}")


    def do_telegram(self, arg):
        """telegram <bot_token> <chat_id>  |  telegram off  —  Set or clear Telegram notifications"""
        parts = arg.strip().split()
        s, url = self._session()
        if not s: return
        if parts and parts[0].lower() == "off":
            resp = check(s.delete(f"{url}/api/me/telegram"))
            if resp:
                ok("Telegram notifications disabled.")
            return
        if len(parts) != 2:
            err("Usage: telegram <bot_token> <chat_id>")
            info("       telegram off   — disable notifications")
            return
        bot_token, chat_id = parts
        resp = check(s.put(f"{url}/api/me/telegram", json={"bot_token": bot_token, "chat_id": chat_id}))
        if resp:
            ok("Telegram notifications enabled for your account.")

    def do_userdel(self, arg):
        """userdel <username>  —  Delete an operator account"""
        username = arg.strip()
        if not username:
            err("Usage: userdel <username>")
            return
        s, url = self._session()
        if not s: return
        resp = check(s.delete(f"{url}/api/users/{username}"))
        if not resp: return
        try:
            data = resp.json()
        except Exception:
            err(f"Unexpected response: {resp.text[:200]}")
            return
        if data.get('deleted'):
            ok(f"Operator {cyan(username)} deleted.")
        else:
            warn(f"No operator found with username '{username}'")
