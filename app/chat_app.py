"""
chat_app.py - one user's chat app: the network side and the window.

  python3 -m app.chat_app alice      (any registered user; pick a contact in the window)

Two parts:
  ChatCore  - TLS connection + Signal encryption, running in a background thread
  ChatApp   - what the window shows (contacts, one conversation per contact, ticks, status)
              + a small web server on 127.0.0.1 that serves ui/index.html. The page is only the
              interface: all encryption happens here in Python, and a random token in the URL keeps
              other local programs out.
"""
import asyncio
import http.server
import json
import secrets
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from pathlib import Path

from protocol.keys import OPK_REFILL_BELOW
from protocol.session import SessionManager
from network.tls_channel import HOST, PORT, SERVER_NAME, client_context, common_name, recv_msg, send_msg

UI_DIR = Path(__file__).resolve().parent / "ui"


# ------------------------------------------------- network + Signal (no UI)

class ChatCore:
    """Reports everything through one callback, so the interface never deals with sockets or keys.
    Events: connected, contacts, session, message, ack, receipt, presence, error, disconnected."""

    def __init__(self, user, on_event):
        self.user = user
        self.on_event = on_event
        self.signal = SessionManager(user)  # our keys + sessions with every contact (data/<user>.json)
        self.loop = None
        self.writer = None
        self.bundle_requests = {}           # peer -> Future waiting for the server's reply
        self.ready = threading.Event()      # set when the server has accepted us
        self.welcomed = False
        self.error = None

    def start(self, timeout=10):
        """Connect in a background thread. Raises if the connection or TLS handshake failed."""
        threading.Thread(target=self._run_loop, daemon=True).start()
        if not self.ready.wait(timeout):
            raise TimeoutError("the server did not answer")
        if self.error:
            raise self.error

    def _run_loop(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._connect_and_receive())
        except Exception as e:
            self.error = e
            self.on_event("error", {"peer": None, "text": f"{type(e).__name__}: {e}"})
        finally:
            # with TLS 1.3 our handshake finishes before the server's rejection arrives, so a missing
            # welcome means the server did not accept our certificate
            if self.error is None and not self.welcomed:
                self.error = ConnectionError("the server closed the connection (certificate not accepted?)")
            self.ready.set()

    async def _connect_and_receive(self):
        # TLS handshake: we verify the server's certificate, the server verifies ours
        reader, self.writer = await asyncio.open_connection(
            HOST, PORT, ssl=client_context(self.user), server_hostname=SERVER_NAME
        )
        tls = self.writer.get_extra_info("ssl_object")
        self.on_event("connected", {"tls": tls.version(), "cipher": tls.cipher()[0],
                                    "server": common_name(self.writer.get_extra_info("peercert"))})
        await send_msg(self.writer, {"type": "publish_keys", "bundle": self.signal.public_bundle()})

        while (msg := await recv_msg(reader)) is not None:
            await self._handle(msg)
        self.on_event("disconnected", None)

    async def _handle(self, msg):
        kind = msg["type"]
        if kind == "message":
            self._receive(msg)
        elif kind == "prekey_count":  # the server is running low on our one-time prekeys
            if msg["count"] < OPK_REFILL_BELOW:
                await send_msg(self.writer, {"type": "add_prekeys", "prekeys": self.signal.new_one_time_prekeys()})
        elif kind == "welcome":       # the server accepted us; it also says who is registered and online
            self.welcomed = True
            self.ready.set()
            self.on_event("contacts", {"users": msg["users"], "online": msg["online"]})
        elif kind in ("ack", "receipt", "presence"):
            self.on_event(kind, msg)
        elif kind == "identity_changed":
            self.signal.forget(msg["user"])
            self.on_event("session", {"peer": msg["user"], "status": "changed"})
        elif kind == "error":
            self.on_event("error", {"peer": None, "text": msg["text"]})
        elif kind == "bundle":
            future = self.bundle_requests.pop(msg["user"], None)
            if future and not future.done():
                future.set_result(msg["bundle"])

    def _receive(self, msg):
        sender = msg["from"]
        try:
            text, status = self.signal.decrypt(sender, msg["envelope"])
        except Exception as e:
            self.on_event("error", {"peer": sender, "text": f"could not decrypt a message: {type(e).__name__} {e}"})
            return
        if status:
            self.on_event("session", {"peer": sender, "status": status})
        self.on_event("message", {"from": sender, "text": text, "time": msg["time"]})
        asyncio.create_task(send_msg(self.writer, {"type": "receipt", "to": sender, "id": msg["id"]}))

    def send(self, peer, text):
        """Called from the interface thread. Returns the message id, used to track the ticks."""
        msg_id = uuid.uuid4().hex[:8]
        asyncio.run_coroutine_threadsafe(self._send(msg_id, peer, text), self.loop).result(15)
        return msg_id

    async def _send(self, msg_id, peer, text):
        if not self.signal.has_session(peer):
            bundle = await self._request_bundle(peer)
            if bundle is None:
                raise RuntimeError(f"no keys for {peer} yet - they have to start their app once")
            status = self.signal.start_session(peer, bundle)
            self.on_event("session", {"peer": peer, "status": status})
        envelope = self.signal.encrypt(peer, text)
        await send_msg(self.writer, {"type": "send", "to": peer, "id": msg_id, "envelope": envelope})

    async def _request_bundle(self, peer):
        future = self.loop.create_future()
        self.bundle_requests[peer] = future
        await send_msg(self.writer, {"type": "get_bundle", "user": peer})
        return await asyncio.wait_for(future, timeout=5)

    def security_code(self, peer):
        """The 60-digit code both users compare (None until we have the peer's keys)."""
        return self.signal.safety_number(peer)


# --------------------------------------------------- what the window shows

class ChatApp:
    def __init__(self, user):
        self.user = user
        self.contacts = {}            # name -> {"online": bool, "last_seen": "HH:MM" or None}
        self.chats = {}               # name -> [{mine, text, time, ticks, id} or {system, text}]
        self.connection = "connecting…"
        self.notice = None            # a problem not tied to one conversation
        self.lock = threading.Lock()  # the network thread and the web server both touch this state
        self.core = ChatCore(user, self.on_event)

    def on_event(self, kind, data):
        with self.lock:
            if kind == "connected":
                self.connection = f"🔒 {data['tls']} · {data['cipher']} · server certificate verified"
            elif kind == "contacts":
                for name in data["users"] + data["online"]:
                    self._contact(name)
                for name in data["online"]:
                    self._contact(name)["online"] = True
            elif kind == "message":
                self._contact(data["from"])
                self._chat(data["from"]).append(
                    {"mine": False, "text": data["text"], "time": data["time"], "ticks": "", "id": None})
            elif kind == "ack":
                self._ticks(data["id"], "✓ queued" if data["queued"] else "✓")
            elif kind == "receipt":
                self._ticks(data["id"], "✓✓")
            elif kind == "presence" and data["user"] != self.user:
                contact = self._contact(data["user"])
                contact["online"] = data["online"]
                contact["last_seen"] = data.get("at") or contact["last_seen"]
            elif kind == "session":
                self._system(data["peer"], "🔒 end-to-end encrypted with Signal (PQXDH: X25519 + ML-KEM, Double Ratchet)"
                             if data["status"] == "new" else "⚠️ security code changed — this contact is using new keys")
            elif kind == "error":
                if data["peer"]:
                    self._system(data["peer"], f"⚠️ {data['text']}")
                else:
                    self.notice = f"⚠️ {data['text']}"
            elif kind == "disconnected":
                self.connection = "disconnected"
                self.notice = "⚠️ the server closed the connection"

    def _contact(self, name):
        return self.contacts.setdefault(name, {"online": False, "last_seen": None})

    def _chat(self, name):
        return self.chats.setdefault(name, [])

    def _system(self, peer, text):
        self._chat(peer).append({"system": True, "text": text})

    def _ticks(self, msg_id, ticks):
        for chat in self.chats.values():
            for message in chat:
                if message.get("id") == msg_id:
                    message["ticks"] = ticks

    def send(self, peer, text):
        try:
            msg_id = self.core.send(peer, text)
        except Exception as e:
            with self.lock:
                self._system(peer, f"⚠️ not sent: {e}")
            return
        with self.lock:
            self._chat(peer).append({"mine": True, "text": text, "time": time.strftime("%H:%M"), "ticks": "", "id": msg_id})

    def state(self):
        with self.lock:
            return json.dumps({"user": self.user, "connection": self.connection, "notice": self.notice,
                               "contacts": self.contacts, "chats": self.chats})


# ------------------------------------- the local web server behind the page

class UIHandler(http.server.BaseHTTPRequestHandler):
    app = None   # set in main()
    token = None

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            self._send(200, (UI_DIR / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif not self._authorised(query):
            self._send(403, b"forbidden: open the link printed in the terminal", "text/plain")
        elif path == "/state":
            self._send(200, self.app.state().encode(), "application/json")
        elif path == "/code":
            peer = urllib.parse.parse_qs(query).get("peer", [""])[0]
            self._json({"code": self.app.core.security_code(peer)})
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path, _, query = self.path.partition("?")
        if not self._authorised(query):
            self._send(403, b"forbidden", "text/plain")
        elif path == "/send":
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            peer, text = body.get("to") or "", (body.get("text") or "").strip()
            if peer and text:
                self.app.send(peer, text)
            self._json({"ok": True})
        else:
            self._send(404, b"not found", "text/plain")

    def _authorised(self, query):
        return secrets.compare_digest(urllib.parse.parse_qs(query).get("t", [""])[0], self.token)

    def _json(self, obj):
        self._send(200, json.dumps(obj).encode(), "application/json")

    def _send(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # keep the terminal readable


def main():
    if len(sys.argv) < 2:
        print("usage: python3 -m app.chat_app <your user name>")
        sys.exit(1)
    user = sys.argv[1]
    app = ChatApp(user)
    try:
        app.core.start()
    except FileNotFoundError:
        print(f"[-] '{user}' is not registered (run: python3 -m network.make_certs add {user})")
        sys.exit(1)
    except Exception as e:
        print(f"[-] could not connect: {type(e).__name__}: {e}")
        print("    the server rejected this certificate, or the server (python3 -m network.server) is not running")
        sys.exit(1)

    UIHandler.app, UIHandler.token = app, secrets.token_urlsafe(16)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), UIHandler)   # 0 = any free port
    url = f"http://127.0.0.1:{server.server_address[1]}/?t={UIHandler.token}"
    print(f"[+] {user}'s chat window: {url}")
    if "--no-browser" not in sys.argv:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n[*] {user} closed")


if __name__ == "__main__":
    main()
