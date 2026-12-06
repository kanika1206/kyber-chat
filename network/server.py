"""
server.py - the chat server.

  1. TLS 1.3 handshake that REQUIRES a client certificate  -> server and client authenticate each other
  2. username = CN of the verified client certificate       -> nobody can claim someone else's name
  3. stores public prekeys, relays messages, keeps messages for offline users
     -> only ever sees ciphertext (end-to-end encryption)
  4. saves that state to data/server.json, so a restart loses no keys and no queued messages

Run from the project folder:  python3 -m network.server
"""
import asyncio
import json
import os
import ssl
import time
from collections import defaultdict
from pathlib import Path

from network.tls_channel import HOST, PORT, common_name, recv_msg, send_msg, server_context


STATE_FILE = Path(__file__).resolve().parent.parent / "data" / "server.json"


def now():
    return time.strftime("%H:%M")


class ChatServer:
    def __init__(self):
        self.tls_context = server_context()
        self.clients = {}                   # online users: username -> connection (StreamWriter)
        self.bundles = {}                   # username -> public identity key + signed prekey + cert proof
        self.one_time = defaultdict(dict)   # username -> {opk_id: public one-time prekey}
        self.queue = defaultdict(list)      # username -> messages waiting while they are offline
        if STATE_FILE.exists():
            state = json.loads(STATE_FILE.read_text())
            self.bundles = state["bundles"]
            self.one_time.update(state["one_time"])
            self.queue.update(state["queue"])

    def save(self):
        """Only public keys and ciphertext are saved: the server never has anything secret to store."""
        STATE_FILE.parent.mkdir(exist_ok=True)
        tmp = STATE_FILE.with_suffix(".tmp")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"bundles": self.bundles, "one_time": self.one_time, "queue": self.queue}, f)
        os.replace(tmp, STATE_FILE)

    async def handle_client(self, reader, writer):
        addr = writer.get_extra_info("peername")
        try:
            await writer.start_tls(self.tls_context, ssl_handshake_timeout=10)  # mutual-auth TLS handshake
        except (ssl.SSLError, OSError, TimeoutError) as e:
            print(f"[-] {addr} rejected during TLS handshake: {e}")
            writer.close()
            return

        user = common_name(writer.get_extra_info("peercert"))
        tls = writer.get_extra_info("ssl_object")
        print(f"[+] {addr} authenticated as '{user}' ({tls.version()}, {tls.cipher()[0]})")

        if user in self.clients:
            await send_msg(writer, {"type": "error", "text": f"'{user}' is already logged in"})
            writer.close()
            return

        self.clients[user] = writer
        try:
            # tell the new client who is registered (its contact list) and who is online right now
            online = sorted(u for u in self.clients if u != user)
            users = sorted(u for u in self.bundles if u != user)
            await send_msg(writer, {"type": "welcome", "user": user, "users": users, "online": online})
            while (msg := await recv_msg(reader)) is not None:
                await self.dispatch(user, msg)
        except Exception as e:  # broken connection or malformed message -> drop this client
            print(f"[!] {user}: {type(e).__name__}: {e}")
        finally:
            del self.clients[user]
            await self.broadcast(user, {"type": "presence", "user": user, "online": False, "at": now()})
            writer.close()
            print(f"[-] {user} disconnected")

    async def dispatch(self, user, msg):
        kind = msg["type"]
        if kind == "publish_keys":
            await self.publish_keys(user, msg["bundle"])
        elif kind == "add_prekeys":
            self.one_time[user].update(msg["prekeys"])
            print(f"[*] {user} uploaded {len(msg['prekeys'])} one-time prekeys (now {len(self.one_time[user])})")
        elif kind == "get_bundle":
            bundle = await self.take_bundle(msg["user"])
            await self.send_to(user, {"type": "bundle", "user": msg["user"], "bundle": bundle})
        elif kind == "send":
            await self.relay(user, msg)
        elif kind == "receipt":  # "delivered" tick goes back to the original sender
            await self.deliver(msg["to"], {"type": "receipt", "from": user, "id": msg["id"]})
        else:
            await self.send_to(user, {"type": "error", "text": f"unknown request '{kind}'"})
        self.save()  # after every request: keys and queued messages survive a restart

    async def publish_keys(self, user, bundle):
        old = self.bundles.get(user)
        if old and old["identity"] != bundle["identity"]:
            # user "reinstalled" (lost their keys): old prekeys and queued messages are now useless
            print(f"[!] {user} has a NEW identity key -> telling contacts their security code changed")
            self.one_time[user].clear()
            self.queue.pop(user, None)
            for other in self.bundles:
                if other != user:
                    await self.deliver(other, {"type": "identity_changed", "user": user})
        self.bundles[user] = bundle  # stored under the CERTIFICATE name, not a claimed name
        await self.send_to(user, {"type": "prekey_count", "count": len(self.one_time[user])})
        for msg in self.queue.pop(user, []):  # messages that arrived while the user was offline
            await self.send_to(user, msg)
        await self.broadcast(user, {"type": "presence", "user": user, "online": True})

    async def take_bundle(self, target):
        """Target's public keys + ONE one-time prekey, which is removed so it is never handed out twice."""
        if target not in self.bundles:
            return None
        bundle = dict(self.bundles[target])
        if self.one_time[target]:
            bundle["opk_id"], bundle["one_time_prekey"] = self.one_time[target].popitem()
            await self.send_to(target, {"type": "prekey_count", "count": len(self.one_time[target])})  # refill hint
        return bundle

    async def relay(self, sender, msg):
        target = msg["to"]
        if target not in self.bundles:
            await self.send_to(sender, {"type": "error", "text": f"unknown user '{target}'"})
            return
        # 'from' comes from the TLS certificate, not from the message -> sender cannot be spoofed
        out = {"type": "message", "from": sender, "id": msg["id"], "time": now(), "envelope": msg["envelope"]}
        delivered = await self.deliver(target, out)
        await self.send_to(sender, {"type": "ack", "id": msg["id"], "queued": not delivered})  # single tick
        state = "delivered" if delivered else "queued (offline)"
        print(f"[>] {sender} -> {target} {state}: {msg['envelope']['ciphertext'][:32]}...  (only ciphertext)")

    async def deliver(self, user, msg):
        """Send now if the user is online, otherwise keep it until they connect. True if sent now."""
        if await self.send_to(user, msg):
            return True
        self.queue[user].append(msg)
        return False

    async def send_to(self, user, msg):
        try:
            await send_msg(self.clients[user], msg)
            return True
        except (KeyError, ConnectionError, ssl.SSLError):  # offline or connection breaking
            return False

    async def broadcast(self, sender, msg):
        for user in list(self.clients):
            if user != sender:
                await self.send_to(user, msg)


async def main():
    server = ChatServer()
    listener = await asyncio.start_server(server.handle_client, HOST, PORT)
    print(f"[*] listening on {HOST}:{PORT}  (TLS 1.3, client certificate required)")
    async with listener:
        await listener.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] server stopped")
