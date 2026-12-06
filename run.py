"""
run.py - the ONE command that starts the application.

ONE COMPUTER (as before)
  python3 run.py                    server + a window for every registered user (first run: alice, bob, carol)
  python3 run.py dave eve           ... and registers new names first, so they get a window too
  python3 run.py mallory            ... and shows an attacker with a fake certificate being rejected

THREE VIRTUAL MACHINES (one server, two clients)
  server VM:  python3 run.py server 192.168.56.10          certificate for the server (valid for that IP) + start
                                                           the server. No client windows are started.
  client VM:  python3 run.py add alice                     create alice's certificate (register the user)
              python3 run.py client alice 192.168.56.10    start alice: ONE window, connected to the server

Creates the certificate authority on the first run. Press Ctrl+C to stop everything.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CERTS = ROOT / "certs"


def run_module(module, *args, wait=False, env=None):
    command = [sys.executable, "-m", module, *args]
    env = {**os.environ, **(env or {})}
    return subprocess.run(command, cwd=ROOT, check=True, env=env) if wait else subprocess.Popen(command, cwd=ROOT, env=env)


def start_server(server_ip):
    """Server VM: make sure there is a CA and a server certificate valid for server_ip, then run the server only."""
    os.environ["CHAT_HOST"] = server_ip          # read by network.tls_channel when it is imported below
    from network import make_certs
    CERTS.mkdir(exist_ok=True)
    if (CERTS / "ca.key").exists():              # keep the existing CA, so user certificates stay valid
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        ca_key = serialization.load_pem_private_key((CERTS / "ca.key").read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate((CERTS / "ca.crt").read_bytes())
    else:                                        # first run: create the certificate authority
        ca_key, ca_cert = make_certs.make_ca("ChatApp Root CA")
        make_certs.save("ca", ca_key, ca_cert)
    # a fresh server certificate every start: it lists localhost, 127.0.0.1 and server_ip
    make_certs.save("server", *make_certs.issue(ca_key, ca_cert, "localhost", server=True))
    print(f"[*] server certificate created for {server_ip}")
    # the server listens on server_ip (CHAT_HOST), so the other VMs can reach it on port 8443
    server = run_module("network.server")
    try:
        server.wait()
    except KeyboardInterrupt:
        server.terminate()


def start_client(user, server_ip):
    """Client VM: one window for one user, connected to the server at server_ip."""
    client = run_module("app.chat_app", user, env={"CHAT_HOST": server_ip})
    try:
        client.wait()
    except KeyboardInterrupt:
        client.terminate()


def main():
    args = sys.argv[1:]
    if args[:1] == ["server"]:
        if len(args) != 2:
            sys.exit("usage: python3 run.py server <this VM's IP address>")
        return start_server(args[1])
    if args[:1] == ["add"]:
        if len(args) < 2:
            sys.exit("usage: python3 run.py add <user name>")
        if not (CERTS / "ca.key").exists():
            sys.exit("[-] no certs/ca.crt + certs/ca.key on this VM: copy those two files from the server VM's\n"
                     "    certs/ folder into this VM's certs/ folder (after the server has been started once)")
        return run_module("network.make_certs", "add", *args[1:], wait=True)
    if args[:1] == ["client"]:
        if len(args) != 3:
            sys.exit("usage: python3 run.py client <user name> <server IP address>")
        return start_client(args[1], args[2])

    # ---------------- everything below is the original one-computer demo, unchanged
    if not (CERTS / "ca.crt").exists():        # first run: create the CA and alice, bob, carol
        print("[*] creating certificates…")
        run_module("network.make_certs", wait=True)

    # every registered user gets a window, plus any new names typed after run.py
    registered = sorted(p.stem for p in CERTS.glob("*.crt") if p.stem not in ("ca", "server", "mallory"))
    users = list(dict.fromkeys(registered + [name for name in args if name != "mallory"]))
    new_users = [name for name in users if not (CERTS / f"{name}.crt").exists()]
    if new_users:                              # registration: new users get a certificate from our CA
        run_module("network.make_certs", "add", *new_users, wait=True)

    processes = [run_module("network.server")]
    time.sleep(1.5)  # let the server bind its port before the clients connect
    for user in users:
        processes.append(run_module("app.chat_app", user))
        time.sleep(1.0)
    print(f"\n[*] chat windows for {', '.join(users)} should now be open in your browser — Ctrl+C here stops everything\n")

    if "mallory" in args:
        time.sleep(2)
        print("[*] mallory tries to connect with a certificate from a rogue CA:")
        subprocess.run([sys.executable, "-m", "app.chat_app", "mallory", "--no-browser"], cwd=ROOT)

    try:
        processes[0].wait()
    except KeyboardInterrupt:
        print("\n[*] stopping…")
    finally:
        for process in processes:
            process.terminate()


if __name__ == "__main__":
    main()

