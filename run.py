"""
run.py - the ONE command that starts the whole application:

  python3 run.py                    server + a window for every registered user (first run: alice, bob, carol)
  python3 run.py dave eve           ... and registers new names first, so they get a window too
  python3 run.py mallory            ... and shows an attacker with a fake certificate being rejected

Creates the certificate authority on the first run. Press Ctrl+C to stop everything.
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CERTS = ROOT / "certs"


def run_module(module, *args, wait=False):
    command = [sys.executable, "-m", module, *args]
    return subprocess.run(command, cwd=ROOT, check=True) if wait else subprocess.Popen(command, cwd=ROOT)


def main():
    args = sys.argv[1:]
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
