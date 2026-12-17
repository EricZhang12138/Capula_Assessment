"""Interactive command-line client — ``python -m vaultbackup.client``.

A thin REPL over :class:`VaultClient` so a human can actually *use* the vault:
log in with an email + master password, register/verify, and view or edit the
stored secrets. Every bit of crypto still happens locally — this module only
reads input, derives nothing itself, and prints results. The server sees the
same opaque ciphertext and signed envelopes it always does.

The vault is modelled here as a flat JSON object ``{name: secret}``; ``set`` and
``rm`` mutate it locally and immediately re-encrypt and store, so you can watch
the round-trip (plaintext in your terminal, ciphertext on the wire).
"""

from __future__ import annotations

import argparse
import getpass
import json
from typing import Optional

from .session import VaultClient, VaultError

DEFAULT_URL = "http://127.0.0.1:8000"

HELP = """\
commands:
  show                 decrypt and list every entry in your vault
  get <name>           show a single entry
  set <name> [secret]  add/update an entry (prompts hidden if secret omitted) and save
  rm  <name>           delete an entry and save
  register             register this email + public key (prints the mock token)
  verify [token]       complete verification (uses the last mock token if omitted)
  whoami               show the derived email and public key
  help                 show this help
  quit                 exit
"""


def _load_vault(client: VaultClient) -> Optional[dict]:
    """Retrieve + decrypt the current vault, or {} if none is stored yet.

    Returns None (with a printed hint) when the account can't authenticate —
    e.g. it isn't registered/verified — so the caller can still register.
    """
    try:
        raw = client.retrieve()
    except VaultError as e:
        if e.code == "vault_not_found":
            return {}  # account is fine; just nothing stored yet
        print(f"  ! {e.message} ({e.code}) — try `register` then `verify`.")
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {"vault": data}
    except ValueError:
        return {"raw": raw.decode("utf-8", "replace")}


def _save_vault(client: VaultClient, vault: dict) -> None:
    result = client.store(json.dumps(vault).encode("utf-8"))
    print(f"  ✓ saved (server version {result['version']}, "
          f"{result['bytes']} encrypted bytes)")


def _show(vault: dict) -> None:
    if not vault:
        print("  (empty)")
        return
    width = max(len(k) for k in vault)
    for name, secret in vault.items():
        shown = secret if isinstance(secret, str) else json.dumps(secret)
        print(f"  {name.ljust(width)}  {shown}")


def repl(client: VaultClient) -> None:
    print(f"\nLogged in as {client.email}")
    print("Type `help` for commands.\n")
    vault = _load_vault(client)
    if vault is None:
        vault = {}  # keep a local draft; `register`/`verify` then `set` will persist
    last_token: Optional[str] = None

    while True:
        try:
            line = input("vault> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not line:
            continue
        cmd, _, rest = line.partition(" ")
        cmd, rest = cmd.lower(), rest.strip()

        try:
            if cmd in ("quit", "exit", "q"):
                return
            elif cmd in ("help", "h", "?"):
                print(HELP)
            elif cmd == "whoami":
                print(f"  email      : {client.email}")
                print(f"  public key : {client.public_key_b64}")
            elif cmd in ("show", "ls"):
                _show(vault)
            elif cmd == "get":
                if not rest:
                    print("  usage: get <name>")
                elif rest in vault:
                    print(f"  {rest}: {vault[rest]}")
                else:
                    print(f"  no entry named {rest!r}")
            elif cmd == "set":
                name, _, secret = rest.partition(" ")
                if not name:
                    print("  usage: set <name> [secret]")
                    continue
                secret = secret.strip() or getpass.getpass(f"  secret for {name}: ")
                vault[name] = secret
                _save_vault(client, vault)
            elif cmd in ("rm", "del", "delete"):
                if rest in vault:
                    del vault[rest]
                    _save_vault(client, vault)
                else:
                    print(f"  no entry named {rest!r}")
            elif cmd == "register":
                reg = client.register()
                last_token = reg["verification"]["token"]
                print(f"  ✓ registered (pending). mock token: {last_token}")
                print("    run `verify` to activate the account.")
            elif cmd == "verify":
                token = rest or last_token
                if not token:
                    print("  usage: verify <token>  (or `register` first)")
                    continue
                client.verify(token)
                print("  ✓ account verified and active")
                vault = _load_vault(client) or vault
            else:
                print(f"  unknown command {cmd!r} — type `help`")
        except VaultError as e:
            print(f"  ! {e.message} ({e.code})")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=DEFAULT_URL,
                        help=f"server base URL (default {DEFAULT_URL})")
    parser.add_argument("--email", help="account email (prompted if omitted)")
    args = parser.parse_args()

    email = args.email or input("email: ").strip()
    password = getpass.getpass("master password: ")
    # Keys are derived here, locally, from email + password alone.
    with VaultClient(args.url.rstrip("/"), email, password) as client:
        repl(client)


if __name__ == "__main__":
    main()
