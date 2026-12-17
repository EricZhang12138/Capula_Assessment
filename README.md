# Secure Password Vault Backup API

Zero-knowledge vault backup: the client encrypts and signs everything locally; the
server stores an opaque blob it can never decrypt. Keys come from **email + master
password** alone, so you can recover from any device.

## Try it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python demo.py     # one command: starts a server, runs the full workflow end-to-end
pytest -q          # 31 tests
```

`python demo.py` walks the whole flow — derive keys → register → verify (mock email)
→ encrypt → store → retrieve → confirm match — then shows the required rejections
(altered / forged / replayed) and that the vault survives a server restart.

Needs Python 3.11+.

## Run the server on its own

```bash
python run_server.py                        # http://127.0.0.1:8000
python demo.py --url http://127.0.0.1:8000  # point the demo at it
```

## Interact with it yourself (CLI)

An interactive client for driving a running server by hand. It derives your keys
locally from the email + master password, then lets you register, verify, and
view or edit your vault — the server only ever sees ciphertext.

```bash
python run_server.py                     # in one terminal
python -m vaultbackup.client             # in another; prompts for email + password
```

```text
email: alice@example.com
master password: ********
vault> register            # prints the mock verification token
vault> verify              # activates the account (uses that token)
vault> set github.com      # prompts for the secret, encrypts, and stores it
vault> show                # retrieves + decrypts your entries
vault> rm github.com       # deletes an entry and saves
vault> quit
```

Log out and back in (same email + password) to prove recovery: the vault
decrypts from scratch with no stored client state. Type `help` for all commands;
`--url` points it at a non-default server.

## More

- **`architecture.html`** — open in a browser for interactive diagrams.
- **`DESIGN.md`** — full design, decisions, API reference, and trade-offs.
