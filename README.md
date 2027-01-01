# CSE722 Project 2: SAML 2.0 federated SSO

One identity provider (`https://idp.example.com`) and one service provider (`https://sp.example.com`)
with two protected services, `/service1` and `/service2`. Written and tested on **Windows 11 (64-bit)**
with Python 3.14. Docker is not used: the IdP and the SP are two separate processes, each with its own
loopback address, keys and configuration.

| | IdP | SP |
|---|---|---|
| Entity ID | `https://idp.example.com` | `https://sp.example.com` |
| Address | 127.0.0.2, ports 443 and 80 | 127.0.0.3, ports 443 and 80 |
| SAML endpoint | `/sso` (HTTP-Redirect) | `/acs` (HTTP-POST) |
| Metadata | `/metadata` | `/metadata` |
| Built on | Flask, lxml, xmlsec, cryptography | Flask, python3-saml |

Port 80 only redirects to HTTPS. AuthnRequests are signed. Each assertion is signed, then encrypted for
the SP, and the Response around it is signed as well.

## Requirements

- Windows 11, 64-bit, and an account that can open an Administrator PowerShell once (hosts file)
- Python 3.14 (64-bit) from python.org. The pinned libraries are installed as ready-made wheels, so no compiler is needed
- Ports 80 and 443 free on 127.0.0.2 and 127.0.0.3 (stop IIS, Apache or nginx if they listen on all addresses)
- For the captures: Edge, Chrome or Firefox with the SAML-tracer extension, and Wireshark with Npcap

## Setup

Open PowerShell in this folder.

1. Install the libraries into `.venv`, create the test users, and create all keys and certificates.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup.ps1
   ```

2. Add the two names to the hosts file. Run this one in an **Administrator** PowerShell in this folder.
   It makes a backup first.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\add-hosts.ps1
   ```

3. Start both servers.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start.ps1
   ```

4. Exchange the metadata. The script downloads each side's metadata over HTTPS, shows the certificate
   fingerprints, and imports each file into the other side after you answer `y`. Compare the fingerprints
   with the ones printed in step 1.

   ```powershell
   .\.venv\Scripts\python.exe scripts\exchange_metadata.py
   ```

5. Let the browser trust the lab CA. For Edge and Chrome (current user only; Windows asks you to confirm):

   ```powershell
   certutil -user -addstore Root ca\ca.crt
   ```

   For Firefox: Settings > Privacy & Security > View Certificates > Authorities > Import `ca\ca.crt`, and
   tick "Trust this CA to identify websites". The CA is name-constrained, so it can only vouch for
   `example.com` names. Restart the browser afterwards.

## Try it

| User | Password | Role |
|---|---|---|
| alice | `Alice-Lab-722` | student |
| bob | `Bob-Lab-722` | faculty |

These are throwaway lab accounts. `idp/users.json` stores only salted scrypt hashes.

1. Open `https://sp.example.com/service1`. You are sent to the IdP. Sign in as alice.
2. Service A shows the user and the released attributes. "Show the verified XML" opens the decrypted assertion.
3. Follow the link to Service B. It opens without a password. The assertion ID is new, while "Password entered at"
   and "IdP session index" are the same as for Service A.
4. To start again, clear the SP session on `https://sp.example.com/` and sign out on `https://idp.example.com/`.
   These are two local sign-outs; SAML Single Logout is not implemented.

Stop the servers with:

```powershell
powershell -ExecutionPolicy Bypass -File .\stop.ps1
```

## Tests

Protocol tests, including forged, expired, replayed and mismatched messages (the servers need not be running):

```powershell
.\.venv\Scripts\python.exe -W ignore -m unittest -v tests.test_saml
```

End-to-end check of the running servers over real TLS:

```powershell
.\.venv\Scripts\python.exe tests\live_check.py
```

`live_check.py` and `exchange_metadata.py` accept `--no-hosts`, which works without the hosts file entries.

## Keys

| File | Used for |
|---|---|
| `ca/ca.*` | Private CA. Signs the two TLS certificates and nothing else |
| `idp/keys/tls.*`, `sp/keys/tls.*` | HTTPS on each host |
| `idp/keys/signing.*` | IdP signs Assertions and Responses |
| `sp/keys/signing.*` | SP signs AuthnRequests |
| `sp/keys/encryption.*` | IdP encrypts to the certificate; SP decrypts with the private key |

Private keys are created on your machine and are excluded by `.gitignore`. To replace them, stop the servers,
run `scripts\gen_keys.py --force`, start the servers, and exchange metadata again. Remove the old CA from the
browser and import the new one.

## Layout

```
common/    XML, metadata and HTTPS server code used by both sides
idp/       IdP app, protocol logic (core.py), config.json, users.json, trusted/ (imported SP metadata)
sp/        SP app, config.json, trusted/ (imported IdP metadata)
scripts/   keys, users, metadata exchange, hosts file
tests/     protocol tests and live check
docs/      sample metadata (certificates only) and the sequence diagram
evidence/  messages, packet capture and page images from a real run
report/    project report
```

## Two machines

Set `listen_ip` in `idp/config.json` and `sp/config.json` to each machine's address, put those addresses in
the hosts file of both machines and of the client, copy only that side's `keys` folder to it, and open ports 80 and 443
in Windows Firewall. This variant has not been tested.

## Troubleshooting

- **"did not start" with a permission or address error**: another program uses port 443 or 80. Find it with
  `Get-NetTCPConnection -State Listen -LocalPort 443,80`.
- **"No service provider is registered" or "no identity provider is registered"**: do step 4.
- **Signature refused after new keys**: the other side still has the old certificate. Exchange metadata again.
- **"too old" or "expired"**: the clocks differ. Messages are valid for five minutes.

## Remove everything

Stop the servers, then run the first command as Administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\remove-hosts.ps1
```

```powershell
certutil -user -delstore Root "CSE722 Lab Root CA"
```

## Limits

This is a lab system. Sessions are kept in memory, private keys are not password-protected, and the SP shows the
decrypted assertion for teaching purposes (`show_decrypted_assertion` in `sp/config.json`).
