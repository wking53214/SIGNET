# Keeping a signet key in a PKCS#11 device

Status: built 2026-12-14, tested against SoftHSM only. SoftHSM is software that imitates a device. What the tests
show is that signet's code path works for a key that lives in a device. They show nothing about any real hardware, and
the scorecard's key custody score is not raised until a real device has run the same tests.

## What it gives, and what it does not

**Gives.** The signing key is made inside the device, marked not extractable and sensitive. signet's key directory then
holds a pointer file with no secret in it. Someone who copies the directory, or reads signet's memory, does not get the
key. (They get the pointer, and the PIN only if it was left where they can read it.)

**Does not give.**
- Anyone who takes over signet's account while it runs can still ask the device to sign, because signet holds the
  logged-in session. They cannot take the key away, but they can use it until the session ends or the device is
  pulled. The existing controls (who may ask, approval rules, rate limits, the log) are what limit that.
- The attributes signet checks (not extractable, sensitive) are what the device reports. A real module is trusted to
  report them honestly.
- Only Ed25519 keys work. A device that cannot make or sign with Ed25519 over PKCS#11 cannot be used. Check yours first.
- It covers keys held on a token. A TPM or a cloud key service is not covered.

## Setting it up

1. Install the extra: `pip install 'signet[hsm]'`, and the device's PKCS#11 library.
2. Put the token's user PIN where only root can read it, for example `/etc/signet/hsm.env`, mode 0600, owned by root:
   `SIGNET_HSM_PIN=...`. In the service unit use `EnvironmentFile=/etc/signet/hsm.env` (systemd reads it as root, then
   drops to `User=signet`). Do not put the PIN in the unit file, the config, or a command line.
3. As the signet account, with that variable set, make the key in the device:
   `signet keygen --keys-dir /var/lib/signet/keys --hsm-module /usr/lib/.../libvendor-pkcs11.so --hsm-token TOKEN_LABEL KEY_ID`
   It prints the public key and writes `KEY_ID.key`, a pointer. `--hsm-object` sets the key's label on the token (the
   default is the key id) and `--hsm-pin-env` names a different variable. It refuses an existing key id and an existing
   label, and removes the pointer again if the device refuses.
4. Use `KEY_ID` in the config as for any key. `signet registry`, `checkpoint` and `serve` need no other change.

## What signet checks every time it loads a device key

The library path is absolute, a regular file, owned by root or by signet's account, and writable by no one else (a
library runs its code in signet). The token opens with the PIN from the environment. Exactly one private and one public
key carry the label, both Ed25519. The device reports the private key as not extractable and sensitive. A test
signature made at start verifies against the public key the device reports. Any failure stops signet at start, naming
the reason and never the PIN.

## When the device stops working

signet holds one logged-in session per token. If the device is removed or fails while signet runs, a request for a
purpose keyed in it gets an `internal` refusal. No signature is made and nothing is logged as signed. Purposes keyed
by files keep being served. Restart signet after the device is back. (Tested: `tests/test_hsm_server.py`.)

## Not tried

- **A real device.** Any difference between SoftHSM and a vendor module (curve naming, attribute reporting, session
  limits, PIN policies, lockouts after wrong PINs) is untested. Wrong-PIN restarts under `Restart=on-failure` could
  lock a real token; `RestartPreventExitStatus=2` already stops the restart loop on a refused key.
- **The shipped systemd unit.** `PrivateDevices=yes` hides a USB device, `RestrictAddressFamilies=AF_UNIX` blocks a
  network HSM, and `MemoryDenyWriteExecute=yes` can break a vendor library. Loosen only what your device needs.
- **Keys other than the purpose keys.** The root key, log key and freshness key load through the same code, so they can
  be device keys too, but the tests exercise a purpose key and the registry's public key listing only.
- **Making device keys a requirement.** The production profile does not yet require them.
