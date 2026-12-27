<div align="center">

<img src="assets/icon/coro-ldap-browser-128.png" width="96" alt="">

# LDAP Browser

**Browse, search and edit your LDAP directories and Active Directory.**<br>
A fast desktop app for Linux and Windows. One file, nothing to install.

[![Download](https://img.shields.io/github/v/release/Jhetzlen/coro-ldap-browser?label=download&color=5b5bd6)](https://github.com/Jhetzlen/coro-ldap-browser/releases/latest)
[![Build](https://github.com/Jhetzlen/coro-ldap-browser/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/Jhetzlen/coro-ldap-browser/actions/workflows/build.yml)

</div>

![A directory tree on the left, a person's entry on the right](screenshot.png)

## Download

Get the latest version from the **[releases page](https://github.com/Jhetzlen/coro-ldap-browser/releases/latest)**.

### Windows

Download `coro-ldap-browser-…-windows-x64.exe` and double-click it. You need 64-bit Windows 10 or later.

Windows may say *"Windows protected your PC"*, because the app has no paid Microsoft-recognised
certificate. Choose **More info**, then **Run anyway**. You can
[check the download](#is-my-download-genuine) first.

### Linux

Download `coro-ldap-browser-…-x86_64.AppImage`, make it executable and start it:

```sh
chmod +x coro-ldap-browser-*.AppImage
./coro-ldap-browser-*.AppImage
```

It is built for 64-bit PCs with glibc 2.28 or newer: Ubuntu 20.04, Debian 10,
RHEL 8, Fedora, Arch and later. If it complains about FUSE, add `--appimage-extract-and-run`.

## First steps

1. Click **New connection** and enter your server's address (or paste its `ldaps://` URL). **Test
   connection** checks it without saving anything.
2. Choose how to sign in. For a password, enter your full DN, such as
   `cn=admin,dc=example,dc=org`. For Active Directory you can also use NTLM with your usual
   login name. Not sure? **Detect methods** asks the server which ones it accepts.
3. Open the tree on the left, or type a name in the search box.

Press **Edit** on an entry to change its attributes: nothing is sent until you press **Save
changes**. Actions such as renaming, deleting or disabling an account ask you first.

**Signing in with Kerberos:** choose **Windows** (on Windows) or **Kerberos** (on Linux) and enter
the server's full host name, such as `dc1.corp.example.com`. Windows uses the account you are
signed in with. On Linux you need a ticket first: a domain login gives you one, or run
`kinit you@CORP.EXAMPLE.COM`.

## What you can do

| | |
|---|---|
| **Find people and groups fast.** Type part of a name, mail or phone number; results appear as you type. | ![Search results with the matching text highlighted](docs/screenshots/search.png) |
| **Edit safely.** See every pending change before sending it, and if someone else changed the entry meanwhile, your changes are put on top of theirs. | ![Editing an entry, with three pending changes](docs/screenshots/edit.png) |
| **Undo.** Every change you make is listed, with the old and new values, and can be taken back, deleted entries included. | ![The history of changes](docs/screenshots/history.png) |
| **Manage accounts.** On Active Directory, AD LDS and OpenLDAP, see who is locked out or whose password is about to expire; unlock, disable or lock accounts, reset passwords. | ![An Active Directory account and its status](docs/screenshots/ad-account.png) |
| **Run ready-made reports.** Disabled accounts, expiring passwords, empty groups and more, exportable to CSV. | ![The list of reports](docs/screenshots/reports.png) |
| **Work in light or dark**, with several servers open side by side. | ![The dark theme](docs/screenshots/browse-dark.png) |

And also:

- nested group members and memberships, and adding or removing them
- import and export (LDIF, CSV), files chosen in your desktop's own window
- comparing two servers, such as staging and production
- watching changes live as they happen
- restoring deleted Active Directory objects
- exploring the server's schema

Each one is described in **[Features in detail](docs/FEATURES.md)**.

## Works with

OpenLDAP, Active Directory, AD LDS, Samba AD, 389 Directory Server and other LDAP v3 servers.
Some features depend on what the server offers.

- **Connections:** LDAP, StartTLS, LDAPS, local socket
- **Sign-in:** password, NTLM, SCRAM-SHA-256, client certificate, anonymous, and Kerberos

## Your passwords

Passwords are saved only if you tick **Remember the password**, and then in your system's own
keyring (Credential Manager on Windows, GNOME Keyring or KWallet on Linux), never in a file.
The **History** tab keeps what is needed to undo your changes in a file only you can read, next to
your settings. **Clear history** deletes the file.

The app never reads a password or its hash from the directory. It only tells you whether one is set,
and changes it only through **Set password…**. So exports leave passwords out, and an account you
bring back after deleting it needs a new one.

The app refuses to send a password over an unencrypted connection unless you allow it.

## Is my download genuine?

Each release file is signed by the GitHub workflow that built it. With the
[GitHub CLI](https://cli.github.com), check that a file really comes from this repository:

```sh
gh attestation verify <the file> --repo Jhetzlen/coro-ldap-browser
```

`SHA256SUMS`, on the releases page, lists the checksums.

## Help and contributing

Found a bug, or missing something? [Open an issue](https://github.com/Jhetzlen/coro-ldap-browser/issues).
To build the app yourself, see **[Development](docs/DEVELOPMENT.md)**.

## License

Copyright © 2026 Julien Hetzlen. Free to use, change and share, commercially too, under the
[Boost Software License 1.0](LICENSE). The fonts, the icons and the libraries inside the downloads
keep their own licences: see the `THIRD-PARTY-NOTICES.txt` file on the releases page (Windows) or
inside the AppImage (Linux).

<a href="https://slint.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/MadeWithSlint-logo-dark.svg"><img src="docs/MadeWithSlint-logo-light.svg" height="64" alt="Made with Slint"></picture></a>
