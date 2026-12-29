# Development

C++23, [Slint](https://slint.dev) for the UI,
[coro-ldap](https://github.com/Jhetzlen/coro-ldap) (`jhetz::ldap`) for the protocol.
How releases are made: [RELEASING.md](RELEASING.md).

## Build

Needs GCC 16+, CMake 3.25+, Ninja, ICU (also used directly for case folding) and OpenSSL, and
libsecret (`pkg-config libsecret-1`) on Linux. An installed Slint C++ 1.19+ is
used if CMake finds it (`-DCMAKE_PREFIX_PATH=<slint prefix>`); otherwise Slint
v1.19.1 is fetched and built from source, which needs Rust and cargo (1.95+)
and takes several minutes the first time (`CARGO_BUILD_JOBS=6` limits it).

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j6
```

coro-ldap 0.5 is an external library: an installed copy when `find_package(jhetz_ldap 0.5)`
finds one (`-DCMAKE_PREFIX_PATH=...`), else the v0.5.0 release fetched from GitHub. To build
against a local checkout instead, use FetchContent's override:
`-DFETCHCONTENT_SOURCE_DIR_CORO_LDAP=/path/to/coro-ldap`.
`-DBROWSER_BUILD_GUI=OFF` builds only the model layer and its tests, without Slint.

### Packaging on Linux

Needs only [pixi](https://pixi.sh) (and Docker for `--test`):

```sh
scripts/package-linux.sh          # build/dist/coro-ldap-browser-<version>-x86_64.AppImage
scripts/package-linux.sh --test   # the same, after the tests against a throwaway slapd
scripts/test-appimage.sh build/dist/*.AppImage   # starts it on several distributions, in Docker
```

GCC 16, Rust, ICU, OpenSSL and libsecret come from conda-forge at the versions in
`packaging/linux/pixi.lock`, with a glibc 2.28 sysroot, so the AppImage runs on
distributions much older than the ones that ship GCC 16. The script fails if anything asks
for a newer glibc. It bundles every library but glibc, fontconfig, freetype, expat, zlib and
the windowing and graphics ones; `packaging/linux/AppRun` finds the system's CA certificates.

Kerberos: `AppRun` uses the system's `libgssapi_krb5` when it is there and loads, since it knows
the system's ticket caches and plugins, and a bundled one otherwise. `test-appimage.sh` signs in
with a ticket on each distribution and checks which one was used.

### Packaging on Windows

Needs Visual Studio 2022 with the C++ tools (its bundled vcpkg, CMake and Ninja),
Rust (rustup, `stable-x86_64-pc-windows-msvc`) and Python. From any PowerShell:

```powershell
pwsh -File scripts/package-windows.ps1 -Flavor dlls     # exe + DLLs + VC++ runtime DLLs
pwsh -File scripts/package-windows.ps1 -Flavor static   # one self-contained exe
```

Each run makes a Release build in `build/pkg-<flavor>` (ICU and OpenSSL from vcpkg,
`packaging/windows/vcpkg.json`, installed in `build/vcpkg_installed/<triplet>`; coro-ldap and
Slint at the versions pinned above) and writes `build/dist/coro-ldap-browser-<version>-win64-<flavor>/`
and its `.zip`.

- `dlls`: the executable, every DLL it imports (Slint, coro-ldap, Capy, Corosio, ICU,
  OpenSSL and its legacy provider) and the VC++ runtime DLLs they need, copied from
  Visual Studio's redist folder: runs without the VC++ Redistributable installed.
- `static`: `/MT` throughout (`CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`, Rust with
  `+crt-static`), vcpkg's `x64-windows-static` ICU (its data inside the exe) and
  OpenSSL, Slint as a static library. It imports only Windows system DLLs; the
  `dumpbin /dependents` output is saved next to the package.

The script checks every import with `dumpbin`, refuses Debug builds and Debug runtimes,
and starts the packaged exe once headless (`--screenshot`). `-Test` also builds the
tests and runs ctest first; `-CoroLdapSourceDir <path>` builds a local coro-ldap
(`FETCHCONTENT_SOURCE_DIR_CORO_LDAP`) instead of fetching v0.5.0; `-SkipSmokeTest`,
`-Clean`, `-VsInstallDir` and `-BuildDir` adjust the rest.

#### Code signing

Without `-Sign` the executables are not signed. With it, the script Authenticode-signs the
packaged `coro-ldap-browser.exe` (both flavours) and, in the `dlls` flavour, our own DLLs
(`jhetz_ldap*`, `boost_capy*`, `boost_corosio*`; third-party DLLs are left alone, and a DLL
that already has a valid signature is skipped). It uses `signtool.exe` from the Windows SDK
(installed with Visual Studio's C++ workload), a SHA-256 file digest and an RFC 3161
timestamp, signs before the smoke test and the zip, and fails the package unless
`signtool verify /pa` accepts every signed file.

```powershell
# a certificate in Cert:\CurrentUser\My or Cert:\LocalMachine\My (also hardware tokens / EV)
pwsh -File scripts/package-windows.ps1 -Flavor dlls -Sign -CertThumbprint <sha1-thumbprint>

# a .pfx file: the password is read from this variable only, never a parameter, never printed
$env:CORO_LDAP_BROWSER_PFX_PASSWORD = '...'
pwsh -File scripts/package-windows.ps1 -Flavor static -Sign -PfxPath C:\keys\codesign.pfx
```

`-TimestampUrl` replaces the default `http://timestamp.digicert.com` (any RFC 3161 server;
needs network access). `-AllowUntrustedRoot` is for testing with a self-signed certificate
(`New-SelfSignedCertificate -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My`):
it only checks each file carries an intact, timestamped signature by that certificate whose
chain fails on nothing but the untrusted root. Never ship such a build.

Certificates that work: a code-signing certificate (EKU "Code Signing") from a public CA,
either **OV** (organisation validated) or **EV** (extended validation, on a hardware token
or cloud HSM), or **Azure Trusted Signing** (Microsoft's managed service; sign with its
signtool dlib instead of this script's certificate options). EV and Azure Trusted Signing
build SmartScreen reputation fastest; an OV-signed build starts with little reputation that
grows with downloads. A self-signed certificate is trusted by nobody else.

Signing helps but does not guarantee that Bitdefender or another antivirus will not flag
or block a new build: heuristics and reputation still apply to every new binary. In a
managed Bitdefender GravityZone environment the reliable path is to submit the file to
Bitdefender as a false positive and/or have the administrator allow-list it, preferably
by its signing certificate (so later builds signed with the same certificate are allowed
too) rather than by file hash or folder.

## Command line

```sh
build/coro-ldap-browser                                   # the connect form
build/coro-ldap-browser ldap://localhost:3389 -D cn=admin,dc=example,dc=org -w secret --allow-cleartext --connect
build/coro-ldap-browser ldaps://localhost:3390 --ca ca.pem -Y EXTERNAL --cert client.pem --key client.key --connect
build/coro-ldap-browser ldap://localhost:3389 --dump      # the tree and attributes as text, no window
```

Options: `URL`, `-D binddn`, `-w password`, `-Y EXTERNAL|SCRAM-SHA-256|GSSAPI`,
`-U user`, `-b base`, `-Z` (StartTLS), `--allow-cleartext`, `--insecure`,
`--ca file`, `--cert file`, `--key file`, `--name tab`, `--profiles file`,
`--connect`, `--dump`, `--dark`, and `--screenshot file.ppm [--scene
welcome|connect|browse|disconnect|home|search|search-tree|edit|add-attribute|attribute-added|new-entry|delete|add-to-group[-done]|remove-member[-done]|groups|follow-link|ad-account|ad-password|ad-rights|palette|results-table|reports|report] [--select dn] [--search text]` (renders offscreen;
`palette`: --select and its parent bookmarked, then Ctrl+K with --search typed;
`ad-account`, `ad-password` and `ad-rights` show a made-up Active Directory user, without a server,
`ad-rights` with a helpdesk's rights on it: attributes locked in edit mode, the rights popover open;
`results-table` the search for --search as a table; `report` runs the report whose title has --search;
`tests/run_test_server.sh tests/screenshots.sh` makes `docs/screenshots/`).

## Tests

`tests/run_test_server.sh` starts Debian's slapd in Docker with a throwaway
CA and Kerberos KDC (a ticket for `jdoe@EXAMPLE.ORG`, in the `KRB5CCNAME` it exports): `ldap://localhost:3389` (StartTLS too), `ldaps://localhost:3390`, and an
`ldapi://` socket under `build/`, with the syncprov overlay and cn=Monitor (readable by the rootdn) when the image has back_monitor. Bind `cn=admin,dc=example,dc=org` / `secret`,
or SCRAM-SHA-256 as `jdoe` / `jdoe-secret`; the entries are in
`tests/slapd/fixture.ldif`, some non-ASCII, some binary, plus a generated
`ou=large,dc=example,dc=org` of `BROWSER_TEST_LARGE` entries (2500 by default,
`BROWSER_TEST_LARGE=50000` to try the tree with many children, 0 for none) and the
sssvlv overlay (sort and VLV) when the image has it. It runs the command
given and removes the container:

```sh
tests/run_test_server.sh ctest --test-dir build --output-on-failure
tests/run_test_server.sh       # just the server, until Ctrl-C
```

CI also runs these on every pull request, with the toolchain of the Linux package
(needs [pixi](https://pixi.sh)); any finding fails the build:

```sh
scripts/check-code.sh tidy      # clang-tidy, with the checks in .clang-tidy
scripts/check-code.sh address   # the tests under the address and undefined-behaviour sanitizers
scripts/check-code.sh thread    # the tests under the thread sanitizer
```

Without the server, the session and window tests are skipped. `window_tests` plays the window
and its dialogs without a display, on Slint's software renderer.
`BROWSER_TEST_SECRET_SERVICE=1` adds a test that writes and erases one item in
the real keyring.

## Layout

- `src/model.*`: value formatting, attribute rows, the DIT tree (no I/O, no UI)
- `src/directory_schema.*`, `src/edit.*`: schema rules, pending edits and the modify they make, templates
- `src/file_dialog*`: the desktop's file window (XDG portal over D-Bus, `IFileDialog`);
  `src/app_files.cpp`: *Browse…* and the question before replacing a file
- `src/ldif.*`: LDIF read and written (content and change records), CSV export
- `src/values.*`: what a value means: DN links, times, certificates, AD decoders
- `src/rights.*`: effective rights parsed (AD's constructed attributes, Get Effective Rights) and checked against the schema's MUST/MAY; `src/session_rights.cpp`: their read; `src/app_rights.cpp`, `ui/rights.slint`: the indicator, its popover, edit mode's locks
- `src/ad_account.*`: AD account state from its attributes, the modifications of the account actions, AD's errors in words; `src/session_account.cpp`: their reads, and password resets and changes through `ldap::ad`
- `src/ranged.*`: AD's ranged attributes (`member;range=0-1499`) found in an entry and merged once read to the end (`session::complete_ranges`)
- `src/groups.*`: nested members and memberships, cycle-safe; `src/session_groups.cpp`: their lookups
- `src/membership.*`: membership changes: the attribute and value per group class, the modify per group, notes and result; `src/session_membership.cpp`: the pickers' search, the reads and modifies
- `src/search.*`: the quick search: schema-based attribute choice, filter, match highlight; the RFC 4512 description parser
- `src/tree_filter.*`: the tree filtered to the search results and their ancestors; `src/app_filter.cpp`: its glue
- `src/nav.*`: back and forward (the history of a tab, capped), bookmarks, the palette's matching and ranking; `src/app_nav.cpp` and `ui/nav.slint`: their glue and UI
- `src/saved_search.*`: saved searches and the table's columns in profiles.conf; `src/results_table.*`: the results table's cells, locale-aware sort, column choices and export; `src/reports.*`: the reports' filters (bit filters, FILETIME and GeneralizedTime math) and the checks on what they return; `src/session_reports.cpp`: the ppolicy reads; `src/app_table.cpp`, `src/app_reports.cpp`: their glue
- `src/recycle_bin.*`: AD's deleted objects (unmangled names, Deleted Objects container, Recycle Bin check, the undelete request); `src/session_recycle.cpp`: their reads and the undelete; `src/app_recycle.cpp` and `ui/recycle_bin.slint`: the Deleted page
- `src/compare.*`: entries keyed by relative DN, values by equality rule, attribute and subtree diffs
- `src/schema_catalog.*`: the schema browser's model; `src/server_info.*`: root DSE and cn=Monitor, OID names, the server's kind (`detect_server`); `src/session_info.cpp`: their reads
- `src/connect_params.*`: transport, authentication and TLS choices, validation
- `src/live.*`: the live feed's model: entry cache and diffs, syncrepl and DirSync trackers, filter, JSON
- `src/live_feed.*`: the live feed's coroutine and connection, reconnecting with backoff
- `src/session.*`: the LDAP calls, coroutines over `ldap::client` (a pool of one connection), friendly errors
- `src/runtime.*`: the one io_context and I/O thread every session and live feed runs on
- `src/profiles.*`, `src/secret_store*`: saved connections and the keyring
- `src/worker.*`: a thread that runs jobs one at a time (the keyring's)
- `src/app.*`: the UI glue: the tabs, one per connection, their tree and the entry selected; `src/app_detail.hpp`: a tab's state and how its jobs run. Each page, panel and dialog is a class of its own on `src/app_page.hpp`, with its state and callbacks, reached through the app (`app_.editor()`): `src/app_connect.*` (the connect form, saved connections, the sidebar), `src/app_reconnect.*` (TLS upgrade, reconnecting), `src/app_edit.*` (editing and its dialogs), `src/app_photo.*`, `src/app_membership.*`, `src/app_bulk.*`, `src/app_account.*`, `src/app_rights.*`, `src/app_nav.*` (history, bookmarks, palette), `src/app_table.*` (results, saved searches), `src/app_filter.*`, `src/app_reports.*`, `src/app_live.*`, `src/app_io.*` (LDIF and CSV), `src/app_files.*` (Browse…), `src/app_info.*` (the schema and server pages), `src/app_compare.*`, `src/app_history.*`, `src/app_recycle.*`; `src/main.cpp`: options
- `src/dump.*`: `--dump`; `src/screenshot.*`: offscreen rendering and the scenes for `--screenshot`; `src/app_demo.cpp`: the made-up AD data some scenes show
- `ui/app.slint`: the window and the sidebar; `ui/connect.slint`: the welcome page and the connect form; `ui/header.slint`: the browse page's header and search row; `ui/browse.slint`: the navigator and the entry card; `ui/state.slint`: what C++ reads and writes; `ui/editing.slint`: edit mode; `ui/dialogs.slint`: the dialogs; `ui/live.slint`: the Live tab; `ui/server.slint`: the schema and server pages; `ui/compare.slint`: the compare page; `ui/membership.slint`: the membership picker and dialog; `ui/account.slint`: AD account chips, actions and password dialog (glue in `src/app_account.cpp`); `ui/results_table.slint`, `ui/saved_searches.slint`, `ui/reports.slint`: the results table and column picker, the saved searches, the Reports page; `ui/theme.slint`: colour, spacing and type tokens, icons;
  `ui/widgets.slint`: buttons, fields, segmented control, avatar, banner...
- `ui/icons/` (Lucide, ISC) and `ui/fonts/` (Inter and JetBrains Mono, SIL OFL 1.1),
  each with its licence file
- `tests/`: Catch2 tests (`server_support.hpp` and `entries.hpp`: what they share; `window_tests.cpp`: a program of its own, with the window), and `run_test_server.sh` for a throwaway slapd; `fake_ranged_ad.py`, a fake Active Directory with a group of 3200 members for `ranged_server_tests.cpp` (`python tests/fake_ranged_ad.py 3899`, then `BROWSER_TEST_RANGED_HOST=127.0.0.1 BROWSER_TEST_RANGED_PORT=3899 browser_tests "[ranged-server]"`)

The Slint event loop owns the main thread. Every LDAP call of every tab is a
coroutine on coro-ldap's async client, all on one io_context run by one I/O
thread (`src/runtime.*`), however many tabs are open; one more thread talks
to the keyring. Results come back with `slint::invoke_from_event_loop`. A
tab's jobs run one at a time, in order, on its own connection pool; closing a
tab cancels them (its stop token) and its session ends on the I/O thread,
without the UI waiting. A running live feed is a coroutine there too, with a
connection of its own; stopping cancels its search or wait.
