# coro-ldap-browser

A read-only desktop browser for LDAP directories: connect, walk the DIT as a
lazily loaded tree, read an entry's attributes, and run searches. C++23 with
the [Slint](https://slint.dev) UI toolkit, on
[coro-ldap](https://github.com/Jhetzlen/coro-ldap) (`jhetz::ldap`).

- `ldap://`, `ldaps://` and `ldapi://`, optional StartTLS, simple bind or anonymous
- Tree of RDNs, children loaded on expand (one-level search asking for `hasSubordinates`)
- Attribute table: one row per value, operational attributes (`+`) behind a toggle,
  binary values as base64 (up to 96 bytes) or `<n bytes>`
- Search with base, scope and an RFC 4515 filter (at most 1000 entries)
- Status bar with the LDAP result code and diagnostic message, and a busy spinner
- Full UTF-8 in DNs, values and filters

![screenshot](screenshot.png)

Passwords are refused on a plain `ldap://` connection without StartTLS unless
"Allow password without TLS" is checked (coro-ldap's
`connection_options::allow_cleartext_passwords`).

## Layout

- `src/model.*`: value formatting, attribute rows, the DIT tree (no I/O, no UI)
- `src/session.*`: the LDAP calls, over `ldap::sync::connection`
- `src/worker.*`: the thread that runs LDAP jobs one at a time
- `src/dump.*`: `--dump`, the tree and attributes as text
- `src/main.cpp`: the Slint glue; `src/screenshot.*`: a windowless renderer for `--screenshot`
- `ui/app.slint`: the window
- `tests/`: Catch2 tests, and `run_test_server.sh` for a throwaway slapd

The Slint event loop owns the main thread. LDAP work runs on one worker
thread, and results come back with `slint::invoke_from_event_loop`.

## Build

Needs GCC 16+, CMake 3.25+, Ninja, and ICU and OpenSSL (for coro-ldap). An
installed Slint C++ 1.19+ is used if CMake finds it (`-DCMAKE_PREFIX_PATH=<slint prefix>`);
otherwise Slint v1.19.1 is fetched and built from source, which needs Rust and
cargo (1.95+) and takes several minutes the first time (`CARGO_BUILD_JOBS=6`
limits its parallelism).

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j6
```

coro-ldap comes from `../coro-ldap` if that checkout exists
(`-DCORO_LDAP_SOURCE_DIR=...` to change it), else from GitHub (tag v0.1.0).
`-DBROWSER_BUILD_GUI=OFF` builds only the model layer and its tests, without Slint.

## Run

```sh
build/coro-ldap-browser                                       # empty form
build/coro-ldap-browser ldap://localhost:3389 -D cn=admin,dc=example,dc=org -w secret --allow-cleartext --connect
build/coro-ldap-browser ldap://localhost:3389 --dump          # print the tree and attributes, no window
```

Options: `-D binddn`, `-w password`, `-b base`, `-Z` (StartTLS),
`--allow-cleartext`, `--insecure` (accept any certificate), `--connect`,
`--dump`, `--screenshot file.ppm [--select dn]` (render offscreen after
connecting, searching and expanding the tree).

## Test server

`tests/run_test_server.sh` starts Debian's slapd in Docker on
`ldap://127.0.0.1:3389` (bind `cn=admin,dc=example,dc=org` / `secret`) with
the entries of `tests/slapd/fixture.ldif`, some non-ASCII and some binary,
runs the command given and removes the container:

```sh
tests/run_test_server.sh ctest --test-dir build --output-on-failure
tests/run_test_server.sh build/coro-ldap-browser ldap://127.0.0.1:3389 --dump
tests/run_test_server.sh       # just the server, until Ctrl-C
```

Without the server, the session tests are skipped.
