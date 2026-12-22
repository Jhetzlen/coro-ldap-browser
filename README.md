# coro-ldap-browser

A desktop browser and editor for LDAP directories, several at once: each open
connection has its own tree, search and entry view. C++23 with the
[Slint](https://slint.dev) UI toolkit, on
[coro-ldap](https://github.com/Jhetzlen/coro-ldap) (`jhetz::ldap`).

![screenshot](screenshot.png)

| | |
|---|---|
| ![welcome](docs/screenshots/welcome.png) | ![connect](docs/screenshots/connect.png) |
| ![search](docs/screenshots/search.png) | ![dark](docs/screenshots/browse-dark.png) |
| ![results table](docs/screenshots/results-table.png) | ![reports](docs/screenshots/reports.png) |
| ![AD report](docs/screenshots/report-ad.png) | ![ppolicy report](docs/screenshots/report-ppolicy.png) |
| ![Ctrl+K palette and bookmarks](docs/screenshots/palette.png) | |

- **Look**: a sidebar of open and saved connections with status dots, a header
  with the server, identity and a TLS badge, a resizable tree | entry split,
  entry cards with photo or initials, attributes grouped into sections. Light
  and dark themes (following the system, toggle in the sidebar), Inter and
  JetBrains Mono bundled, Lucide icons.
- **Connections**: `ldap://`, `ldap://` + StartTLS, `ldaps://`, `ldapi://` (Unix socket);
  anonymous, simple bind, SASL EXTERNAL (TLS client certificate or socket peer
  credentials), SASL SCRAM-SHA-256, and SASL GSSAPI when coro-ldap is built with
  `JHETZ_LDAP_WITH_GSSAPI`. TLS: verify or not, CA file, client certificate and key.
  The form shows only the fields that apply and checks them inline; a password on
  plain `ldap://` needs the explicit "Allow cleartext password" opt-in.
- **Saved connections** in `~/.config/coro-ldap-browser/profiles.conf` (no password).
  "Remember the password" puts it in the system keyring (Secret Service on Linux,
  Credential Manager on Windows); without one, it is not saved anywhere.
- **Connections side by side**: each has its own session; all of them share one
  I/O thread, where their calls are coroutines, so a slow server never holds up
  another one or the window. Closing one (its × in the sidebar) disconnects it;
  the header's Disconnect then shows the connect form with its settings, to change
  them or connect again, while the others stay open. The sidebar's title goes back to
  the saved connections.
- **Tree**: loaded on expand, a spinner per loading node, arrow keys
  (↑↓ move, → expand, ← collapse or go to the parent, Enter toggles), Refresh (F5).
  Large containers come 1000 children at a time with a "Show more · 1000 of 50000 loaded"
  row (↓ at the end loads the next page too): sorted by the server on the naming
  attribute (RFC 2891) and windowed with Virtual List View when it offers them,
  else Simple Paged Results (RFC 2696). Only rows that changed are sent to the list,
  so 50 000 children scroll and update smoothly.
- **Search as you type** (after 300 ms, from two letters): every word must appear in some
  text attribute with a substring rule, taken from the server's schema (subschema
  subentry; a fixed list if it cannot be read), or `(anr=…)` on Active Directory.
  "Contains" or "Starts with"; text starting with `(` is a raw RFC 4515 filter.
  The base is the tree node selected (a removable "in: ou=people" chip), the scope
  a segmented control; a new query abandons the one in flight (AbandonRequest).
  200 entries a page and 10 s ("Showing the first N results — refine your search"),
  "Load more results" for the next page (Simple Paged Results).
  Results show the attribute that matched and the value with the match highlighted
  (ICU case folding); ↑↓ move, Enter or a click opens, double-click shows it in the tree.
  **Filter tree** (a toggle by the search box, on by default): while a search is shown,
  the Directory tab holds only the results, highlighted, and the path from their root
  down to each, expanded; "Load more results" adds the next page there too. It is built
  from the result DNs: no container is listed, however large (paged or VLV), and only the
  ancestors the loaded tree does not know are read, one base-object read each, for their
  icon. The usual keys and clicks work in it (a click opens the entry); clearing the
  search or turning the toggle off brings the full tree back as it was, expansion and
  selection included.
- **Getting around**: each tab keeps the entries it showed: back and forward with
  Alt+Left / Alt+Right, the mouse's back and forward buttons or the two arrows in the
  header (the last 100; opening an entry from the middle drops what was ahead). Pending
  edits ask first, as for any other entry. **Bookmarks**: the star by an entry's DN pins
  it; a saved connection keeps its bookmarks in `profiles.conf` (a `bookmark=` line each),
  an unsaved one until its tab closes. They are listed under the header's bookmark button
  and in the sidebar, under the connections; a click opens the entry and shows it in the
  tree. **Ctrl+K**: type a name or paste a DN; suggestions from the bookmarks, the
  entries visited and every node of the tree loaded so far, best first (the name whole,
  at its start, at a word's start, anywhere, then the DN; bookmarks and recent entries
  win ties; Unicode case folding). A full DN nothing has loaded is offered as is. ↑↓ and
  Enter open it, read even when the tree has not loaded it, and show it in the tree.
- **Saved searches** (a saved connection's, in profiles.conf): "Save search" under the search
  box names the search shown (its text, Contains / Starts with, base and scope); the saved ones
  are chips there, a click runs one, right-click renames or deletes it.
- **Results table** ("List | Table" above the results): a Name column and attribute columns
  picked with "Columns" (the attributes of the results and of the entry open first, then the
  schema's, or any name typed), × on a header removes one; a click on a header sorts (text by
  the locale's collation with ICU, integers and GeneralizedTimes by value, empty cells last),
  again for descending, a third time for the server's order. Values read as in the entry view
  (dates, FILETIMEs, flags). The columns and the view are kept per saved connection; the
  columns are asked for with the search, a new one reads the results again. A page of more
  results only inserts its rows. Export of the search results in table view writes those
  columns, in that order (CSV), or an LDIF of those attributes.
- **Reports** (header, "Reports"): ready-made searches for the server's kind, shown in the
  results table and exported from there. Active Directory: disabled accounts, locked out
  (msDS-User-Account-Control-Computed), never logged on, not logged on for N days
  (lastLogonTimestamp as a FILETIME), passwords expired or expiring within N days
  (msDS-UserPasswordExpiryTimeComputed, so fine-grained policies count), password never
  expires, empty groups, adminCount=1; the flags with LDAP_MATCHING_RULE_BIT_AND. OpenLDAP and
  others: ppolicy locked accounts (pwdAccountLockedTime), passwords expired or expiring within
  N days (pwdChangedTime plus the pwdMaxAge of the entry's pwdPolicySubentry or the default
  policy, when the pwdPolicy entries can be read), empty groups (groupOfNames,
  groupOfUniqueNames, posixGroup); the ppolicy ones only when the schema has its attributes.
- **Entry**: name, DN and objectClass chips; attributes in Identity, Contact,
  Membership, Security and Other sections, operational ones (`+`) in a collapsed
  section; a name filter; long values cut to one line with the full text on click;
  binary values as `image/jpeg · 3098 bytes` with base64 on demand; copy on hover.
  Values read for what they are, the raw one still in the value panel: DN values
  (by schema syntax, else member, manager, seeAlso…) are links that open the entry;
  GeneralizedTime as "2 days ago · 24/11/2026 11:00:00 UTC+1" (local time in the locale's format, ICU; the UTC time in the value panel); userCertificate and
  cACertificate decoded with OpenSSL (subject, issuer, validity, serial, SHA-256
  fingerprint, key); on Active Directory objectSid, objectGUID, FILETIMEs
  (lastLogon, pwdLastSet, accountExpires… with "Never" and "Must change at next
  logon"), intervals (maxPwdAge) and userAccountControl / groupType flags by name.
  An attribute with many values shows their count under its name. On Active Directory,
  an attribute past MaxValRange (1500 values: `member;range=0-1499`) is read to the end
  (ranged retrieval, coro-ldap's `ldap::ad::read_all_values`) wherever an entry is read:
  the entry, the Members view, membership changes, LDIF export and compare.
- **Groups** (the entry's "Member of" or, for a group, "Members" view): a group's members
  with display names and nested groups expanded below them (member, uniqueMember,
  memberUid by uid), or every group an entry is in, directly or through other groups
  ("via …"): by memberOf where the server keeps it, else member / uniqueMember /
  memberUid searches, on Active Directory LDAP_MATCHING_RULE_IN_CHAIN. Cycles stop
  ("listed above"); depth, rows and reads are capped, with a note (naming a large group's
  full count of direct members). A click opens the entry.
- **Editing**, off until "Edit" is pressed in the header (an accent bar and an
  "Editing" badge show it): change, add and remove values in place, add the attributes
  the entry's object classes allow (schema MUST/MAY through SUP chains, auxiliary
  classes and DIT content rules, as Active Directory publishes them; without a schema,
  AD's allowedAttributes) from a picker filtered as you type, each with its syntax (Enter
  adds the first match), with SINGLE-VALUE, required attributes and the naming value enforced and
  each attribute's syntax as a hint. Changes collect as a diff (+ / − / ~) and "Apply"
  sends one modify request asserting the entry's entryCSN (or modifyTimestamp) as read:
  if someone else changed it, the edits stay and "Reload" lets you apply them again.
  Leaving an entry with changes not applied (another entry anywhere, Refresh, Done,
  a rename, move, delete or new entry, closing the tab, quitting) asks first:
  Apply, Discard or Cancel.
  Binary values (jpegPhoto, certificates) from a file, with a preview.
- **Your rights** on the entry, in its header ("Read only", "Can edit 12 attributes ·
  create children · delete"; a click lists the writable attributes, the child classes
  you can create and whether delete, rename / move, permissions and ownership are allowed).
  On Active Directory from allowedAttributesEffective, allowedChildClassesEffective and
  sDRightsEffective (asked for by name); elsewhere with the Get Effective Rights control
  (1.3.6.1.4.1.42.2.27.9.5.2, authzId `dn:` + the bind DN or the Who am I? answer, not
  critical) when the root DSE lists it: entryLevelRights and attributeLevelRights for the
  entry's attributes and those its classes allow (389-DS). Edit mode then locks what you
  can't write ("You can't change this attribute"), "Add attribute" offers only writable
  ones (without a schema read, the writable ones themselves), New entry offers only
  the allowed child classes, and Delete, Rename and Move are disabled with the reason when
  refused. Without either source: "Rights unknown", and editing works as before.
- **Group membership**, in edit mode, from the Members / Member of view: "Add to group…" on
  any entry and "Add members…" on a group open a picker that searches as you type (groups
  only, or any entry), several at once; × on a direct row removes that membership ("via"
  and nested rows belong to the group in between). Each change is shown before it is sent,
  one modify per group: member (groupOfNames, Active Directory's group), uniqueMember
  (the stored value, `#'…'B` included) or memberUid by the entry's uid (posixGroup).
  Already a member, no longer one, no uid, an Active Directory primary group
  (primaryGroupID, not member) are noted and skipped; removing a groupOfNames' last member
  warns first. Then a line per group (done, note, or why it failed: access rights, the
  required member...) and both views read again. Changing a group's members asks first
  about its pending edits.
- **Export** (header, or right-click a tree node): the entry, the entry and everything
  below it (parents first, every page) or the search results, as LDIF (RFC 2849:
  base64 for binary and any non-ASCII value, lines folded at 76 columns) or CSV
  (UTF-8, a column per attribute, several values on separate lines of a cell).
- **Import** an LDIF file: content records (added) and change records (add, modify
  with add / delete / replace / increment, delete, modrdn), `attr:< file://` values;
  a preview of every record and of those left out (line and why), a dry run that
  checks each record against the server and the file's earlier records without
  writing, then Apply with a result per record, stopping at the first error or not.
- **Set password…** with the Password Modify operation (RFC 3062), typed or generated
  by the server, when the root DSE lists it (supportedExtension 1.3.6.1.4.1.4203.1.11.1);
  otherwise the action is disabled with the reason ("This server doesn't offer the
  Password Modify operation"): userPassword is never written through a modify. On Active
  Directory, Samba AD and AD LDS (supportedCapabilities 1.2.840.113556.1.4.800 or 1.4.1851),
  through unicodePwd instead (below), and only on user and computer accounts (objectClass
  user); on other entries the action is disabled ("Active Directory sets passwords only on
  user and computer accounts"), never sent as Password Modify.
- **Active Directory accounts** (users, and computers where it applies): the state as
  chips in the entry header: Enabled / Disabled, Locked out (until when, from
  msDS-User-Account-Control-Computed, else lockoutTime and the domain's lockoutDuration),
  Account expired, Password expired / expires in 12 days · date / never expires
  (msDS-UserPasswordExpiryTimeComputed, else pwdLastSet + the domain's maxPwdAge, and
  DONT_EXPIRE_PASSWD), Must change password at next logon (pwdLastSet = 0). In edit
  mode: Unlock (lockoutTime 0), Enable / Disable (ACCOUNTDISABLE toggled, asserting the
  userAccountControl read), "User must change password at next logon" (pwdLastSet 0 / -1).
  Set password… either resets (coro-ldap's `ldap::ad::reset_password`: unicodePwd
  replaced; typed twice, or generated, shown once with copy; optionally "must change at
  next logon") or changes the account's own password without any reset right
  (`ldap::ad::change_password`: the old value deleted and the new one added in one
  request; offered first when the entry is the connection's identity). Both need an
  encrypted connection (LDAPS, StartTLS or a SASL confidentiality layer): the dialog says
  so before sending, and the library refuses too. After an own change the open connection
  binds with the new password, and a saved connection that remembers it is updated on
  request. AD's refusals in words: which right or policy the action needed (reset right,
  "User cannot change password", lockoutTime, userAccountControl, pwdLastSet; a password
  the policy refuses when enabling), else `ldap::ad::explain` for its Win32 codes (password
  policy 0000052D, wrong current password 00000056, locked out 00000775), not encrypted;
  the entry is read again afterwards. Any other error on Active Directory with one of
  those codes is worded the same way.
- **New entry…** (header, or right-click a tree node): Person, Group or Organizational
  unit templates, or any structural class plus auxiliaries; required attributes first,
  optional ones on demand, the DN built live under the parent.
- **Rename…, Move to…** (ModifyDN) and **Delete…**: an entry with entries below it asks
  a second time ("Delete N entries"), then deletes the deepest first with a progress bar
  and stops at the first error, saying how far it got.
- **Live** (third tab of the navigator, hidden when the server offers neither of these, as AD LDS): follows a base, scope and filter on a connection
  of its own, with the tab's credentials: RFC 4533 syncrepl refreshAndPersist (OpenLDAP's
  syncprov), or on Active Directory DirSync polls woken by change notifications (with a
  clear message when the account lacks "Replicating Directory Changes"). A timeline of
  adds, modifications (each attribute's values before → after, from a cache of the
  entries), renames and deletes, with counters that filter by type, a text filter, pause,
  click to open the entry (followed through later renames; once deleted, its last copy, read only, with LDIF export and, in edit mode, Restore… that re-adds it and, on request, the group memberships dropped with it), double-click to show it in the tree, and export as JSON to a
  typed path. The tree follows adds, deletes and renames with a brief highlight. Stopping
  keeps the cookie: Start again catches up on what changed meanwhile. A lost connection
  is retried after 1, 2, 4… up to 60 s; a refresh-required restarts the sync.
- **Deleted** (header, Active Directory): the deleted objects under each domain's
  Deleted Objects container (wellKnownObjects), read with the Show Deleted control: name
  (the RDN before AD's ` ADEL:<guid>` mangling, or msDS-LastKnownRDN), class, last known
  parent and deletion date (whenChanged), filtered by text; whether the Recycle Bin
  optional feature is on (msDS-EnabledFeature on CN=Partitions) says if attributes,
  memberships and password come back. Restore… undeletes one (MS-ADTS 3.1.1.5.3.7.2: a
  modify removing isDeleted and replacing distinguishedName; needs the
  Reanimate-Tombstones right) to its last known parent or another one, and re-adds the
  group memberships the live feed saw it lose, when it saw the delete.
- **Schema** (header, "Schema"): object classes, attribute types, matching rules and
  syntaxes from the subschema subentry, filtered by name, OID or description. A class
  shows its superclasses, its MUST and MAY attributes through the SUP chain (with the
  class each comes from) and its subclasses; an attribute type its supertypes, syntax and
  equality / ordering / substring rules (inherited too), use, and the classes that
  require or allow it; a rule or syntax the attributes using it. Every name is a link.
- **Server** (header, "Server"): vendor and version, naming contexts, LDAP versions,
  SASL mechanisms, supported controls, extended operations and features by name
  (the OID beside), Active Directory capabilities, the root DSE's other attributes,
  and OpenLDAP's cn=Monitor counters when the identity can read them. Without a
  vendorName, the vendor is the kind the root DSE tells (`detect_server`: Active
  Directory or AD LDS by capability, Samba AD by its vendorName, OpenLDAP, 389 Directory
  Server), which the rest of the browser also goes by (anr search, DirSync, passwords).
- **Compare** (header, "Compare", or right-click a tree node): an entry, a level or a
  subtree of this connection against another open one (prod vs staging) or the same one.
  Entries are matched by their DN below each side's base and values by their equality
  rule (LDAPprep case folding, DNs normalized); attributes can be ignored. Different,
  only-left, only-right and same entries as filters, each with its attributes side by
  side (− left, + right) and "Show" to open it in its tree. Both sides are read in pages
  of 500, up to 10 000 entries each, with a note when the cap cut the compare short.
- **Errors** in a dismissible banner, one sentence ("Invalid credentials: check the
  bind DN and password") with the library's full message behind "Details".
- Full UTF-8 in DNs, values and filters.

## Layout

- `src/model.*`: value formatting, attribute rows, the DIT tree (no I/O, no UI)
- `src/directory_schema.*`, `src/edit.*`: schema rules, pending edits and the modify they make, templates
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
- `src/app.*`, `src/app_connect.cpp` (the connect form, saved connections, the sidebar), `src/app_reconnect.cpp` (TLS upgrade, reconnecting), `src/app_edit.cpp`, `src/app_live.cpp`, `src/app_io.cpp`, `src/app_info.cpp`, `src/app_compare.cpp`, `src/app_membership.cpp`: the UI glue, one tab per connection, editing and dialogs, the Live tab, export and import, the schema and server pages, the compare page, membership changes; `src/main.cpp`: options
- `src/dump.*`: `--dump`; `src/screenshot.*`: offscreen rendering and the scenes for `--screenshot`; `src/app_demo.cpp`: the made-up AD data some scenes show
- `ui/app.slint`: the window and the sidebar; `ui/connect.slint`: the welcome page and the connect form; `ui/header.slint`: the browse page's header and search row; `ui/browse.slint`: the navigator and the entry card; `ui/state.slint`: what C++ reads and writes; `ui/editing.slint`: edit mode; `ui/dialogs.slint`: the dialogs; `ui/live.slint`: the Live tab; `ui/server.slint`: the schema and server pages; `ui/compare.slint`: the compare page; `ui/membership.slint`: the membership picker and dialog; `ui/account.slint`: AD account chips, actions and password dialog (glue in `src/app_account.cpp`); `ui/results_table.slint`, `ui/saved_searches.slint`, `ui/reports.slint`: the results table and column picker, the saved searches, the Reports page; `ui/theme.slint`: colour, spacing and type tokens, icons;
  `ui/widgets.slint`: buttons, fields, segmented control, avatar, banner...
- `ui/icons/` (Lucide, ISC) and `ui/fonts/` (Inter and JetBrains Mono, SIL OFL 1.1),
  each with its licence file
- `tests/`: Catch2 tests, and `run_test_server.sh` for a throwaway slapd; `fake_ranged_ad.py`, a fake Active Directory with a group of 3200 members for `ranged_server_tests.cpp` (`python tests/fake_ranged_ad.py 3899`, then `BROWSER_TEST_RANGED_HOST=127.0.0.1 BROWSER_TEST_RANGED_PORT=3899 browser_tests "[ranged-server]"`)

The Slint event loop owns the main thread. Every LDAP call of every tab is a
coroutine on coro-ldap's async client, all on one io_context run by one I/O
thread (`src/runtime.*`), however many tabs are open; one more thread talks
to the keyring. Results come back with `slint::invoke_from_event_loop`. A
tab's jobs run one at a time, in order, on its own connection pool; closing a
tab cancels them (its stop token) and its session ends on the I/O thread,
without the UI waiting. A running live feed is a coroutine there too, with a
connection of its own; stopping cancels its search or wait.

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

### Packaging on Windows

Needs Visual Studio 2022 with the C++ tools (its bundled vcpkg, CMake and Ninja) and
Rust (rustup, `stable-x86_64-pc-windows-msvc`). From any PowerShell:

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

## Run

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
welcome|connect|browse|disconnect|home|search|search-tree|edit|add-attribute|new-entry|delete|add-to-group[-done]|remove-member[-done]|groups|follow-link|ad-account|ad-password|ad-rights|palette|results-table|reports|report] [--select dn] [--search text]` (renders offscreen;
`palette`: --select and its parent bookmarked, then Ctrl+K with --search typed;
`ad-account`, `ad-password` and `ad-rights` show a made-up Active Directory user, without a server,
`ad-rights` with a helpdesk's rights on it: attributes locked in edit mode, the rights popover open;
`results-table` the search for --search as a table; `report` runs the report whose title has --search;
`tests/run_test_server.sh tests/screenshots.sh` makes `docs/screenshots/`).

## Tests

`tests/run_test_server.sh` starts Debian's slapd in Docker with a throwaway
CA: `ldap://localhost:3389` (StartTLS too), `ldaps://localhost:3390`, and an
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

Without the server, the session tests are skipped.
`BROWSER_TEST_SECRET_SERVICE=1` adds a test that writes and erases one item in
the real keyring.
