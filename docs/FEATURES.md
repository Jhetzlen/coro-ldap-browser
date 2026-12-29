# Features in detail

What each part of the app does, and which LDAP mechanisms it uses to do it.
For a quick overview, see the [README](../README.md).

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
  plain `ldap://` needs the explicit "Allow cleartext password" opt-in. A new connection
  starts with LDAPS and a password; a server's URL pasted as the host fills in the
  encryption, port and base DN. *Test connection* signs in without opening or saving
  anything, and lists the server's base DNs to pick from. *Detect methods* asks the server,
  before any sign-in, which SASL mechanisms it takes (`supportedSASLMechanisms`) and shows
  only those; the list is kept with the saved connection and brought up to date on
  connecting. Anonymous, password and certificate sign-in always stay: servers do not list
  the first two, and often list the last only once a certificate is shown.
- **Saved connections** in `~/.config/coro-ldap-browser/profiles.conf` (no password).
  "Remember the password" puts it in the system keyring (Secret Service on Linux,
  Credential Manager on Windows); without one, it is not saved anywhere.
- **The window** comes back as it was closed: size, maximized or not, the split between
  the tree and the entry, and the theme once toggled (`window.conf`, beside the saved
  connections).
- **By the keyboard**: Tab goes through the buttons, checkboxes and lists, with a ring
  around the one reached; Space or Enter presses it, ←→ change a row of options. They
  carry their names for screen readers. While a dialog is open, nothing behind it reacts.
- **Right-click** menus on tree nodes, results, attribute values and group members: open,
  show in the tree, copy the DN, name or value, bookmark, compare, export.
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
  It covers the whole directory, or what is below an entry after "Search in here" in the
  tree's menu (a removable "in: ou=people" chip); the scope is a segmented control; a new query abandons the one in flight (AbandonRequest).
  200 entries a page and 10 s ("Showing the first N results — refine your search"),
  "Load more results" for the next page (Simple Paged Results).
  Results show the attribute that matched and the value with the match highlighted
  (ICU case folding); ↑↓ (from the search box or the results) and Page Up / Down move in
  the order shown, the table's sort included, Enter or a click opens, double-click shows it in the tree.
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
  each attribute's syntax as a hint. *Edit* (Ctrl+E) is on the entry itself, *Add attribute*
  beside the filter and at the end of the list; the new field takes the focus. The changes are
  counted at the bottom and listed (+ / − / ~) on a click. *Save changes* (Ctrl+S) sends one
  modify request asserting the entry's entryCSN (or modifyTimestamp) as read, then goes back
  to reading. Leaving an entry with unsaved changes (Cancel or Esc, another entry anywhere,
  Refresh, a rename, move, delete or new entry, closing the tab, quitting) asks first:
  Save changes, Discard changes or Keep editing. What acts at once (set password, rename,
  move, delete, unlock, disable, groups) needs no edit mode and asks in its own dialog.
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
- **Group membership**, from the Members / Member of view: "Add to group…" on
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
- **Files**: *Browse…* beside every path (exports, imports, photos and other values,
  certificates and keys) opens the desktop's own window: the XDG portal on Linux, Windows'
  dialog there. Paths can still be typed, which is what is left on a Linux desktop without a
  portal. An export asks before it replaces a file.
- **Export** (header, or right-click a tree node): the entry, the entry and everything
  below it (parents first, every page) or the search results, as LDIF (RFC 2849:
  base64 for binary and any non-ASCII value, lines folded at 76 columns) or CSV
  (UTF-8, a column per attribute, several values on separate lines of a cell).
- **CSV safety**: a value a spreadsheet would run as a formula (`=…`, `@…`) is exported with
  a leading `'`; LDIF exports keep every value as it is.
- **LDIF values from files** (`attribute:< file:///…`): the import preview names the local files
  it would send; files on other computers are refused.
- **Import** an LDIF file: content records (added) and change records (add, modify
  with add / delete / replace / increment, delete, modrdn), `attr:< file://` values,
  `control:` lines sent with their record (a malformed one leaves its record out);
  a preview of every record and of those left out (line and why), a dry run that
  checks each record against the server and the file's earlier records without
  writing, then Apply with a result per record, stopping at the first error or not.
  The dry run reports a critical control the server does not list, and an Assertion control
  that is false on the entry as it is now: not for an entry to add, nor one an earlier record
  of the file adds, renames or modifies. OpenLDAP does not say whether it takes Tree delete.
- **Passwords are never read**: every request names the attributes the schema defines, except
  `userPassword`, the password histories and the like, instead of asking for `*` and `+`. Whether an
  entry has one is asked with `typesOnly`, which returns no value. Exports, comparisons, the live
  feed and the change history therefore never hold one. Without a schema, and on Active Directory
  (which never sends `unicodePwd`), `*` is used and any password attribute dropped on arrival.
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
- **AD LDS accounts**: the same chips and actions, from the attributes it has in place of the
  userAccountControl flags: msDS-UserAccountDisabled, ms-DS-UserAccountAutoLocked,
  msDS-UserPasswordExpired, msDS-UserDontExpirePassword (else
  msDS-User-Account-Control-Computed). It follows its host's policy without publishing it, so
  there is no date for a lockout's end or a password's expiry. Bulk enable / disable too.
- **OpenLDAP accounts** (the ppolicy overlay; entries with a password): Active, Locked out
  (until when) or Locked by an administrator (pwdAccountLockedTime), Password expired with
  the grace logins left / expires in 12 days · date / never expires, Must change password at
  next logon (pwdReset), unused for too long (pwdMaxIdle, where the server keeps
  pwdLastSuccess), pwdStartTime and pwdEndTime. The policy is the entry's pwdPolicySubentry,
  else the only policy in the directory or the one named cn=default (the server's own
  ppolicy_default setting is not readable); when none can be read, only what is certain is
  said. Beside it: Unlock (which clears the failed logins too), Lock, and "User must change
  password at next logon" where the policy has pwdMustChange. A policy without pwdLockout
  makes the server ignore every lock: Lock is then replaced by that reason; with no policy at all, nothing is offered, and a lock
  already there shows as "Lock ignored by its policy".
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
  click to open the entry (followed through later renames; once deleted, its last copy, read only, with LDIF export and Restore… that re-adds it and, on request, the group memberships dropped with it), double-click to show it in the tree, and export as JSON to a
  typed path. The tree follows adds, deletes and renames with a brief highlight. Stopping
  keeps the cookie: Start again catches up on what changed meanwhile. A lost connection
  is retried after 1, 2, 4… up to 60 s; a refresh-required restarts the sync.
- **Deleted** (header, Active Directory): the deleted objects under each domain's
  Deleted Objects container (wellKnownObjects), read with the Show Deleted control: name
  (the RDN before AD's `\0ADEL:<guid>` mangling, or msDS-LastKnownRDN), class, last known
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
  subtree of this connection against another open one (prod vs staging; picked when there is one) or the same one.
  Entries are matched by their DN below each side's base and values by their equality
  rule (LDAPprep case folding, DNs normalized); attributes can be ignored. Different,
  only-left, only-right and same entries as filters, each with its attributes side by
  side (− left, + right) and "Show" to open it in its tree. Both sides are read in pages
  of 500, up to 10 000 entries each, with a note when the cap cut the compare short. *Copy as text* copies the entries listed
  with their differing values.
- **Errors** in a dismissible banner, one sentence ("Invalid credentials: check the
  bind DN and password") with the library's full message behind "Details".
- Full UTF-8 in DNs, values and filters.
- **Bulk edit** (above the results): set or clear an attribute (names suggested from the
  schema), add to or remove from a group (searched by name), enable or disable Active
  Directory and AD LDS accounts, for the results chosen or the whole search. Each entry's
  before and after is shown first, exportable as LDIF; Cancel stops between requests.
- **History and undo**: every write (edits, bulk edits, imports, memberships, account
  changes, renames, moves, creations, deletes) is recorded per server in
  `~/.config/coro-ldap-browser/history/` (mode 0600; `%APPDATA%` on Windows), with the
  values before and after. The History tab lists them and undoes any of them, a bulk edit
  or an import as one; an undo is itself recorded and can be undone. A modify is undone
  value by value, so that later changes to other values stay; it is refused, naming the
  attribute, when what it wrote was changed again since. A creation is undone only while
  the entry is as it was created. Before a delete, the whole subtree and the groups that
  list it (`member`, `uniqueMember`) are saved; the undo adds them back, parents first. The
  entries get new operational attributes (`entryUUID`…). Passwords are never recorded: setting
  one cannot be undone, and an account brought back needs a new one. On Active Directory, deletes are restored from the Deleted tab instead,
  which keeps the SID. The last 20,000 changes are kept, 64 MB at most.
- **Someone else's changes**: saving asserts the entry is as it was read (RFC 4528 on
  `entryCSN`; on Active Directory `uSNChanged` is compared just before the request). When it is not, the entry is
  read again and the pending edits are merged onto it value by value; only an attribute both sides
  changed in ways that do not add up asks: keep mine, theirs, or both.
- **Auxiliary object classes**: in edit mode, *Classes…* beside the entry's classes adds and removes
  auxiliary ones, checked against the schema. One added brings its required attributes as empty
  fields; one still in use by an attribute is not removed. The structural class cannot change.
