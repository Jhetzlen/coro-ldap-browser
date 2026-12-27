# Releasing

`.github/workflows/build.yml` builds, tests and packages the app on every push to `main` and
every pull request; the packages are the run's artifacts. To publish a release:

1. Set the version in `CMakeLists.txt` (`project(... VERSION x.y.z)`) and merge it.
2. Tag that commit and push the tag:

   ```sh
   git tag v0.2.0 && git push origin v0.2.0
   ```

The workflow refuses a tag that differs from the version, then publishes a GitHub release with
the AppImage, the Windows exe, its third-party licences and `SHA256SUMS`. `docs/release-notes.md`
starts its text; GitHub adds the list of changes.

## Signatures

**Always:** GitHub's build provenance, signed through Sigstore. It proves a file was built by
this repository's workflow from a given commit, and there is no key to keep. Check it with
`gh attestation verify <file> --repo Jhetzlen/coro-ldap-browser`. Windows does not look at it.

**Optional, for Windows:** an Authenticode signature, which names the publisher and helps with
SmartScreen. It needs a code-signing certificate from a public CA. When these repository
secrets exist, releases are signed with it, with no other change:

- `WINDOWS_PFX_BASE64`: the .pfx file in base64 (`base64 -w0 codesign.pfx`)
- `WINDOWS_PFX_PASSWORD`: its password

Certificates on a hardware token or in a cloud service (most new ones) have no .pfx to upload;
they need a signing step of their own in the workflow. See "Code signing" in
[DEVELOPMENT.md](DEVELOPMENT.md).
