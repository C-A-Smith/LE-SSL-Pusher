# Reporting problems and sending changes

## Report a problem

Open an issue with:

- The command you ran.
- The `[Error]` lines from the log.
- Your Windows version and the Posh-ACME version.

**Issues are public.** Replace your server names, domains, email addresses and thumbprints first. Never post a `.pfx`, a `.xml` file, a token, a password or your real config.

## Send a change

1. Add a test that fails without your change.
2. Run all tests in Windows PowerShell 5.1 with Pester 3.4:

   ```powershell
   Invoke-Pester .\tests
   ```

3. Use example names such as `wcd.domain.tld` in code and docs.
4. Add a line to [CHANGELOG.md](CHANGELOG.md).

Changes are shared under the [Apache License 2.0](LICENSE).
