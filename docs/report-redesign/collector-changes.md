# Collector Notes & Backlog

## Fixed in Collector (`observe.js`)
- Fixed `Runtime.exec` `String[]` array serialization (eliminating `[object Object]`).
- Fixed IPv6 / IPv4-mapped `sockaddr_in6` parsing and skipped `jar:` internal classloader URLs.
- Expanded `ENVIRONMENT_PROBE` to collect `versionName`, `versionCode`, `minSdkVersion`, `signingCertSha256`, `signingSubject`, permissions, and exported components.

## Collector Backlog (Items Not Yet Captured Automatically)
1. Intent filter deep-link schemes and `grantUriPermissions` attributes from APK manifest binary XML (`AndroidManifest.xml` parser).
2. SQLite row counts and column-level schema sampling for unencrypted `.db` files on devices without `sqlite3` CLI.
3. Stripped BoringSSL `libflutter.so` dynamic pattern resolution for Flutter apps on release builds.
4. Process exit cause discrimination (normal exit vs crash tombstone / ANR dump).
