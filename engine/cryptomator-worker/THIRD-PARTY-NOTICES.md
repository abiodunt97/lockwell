# Third-party notices

The Lockwell engine worker is built from the libraries below. Licenses are as declared in
each library's Maven POM (or its parent POM) for the exact version used. Distribution is
blocked until the licensing decision is approved: see `LICENSE-GATE.md`.

Before any distribution, the full license text of every library must ship with the jar.
The shaded jar keeps the license and notice files that the libraries carry: every
`META-INF/LICENSE` and `META-INF/LICENSE.txt` is appended into one file of that name,
cryptolib's `LICENSE.txt` stays at the jar root, and `META-INF/NOTICE` files are merged. Several
libraries ship no license file at all, so the jar alone isn't enough.

## Runtime (shaded into `lockwell-worker.jar`)

| Group:artifact | Version | License | Pulled in by |
| --- | --- | --- | --- |
| org.cryptomator:cryptofs | 2.8.0 | GNU AGPL v3.0 | direct |
| org.cryptomator:cryptolib | 2.2.0 | GNU AGPL v3.0 | direct, cryptofs |
| org.cryptomator:siv-mode | 1.5.2 | MIT | cryptolib |
| org.cryptomator:integrations-api | 1.10.1 | GNU AGPL v3.0 | direct, fuse-nio-adapter |
| org.cryptomator:fuse-nio-adapter | 7.0.1 | GNU AGPL v3.0 | direct |
| org.cryptomator:jfuse | 0.8.1 | LGPL-3.0-or-later | fuse-nio-adapter |
| org.cryptomator:jfuse-api | 0.8.1 | LGPL-3.0-or-later | jfuse |
| org.cryptomator:jfuse-win | 0.8.1 | LGPL-3.0-or-later | jfuse |
| org.cryptomator:jfuse-mac | 0.8.1 | LGPL-3.0-or-later | jfuse |
| org.cryptomator:jfuse-linux-amd64 | 0.8.1 | LGPL-3.0-or-later | jfuse |
| org.cryptomator:jfuse-linux-aarch64 | 0.8.1 | LGPL-3.0-or-later | jfuse |
| com.fasterxml.jackson.core:jackson-core | 2.23.0 | Apache License 2.0 | direct (streaming parser) |
| com.fasterxml.jackson.core:jackson-databind | 2.23.0 | Apache License 2.0 | java-jwt, integrations-api |
| com.fasterxml.jackson.core:jackson-annotations | 2.23 | Apache License 2.0 | jackson-databind |
| com.auth0:java-jwt | 4.4.0 | MIT | cryptofs |
| com.google.dagger:dagger | 2.51.1 | Apache License 2.0 | cryptofs |
| javax.inject:javax.inject | 1 | Apache License 2.0 | dagger |
| com.google.guava:guava | 33.2.1-jre | Apache License 2.0 | cryptofs |
| com.google.guava:failureaccess | 1.0.2 | Apache License 2.0 | guava |
| com.google.guava:listenablefuture | 9999.0-empty-to-avoid-conflict-with-guava | Apache License 2.0 | guava |
| com.google.code.findbugs:jsr305 | 3.0.2 | Apache License 2.0 | guava |
| org.checkerframework:checker-qual | 3.42.0 | MIT | guava |
| com.google.errorprone:error_prone_annotations | 2.26.1 | Apache License 2.0 | guava |
| com.google.j2objc:j2objc-annotations | 3.0.0 | Apache License 2.0 | guava |
| com.github.ben-manes.caffeine:caffeine | 3.3.1 | Apache License 2.0 | cryptofs, fuse-nio-adapter |
| org.jspecify:jspecify | 1.0.1 | Apache License 2.0 | caffeine |
| com.google.code.gson:gson | 2.10.1 | Apache License 2.0 | cryptolib |
| org.slf4j:slf4j-api | 2.0.20 | MIT | direct |
| org.slf4j:slf4j-simple | 2.0.20 | MIT | direct (logs WARN and above to stderr) |

jackson-core also contains code from FastDoubleParser and Schubfach. Their license texts are
in the jar as `META-INF/FastDoubleParser-LICENSE`, `META-INF/FastDoubleParser-ThirdParty-LICENSE`
and `META-INF/Schubfach-LICENSE`.

## Build time only (not shipped)

| Group:artifact | Version | License | Use |
| --- | --- | --- | --- |
| org.jetbrains:annotations | 26.1.0 | Apache License 2.0 | `provided` scope, annotation classes referenced by integrations-api |
| org.junit.jupiter:junit-jupiter (api, params, engine) | 5.14.5 | Eclipse Public License 2.0 | tests |
| org.junit.platform:junit-platform-commons, -engine | 1.14.5 | Eclipse Public License 2.0 | tests |
| org.opentest4j:opentest4j | 1.3.0 | Apache License 2.0 | tests |
| org.apiguardian:apiguardian-api | 1.1.2 | Apache License 2.0 | tests |

## Not bundled, needed at run time

| Component | Needed for | Note |
| --- | --- | --- |
| Java runtime 25 | everything | Whatever runtime ships with Lockwell needs its own notices. |
| WinFsp | mounting on Windows | Installed separately. Not installed on the development machine, so mounting is untested here. |
| macFUSE or FUSE-T | mounting on macOS | Installed separately. Untested. |
| libfuse 3 (`fusermount3`) | mounting on Linux | Installed separately. Untested. |
