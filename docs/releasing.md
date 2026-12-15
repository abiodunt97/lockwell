# Releasing Lockwell

A release is a GitHub release with a version tag. Every merge into `main` makes one:
`.github/workflows/release.yml` chooses the version, builds every installer, tags the commit
it built and puts the installers in a **draft** release. Nobody can download anything until
you check the draft and publish it.

| File in the release | Made on |
| --- | --- |
| `Lockwell_<version>_x64-setup.exe` | Windows Server 2025, x64 |
| `Lockwell-<version>-macos-arm64.pkg` | macOS 15, Apple silicon |
| `Lockwell-<version>-macos-x86_64.pkg` | macOS 15, Intel |
| `lockwell-<version>-linux-x86_64.run` | Ubuntu 22.04, x64 |
| `lockwell-<version>-linux-aarch64.run` | Ubuntu 22.04, ARM |
| `SHA256SUMS.txt` | The SHA-256 of every file above and below |
| `lockwell-worker-<version>.cdx.json` | The Java worker's SBOM, resolved by Maven from the tag |
| `lockwell-<version>.spdx.json` | An SBOM from GitHub's dependency graph, when GitHub gives one |
| `LICENSE.txt`, `NOTICE.md` | Lockwell's licence and the third-party notices |

The macOS packages are made in 2 jobs. The first builds the app without any secret, and the
second signs, packages and notarises it on another computer, where no build code runs
([packaging/macos/README.md](../packaging/macos/README.md#in-the-release-workflow)).

GitHub adds the source archives of the tag itself. Together with the tag, they're the
complete source the AGPL asks for ([licensing-gate.md](licensing-gate.md)).

## How the version is chosen

You don't have to change the version. On a merge into `main`, the workflow takes:

- the version in the files, when it's newer than every release. So 1.4.0 in the files and no
  `v1.4.0` tag makes 1.4.0.
- otherwise the newest release with its last number raised by 1: 1.4.0, then 1.4.1, 1.4.2 and
  so on.

For a bigger step, set the version yourself in the pull request. The merge then releases
exactly that, and later merges count on from it:

```bash
python scripts/release_version.py set 1.5.0
```

`main` only takes pull requests, so the workflow can't push a raised version there. It puts it
in a commit of its own on top of the merge, and tags that commit. So the files on `main` keep
the version you last set, while the tag, the installers and the app's About section have the
released one. An installer you build yourself from `main` has the version in the files, which
can be older than the newest release. `git checkout v1.4.1` gives the exact source of 1.4.1.

When 2 merges land while a release is building, the next run builds the newest of them, with
the other one in it.

## Before the first release

- The checklist in [licensing-gate.md](licensing-gate.md) is done.
- For signed macOS packages, the 5 secrets in
  [packaging/macos/README.md](../packaging/macos/README.md#in-the-release-workflow) are set.
  Without them the packages aren't signed, and macOS warns.
- GitHub's dependency graph is on (Settings > Security > Code security). It's on by default
  for public repositories.

## Cut a release

The steps use 1.4.1 as the example.

1. For a bigger step than the last number, set the version (above) in the pull request. All 6
   files that name it change together, and the workflow stops when they don't agree.
2. Wait for CI to pass and merge the pull request into `main`.
3. Open the repository's **Actions** tab and follow the **Release** run the merge started.
   It can take up to an hour: 5 builds run side by side, then the 2 macOS packages are
   signed, and Apple's notary service can take a while. Once they're all built, it makes the
   tag `v1.4.1`.
4. Check that **CI** passed for the merged commit too. The release run doesn't wait for it.
5. Open **Releases** and find the draft, "Lockwell 1.4.1". Check that all the files are
   there, install each setup program on a clean computer or virtual machine, and write
   what changed at the top of the notes.
6. Click **Publish release**.

You don't have to publish every draft. Each merge makes a new one, and a draft you don't want
can be deleted. Keep its tag, so its number isn't used again.

Pushing a version tag by hand still works. The files at that commit must name the same
version: `git tag -a v1.5.0 -m "Lockwell 1.5.0"`, then `git push origin v1.5.0`.

### When something fails

- **A build fails, so there's no tag yet**: merge the fix into `main`. That merge gets the
  same version.
- **The tag exists and the workflow itself is wrong**: merge the fix into `main`, which
  releases the next version. To build the older tag again too, open **Actions** >
  **Release** > **Run workflow**, and enter the tag. It uses the fixed workflow and replaces
  the files in the draft.
- **The code at the tag is wrong**, and the release isn't published yet: merge the fix into
  `main`, which releases the next version, and delete the bad draft.
- **The release is published already**: never move its tag. Release a new version.

The workflow never changes a published release.

## Windows signing with SignPath (planned)

[SignPath Foundation](https://signpath.org) signs open source projects for free. Its
certificate names SignPath Foundation as the publisher. Until it approves Lockwell, the
setup program isn't signed and SmartScreen warns.

What applying needs: an OSI-approved licence (the AGPL is one) and no closed-source parts,
installers built by an automated job from the public source (this workflow), 2-step sign-in
for everyone on the team, a manual approval for each release, and a code signing policy on
the project's page with the line "Free code signing provided by SignPath.io, certificate by
SignPath Foundation". Apply at <https://signpath.org> with the repository and the releases
page.

Once it's approved, the Windows job in `release.yml` gets these steps. They haven't been
written or run yet:

1. Build the programs, then run `scripts/build-installer.ps1 -SkipBuild` once. The Tauri
   bundler writes a marker into `target\release\lockwell-desktop.exe` the first time it
   packages it, so the program to sign must be the patched one.
2. Send `lockwell.exe` and `lockwell-desktop.exe` to SignPath in 1 signing request, with
   SignPath's GitHub action (pinned by SHA, as `ci.yml` explains). Approve it in SignPath.
   Put the signed programs back in `target\release`.
3. Run `scripts/build-installer.ps1 -SkipBuild` again, so the setup program carries the
   signed programs. Check that the bundler didn't change `lockwell-desktop.exe` again
   (`Get-AuthenticodeSignature` must say Valid). If it did, sign through Tauri's
   `bundle.windows.signCommand` instead, which runs after the patch.
4. Send the setup program to SignPath in a second request, approve it, and upload the
   signed one as the job's artifact.

The uninstaller inside the setup program stays unsigned in this plan. Windows shows
"Unknown publisher" when it asks to run it.

API tokens and IDs from SignPath go in repository secrets, never in the workflow file.
