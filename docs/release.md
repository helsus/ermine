# Release Ermine

This page is for the maintainer. Don't push tags: `just publish` creates them.

## Publish a release

1. If there is an earlier release, test the upgrade from it:

   ```sh
   just e2e upgrade
   ```

1. Set the version, `X.Y.Z` or `X.Y.Z-rc.N`:

   ```sh
   just bump VERSION
   ```

   For a stable release, this also moves the Unreleased changelog entries under the version. For a release candidate, they stay under Unreleased.

1. Commit the change, and push it to `main`. The Release workflow then builds the files.

1. Check out that commit on an x86-64 Linux host, such as the dev container, and build the router packages:

   ```sh
   just rebuild
   ```

   The next step fails if GitHub built different packages. It doesn't compare the server binary.

1. When the workflow finishes, sign and publish the release from the same checkout. The SSH agent at `SSH_AUTH_SOCK`, local or forwarded, must have your [release key](#signing-keys). Run the command outside the dev container, so that editor extensions can't reach the agent:

   ```sh
   just publish
   ```

   If this fails before the release is public, run it again. It also starts the Feed workflow, which updates the [opkg feeds](keenetic.md#choose-a-channel). If a feed lacks the release, run that workflow again.

Stop and find the cause in these cases:

| Problem | What to do |
| --- | --- |
| A package or program differs from your build or from the candidate. | Don't publish it. |
| `publish` says to delete the release. | Someone changed its files or its tag. Delete the release, and then release a new version: GitHub doesn't accept the same tag again. |
| `git fetch` would clobber an existing tag. | Someone moved a tag on GitHub. Keep yours. |
| The last release has other keys, but you didn't change `keys/allowed_signers`. | Don't confirm the release. |

Releases are immutable: after you publish one, nobody can change its files or move its tag. You can still edit its notes and mark it as a pre-release. To fix anything else, release a new version.

To withdraw a stable release and its candidates from `ermine upgrade` and the feeds, mark the stable release as a pre-release on GitHub, and then run the Feed workflow. If no other release is left, the workflow fails, and the feeds keep the withdrawn one.

## Promote a release candidate

To make the last release candidate stable, follow the same steps with `just bump X.Y.Z`, but skip `just e2e upgrade` and `just rebuild`. If only the version, `CHANGELOG.md`, `README.md`, `SECURITY.md`, or `docs/` changed since the candidate, the Release workflow doesn't compile or test Ermine again: it puts the new version into the signed programs of the candidate, and `just publish` checks that nothing else in them changed.

If other files changed, `just bump` lists them. Then release another candidate, or do all the steps for a stable release that no candidate tested. To keep a candidate promotable, don't merge other changes into `main` until then.

## Signing keys

The maintainer signs releases with an SSH key that GitHub never has. Every build embeds the public keys in `keys/allowed_signers`: first the key in use, and then at least one spare. All keys must be ECDSA P-384.

Keep the key behind an SSH agent that asks before each signature. Keep the spares offline or in a password manager. `just publish` uses the first key in `keys/allowed_signers` that the SSH agent has and the last releases accept.

### Change a key

If you replace the machine that has the key, or if a key leaks, do the following:

1. Create the new key. For a spare, run the following, and then move the file `spare` to offline storage:

   ```sh
   ssh-keygen -t ecdsa -b 384 -f spare
   ```

1. In `keys/allowed_signers` and `SECURITY.md`, replace the line of the old key. Keep at least one old key that didn't leak. If you replace every key, routers can't update until their owners install a new package by hand.

1. Add that old key to the SSH agent with `ssh-add`.

1. Publish a release. If a stable release exists, publish a stable one. `just publish` signs with the old key until the newest stable release and the newest release of any kind both have the new key.

   Don't withdraw this release after another one is signed with the new key: routers that skipped it need it to update.

Until a router installs this release, it still trusts the replaced key.
