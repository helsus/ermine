# Security policy

## Report a vulnerability

Don't open a public issue. On the **Security** tab of the repository, click **Report a vulnerability**, and include the following:

- The output of `ermine --version`.
- The platform and your settings, without keys.
- The steps to reproduce the problem.

## Supported versions

Only the latest release and the `main` branch get security fixes.

## Scope

This policy covers the `ermine` binary, the router package, and the files in `deploy/`. It doesn't cover the following:

- Access that the tailnet policy grants.
- Local users who can already read the state file or write to Ermine's socket.
- Vulnerabilities in dependencies that don't affect Ermine.

## Verify a release

On a router, [`ermine upgrade`](docs/keenetic.md#what-ermine-upgrade-checks) checks the release for you.

The maintainer signs `SHA256SUMS`, which contains the version and the hashes of the other files. To check a release by hand, do the following:

1. Download `SHA256SUMS`, `SHA256SUMS.sig`, and the files to check into one directory.

1. Make sure that the first line of `SHA256SUMS` has the version that you want. Then check the signature and the files. If you have a trusted `ermine` binary, run the following:

   ```sh
   ermine verify SHA256SUMS
   ```

   Otherwise, use OpenSSH 8.1 or later. The first command saves the [public keys](keys/allowed_signers) of the maintainer:

   ```sh
   cat > allowed_signers <<'EOF'
   ermine namespaces="ermine-release" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLOM+HD2CYiWhobfY/sd+5on5O9BvyjuulWRj0QRb8pZ/SxOrrUSkcBRkMddzdRQJ3UmAX55NcSEF2ppF5MoRW80Bo9vKdI8dv1588nuf47ONUgG5cl7JIqcd4Ie5IKw+g==
   ermine namespaces="ermine-release" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBPbYOk/yDqUwt7OwTi+hSWglW7SmTCvqswsFxW0CkEAlJzoDQ0M1qJBzDvNw+kUZgt8gwakMlKkM9s4Ctxh9oKRq3iqTiOWwx4kiYqJUsTtsFOHAj9ithGZdBY4GeYHgag==
   EOF
   ssh-keygen -Y verify -f allowed_signers -I ermine -n ermine-release -s SHA256SUMS.sig < SHA256SUMS
   sha256sum -c --ignore-missing SHA256SUMS
   ```

`ermine-keenetic-mipsel` and `ermine-keenetic-aarch64` in `SHA256SUMS` aren't files of the release. They are the hashes of `/opt/sbin/ermine` in each router package, to check an installed program. Without `--ignore-missing`, `sha256sum` reports them as missing.

To check that a router package, the server binary, or its systemd unit comes from this repository's release workflow, use the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify FILE --repo helsus/ermine --signer-workflow helsus/ermine/.github/workflows/release.yml --source-ref refs/heads/main
```
