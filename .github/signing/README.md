# Release signing policy

The SSH release signer is `vouch-release@hev` (Ed25519), restricted to the
`git` namespace. Its independently approved fingerprint is
`SHA256:y8ZGZiRQekOioakMLEOJcJ3ZCwhyIkZhWMCT1RbTU74`.

`scripts/verify-release-tag` reads [allowed_signers](allowed_signers) and
[revoked_keys](revoked_keys) from fetched, reviewed `origin/main`. Keep the
private key on the signing host. Check a proposed public key with
`ssh-keygen -lf KEY.pub` and confirm its fingerprint independently before
reviewing a policy change.

See [release and recovery](../../docs/releases.md) for signing, rotation
and emergency revocation.
