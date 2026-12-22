# Private PKI for approval backends

Design for protected deployments, not released CLI syntax. Unattended-only servers need no CA, certificate or WSS listener. Never reuse Tang signing or exchange keys for TLS.

## Choose an issuer

- **Default:** run the planned `tangguardctl` CA commands on an administrator workstation, independent of the daemon. Create a separate private CA per installation. Store its signing key encrypted offline with a separately recoverable backup. Never mount it into the service or ship it with server backups.
- **External private PKI:** submit the same CSRs to the organization's issuer. Configure explicit private roots for each direction, send required intermediates with each leaf and prefer dedicated issuance profiles. The server and client may use different issuers. Do not import an entire system trust store. Separate client contexts per installation even when sharing an enterprise CA.

## Manual enrollment

1. Generate the server key at its endpoint. Request `serverAuth` and exact DNS and/or IP SANs for the WSS address. A DNS name is not an IP SAN. Keep the key readable only by the service identity.
2. Generate a distinct `clientAuth` key and CSR locally for each backend connection. Transfer only the CSR to the signer. Authenticate the operator and compare the CSR fingerprint with its origin. Verify proof of possession and approve extensions independently; a signed CSR is not an entitlement.
3. Return signed chains. Match each leaf to the original public key and role. Provision the intended CA certificates through authenticated configuration management or compare SHA-256 DER fingerprints over a separate trusted channel. Check every anchor. Never trust a certificate fetched solely from the unverified endpoint.
4. Through local administration register the verified client certificate against the intended backend ID. Verify fingerprint ownership and uniqueness. Signing and registration are separate actions. Assign devices through [policies with the minimum roles](../specifications/configuration.md#backend-access-m4-design). Provision the backend with the verified WSS address, trust anchors, client key and chain.
5. Confirm both clocks, chain validity and server SAN, then verify the authorized session becomes ready. Test an unregistered identity and a revoked session. Check remote grants cannot be spent during disconnection while local decisions and unattended service remain available. Keep manual recovery available.

## Renewal and rotation

Track expiry of leaves, intermediates and roots on both sides. Suggested planning values for the built-in issuer: ten-year root and one-year leaves, warnings at one year and 60 days respectively. These are policy choices, not measured limits. Respect shorter enterprise lifetimes. Avoid issuing beyond issuer validity.

- **Client:** generate a fresh key and CSR, verify the new chain and add its fingerprint to the same registration with a retirement deadline for the old pin. Disconnect the old session, connect the replacement, verify scopes and remove the old pin. Never transfer live requests or grants. A same-key renewal also changes the leaf pin.
- **Server:** stage and verify the replacement key and chain against the configured names and trust. Switch together and force fresh handshakes. Preserve registration identity. Expect a protected recovery interruption during replacement.
- **CA:** authenticate and install the new root alongside the old on affected peers first. Replace leaves and client pins, verify new chains independently, then remove old trust and terminate sessions relying on it. Do not use overlap for a compromised issuer.

## Revocation and recovery

Disable a compromised backend locally, persist the prohibition, invalidate its active authority and close the connection. Remove all pins for a lost key and notify the issuer. External CA revocation alone is not an immediate TangGuard kill switch: the fixture does not consume CRLs or OCSP. For server or issuer compromise stop trusting affected credentials on every peer and re-enroll through an independent channel.

If only the offline CA key was lost, existing valid chains can continue until expiry while a new CA is provisioned. If exposure cannot be excluded, treat it as compromise. Reconcile revocations and retired pins before [restoring backups](backup-and-restore.md). Never regenerate missing identity keys at startup.

For grouped approvals, certificate validity is insufficient evidence of synchronized time. Without a trusted clock-error bound, use separate prompts. See [RFC-003](../research/RFC-003.md#clock-result).
