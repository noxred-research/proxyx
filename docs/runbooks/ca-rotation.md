# CA rotation and emergency retirement

## Trigger and impact

This is a planned procedure, not a Prometheus alert. [Doctor](../doctor.md#ca-material) warns below 30 days of remaining validity and fails below seven days, outside the validity window or on a mismatched key. Schedule rotation before the warning window. A suspected key exposure requires immediate incident response instead of overlapping trust.

## Change control

1. Inventory affected deployments, public certificate identifiers, expiration dates and owners. Suspend admissions during an inconsistent rollout. Record the approved change and rollback deadline. Never put private material in a ticket, command line or dashboard.
2. Have the designated PKI owner issue the replacement under the existing custody policy. Stage versioned secret references. Restrict the signing key to the authorized signing role; the control API only needs the public certificate. Verify the documented encoding and access controls in each role. Do not disable certificate validation.
3. Run the role-specific doctor checks on the staged configuration. Compare public certificate identifiers across roles. Require valid dates, intended CA identity and matching signing material. Stop on a mismatch. Coordinate the change with the owners of managed trust stores.
4. Drain affected replicas, activate matching versions together and restart according to [deployment order](014-deploy-and-rollback.md). Hold traffic until all replicas agree. If a planned change fails, restore the prior versions together only if still valid and uncompromised. Never restore a suspected compromised key. Isolate affected systems and have the PKI owner revoke and remove the old trust immediately instead.

## Verification

Recheck public certificate identity, expiry, key match on the signing role, and service readiness. Require a successful controlled validation by the service owner before reopening admissions. Retire old trust and key copies under the retention policy. Record the new expiry, verification time and approver. Do not treat a green readiness probe as certificate validation.
