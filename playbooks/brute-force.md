# Authentication failures followed by success
Version: 1.0. Scope: lab authentication events. Reference: MITRE ATT&CK T1110 (Brute Force).

## Evidence collection
Collect user authentication history and source-IP activity within the approved time window. Verify event chronology: repeated failures must precede a success for the same account and source. Cite event IDs. Preserve timestamps and distinguish telemetry from inference. A query capped at 200 rows may omit evidence.

## Triage
Five or more failures followed by a success warrants review, but does not prove compromise. Consider password mistyping, service credentials, shared NAT, scheduled automation and legitimate retries. Check MFA, known device history, source reputation and account privileges if available. Explicitly mark these checks unknown if data is absent.

## Response
Ask the analyst to validate the successful login with the account owner. Recommend session revocation or credential reset only after validation. No automatic containment. Human approval authorizes evidence collection only, not account changes. Escalate confirmed unauthorized access according to the organization's policy.
