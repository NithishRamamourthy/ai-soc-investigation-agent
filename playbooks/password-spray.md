# Password spraying
Reference: MITRE ATT&CK T1110.003. Repeated authentication failures from one source across multiple users may indicate spraying.

## Investigation
Compare the number of distinct target accounts and failure/success chronology. Shared proxies and NAT can produce similar patterns. Source IP alone is not attribution. Record missing host, MFA and identity-provider context as unknown.
