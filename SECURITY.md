# Security policy

Please do not report suspected cryptographic vulnerabilities in public issues. Contact the maintainers privately with a reproduction, affected version, and impact assessment.

The library requires PHP's sodium extension and does not implement a fallback cryptographic backend. Applications remain responsible for protecting the OPRF seed, server private key, credential records, and protocol transport.
