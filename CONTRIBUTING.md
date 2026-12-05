# Contributing

Run `python3 -m unittest discover -v` and `python3 scripts/build.py` from the repository root. Smoke-test `dist/pqcheck --local --json`. Keep production runtime dependencies in the Python standard library. Use four-space indentation, descriptive names and explicit evidence checks.

For parser changes, add sanitized fixtures with client versions and origin (actual or synthetic). Preserve relevant diagnostic ordering. Remove secrets, session tickets, private host details and identifying certificates. Test incomplete and misleading transcripts as well as successful ones. Integration tests bind only to loopback and use temporary keys.

For registry changes, cite an upstream protocol specification, release note or registry. Include display aliases, experimental status and a negative test showing that a similar unknown name stays unknown. Describe the observation required for any new policy conclusion. Submit a focused pull request with the test results and any native-client limitations.
