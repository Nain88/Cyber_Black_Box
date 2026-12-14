# Defensive validation

The review covered local setup, source inspection and isolated regression checks. It does not establish production certification.

- Existing accounts and Ed25519 deployment identity were retained. Native and Docker stores have separate keys. The Windows keys directory is restricted to the operator and SYSTEM. The backup was created with restricted permissions. Keep data, work, sensor data and backups out of shared folders.
- Login uses password hashing. Existing checks cover CSRF, session and role controls, case scope and separate acquisition approval. The batch receipt API binds every lookup to the authenticated collector, limits requests to 100 IDs and retains unconfirmed records. The local installer provisions a new agent with an audited enrollment under the exclusive lock.
- Kali uses strict host checking. The loopback tunnel is limited to the collector route to the local application. Windows and Kali have separate credentials. The agents monitor only approved paths. Acquisition remains disabled for the live collectors. The local application endpoints bind to loopback. Avoid public forwarding of these HTTP endpoints.
- New launcher paths keep setup tokens out of the console. Private data and enrollment materials are excluded from the portable ZIP. Secret-bearing files stay in the protected installation. The desktop user controls the separate Docker administrator password.
- Dependency compatibility passed pip check. No full vulnerability or third-party component audit was performed. The Kali agent uses a user virtual environment with some system packages. Installing its HTTP libraries exposed unrelated system package conflicts. No unrelated tools were changed.
- Integrity results refer to locally checked signatures and byte hashes. An external witness requires independent administration. A hash cannot prove the original sensor was truthful. Treat checksum offload, detection rules, heuristic links and model output as investigative leads.
- No private evidence was sent to cloud storage. MEGA restoration was exercised with mocked storage. No offensive traffic was generated for the presentation audit.
