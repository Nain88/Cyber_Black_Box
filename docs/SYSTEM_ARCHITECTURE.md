# Architecture and trust boundaries

The native Windows deployment serves a React/Vite application from web/dist through FastAPI and Uvicorn. The API is rooted at /api/v1. SQLite stores identities, case links, receipts, analyst decisions, model metadata and jobs. The data directory holds the raw archive, uploads, reports and signing material.

Windows event channels, firewall logs, FIM, EVE and Zeek files enter the Windows agent. The Kali user agent reads its permitted journal and watch directory. Each agent commits its cursor and bytes to its own SQLite spool before transport. The Kali route uses pinned OpenSSH with a guest loopback listener. A signed policy cannot expand the local file allowlist.

The service accepts authenticated events, stages receipts, seals raw bytes, attaches metadata and extends the evidence chain. Acknowledgement polling is batched with an individual fallback for older servers. A collector retains unsealed bytes. Worker jobs support correlation, review, integrity checks, models and report exports. The live UI polls for recent events. Pakistan time is a presentation conversion. Original bytes, UTC storage and signed exports retain their original clocks.

Docker exposes the application only at localhost port 8766. The application connects to a PostgreSQL database and a trust service on a private backend network. The separate lab network contains the sender and app. Windows and Docker have distinct accounts, keys, cases and evidence stores. The live Windows collector list does not represent the Docker lab. There is no automatic cross-database case replication.
