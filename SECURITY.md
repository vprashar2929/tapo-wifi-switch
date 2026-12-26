# Security and responsible testing

Use this tool only on cameras and networks you administer. Use a trusted local network and confirm the camera MAC against a label, your router or another trusted inventory. PyTapo uses a camera-specific HTTPS client that does not validate a public certificate chain. A MAC check helps prevent operator mistakes and cannot authenticate a hostile network peer.

The CLI requires PyTapo's encrypted login. It stops if the camera does not advertise support, before PyTapo can send a reusable password hash. Check the IP before entering credentials. The camera MAC is available only after login.

The CLI reads credentials through hidden prompts or private files. It does not intentionally log passwords, session URLs, setup keys or raw camera responses. Wi-Fi names, access point addresses, hardware addresses and firmware versions can appear in normal output. Remove these details from public reports.

Report security problems privately through GitHub's **Report a vulnerability** option if the repository has it enabled. Otherwise ask the maintainer for a private reporting channel without including sensitive details in the issue. Never attach credentials, network captures or camera exports.

For normal compatibility reports, include the camera model, hardware revision, firmware version, operating system, CLI version, whether the camera returned an empty scan, and any numeric camera error. Use fictitious identifiers in examples. Run the offline tests before proposing transport changes. Keep the single-submission test in place.
