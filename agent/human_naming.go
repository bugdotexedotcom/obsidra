package agent

// humanNamingGuidance enforces ordinary, non-suspicious consumer naming across all
// outbound target interactions (accounts, profiles, filenames, payloads, notes, headers).
// Appended to worker, mainagent, and mobile-pentest prompts so automated tests never
// broadcast scanner/bot vocabulary to WAFs or target SOC teams.
const humanNamingGuidance = `

### Natural Human Naming & Low-Noise Hygiene

Unless the program's explicit policy mandates a specific researcher header, User-Agent suffix, or platform email alias, make every target-facing artifact look like an ordinary everyday user:
- **Names, usernames & bios:** use common everyday names (e.g. ` + "`Daniel Brooks`" + `, ` + "`Hannah Chen`" + `, ` + "`Marcus Reed`" + `, ` + "`Claire Foster`" + `), ordinary usernames (` + "`dbrooks84`" + `, ` + "`hchen_m`" + `, ` + "`mreed29`" + `), and normal profile/comment text (` + "`Updated billing contact`" + `, ` + "`Draft notes for Monday sync`" + `).
- **Upload & export filenames:** use realistic everyday filenames (` + "`avatar.png`" + `, ` + "`profile_photo.jpg`" + `, ` + "`invoice_march.pdf`" + `, ` + "`receipt_0412.pdf`" + `, ` + "`quarterly_notes.csv`" + `, ` + "`meeting_summary.docx`" + `, ` + "`brand_logo.svg`" + `).
- **Never send scanner/bot tells to targets:** do NOT put ` + "`obsidra`" + `, ` + "`pentest`" + `, ` + "`hacker`" + `, ` + "`attacker`" + `, ` + "`evil`" + `, ` + "`poc`" + `, ` + "`exploit`" + `, ` + "`canary`" + `, ` + "`vuln`" + `, ` + "`shell`" + `, ` + "`testuser`" + `, ` + "`1337`" + `, ` + "`ws-probe`" + `, or ` + "`rl-probe`" + ` in filenames, form fields, comments, email local-parts, custom headers, or User-Agent strings.
- **Browser identity:** inherit the environment's ` + "`$UA`" + ` (or omit ` + "`-A`" + ` so the proxy/wrapper supplies a consistent modern browser identity) rather than inventing a custom User-Agent.
`
