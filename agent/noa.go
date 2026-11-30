package agent

import (
	"log"
	"path/filepath"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa is the "model-driven context compression" mechanism introduced by the SDK
// v0.4.0 and turned on by the user as a platform experiment in system settings.
// It is mutually exclusive with the built-in compaction: noaadapter.Enable is the
// only entry point, attaching the context takeover (Compactor), the Compress tool,
// and three resident prompt blocks in one go, and not calling Enable means off
// (built-in compaction keeps working). The switch is resolved by the noaEnabledFn
// each agent injects and read once per run, so toggling only affects runs started
// afterwards and needs no agent rebuild.

// enableNoa wires noa into opts when the resolver reports it enabled. archiveRoot
// is the persistence base directory for compressed originals (the global workDir;
// every agent lands under <workDir>/noa, not scattered per task/intent directory),
// and sessionID names the archive subdirectory beneath it (globally unique, so no
// collisions within the same base directory).
//
// noa is experimental: a failed hookup must not interrupt a real task. On error it
// reports through onWarn and falls back to built-in compression. On success it
// clears opts.Compaction so agentcore does not warn about "two context managers
// set at once".
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         onWarn,
	}); err != nil {
		if onWarn != nil {
			onWarn("noa compression failed to enable, falling back to built-in compression: " + err.Error())
		}
		return
	}
	// Compactor overrides Compaction, but agentcore warns every time both are set; clear it explicitly.
	opts.Compaction = nil
}
