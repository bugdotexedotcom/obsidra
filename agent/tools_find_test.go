package agent

import actool "obsidra-sdk/tool"

// findTool returns the named tool from a tool list, or nil. Shared test helper (the
// guide-gate tests that used to provide it were removed with the attack-chain guide).
func findTool(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	return nil
}
