package server

import "obsidra-sdk/llm"

func usageOf(in, out, cached int) llm.Usage {
	return llm.Usage{InputTokens: in, OutputTokens: out, CacheReadTokens: cached}
}
