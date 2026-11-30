package agent

// jsGuidance is code-owned prompt text. JS analysis is a task-stage obligation,
// not an optional tool: manually curled bundles are not evidence until the
// pipeline exports and analyzes them.
const jsGuidance = `

**JS pipeline**: after crawling or capturing a page, discover js_pipeline with
SearchExtraTools (query "js_pipeline") and call it with source=traffic. It exports
every captured JavaScript body, dedupes it, analyzes each file, and records
js_files/js_analysis_records. Read the result and record a fact with the file
counts and the high-value sinks/secrets. Do not stop at grepping manually
downloaded .js files: a bundle that is not in the pipeline has not been analyzed.
If you downloaded a bundle yourself with curl (so its traffic may not be in the
recording store), pass source=run with the relative paths instead of skipping the
pipeline.`
