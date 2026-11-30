package harness

// maxEmptyReplyRecoveries bounds how many consecutive empty model replies the
// loop asks the model to recover from. A blank turn is not work, and two chances
// cover a glitch without keeping a stalled run alive.
const maxEmptyReplyRecoveries = 2

// emptyReplyRecoveryPrompt is injected as a user turn after a model reply with no
// text and no tool calls. It keeps tools available on purpose: the point is to
// continue the work, not to force a summary of a run that was never finished.
const emptyReplyRecoveryPrompt = "Your previous turn ended without any text for the user. This is not a budget stop and does not require wrapping up. Continue the original request; tools are still available. If work remains, keep working. If you are done or blocked, tell the user the results so far, what is unfinished, and what blocks it. Do not repeat completed actions and do not speculate. This reminder applies to the current request only."
