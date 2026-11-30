package notify

// Snapshot is the contract for the notification_events.snapshot JSONB column. It is
// written by the findings-insertion transaction and by the bounty program poll in the db
// layer, and read by the delivery engine and filter matching in the server layer. It lives
// in this package because it is a notification-domain payload: db only serialises it and
// does not understand the fields.
//
// Why store the finding fields redundantly instead of looking them up at render time:
// findings get renamed, re-rated and re-statused after the fact, but a push must
// reflect the conclusion **as of the event** -- a lookup would deliver
// "reclassified as low later" style misinformation. It also lets fan-out and
// rendering skip a JOIN across findings/tasks/assets.
type Snapshot struct {
	// Event kind: one of the Event* constants.
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// Non-empty only when kind=finding_status_changed.
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`

	// Bounty program events (kind=program_*). They have no finding: FindingID is 0 and
	// TaskID, VulnClass, AssetIDs, Name and Summary stay empty, because the human text is
	// built at render time from the fields below. Severity holds the highest max severity
	// among the assets involved (critical|high|medium|low), or "" when none is known.
	ProgramID     int64          `json:"program_id,omitempty"`
	Platform      string         `json:"platform,omitempty"`
	ProgramName   string         `json:"program_name,omitempty"`
	ProgramHandle string         `json:"program_handle,omitempty"`
	ProgramURL    string         `json:"program_url,omitempty"`
	Bounty        bool           `json:"bounty,omitempty"`
	AssetsAdded   int            `json:"assets_added,omitempty"`
	ProgramAssets []ProgramAsset `json:"program_assets,omitempty"`
}

// MaxProgramAssets is how many assets one program snapshot may list. AssetsAdded still
// carries the true total, so a larger program loses detail but never the count.
const MaxProgramAssets = 25

// ProgramAsset is one in-scope asset named in a program alert.
type ProgramAsset struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
	Severity   string `json:"severity"`
	Bounty     bool   `json:"bounty"`
}

// Item is one finding or program alert waiting to be pushed, as handed to a channel for
// rendering.
type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets holds resolved asset display names (such as domain/IP). Filled in by the
	// server layer -- this package does not touch the database and cannot get the
	// names itself.
	Assets []string
	// DetailURL is the finding (or, for a program alert, program) detail back-link; empty
	// means public_base_url is not configured and the link is omitted when rendering.
	DetailURL string
	// Only used by status-change events; when both are non-empty the item renders as
	// "Pending -> Fixed".
	FromStatus string
	ToStatus   string

	// Kind is the event kind. Program alerts (see IsProgram) are rendered by their
	// headline in Name and the lines in Summary; FindingID, VulnClass and Assets stay empty.
	Kind string
	// Program, Platform and ProgramURL are the structured facts behind a program alert,
	// kept for webhook templates; the human text is already in Name and Summary.
	Program    string
	Platform   string
	ProgramURL string
}

// IsStatusChange reports whether this item is a status-change event.
func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title returns the display title for the item: the human-assigned name first, falling
// back to the vulnerability class, and to a placeholder when both are empty -- never an
// empty title. A program alert falls back to its program name instead, so it never calls
// itself a finding.
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.IsProgram() {
		if i.Program != "" {
			return i.Program
		}
		return "(untitled program alert)"
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(untitled finding)"
}

// Message is the complete content of one channel send.
type Message struct {
	// Length 1 for a single push; a whole batch for a digest push.
	// An empty slice is invalid; callers must guarantee at least one item.
	Items []Item
	// Batch=true renders a digest message (different title, includes the time window
	// and the item count).
	Batch bool
	// WindowMinutes is the digest period in minutes; only used for the "in the last N
	// minutes" wording when Batch=true. Deliberately passed in from configuration
	// rather than computed with time.Since at render time: rendering stays
	// deterministic, which keeps it testable.
	WindowMinutes int
	// HomeURL is the platform panel address (global public_base_url); empty means no
	// panel entry is included.
	HomeURL string
}
