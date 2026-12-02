package main

// One-off operator helper: add an LLM profile through the same code path the
// server uses (config.MasterKey + db.SaveProfile), so the api key is sealed
// with the live master key instead of hand-written ciphertext.
//
//	OBSIDRA_PG_DSN=... OBSIDRA_MASTER_KEY_FILE=... ./addprofile \
//	  -name ... -base ... -model ... -key ... [-session-header ...] [-stream=true]
import (
	"flag"
	"fmt"
	"os"

	"obsidra/config"
	"obsidra/db"
)

func main() {
	name := flag.String("name", "", "profile name")
	base := flag.String("base", "", "base url")
	model := flag.String("model", "", "model id")
	key := flag.String("key", "", "api key")
	format := flag.String("format", "openai", "wire format")
	sessionHeader := flag.String("session-header", "", "session header key (e.g. x-opencode-session)")
	stream := flag.Bool("stream", true, "streaming (SSE)")
	priority := flag.Int("priority", 5, "failover priority")
	contextK := flag.Int("context-k", 200, "context window in K")
	flag.Parse()
	if *name == "" || *model == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "name, model and key are required")
		os.Exit(2)
	}

	dsn, _, err := db.DSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "dsn:", err)
		os.Exit(1)
	}
	d, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer d.Close()
	if mk, err := config.MasterKey(); err != nil {
		fmt.Fprintln(os.Stderr, "master key:", err)
		os.Exit(1)
	} else if len(mk) > 0 {
		d.SetMasterKey(mk)
	}

	id, err := d.SaveProfile(&db.LLMProfile{
		Name:             *name,
		Format:           *format,
		BaseURL:          *base,
		Model:            *model,
		APIKey:           *key,
		Streaming:        *stream,
		Priority:         *priority,
		ContextWindowK:   *contextK,
		SessionHeaderKey: *sessionHeader,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "save:", err)
		os.Exit(1)
	}
	fmt.Printf("created profile %d\n", id)
}
