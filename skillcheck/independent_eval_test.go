package skillcheck

import (
	"fmt"
	"path/filepath"
	"testing"

	"obsidra-sdk/skill"
)

// independentTasks are written the way a hunter describes work, not by reading skill
// frontmatter. They are deliberately kept out of the routing-probe table: if the
// library only routes to description-derived phrasings, this set shows it.
var independentTasks = []struct {
	task string
	want string
}{
	{"I found a parameter that returns another user's invoice when I change the number", "idor"},
	{"the profile update accepts a role field the UI hides", "mass-assignment"},
	{"a cookie decodes to JSON and the server trusts it", "insecure-deserialization"},
	{"a quote in the search box produces a database error page", "sql-injection"},
	{"the app fetched my URL and returned an internal service banner", "ssrf"},
	{"uploading a file with a .jsp extension returns a stored path", "insecure-file-uploads"},
	{"the XML endpoint expands my entity into /etc/passwd", "xxe"},
	{"a second Content-Length lets me slip a request past the proxy", "http-request-smuggling"},
	{"the password reset token still works after I use it", "password-reset-flow-attacks"},
	{"I can redeem the same coupon twice when both requests arrive together", "race-conditions"},
	{"the admin page loads if I call its API with my normal session", "broken-function-level-authorization"},
	{"my HTML renders in the comment field and an admin sees it", "xss"},
	{"the JWT is accepted after I delete its signature", "authentication-jwt"},
	{"the redirect_uri sends my authorization code to my own site", "oauth"},
	{"the cache stored my header value and served it to another user", "cache-poisoning"},
}

// TestIndependentRoutingEval measures discovery on language the library did not author.
func TestIndependentRoutingEval(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := skill.LoadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	top1, top3 := 0, 0
	var miss3, miss1 []string
	for _, task := range independentTasks {
		matches := reg.Search(task.task, "", 3)
		found := -1
		for i, m := range matches {
			if m.Name == task.want {
				found = i
				break
			}
		}
		switch {
		case found == 0:
			top1++
			top3++
		case found > 0:
			top3++
			miss1 = append(miss1, fmt.Sprintf("%q: want %s at #1, got #%d", task.task, task.want, found+1))
		default:
			names := []string{}
			for _, m := range matches {
				names = append(names, m.Name)
			}
			miss3 = append(miss3, fmt.Sprintf("%q: want %s, got %v", task.task, task.want, names))
		}
	}
	t.Logf("independent eval: top-1 %d/%d, top-3 %d/%d", top1, len(independentTasks), top3, len(independentTasks))
	for _, m := range miss1 {
		t.Logf("not first: %s", m)
	}
	for _, m := range miss3 {
		t.Logf("missed: %s", m)
	}
	// Floors are regression guards, not targets: below these the library is not
	// routing ordinary hunter language and the index needs data work, not probe edits.
	if top3*100 < len(independentTasks)*70 {
		t.Errorf("independent top-3 recall %d/%d is below the 70 percent floor", top3, len(independentTasks))
	}
	if top1*100 < len(independentTasks)*40 {
		t.Errorf("independent top-1 recall %d/%d is below the 40 percent floor", top1, len(independentTasks))
	}
}
