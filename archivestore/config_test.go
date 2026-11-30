package archivestore

import "testing"

func TestFromEnvLocalAndInvalid(t *testing.T) {
	t.Setenv("OBSIDRA_ARCHIVE_STORAGE", "")
	store, err := FromEnv()
	if err != nil || store != nil {
		t.Fatalf("default must be local/no store: store=%v err=%v", store, err)
	}
	t.Setenv("OBSIDRA_ARCHIVE_STORAGE", "local")
	if store, err := FromEnv(); err != nil || store != nil {
		t.Fatalf("local: store=%v err=%v", store, err)
	}
	t.Setenv("OBSIDRA_ARCHIVE_STORAGE", "bogus")
	if _, err := FromEnv(); err == nil {
		t.Fatal("invalid backend must be an error, not a silent local fallback")
	}
}

func TestURIAndValidate(t *testing.T) {
	store := &Store{bucket: "b", prefix: "obsidra/tasks/"}
	uri := store.URI(7, 9, "abcdef")
	if uri != "s3://b/obsidra/tasks/task-7-9-abcdef.tar.zst" {
		t.Fatalf("URI=%q", uri)
	}
	if err := store.Validate(uri); err != nil {
		t.Fatal(err)
	}
	if err := store.Validate("s3://other/obsidra/tasks/x"); err == nil {
		t.Fatal("foreign bucket must be rejected")
	}
}
