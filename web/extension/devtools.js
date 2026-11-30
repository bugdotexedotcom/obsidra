// Registers the panel. The panel itself does the work; this file only has to exist because
// Manifest V3 requires a devtools page to create panels from.
chrome.devtools.panels.create("Obsidra", "", "panel.html");
