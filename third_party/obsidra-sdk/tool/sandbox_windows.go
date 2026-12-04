//go:build windows

package tool

import "os/exec"

func applySandboxCredential(cmd *exec.Cmd, uid, gid uint32) {}

func pathWithin(root, path string) bool { return true }
