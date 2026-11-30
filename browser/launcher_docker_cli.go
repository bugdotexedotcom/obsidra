package browser

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// dockerCLIRunner is the production DockerCommandRunner: it drives the real
// docker CLI. Tests inject their own runner, so this file is the only place an
// engine deployment depends on a docker binary being present.
type dockerCLIRunner struct{}

// NewDockerCLIRunner returns the runner that invokes the docker CLI.
func NewDockerCLIRunner() DockerCommandRunner { return (&dockerCLIRunner{}).run }

// NewDockerCLILauncher returns the container launcher driving the real docker
// CLI with the given deployment shape.
func NewDockerCLILauncher(cfg DockerLaunchConfig) Launcher {
	return NewDockerLauncherWithConfig(NewDockerCLIRunner(), cfg)
}

func (r *dockerCLIRunner) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// stderr is docker's own diagnostics: it carries container status and
		// daemon errors, never engine secrets (the environment travels in a
		// file and the argv never holds a bearer).
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 512 {
			detail = detail[:512] + "…"
		}
		if detail == "" {
			return "", fmt.Errorf("docker %s: %w", args[0], err)
		}
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, detail)
	}
	return stdout.String(), nil
}
