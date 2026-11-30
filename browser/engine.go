package browser

import "fmt"

// A Backend drives a session; a LaunchPlanner renders how its process starts.
// Production registration needs one value that is both, so the supervisor can
// plan a launch for the lease and then talk to the engine it started.

// launchableEngine couples a backend with the planner that renders its launch.
type launchableEngine struct {
	Backend
	planner LaunchPlanner
}

// LaunchPlan implements LaunchPlanner by delegating to the engine's planner.
func (e *launchableEngine) LaunchPlan(cfg SessionConfig) LaunchSpec {
	return e.planner.LaunchPlan(cfg)
}

// NewObscuraCDPEngine returns the Obscura CDP backend registered with the
// planner for its container launch. The endpoint given here is only a fallback:
// the supervisor derives a per-lease endpoint from the launch plan and hands it
// to the backend through the session config.
func NewObscuraCDPEngine(endpoint string, cfg ObscuraCDPConfig) (Backend, error) {
	backend, err := NewObscuraCDP(endpoint)
	if err != nil {
		return nil, err
	}
	planner, err := NewObscuraCDPLaunchPlanner(cfg)
	if err != nil {
		return nil, err
	}
	return &launchableEngine{Backend: backend, planner: planner}, nil
}

// NewPlaywrightMCPEngine returns the Playwright MCP backend registered with the
// planner for its local process launch.
func NewPlaywrightMCPEngine(endpoint, workspace string, cfg PlaywrightMCPConfig) (Backend, error) {
	backend, err := NewPlaywrightMCP(endpoint, workspace)
	if err != nil {
		return nil, err
	}
	planner, err := NewPlaywrightMCPLaunchPlanner(cfg)
	if err != nil {
		return nil, err
	}
	return &launchableEngine{Backend: backend, planner: planner}, nil
}

// Launchable reports whether a backend can be launched (it implements
// LaunchPlanner). Registration rejects a backend that cannot, so a deployment
// cannot register an engine that would fail every launch with a typed error.
func Launchable(b Backend) bool {
	_, ok := b.(LaunchPlanner)
	return ok
}

// ErrEngineNotLaunchable is returned when a registered engine cannot be planned.
var ErrEngineNotLaunchable = fmt.Errorf("%w: the registered engine has no launch plan", ErrSupervisorNotLaunchable)
