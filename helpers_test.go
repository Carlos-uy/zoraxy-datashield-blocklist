package main

// update applies a mutation to the configuration the way a restart with an edited config.yaml
// would, without touching the disk. The plugin itself never changes its configuration at runtime.
func (e *engine) update(mut func(*config) error) (newSources bool, err error) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	c := e.cfg.clone()
	if err := mut(&c); err != nil {
		return false, err
	}
	c.normalize()
	e.cfg = c
	return e.apply(c), nil
}

// persistConfig writes the engine's current configuration to config.yaml, as an administrator
// editing the file would, so that a new engine in the same directory starts with it.
func persistConfig(t interface {
	Helper()
	Fatal(...any)
}, e *engine) {
	t.Helper()
	if err := writeFileAtomic(e.path(configFile), renderConfig(e.config()), 0o600); err != nil {
		t.Fatal(err)
	}
}
