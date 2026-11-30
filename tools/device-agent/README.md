# Obsidra device agent (host)

Runs on the machine that owns the Android SDK/emulators. Obsidra (in its container) asks it
for a device when a task description names a mobile target; the agent boots an emulator,
waits for boot, installs the APK and returns the adb serial. No per-task operator action.

```bash
# once per host (add to launchd/systemd to survive reboots)
python3 tools/device-agent/device_agent.py \
  --data-root "$PWD/data" \
  --avd mobile-mcp-pixel \
  --port 8799 \
  --token "$OBSIDRA_DEVICE_TOKEN"
```

Configure Obsidra with the agent URL (and token, if set):

```bash
docker exec obsidra-postgres-1 psql -U obsidra -d obsidra -c \
  "INSERT INTO settings(key,value) VALUES ('mobile_device_agent_url','http://host.docker.internal:8799'),
                                          ('mobile_device_agent_token','<token>')
   ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;"
```

`/ensure` body: `{"apk":"mobile/<task>.apk","package":"com.example.app","avd":"..."}` (APK paths
are relative to `--data-root`, which is the host side of Obsidra's `/app/data`). Devices are
pooled and reused; `/release {"serial":"...","shutdown":true}` kills the emulator when needed.
