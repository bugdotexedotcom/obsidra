"use client";

import * as React from "react";

import {
  CpuIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  KeyRoundIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { OOBSettings, Settings } from "@/lib/types";

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [accountAutoApprove, setAccountAutoApprove] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Where operating constraints get injected (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // Experimental: noa context compaction (off by default).
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // Frontend-only preference: not via /api/settings, read and written straight to localStorage.
  const sendMode = useChatSendMode();
  // Out-of-band collaborator (blind SSRF/XXE/RCE proof). Separate from /api/settings because a
  // partial update must leave the fields it does not name alone.
  const [oob, setOob] = React.useState<OOBSettings | null>(null);
  const [oobPublicURL, setOobPublicURL] = React.useState("");
  const [oobDNSAddr, setOobDNSAddr] = React.useState("");
  const [savingOob, setSavingOob] = React.useState(false);

  const applyOob = React.useCallback((next: OOBSettings) => {
    setOob(next);
    setOobPublicURL(next.public_url ?? "");
    setOobDNSAddr(next.dns?.addr ?? "");
  }, []);

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setAccountAutoApprove(!!s.account_auto_approve);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("Concurrency must be an integer greater than 0");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("Work agent concurrency saved (applies to tasks started afterwards)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("Python interpreter settings saved");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    api
      .oobSettings()
      .then(applyOob)
      .catch(() => undefined);
  }, [apply, applyOob]);

  const saveOobSettings = () => {
    setSavingOob(true);
    api
      .setOOBSettings({ public_url: oobPublicURL.trim(), dns_addr: oobDNSAddr.trim() })
      .then((next) => {
        applyOob(next);
        toast.success(
          next.dns.enabled ? "Out-of-band settings saved · DNS listener is running" : "Out-of-band settings saved",
        );
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingOob(false));
  };

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleAccountAutoApprove = (v: boolean) => {
    setAccountAutoApprove(v); // optimistic
    api
      .setSettings({ account_auto_approve: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? "Test-account provisioning runs without asking (delete and credential reveal still ask)"
            : "Every test-account action asks again",
        );
      })
      .catch((e) => {
        setAccountAutoApprove(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Agent traffic auto-binding enabled" : "Agent traffic auto-binding disabled");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? "noa context compaction enabled (applies to later runs)"
            : "noa context compaction disabled (back to built-in compaction)",
        );
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("Web search settings saved");
      })
      .catch((e) => {
        toast.error("Save failed: " + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("Brave API key saved");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("Tavily API key saved");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "Egress proxy saved" : "Egress proxy cleared (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "Global proxy saved" : "Global proxy cleared (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`Search test passed · ${r.backend} returned ${r.count} results`);
        else toast.error("Search test failed: " + (r.error || "unknown error"));
      })
      .catch((e) => toast.error("Search test failed: " + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader
        size="compact"
        eyebrow="System / Settings"
        title="System settings"
        accent="console"
        description="Runtime switches for this hunter instance"
      />

      {/* Columns rather than grid: the web search card is several times taller than the rest and
          changes height with the selected backend (the brave/tavily key inputs render
          conditionally). A grid would stretch every row to the tallest card and leave big empty
          gaps, while columns balance by content height. Spacing comes from mb, not gap: in a
          multi-column layout column-gap only covers columns, so children own their row spacing. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Traffic capture
            </CardTitle>
            <CardDescription>
              When on, all agent HTTP traffic is recorded in full through the recording proxy, and agents get the
              traffic_search / traffic_get tools and proxy config injected (the prompt mentions the proxy).
              <br />
              Off by default, nothing is recorded: agents get
              <b>no</b> proxy config or traffic tools, and the prompt <b>omits</b> proxy details. Toggling rebuilds
              agents immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture
                ? "On · recording traffic and injecting the proxy"
                : "Off · not recording or injecting the proxy"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent traffic auto-binding
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              Off by default. When on, the report agent triggered by a new finding checks existing HTTP
              requests/responses and links the matching traffic before writing the report.
              <b>Reading packets and the extra tool calls increase token usage.</b>
              <br />
              Over plain TCP, without capture, or with no matching traffic it still reports normally. This switch does
              not affect traffic capture, manual binding or viewing saved evidence. It applies to the next agent turn;
              once off, new automatic bindings are rejected immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "On · increases token usage" : "Off · manual binding still works"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Global proxy
            </CardTitle>
            <CardDescription>
              All agents' <b>target traffic</b> egresses through this proxy (hides the source IP / pivots). Supports{" "}
              <b>http / https / socks5</b>, optionally with <code>user:pass</code> auth. Empty = direct.
              <br />
              With <b>traffic capture</b> on it sits <b>upstream</b> of the recording proxy (traffic is still recorded
              in full, then egresses through it); with capture off it is injected into the agent's bash / WebFetch
              egress. Independent of the web search proxy and the LLM proxy.
              <br />
              <b>Note</b>: with capture <b>off</b>, socks5 depends on each CLI tool honoring <code>ALL_PROXY</code>{" "}
              (curl works, some tools ignore it). If you mainly use socks5, turn traffic capture on - that path dials
              through the MITM itself, so tools need no support and it works reliably.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              Proxy URL
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 or http://host:port (empty = direct)"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                Save
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim()
                ? "Set · all target traffic egresses through this proxy"
                : "Not set · target traffic connects directly"}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Out-of-band collaborator
            </CardTitle>
            <CardDescription id="oob-description">
              A blind SSRF, XXE, command injection or template injection cannot be proven from the response: the proof
              is that the target called back. Agents mint a token with <code>oob_create</code>, embed the URL in the
              payload, and read the hit with <code>oob_hits</code>. A blind-class finding is <b>quarantined</b> until a
              callback is recorded against its token.
              <br />
              The <b>public URL</b> must be reachable from the internet (through the reverse proxy or a tunnel); without
              it tokens can be minted but no payload can call home. Tokens are 16 random bytes: an unknown token is
              answered exactly like a missing path, and a hit is always filed against the task that minted it.
              <br />
              The <b>DNS listener</b> is optional and catches payloads that resolve a name but cannot open HTTP (UNC
              paths, JNDI, external DTDs). It binds the given address and answers <b>A 127.0.0.1</b> for live tokens;
              point the callback zone&rsquo;s NS record at this host. Port 53 is commonly taken on a host by
              systemd-resolved, so leave it empty unless you have published it.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="oob-public-url" className="text-xs">
                Public callback URL
              </Label>
              <Input
                id="oob-public-url"
                placeholder="https://collab.example.com"
                value={oobPublicURL}
                disabled={!loaded || savingOob}
                aria-describedby="oob-description"
                onChange={(e) => setOobPublicURL(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                {oob?.public_url ? (
                  <>
                    Embedded as <code>{oob.public_url}/oob/&lt;token&gt;</code>.
                  </>
                ) : (
                  "Not configured: agents are told to report blind classes honestly instead of inventing a URL."
                )}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="oob-dns-addr" className="text-xs">
                DNS listen address <span className="text-muted-foreground">(empty = off)</span>
              </Label>
              <Input
                id="oob-dns-addr"
                placeholder=":53"
                value={oobDNSAddr}
                disabled={!loaded || savingOob}
                onChange={(e) => setOobDNSAddr(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                {oob?.dns?.enabled ? (
                  <>
                    Listening on <code>{oob.dns.addr}</code>
                    {oob.dns.zone ? (
                      <>
                        {" "}
                        · zone <code>{oob.dns.zone}</code> · payload name <code>{oob.dns.name_hint}</code>
                      </>
                    ) : null}
                    {oob.dns.ready ? null : " · add a public URL so payloads know the zone"}
                  </>
                ) : (
                  "Disabled. A DNS payload needs both a listener and a public URL."
                )}
              </p>
            </div>
            <div className="flex justify-end">
              <Button size="sm" onClick={saveOobSettings} disabled={!loaded || savingOob}>
                {savingOob ? "Saving" : "Save"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Operating constraint injection
            </CardTitle>
            <CardDescription>
              When on, each task's <b>operating constraints</b> (the allow/deny entries kept under Operating constraints
              in the task overview) are appended to the matching agent's system prompt to bound the exploration (e.g.
              "only the current port", "no brute force").
              <br />
              You can inject into the <b>planner</b> and the <b>worker</b> separately ; both are on by default. Changes
              apply immediately (read on the next turn), no agent rebuild needed. Once off, that agent no longer sees
              the constraints.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                Inject into planner{injectPlanner ? " · on" : " · off"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                Inject into worker{injectWorker ? " · on" : " · off"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" />
              Test-account provisioning approval
            </CardTitle>
            <CardDescription id="account-auto-approve-description">
              <b>obsidra_test_account</b> creates logins on the target and keeps their verification mail. Registering,
              importing, verifying and checking mail normally wait for your approval on every call; with this on, an
              unattended task may do those inside the task's declared scope without stopping (off-scope hosts are still
              refused).
              <br />
              <b>Deleting an account and revealing its credentials always ask.</b> The switch is read on every call, so
              it applies immediately, and every auto-allowed action is written to the approval history.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="account-auto-approve" className="text-sm font-normal text-muted-foreground">
              {accountAutoApprove ? "On · provisioning runs without asking" : "Off · every account action asks"}
            </Label>
            <Switch
              id="account-auto-approve"
              aria-describedby="account-auto-approve-description"
              checked={accountAutoApprove}
              disabled={!loaded}
              onCheckedChange={toggleAccountAutoApprove}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              Experimental
            </CardTitle>
            <CardDescription>
              Mechanisms still being validated, off by default. They can change agent behavior or affect stability;
              enable them once you understand the impact.
              <br />
              <b>noa context compaction</b>: the model compacts long conversation history itself (SDK 0.4.0). With it
              on, the four agent types on the platform (<b>planner / worker / main agent / chat</b>) hand context to noa
              instead of the built-in compaction, and compacted originals are archived in the task working directory for
              later review. Changes apply immediately (to runs started afterwards), no agent rebuild needed; switching
              off restores the built-in compaction at once.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa context compaction{noaCompaction ? " · on" : " · off"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              Web search
            </CardTitle>
            <CardDescription>
              This is web search's <b>master switch and source config</b>. Only with it on can you enable
              <b>web_search</b> in <b>each agent's config</b> (returns titles/links/snippets only, no page fetch;
              WebFetch does the fetching). Web search does <b>not</b> go through the recording proxy and is independent
              of traffic capture.
              <br />
              Sources: <b>DuckDuckGo (ddgs)</b> (no key), <b>Brave (free tier)</b> (needs a Brave API key),{" "}
              <b>Tavily</b> (needs a Tavily API key) or <b>DeepSeek</b> (reuses the current LLM config). With the master
              switch off, no agent can use web search.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "Master switch on · enable it per agent config" : "Off · agents cannot enable web search"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">Search source</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="Select a source" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo (ddgs · free, no key)</SelectItem>
                    <SelectItem value="brave-free">Brave (free tier · needs key)</SelectItem>
                    <SelectItem value="tavily">Tavily (needs key)</SelectItem>
                    <SelectItem value="deepseek">DeepSeek (official)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek built-in web search</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  This source reuses the <b>currently active LLM config</b>, so it works{" "}
                  <b>only with official DeepSeek models</b>, and that config <b>must use the anthropic protocol</b>-
                  DeepSeek's OpenAI-protocol endpoint has no server-side search. This source may stop working after an
                  LLM config switch.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Unlike other sources, the search runs <b>on DeepSeek's servers</b>: each search costs an extra model
                  call (token cost), the request does <b>not</b> use the egress proxy above and is <b>not</b> recorded
                  as traffic; results carry <b>titles and links only</b>
                  (no snippets), so use WebFetch when you need the page itself.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  The system does not enforce those conditions; use the Test search button below to confirm it works.
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">Set</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "Set (leave empty to keep)" : "Enter Brave API key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    Brave is selected but no key is set yet - web search stays off until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">Set</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "Set (leave empty to keep)" : "Enter Tavily API key (tvly-...)"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    Tavily is selected but no key is set yet - web search stays off until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">Sign up and get an API key at https://tavily.com.</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  Egress proxy (optional)
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port or socks5://host:port (empty = direct)"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    Save
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  Separate egress proxy used only to reach the search endpoint (VPN/SOCKS and similar). Independent of
                  the recording MITM proxy; used when the network is otherwise unreachable.
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  Run one real search for "test" with the current config (source + proxy + key) to check it works.
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "Testing..." : "Test search"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Custom scripts · Python interpreter
            </CardTitle>
            <CardDescription>
              Custom <b>script</b> tools use it to run Python. It is detected at startup (python3 first); you can
              hard-code a venv or a specific version's absolute path here, and empty means detect at run time.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3 (empty = auto-detect)"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                Detect again
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              Work concurrency · work agents
            </CardTitle>
            <CardDescription>
              How many work agents run concurrently per task (default 3). Higher means more parallel probing and higher
              cost. Changes apply <b>to tasks started afterwards</b>; running tasks are unaffected.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              Chat send key
            </CardTitle>
            <CardDescription>
              The chat page and the task detail main-agent box share this setting; it applies immediately, no save
              needed.
              <br />
              This preference lives <b>in this browser only</b> and is not synced to the account; switching browsers or
              clearing site data resets it.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              Send with
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
