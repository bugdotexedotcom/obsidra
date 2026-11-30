// Channel field tables and config value parsing helpers.
//
// Split from the page because this is **data**, not view: it describes which fields each
// channel has, which control each one needs, and the two-way conversion between form text
// and config values (JSON). With its own file, adding a channel only touches this file;
// the page itself never changes.
// Display names for channel kinds. Frontend-only: they are copy the backend never needs.
export const KIND_LABEL: Record<string, string> = {
  dingtalk: "DingTalk",
  feishu: "Feishu",
  wecom: "WeCom",
  webhook: "Generic webhook",
  telegram: "Telegram",
  email: "Email",
};

// Config field definitions per channel.
//
// The field table lives on the frontend rather than a backend-provided schema on purpose:
// the backend only validates (required/format), while the UI needs layout and control types -
// different concerns. The one coupling point is secret_keys, which tells us which fields
// render as password inputs, since only the channel implementation knows which values count
// as credentials (WeCom's entire webhook is a credential, DingTalk's is one secret among
// several). A missing entry when adding a channel leaves the form blank instead of failing
// silently (hasFields below flags it).
export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
}
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = {
  dingtalk: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://oapi.dingtalk.com/robot/send?access_token=...",
    },
    {
      key: "secret",
      label: "Signing secret",
      kind: "password",
      help: 'Set when the bot\'s security setting is "Sign"; leave empty for "Custom keyword" or no security setting',
    },
  ],
  feishu: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
    },
    {
      key: "secret",
      label: "Signature secret",
      kind: "password",
      help: "Set when the bot has signature verification on; otherwise leave empty",
    },
  ],
  wecom: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
    },
  ],
  webhook: [
    { key: "url", label: "Target URL", kind: "text", placeholder: "https://your-endpoint.example.com/hook" },
    {
      key: "method",
      label: "Method",
      kind: "select",
      options: [
        { value: "POST", label: "POST (with body)" },
        { value: "PUT", label: "PUT (with body)" },
        { value: "PATCH", label: "PATCH (with body)" },
        { value: "GET", label: "GET (no body)" },
      ],
    },
    {
      key: "headers",
      label: "Custom headers",
      kind: "kv",
      help: "One KEY=VALUE per line, e.g. Authorization=Bearer xxx",
    },
    {
      key: "body_template",
      label: "Body template",
      kind: "textarea",
      help:
        "Leave empty to use the built-in default template. Variables: {{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}, " +
        "plus .Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel under range .Items; " +
        "program alerts also set .Kind/.IsProgram/.Program/.Platform/.ProgramURL (their .Name is the headline, .Summary the asset lines). " +
        "For strings use {{json .Xxx}} rather than {{.Xxx}}, or quotes in a title break the JSON.",
    },
  ],
  telegram: [
    { key: "bot_token", label: "Bot Token", kind: "password", placeholder: "123456:ABC-DEF..." },
    { key: "chat_id", label: "Chat ID", kind: "text", placeholder: "-1001234567890" },
    {
      key: "base_url",
      label: "API base URL",
      kind: "text",
      placeholder: "https://api.telegram.org",
      help: "Leave empty for the official endpoint; set it for a self-hosted Bot API proxy",
    },
  ],
  email: [
    { key: "host", label: "SMTP host", kind: "text", placeholder: "smtp.example.com" },
    {
      key: "port",
      label: "Port",
      kind: "number",
      placeholder: "587",
      help: "587 uses STARTTLS; on 465 turn implicit TLS on",
    },
    { key: "username", label: "Username", kind: "text" },
    { key: "password", label: "Password / app token", kind: "password" },
    { key: "from", label: "From", kind: "text", placeholder: "obsidra@example.com" },
    { key: "to", label: "To", kind: "list", help: "Separate multiple addresses with commas" },
    {
      key: "tls",
      label: "Implicit TLS",
      kind: "switch",
      help: "On for port 465; keep off for 587 (STARTTLS is automatic)",
    },
  ],
};

// Platforms a channel can restrict program alerts to. The values are the platform ids the backend
// stores and validates (notify.ValidProgramPlatform); the labels are frontend copy.
export const PROGRAM_PLATFORMS = [
  { value: "hackerone", label: "HackerOne" },
  { value: "hackenproof", label: "HackenProof" },
  { value: "bugcrowd", label: "Bugcrowd" },
];

export const SEVERITY_OPTIONS = [
  { value: "", label: "Any severity" },
  { value: "low", label: "Low and up" },
  { value: "medium", label: "Medium and up" },
  { value: "high", label: "High and up" },
  { value: "critical", label: "Critical only" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
  onProgramEvents: boolean;
  programPlatforms: string[];
  programBountyOnly: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
  onProgramEvents: false,
  programPlatforms: [],
  programBountyOnly: false,
});

// parseKV parses a "one KEY=VALUE per line" textarea.
export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
// parseIDs parses a comma/whitespace separated id list.
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,\uFF0C]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
// parseKeywords parses a line/comma separated keyword list (vuln class names can
// contain spaces, so split on newlines or commas).
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,\uFF0C]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
