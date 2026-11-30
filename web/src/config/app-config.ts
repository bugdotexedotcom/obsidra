import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Obsidra",
  version: packageJson.version,
  copyright: `© ${currentYear}, Obsidra.`,
  meta: {
    title: "Obsidra - Autonomous Black Box Bug Bounty Hunter",
    description: "Autonomous black-box bug bounty console for scope, recon, findings, evidence and reports.",
  },
};
