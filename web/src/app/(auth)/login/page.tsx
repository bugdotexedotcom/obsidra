"use client";

import { useEffect, useRef, useState } from "react";

import { useRouter } from "next/navigation";

import { AlertTriangle, ShieldCheck } from "lucide-react";

import { AnimatedWords } from "@/components/fx/animated-words";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

import { AuthShell } from "../_components/auth-shell";

export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [agreed, setAgreed] = useState(false);
  const [termsOpen, setTermsOpen] = useState(false);
  const [readToEnd, setReadToEnd] = useState(false);
  const termsBodyRef = useRef<HTMLDivElement>(null);
  const termsTriggerRef = useRef<HTMLButtonElement>(null);

  // "Agree" is only enabled once the terms are scrolled to the end (or fit without scrolling).
  function handleTermsScroll() {
    const el = termsBodyRef.current;
    if (!el) return;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 8) setReadToEnd(true);
  }

  useEffect(() => {
    if (!termsOpen) return;
    // Reset on open and handle the case where the content already fits, so no scroll fires.
    setReadToEnd(false);
    const el = termsBodyRef.current;
    if (el && el.scrollHeight <= el.clientHeight + 8) setReadToEnd(true);
  }, [termsOpen]);

  useEffect(() => {
    // Already signed in: go straight to the main UI (static export, so no middleware redirect).
    const token = auth.getToken();
    if (token) {
      // localStorage may still hold a token while the cookie is gone. Re-sync it, then make
      // a fresh request, so the server guard or a cached route cannot bounce us back to
      // this still-checking login page.
      auth.setToken(token);
      window.location.replace("/function/tasks");
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) router.replace("/setup");
      })
      .catch(() => setError("Cannot reach the backend"))
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agreed) {
      setError("Read and accept the Terms of Use first");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.login("obsidra", password);
      auth.setToken(token);
      window.location.replace("/function/tasks");
    } catch {
      setError("Incorrect username or password");
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <AuthShell>
        <div role="status" aria-live="polite" className="flex items-center gap-3">
          <span aria-hidden="true" className="size-1.5 rounded-full bg-signal" />
          <span className="font-mono text-[10px] uppercase leading-none tracking-[0.16em] text-muted-foreground">
            Checking sign-in status
          </span>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <div className="space-y-8">
        <div style={{ animation: "reveal-up 0.62s cubic-bezier(0.22, 1, 0.36, 1) both" }}>
          <div className="eyebrow">Access control</div>
          <h1 className="mt-4 text-[32px] font-semibold leading-[1.05] tracking-[-0.035em] sm:text-[36px]">
            <AnimatedWords text="Sign in" gradient />
          </h1>
          <p className="mt-3 max-w-sm text-sm leading-relaxed text-muted-foreground">Sign in to the hunter console.</p>
          <div className="signal-rule mt-6" />
        </div>

        <div style={{ animation: "reveal-up 0.62s cubic-bezier(0.22, 1, 0.36, 1) 80ms both" }}>
          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <div className="space-y-2">
              <Label htmlFor="username" className="text-[13px]">
                Username
              </Label>
              <Input id="username" value="obsidra" readOnly className="h-11 bg-muted/60 text-muted-foreground" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password" className="text-[13px]">
                Password
              </Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                autoFocus
                autoComplete="current-password"
                className="h-11"
              />
            </div>
            <div className="flex items-start gap-2.5">
              <Checkbox
                id="agree-terms"
                checked={agreed}
                onCheckedChange={(v) => setAgreed(v === true)}
                className="mt-0.5"
              />
              <Label htmlFor="agree-terms" className="text-[13px] font-normal leading-relaxed text-muted-foreground">
                I have read and accept the{" "}
                <button
                  ref={termsTriggerRef}
                  type="button"
                  onClick={() => setTermsOpen(true)}
                  className="font-medium text-signal underline decoration-signal/40 underline-offset-4 hover:decoration-signal"
                >
                  Terms of Use
                </button>
              </Label>
            </div>
            {error && (
              <p role="alert" className="text-sm leading-relaxed text-[#b42345] dark:text-destructive">
                {error}
              </p>
            )}
            <Button
              type="submit"
              className="h-11 w-full disabled:bg-muted disabled:text-muted-foreground disabled:opacity-100"
              style={loading ? { opacity: 1 } : undefined}
              aria-busy={loading}
              disabled={loading || !password || !agreed}
            >
              {loading ? "Signing in..." : "Sign in"}
            </Button>
          </form>
        </div>
      </div>

      <Dialog open={termsOpen} onOpenChange={setTermsOpen}>
        <DialogContent
          className="gap-0 p-0 sm:max-w-2xl"
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            termsTriggerRef.current?.focus();
          }}
        >
          <DialogHeader className="flex-row items-center gap-3 border-b px-6 py-4">
            <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <ShieldCheck className="size-5" />
            </div>
            <div className="space-y-0.5">
              <DialogTitle className="text-base">Obsidra Terms of Use and Disclaimer</DialogTitle>
              <p className="text-xs text-muted-foreground">
                Version v1.0 · Effective 2026-09-18 · Read all of the terms below before signing in
              </p>
            </div>
          </DialogHeader>

          <div
            ref={termsBodyRef}
            onScroll={handleTermsScroll}
            className="max-h-[60vh] space-y-5 overflow-y-auto px-6 py-5 text-sm leading-relaxed text-muted-foreground"
          >
            <p className="rounded-lg border bg-muted/40 p-3 text-foreground/80">
              These Terms of Use and Disclaimer (the "Terms") are an agreement between you and the Obsidra author and
              contributors on use of this software. Read them carefully and make sure you understand every clause,
              especially the disclaimers, liability limits and prohibitions marked in bold or highlighted blocks.
              <span className="font-medium text-foreground">
                {" "}
                Once you download, install, access or otherwise use this software, you are deemed to have read,
                understood and accepted all of these Terms.
              </span>
            </p>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  1
                </span>
                Definitions and open-source license
              </h4>
              <p className="pl-7">
                Obsidra is an open-source program released under the GNU Affero General Public License v3.0 (AGPL-3.0).
                You may use, copy, modify and distribute it freely under that license, but any derivative work
                (including a network service offered to third parties) must also be released under AGPL-3.0 with its
                full source code made available to users. The complete AGPL-3.0 terms are in the bundled LICENSE file.
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  2
                </span>
                Permitted use
              </h4>
              <p className="pl-7">
                This software is for personal study, code research, exploring security concepts and technical
                verification in a local isolated environment you set up yourself: non-offensive, non-destructive uses
                such as learning, academic research and code review. Apart from what this section expressly permits, you
                may not use it for any other purpose.
              </p>
            </section>

            <section className="space-y-2">
              <h4 className="flex items-center gap-2 font-medium text-destructive">
                <span className="flex size-5 items-center justify-center rounded-md bg-destructive/10 text-xs font-semibold text-[#b42345] dark:text-destructive">
                  3
                </span>
                <AlertTriangle className="size-4" />
                Prohibited conduct
              </h4>
              <ul className="ml-7 list-decimal space-y-1.5 rounded-lg border border-destructive/20 bg-destructive/5 p-3 pl-8 text-foreground/80 marker:text-destructive/70">
                <li>
                  Scanning, probing, exploiting or attacking any system outside a program scope you are authorized to
                  test, or any system you do not own and have written permission to assess.
                </li>
                <li>Any real bug bounty engagement without a verified program scope and authorization.</li>
                <li>
                  Unauthorized intrusion, data theft, extortion, denial of service (DoS/DDoS), or any destructive or
                  criminal activity.
                </li>
                <li>
                  Removing, altering or bypassing any copyright, license or security notice in the software or its
                  output.
                </li>
                <li>
                  Any conduct that violates the laws, regulations or regulatory requirements of your country or region.
                </li>
              </ul>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  4
                </span>
                Intellectual property
              </h4>
              <p className="pl-7">
                Copyright and related intellectual property in this software belong to the project author and
                contributors, who grant you rights within the scope of AGPL-3.0. Apart from the rights that license
                expressly grants, these Terms grant you no other rights, express or implied.
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  5
                </span>
                Data and privacy
              </h4>
              <p className="pl-7">
                This is self-hosted open-source software: the author runs no centralized service and never collects or
                uploads your usage data. All data you create, process or touch while using it stays under your control,
                and you are responsible for its legality and security; any consequence of mishandling it is yours.
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  6
                </span>
                Compliance and legal liability
              </h4>
              <p className="pl-7">
                You are responsible for complying with all laws and regulations of your country or region on
                cybersecurity, data security, personal information protection and computer crime (in mainland China this
                includes the Cybersecurity Law, Data Security Law, Personal Information Protection Law and the relevant
                judicial interpretations).
                <span className="font-medium text-foreground">
                  {" "}
                  You alone bear all legal liability and consequences arising from any breach of those laws or of these
                  Terms; the project author and contributors are not responsible for them.
                </span>
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  7
                </span>
                Disclaimer and limitation of liability
              </h4>
              <p className="pl-7">
                This software is provided "as is" and "as available", with no express or implied warranty, including
                merchantability, fitness for a particular purpose, accuracy and non-infringement. To the fullest extent
                the law allows, the author and contributors are not liable for any direct, indirect, incidental, special
                or consequential loss arising from use of or inability to use the software (however it was used),
                including data loss, system damage, business interruption, lost profits or legal disputes.
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  8
                </span>
                Changes and final interpretation
              </h4>
              <p className="pl-7">
                The author may update these Terms from time to time as laws change or the project evolves. The updated
                version ships with a release and takes effect when published, and continued use of the software means
                you accept the revision. To the extent the law allows, the project author has the final say on
                interpreting these Terms. If any clause is held invalid, the remaining clauses stay in effect.
              </p>
            </section>
          </div>

          <DialogFooter className="mx-0 mb-0 flex-col items-stretch gap-2 rounded-b-xl px-6 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs text-muted-foreground">
              {readToEnd ? "You have read all the terms" : "Scroll to the end of the terms to confirm"}
            </p>
            <DialogClose asChild>
              <Button
                type="button"
                disabled={!readToEnd}
                onClick={() => {
                  setAgreed(true);
                  setError("");
                }}
              >
                I have read and accept all terms
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </AuthShell>
  );
}
