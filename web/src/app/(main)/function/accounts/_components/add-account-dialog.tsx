"use client";

import * as React from "react";

import { PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

/** A task_id is optional: "none" means the account is not attributed to a scan. */
const NO_TASK = "none";

/** How a task is named in a picker: its name, else its description, else its id. */
export function taskLabel(task: Task): string {
  if (task.name?.trim()) return task.name;
  return task.description || `#${task.id}`;
}

/**
 * Manual add for an account the operator made outside a scan. The backend takes
 * bare hosts or absolute http(s) URLs; it requires at least one identifier.
 */
export function AddAccountDialog({ tasks, onAdded }: { tasks: Task[]; onAdded: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [host, setHost] = React.useState("");
  const [role, setRole] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [providerToken, setProviderToken] = React.useState("");
  const [taskID, setTaskID] = React.useState(NO_TASK);
  const [busy, setBusy] = React.useState(false);

  const reset = () => {
    setHost("");
    setRole("");
    setEmail("");
    setPassword("");
    setProviderToken("");
    setTaskID(NO_TASK);
  };

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (!next) reset();
  };

  async function submit() {
    setBusy(true);
    try {
      await api.addAccount({
        host: host.trim(),
        role: role.trim() || undefined,
        email: email.trim() || undefined,
        password: password || undefined,
        provider_token: providerToken || undefined,
        task_id: taskID === NO_TASK ? undefined : Number(taskID),
      });
      toast.success(`Added the test account for ${host.trim()}`);
      handleOpenChange(false);
      onAdded();
    } catch (cause) {
      toast.error(`Could not add the account: ${(cause as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  const hasIdentifier = email.trim() !== "" || password !== "" || providerToken !== "";
  const canSubmit = host.trim() !== "" && hasIdentifier && !busy;

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon aria-hidden="true" /> Add account
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Add a test account</DialogTitle>
          <DialogDescription>
            Record an account you created by hand. The secret is stored in the vault and shown only when you reveal it
            from the list.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="account-host">Host</Label>
            <Input
              id="account-host"
              placeholder="acme.test or https://app.acme.test"
              value={host}
              onChange={(event) => setHost(event.target.value)}
              className="font-mono"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="account-email">Email / identifier</Label>
              <Input
                id="account-email"
                placeholder="qa@acme.test"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                className="font-mono"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="account-role">Role</Label>
              <Input
                id="account-role"
                placeholder="e.g. customer"
                value={role}
                onChange={(event) => setRole(event.target.value)}
              />
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="account-password">Password</Label>
              <Input
                id="account-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="account-token">Provider token</Label>
              <Input
                id="account-token"
                value={providerToken}
                onChange={(event) => setProviderToken(event.target.value)}
                className="font-mono"
              />
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="account-task">Task (optional)</Label>
            <Select value={taskID} onValueChange={setTaskID}>
              <SelectTrigger id="account-task" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={NO_TASK}>No task</SelectItem>
                {tasks.map((task) => (
                  <SelectItem key={task.id} value={task.id}>
                    <span className="max-w-72 truncate" title={taskLabel(task)}>
                      {taskLabel(task)}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <p className="text-muted-foreground text-xs">
            A host plus at least one of email, password or provider token is required.
          </p>
        </div>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">Cancel</Button>
          </DialogClose>
          <Button onClick={() => void submit()} disabled={!canSubmit}>
            Add
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
