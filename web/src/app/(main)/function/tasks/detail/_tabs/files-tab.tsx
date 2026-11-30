"use client";

import * as React from "react";

import { ArrowLeftIcon, DownloadIcon, FileTextIcon, FolderIcon, Loader2Icon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, taskFileDownloadUrl } from "@/lib/api";
import type { TaskFileEntry } from "@/lib/types";

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function joinPath(dir: string, name: string): string {
  return dir ? `${dir}/${name}` : name;
}

// Read-only view of the task's work tree (what agents wrote into
// workDir/tasks/<id>), served by the confined task-file API.
export function FilesTab({ taskId }: { taskId: string }) {
  const [path, setPath] = React.useState("");
  const [entries, setEntries] = React.useState<TaskFileEntry[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    void api
      .taskFiles(taskId, path)
      .then((value) => {
        if (cancelled) return;
        setEntries(value.entries ?? []);
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed to load task files");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [taskId, path]);

  const segments = path ? path.split("/") : [];
  const parent = segments.slice(0, -1).join("/");

  return (
    <Card className="py-0">
      <CardHeader className="border-b px-4 py-2">
        <CardTitle className="flex items-center gap-2 text-sm font-medium">
          <FolderIcon className="size-4 text-primary" /> Work files
          <span className="text-muted-foreground text-xs font-normal">{path ? `/${path}` : "task root"}</span>
        </CardTitle>
        <CardDescription className="flex items-center gap-1 text-xs">
          <button
            type="button"
            className="rounded px-1 outline-none hover:underline focus-visible:underline disabled:opacity-40"
            disabled={!path}
            onClick={() => setPath("")}
          >
            root
          </button>
          {segments.map((segment, index) => (
            <React.Fragment key={joinPath(segments.slice(0, index).join("/"), segment)}>
              <span aria-hidden>/</span>
              <button
                type="button"
                className="rounded px-1 outline-none hover:underline focus-visible:underline"
                onClick={() => setPath(segments.slice(0, index + 1).join("/"))}
              >
                {segment}
              </button>
            </React.Fragment>
          ))}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col divide-y px-0">
        {path && (
          <div className="flex items-center px-4 py-1.5">
            <Button size="sm" variant="ghost" className="h-7" onClick={() => setPath(parent)}>
              <ArrowLeftIcon className="size-3.5" /> Up
            </Button>
          </div>
        )}
        {loading && (
          <p className="flex items-center gap-1.5 px-4 py-6 text-sm text-muted-foreground">
            <Loader2Icon className="size-3.5 animate-spin" /> Loading files
          </p>
        )}
        {!loading && error && <p className="px-4 py-6 text-sm text-red-500">{error}</p>}
        {!loading &&
          !error &&
          entries.map((entry) => {
            const entryPath = joinPath(path, entry.name);
            return entry.dir ? (
              <button
                key={entryPath}
                type="button"
                className="flex items-center gap-2 px-4 py-2 text-left hover:bg-muted/50"
                onClick={() => setPath(entryPath)}
              >
                <FolderIcon className="size-4 text-amber-500" />
                <span className="min-w-0 flex-1 truncate text-sm">{entry.name}</span>
                <Badge variant="secondary" className="text-[10px]">
                  dir
                </Badge>
              </button>
            ) : (
              <div key={entryPath} className="flex items-center gap-2 px-4 py-2">
                <FileTextIcon className="size-4 text-muted-foreground" />
                <span className="min-w-0 flex-1 truncate text-sm">{entry.name}</span>
                <span className="text-xs text-muted-foreground tabular-nums">{formatSize(entry.size)}</span>
                <Button asChild size="sm" variant="ghost" className="h-7">
                  <a href={taskFileDownloadUrl(taskId, entryPath)} download={entry.name}>
                    <DownloadIcon className="size-3.5" />
                  </a>
                </Button>
              </div>
            );
          })}
        {!loading && !error && entries.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">This directory is empty.</p>
        )}
      </CardContent>
    </Card>
  );
}
