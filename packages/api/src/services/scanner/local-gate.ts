import { mkdir, readdir, rename, rm } from "node:fs/promises";
import path from "node:path";

/**
 * Who goes first when several runs wait for the local scanners.
 *
 * `recheck` is the background re-check of the estate, `advice` a recommended version somebody
 * may be looking at, `new` packages nothing has checked yet, and `swap` putting a downloaded
 * database in place, which takes a moment.
 */
export type GatePriority = "recheck" | "advice" | "new" | "swap";
const RANK: Record<GatePriority, number> = { recheck: 0, advice: 1, new: 2, swap: 3 };

/**
 * One local scanner program at a time, most urgent first.
 *
 * Each program holds its whole vulnerability database in memory, so two at once can exhaust a
 * small server. A run already started is never interrupted: an upload waits for the one program
 * running now, not for the re-check it belongs to.
 *
 * Databases are swapped through the same gate, so no scanner ever reads one that is being
 * replaced, and downloading one blocks nothing.
 */
export class LocalGate {
  private busy = false;
  private readonly waiting: Array<{ rank: number; start: () => void }> = [];
  private swaps = 0;
  private swapping: Promise<unknown> | null = null;

  async run<T>(priority: GatePriority, work: () => Promise<T>): Promise<T> {
    if (this.busy) {
      await new Promise<void>((start) => this.waiting.push({ rank: RANK[priority], start }));
    } else {
      this.busy = true;
    }
    try {
      return await work();
    } finally {
      this.next();
    }
  }

  /** Puts a downloaded database in place, with no scanner running. */
  swap<T>(work: () => Promise<T>): Promise<T> {
    return this.run("swap", async () => {
      this.swaps++;
      const done = work();
      this.swapping = done.catch(() => undefined);
      try {
        return await done;
      } finally {
        this.swaps++;
        this.swapping = null;
      }
    });
  }

  /**
   * Reads the scanners' state, again if a database was swapped meanwhile: a read that falls in
   * the middle of a swap finds no database, which would look like a scanner that disappeared.
   */
  async steady<T>(read: () => Promise<T>): Promise<T> {
    for (;;) {
      if (this.swapping) await this.swapping;
      const before = this.swaps;
      const value = await read();
      if (this.swaps === before) return value;
    }
  }

  private next(): void {
    let best = -1;
    for (let i = 0; i < this.waiting.length; i++) {
      if (best === -1 || this.waiting[i]!.rank > this.waiting[best]!.rank) best = i;
    }
    // The gate stays taken when handed over, so nobody can slip in between.
    if (best === -1) this.busy = false;
    else this.waiting.splice(best, 1)[0]!.start();
  }
}

/** Runs a swap when no scanner is reading; the default simply runs it. */
export type SwapRunner = <T>(work: () => Promise<T>) => Promise<T>;
export const swapNow: SwapRunner = (work) => work();

/** An empty folder beside a live database, on the same volume so the swap is only a rename. */
export async function freshStaging(parent: string): Promise<string> {
  const staging = path.join(parent, "staging");
  await rm(staging, { recursive: true, force: true });
  await mkdir(staging, { recursive: true });
  return staging;
}

/**
 * Moves every folder in `staging` over the one with the same name in `parent`. The old one is
 * put back if the new one cannot be moved in, so a failed swap leaves a working database.
 */
export async function swapFolders(staging: string, parent: string): Promise<void> {
  for (const entry of await readdir(staging, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const live = path.join(parent, entry.name);
    const old = `${live}.old`;
    await rm(old, { recursive: true, force: true });
    const hadOne = await move(live, old);
    try {
      if (!(await move(path.join(staging, entry.name), live))) throw new Error(`${entry.name} is missing from the download`);
    } catch (err) {
      if (hadOne) await move(old, live);
      throw err;
    }
    await rm(old, { recursive: true, force: true }).catch(() => undefined);
  }
}

/** False when there is nothing to move. Retried briefly: Windows refuses while a file is open. */
async function move(from: string, to: string): Promise<boolean> {
  for (let attempt = 1; ; attempt++) {
    try {
      await rename(from, to);
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return false;
      if (attempt >= 5 || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw err;
      await new Promise((r) => setTimeout(r, 200 * attempt));
    }
  }
}
