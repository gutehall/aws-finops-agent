/** Progress lines on stderr: each step as it starts, repeated while it is still running. */
export const REPEAT_MS = 15_000;

export interface ProgressOptions {
  write?: (line: string) => void;
  repeatMs?: number;
  now?: () => number;
}

export class Progress {
  readonly #write: (line: string) => void;
  readonly #repeatMs: number;
  readonly #now: () => number;
  readonly #running = new Map<number, { label: string; started: number; nextAt: number }>();
  #next = 0;
  #timer: ReturnType<typeof setInterval> | undefined;

  constructor(options: ProgressOptions = {}) {
    this.#write = options.write ?? ((line) => process.stderr.write(`${line}\n`));
    this.#repeatMs = options.repeatMs ?? REPEAT_MS;
    this.#now = options.now ?? Date.now;
  }

  /** Print a one-off line. */
  info(line: string): void {
    this.#write(line);
  }

  /** Print a step and keep repeating it every 15 s until the returned function is called. */
  start(label: string): () => void {
    const id = this.#next++;
    const started = this.#now();
    this.#running.set(id, { label, started, nextAt: started + this.#repeatMs });
    this.#write(`→ ${label}`);
    // A short tick, so each step repeats 15 s after its own start, not on a shared 15 s clock.
    this.#timer ??= setInterval(() => this.#repeat(), Math.min(1_000, this.#repeatMs));
    this.#timer.unref?.();
    return () => {
      this.#running.delete(id);
      if (this.#running.size === 0) this.stop();
    };
  }

  /** Stop repeating; steps still open are dropped. */
  stop(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = undefined;
    this.#running.clear();
  }

  #repeat(): void {
    const now = this.#now();
    for (const step of this.#running.values()) {
      if (now < step.nextAt) continue;
      step.nextAt += this.#repeatMs;
      this.#write(`… still running (${Math.floor((now - step.started) / 1000)}s): ${step.label}`);
    }
  }
}
