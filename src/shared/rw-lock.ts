type QueueEntry = {
  type: "read" | "write";
  grant: () => void;
};

export class ReadWriteLock {
  #activeReaders = 0;
  #activeWriter = false;
  readonly #queue: QueueEntry[] = [];

  async withRead<T>(operation: () => Promise<T> | T): Promise<T> {
    const release = await this.#acquire("read");
    try {
      return await operation();
    } finally {
      release();
    }
  }

  async withWrite<T>(operation: () => Promise<T> | T): Promise<T> {
    const release = await this.#acquire("write");
    try {
      return await operation();
    } finally {
      release();
    }
  }

  #acquire(type: QueueEntry["type"]): Promise<() => void> {
    return new Promise((resolve) => {
      const entry: QueueEntry = {
        type,
        grant: () => {
          let released = false;
          if (type === "read") {
            this.#activeReaders += 1;
          } else {
            this.#activeWriter = true;
          }

          resolve(() => {
            if (released) return;
            released = true;

            if (type === "read") {
              this.#activeReaders -= 1;
            } else {
              this.#activeWriter = false;
            }
            this.#drain();
          });
        },
      };

      this.#queue.push(entry);
      this.#drain();
    });
  }

  #drain(): void {
    if (this.#activeWriter || this.#queue.length === 0) return;

    const first = this.#queue[0];
    if (first?.type === "write") {
      if (this.#activeReaders === 0) {
        this.#queue.shift()?.grant();
      }
      return;
    }

    while (this.#queue[0]?.type === "read" && !this.#activeWriter) {
      this.#queue.shift()?.grant();
    }
  }
}
