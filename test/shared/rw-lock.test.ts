import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { ReadWriteLock } from "../../src/shared/rw-lock.js";

void describe("read/write lock", () => {
  void it("lets readers run together", async () => {
    const lock = new ReadWriteLock();
    const release = deferred<void>();
    const entered: string[] = [];

    const first = lock.withRead(async () => {
      entered.push("first");
      await release.promise;
    });
    const second = lock.withRead(async () => {
      entered.push("second");
      await release.promise;
    });

    await until(() => entered.length === 2);
    assert.deepEqual(entered, ["first", "second"]);
    release.resolve();
    await Promise.all([first, second]);
  });

  void it("gives an exclusive writer priority over later readers", async () => {
    const lock = new ReadWriteLock();
    const releaseFirstReader = deferred<void>();
    const releaseWriter = deferred<void>();
    const order: string[] = [];

    const firstReader = lock.withRead(async () => {
      order.push("reader-1-enter");
      await releaseFirstReader.promise;
      order.push("reader-1-exit");
    });
    await until(() => order.length === 1);

    const writer = lock.withWrite(async () => {
      order.push("writer-enter");
      await releaseWriter.promise;
      order.push("writer-exit");
    });
    const laterReader = lock.withRead(() => {
      order.push("reader-2-enter");
    });

    releaseFirstReader.resolve();
    await until(() => order.includes("writer-enter"));
    assert.equal(order.includes("reader-2-enter"), false);

    releaseWriter.resolve();
    await Promise.all([firstReader, writer, laterReader]);
    assert.deepEqual(order, [
      "reader-1-enter",
      "reader-1-exit",
      "writer-enter",
      "writer-exit",
      "reader-2-enter",
    ]);
  });

  void it("does not starve a queued writer under a stream of readers", async () => {
    const lock = new ReadWriteLock();
    const releaseFirstReader = deferred<void>();
    const order: string[] = [];

    const firstReader = lock.withRead(async () => {
      order.push("reader-1");
      await releaseFirstReader.promise;
    });
    await until(() => order.length === 1);

    const writer = lock.withWrite(() => {
      order.push("writer");
    });
    const laterReaders = Array.from({ length: 20 }, (_, index) =>
      lock.withRead(() => {
        order.push(`reader-${index + 2}`);
      }),
    );

    releaseFirstReader.resolve();
    await Promise.all([firstReader, writer, ...laterReaders]);
    assert.equal(order[1], "writer");
  });

  void it("releases read and write locks when operations throw", async () => {
    const lock = new ReadWriteLock();

    await assert.rejects(
      lock.withWrite(() => {
        throw new Error("write failed");
      }),
      /write failed/,
    );
    assert.equal(
      await lock.withRead(() => "read after failure"),
      "read after failure",
    );

    await assert.rejects(
      lock.withRead(() => {
        throw new Error("read failed");
      }),
      /read failed/,
    );
    assert.equal(
      await lock.withWrite(() => "write after failure"),
      "write after failure",
    );
  });
});

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
} {
  let resolve!: (value: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((promiseResolve) => {
    resolve = promiseResolve;
  });
  return { promise, resolve };
}

async function until(predicate: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (predicate()) return;
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  throw new Error("Timed out while waiting for the test condition.");
}
