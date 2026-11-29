import { DomainError } from "../shared/errors.js";
import type { RunId } from "../shared/ids.js";
import { publicEventSchema, type PublicEvent } from "../shared/contracts.js";

export type EventSubscriber = {
  send: (event: PublicEvent) => void;
  close: () => void;
};

export class EventJournal {
  #runId: RunId;
  #events: PublicEvent[] = [];
  readonly #subscribers = new Set<EventSubscriber>();

  constructor(runId: RunId) {
    this.#runId = runId;
  }

  get runId(): RunId {
    return this.#runId;
  }

  beginRun(runId: RunId): void {
    this.endRun();
    this.#runId = runId;
  }

  endRun(): void {
    for (const subscriber of this.#subscribers) subscriber.close();
    this.#subscribers.clear();
    this.#events = [];
  }

  publish(event: PublicEvent): void {
    const parsed = publicEventSchema.parse(event);
    if (parsed.runId !== this.#runId) {
      throw new DomainError(
        "stale_run",
        "The event belongs to an inactive run.",
      );
    }
    this.#events.push(parsed);
    for (const subscriber of this.#subscribers) {
      try {
        subscriber.send(parsed);
      } catch {
        this.#subscribers.delete(subscriber);
        subscriber.close();
      }
    }
  }

  snapshot(): readonly PublicEvent[] {
    return [...this.#events];
  }

  connect(subscriber: EventSubscriber): {
    snapshot: readonly PublicEvent[];
    unsubscribe: () => void;
  } {
    this.#subscribers.add(subscriber);
    return {
      snapshot: this.snapshot(),
      unsubscribe: () => this.#subscribers.delete(subscriber),
    };
  }
}
