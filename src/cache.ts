/** Keeps recent results in memory up to a byte limit. Callers asking for the same key at once share one load. */
export class Cache<T> {
  hits = 0; misses = 0; bytes = 0;
  #max: number; #size: (v: T) => number;
  #items = new Map<string, { value: T; bytes: number }>();
  #loading = new Map<string, Promise<T>>();
  constructor(max: number, size: (v: T) => number) { this.#max = max; this.#size = size; }

  get(key: string, load: () => Promise<T>): Promise<T> {
    const found = this.#items.get(key);
    if (found) { this.hits++; this.#items.delete(key); this.#items.set(key, found); return Promise.resolve(found.value); }
    const busy = this.#loading.get(key);
    if (busy) { this.hits++; return busy; }
    this.misses++;
    const task = load().then(value => { this.#put(key, value); return value; }).finally(() => this.#loading.delete(key));
    this.#loading.set(key, task);
    return task;
  }

  #put(key: string, value: T) {
    const bytes = this.#size(value);
    if (bytes > this.#max) return;
    this.#items.set(key, { value, bytes });
    this.bytes += bytes;
    for (const [old, item] of this.#items) { if (this.bytes <= this.#max) break; this.#items.delete(old); this.bytes -= item.bytes; }
  }
}
