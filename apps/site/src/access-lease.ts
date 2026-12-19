import { requestTimeoutMs } from './api.js';

// Web Locks are preferred. Where unavailable, use one atomic IndexedDB
// transaction to claim a deadline, then close the transaction before any
// network work. A localStorage read followed by a write isn't atomic across tabs.
const storeName = 'changes';
const key = 'until';
const storageTimeoutMs = 5_000;
const leaseMs = requestTimeoutMs + storageTimeoutMs;

function connect() {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('desk-account', 1);
    let abandoned = false;
    const timeout = window.setTimeout(() => {
      abandoned = true;
      reject(new Error('Browser storage is unavailable.'));
    }, storageTimeoutMs);
    request.onupgradeneeded = () => request.result.createObjectStore(storeName);
    request.onerror = () => {
      window.clearTimeout(timeout);
      reject(new Error('Unable to open browser storage.'));
    };
    request.onsuccess = () => {
      window.clearTimeout(timeout);
      if (abandoned) request.result.close();
      else resolve(request.result);
    };
  });
}

// The expiry time is the only value stored. A replacement is necessarily
// later than its predecessor. A late release cannot delete a newer lease.
function changeLease(db: IDBDatabase, release?: number) {
  return new Promise<number>((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    const store = tx.objectStore(storeName);
    const read = store.get(key);
    let acquired = 0;
    const timeout = window.setTimeout(() => {
      reject(new Error('Browser storage did not respond.'));
      try {
        tx.abort();
      } catch {
        // A transaction that already committed cannot be rolled back.
      }
    }, storageTimeoutMs);
    tx.onabort = () => {
      window.clearTimeout(timeout);
      reject(new Error('Unable to coordinate tabs.'));
    };
    tx.oncomplete = () => {
      window.clearTimeout(timeout);
      resolve(acquired);
    };
    read.onsuccess = () => {
      const current: unknown = read.result;
      if (release !== undefined) {
        if (current === release) store.delete(key);
        return;
      }
      const now = Date.now();
      if (current === undefined || (typeof current === 'number' && current <= now)) {
        acquired = now + leaseMs;
        store.put(acquired, key);
      }
    };
  });
}

export async function withTabLease<T>(work: () => Promise<T>): Promise<T> {
  const deadline = Date.now() + leaseMs;
  const db = await connect();
  try {
    while (Date.now() < deadline) {
      const until = await changeLease(db);
      if (!until) {
        await new Promise((resolve) => window.setTimeout(resolve, 100));
        continue;
      }
      try {
        // Leave the whole API request budget available after the claim commits.
        const now = Date.now();
        if (now >= deadline || until - now < requestTimeoutMs)
          throw new Error('Tab resumed too late.');
        return await work();
      } finally {
        try {
          await changeLease(db, until);
        } catch {
          // The request may already have succeeded. Never repeat it on a cleanup error.
          console.warn('Another tab may have to wait for the current change to expire.');
        }
      }
    }
    throw new Error('Waiting for another tab.');
  } finally {
    db.close();
  }
}
