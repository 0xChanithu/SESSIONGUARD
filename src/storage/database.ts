/**
 * Storage abstraction over chrome.storage.local (and chrome.storage.session)
 * with an automatic in-memory fallback for Node/Vitest environments.
 */

const memoryLocal = new Map<string, unknown>();
const memorySession = new Map<string, unknown>();

function hasChromeLocalStorage(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.storage?.local);
}

function hasChromeSessionStorage(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.storage?.session);
}

export async function getLocalItem<T>(key: string, defaultValue: T): Promise<T> {
  if (hasChromeLocalStorage()) {
    const res = await chrome.storage.local.get(key);
    return (res[key] as T | undefined) ?? defaultValue;
  }
  return memoryLocal.has(key) ? (memoryLocal.get(key) as T) : defaultValue;
}

export async function setLocalItem<T>(key: string, value: T): Promise<void> {
  if (hasChromeLocalStorage()) {
    await chrome.storage.local.set({ [key]: value });
    return;
  }
  memoryLocal.set(key, value);
}

export async function getSessionItem<T>(key: string, defaultValue: T): Promise<T> {
  if (hasChromeSessionStorage()) {
    const res = await chrome.storage.session.get(key);
    return (res[key] as T | undefined) ?? defaultValue;
  }
  return memorySession.has(key) ? (memorySession.get(key) as T) : defaultValue;
}

export async function setSessionItem<T>(key: string, value: T): Promise<void> {
  if (hasChromeSessionStorage()) {
    await chrome.storage.session.set({ [key]: value });
    return;
  }
  memorySession.set(key, value);
}

export function clearMemoryStorageForTests(): void {
  memoryLocal.clear();
  memorySession.clear();
}
