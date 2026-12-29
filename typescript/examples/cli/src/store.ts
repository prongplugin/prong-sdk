// What the sample keeps between runs, in one JSON file: the plugins installed, and each server's sign-in as
// oauthProvider keeps it. The tokens in it aren't sealed. That's fine for trying Prong on your own machine, never for
// an agent with users: a real agent seals tokens with a key it holds outside the store, as any other credential.

import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";

import type { InstallAuth, OAuthClientInformation, OAuthStore, plan } from "@prong/client";

/** Installed is a plugin as the sample installed it: its release, the plan's installId, and the plan's servers. */
export type Installed = Pick<plan.Plan, "plugin" | "seq" | "installId" | "servers">;

interface Saved {
  installs: Record<string, Installed>;
  auth: Record<string, Partial<InstallAuth>>;
  clients: Record<string, OAuthClientInformation>;
}

export class LocalStore implements OAuthStore {
  private locks = new Map<string, Promise<unknown>>();
  private saving: Promise<void> = Promise.resolve();

  private constructor(
    private file: string,
    private saved: Saved
  ) {}

  static async open(dir: string): Promise<LocalStore> {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const file = join(dir, "state.json");
    let saved: Saved = { installs: {}, auth: {}, clients: {} };
    try {
      saved = JSON.parse(await readFile(file, "utf8"));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
    return new LocalStore(file, saved);
  }

  installs(): Installed[] {
    return Object.values(this.saved.installs);
  }

  installed(plugin: string): Installed | undefined {
    return this.saved.installs[plugin];
  }

  async install(installed: Installed): Promise<void> {
    this.saved.installs[installed.plugin] = installed;
    await this.save();
  }

  /** uninstall forgets the plugin and every server's sign-in. */
  async uninstall(plugin: string): Promise<void> {
    for (const server of Object.keys(this.saved.installs[plugin]?.servers ?? {}))
      delete this.saved.auth[authKey(plugin, server)];
    delete this.saved.installs[plugin];
    await this.save();
  }

  async get<K extends keyof InstallAuth>(install: string, key: K) {
    return this.saved.auth[install]?.[key];
  }

  async set<K extends keyof InstallAuth>(
    install: string,
    key: K,
    value: InstallAuth[K] | undefined
  ) {
    const auth = (this.saved.auth[install] ??= {});
    if (value === undefined) delete auth[key];
    else auth[key] = value;
    await this.save();
  }

  async client(issuer: string, redirectUrl: string) {
    return this.saved.clients[clientKey(issuer, redirectUrl)];
  }

  async setClient(issuer: string, redirectUrl: string, client: OAuthClientInformation | undefined) {
    if (client) this.saved.clients[clientKey(issuer, redirectUrl)] = client;
    else delete this.saved.clients[clientKey(issuer, redirectUrl)];
    await this.save();
  }

  // Within this process only: two commands run at once against the same file would each write their own copy.
  lock<T>(install: string, fn: () => Promise<T>): Promise<T> {
    const run = (this.locks.get(install) ?? Promise.resolve()).then(fn);
    this.locks.set(
      install,
      run.catch(() => {})
    );
    return run;
  }

  private save(): Promise<void> {
    const write = async () => {
      const tmp = `${this.file}.${process.pid}`;
      await writeFile(tmp, JSON.stringify(this.saved, null, 2), { mode: 0o600 });
      await rename(tmp, this.file);
    };
    this.saving = this.saving.then(write, write);
    return this.saving;
  }
}

function clientKey(issuer: string, redirectUrl: string): string {
  return `${issuer} ${redirectUrl}`;
}

/** authKey is the key a server's sign-in is kept under: one per plugin and server, for the sample's one user. */
export function authKey(plugin: string, server: string): string {
  return `${plugin}/${server}`;
}
