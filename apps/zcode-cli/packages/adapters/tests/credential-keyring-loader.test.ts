import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createSystemCredentialCipher,
  setCredentialKeyringLoader,
} from "@zcode/shared/credential-security";

// 模拟 SEA：裸模块名 import("@napi-rs/keyring") 在任意 cwd 下都失败。
// 注入是进程级的；vitest 按文件隔离，本文件独立承载注入后的行为。
vi.mock("@napi-rs/keyring", () => {
  throw new Error("Cannot find package '@napi-rs/keyring'");
});

const injected = vi.hoisted(() => ({ loads: 0, saved: null as string | null }));
class FakeAsyncEntry {
  async getPassword() {
    return injected.saved;
  }
  async setPassword(value: string) {
    injected.saved = value;
  }
}

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

describe("credential keyring loader injection", () => {
  it("uses the injected keyring module instead of the bare-specifier import", async () => {
    expect(
      setCredentialKeyringLoader(async () => {
        injected.loads++;
        return { AsyncEntry: FakeAsyncEntry } as never;
      }),
    ).toBe(true);
    // 已注入后不得被替换，避免同一进程出现两种系统库来源。
    expect(setCredentialKeyringLoader(async () => ({ AsyncEntry: FakeAsyncEntry }) as never)).toBe(
      false,
    );

    const dir = await mkdtemp(join(tmpdir(), "zcode-keyring-loader-"));
    dirs.push(dir);
    const cipher = createSystemCredentialCipher({ filePath: join(dir, "credentials.json"), env: {} });

    const encrypted = await cipher.encrypt("token-value");
    expect(encrypted.startsWith("enc:v2:os:")).toBe(true);
    expect(await cipher.decrypt(encrypted)).toBe("token-value");
    expect(injected.loads).toBeGreaterThan(0);
    expect(injected.saved).not.toBeNull();
  });
});
