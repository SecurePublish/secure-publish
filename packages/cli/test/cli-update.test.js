/**
 * publish --update: PUT /api/panels/:id/content, same URL, no --to.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { main } from "../src/cli.js";
import { MESSAGES } from "../src/messages.js";

const TOKEN = "ab".repeat(32);
const PANEL_ID = "k7f3qx2abc";
const PANEL_URL = `https://wise.securepublish.work/${PANEL_ID}`;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

function writeSession(dir) {
  const sp = path.join(dir, ".secure-publish");
  fs.mkdirSync(sp, { recursive: true, mode: 0o700 });
  fs.writeFileSync(
    path.join(sp, "session.json"),
    JSON.stringify({
      publishToken: TOKEN,
      email: "dev@localhost",
      host: "wise.securepublish.work",
      apiBase: "https://app.securepublish.work",
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    }) + "\n",
    { mode: 0o600 }
  );
}

async function withIo(fn) {
  const logs = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...a) => logs.push(a.map(String).join(" "));
  console.error = (...a) => logs.push(a.map(String).join(" "));
  try {
    await fn();
    return logs.join("\n");
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
}

function okUpdateResponse(extra = {}) {
  return new Response(
    JSON.stringify({
      ok: true,
      id: PANEL_ID,
      url: PANEL_URL,
      host: "wise.securepublish.work",
      title: "dash",
      publishedAt: "2026-10-21T00:00:00Z",
      mode: "company",
      allowlist: [],
      ...extra,
    }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
}

describe("publish --update", () => {
  let tmp;
  let origHome;
  let origCwd;
  let origFetch;
  let origExitCode;
  let htmlPath;
  let html;
  let calls;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sp-cli-update-"));
    origHome = process.env.HOME;
    origCwd = process.cwd();
    origExitCode = process.exitCode;
    process.env.HOME = tmp;
    process.chdir(tmp);
    process.exitCode = 0;
    htmlPath = path.join(tmp, "dash.html");
    html = "<html>updated</html>\n";
    fs.writeFileSync(htmlPath, html);
    writeSession(tmp);
    calls = [];
    origFetch = globalThis.fetch;
  });

  afterEach(() => {
    process.chdir(origCwd);
    process.env.HOME = origHome;
    globalThis.fetch = origFetch;
    process.exitCode = origExitCode;
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  function mockApi(handler) {
    globalThis.fetch = async (url, init) => {
      const href = String(url);
      if (href.endsWith("/api/limits")) {
        return new Response("nope", { status: 404 });
      }
      calls.push({ url: href, init });
      return handler(href, init);
    };
  }

  it("PUTs content to the panel id and prints the same URL", async () => {
    mockApi(() => okUpdateResponse());
    const out = await withIo(() => main(["publish", htmlPath, "--update", PANEL_ID]));
    assert.equal(calls.length, 1);
    assert.equal(
      calls[0].url,
      `https://app.securepublish.work/api/panels/${PANEL_ID}/content`
    );
    assert.equal(calls[0].init.method, "PUT");
    assert.equal(calls[0].init.headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(calls[0].init.headers["accept-language"], "pt-BR");
    const sent = JSON.parse(calls[0].init.body);
    assert.equal(sent.html, html);
    assert.equal(sent.to, undefined);
    assert.equal(sent.allowlist, undefined);
    assert.match(out, new RegExp(PANEL_URL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.equal(out.includes(MESSAGES.updateSuccess.pt(PANEL_URL)), true);
    assert.doesNotMatch(out, /toda a empresa|whole company/);
    assert.doesNotMatch(out, /^Erro:|^Error:|aviso:|warn:/m);
  });

  it("resolves a published URL with parsePanelRef and PUTs that id", async () => {
    mockApi(() => okUpdateResponse());
    const named = `https://wise.securepublish.work/${PANEL_ID}/performance-out-26`;
    const out = await withIo(() =>
      main(["publish", htmlPath, "--update", named, "--title", "Painel"])
    );
    assert.equal(calls.length, 1);
    assert.equal(
      calls[0].url,
      `https://app.securepublish.work/api/panels/${PANEL_ID}/content`
    );
    assert.equal(calls[0].init.method, "PUT");
    const sent = JSON.parse(calls[0].init.body);
    assert.equal(sent.html, html);
    assert.equal(sent.title, "Painel");
    assert.match(out, new RegExp(PANEL_URL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  });

  it("prints the English success line with --lang en", async () => {
    mockApi(() => okUpdateResponse());
    const out = await withIo(() =>
      main(["publish", htmlPath, "--update", PANEL_ID, "--lang", "en"])
    );
    assert.equal(calls[0].init.headers["accept-language"], "en");
    assert.equal(out.includes(MESSAGES.updateSuccess.en(PANEL_URL)), true);
    assert.doesNotMatch(out, /Atualizei|continua o mesmo|todas as regiões/);
    assert.doesNotMatch(out, /warning|warn:|Error:|Couldn't/i);
  });

  it("rejects --update together with --to before any request", async () => {
    globalThis.fetch = async () => {
      throw new Error("must not fetch when --update is combined with --to");
    };
    await assert.rejects(
      () =>
        main(["publish", htmlPath, "--update", PANEL_ID, "--to", "ana@empresa.com"]),
      (e) => {
        assert.equal(e.message, MESSAGES.updateNoAccessChange.pt);
        return true;
      }
    );
    assert.equal(calls.length, 0);

    await assert.rejects(
      () =>
        main([
          "publish",
          htmlPath,
          "--update",
          PANEL_ID,
          "--to",
          "ana@empresa.com",
          "--lang",
          "en",
        ]),
      (e) => {
        assert.equal(e.message, MESSAGES.updateNoAccessChange.en);
        return true;
      }
    );
  });

  it("rejects --update together with --allowlist before any request", async () => {
    globalThis.fetch = async () => {
      throw new Error("must not fetch when --update is combined with allowlist");
    };
    await assert.rejects(
      () => main(["publish", htmlPath, "--update", PANEL_ID, "--allowlist", "ana@empresa.com"]),
      (e) => {
        assert.equal(e.message, MESSAGES.updateNoAccessChange.pt);
        return true;
      }
    );
  });

  it("passes through the server message on 404/403/400 like publish does for 413", async () => {
    const cases = [
      [404, "not_found", "Não encontrei este painel."],
      [403, "forbidden", "Só quem publicou pode atualizar."],
      [400, "access_not_updatable", "Não dá para mudar o acesso neste pedido."],
    ];
    for (const [status, error, serverMessage] of cases) {
      calls = [];
      mockApi(
        () =>
          new Response(JSON.stringify({ error, message: serverMessage }), {
            status,
            headers: { "content-type": "application/json" },
          })
      );
      await assert.rejects(
        () => main(["publish", htmlPath, "--update", PANEL_ID]),
        (e) => {
          assert.equal(e.message, serverMessage);
          return true;
        }
      );
      assert.equal(calls.length, 1);
      assert.equal(calls[0].init.method, "PUT");
    }
  });

  it("help mentions publish --update", async () => {
    const out = await withIo(() => main(["help"]));
    assert.match(out, /publish <file\.html> --update <id-or-url>/);
  });

  it("README mentions the --update flag", () => {
    const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
    assert.match(readme, /--update <id-or-url>/);
  });
});
