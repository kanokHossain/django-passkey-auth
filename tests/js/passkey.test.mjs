// Tests for static/passkey_auth/passkey.js. Run with: node --test tests/js/passkey.test.mjs
// No dependencies: the script is loaded into a VM context with minimal browser stubs.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const source = readFileSync(
  new URL("../../src/passkey_auth/static/passkey_auth/passkey.js", import.meta.url),
  "utf8"
);

const bytes = (...values) => new Uint8Array(values).buffer;

function load({ dataset = {}, cookie = "csrftoken=cookie-token", responses = [], credentials = {} } = {}) {
  const requests = [];
  const context = {
    btoa,
    atob,
    Promise,
    Object,
    Uint8Array,
    JSON,
    RegExp,
    Error,
    String,
    encodeURIComponent,
    decodeURIComponent,
    PublicKeyCredential: function () {},
    document: {
      currentScript: { dataset },
      cookie,
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener: () => {},
    },
    fetch: async (url, init) => {
      requests.push({ url, ...init, json: init.body ? JSON.parse(init.body) : undefined });
      const next = responses.shift() || { status: 200, body: {} };
      return {
        status: next.status,
        ok: next.status >= 200 && next.status < 300,
        json: async () => next.body,
      };
    },
  };
  context.navigator = { credentials };
  context.window = context;
  vm.createContext(context);
  vm.runInContext(source, context);
  return { api: context.PasskeyAuth, requests };
}

test("base64url round trip", () => {
  const { api } = load();
  const input = bytes(0, 1, 2, 250, 251, 252, 253, 254, 255);
  const encoded = api.bufferToBase64url(input);
  assert.equal(encoded, "AAEC-vv8_f7_");
  assert.deepEqual(new Uint8Array(api.base64urlToBuffer(encoded)), new Uint8Array(input));
  assert.equal(api.bufferToBase64url(api.base64urlToBuffer("AQ")), "AQ");
});

test("register converts options and posts the credential", async () => {
  let createArgs;
  const credentials = {
    create: async (args) => {
      createArgs = args;
      return {
        id: "AQID",
        rawId: bytes(1, 2, 3),
        type: "public-key",
        authenticatorAttachment: "platform",
        getClientExtensionResults: () => ({}),
        response: {
          clientDataJSON: bytes(4),
          attestationObject: bytes(5),
          getTransports: () => ["internal"],
        },
      };
    },
  };
  const { api, requests } = load({
    dataset: { registrationBeginUrl: "/auth/reg/begin/", registrationCompleteUrl: "/auth/reg/done/" },
    credentials,
    responses: [
      {
        status: 200,
        body: {
          challenge: "AAEC",
          user: { id: "MQ", name: "alice", displayName: "Alice" },
          excludeCredentials: [{ type: "public-key", id: "CQ" }],
        },
      },
      { status: 201, body: { passkey: { id: 7, name: "Laptop" } } },
    ],
  });

  const passkey = await api.register({ name: "Laptop" });

  assert.deepEqual(passkey, { id: 7, name: "Laptop" });
  assert.deepEqual(new Uint8Array(createArgs.publicKey.challenge), new Uint8Array([0, 1, 2]));
  assert.deepEqual(new Uint8Array(createArgs.publicKey.user.id), new Uint8Array([49]));
  assert.deepEqual(new Uint8Array(createArgs.publicKey.excludeCredentials[0].id), new Uint8Array([9]));
  assert.equal(requests[0].url, "/auth/reg/begin/");
  assert.equal(requests[0].method, "POST");
  assert.equal(requests[0].headers["X-CSRFToken"], "cookie-token");
  assert.equal(requests[1].url, "/auth/reg/done/");
  assert.deepEqual(requests[1].json, {
    name: "Laptop",
    credential: {
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: { clientDataJSON: "BA", attestationObject: "BQ", transports: ["internal"] },
    },
  });
});

test("login posts the assertion and returns the redirect", async () => {
  const credentials = {
    get: async () => ({
      id: "AQ",
      rawId: bytes(1),
      type: "public-key",
      authenticatorAttachment: null,
      getClientExtensionResults: () => ({}),
      response: {
        clientDataJSON: bytes(2),
        authenticatorData: bytes(3),
        signature: bytes(4),
        userHandle: null,
      },
    }),
  };
  const { api, requests } = load({
    credentials,
    responses: [
      { status: 200, body: { challenge: "AA", allowCredentials: [] } },
      { status: 200, body: { ok: true, redirect: "/home/" } },
    ],
  });

  const result = await api.login({ next: "/home/" });

  assert.equal(result.redirect, "/home/");
  assert.equal(requests[0].url, "/passkeys/authentication/begin/");
  assert.equal(requests[1].url, "/passkeys/authentication/complete/");
  assert.equal(requests[1].json.next, "/home/");
  assert.deepEqual(requests[1].json.credential.response, {
    clientDataJSON: "Ag",
    authenticatorData: "Aw",
    signature: "BA",
    userHandle: null,
  });
});

test("server errors become PasskeyError with code and status", async () => {
  const { api } = load({
    credentials: { get: async () => ({}) },
    responses: [{ status: 400, body: { error: "Passkey login failed.", code: "authentication_failed" } }],
  });
  await assert.rejects(api.login(), (error) => {
    assert.equal(error.name, "PasskeyError");
    assert.equal(error.message, "Passkey login failed.");
    assert.equal(error.code, "authentication_failed");
    assert.equal(error.status, 400);
    return true;
  });
});

test("a cancelled browser prompt is reported clearly", async () => {
  const cancelled = Object.assign(new Error("denied"), { name: "NotAllowedError" });
  const { api } = load({
    credentials: { get: async () => Promise.reject(cancelled) },
    responses: [{ status: 200, body: { challenge: "AA" } }],
  });
  await assert.rejects(api.login(), { code: "cancelled" });
});

test("list, remove and configure", async () => {
  const { api, requests } = load({
    responses: [
      { status: 200, body: { passkeys: [{ id: 1 }] } },
      { status: 204, body: null },
    ],
  });
  api.configure({ urls: { list: "/custom/passkeys" }, csrfToken: "explicit" });
  assert.deepEqual(await api.list(), [{ id: 1 }]);
  assert.equal(await api.remove(1), null);
  assert.equal(requests[0].url, "/custom/passkeys");
  assert.equal(requests[0].method, "GET");
  assert.equal(requests[1].url, "/custom/passkeys/1/");
  assert.equal(requests[1].method, "DELETE");
  assert.equal(requests[1].headers["X-CSRFToken"], "explicit");
});

test("unsupported browsers are detected", async () => {
  const { api } = load();
  assert.equal(api.isSupported(), true);
  const context = { document: { currentScript: null, addEventListener() {} }, navigator: {} };
  context.window = context;
  vm.createContext(context);
  vm.runInContext(source, context);
  assert.equal(context.PasskeyAuth.isSupported(), false);
  await assert.rejects(context.PasskeyAuth.login(), { code: "unsupported" });
});
