import assert from "node:assert/strict";
import test from "node:test";

import { createHttpRemoteDriver } from "../src/remotes/http-driver.mjs";
import { assertSafeRemoteEndpointResolved } from "../src/remotes/remote-driver.mjs";
import { createS3ObjectStore } from "../src/remotes/s3-driver.mjs";
import { createWebDavObjectStore } from "../src/remotes/webdav-driver.mjs";

test("assertSafeRemoteEndpointResolved blocks DNS responses pointing to cloud metadata, link-local, or loopback rebinding", async () => {
  const blockedAddresses = [
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "0.0.0.0",
    "fe80::1",
    "fd00:ec2::254",
    "::ffff:169.254.169.254",
    "127.0.0.1",
    "::1",
    "0:0:0:0:0:0:0:1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1:a9fe:a9fe::",
    "2002:7f00:1::",
  ];

  for (const addr of blockedAddresses) {
    await assert.rejects(
      () =>
        assertSafeRemoteEndpointResolved("https://rebind.example.com/v1/drives/demo/changes", {
          lookupImpl: async () => [{ address: addr, family: addr.includes(":") ? 6 : 4 }],
        }),
      { code: "ssrf_endpoint_blocked", status: 403 },
      `Expected DNS resolution to ${addr} to be blocked`,
    );
  }

  // Mixed DNS response containing one public IP and one IMDS IP must fail closed
  await assert.rejects(
    () =>
      assertSafeRemoteEndpointResolved("https://dual.example.com/path", {
        lookupImpl: async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ],
      }),
    { code: "ssrf_endpoint_blocked" },
  );

  // Legitimate public IP passes
  const ok = await assertSafeRemoteEndpointResolved("https://sync.example.com/v1", {
    lookupImpl: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  assert.equal(ok.parsed.hostname, "sync.example.com");
  assert.equal(ok.addresses[0].address, "93.184.216.34");

  // Explicit localhost loopback endpoint remains allowed for local hivra-drive serve
  const localOk = await assertSafeRemoteEndpointResolved("http://127.0.0.1:7420/v1");
  assert.equal(localOk.parsed.hostname, "127.0.0.1");
});

test("HTTP, S3, and WebDAV remote drivers reject DNS-rebinding SSRF before calling fetchImpl", async () => {
  let fetchCalled = 0;
  const spyFetch = async () => {
    fetchCalled += 1;
    return new Response("should not execute", { status: 200 });
  };
  const imdsLookup = async () => [{ address: "169.254.169.254", family: 4 }];
  const loopbackRebindLookup = async () => [{ address: "127.0.0.1", family: 4 }];

  const httpDriver = createHttpRemoteDriver({
    url: "https://evil-http.example.com",
    slug: "demo",
    fetchImpl: spyFetch,
    lookupImpl: imdsLookup,
  });
  await assert.rejects(() => httpDriver.pullChanges({ cursor: 0 }), { code: "ssrf_endpoint_blocked" });

  const s3Store = createS3ObjectStore({
    provider: "s3",
    bucket: "demo-bucket",
    endpoint: "https://evil-s3.example.com",
    pathStyle: true,
    fetchImpl: spyFetch,
    lookupImpl: loopbackRebindLookup,
    env: { HIVRA_DRIVE_S3_ACCESS_KEY_ID: "K", HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "S" },
  });
  await assert.rejects(() => s3Store.getObject("head.json"), { code: "ssrf_endpoint_blocked" });

  const davStore = createWebDavObjectStore({
    url: "https://evil-dav.example.com/dav",
    fetchImpl: spyFetch,
    lookupImpl: imdsLookup,
  });
  await assert.rejects(() => davStore.getObject("head.json"), { code: "ssrf_endpoint_blocked" });

  assert.equal(fetchCalled, 0, "Outbound fetch must NEVER execute after DNS SSRF block");
});
