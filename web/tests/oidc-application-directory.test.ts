import assert from "node:assert/strict"
import { test } from "node:test"
import { saveApplicationRow } from "../src/oidc-application-directory.ts"

test("saving an application keeps unrelated rows in server order", () => {
  const first = {
    clientId: "fa289803-b090-4af3-b986-419830925f83",
    displayName: "Reports",
    ownerOrganizationId: "05744f15-8a68-40dd-82c8-5af2071be92e",
    redirectUris: [],
    accountReturnUris: null,
    preauthorized: false,
    subjectKind: "member" as const,
    refresh: false,
    enabled: true,
    system: false,
    revision: 1,
  }
  const second = { ...first, clientId: "31b48768-cba5-4d25-8890-79be150d4a08" }
  const edited = { ...first, revision: 2, enabled: false }
  const added = { ...first, clientId: "11290f58-ff21-437c-ae9e-39cf08fc18ab" }

  const updated = saveApplicationRow([first, second], edited)
  assert.deepEqual(updated, [edited, second])
  assert.deepEqual(saveApplicationRow(updated, added), [edited, second, added])
})
