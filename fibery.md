# Fibery tracker reference

Space `Dev`: Repo > Project > Issue. Repos, projects and issues change: read them live every time.

## Load

Claude Code, one ToolSearch call: `select:mcp__fibery__execute_code,mcp__fibery__query,mcp__fibery__search,mcp__fibery__create_entities,mcp__fibery__update_entities,mcp__fibery__delete_entities,mcp__fibery__read_document,mcp__fibery__replace_document_blocks`

OpenCode: the same names and arguments as `tools.fibery.<name>` through `execute`.

Every direct call takes `intent` (a short reason; refer to people by role). Pass back the `conversation_id` the first result returns.

## File an issue

Run this through `execute_code`, as `{"code": "...", "intent": "..."}`. It resolves the repo, looks for similar issues and files the issue in one call. Fill in the first six lines; REMOTE is the output of `git remote get-url origin`, or "" for work outside a code repo.

```javascript
const REMOTE = "";
const REPO = "repo name, used when REMOTE matches nothing";
const PROJECT = "exact Project name, or a guess";
const KEYWORDS = "two or three distinctive words";
const DISTINCT = false; // true once you have read the similar issues and none fits
const ISSUE = { "Dev/Name": "...", "Dev/Description": "markdown", "Dev/Labels": ["bug"], "workflow/state": "Todo" };

const slug = (u) => (u || "").trim().toLowerCase().replace(/^.*github\.com[/:]/, "").replace(/\/+$/, "").replace(/\.git$/, "");
const same = (a, b) => (a || "").trim().toLowerCase() === (b || "").trim().toLowerCase();
const repos = (await query({ query: { "q/from": "Dev/Repo", "q/select": { id: "fibery/id", name: "Dev/Name", github: "Dev/GitHub", projects: { "q/from": "Dev/Projects", "q/select": { id: "fibery/id", name: "Dev/Name", status: ["Dev/Status", "enum/name"] }, "q/limit": 100 } }, "q/limit": 200 } })).result;
let hits = REMOTE ? repos.filter((r) => r.github && slug(r.github) === slug(REMOTE)) : [];
if (!hits.length) hits = repos.filter((r) => same(r.name, REPO));
const live = (r) => r.projects.filter((p) => !["Completed", "Canceled"].includes(p.status));
const project = hits.length === 1 ? live(hits[0]).find((p) => same(p.name, PROJECT)) : undefined;
const similar = (await search({ query: KEYWORDS, database: "Dev/Issue", limit: 5 })).results;
if (project && (DISTINCT || !similar.length)) {
  await create_entities({ database: "Dev/Issue", entities: [{ ...ISSUE, "Dev/Project": project.id }] });
  const made = await query({ query: { "q/from": "Dev/Issue", "q/select": { publicId: "fibery/public-id", name: "Dev/Name" }, "q/where": ["q/and", ["=", ["Dev/Project", "fibery/id"], project.id], ["q/equals-ignoring-case?", ["Dev/Name"], ISSUE["Dev/Name"]]], "q/order-by": [[["fibery/creation-date"], "q/desc"]], "q/limit": 1 } });
  log("FILED " + JSON.stringify(made.result));
} else {
  log("NOT FILED");
  log("Similar: " + JSON.stringify(similar.map((s) => [s.publicId, s.title, s.url])));
  log("Repos and live projects: " + JSON.stringify((hits.length ? hits : repos).map((r) => [r.name, r.id, live(r).map((p) => p.name)])));
}
```

FILED: report the public id and url. NOT FILED: the log holds what you need for the second run. If a similar issue fits, update that one. Otherwise set DISTINCT to true, copy REPO and PROJECT from the log, and run it again.

When no Project fits, ask the owner whether to create one and under what name. Once they agree: `create_entities` on `Dev/Project` with `Dev/Name`, `Dev/Repo` (the repo id) and `Dev/Status`. A Project is a topic inside its Repo and carries the topic's name, never the Repo's name.

## Find issues

By title, open only, through `query`:

```json
{"q/from":"Dev/Issue","q/select":{"publicId":"fibery/public-id","id":"fibery/id","name":"Dev/Name","state":["workflow/state","enum/name"],"project":["Dev/Project","Dev/Name"],"repo":["Dev/Project","Dev/Repo","Dev/Name"]},"q/where":["q/and",["q/contains-ignoring-case?",["Dev/Name"],"KEYWORD"],["q/not-in",["workflow/state","enum/name"],["Done","Canceled","Duplicate"]]],"q/order-by":[[["fibery/modification-date"],"q/desc"]],"q/limit":20}
```

- By number: `"q/where":["=",["fibery/public-id"],"42"]`.
- A repo's open issues by label, oldest first: `"q/where":["q/and",["q/equals-ignoring-case?",["Dev/Project","Dev/Repo","Dev/Name"],"<repo>"],["=",["workflow/state","workflow/Final"],false],["q/in",["Dev/Labels","enum/name"],["needs-triage"]]],"q/order-by":[[["fibery/creation-date"],"q/asc"]]`. For issues with no label, the last clause is `["=",["q/count",["Dev/Labels","fibery/id"]],0]`.
- In bodies and comments too, any state: `search` `{"query":"KEYWORDS","database":"Dev/Issue"}`.

Read an issue whole, comments included, because older answers and findings live there. Select `"secret":["Dev/Description","Collaboration~Documents/secret"],"comments":{"q/from":"comments/comments","q/select":{"secret":"comment/document-secret","at":"fibery/creation-date"},"q/order-by":[[["fibery/creation-date"],"q/asc"]],"q/limit":50}`, then call `read_document` on each secret.

## Change an issue

- State, labels, parent: `update_entities` `{"database":"Dev/Issue","entities":[{"fibery/id":"<id>","workflow/state":"Done","Dev/Labels":{"add":["ready-for-agent"],"remove":["needs-triage"]}}]}`
- Blocker: `"Dev/Blocked By":{"add":["<blocker id>"]}` in the same call. An issue is unblocked when every blocker is finished.
- Progress, research findings, and anything a skill would post as a comment: rewrite the description in place, so it states the current position as if it had always said so.
  1. Get the secret with `query`: `"q/select":{"secret":["Dev/Description","Collaboration~Documents/secret"]}`.
  2. `read_document` `{"secret":"<secret>"}` returns one line per block, with block ids.
  3. `replace_document_blocks` `{"secret":"<secret>","blocks":[{"blockId":"<id>","content":"markdown"}]}`, one entry per block that changed. An empty description is one empty paragraph block: replace that.

`update_entities` rejects rich text, so the description changes only this way.

## Close a triaged request

- Rejected: write the reason into the description, add the label wontfix, set the state Canceled. This replaces a skill's `.out-of-scope/` files. Search the wontfix issues before you triage a new request; when one matches, add anything new to it and delete the repeat. To reconsider one, reopen it and rewrite its description.
- Already built: write where it lives into the description and set the state Done, without wontfix.

A rejection lasts until its Project is purged. Before that purge, record one that still binds as a decision in the repo's docs.

## Record a spec

`create_entities` `{"database":"Dev/Document","entities":[{"Dev/Name":"...","Dev/Doc Type":"Spec","Dev/Scope":"Specific","Dev/Projects":["<project id>"],"Dev/Related Issues":["<issue id>"],"Dev/Description":"markdown"}]}`

A plan is the description of its issue. A Document's text is rewritten the same way as an issue's description.

## Wayfinding operations

- Map: an issue labelled `wayfinder:map`; the wayfinder skill's map body is its description.
- Child ticket: an issue with `Dev/Parent Issue` set to the map and the label `wayfinder:<type>`.
- Research ticket: its findings go in its own description, in place of a `research/<name>` branch.
- Frontier: `query {"q/from":"Dev/Issue","q/select":{"id":"fibery/id","name":"Dev/Name","open":{"q/from":"Dev/Blocked By","q/select":{"n":"fibery/public-id"},"q/where":["=",["workflow/state","workflow/Final"],false],"q/limit":50}},"q/where":["q/and",["q/in",["Dev/Parent Issue","fibery/id"],["<map id>"]],["q/equals-ignoring-case?",["workflow/state","enum/name"],"Todo"]],"q/order-by":[[["fibery/rank"],"q/asc"]]}`; the first row with empty `open` wins.
- Claim: state In Progress, the first write (no assignee field).
- Resolve: write the answer into the ticket's description, set the state Done, then add to the map's description, under "Decisions so far", the ticket's title linked to its URL and a one-line gist.
- Out of scope: state Canceled, then add to the map's description, under "Out of scope", the ticket's title linked to its URL and why.

## Purge

Close finished work with the state Done. Delete an issue that is a duplicate or no longer applies, except a rejected request: `delete_entities` `{"database":"Dev/Issue","ids":["<fibery/id>"]}`. The same call takes `Dev/Document`. The owner can restore a deleted entity from Trash.

When every issue in a Project is finished, purge the Project with its issues through `execute_code`. The first run only reports; it refuses while any issue is open or the Project is empty.

```javascript
const PROJECT = "<fibery/id of the Project>";
const CONFIRMED = false; // true once the first run reports PURGEABLE

const issues = (await query({ query: { "q/from": "Dev/Issue", "q/select": { id: "fibery/id", publicId: "fibery/public-id", name: "Dev/Name", state: ["workflow/state", "enum/name"] }, "q/where": ["=", ["Dev/Project", "fibery/id"], PROJECT], "q/limit": "q/no-limit" } })).result;
const open = issues.filter((i) => !["Done", "Canceled", "Duplicate"].includes(i.state));
const [project] = (await query({ query: { "q/from": "Dev/Project", "q/select": { name: "Dev/Name", documents: { "q/from": "Dev/Documents", "q/select": { name: "Dev/Name" }, "q/limit": 100 } }, "q/where": ["=", ["fibery/id"], PROJECT], "q/limit": 1 } })).result;
log("Project: " + JSON.stringify(project) + ", issues " + issues.length + ", open " + JSON.stringify(open.map((i) => [i.publicId, i.name])));
if (!project || !issues.length || open.length) log("NOT PURGEABLE");
else if (!CONFIRMED) log("PURGEABLE");
else {
  await delete_entities({ database: "Dev/Issue", ids: issues.map((i) => i.id) });
  await delete_entities({ database: "Dev/Project", ids: [PROJECT] });
  log("PURGED");
}
```

Documents linked to the Project survive it: the report lists them, so purge or relink each one.

## Fields

- Repo: `Dev/Name`, `Dev/Description`, `Dev/GitHub` (the remote URL), `Dev/Projects`.
- Project: `Dev/Name`, `Dev/Status` (Proposed by default, Planned, Active, Completed, Canceled), `Dev/Description`, `Dev/Repo` (required), `Dev/Issues`, `Dev/Documents`, `Dev/Blocked By`, `Dev/Blocking`.
- Issue: `Dev/Name`, `Dev/Description`, `Dev/Project` (required), `Dev/Labels`, `Dev/Parent Issue`, `Dev/Sub-Issues`, `Dev/Blocked By`, `Dev/Blocking`, `Dev/Documents`, `comments/comments`, `workflow/state` (Todo by default, In Progress, In Review, Duplicate, Done, Canceled).
- Document (`Dev/Document`, written records): `Dev/Name`, `Dev/Description`, `Dev/Doc Type`, `Dev/Scope` (Shared, Specific, Private), `Dev/Source Path`, `Dev/Projects`, `Dev/Related Issues`.

Labels, by group:

- Triage: needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix.
- Category: bug, enhancement.
- Wayfinder: wayfinder:map, wayfinder:research, wayfinder:prototype, wayfinder:grilling, wayfinder:task.
- Harbor: harbor:accepted, harbor:need-decision, harbor:need-info, harbor:rejected, harbor:for-maintainer, harbor:needs-exploration, harbor:merge-ready, harbor:changes-requested.

## Query rules

- Set a relation by the target's `fibery/id`; set selects, labels and state by option name.
- Reach a primitive subfield of every reference field in `q/select` and `q/where`: `["workflow/state","enum/name"]`.
- Filter text with `q/contains-ignoring-case?` or `q/equals-ignoring-case?`; `=` is for numbers, ids and options.
- Wrap each field path in `q/order-by` in its own array.
- Page on `hasNext`, advancing `q/offset` by your limit.
- When a call fails on an unknown field, this file is stale: read the schema with `get_databases` `{"databases":["Dev/Issue"],"forQuerying":true}` and tell the owner which line to correct.

## Done

Every issue you touch ends in its intended state: filed under the right Project with a name, state and labels; found, with its status reported; updated, with its description current; or purged. Report its public id, and its url while it exists.
