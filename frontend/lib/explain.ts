import type { Finding } from "./types";

const fmt = (v: unknown) => (typeof v === "string" ? `"${v}"` : JSON.stringify(v));

/** Plain-English one-liner for a finding. */
export function explain(f: Finding): { title: string; summary: string } {
  const e = f.evidence;
  const op = e.op_id ?? "an operation";
  switch (e.sub) {
    case "5xx":
      return { title: "Server crash", summary: `${op} failed with HTTP ${e.status} instead of handling the request. An unhandled error reached the client.` };
    case "undocumented_status":
      return { title: "Undocumented status code", summary: `${op} returned HTTP ${e.status}, which the OpenAPI spec does not list (declared: ${(e.declared ?? []).join(", ") || "none"}).` };
    case "schema":
      return { title: "Response does not match schema", summary: `${op} returned a body that violates its declared schema: ${(e.errors ?? []).slice(0, 3).join("; ")}.` };
    case "content_type":
      return { title: "Wrong content type", summary: `${op} answered with ${e.got}, but the spec declares ${(e.declared ?? []).join(", ")}.` };
    case "cross_user_access":
      return { title: "Another user's token was accepted", summary: `${e.method} ${e.url} succeeded (HTTP ${e.status}) with a different user's token. A user can act on a resource they do not own.` };
    case "create_read":
    case "update_read": {
      const verb = e.sub === "create_read" ? "creating" : "updating";
      if (e.mismatch) {
        const parts = Object.entries(e.mismatch as Record<string, { written: unknown; read: unknown }>)
          .map(([k, v]) => `${k}: wrote ${fmt(v.written)}, read back ${fmt(v.read)}`)
          .join("; ");
        return { title: e.sub === "create_read" ? "Created data not stored correctly" : "Update silently lost", summary: `After ${verb} a resource, ${op} returned different data (${parts}). The write was acknowledged but not persisted.` };
      }
      return { title: "Resource missing after write", summary: `After ${verb} a resource, ${op} returned 404. The write was acknowledged but the resource cannot be read.` };
    }
    case "delete_read":
      return { title: "Deleted resource still readable", summary: `${op} still returned data (HTTP ${e.status}) after the resource was deleted.` };
    case "idempotency_put":
      return { title: "PUT is not idempotent", summary: `Sending the same PUT twice gave different results (${(e.first ?? []).join(" ")} vs ${(e.second ?? []).join(" ")}).` };
    case "idempotency_get":
      return { title: "Unstable read", summary: `${op} returned different bodies for two reads with no write in between.` };
    case "filter_ignored":
      return { title: "Query filter ignored", summary: `${op} returned items that do not match ?${e.param}=${e.value}.` };
    case "filter_missing":
      return { title: "Filter dropped matching items", summary: `${op} with ?${e.param}=${e.value} omitted items that match the filter.` };
    case "filter_not_subset":
      return { title: "Filtered result has extra items", summary: `${op} with ?${e.param}=${e.value} returned items absent from the unfiltered list.` };
    default:
      return { title: `${f.layer} finding`, summary: `${op}: ${e.sub ?? "unclassified issue"}.` };
  }
}
